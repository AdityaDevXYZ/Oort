//! Control-plane OCI [`WorkloadRuntime`] adapter (`OciRuntimeAdapter`) binding host capability
//! verification, rootfs/bundle assembly, `PreStartVerifier`, `PendingExecutionTx` persistence,
//! and bounded runtime execution together under enclave locking (`P2A-M3`–`P2A-M6`).

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::capsule::VerifiedCapsule;
use crate::error::{NsepError, Result};
use crate::fs_safe::{ensure_private_dir_nofollow, verify_private_staging_dir};
use crate::limits::ResourceLimits;
use crate::lock::EnclaveLockProof;
use crate::manifest::{BYTES_PER_MIB, MAX_OCI_MEMORY_MIB};
use crate::oci_runtime::bundle::{
    ApprovedReadOnlyMount, OciBundleBuildParams, OciBundleBuilder, RootfsAssembler,
};
use crate::oci_runtime::driver::{
    ContainerCompletionStatus, OciCgroupManager, OciEngineConfig, OciEngineDriver,
    OciExecutionOutcome, SysInspectRoots, DEFAULT_OCI_MAX_OUTPUT_BYTES,
};
use crate::oci_runtime::journal::{
    ExecutionTxPhase, PendingExecutionTx, PENDING_EXECUTION_FORMAT_VERSION,
};
use crate::oci_runtime::probe::{
    HostCapabilityProbe, HostCapabilityReport, HostCapabilityStatus, HostProbeEnvironment,
    OciRuntimeKind, ProbeConfig, RuntimeBinaryConfig,
};
use crate::providers::{
    validate_runtime_capabilities_for_requirements, AttestationAssurance,
    DeploymentExecutionResult, DeploymentSpec, EnclaveInstanceIdentity,
    MemoryEnforcementCapability, NetworkIsolationCapability, RuntimeAttestationCapability,
    RuntimeCapabilities, RuntimeSimulationKind, WorkloadRuntime,
};

/// Configuration constructing an [`OciRuntimeAdapter`].
#[derive(Debug, Clone)]
pub struct OciRuntimeAdapterConfig {
    /// Explicit absolute runtime binary + enterprise/operator SHA-256 pin (`expected_sha256` mandatory).
    pub runtime_binary: RuntimeBinaryConfig,
    /// Enclave state root directory containing `capsules/`, `deployments/`, `staging/`, `oci-state/`.
    pub enclave_dir: PathBuf,
    /// Optional explicit OCI state root directory (`--root`). Defaults to `<enclave_dir>/oci-state`.
    pub oci_state_root: Option<PathBuf>,
    /// Cgroup management strategy (`Auto`, `Systemd`, `Cgroupfs`).
    pub cgroup_manager: OciCgroupManager,
    /// Bounded retained output cap per stream (`stdout`/`stderr`).
    pub max_output_bytes: usize,
    /// Timeout for OCI runtime control calls (`create`, `state`, `start`, `delete`) in ms.
    pub control_timeout_ms: u64,
    /// Graceful stop duration (`SIGTERM` -> `SIGKILL`) in ms on execution timeout.
    pub graceful_stop_timeout_ms: u64,
    /// Whether `HostCapabilityProbe` attempts a transient delegated child-cgroup test.
    pub allow_active_cgroup_probe: bool,
    /// Optional enterprise-approved read-only host mounts (never sourced from vendor capsule).
    pub approved_ro_mounts: Vec<ApprovedReadOnlyMount>,
    /// Explicit CLI arguments passed after container entrypoint.
    pub workload_args: Vec<String>,
}

impl OciRuntimeAdapterConfig {
    /// Constructs default Phase 2-A OCI adapter configuration for `enclave_dir` and a pinned runtime binary.
    pub fn new(enclave_dir: PathBuf, runtime_binary: RuntimeBinaryConfig) -> Self {
        Self {
            runtime_binary,
            enclave_dir,
            oci_state_root: None,
            cgroup_manager: OciCgroupManager::Auto,
            max_output_bytes: DEFAULT_OCI_MAX_OUTPUT_BYTES,
            control_timeout_ms: 10_000,
            graceful_stop_timeout_ms: 2_000,
            allow_active_cgroup_probe: true,
            approved_ro_mounts: Vec::new(),
            workload_args: Vec::new(),
        }
    }
}

#[cfg(test)]
#[derive(Debug, Clone)]
pub(crate) struct OciAdapterTestOverrides {
    pub(crate) probe_env: Option<HostProbeEnvironment>,
    pub(crate) sys_roots: Option<SysInspectRoots>,
    pub(crate) skip_live_kernel_prestart: bool,
    pub(crate) target_arch: Option<String>,
}

/// Real rootless OCI [`WorkloadRuntime`] adapter targeting `crun` (primary) and `runc`.
///
/// Must be driven through the enclave-locked control plane workflows (`deploy_capsule`,
/// `deploy_for_local_enclave`, `update_capsule`, `update_for_local_enclave`), never invoked
/// directly as an unlocked `Command` runner.
#[derive(Debug, Clone)]
pub struct OciRuntimeAdapter {
    config: OciRuntimeAdapterConfig,
    engine_config: OciEngineConfig,
    host_report: HostCapabilityReport,
    runtime_id: String,
    runtime_kind: OciRuntimeKind,
    runtime_sha256: String,
    enforceable_memory_mb: u64,
    target_arch: String,
    #[cfg(test)]
    test_overrides: Option<OciAdapterTestOverrides>,
}

impl OciRuntimeAdapter {
    /// Validates configuration, prepares private `<enclave_dir>/oci-state` if inside an initialized
    /// enclave directory, executes [`HostCapabilityProbe`], and establishes fail-closed
    /// runtime capabilities.
    pub fn new(config: OciRuntimeAdapterConfig) -> Result<Self> {
        let env = HostProbeEnvironment::system_default();
        Self::new_with_env_internal(
            config,
            &env,
            #[cfg(test)]
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_harness(
        config: OciRuntimeAdapterConfig,
        env: &HostProbeEnvironment,
        overrides: OciAdapterTestOverrides,
    ) -> Result<Self> {
        Self::new_with_env_internal(config, env, Some(overrides))
    }

    fn new_with_env_internal(
        config: OciRuntimeAdapterConfig,
        env: &HostProbeEnvironment,
        #[cfg(test)] test_overrides: Option<OciAdapterTestOverrides>,
    ) -> Result<Self> {
        let pinned_sha = config
            .runtime_binary
            .expected_sha256
            .clone()
            .ok_or_else(|| {
                NsepError::RuntimeError(
                    "OciRuntimeAdapter requires an explicit enterprise-pinned `runtime_binary.expected_sha256`"
                        .to_string(),
                )
            })?;
        for mount in &config.approved_ro_mounts {
            mount.validate()?;
        }
        for arg in &config.workload_args {
            if arg.contains('\0') {
                return Err(NsepError::UnsafePath(
                    "OCI workload argument contains NUL byte".to_string(),
                ));
            }
        }

        let oci_state_root = config
            .oci_state_root
            .clone()
            .unwrap_or_else(|| config.enclave_dir.join("oci-state"));

        // If `enclave_dir` already exists safely as a directory and `oci_state_root` is its direct
        // child `oci-state`, initialize it with `0o700` before `HostCapabilityProbe` inspects it.
        if config.oci_state_root.is_none()
            && fs::symlink_metadata(&config.enclave_dir)
                .map(|m| !m.file_type().is_symlink() && m.is_dir())
                .unwrap_or(false)
        {
            ensure_private_dir_nofollow(&oci_state_root)?;
        }

        let probe_cfg = ProbeConfig {
            runtime_binary: Some(config.runtime_binary.clone()),
            state_dir: Some(oci_state_root.clone()),
            allow_active_cgroup_probe: config.allow_active_cgroup_probe,
        };
        let host_report = HostCapabilityProbe::probe_with_env(&probe_cfg, env)?;
        let runtime_kind = host_report
            .runtime_binary
            .detected_kind
            .unwrap_or(OciRuntimeKind::Crun);
        let runtime_id = format!("oort-oci-{}-v1", runtime_kind.as_str());

        let enforceable_memory_mb = if host_report.host_prerequisites_satisfied() {
            read_host_total_memory_mb(&env.proc_root.join("meminfo"))
                .unwrap_or(4096)
                .min(MAX_OCI_MEMORY_MIB)
        } else {
            0
        };

        let target_arch = {
            #[cfg(test)]
            {
                test_overrides
                    .as_ref()
                    .and_then(|o| o.target_arch.clone())
                    .unwrap_or_else(|| env.arch.clone())
            }
            #[cfg(not(test))]
            {
                env.arch.clone()
            }
        };

        let engine_config = OciEngineConfig {
            runtime_binary: config.runtime_binary.clone(),
            oci_state_root,
            cgroup_manager: config.cgroup_manager,
            max_output_bytes: config.max_output_bytes,
            control_timeout_ms: config.control_timeout_ms,
            graceful_stop_timeout_ms: config.graceful_stop_timeout_ms,
        };

        Ok(Self {
            config,
            engine_config,
            host_report,
            runtime_id,
            runtime_kind,
            runtime_sha256: pinned_sha,
            enforceable_memory_mb,
            target_arch,
            #[cfg(test)]
            test_overrides,
        })
    }

    /// Returns the host capability diagnostic report observed at adapter construction.
    pub fn host_report(&self) -> &HostCapabilityReport {
        &self.host_report
    }

    /// Returns the underlying engine configuration.
    pub fn engine_config(&self) -> &OciEngineConfig {
        &self.engine_config
    }

    /// Fails closed if host prerequisites, pinned runtime binary, or private state dir are not ready.
    pub fn ensure_admission_ready(&self) -> Result<()> {
        if self.host_report.platform.status == HostCapabilityStatus::Unsupported {
            return Err(NsepError::RuntimeError(format!(
                "OCI workload execution unsupported on this platform: {}",
                self.host_report.platform.reason
            )));
        }
        if !self.host_report.host_prerequisites_satisfied() {
            return Err(NsepError::RuntimeError(format!(
                "OCI host prerequisites failed ({}): platform={:?}, userns={:?} ({}), cgroups_v2={:?} ({}), netns={:?} ({}), seccomp={:?} ({}), state_dir={:?}, binary={:?} ({})",
                self.host_report.summary_status,
                self.host_report.platform.status,
                self.host_report.user_namespaces.status,
                self.host_report.user_namespaces.reason,
                self.host_report.cgroups_v2.status,
                self.host_report.cgroups_v2.reason,
                self.host_report.network_namespaces.status,
                self.host_report.network_namespaces.reason,
                self.host_report.seccomp.status,
                self.host_report.seccomp.reason,
                self.host_report.runtime_state_dir.as_ref().map(|s| s.status),
                self.host_report.runtime_binary.status,
                self.host_report.runtime_binary.reason,
            )));
        }
        Ok(())
    }

    /// Executes `verified` inside a fresh read-only OCI rootfs bundle under exclusive enclave lock `lock`,
    /// driving `PendingExecutionTx` through `Prepared -> Creating -> Created -> PrestartVerified -> Running -> Exited`
    /// and leaving `Exited` persisted until metering & activation complete cleanly.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_capsule_locked(
        &self,
        lock: &EnclaveLockProof<'_>,
        enclave_dir: &Path,
        capsule_dir: &Path,
        verified: &VerifiedCapsule,
        local_identity: &EnclaveInstanceIdentity,
        scope_id: &str,
        effective_assurance: Option<AttestationAssurance>,
        limits: &ResourceLimits,
        unsealed: Option<&crate::sealing::OwnedUnsealedCapsule>,
    ) -> Result<(
        DeploymentExecutionResult,
        OciExecutionOutcome,
        PendingExecutionTx,
    )> {
        if !lock.is_exclusive() {
            return Err(NsepError::LockError(
                "OciRuntimeAdapter::execute_capsule_locked requires exclusive enclave lock"
                    .to_string(),
            ));
        }
        self.ensure_admission_ready()?;
        validate_runtime_capabilities_for_requirements(
            &verified.manifest.execution_requirements,
            &self.capabilities(),
            effective_assurance,
        )?;

        if enclave_dir != self.config.enclave_dir {
            return Err(NsepError::RuntimeError(format!(
                "OciRuntimeAdapter configured for `{}` cannot deploy into `{}`",
                self.config.enclave_dir.display(),
                enclave_dir.display()
            )));
        }

        let staging_root = enclave_dir.join("staging");
        ensure_private_dir_nofollow(&staging_root)?;
        verify_private_staging_dir(&staging_root)?;
        ensure_private_dir_nofollow(&self.engine_config.oci_state_root)?;
        verify_private_staging_dir(&self.engine_config.oci_state_root)?;

        let execution_id = PendingExecutionTx::generate_execution_id()?;
        let container_id = PendingExecutionTx::make_container_id(scope_id, &execution_id)?;

        #[cfg(unix)]
        let (host_euid, host_egid) = {
            let (real_uid, real_gid) = current_process_uids();
            #[cfg(test)]
            let uid = self
                .test_overrides
                .as_ref()
                .and_then(|o| o.probe_env.as_ref())
                .map(|e| e.effective_uid)
                .unwrap_or(real_uid);
            #[cfg(not(test))]
            let uid = real_uid;
            (uid, real_gid)
        };
        #[cfg(not(unix))]
        let (host_euid, host_egid) = (1000u32, 1000u32);

        let assembled_rootfs = RootfsAssembler::assemble_with_unsealed(
            lock,
            capsule_dir,
            &staging_root,
            verified,
            &execution_id,
            limits,
            unsealed,
        )?;
        let mut bundle = OciBundleBuilder::build(
            assembled_rootfs,
            verified,
            &OciBundleBuildParams {
                target_arch: &self.target_arch,
                host_euid,
                host_egid,
                scope_id,
                execution_id: &execution_id,
                enclave_generation: local_identity.identity_generation,
                runtime_id: &self.runtime_id,
                workload_args: &self.config.workload_args,
                approved_ro_mounts: &self.config.approved_ro_mounts,
            },
        )?;

        let mut tx = PendingExecutionTx {
            format_version: PENDING_EXECUTION_FORMAT_VERSION.to_string(),
            execution_id,
            container_id,
            scope_id: scope_id.to_string(),
            vendor_id: verified.manifest.vendor_id.clone(),
            application_id: verified.manifest.application_id.clone(),
            capsule_digest: verified.capsule_digest.clone(),
            release_sequence: verified.manifest.release_sequence,
            enclave_id: local_identity.enclave_id.clone(),
            enclave_identity_key_id: local_identity.identity_key_id.clone(),
            enclave_identity_public_key_sha256: local_identity.identity_public_key_sha256.clone(),
            enclave_identity_generation: local_identity.identity_generation,
            runtime_kind: self.runtime_kind,
            runtime_binary_path: self.engine_config.runtime_binary.path.clone(),
            runtime_binary_sha256: self.runtime_sha256.clone(),
            oci_state_root: self.engine_config.oci_state_root.clone(),
            bundle_dir: bundle.bundle_dir().to_path_buf(),
            phase: ExecutionTxPhase::Prepared,
            container_pid: None,
            container_start_time_ticks: None,
            exit_code: None,
            delivery_note:
                "At-Least-Once rootless OCI execution prior to durable activation commit"
                    .to_string(),
        };
        tx.persist_locked(lock, enclave_dir)?;

        #[cfg(test)]
        let (sys_roots, skip_mock_prestart) = if let Some(ov) = &self.test_overrides {
            (
                ov.sys_roots
                    .clone()
                    .unwrap_or_else(|| SysInspectRoots::system_default(host_euid, host_egid)),
                ov.skip_live_kernel_prestart,
            )
        } else {
            (SysInspectRoots::system_default(host_euid, host_egid), false)
        };
        #[cfg(not(test))]
        let (sys_roots, skip_mock_prestart) =
            (SysInspectRoots::system_default(host_euid, host_egid), false);

        let outcome = OciEngineDriver::execute_bundle(
            lock,
            enclave_dir,
            &self.engine_config,
            verified,
            &mut bundle,
            &mut tx,
            &self.config.approved_ro_mounts,
            &sys_roots,
            skip_mock_prestart,
        )?;

        match outcome.status {
            ContainerCompletionStatus::ExitedSuccess => {
                let result = DeploymentExecutionResult {
                    simulated: false,
                    notice: format!(
                        "NON-SIMULATED ROOTLESS OCI EXECUTION ({}) via `{}` (Phase 2-A software enclave boundary; hardware attestation deferred to Phase 3)",
                        self.runtime_kind.as_str(),
                        self.runtime_id
                    ),
                    entrypoint: verified.manifest.execution_requirements.entrypoint.clone(),
                    exit_code: 0,
                    stdout: outcome.stdout.clone(),
                    synthetic_usage_units: 1,
                };
                Ok((result, outcome, tx))
            }
            ContainerCompletionStatus::ExitedFailure { exit_code, signal } => {
                Err(NsepError::RuntimeError(format!(
                    "OCI workload exited with status {exit_code} (signal={signal:?}): {}",
                    outcome.stderr.trim()
                )))
            }
            ContainerCompletionStatus::KilledByTimeout { signal } => {
                Err(NsepError::RuntimeError(format!(
                    "OCI workload exceeded max_execution_seconds and was terminated (signal={signal})"
                )))
            }
            ContainerCompletionStatus::RuntimeInterrupted
            | ContainerCompletionStatus::CompletionStateUnknown => Err(NsepError::RuntimeError(
                "OCI workload completion state could not be authoritatively determined (`CompletionUnknown`); refusing activation and requiring explicit `oort-cp runtime cleanup --reconcile`".to_string(),
            )),
        }
    }
}

impl WorkloadRuntime for OciRuntimeAdapter {
    fn capabilities(&self) -> RuntimeCapabilities {
        // NOTE: Only reported by the real execution adapter (which enforces read-only rootfs,
        // private namespaces, cgroup v2 limits, and per-container `PreStartVerifier` before
        // `crun/runc start`), NEVER by `HostCapabilityProbe` directly.
        if self.host_report.host_prerequisites_satisfied() {
            RuntimeCapabilities {
                runtime_id: self.runtime_id.clone(),
                expected_enclave_id: None,
                simulation: RuntimeSimulationKind::NonSimulated,
                // Phase 3 hardware attestation is deferred cleanly; never claim HardwareBacked.
                attestation: RuntimeAttestationCapability::SimulatedOnly,
                network_isolation: NetworkIsolationCapability::Enforced,
                memory: MemoryEnforcementCapability::Enforceable {
                    max_enforceable_mb: self.enforceable_memory_mb,
                },
            }
        } else {
            RuntimeCapabilities {
                runtime_id: self.runtime_id.clone(),
                expected_enclave_id: None,
                simulation: RuntimeSimulationKind::NonSimulated,
                attestation: RuntimeAttestationCapability::SimulatedOnly,
                network_isolation: NetworkIsolationCapability::None,
                memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
            }
        }
    }

    fn deploy_and_run(&self, _spec: &DeploymentSpec) -> Result<DeploymentExecutionResult> {
        Err(NsepError::RuntimeError(
            "OciRuntimeAdapter cannot be invoked directly via unlocked `deploy_and_run`; use control_plane `deploy_for_local_enclave` / `deploy_capsule` / `update_for_local_enclave`".to_string(),
        ))
    }

    fn is_simulated(&self) -> bool {
        false
    }

    #[doc(hidden)]
    fn as_oci_adapter(&self) -> Option<&OciRuntimeAdapter> {
        Some(self)
    }
}

fn read_host_total_memory_mb(meminfo_path: &Path) -> Option<u64> {
    let f = fs::File::open(meminfo_path).ok()?;
    let mut buf = Vec::with_capacity(4096);
    f.take(32 * 1024).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8(buf).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_ascii_whitespace().next()?.parse().ok()?;
            return Some((kb * 1024) / BYTES_PER_MIB);
        }
    }
    None
}

#[cfg(unix)]
fn current_process_uids() -> (u32, u32) {
    if let Ok(text) = fs::read_to_string("/proc/self/status") {
        let mut uid = None;
        let mut gid = None;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                uid = rest
                    .split_ascii_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u32>().ok());
            } else if let Some(rest) = line.strip_prefix("Gid:") {
                gid = rest
                    .split_ascii_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u32>().ok());
            }
        }
        if let (Some(u), Some(g)) = (uid, gid) {
            return (u, g);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(tmp) = tempfile::NamedTempFile::new() {
            if let Ok(meta) = tmp.as_file().metadata() {
                return (meta.uid(), meta.gid());
            }
        }
    }
    (1000, 1000)
}
