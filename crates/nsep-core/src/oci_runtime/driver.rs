//! Direct rootless OCI Runtime Engine driver, live `PreStartVerifier`, bounded I/O pipe
//! draining, and subreaper-backed workload supervision (`P2A-M3`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::capsule::VerifiedCapsule;
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, ensure_private_dir_nofollow,
    read_bounded_regular_file_nofollow, remove_regular_file_nofollow, verify_private_staging_dir,
    BoundedReadKind,
};
use crate::lock::EnclaveLockProof;
use crate::manifest::OciExecutionProfile;
use crate::oci_runtime::bundle::{
    cleanup_bundle_dir_path, ApprovedReadOnlyMount, AssembledBundle, OciConfig, ANN_CAPSULE_DIGEST,
    ANN_ENCLAVE_GENERATION, ANN_EXECUTION_ID, ANN_RUNTIME_ID, ANN_SCOPE_ID,
};
use crate::oci_runtime::journal::{ExecutionTxPhase, PendingExecutionTx};
use crate::oci_runtime::probe::{
    HostCapabilityStatus, HostProbeEnvironment, OciRuntimeKind, RuntimeBinaryConfig,
    RuntimeBinaryVerifier,
};

/// Default bounded per-stream (`stdout`/`stderr`) retention limit (`1 MiB`).
pub const DEFAULT_OCI_MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Maximum serialized `oci state` output accepted from the runtime binary (`128 KiB`).
const MAX_OCI_STATE_JSON_BYTES: usize = 128 * 1024;

/// Maximum `pidfile` bytes accepted (`1 KiB`).
const MAX_PIDFILE_BYTES: usize = 1024;

/// Maximum `/proc/<pid>/...` status/mountinfo file read size (`256 KiB`).
const MAX_PROC_INSPECT_BYTES: usize = 256 * 1024;

/// Cgroup driver selection passed to `crun` / `runc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OciCgroupManager {
    /// Automatically choose `systemd` if an active user systemd session socket exists, else `cgroupfs`.
    #[default]
    Auto,
    /// Require systemd transient scopes (`crun --cgroup-manager=systemd` / `runc --systemd-cgroup`).
    Systemd,
    /// Direct cgroupfs management (`crun --cgroup-manager=cgroupfs` / `runc` default).
    Cgroupfs,
}

impl OciCgroupManager {
    /// Resolves [`OciCgroupManager::Auto`] against host environment indicators.
    pub fn resolve(self) -> Self {
        match self {
            Self::Auto => {
                if HostProbeEnvironment::system_default().systemd_user_session_present {
                    Self::Systemd
                } else {
                    Self::Cgroupfs
                }
            }
            other => other,
        }
    }
}

/// Configuration for [`OciEngineDriver`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciEngineConfig {
    /// Explicit absolute OCI runtime binary path + mandatory pinned SHA-256 digest.
    pub runtime_binary: RuntimeBinaryConfig,
    /// Private enclave-owned `--root` runtime state directory (`0o700`, non-symlink).
    pub oci_state_root: PathBuf,
    /// Cgroup driver selection.
    pub cgroup_manager: OciCgroupManager,
    /// Maximum retained bytes per stream (`stdout` and `stderr` individually; excess drained and discarded).
    pub max_output_bytes: usize,
    /// Timeout for `oci create` / `oci state` / `oci start` / `oci delete` control calls (ms).
    pub control_timeout_ms: u64,
    /// Grace interval after `SIGTERM` before escalating to `SIGKILL` on execution timeout (ms).
    pub graceful_stop_timeout_ms: u64,
}

impl OciEngineConfig {
    /// Creates an engine config enforcing pinned binary requirement and bounded defaults.
    pub fn new(runtime_binary: RuntimeBinaryConfig, oci_state_root: PathBuf) -> Self {
        Self {
            runtime_binary,
            oci_state_root,
            cgroup_manager: OciCgroupManager::Auto,
            max_output_bytes: DEFAULT_OCI_MAX_OUTPUT_BYTES,
            control_timeout_ms: 10_000,
            graceful_stop_timeout_ms: 2_000,
        }
    }
}

/// OCI `state <container_id>` JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OciContainerState {
    /// OCI specification version reported by runtime.
    #[serde(rename = "ociVersion")]
    pub oci_version: String,
    /// Container identifier.
    pub id: String,
    /// Runtime state (`"creating"`, `"created"`, `"running"`, `"stopped"`).
    pub status: String,
    /// Container init PID on host, when created/running.
    #[serde(default)]
    pub pid: Option<u32>,
    /// Absolute bundle directory path registered with the runtime.
    pub bundle: PathBuf,
    /// Container annotations echoed by `state`.
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// Authoritative workload completion status distinguishing exit, signal, timeout, and ambiguity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerCompletionStatus {
    /// Subreaper/waitpid directly observed container init exit with status `0`.
    ExitedSuccess,
    /// Subreaper/waitpid directly observed non-zero exit code or fatal signal.
    ExitedFailure {
        /// Exit code (`128 + signal` when terminated by signal).
        exit_code: i32,
        /// Signal number if killed by signal.
        signal: Option<i32>,
    },
    /// Execution duration exceeded `max_execution_seconds`; container terminated cleanly.
    KilledByTimeout {
        /// Final signal used (`SIGTERM` = 15 or `SIGKILL` = 9).
        signal: i32,
    },
    /// OCI runtime invocation failed mid-lifecycle (`create` / `start`).
    RuntimeInterrupted,
    /// Container could not be authoritatively reaped via `waitpid` (exit code unknown; never guessed `0`).
    CompletionStateUnknown,
}

/// Redacted non-secret structured runtime lifecycle event emitted during OCI supervision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredRuntimeEvent {
    /// Monotonic event sequence index within one deployment.
    pub step: u64,
    /// Lifecycle stage label (`"create"`, `"prestart_verify"`, `"start"`, `"monitor"`, `"delete"`).
    pub phase: String,
    /// Container ID.
    pub container_id: String,
    /// Non-sensitive summary detail.
    pub detail: String,
}

/// Injectable `/proc` and `/sys/fs/cgroup` roots for deterministic `PreStartVerifier` inspection.
#[derive(Debug, Clone)]
pub struct SysInspectRoots {
    /// Host procfs root (defaults to `/proc`).
    pub proc_root: PathBuf,
    /// Host cgroup v2 root (defaults to `/sys/fs/cgroup`).
    pub cgroup_root: PathBuf,
    /// Explicit host UID expected in container `uid_map`.
    pub host_euid: u32,
    /// Explicit host GID expected in container `gid_map`.
    pub host_egid: u32,
    /// Self procfs namespace root used to prove container namespaces differ from host (`<proc>/self/ns`).
    pub host_self_ns_dir: PathBuf,
}

impl SysInspectRoots {
    /// Real Linux host inspection roots.
    pub fn system_default(host_euid: u32, host_egid: u32) -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            host_euid,
            host_egid,
            host_self_ns_dir: PathBuf::from("/proc/self/ns"),
        }
    }
}

/// Live kernel evidence gathered by [`PreStartVerifier`] at the `Created` pause gate before `start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreStartVerificationEvidence {
    /// Container init PID verified against `pidfile`, `state`, and `/proc/<pid>/stat`.
    pub container_pid: u32,
    /// `/proc/<pid>/stat` start time ticks captured to detect PID reuse.
    pub start_time_ticks: u64,
    /// Kernel namespace types proven distinct from host `/proc/self/ns/*`.
    pub isolated_namespaces: Vec<String>,
    /// Whether `/proc/<pid>/uid_map` matched single-UID rootless map.
    pub uid_map_verified: bool,
    /// Whether `/proc/<pid>/gid_map` matched single-GID rootless map.
    pub gid_map_verified: bool,
    /// Whether `/proc/<pid>/mountinfo` confirmed `/` mounted read-only and zero rogue binds.
    pub rootfs_readonly_verified: bool,
    /// Host cgroup v2 relative path of container init.
    pub cgroup_rel_path: String,
    /// Live `memory.max` value read from cgroup v2.
    pub cgroup_memory_max: u64,
    /// Live `memory.swap.max` value (`Some(0)` when swap controller present cleanly).
    pub cgroup_memory_swap_max: Option<u64>,
    /// Live `cpu.max` string read from cgroup v2.
    pub cgroup_cpu_max: String,
    /// Live `pids.max` value read from cgroup v2.
    pub cgroup_pids_max: u64,
    /// `Seccomp:` field observed at `Created` pause gate (typically `"0"` until `oci start`!).
    pub prestart_seccomp_mode: Option<String>,
    /// Honest note documenting that seccomp BPF activation occurs when `oci start` unblocks `exec.fifo`.
    pub prestart_seccomp_note: String,
}

/// Optional live `/proc/<pid>/status` snapshot sampled during `Running` after `oci start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostStartProcEvidence {
    /// `true` if `/proc/<pid>/status` was still alive to sample after `oci start`.
    pub sampled: bool,
    /// Observed `NoNewPrivs` (`"1"` when sampled live).
    pub no_new_privs: Option<String>,
    /// Observed `CapEff` (`"0000000000000000"` when sampled live).
    pub cap_eff: Option<String>,
    /// Observed `Seccomp` (`"2"` for filter mode when sampled live).
    pub seccomp_mode: Option<String>,
    /// Explanation of sampling outcome.
    pub note: String,
}

/// Result returned by [`OciEngineDriver::execute_bundle`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciExecutionOutcome {
    /// Authoritative completion classification.
    pub status: ContainerCompletionStatus,
    /// Confirmed exit code when reaped cleanly.
    pub exit_code: Option<i32>,
    /// Bounded retained `stdout`.
    pub stdout: String,
    /// Bounded retained `stderr`.
    pub stderr: String,
    /// `true` if `stdout` exceeded `max_output_bytes` and excess bytes were drained/discarded.
    pub stdout_truncated: bool,
    /// `true` if `stderr` exceeded `max_output_bytes` and excess bytes were drained/discarded.
    pub stderr_truncated: bool,
    /// Total stdout bytes emitted before EOF.
    pub stdout_total_bytes: u64,
    /// Total stderr bytes emitted before EOF.
    pub stderr_total_bytes: u64,
    /// Live kernel evidence captured before `oci start`.
    pub prestart_evidence: PreStartVerificationEvidence,
    /// Optional live `/proc/<pid>/status` sample gathered right after `oci start`.
    pub poststart_evidence: PostStartProcEvidence,
    /// Non-sensitive lifecycle audit events.
    pub events: Vec<StructuredRuntimeEvent>,
    /// Wall-clock execution duration inside `Running` (ms).
    pub elapsed_ms: u64,
}

/// Verifies live kernel state of a parked `Created` container prior to calling `oci start`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PreStartVerifier;

impl PreStartVerifier {
    /// Performs live `/proc` + `/sys/fs/cgroup` + OCI state verification on `container_pid`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_created_container(
        config: &OciConfig,
        state: &OciContainerState,
        container_pid: u32,
        expected_starttime: u64,
        expected_bundle_dir: &Path,
        profile: &OciExecutionProfile,
        approved_ro_mounts: &[ApprovedReadOnlyMount],
        expected_ppid: Option<u32>,
        sys: &SysInspectRoots,
    ) -> Result<PreStartVerificationEvidence> {
        if state.status != "created" {
            return Err(NsepError::RuntimeError(format!(
                "PreStartVerifier expected container status `created`, observed `{}`",
                state.status
            )));
        }
        if state.pid != Some(container_pid) {
            return Err(NsepError::RuntimeError(format!(
                "OCI state PID {:?} disagrees with expected container PID {container_pid}",
                state.pid
            )));
        }

        let exp_canon = fs::canonicalize(expected_bundle_dir)
            .unwrap_or_else(|_| expected_bundle_dir.to_path_buf());
        let act_canon = fs::canonicalize(&state.bundle).unwrap_or_else(|_| state.bundle.clone());
        if act_canon != exp_canon && state.bundle != expected_bundle_dir {
            return Err(NsepError::RuntimeError(format!(
                "OCI state bundle `{}` disagrees with expected `{}`",
                state.bundle.display(),
                expected_bundle_dir.display()
            )));
        }

        for k in [
            ANN_CAPSULE_DIGEST,
            ANN_SCOPE_ID,
            ANN_EXECUTION_ID,
            ANN_ENCLAVE_GENERATION,
            ANN_RUNTIME_ID,
        ] {
            let exp_val = config.annotations.get(k);
            let act_val = state.annotations.get(k);
            if exp_val.is_some() && act_val != exp_val {
                return Err(NsepError::IntegrityFailure(format!(
                    "OCI state annotation `{k}` ({act_val:?}) disagrees with bundle ({exp_val:?})"
                )));
            }
        }

        let proc_pid_dir = sys.proc_root.join(container_pid.to_string());
        let (ppid, starttime) = read_proc_stat_ppid_and_start(&sys.proc_root, container_pid)?;
        if starttime != expected_starttime {
            return Err(NsepError::RuntimeError(format!(
                "PID {container_pid} start_time {starttime} disagrees with created snapshot {expected_starttime} (PID reuse detected)"
            )));
        }
        if let Some(exp_ppid) = expected_ppid {
            if ppid != exp_ppid {
                return Err(NsepError::RuntimeError(format!(
                    "container init PID {container_pid} PPid {ppid} disagrees with supervisor PID {exp_ppid}"
                )));
            }
        }

        // Verify all 7 kernel namespaces differ from host `/proc/self/ns/*`.
        let mut isolated_namespaces = Vec::new();
        for (ns_label, proc_name) in [
            ("pid", "pid"),
            ("mount", "mnt"),
            ("ipc", "ipc"),
            ("uts", "uts"),
            ("user", "user"),
            ("cgroup", "cgroup"),
            ("network", "net"),
        ] {
            let host_link = fs::read_link(sys.host_self_ns_dir.join(proc_name)).map_err(|e| {
                NsepError::RuntimeError(format!(
                    "failed inspecting host namespace `{proc_name}`: {e}"
                ))
            })?;
            let cont_link =
                fs::read_link(proc_pid_dir.join("ns").join(proc_name)).map_err(|e| {
                    NsepError::RuntimeError(format!(
                        "failed inspecting container namespace `{proc_name}`: {e}"
                    ))
                })?;
            if host_link == cont_link {
                return Err(NsepError::RuntimeError(format!(
                    "container shares host `{ns_label}` namespace ({}) instead of isolated namespace",
                    host_link.display()
                )));
            }
            isolated_namespaces.push(ns_label.to_string());
        }

        // Verify UID/GID single-ID rootless mappings match config.json.
        let uid_map_text = read_proc_file_text(&proc_pid_dir.join("uid_map"))?;
        let gid_map_text = read_proc_file_text(&proc_pid_dir.join("gid_map"))?;
        if !verify_single_id_map_line(&uid_map_text, 0, sys.host_euid, 1) {
            return Err(NsepError::RuntimeError(format!(
                "container uid_map does not match expected `0 {} 1`: `{}`",
                sys.host_euid,
                uid_map_text.trim()
            )));
        }
        if !verify_single_id_map_line(&gid_map_text, 0, sys.host_egid, 1) {
            return Err(NsepError::RuntimeError(format!(
                "container gid_map does not match expected `0 {} 1`: `{}`",
                sys.host_egid,
                gid_map_text.trim()
            )));
        }

        // Verify mountinfo: `/` MUST be read-only (`ro`), and NO unapproved mounts permitted.
        let mountinfo_text = read_proc_file_text(&proc_pid_dir.join("mountinfo"))?;
        verify_mountinfo_strict(&mountinfo_text, profile, approved_ro_mounts)?;

        // Verify live cgroup v2 placement & limits (`memory.max`, `memory.swap.max`, `cpu.max`, `pids.max`).
        let cgroup_text = read_proc_file_text(&proc_pid_dir.join("cgroup"))?;
        let cgroup_rel_path = extract_unified_cgroup_path(&cgroup_text)?;
        let cgroup_dir = resolve_cgroup_dir_safe(&sys.cgroup_root, &cgroup_rel_path)?;

        let expected_mem = profile.max_memory_bytes()?;
        let mem_max_str = read_proc_file_text(&cgroup_dir.join("memory.max"))?;
        let cgroup_memory_max = mem_max_str.trim().parse::<u64>().map_err(|_| {
            NsepError::RuntimeError(format!(
                "live cgroup `memory.max` (`{}`) is not an enforced numeric bound",
                mem_max_str.trim()
            ))
        })?;
        if cgroup_memory_max != expected_mem {
            return Err(NsepError::RuntimeError(format!(
                "live cgroup memory.max `{cgroup_memory_max}` disagrees with required `{expected_mem}`"
            )));
        }

        let swap_path = cgroup_dir.join("memory.swap.max");
        let cgroup_memory_swap_max = match fs::read_to_string(&swap_path) {
            Ok(raw) => {
                let parsed = raw.trim().parse::<u64>().map_err(|_| {
                    NsepError::RuntimeError(format!(
                        "live cgroup `memory.swap.max` (`{}`) is not 0",
                        raw.trim()
                    ))
                })?;
                if parsed != 0 {
                    return Err(NsepError::RuntimeError(format!(
                        "live cgroup memory.swap.max `{parsed}` must be 0"
                    )));
                }
                Some(parsed)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                return Err(NsepError::RuntimeError(format!(
                    "failed inspecting live cgroup `{}`: {e}",
                    swap_path.display()
                )));
            }
        };

        let expected_cpu = format!("{} {}", profile.cpu_quota_us, profile.cpu_period_us);
        let cgroup_cpu_max = read_proc_file_text(&cgroup_dir.join("cpu.max"))?
            .trim()
            .to_string();
        if cgroup_cpu_max != expected_cpu {
            return Err(NsepError::RuntimeError(format!(
                "live cgroup cpu.max `{cgroup_cpu_max}` disagrees with required `{expected_cpu}`"
            )));
        }

        let pids_raw = read_proc_file_text(&cgroup_dir.join("pids.max"))?;
        let cgroup_pids_max = pids_raw.trim().parse::<u64>().map_err(|_| {
            NsepError::RuntimeError(format!(
                "live cgroup `pids.max` (`{}`) is not an enforced numeric bound",
                pids_raw.trim()
            ))
        })?;
        if cgroup_pids_max != profile.max_pids {
            return Err(NsepError::RuntimeError(format!(
                "live cgroup pids.max `{cgroup_pids_max}` disagrees with required `{}`",
                profile.max_pids
            )));
        }

        // Capture `/proc/<pid>/status` honestly: seccomp is installed right at `oci start`.
        let status_text = read_proc_file_text(&proc_pid_dir.join("status"))?;
        let prestart_seccomp_mode = status_text
            .lines()
            .find_map(|l| l.strip_prefix("Seccomp:"))
            .map(|v| v.trim().to_string());

        Ok(PreStartVerificationEvidence {
            container_pid,
            start_time_ticks: starttime,
            isolated_namespaces,
            uid_map_verified: true,
            gid_map_verified: true,
            rootfs_readonly_verified: true,
            cgroup_rel_path,
            cgroup_memory_max,
            cgroup_memory_swap_max,
            cgroup_cpu_max,
            cgroup_pids_max,
            prestart_seccomp_mode,
            prestart_seccomp_note: "PreStartVerifier checked namespaces, uid/gid maps, mountinfo ro, and cgroups v2 at Created pause gate; seccomp BPF filter activation occurs at `oci start` (`exec.fifo` unblock) and requires post-start / behavioral verification.".to_string(),
        })
    }
}

/// Executes validated OCI bundles cleanly through the split `create -> PreStartVerifier -> start -> monitor -> delete` lifecycle.
#[derive(Debug, Default, Clone, Copy)]
pub struct OciEngineDriver;

impl OciEngineDriver {
    /// Drives `bundle` under an active `L1` exclusive lock, persisting [`PendingExecutionTx`] transitions
    /// atomically before external runtime state mutations and verifying live kernel state prior to `start`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_bundle(
        lock: &EnclaveLockProof<'_>,
        enclave_dir: &Path,
        config: &OciEngineConfig,
        verified: &VerifiedCapsule,
        bundle: &mut AssembledBundle,
        tx: &mut PendingExecutionTx,
        approved_ro_mounts: &[ApprovedReadOnlyMount],
        sys: &SysInspectRoots,
        skip_live_kernel_prestart_for_mock: bool,
    ) -> Result<OciExecutionOutcome> {
        if !lock.is_exclusive() {
            return Err(NsepError::LockError(
                "OciEngineDriver::execute_bundle requires exclusive enclave lock".to_string(),
            ));
        }
        if config.runtime_binary.expected_sha256.is_none() {
            return Err(NsepError::RuntimeError(
                "OciEngineDriver forbids unpinned OCI runtime binary (`expected_sha256` required)"
                    .to_string(),
            ));
        }

        // Revalidate runtime binary pin and private OCI state root before touching anything.
        let bin_report = RuntimeBinaryVerifier::verify(&config.runtime_binary);
        if bin_report.status != HostCapabilityStatus::Verified {
            return Err(NsepError::RuntimeError(format!(
                "pinned OCI runtime binary verification failed: {}",
                bin_report.reason
            )));
        }
        let runtime_kind = bin_report.detected_kind.ok_or_else(|| {
            NsepError::RuntimeError("verified OCI binary missing detected_kind".to_string())
        })?;

        check_no_intermediate_user_symlinks(&config.oci_state_root)?;
        ensure_private_dir_nofollow(&config.oci_state_root)?;
        verify_private_staging_dir(&config.oci_state_root)?;

        // Re-verify assembled rootfs digests & config.json right before persisting Creating intent.
        bundle.verify_before_create(verified)?;

        let cgroup_mgr = config.cgroup_manager.resolve();
        let pid_file = config
            .oci_state_root
            .join(format!("{}.pid", tx.container_id));
        if fs::symlink_metadata(&pid_file).is_ok() {
            remove_regular_file_nofollow(&pid_file)?;
        }

        let container_id_ev = tx.container_id.clone();
        let mut events = Vec::new();
        let mut step_counter = 1u64;
        let mut emit = |phase: &str, detail: String| {
            events.push(StructuredRuntimeEvent {
                step: step_counter,
                phase: phase.to_string(),
                container_id: container_id_ev.clone(),
                detail,
            });
            step_counter += 1;
        };

        // Transition Prepared -> Creating and transfer bundle cleanup ownership to PendingExecutionTx.
        tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Creating)?;
        bundle.disarm_drop_cleanup_for_journal();
        emit(
            "create",
            format!(
                "starting {} create (cgroup_manager={:?})",
                runtime_kind.as_str(),
                cgroup_mgr
            ),
        );

        #[cfg(unix)]
        let _subreaper_guard = ChildSubreaperGuard::acquire()?;
        #[cfg(unix)]
        let my_pid = Some(rustix::process::getpid().as_raw_nonzero().get() as u32);
        #[cfg(not(unix))]
        let my_pid: Option<u32> = None;

        let create_ctrl_timeout =
            Duration::from_millis(config.control_timeout_ms.clamp(500, 120_000));
        let mut create_cmd = build_oci_cmd(
            &config.runtime_binary.path,
            runtime_kind,
            &config.oci_state_root,
            cgroup_mgr,
        );
        create_cmd
            .arg("create")
            .arg("--bundle")
            .arg(bundle.bundle_dir())
            .arg("--pid-file")
            .arg(&pid_file)
            .arg(&tx.container_id)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut create_child = create_cmd.spawn().map_err(|e| {
            let _ = cleanup_failed_create(
                lock,
                enclave_dir,
                config,
                runtime_kind,
                cgroup_mgr,
                tx,
                bundle.bundle_dir(),
                &pid_file,
            );
            NsepError::RuntimeError(format!("failed spawning `oci create`: {e}"))
        })?;

        let out_pipe = create_child.stdout.take().ok_or_else(|| {
            NsepError::RuntimeError("missing stdout pipe on `oci create`".to_string())
        })?;
        let err_pipe = create_child.stderr.take().ok_or_else(|| {
            NsepError::RuntimeError("missing stderr pipe on `oci create`".to_string())
        })?;
        let max_out = config.max_output_bytes.max(1024);
        let out_handle = spawn_pipe_drainer(out_pipe, max_out);
        let err_handle = spawn_pipe_drainer(err_pipe, max_out);

        let create_status = match wait_child_bounded(&mut create_child, create_ctrl_timeout) {
            Ok(st) => st,
            Err(err) => {
                let _ = cleanup_failed_create(
                    lock,
                    enclave_dir,
                    config,
                    runtime_kind,
                    cgroup_mgr,
                    tx,
                    bundle.bundle_dir(),
                    &pid_file,
                );
                drop(out_handle);
                drop(err_handle);
                return Err(err);
            }
        };

        if !create_status.success() {
            let _ = oci_delete_force(
                &config.runtime_binary.path,
                runtime_kind,
                &config.oci_state_root,
                &tx.container_id,
                cgroup_mgr,
            );
            let err_drain = join_drainer_with_timeout(err_handle, Duration::from_millis(500));
            drop(out_handle);
            let err_snip = err_drain
                .as_ref()
                .map(|d| String::from_utf8_lossy(&d.retained).trim().to_string())
                .unwrap_or_default();
            let _ = cleanup_bundle_dir_path(bundle.bundle_dir());
            let _ = tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Aborted);
            let _ = PendingExecutionTx::remove_locked(lock, enclave_dir, &tx.scope_id);
            let _ = remove_regular_file_nofollow(&pid_file);
            return Err(NsepError::RuntimeError(format!(
                "`{} create` failed with status {:?}: {err_snip}",
                runtime_kind.as_str(),
                create_status.code()
            )));
        }

        // Read container.pid written by `oci create`.
        let pid_bytes = match read_bounded_regular_file_nofollow(
            &pid_file,
            MAX_PIDFILE_BYTES,
            BoundedReadKind::ActiveDeployment,
        ) {
            Ok(b) => b,
            Err(e) => {
                let _ = cleanup_failed_create(
                    lock,
                    enclave_dir,
                    config,
                    runtime_kind,
                    cgroup_mgr,
                    tx,
                    bundle.bundle_dir(),
                    &pid_file,
                );
                return Err(e);
            }
        };
        let pid_str = String::from_utf8_lossy(&pid_bytes);
        let container_pid: u32 = pid_str.trim().parse().map_err(|_| {
            let _ = cleanup_failed_create(
                lock,
                enclave_dir,
                config,
                runtime_kind,
                cgroup_mgr,
                tx,
                bundle.bundle_dir(),
                &pid_file,
            );
            NsepError::RuntimeError(format!(
                "invalid container pidfile content `{}`",
                pid_str.trim()
            ))
        })?;
        if container_pid <= 1 {
            let _ = cleanup_failed_create(
                lock,
                enclave_dir,
                config,
                runtime_kind,
                cgroup_mgr,
                tx,
                bundle.bundle_dir(),
                &pid_file,
            );
            return Err(NsepError::RuntimeError(format!(
                "refusing suspicious container PID {container_pid}"
            )));
        }

        let created_state = match oci_query_state(
            &config.runtime_binary.path,
            runtime_kind,
            &config.oci_state_root,
            &tx.container_id,
            cgroup_mgr,
        )? {
            Some(st) => st,
            None => {
                let _ = cleanup_failed_create(
                    lock,
                    enclave_dir,
                    config,
                    runtime_kind,
                    cgroup_mgr,
                    tx,
                    bundle.bundle_dir(),
                    &pid_file,
                );
                return Err(NsepError::RuntimeError(format!(
                    "`{} state` reported container `{}` absent immediately after `create`",
                    runtime_kind.as_str(),
                    tx.container_id
                )));
            }
        };

        #[cfg(target_os = "linux")]
        let pidfd = rustix::process::Pid::from_raw(container_pid as i32).and_then(|p| {
            rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty()).ok()
        });

        let start_ticks = read_proc_stat_start_ticks(&sys.proc_root, container_pid).unwrap_or(0);
        tx.container_pid = Some(container_pid);
        tx.container_start_time_ticks = if start_ticks > 0 {
            Some(start_ticks)
        } else {
            None
        };
        tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Created)?;

        let prestart_evidence = if !skip_live_kernel_prestart_for_mock {
            match PreStartVerifier::verify_created_container(
                bundle.oci_config(),
                &created_state,
                container_pid,
                start_ticks,
                bundle.bundle_dir(),
                bundle.effective_profile(),
                approved_ro_mounts,
                my_pid,
                sys,
            ) {
                Ok(ev) => ev,
                Err(e) => {
                    let _ = cleanup_failed_create(
                        lock,
                        enclave_dir,
                        config,
                        runtime_kind,
                        cgroup_mgr,
                        tx,
                        bundle.bundle_dir(),
                        &pid_file,
                    );
                    drop(out_handle);
                    drop(err_handle);
                    return Err(e);
                }
            }
        } else {
            if created_state.status != "created" || created_state.pid != Some(container_pid) {
                let _ = cleanup_failed_create(
                    lock,
                    enclave_dir,
                    config,
                    runtime_kind,
                    cgroup_mgr,
                    tx,
                    bundle.bundle_dir(),
                    &pid_file,
                );
                return Err(NsepError::RuntimeError(
                    "mocked container state check failed at Created".to_string(),
                ));
            }
            PreStartVerificationEvidence {
                container_pid,
                start_time_ticks: start_ticks,
                isolated_namespaces: Vec::new(),
                uid_map_verified: false,
                gid_map_verified: false,
                rootfs_readonly_verified: false,
                cgroup_rel_path: String::new(),
                cgroup_memory_max: 0,
                cgroup_memory_swap_max: None,
                cgroup_cpu_max: String::new(),
                cgroup_pids_max: 0,
                prestart_seccomp_mode: None,
                prestart_seccomp_note: "mock driver mode skipped kernel procfs inspection"
                    .to_string(),
            }
        };

        tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::PrestartVerified)?;
        emit(
            "prestart_verify",
            format!("verified container PID {container_pid} at Created pause gate"),
        );

        // Revalidate runtime binary pin immediately before calling `oci start`.
        let prestart_bin = RuntimeBinaryVerifier::verify(&config.runtime_binary);
        if prestart_bin.status != HostCapabilityStatus::Verified {
            let _ = cleanup_failed_create(
                lock,
                enclave_dir,
                config,
                runtime_kind,
                cgroup_mgr,
                tx,
                bundle.bundle_dir(),
                &pid_file,
            );
            return Err(NsepError::RuntimeError(format!(
                "runtime binary pin failed pre-start revalidation: {}",
                prestart_bin.reason
            )));
        }

        // Persist Running before calling `oci start` so any crash mid-start records PossiblyStarted.
        tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Running)?;
        let exec_started = Instant::now();

        let mut start_cmd = build_oci_cmd(
            &config.runtime_binary.path,
            runtime_kind,
            &config.oci_state_root,
            cgroup_mgr,
        );
        start_cmd
            .arg("start")
            .arg(&tx.container_id)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut start_child = match start_cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = cleanup_failed_create(
                    lock,
                    enclave_dir,
                    config,
                    runtime_kind,
                    cgroup_mgr,
                    tx,
                    bundle.bundle_dir(),
                    &pid_file,
                );
                return Err(NsepError::RuntimeError(format!(
                    "failed spawning `oci start`: {e}"
                )));
            }
        };
        let start_status = wait_child_bounded(&mut start_child, create_ctrl_timeout);
        if let Err(err) = start_status {
            let _ = oci_kill(
                &config.runtime_binary.path,
                runtime_kind,
                &config.oci_state_root,
                &tx.container_id,
                "KILL",
                cgroup_mgr,
            );
            let _ = oci_delete_force(
                &config.runtime_binary.path,
                runtime_kind,
                &config.oci_state_root,
                &tx.container_id,
                cgroup_mgr,
            );
            let _ = remove_regular_file_nofollow(&pid_file);
            let _ = cleanup_bundle_dir_path(bundle.bundle_dir());
            let _ =
                tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::CompletionUnknown);
            return Err(err);
        }
        let start_status = start_status?;
        if !start_status.success() {
            let _ = oci_kill(
                &config.runtime_binary.path,
                runtime_kind,
                &config.oci_state_root,
                &tx.container_id,
                "KILL",
                cgroup_mgr,
            );
            let _ = oci_delete_force(
                &config.runtime_binary.path,
                runtime_kind,
                &config.oci_state_root,
                &tx.container_id,
                cgroup_mgr,
            );
            let _ = cleanup_bundle_dir_path(bundle.bundle_dir());
            let _ = tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Aborted);
            let _ = PendingExecutionTx::remove_locked(lock, enclave_dir, &tx.scope_id);
            let _ = remove_regular_file_nofollow(&pid_file);
            return Err(NsepError::RuntimeError(format!(
                "`{} start` exited with status {:?}",
                runtime_kind.as_str(),
                start_status.code()
            )));
        }
        emit("start", "container start unblocked exec.fifo".to_string());

        // Opportunistically sample `/proc/<pid>/status` after start for Seccomp: 2 / NoNewPrivs: 1.
        let poststart_evidence = sample_poststart_status(&sys.proc_root, container_pid);

        // Monitor workload completion via authoritative waitpid (reaping container init under subreaper)
        // or bounded timeout -> SIGTERM -> grace -> SIGKILL.
        let max_exec_dur = Duration::from_secs(bundle.effective_profile().max_execution_seconds);
        let grace_dur = Duration::from_millis(config.graceful_stop_timeout_ms.clamp(100, 10_000));
        let mut completion = wait_or_timeout_container(
            container_pid,
            max_exec_dur,
            grace_dur,
            &config.runtime_binary.path,
            runtime_kind,
            &config.oci_state_root,
            &tx.container_id,
            cgroup_mgr,
            #[cfg(target_os = "linux")]
            pidfd.as_ref(),
        )?;
        let elapsed_ms = exec_started.elapsed().as_millis() as u64;

        // If `waitpid` saw `ECHILD` (external reparented runtime where subreaper didn't own child),
        // poll `oci state` cleanly until stopped/timeout rather than hanging or guessing exit=0.
        if completion == ContainerCompletionStatus::CompletionStateUnknown {
            completion = poll_state_until_stopped_or_timeout(
                container_pid,
                &config.runtime_binary.path,
                runtime_kind,
                &config.oci_state_root,
                &tx.container_id,
                cgroup_mgr,
                exec_started,
                max_exec_dur,
                grace_dur,
            )?;
        }

        // Collect bounded stdout/stderr drainers cleanly once container init exits.
        let out_res =
            join_drainer_with_timeout(out_handle, Duration::from_secs(2)).unwrap_or_default();
        let err_res =
            join_drainer_with_timeout(err_handle, Duration::from_secs(2)).unwrap_or_default();

        // Always delete container state & pid file cleanly.
        let _ = oci_delete_force(
            &config.runtime_binary.path,
            runtime_kind,
            &config.oci_state_root,
            &tx.container_id,
            cgroup_mgr,
        );
        let _ = remove_regular_file_nofollow(&pid_file);
        emit("delete", format!("completion={completion:?}"));

        let confirmed_exit_code = match completion {
            ContainerCompletionStatus::ExitedSuccess => {
                tx.exit_code = Some(0);
                tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Exited)?;
                Some(0)
            }
            ContainerCompletionStatus::ExitedFailure { exit_code, .. } => {
                tx.exit_code = Some(exit_code);
                tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Exited)?;
                let _ = cleanup_bundle_dir_path(bundle.bundle_dir());
                let _ = tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Aborted);
                let _ = PendingExecutionTx::remove_locked(lock, enclave_dir, &tx.scope_id);
                Some(exit_code)
            }
            ContainerCompletionStatus::KilledByTimeout { .. } => {
                let _ = cleanup_bundle_dir_path(bundle.bundle_dir());
                let _ = tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Aborted);
                let _ = PendingExecutionTx::remove_locked(lock, enclave_dir, &tx.scope_id);
                None
            }
            ContainerCompletionStatus::RuntimeInterrupted
            | ContainerCompletionStatus::CompletionStateUnknown => {
                let _ = cleanup_bundle_dir_path(bundle.bundle_dir());
                let _ = tx.transition_and_persist(
                    lock,
                    enclave_dir,
                    ExecutionTxPhase::CompletionUnknown,
                );
                None
            }
        };

        Ok(OciExecutionOutcome {
            status: completion,
            exit_code: confirmed_exit_code,
            stdout: String::from_utf8_lossy(&out_res.retained).into_owned(),
            stderr: String::from_utf8_lossy(&err_res.retained).into_owned(),
            stdout_truncated: out_res.truncated,
            stderr_truncated: err_res.truncated,
            stdout_total_bytes: out_res.total_bytes,
            stderr_total_bytes: err_res.total_bytes,
            prestart_evidence,
            poststart_evidence,
            events,
            elapsed_ms,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn cleanup_failed_create(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    config: &OciEngineConfig,
    runtime_kind: OciRuntimeKind,
    cgroup_mgr: OciCgroupManager,
    tx: &mut PendingExecutionTx,
    bundle_dir: &Path,
    pid_file: &Path,
) -> Result<()> {
    let _ = oci_kill(
        &config.runtime_binary.path,
        runtime_kind,
        &config.oci_state_root,
        &tx.container_id,
        "KILL",
        cgroup_mgr,
    );
    let _ = oci_delete_force(
        &config.runtime_binary.path,
        runtime_kind,
        &config.oci_state_root,
        &tx.container_id,
        cgroup_mgr,
    );
    let _ = remove_regular_file_nofollow(pid_file);
    let _ = cleanup_bundle_dir_path(bundle_dir);
    let _ = tx.transition_and_persist(lock, enclave_dir, ExecutionTxPhase::Aborted);
    let _ = PendingExecutionTx::remove_locked(lock, enclave_dir, &tx.scope_id);
    Ok(())
}

/// Executes `<runtime> [--root ...] [<cgroup flags>] state <id>`, returning `Ok(None)` if
/// container does not exist, `Ok(Some(state))` on valid JSON, or `Err` on unexpected runtime error.
pub(crate) fn oci_query_state(
    runtime_bin: &Path,
    kind: OciRuntimeKind,
    state_root: &Path,
    container_id: &str,
    cgroup_mgr: OciCgroupManager,
) -> Result<Option<OciContainerState>> {
    let mut cmd = build_oci_cmd(runtime_bin, kind, state_root, cgroup_mgr);
    cmd.arg("state").arg(container_id);
    let (status, stdout, stderr) = run_oci_ctl_bounded(cmd, Duration::from_secs(3))?;
    if status.success() {
        let state: OciContainerState = serde_json::from_slice(&stdout).map_err(|e| {
            NsepError::RuntimeError(format!("invalid JSON from `{} state`: {e}", kind.as_str()))
        })?;
        return Ok(Some(state));
    }
    let err_lower = String::from_utf8_lossy(&stderr).to_ascii_lowercase();
    if err_lower.contains("does not exist")
        || err_lower.contains("not exist")
        || err_lower.contains("not found")
        || err_lower.contains("no such file")
    {
        return Ok(None);
    }
    Err(NsepError::RuntimeError(format!(
        "`{} state {container_id}` failed unexpectedly (code={:?}): {}",
        kind.as_str(),
        status.code(),
        String::from_utf8_lossy(&stderr).trim()
    )))
}

/// Executes `<runtime> [--root ...] [<cgroup flags>] kill <id> <SIG>`.
pub(crate) fn oci_kill(
    runtime_bin: &Path,
    kind: OciRuntimeKind,
    state_root: &Path,
    container_id: &str,
    signal: &str,
    cgroup_mgr: OciCgroupManager,
) -> Result<()> {
    let mut cmd = build_oci_cmd(runtime_bin, kind, state_root, cgroup_mgr);
    cmd.arg("kill").arg(container_id).arg(signal);
    let (status, _stdout, stderr) = run_oci_ctl_bounded(cmd, Duration::from_secs(3))?;
    if status.success() {
        return Ok(());
    }
    let err_lower = String::from_utf8_lossy(&stderr).to_ascii_lowercase();
    if err_lower.contains("does not exist") || err_lower.contains("not running") {
        return Ok(());
    }
    Err(NsepError::RuntimeError(format!(
        "`{} kill {container_id} {signal}` failed (code={:?}): {}",
        kind.as_str(),
        status.code(),
        String::from_utf8_lossy(&stderr).trim()
    )))
}

/// Executes `<runtime> [--root ...] [<cgroup flags>] delete --force <id>`.
pub(crate) fn oci_delete_force(
    runtime_bin: &Path,
    kind: OciRuntimeKind,
    state_root: &Path,
    container_id: &str,
    cgroup_mgr: OciCgroupManager,
) -> Result<()> {
    let mut cmd = build_oci_cmd(runtime_bin, kind, state_root, cgroup_mgr);
    cmd.arg("delete").arg("--force").arg(container_id);
    let (status, _stdout, stderr) = run_oci_ctl_bounded(cmd, Duration::from_secs(5))?;
    if status.success() {
        return Ok(());
    }
    let err_lower = String::from_utf8_lossy(&stderr).to_ascii_lowercase();
    if err_lower.contains("does not exist")
        || err_lower.contains("not exist")
        || err_lower.contains("not found")
    {
        return Ok(());
    }
    Err(NsepError::RuntimeError(format!(
        "`{} delete --force {container_id}` failed (code={:?}): {}",
        kind.as_str(),
        status.code(),
        String::from_utf8_lossy(&stderr).trim()
    )))
}

fn build_oci_cmd(
    runtime_bin: &Path,
    kind: OciRuntimeKind,
    state_root: &Path,
    cgroup_mgr: OciCgroupManager,
) -> Command {
    let resolved = cgroup_mgr.resolve();
    let mut cmd = Command::new(runtime_bin);
    cmd.env_clear();
    cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    if resolved == OciCgroupManager::Systemd {
        if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
            cmd.env("XDG_RUNTIME_DIR", xdg);
        }
        if let Some(dbus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS") {
            cmd.env("DBUS_SESSION_BUS_ADDRESS", dbus);
        }
    }
    cmd.arg("--root").arg(state_root);
    match (kind, resolved) {
        (OciRuntimeKind::Crun, OciCgroupManager::Systemd) => {
            cmd.arg("--cgroup-manager=systemd");
        }
        (OciRuntimeKind::Crun, OciCgroupManager::Cgroupfs | OciCgroupManager::Auto) => {
            cmd.arg("--cgroup-manager=cgroupfs");
        }
        (OciRuntimeKind::Runc, OciCgroupManager::Systemd) => {
            cmd.arg("--systemd-cgroup");
        }
        (OciRuntimeKind::Runc, OciCgroupManager::Cgroupfs | OciCgroupManager::Auto) => {}
    }
    cmd
}

fn run_oci_ctl_bounded(
    mut cmd: Command,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, Vec<u8>, Vec<u8>)> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| {
        NsepError::RuntimeError(format!("failed spawning OCI control command: {e}"))
    })?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let h_out = spawn_pipe_drainer(stdout, MAX_OCI_STATE_JSON_BYTES);
    let h_err = spawn_pipe_drainer(stderr, MAX_OCI_STATE_JSON_BYTES);
    let status = wait_child_bounded(&mut child, timeout)?;
    let out = join_drainer_with_timeout(h_out, Duration::from_secs(1))
        .map(|d| d.retained)
        .unwrap_or_default();
    let err = join_drainer_with_timeout(h_err, Duration::from_secs(1))
        .map(|d| d.retained)
        .unwrap_or_default();
    Ok((status, out, err))
}

fn wait_child_bounded(child: &mut Child, timeout: Duration) -> Result<std::process::ExitStatus> {
    let start = Instant::now();
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok(st);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(NsepError::RuntimeError(format!(
                "OCI runtime control command timed out after {} ms",
                timeout.as_millis()
            )));
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[derive(Debug, Default, Clone)]
struct DrainedPipe {
    retained: Vec<u8>,
    truncated: bool,
    total_bytes: u64,
}

fn spawn_pipe_drainer<R: Read + Send + 'static>(
    mut reader: R,
    max_retain_bytes: usize,
) -> JoinHandle<DrainedPipe> {
    thread::spawn(move || {
        let mut retained = Vec::with_capacity(max_retain_bytes.min(16 * 1024));
        let mut buf = [0u8; 16 * 1024];
        let mut truncated = false;
        let mut total_bytes = 0u64;
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if retained.len() < max_retain_bytes {
                        let space = max_retain_bytes - retained.len();
                        let copy_n = n.min(space);
                        retained.extend_from_slice(&buf[..copy_n]);
                        if copy_n < n {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
                Err(_) => break,
            }
        }
        DrainedPipe {
            retained,
            truncated,
            total_bytes,
        }
    })
}

fn join_drainer_with_timeout(
    handle: JoinHandle<DrainedPipe>,
    timeout: Duration,
) -> Option<DrainedPipe> {
    let start = Instant::now();
    while !handle.is_finished() {
        if start.elapsed() >= timeout {
            drop(handle);
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
    handle.join().ok()
}

#[cfg(unix)]
struct ChildSubreaperGuard {
    active: bool,
}

#[cfg(unix)]
static SUBREAPER_STATE: Mutex<(u32, bool)> = Mutex::new((0, false));

#[cfg(unix)]
impl ChildSubreaperGuard {
    fn acquire() -> Result<Self> {
        let mut st = SUBREAPER_STATE
            .lock()
            .map_err(|_| NsepError::LockError("subreaper state mutex poisoned".to_string()))?;
        if st.0 == 0 {
            let already = rustix::process::child_subreaper().ok().flatten().is_some();
            if !already {
                let pid = rustix::process::getpid();
                st.1 = rustix::process::set_child_subreaper(Some(pid)).is_ok();
            } else {
                st.1 = false;
            }
        }
        st.0 += 1;
        Ok(Self { active: true })
    }
}

#[cfg(unix)]
impl Drop for ChildSubreaperGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut st) = SUBREAPER_STATE.lock() {
            if st.0 > 0 {
                st.0 -= 1;
                if st.0 == 0 && st.1 {
                    let _ = rustix::process::set_child_subreaper(None);
                    st.1 = false;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn wait_or_timeout_container(
    container_pid: u32,
    max_exec: Duration,
    grace: Duration,
    runtime_bin: &Path,
    kind: OciRuntimeKind,
    state_root: &Path,
    container_id: &str,
    cgroup_mgr: OciCgroupManager,
    #[cfg(target_os = "linux")] pidfd: Option<&rustix::fd::OwnedFd>,
) -> Result<ContainerCompletionStatus> {
    #[cfg(not(unix))]
    {
        let _ = (
            container_pid,
            max_exec,
            grace,
            runtime_bin,
            kind,
            state_root,
            container_id,
            cgroup_mgr,
        );
        return Ok(ContainerCompletionStatus::CompletionStateUnknown);
    }

    #[cfg(unix)]
    {
        use rustix::process::{waitpid, Pid, WaitOptions};
        let Some(pid) = Pid::from_raw(container_pid as i32) else {
            return Ok(ContainerCompletionStatus::CompletionStateUnknown);
        };
        let start = Instant::now();
        let mut timed_out = false;
        let mut sent_sigterm = false;
        let mut sigterm_at = Instant::now();

        loop {
            match waitpid(Some(pid), WaitOptions::NOHANG) {
                Ok(Some((_, status))) => {
                    if timed_out {
                        let sig = status.terminating_signal().unwrap_or(if sent_sigterm {
                            15
                        } else {
                            9
                        });
                        return Ok(ContainerCompletionStatus::KilledByTimeout { signal: sig });
                    }
                    if let Some(code) = status.exit_status() {
                        return Ok(if code == 0 {
                            ContainerCompletionStatus::ExitedSuccess
                        } else {
                            ContainerCompletionStatus::ExitedFailure {
                                exit_code: code,
                                signal: None,
                            }
                        });
                    }
                    if let Some(sig) = status.terminating_signal() {
                        return Ok(ContainerCompletionStatus::ExitedFailure {
                            exit_code: 128 + sig,
                            signal: Some(sig),
                        });
                    }
                    return Ok(ContainerCompletionStatus::CompletionStateUnknown);
                }
                Ok(None) => {}
                Err(rustix::io::Errno::CHILD) => {
                    return Ok(ContainerCompletionStatus::CompletionStateUnknown);
                }
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    return Err(NsepError::RuntimeError(format!(
                        "waitpid on container PID {container_pid} failed: {e}"
                    )));
                }
            }

            if !timed_out && start.elapsed() >= max_exec {
                timed_out = true;
                sent_sigterm = true;
                sigterm_at = Instant::now();
                #[cfg(target_os = "linux")]
                if let Some(pfd) = pidfd {
                    let _ = rustix::process::pidfd_send_signal(pfd, rustix::process::Signal::TERM);
                }
                let _ = oci_kill(
                    runtime_bin,
                    kind,
                    state_root,
                    container_id,
                    "TERM",
                    cgroup_mgr,
                );
            } else if timed_out && sigterm_at.elapsed() >= grace {
                #[cfg(target_os = "linux")]
                if let Some(pfd) = pidfd {
                    let _ = rustix::process::pidfd_send_signal(pfd, rustix::process::Signal::KILL);
                }
                let _ = oci_kill(
                    runtime_bin,
                    kind,
                    state_root,
                    container_id,
                    "KILL",
                    cgroup_mgr,
                );
                let reap_deadline = Instant::now() + Duration::from_millis(500);
                while Instant::now() < reap_deadline {
                    match waitpid(Some(pid), WaitOptions::NOHANG) {
                        Ok(Some(_)) | Err(rustix::io::Errno::CHILD) => break,
                        Ok(None) | Err(_) => thread::sleep(Duration::from_millis(15)),
                    }
                }
                return Ok(ContainerCompletionStatus::KilledByTimeout { signal: 9 });
            }

            thread::sleep(Duration::from_millis(15));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn poll_state_until_stopped_or_timeout(
    _container_pid: u32,
    runtime_bin: &Path,
    kind: OciRuntimeKind,
    state_root: &Path,
    container_id: &str,
    cgroup_mgr: OciCgroupManager,
    started_at: Instant,
    max_exec: Duration,
    grace: Duration,
) -> Result<ContainerCompletionStatus> {
    let mut timed_out = false;
    let mut sigterm_at = Instant::now();
    loop {
        match oci_query_state(runtime_bin, kind, state_root, container_id, cgroup_mgr)? {
            None => {
                if timed_out {
                    return Ok(ContainerCompletionStatus::KilledByTimeout { signal: 9 });
                }
                // Container exited outside our subreaper parent-child relation: never guess exit_code = 0!
                return Ok(ContainerCompletionStatus::CompletionStateUnknown);
            }
            Some(ref st) if st.status == "stopped" => {
                if timed_out {
                    return Ok(ContainerCompletionStatus::KilledByTimeout { signal: 9 });
                }
                return Ok(ContainerCompletionStatus::CompletionStateUnknown);
            }
            Some(_) => {}
        }
        if !timed_out && started_at.elapsed() >= max_exec {
            timed_out = true;
            sigterm_at = Instant::now();
            let _ = oci_kill(
                runtime_bin,
                kind,
                state_root,
                container_id,
                "TERM",
                cgroup_mgr,
            );
        } else if timed_out && sigterm_at.elapsed() >= grace {
            let _ = oci_kill(
                runtime_bin,
                kind,
                state_root,
                container_id,
                "KILL",
                cgroup_mgr,
            );
            return Ok(ContainerCompletionStatus::KilledByTimeout { signal: 9 });
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn sample_poststart_status(proc_root: &Path, pid: u32) -> PostStartProcEvidence {
    let path = proc_root.join(pid.to_string()).join("status");
    let Ok(text) = read_proc_file_text(&path) else {
        return PostStartProcEvidence {
            sampled: false,
            no_new_privs: None,
            cap_eff: None,
            seccomp_mode: None,
            note: "container exited before post-start /proc/<pid>/status snapshot; rely on runtime enforcement + behavioral T-OCI-09 qualification".to_string(),
        };
    };
    let mut no_new_privs = None;
    let mut cap_eff = None;
    let mut seccomp_mode = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("NoNewPrivs:") {
            no_new_privs = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("CapEff:") {
            cap_eff = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Seccomp:") {
            seccomp_mode = Some(v.trim().to_string());
        }
    }
    PostStartProcEvidence {
        sampled: true,
        no_new_privs,
        cap_eff,
        seccomp_mode,
        note: "live /proc/<pid>/status sampled after oci start".to_string(),
    }
}

pub(crate) fn read_proc_stat_start_ticks(proc_root: &Path, pid: u32) -> Result<u64> {
    let (_, start) = read_proc_stat_ppid_and_start(proc_root, pid)?;
    Ok(start)
}

fn read_proc_stat_ppid_and_start(proc_root: &Path, pid: u32) -> Result<(u32, u64)> {
    let path = proc_root.join(pid.to_string()).join("stat");
    let text = read_proc_file_text(&path)?;
    let rparen = text.rfind(')').ok_or_else(|| {
        NsepError::RuntimeError(format!("malformed `{}` missing `)`", path.display()))
    })?;
    let rest = text[rparen + 1..].trim();
    let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
    // After `(comm)`, index 0 is `state`, index 1 is `ppid` (field 4), index 19 is `starttime` (field 22).
    if fields.len() <= 19 {
        return Err(NsepError::RuntimeError(format!(
            "truncated `{}` field list",
            path.display()
        )));
    }
    let ppid = fields[1]
        .parse::<u32>()
        .map_err(|_| NsepError::RuntimeError(format!("invalid ppid in `{}`", path.display())))?;
    let starttime = fields[19].parse::<u64>().map_err(|_| {
        NsepError::RuntimeError(format!("invalid starttime in `{}`", path.display()))
    })?;
    Ok((ppid, starttime))
}

fn read_proc_file_text(path: &Path) -> Result<String> {
    let f = fs::File::open(path)
        .map_err(|e| NsepError::RuntimeError(format!("cannot read `{}`: {e}", path.display())))?;
    let mut buf = Vec::with_capacity(4096);
    f.take((MAX_PROC_INSPECT_BYTES as u64) + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_PROC_INSPECT_BYTES {
        return Err(NsepError::RuntimeError(format!(
            "`{}` exceeded {MAX_PROC_INSPECT_BYTES} byte inspect limit",
            path.display()
        )));
    }
    String::from_utf8(buf).map_err(|e| {
        NsepError::RuntimeError(format!("non-UTF-8 content in `{}`: {e}", path.display()))
    })
}

fn verify_single_id_map_line(
    text: &str,
    expected_cid: u32,
    expected_hid: u32,
    expected_len: u32,
) -> bool {
    for raw in text.lines() {
        let mut parts = raw.split_ascii_whitespace();
        let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if a.parse::<u32>() == Ok(expected_cid)
            && b.parse::<u32>() == Ok(expected_hid)
            && c.parse::<u32>() == Ok(expected_len)
        {
            return true;
        }
    }
    false
}

fn verify_mountinfo_strict(
    mountinfo: &str,
    profile: &OciExecutionProfile,
    approved_ro_mounts: &[ApprovedReadOnlyMount],
) -> Result<()> {
    let allowed_binds: BTreeSet<&str> = approved_ro_mounts
        .iter()
        .map(|m| m.container_destination.as_str())
        .collect();
    let mut saw_root_ro = false;

    for raw in mountinfo.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((pre_sep, post_sep)) = line.split_once(" - ") else {
            return Err(NsepError::RuntimeError(format!(
                "malformed mountinfo line `{line}`"
            )));
        };
        let pre_cols: Vec<&str> = pre_sep.split_ascii_whitespace().collect();
        let post_cols: Vec<&str> = post_sep.split_ascii_whitespace().collect();
        if pre_cols.len() < 6 || post_cols.is_empty() {
            continue;
        }
        let mount_point = pre_cols[4];
        let vfs_opts: BTreeSet<&str> = pre_cols[5].split(',').collect();
        let super_opts: BTreeSet<&str> = post_cols
            .get(2)
            .map_or_else(BTreeSet::new, |s| s.split(',').collect());

        if mount_point == "/" {
            if !vfs_opts.contains("ro") || vfs_opts.contains("rw") {
                return Err(NsepError::RuntimeError(format!(
                    "container rootfs `/` is NOT mounted read-only (mountinfo opts: `{}`)",
                    pre_cols[5]
                )));
            }
            saw_root_ro = true;
            continue;
        }

        // Masked paths mounted over `/proc/...` or `/dev/...` and virtual devices are expected.
        if mount_point.starts_with("/proc") || mount_point.starts_with("/dev") {
            continue;
        }
        if mount_point == "/tmp" {
            if profile.writable_tmpfs_mb == 0 {
                return Err(NsepError::UnsafePath(
                    "unexpected `/tmp` mount in container mountinfo when writable_tmpfs_mb == 0"
                        .to_string(),
                ));
            }
            if post_cols[0] != "tmpfs" || !vfs_opts.contains("noexec") {
                return Err(NsepError::UnsafePath(
                    "`/tmp` mount must be `noexec` tmpfs".to_string(),
                ));
            }
            continue;
        }

        if allowed_binds.contains(mount_point) {
            if !(vfs_opts.contains("ro") || super_opts.contains("ro")) {
                return Err(NsepError::UnsafePath(format!(
                    "approved bind `{mount_point}` is not mounted read-only"
                )));
            }
            continue;
        }

        return Err(NsepError::UnsafePath(format!(
            "prohibited or unexpected mount `{mount_point}` observed in live `/proc/<pid>/mountinfo`"
        )));
    }

    if !saw_root_ro {
        return Err(NsepError::RuntimeError(
            "root `/` entry missing from container mountinfo".to_string(),
        ));
    }
    Ok(())
}

fn extract_unified_cgroup_path(proc_cgroup: &str) -> Result<String> {
    for line in proc_cgroup.lines() {
        let mut parts = line.splitn(3, ':');
        let (Some(id), Some(sub), Some(path)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if id == "0" && sub.is_empty() {
            let trimmed = path.trim();
            if !trimmed.starts_with('/')
                || trimmed.contains('\0')
                || trimmed.split('/').any(|s| s == "..")
            {
                return Err(NsepError::RuntimeError(format!(
                    "unsafe container cgroup path `{trimmed}`"
                )));
            }
            return Ok(trimmed.to_string());
        }
    }
    Err(NsepError::RuntimeError(
        "container process is not placed inside a unified `0::` cgroup v2 hierarchy".to_string(),
    ))
}

fn resolve_cgroup_dir_safe(cgroup_root: &Path, rel: &str) -> Result<PathBuf> {
    if rel == "/" {
        return Ok(cgroup_root.to_path_buf());
    }
    let dir = cgroup_root.join(rel.trim_start_matches('/'));
    if !dir.is_dir() {
        return Err(NsepError::RuntimeError(format!(
            "live container cgroup directory `{}` does not exist",
            dir.display()
        )));
    }
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_safe::ensure_private_dir_nofollow;
    use tempfile::TempDir;

    #[test]
    fn drain_pipe_bounded_discards_excess_bytes_without_blocking() {
        let big_payload = vec![b'X'; 512 * 1024]; // 512 KiB
        let h = spawn_pipe_drainer(std::io::Cursor::new(big_payload), 4096);
        let res = join_drainer_with_timeout(h, Duration::from_secs(2)).unwrap();
        assert_eq!(res.retained.len(), 4096);
        assert!(res.truncated);
        assert_eq!(res.total_bytes, 512 * 1024);
    }

    #[test]
    fn prestart_verifier_inspects_live_proc_cgroup_mountinfo_and_rejects_downgrades() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let proc_root = root.join("proc");
        let cg_root = root.join("sys/fs/cgroup");
        let cont_cg = cg_root.join("user.slice/user-1000.slice/oort.scope");
        let host_ns = proc_root.join("self/ns");
        let cont_proc = proc_root.join("4242");
        let cont_ns = cont_proc.join("ns");

        fs::create_dir_all(&cont_cg).unwrap();
        fs::create_dir_all(&host_ns).unwrap();
        fs::create_dir_all(&cont_ns).unwrap();

        let bundle_dir = root.join("staging/oci-exec1");
        ensure_private_dir_nofollow(root.join("staging").as_path()).unwrap();
        ensure_private_dir_nofollow(&bundle_dir).unwrap();

        // Host vs container distinct namespace symlinks.
        #[cfg(unix)]
        for ns in ["pid", "mnt", "ipc", "uts", "user", "cgroup", "net"] {
            std::os::unix::fs::symlink(format!("{ns}:[100]"), host_ns.join(ns)).unwrap();
            std::os::unix::fs::symlink(format!("{ns}:[200]"), cont_ns.join(ns)).unwrap();
        }

        fs::write(
            cont_proc.join("stat"),
            "4242 (crun) S 999 4242 4242 0 -1 0 0 0 0 0 0 0 0 20 0 1 0 0 123456 0 0 0\n",
        )
        .unwrap();
        fs::write(
            cont_proc.join("uid_map"),
            "         0       1000          1\n",
        )
        .unwrap();
        fs::write(
            cont_proc.join("gid_map"),
            "         0       1000          1\n",
        )
        .unwrap();
        fs::write(
            cont_proc.join("status"),
            "Name:\tcrun\nNoNewPrivs:\t0\nSeccomp:\t0\nCapEff:\t0000000000000000\n",
        )
        .unwrap();
        fs::write(
            cont_proc.join("mountinfo"),
            "10 1 0:1 / / ro,nosuid,nodev - overlay overlay ro,lowerdir=rootfs\n\
             11 10 0:2 / /proc ro,nosuid,nodev,noexec - proc proc rw\n\
             12 10 0:3 / /dev rw,nosuid - tmpfs tmpfs rw\n\
             13 10 0:4 / /tmp rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=65536k\n",
        )
        .unwrap();
        fs::write(
            cont_proc.join("cgroup"),
            "0::/user.slice/user-1000.slice/oort.scope\n",
        )
        .unwrap();

        let profile = OciExecutionProfile::baseline_default();
        let mem_bytes = profile.max_memory_bytes().unwrap();
        fs::write(cont_cg.join("memory.max"), format!("{mem_bytes}\n")).unwrap();
        fs::write(cont_cg.join("memory.swap.max"), "0\n").unwrap();
        fs::write(cont_cg.join("cpu.max"), "100000 100000\n").unwrap();
        fs::write(cont_cg.join("pids.max"), "64\n").unwrap();

        let mut anns = BTreeMap::new();
        anns.insert(ANN_CAPSULE_DIGEST.into(), "sha256:aaa".into());
        anns.insert(ANN_SCOPE_ID.into(), "rel-1".into());
        anns.insert(ANN_EXECUTION_ID.into(), "exec1".into());
        anns.insert(ANN_ENCLAVE_GENERATION.into(), "1".into());
        anns.insert(ANN_RUNTIME_ID.into(), "crun-1".into());

        let state = OciContainerState {
            oci_version: "1.0.2".to_string(),
            id: "oort-1-exec1".to_string(),
            status: "created".to_string(),
            pid: Some(4242),
            bundle: bundle_dir.clone(),
            annotations: anns.clone(),
        };

        let mut cfg = serde_json::from_str::<OciConfig>(
            &serde_json::json!({
                "ociVersion": "1.0.2",
                "process": {
                    "terminal": false,
                    "user": {"uid": 0, "gid": 0},
                    "args": ["/bin/app"],
                    "env": ["PATH=/bin"],
                    "cwd": "/",
                    "capabilities": {},
                    "noNewPrivileges": true,
                    "rlimits": []
                },
                "root": {"path": "rootfs", "readonly": true},
                "hostname": "oort-enclave",
                "mounts": [],
                "linux": {
                    "uidMappings": [{"containerID": 0, "hostID": 1000, "size": 1}],
                    "gidMappings": [{"containerID": 0, "hostID": 1000, "size": 1}],
                    "namespaces": [],
                    "resources": {
                        "memory": {"limit": mem_bytes, "swap": mem_bytes},
                        "cpu": {"quota": 100000, "period": 100000},
                        "pids": {"limit": 64}
                    },
                    "seccomp": {"defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 1, "architectures": ["SCMP_ARCH_X86_64"], "syscalls": []},
                    "maskedPaths": [],
                    "readonlyPaths": []
                },
                "annotations": anns
            })
            .to_string(),
        )
        .unwrap();
        let _ = &mut cfg;

        let sys = SysInspectRoots {
            proc_root: proc_root.clone(),
            cgroup_root: cg_root.clone(),
            host_euid: 1000,
            host_egid: 1000,
            host_self_ns_dir: host_ns.clone(),
        };

        #[cfg(unix)]
        {
            let ev = PreStartVerifier::verify_created_container(
                &cfg,
                &state,
                4242,
                123456,
                &bundle_dir,
                &profile,
                &[],
                Some(999),
                &sys,
            )
            .unwrap();
            assert_eq!(ev.isolated_namespaces.len(), 7);
            assert!(ev.rootfs_readonly_verified);
            assert_eq!(ev.prestart_seccomp_mode.as_deref(), Some("0"));
            assert!(ev.prestart_seccomp_note.contains("oci start"));

            // PID reuse fails immediately.
            assert!(PreStartVerifier::verify_created_container(
                &cfg,
                &state,
                4242,
                999999,
                &bundle_dir,
                &profile,
                &[],
                Some(999),
                &sys,
            )
            .is_err());

            // Host-shared netns fails immediately.
            fs::remove_file(cont_ns.join("net")).unwrap();
            std::os::unix::fs::symlink("net:[100]", cont_ns.join("net")).unwrap();
            assert!(PreStartVerifier::verify_created_container(
                &cfg,
                &state,
                4242,
                123456,
                &bundle_dir,
                &profile,
                &[],
                Some(999),
                &sys,
            )
            .is_err());
            fs::remove_file(cont_ns.join("net")).unwrap();
            std::os::unix::fs::symlink("net:[200]", cont_ns.join("net")).unwrap();

            // `rw` rootfs fails immediately!
            fs::write(
                cont_proc.join("mountinfo"),
                "10 1 0:1 / / rw,nosuid,nodev - overlay overlay rw\n",
            )
            .unwrap();
            assert!(PreStartVerifier::verify_created_container(
                &cfg,
                &state,
                4242,
                123456,
                &bundle_dir,
                &profile,
                &[],
                Some(999),
                &sys,
            )
            .is_err());
        }
    }

    #[test]
    fn build_oci_cmd_formats_crun_and_runc_cgroup_flags_cleanly() {
        let cmd_crun_sys = build_oci_cmd(
            Path::new("/usr/bin/crun"),
            OciRuntimeKind::Crun,
            Path::new("/tmp/state"),
            OciCgroupManager::Systemd,
        );
        let args_crun_sys: Vec<String> = cmd_crun_sys
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args_crun_sys,
            vec!["--root", "/tmp/state", "--cgroup-manager=systemd"]
        );

        let cmd_crun_cg = build_oci_cmd(
            Path::new("/usr/bin/crun"),
            OciRuntimeKind::Crun,
            Path::new("/tmp/state"),
            OciCgroupManager::Cgroupfs,
        );
        let args_crun_cg: Vec<String> = cmd_crun_cg
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args_crun_cg,
            vec!["--root", "/tmp/state", "--cgroup-manager=cgroupfs"]
        );

        let cmd_runc_sys = build_oci_cmd(
            Path::new("/usr/bin/runc"),
            OciRuntimeKind::Runc,
            Path::new("/tmp/state"),
            OciCgroupManager::Systemd,
        );
        let args_runc_sys: Vec<String> = cmd_runc_sys
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args_runc_sys,
            vec!["--root", "/tmp/state", "--systemd-cgroup"]
        );

        let cmd_runc_cg = build_oci_cmd(
            Path::new("/usr/bin/runc"),
            OciRuntimeKind::Runc,
            Path::new("/tmp/state"),
            OciCgroupManager::Cgroupfs,
        );
        let args_runc_cg: Vec<String> = cmd_runc_cg
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args_runc_cg, vec!["--root", "/tmp/state"]);
    }
}
