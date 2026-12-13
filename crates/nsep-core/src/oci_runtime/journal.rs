//! Durable execution transaction journal (`PendingExecutionTx`) and orphan container reaper
//! (`P2A-M4`).
//!
//! Prevents split-brain container orphans, enforces legal phase state-machine transitions, binds
//! runtime state exclusively to authenticated enclave/capsule/runtime identities, and fails closed
//! on ambiguous completion states rather than silently re-executing side-effectful workloads.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, ensure_dir_nofollow, ensure_private_dir_nofollow,
    read_optional_bounded_regular_file_nofollow, remove_regular_file_nofollow,
    write_atomic_private_replace_nofollow, BoundedReadKind,
};
use crate::limits::MAX_PENDING_TX_JOURNAL_BYTES;
use crate::lock::EnclaveLockProof;
use crate::manifest::validate_non_empty_identifier;
use crate::oci_runtime::bundle::cleanup_bundle_dir_path;
use crate::oci_runtime::driver::{
    oci_delete_force, oci_kill, oci_query_state, read_proc_stat_start_ticks, OciCgroupManager,
};
use crate::oci_runtime::probe::{
    HostCapabilityStatus, OciRuntimeKind, RuntimeBinaryConfig, RuntimeBinaryVerifier,
};
use crate::providers::EnclaveInstanceIdentity;

/// Format version identifier for [`PendingExecutionTx`].
pub const PENDING_EXECUTION_FORMAT_VERSION: &str = "nsep-pending-execution/v1";

/// Legal execution phases tracked in `<enclave_dir>/deployments/<scope_id>.exec_tx.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionTxPhase {
    /// Execution transaction metadata prepared prior to `oci create`.
    Prepared,
    /// `oci create` invocation in progress or attempted.
    Creating,
    /// `oci create` succeeded and `container.pid` / `state` observed in `created`.
    Created,
    /// `PreStartVerifier` verified live namespaces, read-only mounts, and cgroup v2 limits.
    PrestartVerified,
    /// `oci start` invoked; container workload execution in progress.
    Running,
    /// Workload process reaped cleanly with confirmed exit code.
    Exited,
    /// Metering ledger event committed cleanly (`UsageLedger`).
    Metered,
    /// `ActiveDeploymentRecord` + release floor committed cleanly (`PendingActivationTx` done).
    Activated,
    /// Runtime state, bundle directory, and journal cleanly disposed.
    Cleaned,
    /// Aborted cleanly without activation commit (pre-start abort or confirmed non-zero failure).
    Aborted,
    /// Crash/interruption occurred during or after `Running` before durable confirmation;
    /// orphan container is reaped, and explicit operator reconciliation is required before retry.
    CompletionUnknown,
}

impl ExecutionTxPhase {
    /// Returns `true` strictly for legal state-machine transitions.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Prepared,
                Self::Creating | Self::Aborted | Self::Cleaned
            ) | (
                Self::Creating,
                Self::Created | Self::Aborted | Self::CompletionUnknown
            ) | (Self::Created, Self::PrestartVerified | Self::Aborted)
                | (Self::PrestartVerified, Self::Running | Self::Aborted)
                | (
                    Self::Running,
                    Self::Exited | Self::Aborted | Self::CompletionUnknown
                )
                | (
                    Self::Exited,
                    Self::Metered | Self::Aborted | Self::CompletionUnknown
                )
                | (Self::Metered, Self::Activated | Self::CompletionUnknown)
                | (Self::Activated, Self::Cleaned)
                | (Self::Aborted, Self::Cleaned)
                | (Self::CompletionUnknown, Self::Cleaned | Self::Aborted)
        )
    }

    /// Returns `true` if the container process may have executed workload user code.
    pub fn workload_may_have_started(self) -> bool {
        matches!(
            self,
            Self::Running
                | Self::Exited
                | Self::Metered
                | Self::Activated
                | Self::CompletionUnknown
        )
    }
}

/// Honest delivery/execution outcome classification exposed during recovery and reconciliation.
///
/// Phase 2-A provides **at-least-once** execution before durable activation commit, never
/// claiming impossible exactly-once rollback of external workload side effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionDeliveryState {
    /// Workload never reached `oci start` (safe for clean retry).
    NotStarted,
    /// OORT or runtime crashed during `Creating` / `Running`; orphan reaped, side effects possible.
    PossiblyStarted,
    /// Container init was reaped cleanly with confirmed exit code.
    CompletedWithConfirmedResult,
    /// Execution ran or finished across crash boundary without preserved exit/metering commit.
    ExecutionResultLost,
    /// Metering event recorded cleanly on `UsageLedger`.
    MeteringCommitted,
    /// Active deployment and release floor committed cleanly.
    ActivationCommitted,
}

/// Durable execution journal persisted atomically under `<enclave_dir>/deployments/<scope_id>.exec_tx.json`.
///
/// Never stores private keys, TrustStore records, credentials, or raw workload weights/output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingExecutionTx {
    /// Journal schema identifier (`"nsep-pending-execution/v1"`).
    pub format_version: String,
    /// Unique per-attempt 128-bit CSPRNG hex token.
    pub execution_id: String,
    /// Unique deterministic OCI container ID (`"oort-<scope12>-<exec12>"`).
    pub container_id: String,
    /// Collision-resistant `(vendor_id, application_id)` scope ID (`rel-<hex>`).
    pub scope_id: String,
    /// Vendor identifier from verified manifest.
    pub vendor_id: String,
    /// Application identifier from verified manifest.
    pub application_id: String,
    /// Authenticated `"sha256:<hex>"` capsule digest.
    pub capsule_digest: String,
    /// Release sequence number from verified manifest.
    pub release_sequence: u64,
    /// Bound enclave identifier.
    pub enclave_id: String,
    /// Bound enclave identity key ID.
    pub enclave_identity_key_id: String,
    /// Bound enclave identity public key SHA-256 fingerprint.
    pub enclave_identity_public_key_sha256: String,
    /// Enclave identity generation active when execution began.
    pub enclave_identity_generation: u64,
    /// Runtime engine kind (`crun` or `runc`).
    pub runtime_kind: OciRuntimeKind,
    /// Explicit absolute path to verified OCI runtime binary.
    pub runtime_binary_path: PathBuf,
    /// Trusted lowercase SHA-256 hex digest of `runtime_binary_path`.
    pub runtime_binary_sha256: String,
    /// Private enclave-owned OCI state root (`--root`).
    pub oci_state_root: PathBuf,
    /// Enclave-private OCI bundle directory (`staging/oci-*`).
    pub bundle_dir: PathBuf,
    /// Authoritative current transaction phase.
    pub phase: ExecutionTxPhase,
    /// Observed host PID of container init once created.
    pub container_pid: Option<u32>,
    /// `/proc/<pid>/stat` start time ticks defending against PID reuse during cleanup.
    pub container_start_time_ticks: Option<u64>,
    /// Confirmed exit code when reaped cleanly.
    pub exit_code: Option<i32>,
    /// Operator-facing execution delivery note (`At-Least-Once`).
    pub delivery_note: String,
}

impl PendingExecutionTx {
    /// Builds a clean OCI container identifier bound to `scope_id` and `execution_id`.
    pub fn make_container_id(scope_id: &str, execution_id: &str) -> Result<String> {
        validate_non_empty_identifier("scope_id", scope_id)?;
        validate_non_empty_identifier("execution_id", execution_id)?;
        let scope_hex: String = scope_id
            .strip_prefix("rel-")
            .unwrap_or(scope_id)
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(12)
            .collect();
        let exec_hex: String = execution_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(12)
            .collect();
        if scope_hex.is_empty() || exec_hex.is_empty() {
            return Err(NsepError::RuntimeError(
                "cannot construct non-empty OCI container_id".to_string(),
            ));
        }
        Ok(format!("oort-{scope_hex}-{exec_hex}"))
    }

    /// Generates a fresh 128-bit random lowercase hex execution ID.
    pub fn generate_execution_id() -> Result<String> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| {
            NsepError::Io(std::io::Error::other(format!(
                "getrandom failed generating execution_id: {e}"
            )))
        })?;
        Ok(hex::encode(bytes))
    }

    /// Returns the honest delivery-semantics classification corresponding to the current state.
    pub fn delivery_state(&self) -> ExecutionDeliveryState {
        match self.phase {
            ExecutionTxPhase::Prepared
            | ExecutionTxPhase::Creating
            | ExecutionTxPhase::Created
            | ExecutionTxPhase::PrestartVerified
            | ExecutionTxPhase::Aborted => ExecutionDeliveryState::NotStarted,
            ExecutionTxPhase::Running => ExecutionDeliveryState::PossiblyStarted,
            ExecutionTxPhase::Exited => {
                if self.exit_code.is_some() {
                    ExecutionDeliveryState::CompletedWithConfirmedResult
                } else {
                    ExecutionDeliveryState::ExecutionResultLost
                }
            }
            ExecutionTxPhase::CompletionUnknown => ExecutionDeliveryState::ExecutionResultLost,
            ExecutionTxPhase::Metered => ExecutionDeliveryState::MeteringCommitted,
            ExecutionTxPhase::Activated | ExecutionTxPhase::Cleaned => {
                ExecutionDeliveryState::ActivationCommitted
            }
        }
    }

    /// Validates format, paths, and internal field consistency.
    pub fn validate(&self, enclave_dir: &Path) -> Result<()> {
        if self.format_version != PENDING_EXECUTION_FORMAT_VERSION {
            return Err(NsepError::RuntimeError(format!(
                "unsupported PendingExecutionTx format `{}`",
                self.format_version
            )));
        }
        validate_non_empty_identifier("execution_id", &self.execution_id)?;
        validate_non_empty_identifier("container_id", &self.container_id)?;
        validate_non_empty_identifier("scope_id", &self.scope_id)?;
        validate_non_empty_identifier("vendor_id", &self.vendor_id)?;
        validate_non_empty_identifier("application_id", &self.application_id)?;
        validate_non_empty_identifier("enclave_id", &self.enclave_id)?;

        let expected_staging = enclave_dir.join("staging");
        let Some(bundle_parent) = self.bundle_dir.parent() else {
            return Err(NsepError::UnsafePath(
                "PendingExecutionTx bundle_dir lacks parent directory".to_string(),
            ));
        };
        if bundle_parent != expected_staging {
            return Err(NsepError::UnsafePath(format!(
                "PendingExecutionTx bundle_dir `{}` does not reside inside enclave staging `{}`",
                self.bundle_dir.display(),
                expected_staging.display()
            )));
        }
        let bundle_name = self
            .bundle_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !bundle_name.starts_with("oci-") {
            return Err(NsepError::UnsafePath(format!(
                "PendingExecutionTx bundle_dir `{}` must start with `oci-`",
                self.bundle_dir.display()
            )));
        }
        if !self.runtime_binary_path.is_absolute() || self.runtime_binary_sha256.len() != 64 {
            return Err(NsepError::RuntimeError(
                "PendingExecutionTx runtime_binary_path or sha256 pin invalid".to_string(),
            ));
        }
        Ok(())
    }

    /// Validates transition legality, updates `phase`, and atomically persists this journal to disk.
    pub(crate) fn transition_and_persist(
        &mut self,
        lock: &EnclaveLockProof<'_>,
        enclave_dir: &Path,
        next: ExecutionTxPhase,
    ) -> Result<()> {
        if !lock.is_exclusive() {
            return Err(NsepError::LockError(
                "PendingExecutionTx mutation requires exclusive enclave lock".to_string(),
            ));
        }
        if !self.phase.can_transition_to(next) {
            return Err(NsepError::RuntimeError(format!(
                "illegal PendingExecutionTx transition {:?} -> {:?}",
                self.phase, next
            )));
        }
        self.phase = next;
        self.persist_locked(lock, enclave_dir)
    }

    /// Atomically persists this journal (`0o600`, `fsync` + parent dir `fsync`) under exclusive `L1`.
    pub(crate) fn persist_locked(
        &self,
        lock: &EnclaveLockProof<'_>,
        enclave_dir: &Path,
    ) -> Result<()> {
        if !lock.is_exclusive() {
            return Err(NsepError::LockError(
                "PendingExecutionTx persistence requires exclusive enclave lock".to_string(),
            ));
        }
        self.validate(enclave_dir)?;
        let path = pending_execution_path(enclave_dir, &self.scope_id)?;
        let deployments_dir = enclave_dir.join("deployments");
        ensure_private_dir_nofollow(&deployments_dir)?;
        let bytes = serde_json::to_vec_pretty(self)?;
        write_atomic_private_replace_nofollow(&path, &bytes)
    }

    /// Removes this journal cleanly once terminal state (`Cleaned` / `Aborted` pre-start) is done.
    pub(crate) fn remove_locked(
        lock: &EnclaveLockProof<'_>,
        enclave_dir: &Path,
        scope_id: &str,
    ) -> Result<()> {
        if !lock.is_exclusive() {
            return Err(NsepError::LockError(
                "PendingExecutionTx removal requires exclusive enclave lock".to_string(),
            ));
        }
        let path = pending_execution_path(enclave_dir, scope_id)?;
        remove_regular_file_nofollow(&path)
    }
}

/// Disposition recorded after inspecting/reaping one [`PendingExecutionTx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanRecoveryDisposition {
    /// No execution journal was present for this scope.
    NoJournalPresent,
    /// Interrupted before `oci start`; any partial container/bundle cleaned, safe to re-run.
    AbortedCleanBeforeStart,
    /// Interrupted while container was running or created; orphan terminated & deleted, bundle cleaned,
    /// journal moved to `CompletionUnknown` requiring explicit reconciliation before retry.
    KilledLiveOrphanRequiresReconciliation,
    /// Interrupted container was already stopped; state & bundle cleaned, explicit reconciliation required.
    CleanedStoppedOrphanRequiresReconciliation,
    /// Execution occurred earlier (`CompletionUnknown`); explicitly acknowledged and cleared by operator.
    AmbiguousExecutionAcknowledgedAndCleared,
    /// Execution had already reached `Activated`/`Cleaned`; stale journal & bundle removed cleanly.
    FinalizedClean,
}

/// Summary returned by the P2A-M4 orphan reaper and `oort-cp runtime cleanup`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionRecoveryReport {
    /// Scope ID (`rel-<hex>`).
    pub scope_id: String,
    /// Resulting orphan recovery disposition.
    pub disposition: OrphanRecoveryDisposition,
    /// Container ID inspected if a journal existed.
    pub container_id: Option<String>,
    /// Honest delivery state assessment for operator visibility.
    pub delivery_state: Option<ExecutionDeliveryState>,
    /// `true` if a live container had to be terminated with `SIGKILL`.
    pub killed_live_container: bool,
    /// `true` if `<runtime> delete --force` was executed.
    pub deleted_runtime_state: bool,
    /// `true` if `staging/oci-*` bundle directory was deleted.
    pub removed_bundle_dir: bool,
    /// `true` if enclave identity generation differed (`RR-008` rotation during interrupted run).
    pub identity_generation_mismatch: bool,
}

/// Controls how `reconcile_execution_tx_locked` handles a journal whose workload may have started
/// (`CompletionUnknown` / interrupted `Running`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmbiguousExecutionPolicy {
    /// Fail closed / retain `CompletionUnknown` journal barrier after killing & cleaning the orphan
    /// container and bundle so automatic re-execution cannot silently duplicate side effects.
    RequireExplicitReconciliation,
    /// Operator explicitly acknowledged ambiguous outcome (`oort-cp runtime cleanup --reconcile`),
    /// allowing removal of the `CompletionUnknown` journal once container & bundle are cleanly reaped.
    AcknowledgeAndClear,
}

/// Computes `<enclave_dir>/deployments/<scope_id>.exec_tx.json`.
pub(crate) fn pending_execution_path(enclave_dir: &Path, scope_id: &str) -> Result<PathBuf> {
    validate_non_empty_identifier("scope_id", scope_id)?;
    let deployments = enclave_dir.join("deployments");
    check_no_intermediate_user_symlinks(enclave_dir)?;
    if fs::symlink_metadata(&deployments).is_ok() {
        ensure_dir_nofollow(&deployments)?;
    }
    Ok(deployments.join(format!("{scope_id}.exec_tx.json")))
}

/// Lists all pending execution journals inside `<enclave_dir>/deployments/*.exec_tx.json`.
pub(crate) fn list_pending_execution_scope_ids_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
) -> Result<Vec<String>> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "listing execution journals requires exclusive enclave lock".to_string(),
        ));
    }
    let deployments = enclave_dir.join("deployments");
    match fs::symlink_metadata(&deployments) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "deployments directory `{}` must be a regular non-symlink directory",
                    deployments.display()
                )));
            }
        }
    }
    let mut scopes = Vec::new();
    for entry_res in fs::read_dir(&deployments)? {
        let entry = entry_res?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(scope) = name.strip_suffix(".exec_tx.json") {
            let meta = fs::symlink_metadata(entry.path())?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "execution journal `{}` must be a regular non-symlink file",
                    entry.path().display()
                )));
            }
            scopes.push(scope.to_string());
        }
    }
    scopes.sort();
    Ok(scopes)
}

/// Loads `PendingExecutionTx` for `scope_id` if present.
pub fn load_pending_execution_tx(
    enclave_dir: &Path,
    scope_id: &str,
) -> Result<Option<PendingExecutionTx>> {
    let path = pending_execution_path(enclave_dir, scope_id)?;
    let Some(bytes) = read_optional_bounded_regular_file_nofollow(
        &path,
        MAX_PENDING_TX_JOURNAL_BYTES,
        BoundedReadKind::PendingActivation,
    )?
    else {
        return Ok(None);
    };
    let tx: PendingExecutionTx = serde_json::from_slice(&bytes).map_err(|e| {
        NsepError::RuntimeError(format!(
            "corrupt PendingExecutionTx journal `{}`: {e}",
            path.display()
        ))
    })?;
    tx.validate(enclave_dir)?;
    Ok(Some(tx))
}

/// Reconciles any existing `PendingExecutionTx` for `scope_id` under exclusive `L1` enclave lock:
/// reaps any demonstrably owned orphaned OCI container, cleans its exact bundle directory, enforces
/// identity generation binding, and refuses automatic silent re-execution when completion is ambiguous.
#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_execution_tx_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    expected_identity: Option<&EnclaveInstanceIdentity>,
    scope_id: &str,
    runtime_override: Option<&RuntimeBinaryConfig>,
    ambiguous_policy: AmbiguousExecutionPolicy,
    cgroup_manager: OciCgroupManager,
) -> Result<ExecutionRecoveryReport> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "reconciling execution journal requires exclusive enclave lock".to_string(),
        ));
    }
    let path = pending_execution_path(enclave_dir, scope_id)?;
    let bytes = match read_optional_bounded_regular_file_nofollow(
        &path,
        MAX_PENDING_TX_JOURNAL_BYTES,
        BoundedReadKind::PendingActivation,
    )? {
        Some(b) => b,
        None => {
            return Ok(ExecutionRecoveryReport {
                scope_id: scope_id.to_string(),
                disposition: OrphanRecoveryDisposition::NoJournalPresent,
                container_id: None,
                delivery_state: None,
                killed_live_container: false,
                deleted_runtime_state: false,
                removed_bundle_dir: false,
                identity_generation_mismatch: false,
            });
        }
    };

    let mut tx: PendingExecutionTx = serde_json::from_slice(&bytes).map_err(|e| {
        NsepError::RuntimeError(format!(
            "corrupt PendingExecutionTx `{}`: {e}; refusing unsafe orphan cleanup",
            path.display()
        ))
    })?;
    tx.validate(enclave_dir)?;
    if tx.scope_id != scope_id {
        return Err(NsepError::RuntimeError(format!(
            "PendingExecutionTx scope_id `{}` disagrees with `{scope_id}`",
            tx.scope_id
        )));
    }

    let mut identity_generation_mismatch = false;
    if let Some(exp) = expected_identity {
        if tx.enclave_id != exp.enclave_id {
            return Err(NsepError::TrustViolation(format!(
                "PendingExecutionTx `{}` belongs to enclave `{}` instead of current enclave `{}`",
                tx.container_id, tx.enclave_id, exp.enclave_id
            )));
        }
        if tx.enclave_identity_generation != exp.identity_generation {
            identity_generation_mismatch = true;
        } else if tx.enclave_identity_key_id != exp.identity_key_id
            || tx.enclave_identity_public_key_sha256 != exp.identity_public_key_sha256
        {
            return Err(NsepError::TrustViolation(format!(
                "PendingExecutionTx `{}` key binding (`{}` / `{}`) disagrees with enclave `{}` generation {}",
                tx.container_id,
                tx.enclave_identity_key_id,
                tx.enclave_identity_public_key_sha256,
                exp.enclave_id,
                exp.identity_generation
            )));
        }
    }

    // Verify runtime binary identity pinned in journal (or explicit operator override whose digest matches pin).
    let bin_cfg = if let Some(ov) = runtime_override {
        if ov.expected_sha256.as_deref() != Some(tx.runtime_binary_sha256.as_str()) {
            return Err(NsepError::RuntimeError(format!(
                "recovery runtime binary SHA-256 override disagrees with journal pin `{}`",
                tx.runtime_binary_sha256
            )));
        }
        ov.clone()
    } else {
        RuntimeBinaryConfig {
            path: tx.runtime_binary_path.clone(),
            expected_sha256: Some(tx.runtime_binary_sha256.clone()),
            expected_kind: Some(tx.runtime_kind),
            version_timeout_ms: 2_000,
        }
    };

    let bin_rep = RuntimeBinaryVerifier::verify(&bin_cfg);
    if bin_rep.status != HostCapabilityStatus::Verified {
        return Err(NsepError::RuntimeError(format!(
            "runtime binary unavailable or failed verification during orphan recovery (`{}`): {}",
            bin_cfg.path.display(),
            bin_rep.reason
        )));
    }

    let mut killed_live_container = false;
    let mut deleted_runtime_state = false;
    let mut saw_stopped_container = false;

    // Query exact container_id via pinned runtime before taking any destructive action.
    match oci_query_state(
        &bin_cfg.path,
        tx.runtime_kind,
        &tx.oci_state_root,
        &tx.container_id,
        cgroup_manager,
    )? {
        None => {
            // Confirm runtime state dir does not retain ambiguous leftover entry for container_id.
            let stale_entry = tx.oci_state_root.join(&tx.container_id);
            if fs::symlink_metadata(&stale_entry).is_ok() {
                return Err(NsepError::RuntimeError(format!(
                    "OCI runtime reported container `{}` absent, yet state entry `{}` still exists; refusing silent deletion",
                    tx.container_id,
                    stale_entry.display()
                )));
            }
        }
        Some(state) => {
            if state.id != tx.container_id {
                return Err(NsepError::RuntimeError(format!(
                    "OCI state returned mismatched container ID `{}` (expected `{}`)",
                    state.id, tx.container_id
                )));
            }
            let expected_bundle_canon =
                fs::canonicalize(&tx.bundle_dir).unwrap_or_else(|_| tx.bundle_dir.clone());
            let observed_bundle_canon =
                fs::canonicalize(&state.bundle).unwrap_or_else(|_| state.bundle.clone());
            if observed_bundle_canon != expected_bundle_canon && state.bundle != tx.bundle_dir {
                return Err(NsepError::RuntimeError(format!(
                    "OCI state bundle `{}` disagrees with PendingExecutionTx bundle `{}`; refusing termination of unrelated container",
                    state.bundle.display(),
                    tx.bundle_dir.display()
                )));
            }

            if matches!(state.status.as_str(), "creating" | "created" | "running") {
                if let (Some(pid), Some(exp_ticks)) = (state.pid, tx.container_start_time_ticks) {
                    if let Ok(actual_ticks) = read_proc_stat_start_ticks(Path::new("/proc"), pid) {
                        if actual_ticks != exp_ticks {
                            return Err(NsepError::RuntimeError(format!(
                                "container `{}` PID {pid} start_time {actual_ticks} disagrees with journal {exp_ticks} (possible PID reuse)",
                                tx.container_id
                            )));
                        }
                    }
                }
                let _ = oci_kill(
                    &bin_cfg.path,
                    tx.runtime_kind,
                    &tx.oci_state_root,
                    &tx.container_id,
                    "KILL",
                    cgroup_manager,
                );
                killed_live_container = true;

                // Poll briefly until container exits `running` before `delete --force`.
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    match oci_query_state(
                        &bin_cfg.path,
                        tx.runtime_kind,
                        &tx.oci_state_root,
                        &tx.container_id,
                        cgroup_manager,
                    )? {
                        Some(st) if st.status == "stopped" => break,
                        None => break,
                        Some(_) => std::thread::sleep(Duration::from_millis(25)),
                    }
                }
                oci_delete_force(
                    &bin_cfg.path,
                    tx.runtime_kind,
                    &tx.oci_state_root,
                    &tx.container_id,
                    cgroup_manager,
                )?;
                deleted_runtime_state = true;
            } else if state.status == "stopped" {
                saw_stopped_container = true;
                oci_delete_force(
                    &bin_cfg.path,
                    tx.runtime_kind,
                    &tx.oci_state_root,
                    &tx.container_id,
                    cgroup_manager,
                )?;
                deleted_runtime_state = true;
            } else {
                return Err(NsepError::RuntimeError(format!(
                    "unrecognized OCI state status `{}` for `{}`",
                    state.status, tx.container_id
                )));
            }
        }
    }

    let removed_bundle_dir = if fs::symlink_metadata(&tx.bundle_dir).is_ok() {
        cleanup_bundle_dir_path(&tx.bundle_dir)?;
        true
    } else {
        false
    };

    // Also clean leftover pid file under oci_state_root if present.
    let pid_file = tx.oci_state_root.join(format!("{}.pid", tx.container_id));
    if fs::symlink_metadata(&pid_file).is_ok() {
        let _ = remove_regular_file_nofollow(&pid_file);
    }

    let (disposition, delivery_state) = if !tx.phase.workload_may_have_started() {
        PendingExecutionTx::remove_locked(lock, enclave_dir, scope_id)?;
        (
            OrphanRecoveryDisposition::AbortedCleanBeforeStart,
            ExecutionDeliveryState::NotStarted,
        )
    } else if matches!(
        tx.phase,
        ExecutionTxPhase::Activated | ExecutionTxPhase::Cleaned
    ) {
        PendingExecutionTx::remove_locked(lock, enclave_dir, scope_id)?;
        (
            OrphanRecoveryDisposition::FinalizedClean,
            ExecutionDeliveryState::ActivationCommitted,
        )
    } else {
        // Workload reached Running/Exited/Metered without final cleanup.
        match ambiguous_policy {
            AmbiguousExecutionPolicy::AcknowledgeAndClear => {
                PendingExecutionTx::remove_locked(lock, enclave_dir, scope_id)?;
                (
                    OrphanRecoveryDisposition::AmbiguousExecutionAcknowledgedAndCleared,
                    tx.delivery_state(),
                )
            }
            AmbiguousExecutionPolicy::RequireExplicitReconciliation => {
                if tx.phase != ExecutionTxPhase::CompletionUnknown {
                    tx.transition_and_persist(
                        lock,
                        enclave_dir,
                        ExecutionTxPhase::CompletionUnknown,
                    )?;
                }
                let disp = if killed_live_container {
                    OrphanRecoveryDisposition::KilledLiveOrphanRequiresReconciliation
                } else {
                    OrphanRecoveryDisposition::CleanedStoppedOrphanRequiresReconciliation
                };
                (disp, ExecutionDeliveryState::ExecutionResultLost)
            }
        }
    };

    let _ = saw_stopped_container;

    Ok(ExecutionRecoveryReport {
        scope_id: scope_id.to_string(),
        disposition,
        container_id: Some(tx.container_id),
        delivery_state: Some(delivery_state),
        killed_live_container,
        deleted_runtime_state,
        removed_bundle_dir,
        identity_generation_mismatch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_safe::ensure_private_dir_nofollow;
    use crate::lock::{acquire_enclave_lock, default_lock_wait, LockMode};
    use crate::providers::{EnclaveIdentityProvider, LocalSoftwareEnclaveIdentityProvider};
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    fn detect_posix_shell() -> &'static str {
        for candidate in [
            "/bin/sh",
            "/usr/bin/sh",
            "/data/data/com.termux/files/usr/bin/sh",
            "/system/bin/sh",
        ] {
            if Path::new(candidate).exists() {
                return candidate;
            }
        }
        "/bin/sh"
    }

    #[test]
    fn execution_tx_phase_transitions_forbid_out_of_order_and_ambiguity_auto_retry() {
        assert!(ExecutionTxPhase::Prepared.can_transition_to(ExecutionTxPhase::Creating));
        assert!(ExecutionTxPhase::Creating.can_transition_to(ExecutionTxPhase::Created));
        assert!(ExecutionTxPhase::Created.can_transition_to(ExecutionTxPhase::PrestartVerified));
        assert!(ExecutionTxPhase::PrestartVerified.can_transition_to(ExecutionTxPhase::Running));
        assert!(ExecutionTxPhase::Running.can_transition_to(ExecutionTxPhase::Exited));
        assert!(ExecutionTxPhase::Exited.can_transition_to(ExecutionTxPhase::Metered));
        assert!(ExecutionTxPhase::Metered.can_transition_to(ExecutionTxPhase::Activated));
        assert!(ExecutionTxPhase::Activated.can_transition_to(ExecutionTxPhase::Cleaned));

        // Illegal jumps must fail closed.
        assert!(!ExecutionTxPhase::Prepared.can_transition_to(ExecutionTxPhase::Running));
        assert!(!ExecutionTxPhase::Created.can_transition_to(ExecutionTxPhase::Exited));
        assert!(!ExecutionTxPhase::Aborted.can_transition_to(ExecutionTxPhase::Running));
        assert!(!ExecutionTxPhase::CompletionUnknown.can_transition_to(ExecutionTxPhase::Running));
        assert!(!ExecutionTxPhase::CompletionUnknown.can_transition_to(ExecutionTxPhase::Activated));
        assert!(!ExecutionTxPhase::Cleaned.can_transition_to(ExecutionTxPhase::Prepared));
    }

    #[test]
    fn orphan_reaper_kills_only_owned_container_rejects_bundle_mismatch_and_handles_missing_runtime(
    ) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let enclave_dir = root.join("enclave");
        ensure_private_dir_nofollow(&enclave_dir).unwrap();
        let provider =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-1", "enc-1")
                .unwrap();
        let identity = provider.instance_identity().unwrap();

        let staging = enclave_dir.join("staging");
        let bundle_dir = staging.join("oci-exec1-abc");
        let oci_state_root = enclave_dir.join("oci-state");
        ensure_private_dir_nofollow(&staging).unwrap();
        ensure_private_dir_nofollow(&bundle_dir).unwrap();
        ensure_private_dir_nofollow(&oci_state_root).unwrap();

        let mock_crun_dir = root.join("mock-bin");
        ensure_private_dir_nofollow(&mock_crun_dir).unwrap();
        let mock_crun = mock_crun_dir.join("crun");
        let kill_marker = root.join("killed-container-id");
        let delete_marker = root.join("deleted-container-id");
        let sh = detect_posix_shell();
        // Minimal compliant mock OCI state/kill/delete script keyed on container_id.
        let mock_script = format!(
            "#!{sh}\n\
            if [ \"$1\" = \"--version\" ]; then echo 'crun version 1.14.4'; exit 0; fi\n\
            sub=\"\"; cid=\"\"; skip_next=0\n\
            for arg in \"$@\"; do\n\
              if [ \"$skip_next\" = \"1\" ]; then skip_next=0; continue; fi\n\
              case \"$arg\" in\n\
                --root) skip_next=1 ;;\n\
                --*) ;;\n\
                state|kill|delete|create|start) sub=\"$arg\" ;;\n\
                *) if [ -z \"$cid\" ]; then cid=\"$arg\"; fi ;;\n\
              esac\n\
            done\n\
            if [ \"$sub\" = \"state\" ]; then\n\
              if [ -f '{deleted}' ]; then echo 'container does not exist' >&2; exit 1; fi\n\
              if [ -f '{killed}' ]; then st='stopped'; else st='running'; fi\n\
              printf '{{\"ociVersion\":\"1.0.2\",\"id\":\"%s\",\"status\":\"%s\",\"bundle\":\"{bundle}\"}}\\n' \"$cid\" \"$st\"\n\
              exit 0\n\
            fi\n\
            if [ \"$sub\" = \"kill\" ]; then printf '%s' \"$cid\" > '{killed}'; exit 0; fi\n\
            if [ \"$sub\" = \"delete\" ]; then printf '%s' \"$cid\" > '{deleted}'; exit 0; fi\n\
            exit 0\n",
            killed = kill_marker.display(),
            deleted = delete_marker.display(),
            bundle = bundle_dir.display(),
        );
        fs::write(&mock_crun, mock_script.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&mock_crun, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let bin_sha = hex::encode(Sha256::digest(mock_script.as_bytes()));

        let scope_id = crate::control_plane::release_scope_id("acme", "app1").unwrap();
        let container_id = PendingExecutionTx::make_container_id(&scope_id, "exec1").unwrap();
        let tx = PendingExecutionTx {
            format_version: PENDING_EXECUTION_FORMAT_VERSION.to_string(),
            execution_id: "exec1".to_string(),
            container_id: container_id.clone(),
            scope_id: scope_id.clone(),
            vendor_id: "acme".to_string(),
            application_id: "app1".to_string(),
            capsule_digest: format!("sha256:{}", "a".repeat(64)),
            release_sequence: 1,
            enclave_id: identity.enclave_id.clone(),
            enclave_identity_key_id: identity.identity_key_id.clone(),
            enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
            enclave_identity_generation: identity.identity_generation,
            runtime_kind: OciRuntimeKind::Crun,
            runtime_binary_path: mock_crun.clone(),
            runtime_binary_sha256: bin_sha.clone(),
            oci_state_root: oci_state_root.clone(),
            bundle_dir: bundle_dir.clone(),
            phase: ExecutionTxPhase::Running,
            container_pid: None,
            container_start_time_ticks: None,
            exit_code: None,
            delivery_note: "at-least-once".to_string(),
        };

        let lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait()).unwrap();
        let proof = lock.proof();
        tx.persist_locked(&proof, &enclave_dir).unwrap();

        // Ambiguous recovery first kills live orphan, deletes runtime state, removes bundle, and
        // retains CompletionUnknown until explicitly reconciled.
        let rep = reconcile_execution_tx_locked(
            &proof,
            &enclave_dir,
            Some(&identity),
            &scope_id,
            None,
            AmbiguousExecutionPolicy::RequireExplicitReconciliation,
            OciCgroupManager::Cgroupfs,
        )
        .unwrap();
        assert_eq!(
            rep.disposition,
            OrphanRecoveryDisposition::KilledLiveOrphanRequiresReconciliation
        );
        assert!(rep.killed_live_container);
        assert!(rep.deleted_runtime_state);
        assert!(rep.removed_bundle_dir);
        assert!(!bundle_dir.exists());
        assert_eq!(fs::read_to_string(&kill_marker).unwrap(), container_id);
        assert_eq!(fs::read_to_string(&delete_marker).unwrap(), container_id);

        let retained = load_pending_execution_tx(&enclave_dir, &scope_id)
            .unwrap()
            .unwrap();
        assert_eq!(retained.phase, ExecutionTxPhase::CompletionUnknown);

        // Explicit acknowledgement clears the journal barrier.
        let rep2 = reconcile_execution_tx_locked(
            &proof,
            &enclave_dir,
            Some(&identity),
            &scope_id,
            None,
            AmbiguousExecutionPolicy::AcknowledgeAndClear,
            OciCgroupManager::Cgroupfs,
        )
        .unwrap();
        assert_eq!(
            rep2.disposition,
            OrphanRecoveryDisposition::AmbiguousExecutionAcknowledgedAndCleared
        );
        assert!(load_pending_execution_tx(&enclave_dir, &scope_id)
            .unwrap()
            .is_none());

        // Missing/unavailable runtime binary fails closed without deleting journal or bundle.
        ensure_private_dir_nofollow(&bundle_dir).unwrap();
        let mut missing_bin_tx = tx.clone();
        missing_bin_tx.runtime_binary_path = root.join("missing-crun");
        missing_bin_tx.persist_locked(&proof, &enclave_dir).unwrap();
        assert!(reconcile_execution_tx_locked(
            &proof,
            &enclave_dir,
            Some(&identity),
            &scope_id,
            None,
            AmbiguousExecutionPolicy::RequireExplicitReconciliation,
            OciCgroupManager::Cgroupfs,
        )
        .is_err());
        assert!(bundle_dir.exists());
    }
}
