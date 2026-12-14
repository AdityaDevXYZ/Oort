//! High-level air-gapped enterprise control plane workflows (`import`, `deploy`, `update`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use dsse::Envelope;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use tempfile::TempDir;

use crate::assurance::{
    assurance_dir, export_assurance_evidence_file, persist_signed_assurance_evidence_locked,
    reconcile_pending_assurance_locked, verify_assurance_evidence_path,
    AssuranceVerifyExpectations, VerifiedAssuranceEvidence,
};
use crate::capsule::{
    ensure_regular_dir_no_symlink, unwrap_owned_unsealed_capsule, verify_capsule_with_enclave_lock,
    verify_capsule_with_limits, verify_capsule_with_policy, verify_capsule_with_policy_internal,
    verify_capsule_with_policy_under_enclave_lock, OfflineVerificationPolicy, VerifiedCapsule,
};
use crate::cbor::{sha256_hex, sha256_prefixed, to_canonical_cbor};
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, create_private_temp_dir_nofollow,
    create_staged_file_nofollow, ensure_dir_nofollow, ensure_private_dir_nofollow,
    open_dir_nofollow, open_regular_file_nofollow, path_parent_or_dot,
    publish_dir_noclobber_nofollow, read_bounded_opened_file,
    read_optional_bounded_regular_file_nofollow, remove_dir_tree_nofollow,
    remove_regular_file_nofollow, set_staged_file_permissions, stream_copy_and_verify_with_hook,
    sync_dir_nofollow, validate_new_dir_output_path_syntax, verify_private_staging_dir,
    write_atomic_noclobber_nofollow, write_atomic_replace_nofollow, BoundedReadKind,
    PrivateTempDir, WriteCorruptionHook,
};
use crate::limits::{
    checked_accumulate_payload_bytes, validate_single_payload_size, ResourceLimits,
    MAX_ACTIVE_DEPLOYMENT_BYTES, MAX_PENDING_TX_JOURNAL_BYTES,
};
use crate::lock::{
    acquire_enclave_lock, acquire_external_capsule_read_lock, default_lock_wait,
    detect_enclave_root_for_capsule, EnclaveLockGuard, EnclaveLockProof, LockMode,
};
use crate::manifest::{
    normalize_relative_path, validate_non_empty_identifier, validate_sha256_hex,
    EnterpriseApproval, SealingMode,
};
use crate::metering::{migrate_legacy_metering_if_present_locked, UsageEvent, UsageLedger};
use crate::oci_runtime::bundle::cleanup_bundle_dir_path;
use crate::oci_runtime::driver::{OciCgroupManager, OciExecutionOutcome};
use crate::oci_runtime::journal::{
    list_pending_execution_scope_ids_locked, load_pending_execution_tx,
    reconcile_execution_tx_locked, AmbiguousExecutionPolicy, ExecutionRecoveryReport,
    ExecutionTxPhase, OrphanRecoveryDisposition, PendingExecutionTx,
};
use crate::oci_runtime::probe::RuntimeBinaryConfig;
use crate::policy::{
    build_policy_evaluation_input, configure_enclave_policy_mode_locked, evaluate_policy_bundle,
    host_capability_input_from_report, install_policy_bundle_locked,
    list_installed_policies_locked, load_enforced_active_policy_locked, policy_dir,
    verify_policy_bundle_path, EnclavePolicyConfig, InstalledPolicySummary, PolicyEnforcementMode,
    PolicyEvaluationResult, PolicyHostCapabilityInput, PolicyRollbackState, PolicyTimeInput,
    VerifiedPolicyBundle,
};
use crate::providers::{
    build_deployment_challenge, validate_enclave_identity_and_challenge_with_trust_store_locked,
    validate_runtime_capabilities_for_requirements, AntiRollbackState, AntiRollbackStore,
    AttestationAssurance, AttestationProvider, DeploymentExecutionResult, DeploymentSpec,
    EnclaveIdentityAssurance, EnclaveIdentityProvider, EnclaveInstanceIdentity,
    FileAntiRollbackStore, KeyCustodyProvider, LocalSoftwareEnclaveIdentityProvider,
    RecipientKeyProvider, RuntimeSimulationKind, SimulatedAttestationProvider,
    StagedPayloadExpectation, WorkloadRuntime,
};
use crate::sealing::{stream_decrypt_sealed_payload_to_file, OwnedUnsealedCapsule};
use crate::signing::{verify_and_decode_cbor_dsse, ENTERPRISE_APPROVAL_PAYLOAD_TYPE};
use crate::supply_chain::{extract_sbom_components, SbomComponentDescriptor};
use crate::trust::{KeyRole, TrustDomain, TrustStore};
use crate::vulnerability::{
    assess_sbom_against_feed, compute_feed_freshness, import_vulnerability_feed_locked,
    list_installed_vulnerability_feeds_locked, load_active_vulnerability_feed_locked,
    verify_vulnerability_feed_path, InstalledVulnFeedSummary, VerifiedVulnerabilityFeed,
    VulnerabilityAssessment,
};

/// Policy, recipient key custody, and Phase 2-D assurance options passed to control-plane workflows.
#[derive(Clone, Default)]
pub struct ControlPlaneOptions<'a> {
    /// Fail-closed verification policy (`require_sealed`, `require_sbom`, `require_provenance`, etc.).
    pub policy: OfflineVerificationPolicy,
    /// Optional enterprise recipient decryption key provider used to authorize and decrypt
    /// confidentiality-sealed `nsep/v0.2` capsules during verification or staging.
    pub recipient_provider: Option<&'a dyn RecipientKeyProvider>,
    /// Explicit trusted epoch seconds supplied offline for expiration / feed freshness checks.
    /// Untrusted OS clocks never populate this implicitly.
    pub trusted_epoch_s: Option<u64>,
    /// Optional explicit `KeyRole::EnterpriseAssurance` signer used to record durable signed
    /// Enterprise Assurance Evidence Bundles during lifecycle evaluations.
    pub assurance_signer: Option<&'a dyn KeyCustodyProvider>,
    /// Optional evidence ID prefix used when generating durable assurance bundles.
    pub evidence_id_prefix: Option<&'a str>,
}

/// Consolidated Phase 2-D policy, vulnerability intelligence, and signed assurance outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Phase2dEvaluationReport {
    /// Enterprise policy posture on the enclave (`disabled`, `enforced`, or `strict_required`).
    pub enforcement_mode: PolicyEnforcementMode,
    /// True only when an active signed enterprise Rego policy bundle evaluated this transition.
    pub policy_evaluated: bool,
    /// Deterministic policy decision, reason codes, input digest, and obligation tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_result: Option<PolicyEvaluationResult>,
    /// Offline OSV vulnerability assessment summary over verified SBOM components.
    pub vulnerability_assessment: VulnerabilityAssessment,
    /// Optional path where signed `EnterpriseAssuranceEvidenceV1` DSSE bundle was persisted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_bundle_path: Option<PathBuf>,
    /// Optional canonical digest of persisted assurance evidence payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance_evidence_digest: Option<String>,
}

/// Format identifier for non-authoritative imported capsule inventory records.
pub const IMPORTED_CAPSULE_FORMAT_VERSION: &str = "nsep-imported-capsule/v1";

const PENDING_ACTIVATION_FORMAT_VERSION: &str = "nsep-pending-activation/v1";
const IMPORT_TMP_PREFIX: &str = ".import-tmp-";

/// Persisted deployment state for a `(vendor_id, application_id)` inside an enclave workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveDeploymentRecord {
    /// Vendor identifier.
    pub vendor_id: String,
    /// Application identifier.
    pub application_id: String,
    /// Currently active application version string.
    pub application_version: String,
    /// Currently active release sequence floor.
    pub release_sequence: u64,
    /// Active `"sha256:<hex>"` capsule digest.
    pub capsule_digest: String,
    /// Path to the imported capsule inside the enclave store.
    pub imported_capsule_dir: PathBuf,
    /// Enclave identifier authorized when activating this release.
    pub enclave_id: String,
    /// Enclave instance identity key ID bound to this activation.
    pub enclave_identity_key_id: String,
    /// Enclave instance public-key SHA-256 fingerprint (`"sha256:<64-hex>"`).
    pub enclave_identity_public_key_sha256: String,
    /// Enclave instance identity generation (`>= 1`) active at activation time.
    pub enclave_identity_generation: u64,
    /// Enclave identity assurance level active at activation time.
    pub enclave_identity_assurance: EnclaveIdentityAssurance,
}

/// Non-authoritative imported capsule inventory record stored under `<enclave_dir>/imports/`.
///
/// Tracks imported capsule artifacts for local inventory inspection only. Neither execution
/// requirements nor anti-rollback release floors derive authority from this record; cryptographic
/// verification of the capsule directory plus reconciled [`ActiveDeploymentRecord`] /
/// [`AntiRollbackStore`] state remain authoritative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedCapsuleRecord {
    /// Schema format identifier (`"nsep-imported-capsule/v1"`).
    pub format_version: String,
    /// `"sha256:<hex>"` capsule digest.
    pub capsule_digest: String,
    /// Vendor identifier from the verified manifest.
    pub vendor_id: String,
    /// Application identifier from the verified manifest.
    pub application_id: String,
    /// Application version from the verified manifest.
    pub application_version: String,
    /// Release sequence from the verified manifest.
    pub release_sequence: u64,
    /// Path to the imported capsule inside `<enclave_dir>/capsules/`.
    pub imported_capsule_dir: PathBuf,
}

/// Report returned by [`recover_imported_capsules`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportRecoveryReport {
    /// Number of abandoned temporary `.import-tmp-*` directories removed.
    pub removed_temp_dirs: usize,
    /// Number of abandoned temporary `.tmp-*` files removed.
    pub removed_temp_files: usize,
    /// Number of orphaned `stage-*` directories cleaned inside `<enclave_dir>/staging/`.
    pub removed_staging_dirs: usize,
    /// Number of missing imported inventory records backfilled from verified capsules.
    pub reconciled_records: usize,
    /// Total verified imported capsule directories confirmed intact.
    pub verified_capsules: usize,
}

/// Report returned by [`recover_active_deployment`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivationRecoveryReport {
    /// Collision-resistant release anti-rollback scope identifier.
    pub scope_id: String,
    /// `true` if a committed anti-rollback transition was rolled forward to `ActiveDeploymentRecord`.
    pub rolled_forward: bool,
    /// `true` if an uncommitted pending activation journal was aborted cleanly.
    pub aborted_uncommitted: bool,
    /// Number of stray temporary `.tmp-*` files cleaned inside `deployments/`.
    pub cleaned_temp_files: usize,
    /// Number of orphaned `stage-*` directories cleaned inside `staging/`.
    pub cleaned_staging_dirs: usize,
    /// Number of orphaned `.state-tmp-*` files cleaned inside `anti_rollback/`.
    pub cleaned_anti_rollback_temps: usize,
    /// Resulting active deployment record after reconciliation, if any.
    pub active_deployment: Option<ActiveDeploymentRecord>,
    /// Active release floor (`0` when no release has ever been activated).
    pub active_release_floor: u64,
    /// Optional OCI execution orphan recovery report when an execution journal existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution_recovery: Option<ExecutionRecoveryReport>,
}

/// Summary returned by enclave-wide runtime orphan cleanup (`oort-cp runtime cleanup`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCleanupReport {
    /// Per-scope OCI execution journal reconciliation and orphan reaping outcomes.
    pub execution_recoveries: Vec<ExecutionRecoveryReport>,
    /// Number of abandoned `stage-*` and unreferenced `oci-*` staging directories removed.
    pub cleaned_staging_dirs: usize,
    /// Number of abandoned `.state-tmp-*` files removed under `anti_rollback/`.
    pub cleaned_anti_rollback_temps: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingActivationTx {
    format_version: String,
    scope_id: String,
    vendor_id: String,
    application_id: String,
    target_record: ActiveDeploymentRecord,
    prev_release_sequence: u64,
    prev_active_digest: Option<String>,
    expected_anti_rollback_seq: u64,
    next_anti_rollback_state: AntiRollbackState,
    advance_anti_rollback: bool,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImportFaultPoint {
    BeforeCreateTempDirs,
    FailDuringCreateDirs,
    AfterCopyManifestBeforePayloads,
    FailDuringPayloadCopy,
    CrashLeavingTempDirAfterCopyPayloads,
    AfterStagePayloadsBeforeSelfVerify,
    AfterSelfVerifyBeforeSync,
    AfterSyncBeforePublish,
    FailAtPublish,
    AfterPublishBeforeInventoryWrite,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActivationFaultPoint {
    AfterOciExitBeforeMetering,
    BeforePendingTxWrite,
    AfterPendingTxBeforeAdvanceStore,
    AfterAdvanceStoreBeforeSaveActive,
    AfterSaveActiveBeforeDeletePendingTx,
}

/// Summary returned when importing a verified capsule into an enclave directory.
#[derive(Debug, Clone, Serialize)]
pub struct ImportedCapsuleSummary {
    /// Capsule directory inside `<enclave_dir>/capsules/`.
    pub enclave_capsule_dir: PathBuf,
    /// `"sha256:<hex>"` capsule digest.
    pub capsule_digest: String,
    /// Application identifier.
    pub application_id: String,
    /// Vendor identifier.
    pub vendor_id: String,
    /// Application version.
    pub application_version: String,
    /// Monotonic release sequence.
    pub release_sequence: u64,
    /// Number of newly authenticated enterprise approvals merged during idempotent re-import (`RR-009`).
    pub merged_approvals_count: usize,
    /// Optional Phase 2-D policy, OSV vulnerability, and signed assurance outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase2d: Option<Phase2dEvaluationReport>,
}

/// Summary returned after workload deployment, metering, and activation.
#[derive(Debug, Clone, Serialize)]
pub struct DeploymentSummary {
    /// Active deployment metadata persisted in enclave state.
    pub deployment: ActiveDeploymentRecord,
    /// Workload execution output from [`WorkloadRuntime`].
    pub execution: DeploymentExecutionResult,
    /// Synthetic usage event appended to [`UsageLedger`].
    pub usage_event: UsageEvent,
    /// Optional Phase 2-A OCI live verification, output truncation, and event metadata.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oci_outcome: Option<OciExecutionOutcome>,
    /// Optional Phase 2-D policy, OSV vulnerability, and signed assurance outcome.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase2d: Option<Phase2dEvaluationReport>,
}

/// Handle owning a private enclave-managed staging directory created for a single deployment.
///
/// Dropping this handle removes the private staging directory cleanly without affecting
/// unrelated directories.
#[derive(Debug)]
pub struct StagedWorkload {
    dir: PrivateTempDir,
    capsule_digest: String,
    expected_payloads: BTreeMap<String, StagedPayloadExpectation>,
}

impl StagedWorkload {
    /// Path to the private staging directory.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `"sha256:<hex>"` capsule digest bound to this staging result.
    pub fn capsule_digest(&self) -> &str {
        &self.capsule_digest
    }

    /// Authenticated payload expectations staged inside [`Self::path`].
    pub fn expected_payloads(&self) -> &BTreeMap<String, StagedPayloadExpectation> {
        &self.expected_payloads
    }
}

/// Parses and validates a `"sha256:<64-lowercase-hex>"` capsule digest, returning
/// `(hex_digest, canonical_prefixed_digest)`.
///
/// Rejects filesystem paths so callers cannot treat an arbitrary transfer path as a capsule ID.
pub fn parse_capsule_digest(raw: &str) -> Result<(String, String)> {
    let hex_part = raw.strip_prefix("sha256:").ok_or_else(|| {
        NsepError::InvalidManifest(format!(
            "invalid capsule digest `{raw}`: expected `sha256:<64-hex>` imported capsule digest, not a filesystem path"
        ))
    })?;
    validate_sha256_hex(hex_part)?;
    Ok((hex_part.to_string(), raw.to_string()))
}

/// Verifies `source_capsule_dir` offline against `trust_store` and atomically imports it into
/// `<enclave_dir>/capsules/<digest>/` plus `<enclave_dir>/imports/<digest>.json`.
///
/// Importing verifies against any already-activated release floor (rejecting rollbacks or
/// equivocating capsules claiming an already-activated release sequence), **without advancing**
/// the active release floor. Only successful activation inside [`deploy_capsule`] advances the
/// active release floor.
pub fn import_capsule(
    source_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    anti_rollback: &dyn AntiRollbackStore,
) -> Result<ImportedCapsuleSummary> {
    import_capsule_internal(
        source_capsule_dir,
        enclave_dir,
        trust_store,
        anti_rollback,
        &ResourceLimits::default(),
        #[cfg(test)]
        None,
        None,
    )
}

pub(crate) fn import_capsule_internal(
    source_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    anti_rollback: &dyn AntiRollbackStore,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<ImportFaultPoint>,
    write_hook: Option<WriteCorruptionHook<'_>>,
) -> Result<ImportedCapsuleSummary> {
    limits.validate()?;
    let verified = verify_capsule_with_limits(source_capsule_dir, trust_store, false, limits)?;

    match fs::symlink_metadata(enclave_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "enclave_dir `{}` must be a regular directory (not a symlink)",
                    enclave_dir.display()
                )));
            }
            ensure_dir_nofollow(enclave_dir)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let clean = validate_new_dir_output_path_syntax(enclave_dir)?;
            check_no_intermediate_user_symlinks(path_parent_or_dot(&clean))?;
            ensure_private_dir_nofollow(&clean)?;
        }
        Err(e) => return Err(NsepError::Io(e)),
    }

    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    import_capsule_locked(
        &lock.proof(),
        source_capsule_dir,
        enclave_dir,
        trust_store,
        anti_rollback,
        &verified,
        limits,
        #[cfg(test)]
        fault,
        write_hook,
    )
}

/// Pre-verifies `source_capsule_dir`, prepares `enclave_dir` safely, and atomically imports the
/// capsule under the exclusive enclave lock alongside the local [`FileAntiRollbackStore`].
pub fn import_capsule_to_local_enclave(
    source_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
) -> Result<ImportedCapsuleSummary> {
    let limits = ResourceLimits::default();
    let verified = verify_capsule_with_limits(source_capsule_dir, trust_store, false, &limits)?;

    match fs::symlink_metadata(enclave_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "enclave_dir `{}` must be a regular directory (not a symlink)",
                    enclave_dir.display()
                )));
            }
            ensure_dir_nofollow(enclave_dir)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let clean = validate_new_dir_output_path_syntax(enclave_dir)?;
            check_no_intermediate_user_symlinks(path_parent_or_dot(&clean))?;
            ensure_private_dir_nofollow(&clean)?;
        }
        Err(e) => return Err(NsepError::Io(e)),
    }

    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback"))?;
    import_capsule_locked(
        &lock.proof(),
        source_capsule_dir,
        enclave_dir,
        trust_store,
        &anti_rb,
        &verified,
        &limits,
        #[cfg(test)]
        None,
        None,
    )
}

/// Variant of [`import_capsule_to_local_enclave`] holding Level-0 shared lock on `trust_store_path`
/// across verification, identity validation, and atomic enclave import.
pub fn import_capsule_to_local_enclave_at_trust_store_path(
    source_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
) -> Result<ImportedCapsuleSummary> {
    import_capsule_to_local_enclave_with_options_at_trust_store_path(
        source_capsule_dir,
        enclave_dir,
        trust_store_path,
        &ControlPlaneOptions::default(),
    )
}

/// Enforces explicit Phase 2-B/2-C [`ControlPlaneOptions`] while importing a capsule into a local
/// enclave directory under Level-0 `TrustStore` lock and exclusive enclave lock.
pub fn import_capsule_to_local_enclave_with_options_at_trust_store_path(
    source_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    options: &ControlPlaneOptions<'_>,
) -> Result<ImportedCapsuleSummary> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    let limits = ResourceLimits::default();
    let verified = verify_capsule_with_policy(
        source_capsule_dir,
        locked_ts.store(),
        None,
        options.recipient_provider,
        &options.policy,
        &limits,
    )?;

    match fs::symlink_metadata(enclave_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "enclave_dir `{}` must be a regular directory (not a symlink)",
                    enclave_dir.display()
                )));
            }
            ensure_dir_nofollow(enclave_dir)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let clean = validate_new_dir_output_path_syntax(enclave_dir)?;
            check_no_intermediate_user_symlinks(path_parent_or_dot(&clean))?;
            ensure_private_dir_nofollow(&clean)?;
        }
        Err(e) => return Err(NsepError::Io(e)),
    }

    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback"))?;
    import_capsule_locked_with_options(
        &lock.proof(),
        source_capsule_dir,
        enclave_dir,
        locked_ts.store(),
        &anti_rb,
        &verified,
        options,
        "import",
        &limits,
        #[cfg(test)]
        None,
        None,
    )
}

fn load_enclave_identity_if_initialized_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    trust_store: Option<&TrustStore>,
) -> Result<Option<EnclaveInstanceIdentity>> {
    let id_dir = LocalSoftwareEnclaveIdentityProvider::identity_dir(enclave_dir);
    match fs::symlink_metadata(&id_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key_path = LocalSoftwareEnclaveIdentityProvider::key_file_path(enclave_dir);
            let pub_path = LocalSoftwareEnclaveIdentityProvider::public_identity_path(enclave_dir);
            let pending_path =
                LocalSoftwareEnclaveIdentityProvider::pending_rotation_path(enclave_dir);
            if key_path.exists() || pub_path.exists() || pending_path.exists() {
                return Err(NsepError::TrustViolation(format!(
                    "incomplete or corrupted enclave identity layout at `{}`",
                    enclave_dir.display()
                )));
            }
            Ok(None)
        }
        Err(e) => Err(NsepError::Io(e)),
        Ok(_) => {
            let (provider, _) =
                LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_optional_trust_store_locked(
                    lock,
                    enclave_dir,
                    trust_store,
                )?;
            Ok(Some(provider.instance_identity()?))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn import_capsule_locked(
    lock: &EnclaveLockProof<'_>,
    source_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    anti_rollback: &dyn AntiRollbackStore,
    verified: &VerifiedCapsule,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<ImportFaultPoint>,
    write_hook: Option<WriteCorruptionHook<'_>>,
) -> Result<ImportedCapsuleSummary> {
    import_capsule_locked_with_options(
        lock,
        source_capsule_dir,
        enclave_dir,
        trust_store,
        anti_rollback,
        verified,
        &ControlPlaneOptions::default(),
        "import",
        limits,
        #[cfg(test)]
        fault,
        write_hook,
    )
}

#[allow(clippy::too_many_arguments)]
fn import_capsule_locked_with_options(
    lock: &EnclaveLockProof<'_>,
    source_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    anti_rollback: &dyn AntiRollbackStore,
    verified: &VerifiedCapsule,
    options: &ControlPlaneOptions<'_>,
    stage_label: &str,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<ImportFaultPoint>,
    write_hook: Option<WriteCorruptionHook<'_>>,
) -> Result<ImportedCapsuleSummary> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: import_capsule_locked requires exclusive enclave lock".to_string(),
        ));
    }
    let expected_identity =
        load_enclave_identity_if_initialized_locked(lock, enclave_dir, Some(trust_store))?;
    enforce_active_release_floor_locked(
        lock,
        enclave_dir,
        verified,
        expected_identity.as_ref(),
        anti_rollback,
    )?;

    let phase2d = evaluate_enclave_policy_and_record_assurance_locked(
        lock,
        enclave_dir,
        trust_store,
        expected_identity.as_ref(),
        stage_label,
        "none",
        verified,
        source_capsule_dir,
        PolicyHostCapabilityInput::not_evaluated(),
        options,
        None,
        limits,
        true,
    )?;

    let enclave_capsule_dir = imported_capsule_path(enclave_dir, &verified.manifest_sha256)?;
    let merged_approvals_count = copy_verified_capsule_internal(
        source_capsule_dir,
        &enclave_capsule_dir,
        verified,
        trust_store,
        expected_identity.as_ref(),
        limits,
        #[cfg(test)]
        fault,
        write_hook,
    )?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(ImportFaultPoint::AfterPublishBeforeInventoryWrite)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after capsule publication before inventory write",
        )));
    }

    let inv_record = ImportedCapsuleRecord {
        format_version: IMPORTED_CAPSULE_FORMAT_VERSION.to_string(),
        capsule_digest: verified.capsule_digest.clone(),
        vendor_id: verified.manifest.vendor_id.clone(),
        application_id: verified.manifest.application_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        release_sequence: verified.manifest.release_sequence,
        imported_capsule_dir: enclave_capsule_dir.clone(),
    };
    save_imported_capsule_record(enclave_dir, &verified.manifest_sha256, &inv_record)?;

    Ok(ImportedCapsuleSummary {
        enclave_capsule_dir,
        capsule_digest: verified.capsule_digest.clone(),
        application_id: verified.manifest.application_id.clone(),
        vendor_id: verified.manifest.vendor_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        release_sequence: verified.manifest.release_sequence,
        merged_approvals_count,
        phase2d,
    })
}

/// Resolves an already-imported, enclave-bound enterprise-approved capsule by `capsule_digest`
/// from `<enclave_dir>/capsules/`, verifies local enclave instance identity, dual-authority
/// approval + attestation, stages verified payloads into a private staging directory, executes
/// `runtime`, records synthetic metering, and crash-consistently commits both
/// [`ActiveDeploymentRecord`] and the active release floor.
///
/// Never executes directly from an unimported transfer directory and never accepts approvals
/// bound to foreign enclaves, legacy unbound schemas, or stale identity generations.
#[allow(clippy::too_many_arguments)]
pub fn deploy_capsule(
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    attestation_provider: &dyn AttestationProvider,
    anti_rollback: &dyn AntiRollbackStore,
    runtime: &dyn WorkloadRuntime,
) -> Result<DeploymentSummary> {
    deploy_capsule_internal(
        capsule_digest,
        enclave_dir,
        trust_store,
        identity_provider,
        attestation_provider,
        anti_rollback,
        runtime,
        &ResourceLimits::default(),
        #[cfg(test)]
        None,
    )
}

/// Resolves and deploys `capsule_digest` inside an initialized local software enclave workspace
/// (`enclave_dir`) under one continuous exclusive enclave advisory lock, preventing races with
/// identity rotation, concurrent imports, deployments, updates, or recovery.
pub fn deploy_for_local_enclave(
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    expected_enclave_id: Option<&str>,
    runtime: &dyn WorkloadRuntime,
) -> Result<DeploymentSummary> {
    deploy_for_local_enclave_with_options(
        capsule_digest,
        enclave_dir,
        trust_store,
        expected_enclave_id,
        runtime,
        &ControlPlaneOptions::default(),
    )
}

/// Option-aware [`deploy_for_local_enclave`] supporting Phase 2-B recipient key unwrapping and
/// Phase 2-C supply-chain enforcement policy under continuous exclusive enclave lock.
pub fn deploy_for_local_enclave_with_options(
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    expected_enclave_id: Option<&str>,
    runtime: &dyn WorkloadRuntime,
    options: &ControlPlaneOptions<'_>,
) -> Result<DeploymentSummary> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let _ = parse_capsule_digest(capsule_digest)?;
    if let Some(cli_id) = expected_enclave_id {
        validate_non_empty_identifier("enclave_id", cli_id)?;
    }
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TrustViolation(format!(
                "enclave directory `{}` does not exist; initialize enclave identity first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    let _ = open_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let identity_provider =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store_locked(
            &lock.proof(),
            enclave_dir,
            trust_store,
        )?;
    let identity = identity_provider.instance_identity()?;
    if let Some(cli_enclave_id) = expected_enclave_id {
        if cli_enclave_id != identity.enclave_id {
            return Err(NsepError::TrustViolation(format!(
                "CLI --enclave-id `{cli_enclave_id}` cannot override persisted enclave identity `{}`",
                identity.enclave_id
            )));
        }
    }
    let attestation = SimulatedAttestationProvider::for_enclave(&identity)?;
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback"))?;
    deploy_capsule_locked_with_options(
        &lock,
        capsule_digest,
        enclave_dir,
        trust_store,
        &identity_provider,
        &attestation,
        &anti_rb,
        runtime,
        &limits,
        options,
        #[cfg(test)]
        None,
    )
}

/// Variant of [`deploy_for_local_enclave`] continuously holding Level-0 shared lock on
/// `trust_store_path` across identity recovery, capsule verification, execution, and commit.
pub fn deploy_for_local_enclave_at_trust_store_path(
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    runtime: &dyn WorkloadRuntime,
) -> Result<DeploymentSummary> {
    deploy_for_local_enclave_with_options_at_trust_store_path(
        capsule_digest,
        enclave_dir,
        trust_store_path,
        expected_enclave_id,
        runtime,
        &ControlPlaneOptions::default(),
    )
}

/// Option-aware variant of [`deploy_for_local_enclave_at_trust_store_path`] continuously holding
/// Level-0 `TrustStore` read lock and exclusive enclave lock across policy, unwrap, and execution.
pub fn deploy_for_local_enclave_with_options_at_trust_store_path(
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    runtime: &dyn WorkloadRuntime,
    options: &ControlPlaneOptions<'_>,
) -> Result<DeploymentSummary> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    deploy_for_local_enclave_with_options(
        capsule_digest,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
        runtime,
        options,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn deploy_capsule_internal(
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    attestation_provider: &dyn AttestationProvider,
    anti_rollback: &dyn AntiRollbackStore,
    runtime: &dyn WorkloadRuntime,
    limits: &ResourceLimits,
    #[cfg(test)] activation_fault: Option<ActivationFaultPoint>,
) -> Result<DeploymentSummary> {
    limits.validate()?;
    let _ = parse_capsule_digest(capsule_digest)?;
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::IntegrityFailure(format!(
                "enclave directory `{}` does not exist; import a capsule first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    deploy_capsule_locked(
        &lock,
        capsule_digest,
        enclave_dir,
        trust_store,
        identity_provider,
        attestation_provider,
        anti_rollback,
        runtime,
        limits,
        #[cfg(test)]
        activation_fault,
    )
}

#[allow(clippy::too_many_arguments)]
fn deploy_capsule_locked(
    lock: &EnclaveLockGuard,
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    attestation_provider: &dyn AttestationProvider,
    anti_rollback: &dyn AntiRollbackStore,
    runtime: &dyn WorkloadRuntime,
    limits: &ResourceLimits,
    #[cfg(test)] activation_fault: Option<ActivationFaultPoint>,
) -> Result<DeploymentSummary> {
    deploy_capsule_locked_with_options(
        lock,
        capsule_digest,
        enclave_dir,
        trust_store,
        identity_provider,
        attestation_provider,
        anti_rollback,
        runtime,
        limits,
        &ControlPlaneOptions::default(),
        #[cfg(test)]
        activation_fault,
    )
}

#[allow(clippy::too_many_arguments)]
fn deploy_capsule_locked_with_options(
    lock: &EnclaveLockGuard,
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    attestation_provider: &dyn AttestationProvider,
    anti_rollback: &dyn AntiRollbackStore,
    runtime: &dyn WorkloadRuntime,
    limits: &ResourceLimits,
    options: &ControlPlaneOptions<'_>,
    #[cfg(test)] activation_fault: Option<ActivationFaultPoint>,
) -> Result<DeploymentSummary> {
    deploy_capsule_locked_with_options_for_stage(
        lock,
        capsule_digest,
        enclave_dir,
        trust_store,
        identity_provider,
        attestation_provider,
        anti_rollback,
        runtime,
        limits,
        options,
        "deploy",
        #[cfg(test)]
        activation_fault,
    )
}

#[allow(clippy::too_many_arguments)]
fn deploy_capsule_locked_with_options_for_stage(
    lock: &EnclaveLockGuard,
    capsule_digest: &str,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    attestation_provider: &dyn AttestationProvider,
    anti_rollback: &dyn AntiRollbackStore,
    runtime: &dyn WorkloadRuntime,
    limits: &ResourceLimits,
    options: &ControlPlaneOptions<'_>,
    stage_label: &str,
    #[cfg(test)] activation_fault: Option<ActivationFaultPoint>,
) -> Result<DeploymentSummary> {
    let lock_proof = lock.proof();
    if !lock_proof.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: deploy_capsule_locked requires exclusive enclave lock".to_string(),
        ));
    }
    limits.validate()?;
    let local_identity = validate_enclave_identity_and_challenge_with_trust_store_locked(
        Some(lock_proof),
        identity_provider,
        Some(enclave_dir),
        Some(trust_store),
        None,
    )?;
    let (expected_sha256, expected_digest) = parse_capsule_digest(capsule_digest)?;
    let enclave_capsule_dir = resolve_enclave_capsule_dir(enclave_dir, &expected_sha256)?;

    // Enforce deployment policy; approval is mandatory regardless of caller options, and DEK unwrap
    // is deferred strictly until after floor, capability, and attestation checks succeed.
    let mut deploy_policy = options.policy.clone();
    deploy_policy.require_approval = true;
    deploy_policy.require_recipient_unwrap = false;

    let verified = verify_capsule_with_policy_under_enclave_lock(
        &lock_proof,
        &enclave_capsule_dir,
        trust_store,
        Some(&local_identity),
        None,
        &deploy_policy,
        limits,
    )?;
    if verified.manifest_sha256 != expected_sha256 || verified.capsule_digest != expected_digest {
        return Err(NsepError::IntegrityFailure(format!(
            "stored capsule at `{}` has digest `{}` instead of requested `{expected_digest}`",
            enclave_capsule_dir.display(),
            verified.capsule_digest
        )));
    }
    if verified.verified_approvals.is_empty() {
        return Err(NsepError::ApprovalRequired(format!(
            "imported capsule `{expected_digest}` lacks a valid enterprise approval bound to enclave `{}`",
            local_identity.enclave_id
        )));
    }
    for (approval, _) in &verified.verified_approvals {
        if approval.capsule_digest != expected_digest
            || approval.release_sequence != verified.manifest.release_sequence
        {
            return Err(NsepError::ApprovalRequired(format!(
                "enterprise approval `{}` does not match capsule `{expected_digest}`",
                approval.capsule_digest
            )));
        }
        approval.validate_for_enclave(
            &verified.manifest,
            &verified.manifest_sha256,
            &local_identity,
        )?;
    }

    // Reconcile any interrupted PendingExecutionTx before proceeding with floor/runtime admission.
    let scope_id = release_scope_id(
        &verified.manifest.vendor_id,
        &verified.manifest.application_id,
    )?;
    let exec_recovery = reconcile_execution_tx_locked(
        &lock_proof,
        enclave_dir,
        Some(&local_identity),
        &scope_id,
        runtime
            .as_oci_adapter()
            .map(|oci| &oci.engine_config().runtime_binary),
        AmbiguousExecutionPolicy::RequireExplicitReconciliation,
        runtime
            .as_oci_adapter()
            .map_or(OciCgroupManager::Auto, |oci| {
                oci.engine_config().cgroup_manager
            }),
    )?;
    if matches!(
        exec_recovery.disposition,
        OrphanRecoveryDisposition::KilledLiveOrphanRequiresReconciliation
            | OrphanRecoveryDisposition::CleanedStoppedOrphanRequiresReconciliation
    ) || exec_recovery.identity_generation_mismatch
    {
        return Err(NsepError::RuntimeError(format!(
            "previous execution for `{}/{}` was interrupted with ambiguous state ({:?}; gen_mismatch={}); orphan reaped — run `oort-cp runtime cleanup --reconcile` before redeploying",
            verified.manifest.vendor_id,
            verified.manifest.application_id,
            exec_recovery.disposition,
            exec_recovery.identity_generation_mismatch
        )));
    }

    enforce_active_release_floor_locked(
        &lock_proof,
        enclave_dir,
        &verified,
        Some(&local_identity),
        anti_rollback,
    )?;

    let reqs = &verified.manifest.execution_requirements;
    let runtime_caps = runtime.capabilities();
    if runtime.is_simulated() != (runtime_caps.simulation == RuntimeSimulationKind::Simulated) {
        return Err(NsepError::RuntimeError(format!(
            "runtime `{}` reports contradictory simulation classification",
            runtime_caps.runtime_id
        )));
    }
    if let Some(expected_enclave) = &runtime_caps.expected_enclave_id {
        if expected_enclave != &local_identity.enclave_id {
            return Err(NsepError::AttestationFailed(format!(
                "runtime expected_enclave_id `{expected_enclave}` does not match local enclave identity `{}`",
                local_identity.enclave_id
            )));
        }
    }

    let provider_assurance = attestation_provider.assurance_level();
    if attestation_provider.is_simulated()
        != (provider_assurance == AttestationAssurance::Simulated)
    {
        return Err(NsepError::AttestationFailed(
            "attestation provider reports contradictory simulation classification".to_string(),
        ));
    }

    let effective_assurance = if !reqs.requires_attestation
        && runtime_caps.simulation == RuntimeSimulationKind::NonSimulated
        && provider_assurance == AttestationAssurance::Simulated
    {
        None
    } else {
        Some(provider_assurance)
    };

    validate_runtime_capabilities_for_requirements(reqs, &runtime_caps, effective_assurance)?;
    if let Some(oci) = runtime.as_oci_adapter() {
        oci.ensure_admission_ready()?;
    }

    let challenge = build_deployment_challenge(&verified.capsule_digest, &runtime_caps.runtime_id)?;
    let _ = validate_enclave_identity_and_challenge_with_trust_store_locked(
        Some(lock_proof),
        identity_provider,
        Some(enclave_dir),
        Some(trust_store),
        Some(&challenge),
    )?;
    let attestation = if effective_assurance.is_some() {
        let evidence = attestation_provider.attest(&challenge)?;
        attestation_provider.verify_attestation(&evidence, &challenge)?;
        if evidence.assurance != provider_assurance
            || evidence.simulated != (evidence.assurance == AttestationAssurance::Simulated)
        {
            return Err(NsepError::AttestationFailed(
                "attestation evidence assurance disagrees with provider classification".to_string(),
            ));
        }
        let expected_challenge_hex = hex::encode(&challenge);
        if evidence.challenge_hex != expected_challenge_hex {
            return Err(NsepError::AttestationFailed(
                "attestation evidence challenge mismatch against deployment challenge".to_string(),
            ));
        }
        if evidence.enclave_id != local_identity.enclave_id {
            return Err(NsepError::AttestationFailed(format!(
                "attestation enclave_id `{}` does not match local enclave identity `{}`",
                evidence.enclave_id, local_identity.enclave_id
            )));
        }
        if let Some(expected_enclave) = &runtime_caps.expected_enclave_id {
            if &evidence.enclave_id != expected_enclave {
                return Err(NsepError::AttestationFailed(format!(
                    "attestation enclave_id `{}` does not match expected runtime enclave `{expected_enclave}`",
                    evidence.enclave_id
                )));
            }
        }
        validate_runtime_capabilities_for_requirements(
            reqs,
            &runtime_caps,
            Some(evidence.assurance),
        )?;
        Some(evidence)
    } else {
        None
    };

    let (runtime_mode_label, host_caps_input) = if let Some(oci) = runtime.as_oci_adapter() {
        ("oci", host_capability_input_from_report(oci.host_report()))
    } else {
        ("simulated", PolicyHostCapabilityInput::not_evaluated())
    };
    let phase2d = evaluate_enclave_policy_and_record_assurance_locked(
        &lock_proof,
        enclave_dir,
        trust_store,
        Some(&local_identity),
        stage_label,
        runtime_mode_label,
        &verified,
        &enclave_capsule_dir,
        host_caps_input,
        options,
        None,
        limits,
        true,
    )?;

    // Only AFTER layout, vendor signature, ciphertext digests, supply-chain checks, enclave
    // approval, anti-rollback floor, execution requirements, attestation, and enterprise Rego
    // policy succeed may we unwrap the capsule DEK for staging/execution.
    let unsealed = if verified.is_sealed() {
        let provider = options.recipient_provider.ok_or_else(|| {
            NsepError::SealingError(
                "deploying a confidentiality-sealed nsep/v0.2 capsule requires an authorized enterprise RecipientKeyProvider"
                    .to_string(),
            )
        })?;
        if provider.entity_id() != local_identity.enterprise_id {
            return Err(NsepError::TrustViolation(format!(
                "recipient key enterprise `{}` does not match enclave enterprise `{}`",
                provider.entity_id(),
                local_identity.enterprise_id
            )));
        }
        Some(unwrap_owned_unsealed_capsule(
            &verified,
            trust_store,
            provider,
            limits,
        )?)
    } else if options.policy.require_recipient_unwrap {
        return Err(NsepError::SealingError(
            "policy requires recipient unwrap on an unsealed capsule".to_string(),
        ));
    } else {
        None
    };

    let (execution, oci_outcome, record, usage_event) = if let Some(oci) = runtime.as_oci_adapter()
    {
        let exec_res = oci.execute_capsule_locked(
            &lock_proof,
            enclave_dir,
            &enclave_capsule_dir,
            &verified,
            &local_identity,
            &scope_id,
            effective_assurance,
            limits,
            unsealed.as_ref(),
        );
        drop(unsealed);
        let (execution, outcome, mut exec_tx) = exec_res?;

        #[cfg(test)]
        if matches!(
            activation_fault,
            Some(ActivationFaultPoint::AfterOciExitBeforeMetering)
        ) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault after OCI container exit before metering event",
            )));
        }

        migrate_legacy_metering_if_present_locked(&lock_proof, enclave_dir, anti_rollback)?;
        let ledger = UsageLedger::open_scoped_locked(
            &lock_proof,
            enclave_dir,
            &verified.manifest.vendor_id,
            &verified.manifest.application_id,
        )?;
        let usage_event = ledger.record_event_under_enclave_lock(
            lock,
            anti_rollback,
            &verified.capsule_digest,
            &verified.manifest.application_id,
            &verified.manifest.vendor_id,
            "runs",
            execution.synthetic_usage_units.max(1),
        )?;
        exec_tx.transition_and_persist(&lock_proof, enclave_dir, ExecutionTxPhase::Metered)?;

        let record = commit_activation_internal_locked(
            &lock_proof,
            enclave_dir,
            anti_rollback,
            &verified,
            &enclave_capsule_dir,
            &local_identity,
            #[cfg(test)]
            activation_fault,
        )?;
        exec_tx.transition_and_persist(&lock_proof, enclave_dir, ExecutionTxPhase::Activated)?;
        let _ = cleanup_bundle_dir_path(&exec_tx.bundle_dir);
        PendingExecutionTx::remove_locked(&lock_proof, enclave_dir, &scope_id)?;
        (execution, Some(outcome), record, usage_event)
    } else {
        let staged_res = stage_verified_payloads_with_hook_and_unsealed(
            &lock_proof,
            &enclave_capsule_dir,
            enclave_dir,
            &verified,
            None,
            unsealed.as_ref(),
        );
        drop(unsealed);
        let staged = staged_res?;

        let spec = DeploymentSpec {
            application_id: verified.manifest.application_id.clone(),
            vendor_id: verified.manifest.vendor_id.clone(),
            application_version: verified.manifest.application_version.clone(),
            capsule_digest: verified.capsule_digest.clone(),
            staged_capsule_digest: staged.capsule_digest().to_string(),
            staging_dir: staged.path().to_path_buf(),
            expected_payloads: staged.expected_payloads().clone(),
            execution_requirements: reqs.clone(),
            authenticated_manifest_cbor: verified.manifest_bytes.clone(),
            deployment_challenge: challenge,
            attestation,
        };
        let execution = runtime.deploy_and_run(&spec)?;
        if execution.exit_code != 0 {
            return Err(NsepError::RuntimeError(format!(
                "workload runtime exited with non-zero status {}; activation aborted",
                execution.exit_code
            )));
        }

        migrate_legacy_metering_if_present_locked(&lock_proof, enclave_dir, anti_rollback)?;
        let ledger = UsageLedger::open_scoped_locked(
            &lock_proof,
            enclave_dir,
            &verified.manifest.vendor_id,
            &verified.manifest.application_id,
        )?;
        let usage_event = ledger.record_event_under_enclave_lock(
            lock,
            anti_rollback,
            &verified.capsule_digest,
            &verified.manifest.application_id,
            &verified.manifest.vendor_id,
            "synthetic_demo_runs",
            execution.synthetic_usage_units.max(1),
        )?;

        let record = commit_activation_internal_locked(
            &lock_proof,
            enclave_dir,
            anti_rollback,
            &verified,
            &enclave_capsule_dir,
            &local_identity,
            #[cfg(test)]
            activation_fault,
        )?;
        (execution, None, record, usage_event)
    };

    Ok(DeploymentSummary {
        deployment: record,
        execution,
        usage_event,
        oci_outcome,
        phase2d,
    })
}

/// Processes a disconnected software update against an active deployment inside an initialized
/// local software enclave workspace under one continuous exclusive enclave lock.
pub fn update_for_local_enclave(
    update_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    expected_enclave_id: Option<&str>,
    runtime: &dyn WorkloadRuntime,
) -> Result<DeploymentSummary> {
    update_for_local_enclave_with_options(
        update_capsule_dir,
        enclave_dir,
        trust_store,
        expected_enclave_id,
        runtime,
        &ControlPlaneOptions::default(),
    )
}

/// Option-aware variant of [`update_for_local_enclave`] enforcing Phase 2-B/2-C policies and
/// enterprise recipient key unwrapping continuously under exclusive enclave lock.
pub fn update_for_local_enclave_with_options(
    update_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    expected_enclave_id: Option<&str>,
    runtime: &dyn WorkloadRuntime,
    options: &ControlPlaneOptions<'_>,
) -> Result<DeploymentSummary> {
    if let Some(cli_id) = expected_enclave_id {
        validate_non_empty_identifier("enclave_id", cli_id)?;
    }
    ensure_regular_dir_no_symlink(update_capsule_dir)?;
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TrustViolation(format!(
                "enclave directory `{}` does not exist; initialize enclave identity first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    let _ = open_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let identity_provider =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store_locked(
            &lock.proof(),
            enclave_dir,
            trust_store,
        )?;
    let identity = identity_provider.instance_identity()?;
    if let Some(cli_enclave_id) = expected_enclave_id {
        if cli_enclave_id != identity.enclave_id {
            return Err(NsepError::TrustViolation(format!(
                "CLI --enclave-id `{cli_enclave_id}` cannot override persisted enclave identity `{}`",
                identity.enclave_id
            )));
        }
    }
    let attestation = SimulatedAttestationProvider::for_enclave(&identity)?;
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback"))?;
    update_capsule_locked_with_options(
        &lock,
        update_capsule_dir,
        enclave_dir,
        trust_store,
        &identity_provider,
        &attestation,
        &anti_rb,
        runtime,
        options,
    )
}

/// Variant of [`update_for_local_enclave`] continuously holding Level-0 shared lock on
/// `trust_store_path` across identity recovery, verification, import, execution, and commit.
pub fn update_for_local_enclave_at_trust_store_path(
    update_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    runtime: &dyn WorkloadRuntime,
) -> Result<DeploymentSummary> {
    update_for_local_enclave_with_options_at_trust_store_path(
        update_capsule_dir,
        enclave_dir,
        trust_store_path,
        expected_enclave_id,
        runtime,
        &ControlPlaneOptions::default(),
    )
}

/// Option-aware [`update_for_local_enclave_at_trust_store_path`] continuously holding Level-0
/// `TrustStore` lock and exclusive enclave lock across policy checks, sealing unwrap, and commit.
pub fn update_for_local_enclave_with_options_at_trust_store_path(
    update_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    runtime: &dyn WorkloadRuntime,
    options: &ControlPlaneOptions<'_>,
) -> Result<DeploymentSummary> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    update_for_local_enclave_with_options(
        update_capsule_dir,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
        runtime,
        options,
    )
}

/// Processes a disconnected software update against an active deployment under an exclusive
/// enclave lock spanning check, import, execution, and activation commit.
#[allow(clippy::too_many_arguments)]
pub fn update_capsule(
    update_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    attestation_provider: &dyn AttestationProvider,
    anti_rollback: &dyn AntiRollbackStore,
    runtime: &dyn WorkloadRuntime,
) -> Result<DeploymentSummary> {
    ensure_regular_dir_no_symlink(update_capsule_dir)?;
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TrustViolation(format!(
                "enclave directory `{}` does not exist; initialize enclave identity first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    update_capsule_locked(
        &lock,
        update_capsule_dir,
        enclave_dir,
        trust_store,
        identity_provider,
        attestation_provider,
        anti_rollback,
        runtime,
    )
}

#[allow(clippy::too_many_arguments)]
fn update_capsule_locked(
    lock: &EnclaveLockGuard,
    update_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    attestation_provider: &dyn AttestationProvider,
    anti_rollback: &dyn AntiRollbackStore,
    runtime: &dyn WorkloadRuntime,
) -> Result<DeploymentSummary> {
    update_capsule_locked_with_options(
        lock,
        update_capsule_dir,
        enclave_dir,
        trust_store,
        identity_provider,
        attestation_provider,
        anti_rollback,
        runtime,
        &ControlPlaneOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn update_capsule_locked_with_options(
    lock: &EnclaveLockGuard,
    update_capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    attestation_provider: &dyn AttestationProvider,
    anti_rollback: &dyn AntiRollbackStore,
    runtime: &dyn WorkloadRuntime,
    options: &ControlPlaneOptions<'_>,
) -> Result<DeploymentSummary> {
    let lock_proof = lock.proof();
    let limits = ResourceLimits::default();
    let local_identity = validate_enclave_identity_and_challenge_with_trust_store_locked(
        Some(lock_proof),
        identity_provider,
        Some(enclave_dir),
        Some(trust_store),
        None,
    )?;

    let ext_cap_guard = if detect_enclave_root_for_capsule(update_capsule_dir).is_none() {
        acquire_external_capsule_read_lock(update_capsule_dir, default_lock_wait())?
    } else {
        None
    };

    let mut update_policy = options.policy.clone();
    update_policy.require_approval = true;
    update_policy.require_recipient_unwrap = false;

    let candidate = verify_capsule_with_policy_internal(
        update_capsule_dir,
        trust_store,
        Some(&local_identity),
        None,
        &update_policy,
        &limits,
        #[cfg(test)]
        None,
    )?;
    let reconciled = reconcile_activation_state_locked(
        &lock_proof,
        enclave_dir,
        anti_rollback,
        Some(&local_identity),
        &candidate.manifest.vendor_id,
        &candidate.manifest.application_id,
    )?;
    let active = reconciled.active_deployment.ok_or_else(|| {
        NsepError::UpdateRejected(format!(
            "no active deployment found for {}/{} to update",
            candidate.manifest.vendor_id, candidate.manifest.application_id
        ))
    })?;

    if candidate.manifest.release_sequence <= active.release_sequence {
        return Err(NsepError::UpdateRejected(format!(
            "downgrade or replay rejected: candidate release_sequence {} <= active release_sequence {}",
            candidate.manifest.release_sequence, active.release_sequence
        )));
    }
    if candidate.capsule_digest == active.capsule_digest {
        return Err(NsepError::UpdateRejected(
            "candidate capsule is identical to already active capsule".to_string(),
        ));
    }

    let import_opts = ControlPlaneOptions {
        assurance_signer: None,
        ..options.clone()
    };
    let _imported = import_capsule_locked_with_options(
        &lock_proof,
        update_capsule_dir,
        enclave_dir,
        trust_store,
        anti_rollback,
        &candidate,
        &import_opts,
        "import",
        &limits,
        #[cfg(test)]
        None,
        None,
    )?;
    drop(ext_cap_guard);

    deploy_capsule_locked_with_options_for_stage(
        lock,
        &candidate.capsule_digest,
        enclave_dir,
        trust_store,
        identity_provider,
        attestation_provider,
        anti_rollback,
        runtime,
        &limits,
        options,
        "update",
        #[cfg(test)]
        None,
    )
}

/// Stages all payloads of an already-verified enclave capsule into a fresh, private (`0o700`)
/// staging directory inside `<enclave_dir>/staging/`, streaming each file without following
/// symlinks and verifying destination byte counts and SHA-256 digests.
///
/// If any payload fails validation or copying, the temporary staging directory is cleaned up
/// automatically when the internal [`PrivateTempDir`] drops without affecting unrelated directories.
#[cfg(test)]
pub(crate) fn stage_verified_payloads(
    enclave_lock: &EnclaveLockProof<'_>,
    capsule_dir: &Path,
    enclave_dir: &Path,
    verified: &VerifiedCapsule,
) -> Result<StagedWorkload> {
    stage_verified_payloads_with_hook_and_unsealed(
        enclave_lock,
        capsule_dir,
        enclave_dir,
        verified,
        None,
        None,
    )
}

#[cfg(test)]
pub(crate) fn stage_verified_payloads_with_hook(
    enclave_lock: &EnclaveLockProof<'_>,
    capsule_dir: &Path,
    enclave_dir: &Path,
    verified: &VerifiedCapsule,
    write_hook: Option<WriteCorruptionHook<'_>>,
) -> Result<StagedWorkload> {
    stage_verified_payloads_with_hook_and_unsealed(
        enclave_lock,
        capsule_dir,
        enclave_dir,
        verified,
        write_hook,
        None,
    )
}

pub(crate) fn stage_verified_payloads_with_hook_and_unsealed(
    enclave_lock: &EnclaveLockProof<'_>,
    capsule_dir: &Path,
    enclave_dir: &Path,
    verified: &VerifiedCapsule,
    write_hook: Option<WriteCorruptionHook<'_>>,
    unsealed: Option<&OwnedUnsealedCapsule>,
) -> Result<StagedWorkload> {
    if !enclave_lock.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: stage_verified_payloads requires an exclusive enclave lock"
                .to_string(),
        ));
    }
    let limits = ResourceLimits::default();
    verified.validate_with_limits(&limits)?;

    if let Some(entrypoint) = &verified.manifest.execution_requirements.entrypoint {
        let norm_entry = normalize_relative_path(entrypoint)?;
        let entry_found = if verified.sealing_mode == SealingMode::Sealed {
            verified.manifest_v2.as_ref().is_some_and(|v2| {
                v2.sealed_payloads
                    .iter()
                    .any(|p| &p.logical_path == entrypoint)
            })
        } else {
            verified
                .manifest
                .payloads
                .iter()
                .any(|p| &p.logical_path == entrypoint)
        };
        if &norm_entry != entrypoint || !entry_found {
            return Err(NsepError::InvalidManifest(format!(
                "entrypoint `{entrypoint}` is not an authenticated capsule payload"
            )));
        }
    }

    let _ = open_dir_nofollow(capsule_dir)?;
    let _ = open_dir_nofollow(enclave_dir)?;
    let staging_root = enclave_dir.join("staging");
    ensure_private_dir_nofollow(&staging_root)?;
    verify_private_staging_dir(&staging_root)?;

    let temp_dir = create_private_temp_dir_nofollow(&staging_root, "stage-")?;
    verify_private_staging_dir(temp_dir.path())?;

    let mut expected_payloads = BTreeMap::new();
    let mut staged_total_bytes = 0u64;

    if verified.sealing_mode == SealingMode::Sealed {
        let v2 = verified.manifest_v2.as_ref().ok_or_else(|| {
            NsepError::SealingError("sealed capsule missing manifest_v2".to_string())
        })?;
        let material = unsealed.ok_or_else(|| {
            NsepError::SealingError(
                "sealed capsule cannot stage payloads without authorized recipient unwrapping"
                    .to_string(),
            )
        })?;
        if v2.sealed_payloads.len() > limits.max_capsule_payload_count {
            return Err(NsepError::InvalidManifest(format!(
                "sealed capsule payload count {} exceeds staging maximum ({})",
                v2.sealed_payloads.len(),
                limits.max_capsule_payload_count
            )));
        }
        for desc in &v2.sealed_payloads {
            let norm_path = normalize_relative_path(&desc.logical_path)?;
            if norm_path != desc.logical_path {
                return Err(NsepError::UnsafePath(format!(
                    "non-canonical payload path `{}`",
                    desc.logical_path
                )));
            }
            let pt_entry = material.digests.get(&norm_path).ok_or_else(|| {
                NsepError::SealingError(format!(
                    "decrypted digest table missing sealed payload `{norm_path}`"
                ))
            })?;
            validate_single_payload_size(
                pt_entry.plaintext_size,
                limits.max_capsule_payload_file_bytes,
                &norm_path,
            )?;
            staged_total_bytes = checked_accumulate_payload_bytes(
                staged_total_bytes,
                pt_entry.plaintext_size,
                limits.max_capsule_total_bytes,
                &norm_path,
            )?;

            let src_rel = format!("sealed/{}", desc.content_address);
            let mut src_file = open_regular_file_nofollow(capsule_dir, &src_rel)?;
            let mut dst_file = create_staged_file_nofollow(temp_dir.path(), &norm_path)?;
            stream_decrypt_sealed_payload_to_file(
                &mut src_file,
                &mut dst_file,
                desc,
                pt_entry,
                &material.dek,
                &material.hkdf_salt,
                &material.seal_context_sha256,
                &limits,
            )?;
            set_staged_file_permissions(&dst_file, desc.executable)?;

            expected_payloads.insert(
                norm_path,
                StagedPayloadExpectation {
                    size: pt_entry.plaintext_size,
                    sha256: pt_entry.plaintext_sha256.clone(),
                },
            );
        }
    } else {
        if verified.manifest.payloads.len() > limits.max_capsule_payload_count {
            return Err(NsepError::InvalidManifest(format!(
                "capsule payload count {} exceeds staging maximum ({})",
                verified.manifest.payloads.len(),
                limits.max_capsule_payload_count
            )));
        }
        for entry in &verified.manifest.payloads {
            validate_single_payload_size(
                entry.size,
                limits.max_capsule_payload_file_bytes,
                &entry.logical_path,
            )?;
            staged_total_bytes = checked_accumulate_payload_bytes(
                staged_total_bytes,
                entry.size,
                limits.max_capsule_total_bytes,
                &entry.logical_path,
            )?;
            let norm_path = normalize_relative_path(&entry.logical_path)?;
            if norm_path != entry.logical_path {
                return Err(NsepError::UnsafePath(format!(
                    "non-canonical payload path `{}`",
                    entry.logical_path
                )));
            }
            validate_sha256_hex(&entry.sha256)?;
            let expected_addr = format!("sha256/{}", entry.sha256);
            if entry.content_address != expected_addr {
                return Err(NsepError::InvalidManifest(format!(
                    "payload `{}` content_address mismatch",
                    entry.logical_path
                )));
            }

            let src_rel = format!("payload/{}", entry.content_address);
            let mut src_file = open_regular_file_nofollow(capsule_dir, &src_rel)?;
            let mut dst_file = create_staged_file_nofollow(temp_dir.path(), &entry.logical_path)?;

            stream_copy_and_verify_with_hook(
                &mut src_file,
                &mut dst_file,
                entry.size,
                &entry.sha256,
                &entry.logical_path,
                write_hook,
            )?;

            let is_executable = Some(&entry.logical_path)
                == verified.manifest.execution_requirements.entrypoint.as_ref()
                || entry.media_type == "application/x-sh";
            set_staged_file_permissions(&dst_file, is_executable)?;

            expected_payloads.insert(
                entry.logical_path.clone(),
                StagedPayloadExpectation {
                    size: entry.size,
                    sha256: entry.sha256.clone(),
                },
            );
        }
    }

    Ok(StagedWorkload {
        dir: temp_dir,
        capsule_digest: verified.capsule_digest.clone(),
        expected_payloads,
    })
}

/// Derives an unambiguous, collision-resistant `AntiRollbackStore` release scope identifier
/// from validated `(vendor_id, application_id)` pairs using canonical CBOR + SHA-256.
pub fn release_scope_id(vendor_id: &str, application_id: &str) -> Result<String> {
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    let canonical = to_canonical_cbor(&("nsep-release-scope-v1", vendor_id, application_id))?;
    Ok(format!("rel-{}", sha256_hex(&canonical)))
}

fn legacy_release_scope_id(vendor_id: &str, application_id: &str) -> Option<String> {
    if vendor_id.contains("__") || application_id.contains("__") {
        None
    } else {
        Some(format!("release__{vendor_id}__{application_id}"))
    }
}

/// Loads the active deployment record for `(vendor_id, application_id)`, if present, under a
/// shared enclave advisory lock.
///
/// Fails closed if an interrupted activation commit journal is still present for this scope
/// (`recover_active_deployment` / `deploy_capsule` / `update_capsule` must reconcile it first).
pub fn load_active_deployment(
    enclave_dir: &Path,
    vendor_id: &str,
    application_id: &str,
) -> Result<Option<ActiveDeploymentRecord>> {
    let scope_id = release_scope_id(vendor_id, application_id)?;
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let _lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    load_active_deployment_unlocked_inner(enclave_dir, &scope_id, vendor_id, application_id)
}

fn load_active_deployment_unlocked_inner(
    enclave_dir: &Path,
    scope_id: &str,
    vendor_id: &str,
    application_id: &str,
) -> Result<Option<ActiveDeploymentRecord>> {
    let pending_path = pending_activation_path(enclave_dir, scope_id)?;
    match fs::symlink_metadata(&pending_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(NsepError::RuntimeError(format!(
                "interrupted deployment activation pending recovery for `{vendor_id}/{application_id}` (`{}`)",
                pending_path.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
    }
    read_active_deployment_raw(enclave_dir, vendor_id, application_id)
}

/// Loads the active deployment record for `(vendor_id, application_id)` **and** validates
/// local enclave instance identity, enclave binding on the active record, and current v2
/// enterprise approval validity on the referenced imported capsule under one consistent enclave
/// advisory lock.
pub fn load_active_deployment_for_enclave(
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    vendor_id: &str,
    application_id: &str,
) -> Result<Option<ActiveDeploymentRecord>> {
    let scope_id = release_scope_id(vendor_id, application_id)?;
    let enclave_lock = if identity_provider.is_simulated() {
        LocalSoftwareEnclaveIdentityProvider::acquire_enclave_lock_for_identity_load(enclave_dir)?
    } else {
        ensure_dir_nofollow(enclave_dir)?;
        acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?
    };
    let lock_proof = enclave_lock.proof();
    let local_identity = validate_enclave_identity_and_challenge_with_trust_store_locked(
        Some(lock_proof),
        identity_provider,
        Some(enclave_dir),
        Some(trust_store),
        None,
    )?;
    let Some(active) =
        load_active_deployment_unlocked_inner(enclave_dir, &scope_id, vendor_id, application_id)?
    else {
        return Ok(None);
    };
    validate_active_record_for_enclave_locked(&lock_proof, &active, trust_store, &local_identity)?;
    Ok(Some(active))
}

/// Reconciles any interrupted activation commit journal for `(vendor_id, application_id)`
/// against `anti_rollback`, validates local enclave identity state, rejects pending transactions
/// created under a changed or foreign enclave identity, cleans orphaned `stage-*` and `.state-tmp-*`
/// artifacts, and revalidates any recovered active deployment's capsule and enclave-bound
/// enterprise approval against `trust_store` and `identity_provider` under exclusive enclave lock.
pub fn recover_active_deployment(
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    anti_rollback: &dyn AntiRollbackStore,
    vendor_id: &str,
    application_id: &str,
) -> Result<ActivationRecoveryReport> {
    let scope_id = release_scope_id(vendor_id, application_id)?;
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TrustViolation(format!(
                "enclave directory `{}` does not exist; initialize enclave identity first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let lock_proof = lock.proof();
    let local_identity = validate_enclave_identity_and_challenge_with_trust_store_locked(
        Some(lock_proof),
        identity_provider,
        Some(enclave_dir),
        Some(trust_store),
        None,
    )?;
    let exec_recovery = reconcile_execution_tx_locked(
        &lock_proof,
        enclave_dir,
        Some(&local_identity),
        &scope_id,
        None,
        AmbiguousExecutionPolicy::RequireExplicitReconciliation,
        OciCgroupManager::Auto,
    )?;
    let mut report = reconcile_activation_state_locked(
        &lock_proof,
        enclave_dir,
        anti_rollback,
        Some(&local_identity),
        vendor_id,
        application_id,
    )?;
    if matches!(
        exec_recovery.disposition,
        OrphanRecoveryDisposition::KilledLiveOrphanRequiresReconciliation
            | OrphanRecoveryDisposition::CleanedStoppedOrphanRequiresReconciliation
            | OrphanRecoveryDisposition::AbortedCleanBeforeStart
    ) {
        report.aborted_uncommitted = true;
    }
    if exec_recovery.disposition != OrphanRecoveryDisposition::NoJournalPresent {
        report.execution_recovery = Some(exec_recovery);
    }
    if let Some(ref active) = report.active_deployment {
        validate_active_record_for_enclave_locked(
            &lock_proof,
            active,
            trust_store,
            &local_identity,
        )?;
    }
    report.cleaned_staging_dirs = cleanup_orphaned_staging_dirs_locked(&lock_proof, enclave_dir)?;
    report.cleaned_anti_rollback_temps =
        cleanup_anti_rollback_temps_dir_locked(&lock_proof, enclave_dir)?;
    Ok(report)
}

/// Convenience recovery helper for a local software enclave using `<enclave_dir>/identity` and
/// `<enclave_dir>/anti_rollback` under exclusive enclave lock (plus optional Level-0 shared lock
/// when invoked via [`recover_local_enclave_deployment_at_trust_store_path`]).
pub fn recover_local_enclave_deployment(
    enclave_dir: &Path,
    trust_store: &TrustStore,
    vendor_id: &str,
    application_id: &str,
) -> Result<ActivationRecoveryReport> {
    let scope_id = release_scope_id(vendor_id, application_id)?;
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TrustViolation(format!(
                "enclave directory `{}` does not exist; initialize enclave identity first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity_provider =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store_locked(
            &lock_proof,
            enclave_dir,
            trust_store,
        )?;
    let local_identity = identity_provider.instance_identity()?;
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback"))?;
    let exec_recovery = reconcile_execution_tx_locked(
        &lock_proof,
        enclave_dir,
        Some(&local_identity),
        &scope_id,
        None,
        AmbiguousExecutionPolicy::RequireExplicitReconciliation,
        OciCgroupManager::Auto,
    )?;
    let mut report = reconcile_activation_state_locked(
        &lock_proof,
        enclave_dir,
        &anti_rb,
        Some(&local_identity),
        vendor_id,
        application_id,
    )?;
    if matches!(
        exec_recovery.disposition,
        OrphanRecoveryDisposition::KilledLiveOrphanRequiresReconciliation
            | OrphanRecoveryDisposition::CleanedStoppedOrphanRequiresReconciliation
            | OrphanRecoveryDisposition::AbortedCleanBeforeStart
    ) {
        report.aborted_uncommitted = true;
    }
    if exec_recovery.disposition != OrphanRecoveryDisposition::NoJournalPresent {
        report.execution_recovery = Some(exec_recovery);
    }
    if let Some(ref active) = report.active_deployment {
        validate_active_record_for_enclave_locked(
            &lock_proof,
            active,
            trust_store,
            &local_identity,
        )?;
    }
    report.cleaned_staging_dirs = cleanup_orphaned_staging_dirs_locked(&lock_proof, enclave_dir)?;
    report.cleaned_anti_rollback_temps =
        cleanup_anti_rollback_temps_dir_locked(&lock_proof, enclave_dir)?;
    Ok(report)
}

/// Variant of [`recover_local_enclave_deployment`] holding Level-0 shared lock on
/// `trust_store_path` before acquiring the Level-1 exclusive enclave lock.
pub fn recover_local_enclave_deployment_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
    vendor_id: &str,
    application_id: &str,
) -> Result<ActivationRecoveryReport> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    recover_local_enclave_deployment(enclave_dir, locked_ts.store(), vendor_id, application_id)
}

/// Reconciles pending OCI execution journals and reaps orphaned containers/bundles across all
/// (or a specific) enclave deployment scopes under Level-0 TrustStore shared lock + Level-1
/// exclusive enclave lock (`oort-cp runtime cleanup`).
#[allow(clippy::too_many_arguments)]
pub fn recover_local_enclave_runtime_and_orphans_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
    scope: Option<(&str, &str)>,
    runtime_override: Option<&RuntimeBinaryConfig>,
    cgroup_manager: OciCgroupManager,
    acknowledge_ambiguous: bool,
) -> Result<RuntimeCleanupReport> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    recover_local_enclave_runtime_and_orphans(
        enclave_dir,
        locked_ts.store(),
        scope,
        runtime_override,
        cgroup_manager,
        acknowledge_ambiguous,
    )
}

/// Exclusive-locked OCI orphan reaper entrypoint (`recover_local_enclave_runtime_and_orphans`).
pub fn recover_local_enclave_runtime_and_orphans(
    enclave_dir: &Path,
    trust_store: &TrustStore,
    scope: Option<(&str, &str)>,
    runtime_override: Option<&RuntimeBinaryConfig>,
    cgroup_manager: OciCgroupManager,
    acknowledge_ambiguous: bool,
) -> Result<RuntimeCleanupReport> {
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TrustViolation(format!(
                "enclave directory `{}` does not exist; initialize enclave identity first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity_provider =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store_locked(
            &lock_proof,
            enclave_dir,
            trust_store,
        )?;
    let local_identity = identity_provider.instance_identity()?;

    let scope_ids = if let Some((vendor_id, app_id)) = scope {
        vec![release_scope_id(vendor_id, app_id)?]
    } else {
        list_pending_execution_scope_ids_locked(&lock_proof, enclave_dir)?
    };

    let policy = if acknowledge_ambiguous {
        AmbiguousExecutionPolicy::AcknowledgeAndClear
    } else {
        AmbiguousExecutionPolicy::RequireExplicitReconciliation
    };

    let mut execution_recoveries = Vec::with_capacity(scope_ids.len());
    for scope_id in scope_ids {
        let rep = reconcile_execution_tx_locked(
            &lock_proof,
            enclave_dir,
            Some(&local_identity),
            &scope_id,
            runtime_override,
            policy,
            cgroup_manager,
        )?;
        execution_recoveries.push(rep);
    }

    let cleaned_staging_dirs = cleanup_orphaned_staging_dirs_locked(&lock_proof, enclave_dir)?;
    let cleaned_anti_rollback_temps =
        cleanup_anti_rollback_temps_dir_locked(&lock_proof, enclave_dir)?;

    Ok(RuntimeCleanupReport {
        execution_recoveries,
        cleaned_staging_dirs,
        cleaned_anti_rollback_temps,
    })
}

/// Returns the committed active release floor (`0` when no release has been activated) after
/// reconciling any interrupted activation commit journal under an exclusive enclave lock (when
/// `enclave_dir` exists), strictly enforcing the enclave identity binding whenever local
/// enclave identity state is initialized (`RR-008`).
pub fn active_release_floor(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    vendor_id: &str,
    application_id: &str,
) -> Result<u64> {
    active_release_floor_with_optional_trust_store(
        enclave_dir,
        None,
        anti_rollback,
        vendor_id,
        application_id,
    )
}

/// Variant of [`active_release_floor`] that authenticates any interrupted identity rotation via
/// `trust_store` before validating identity bindings during activation recovery.
pub fn active_release_floor_with_trust_store(
    enclave_dir: &Path,
    trust_store: &TrustStore,
    anti_rollback: &dyn AntiRollbackStore,
    vendor_id: &str,
    application_id: &str,
) -> Result<u64> {
    active_release_floor_with_optional_trust_store(
        enclave_dir,
        Some(trust_store),
        anti_rollback,
        vendor_id,
        application_id,
    )
}

fn active_release_floor_with_optional_trust_store(
    enclave_dir: &Path,
    trust_store: Option<&TrustStore>,
    anti_rollback: &dyn AntiRollbackStore,
    vendor_id: &str,
    application_id: &str,
) -> Result<u64> {
    let _scope_id = release_scope_id(vendor_id, application_id)?;
    let report = match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => reconcile_activation_state_inner(
            enclave_dir,
            anti_rollback,
            None,
            vendor_id,
            application_id,
        )?,
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {
            ensure_dir_nofollow(enclave_dir)?;
            let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
            let lock_proof = lock.proof();
            let expected_identity =
                load_enclave_identity_if_initialized_locked(&lock_proof, enclave_dir, trust_store)?;
            reconcile_activation_state_locked(
                &lock_proof,
                enclave_dir,
                anti_rollback,
                expected_identity.as_ref(),
                vendor_id,
                application_id,
            )?
        }
    };
    Ok(report.active_release_floor)
}

/// Loads the non-authoritative imported inventory record for `capsule_digest`, if present, under
/// a shared enclave advisory lock.
pub fn load_imported_capsule(
    enclave_dir: &Path,
    capsule_digest: &str,
) -> Result<Option<ImportedCapsuleRecord>> {
    let (hex_sha, canonical_digest) = parse_capsule_digest(capsule_digest)?;
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let _lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let path = imported_inventory_path(enclave_dir, &hex_sha)?;
    read_optional_imported_record(&path, Some(&canonical_digest))
}

/// Lists all valid imported capsule inventory records under `<enclave_dir>/imports/` under a
/// shared enclave advisory lock.
pub fn list_imported_capsules(enclave_dir: &Path) -> Result<Vec<ImportedCapsuleRecord>> {
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let _lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let imports_dir = imports_root_dir(enclave_dir);
    if !imports_dir.exists() {
        return Ok(Vec::new());
    }
    ensure_dir_nofollow(&imports_dir)?;

    let mut records = Vec::new();
    for entry in fs::read_dir(&imports_dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "refusing symlink or non-regular file `{}` in imports/",
                path.display()
            )));
        }
        if name.starts_with(".tmp-") {
            continue;
        }
        let Some(hex_stem) = name.strip_suffix(".json") else {
            return Err(NsepError::IntegrityFailure(format!(
                "unexpected non-json artifact `{}` in imports/",
                path.display()
            )));
        };
        validate_sha256_hex(hex_stem)?;
        let expected_digest = format!("sha256:{hex_stem}");
        if let Some(rec) = read_optional_imported_record(&path, Some(&expected_digest))? {
            records.push(rec);
        }
    }
    records.sort_by(|a, b| a.capsule_digest.cmp(&b.capsule_digest));
    Ok(records)
}

/// Cleans abandoned import temporary staging artifacts under `<enclave_dir>/capsules/` and
/// `<enclave_dir>/imports/`, verifies all published `<sha256>` capsule directories against
/// `trust_store`, and reconciles any missing [`ImportedCapsuleRecord`] inventory metadata left
/// behind by an interruption after atomic capsule publication, all under the exclusive enclave
/// advisory lock.
///
/// Never deletes pre-existing valid or unrecognized capsule directories; corrupt capsules or
/// orphaned/corrupt inventory records fail closed.
pub fn recover_imported_capsules(
    enclave_dir: &Path,
    trust_store: &TrustStore,
) -> Result<ImportRecoveryReport> {
    let mut report = ImportRecoveryReport::default();
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {}
    }
    ensure_dir_nofollow(enclave_dir)?;
    let active_lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let active_proof = active_lock.proof();
    let limits = ResourceLimits::default();

    let imports_dir = imports_root_dir(enclave_dir);
    let mut existing_inventory: BTreeMap<String, PathBuf> = BTreeMap::new();
    if imports_dir.exists() {
        ensure_dir_nofollow(&imports_dir)?;
        for entry in fs::read_dir(&imports_dir)? {
            let entry = entry?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing symlink or non-regular entry `{}` in imports/",
                    path.display()
                )));
            }
            if name.starts_with(".tmp-") {
                remove_regular_file_nofollow(&path)?;
                report.removed_temp_files += 1;
                continue;
            }
            let Some(hex_stem) = name.strip_suffix(".json") else {
                return Err(NsepError::IntegrityFailure(format!(
                    "unexpected file `{}` in imports/",
                    path.display()
                )));
            };
            validate_sha256_hex(hex_stem)?;
            existing_inventory.insert(hex_stem.to_string(), path);
        }
    }

    let capsules_dir = capsules_root_dir(enclave_dir);
    if capsules_dir.exists() {
        ensure_dir_nofollow(&capsules_dir)?;
        let mut entries: Vec<_> =
            fs::read_dir(&capsules_dir)?.collect::<std::result::Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing symlink `{}` in capsules/",
                    path.display()
                )));
            }
            if name.starts_with(IMPORT_TMP_PREFIX) {
                if meta.is_dir() {
                    remove_dir_tree_nofollow(&capsules_dir, &name, 64)?;
                    report.removed_temp_dirs += 1;
                } else if meta.is_file() {
                    remove_regular_file_nofollow(&path)?;
                    report.removed_temp_files += 1;
                } else {
                    return Err(NsepError::UnsafePath(format!(
                        "refusing non-regular temp entry `{}` in capsules/",
                        path.display()
                    )));
                }
                sync_dir_nofollow(&capsules_dir)?;
                continue;
            }
            if !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing non-directory entry `{}` in capsules/",
                    path.display()
                )));
            }
            validate_sha256_hex(&name)?;
            let verified = verify_capsule_with_enclave_lock(
                &active_proof,
                &path,
                trust_store,
                None,
                false,
                &limits,
            )?;
            if verified.manifest_sha256 != name {
                return Err(NsepError::IntegrityFailure(format!(
                    "capsule `{}` manifest_sha256 `{}` does not match directory `{name}`",
                    path.display(),
                    verified.manifest_sha256
                )));
            }
            report.verified_capsules += 1;

            let expected_rec = ImportedCapsuleRecord {
                format_version: IMPORTED_CAPSULE_FORMAT_VERSION.to_string(),
                capsule_digest: verified.capsule_digest.clone(),
                vendor_id: verified.manifest.vendor_id.clone(),
                application_id: verified.manifest.application_id.clone(),
                application_version: verified.manifest.application_version.clone(),
                release_sequence: verified.manifest.release_sequence,
                imported_capsule_dir: path,
            };
            if let Some(inv_path) = existing_inventory.remove(&name) {
                let stored =
                    read_optional_imported_record(&inv_path, Some(&verified.capsule_digest))?
                        .ok_or_else(|| {
                            NsepError::IntegrityFailure(format!(
                                "inventory record `{}` missing unexpectedly",
                                inv_path.display()
                            ))
                        })?;
                if stored != expected_rec {
                    return Err(NsepError::IntegrityFailure(format!(
                        "imported inventory record `{}` disagrees with verified capsule `{}`",
                        inv_path.display(),
                        verified.capsule_digest
                    )));
                }
            } else {
                save_imported_capsule_record(enclave_dir, &name, &expected_rec)?;
                report.reconciled_records += 1;
            }
        }
    }

    if let Some((orphan_sha, orphan_path)) = existing_inventory.into_iter().next() {
        return Err(NsepError::IntegrityFailure(format!(
            "orphaned imported inventory record `{}` references missing capsule `sha256:{orphan_sha}`",
            orphan_path.display()
        )));
    }

    report.removed_staging_dirs = cleanup_orphaned_staging_dirs_locked(&active_proof, enclave_dir)?;
    let _ = cleanup_anti_rollback_temps_dir_locked(&active_proof, enclave_dir)?;

    Ok(report)
}

/// Variant of [`recover_imported_capsules`] continuously holding Level-0 shared lock on
/// `trust_store_path` across recovery of imported capsules, staging, and anti-rollback temps.
pub fn recover_imported_capsules_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
) -> Result<ImportRecoveryReport> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    recover_imported_capsules(enclave_dir, locked_ts.store())
}

fn read_optional_imported_record(
    path: &Path,
    expected_digest: Option<&str>,
) -> Result<Option<ImportedCapsuleRecord>> {
    let Some(bytes) = read_optional_bounded_regular_file_nofollow(
        path,
        MAX_ACTIVE_DEPLOYMENT_BYTES,
        BoundedReadKind::ImportedCapsuleRecord,
    )?
    else {
        return Ok(None);
    };
    let rec: ImportedCapsuleRecord = serde_json::from_slice(&bytes)?;
    if rec.format_version != IMPORTED_CAPSULE_FORMAT_VERSION {
        return Err(NsepError::IntegrityFailure(format!(
            "unsupported imported inventory format_version `{}`",
            rec.format_version
        )));
    }
    validate_non_empty_identifier("vendor_id", &rec.vendor_id)?;
    validate_non_empty_identifier("application_id", &rec.application_id)?;
    if rec.application_version.trim().is_empty() || rec.release_sequence == 0 {
        return Err(NsepError::IntegrityFailure(
            "invalid metadata inside imported capsule inventory record".to_string(),
        ));
    }
    let (_, canonical) = parse_capsule_digest(&rec.capsule_digest)?;
    if let Some(exp) = expected_digest {
        if canonical != exp {
            return Err(NsepError::IntegrityFailure(format!(
                "imported inventory capsule_digest `{canonical}` does not match expected `{exp}`"
            )));
        }
    }
    Ok(Some(rec))
}

fn save_imported_capsule_record(
    enclave_dir: &Path,
    manifest_sha256: &str,
    record: &ImportedCapsuleRecord,
) -> Result<()> {
    validate_sha256_hex(manifest_sha256)?;
    ensure_dir_nofollow(enclave_dir)?;
    let imports_dir = imports_root_dir(enclave_dir);
    ensure_private_dir_nofollow(&imports_dir)?;
    let path = imported_inventory_path(enclave_dir, manifest_sha256)?;
    let bytes = serde_json::to_vec_pretty(record)?;
    if bytes.len() > MAX_ACTIVE_DEPLOYMENT_BYTES {
        return Err(NsepError::IntegrityFailure(format!(
            "imported capsule inventory record exceeds maximum size ({MAX_ACTIVE_DEPLOYMENT_BYTES} bytes)"
        )));
    }
    write_atomic_replace_nofollow(&path, &bytes)?;
    Ok(())
}

fn read_active_deployment_raw(
    enclave_dir: &Path,
    vendor_id: &str,
    application_id: &str,
) -> Result<Option<ActiveDeploymentRecord>> {
    let path = deployment_record_path(enclave_dir, vendor_id, application_id)?;
    let bytes = if let Some(scoped_bytes) = read_optional_bounded_regular_file_nofollow(
        &path,
        MAX_ACTIVE_DEPLOYMENT_BYTES,
        BoundedReadKind::ActiveDeployment,
    )? {
        scoped_bytes
    } else if let Some(legacy_path) =
        legacy_deployment_record_path(enclave_dir, vendor_id, application_id)?
    {
        let Some(legacy_bytes) = read_optional_bounded_regular_file_nofollow(
            &legacy_path,
            MAX_ACTIVE_DEPLOYMENT_BYTES,
            BoundedReadKind::ActiveDeployment,
        )?
        else {
            return Ok(None);
        };
        legacy_bytes
    } else {
        return Ok(None);
    };
    let rec: ActiveDeploymentRecord = serde_json::from_slice(&bytes)?;
    validate_active_record_scope(&rec, vendor_id, application_id)?;
    Ok(Some(rec))
}

fn save_active_deployment_raw(enclave_dir: &Path, record: &ActiveDeploymentRecord) -> Result<()> {
    validate_active_record_scope(record, &record.vendor_id, &record.application_id)?;
    ensure_dir_nofollow(enclave_dir)?;
    ensure_private_dir_nofollow(&enclave_dir.join("deployments"))?;
    let path = deployment_record_path(enclave_dir, &record.vendor_id, &record.application_id)?;
    let bytes = serde_json::to_vec_pretty(record)?;
    if bytes.len() > MAX_ACTIVE_DEPLOYMENT_BYTES {
        return Err(NsepError::RuntimeError(format!(
            "active deployment record exceeds maximum size ({MAX_ACTIVE_DEPLOYMENT_BYTES} bytes)"
        )));
    }
    write_atomic_replace_nofollow(&path, &bytes)?;
    Ok(())
}

fn active_record_matches_identity(
    rec: &ActiveDeploymentRecord,
    identity: &EnclaveInstanceIdentity,
) -> Result<()> {
    identity.validate()?;
    if rec.enclave_id != identity.enclave_id
        || rec.enclave_identity_key_id != identity.identity_key_id
        || rec.enclave_identity_public_key_sha256 != identity.identity_public_key_sha256
        || rec.enclave_identity_generation != identity.identity_generation
        || rec.enclave_identity_assurance != identity.assurance
    {
        return Err(NsepError::ApprovalRequired(format!(
            "deployment record is bound to enclave `{}` (id key `{}`, gen {}) instead of current enclave `{}` (id key `{}`, gen {})",
            rec.enclave_id,
            rec.enclave_identity_key_id,
            rec.enclave_identity_generation,
            identity.enclave_id,
            identity.identity_key_id,
            identity.identity_generation
        )));
    }
    Ok(())
}

fn validate_active_record_for_enclave_locked(
    lock_proof: &EnclaveLockProof<'_>,
    rec: &ActiveDeploymentRecord,
    trust_store: &TrustStore,
    local_identity: &EnclaveInstanceIdentity,
) -> Result<()> {
    active_record_matches_identity(rec, local_identity)?;
    let verified = verify_capsule_with_enclave_lock(
        lock_proof,
        &rec.imported_capsule_dir,
        trust_store,
        Some(local_identity),
        true,
        &ResourceLimits::default(),
    )?;
    if verified.capsule_digest != rec.capsule_digest
        || verified.manifest.vendor_id != rec.vendor_id
        || verified.manifest.application_id != rec.application_id
        || verified.manifest.release_sequence != rec.release_sequence
        || verified.manifest.application_version != rec.application_version
    {
        return Err(NsepError::IntegrityFailure(format!(
            "active deployment record `{}` disagrees with verified capsule `{}`",
            rec.capsule_digest, verified.capsule_digest
        )));
    }
    Ok(())
}

fn validate_active_record_scope(
    rec: &ActiveDeploymentRecord,
    vendor_id: &str,
    application_id: &str,
) -> Result<()> {
    validate_non_empty_identifier("vendor_id", &rec.vendor_id)?;
    validate_non_empty_identifier("application_id", &rec.application_id)?;
    validate_non_empty_identifier("enclave_id", &rec.enclave_id)?;
    validate_non_empty_identifier("enclave_identity_key_id", &rec.enclave_identity_key_id)?;
    let fp_hex = rec
        .enclave_identity_public_key_sha256
        .strip_prefix("sha256:")
        .ok_or_else(|| {
            NsepError::TrustViolation(
                "active deployment record has invalid enclave_identity_public_key_sha256"
                    .to_string(),
            )
        })?;
    validate_sha256_hex(fp_hex)?;
    if rec.enclave_identity_generation == 0 {
        return Err(NsepError::TrustViolation(
            "active deployment record enclave_identity_generation must be >= 1".to_string(),
        ));
    }
    if rec.vendor_id != vendor_id || rec.application_id != application_id {
        return Err(NsepError::AntiRollbackViolation(format!(
            "active deployment record identity {}/{} does not match expected {vendor_id}/{application_id}",
            rec.vendor_id, rec.application_id
        )));
    }
    if rec.release_sequence == 0 || rec.application_version.trim().is_empty() {
        return Err(NsepError::AntiRollbackViolation(
            "active deployment record has invalid release_sequence or version".to_string(),
        ));
    }
    let _ = parse_capsule_digest(&rec.capsule_digest)?;
    Ok(())
}

fn deployment_record_path(
    enclave_dir: &Path,
    vendor_id: &str,
    application_id: &str,
) -> Result<PathBuf> {
    let scope_id = release_scope_id(vendor_id, application_id)?;
    Ok(enclave_dir
        .join("deployments")
        .join(format!("{scope_id}.json")))
}

fn legacy_deployment_record_path(
    enclave_dir: &Path,
    vendor_id: &str,
    application_id: &str,
) -> Result<Option<PathBuf>> {
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    if vendor_id.contains("__") || application_id.contains("__") {
        return Ok(None);
    }
    Ok(Some(
        enclave_dir
            .join("deployments")
            .join(format!("{vendor_id}__{application_id}.json")),
    ))
}

fn pending_activation_path(enclave_dir: &Path, scope_id: &str) -> Result<PathBuf> {
    validate_non_empty_identifier("release_scope_id", scope_id)?;
    Ok(enclave_dir
        .join("deployments")
        .join(format!("{scope_id}.pending_activation.json")))
}

fn capsules_root_dir(enclave_dir: &Path) -> PathBuf {
    enclave_dir.join("capsules")
}

fn imports_root_dir(enclave_dir: &Path) -> PathBuf {
    enclave_dir.join("imports")
}

fn imported_capsule_path(enclave_dir: &Path, manifest_sha256: &str) -> Result<PathBuf> {
    validate_sha256_hex(manifest_sha256)?;
    Ok(capsules_root_dir(enclave_dir).join(manifest_sha256))
}

fn imported_inventory_path(enclave_dir: &Path, manifest_sha256: &str) -> Result<PathBuf> {
    validate_sha256_hex(manifest_sha256)?;
    Ok(imports_root_dir(enclave_dir).join(format!("{manifest_sha256}.json")))
}

fn resolve_enclave_capsule_dir(enclave_dir: &Path, expected_sha256: &str) -> Result<PathBuf> {
    validate_sha256_hex(expected_sha256)?;
    if !enclave_dir.exists() {
        return Err(NsepError::IntegrityFailure(format!(
            "enclave directory `{}` does not exist; import a capsule first",
            enclave_dir.display()
        )));
    }
    let _ = open_dir_nofollow(enclave_dir)?;
    let capsules_root = capsules_root_dir(enclave_dir);
    if !capsules_root.exists() {
        return Err(NsepError::IntegrityFailure(format!(
            "capsule `sha256:{expected_sha256}` is not imported in enclave `{}`",
            enclave_dir.display()
        )));
    }
    let _ = open_dir_nofollow(&capsules_root)?;
    let capsule_dir = capsules_root.join(expected_sha256);
    if !capsule_dir.exists() {
        return Err(NsepError::IntegrityFailure(format!(
            "capsule `sha256:{expected_sha256}` is not imported in enclave `{}`",
            enclave_dir.display()
        )));
    }
    let _ = open_dir_nofollow(&capsule_dir)?;
    Ok(capsule_dir)
}

fn cleanup_deployments_temp_files(enclave_dir: &Path) -> Result<usize> {
    let deployments_dir = enclave_dir.join("deployments");
    if !deployments_dir.exists() {
        return Ok(0);
    }
    ensure_dir_nofollow(&deployments_dir)?;
    let mut cleaned = 0usize;
    for entry in fs::read_dir(&deployments_dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(".tmp-") {
            remove_regular_file_nofollow(&path)?;
            cleaned += 1;
        }
    }
    Ok(cleaned)
}

fn cleanup_orphaned_staging_dirs_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
) -> Result<usize> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: cleaning orphaned staging directories requires exclusive enclave lock"
                .to_string(),
        ));
    }
    let staging_root = enclave_dir.join("staging");
    match fs::symlink_metadata(&staging_root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "staging root `{}` must be a regular directory (not a symlink)",
                    staging_root.display()
                )));
            }
        }
    }
    ensure_dir_nofollow(&staging_root)?;
    verify_private_staging_dir(&staging_root)?;

    let mut referenced_oci_names = std::collections::BTreeSet::new();
    for scope_id in list_pending_execution_scope_ids_locked(lock, enclave_dir)? {
        if let Ok(Some(tx)) = load_pending_execution_tx(enclave_dir, &scope_id) {
            if let Some(name) = tx.bundle_dir.file_name().and_then(|n| n.to_str()) {
                referenced_oci_names.insert(name.to_string());
            }
        }
    }

    let mut entries: Vec<_> =
        fs::read_dir(&staging_root)?.collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    let mut removed = 0usize;
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        let clean_stage = name.starts_with("stage-");
        let clean_unreferenced_oci =
            name.starts_with("oci-") && !referenced_oci_names.contains(&name);
        if !clean_stage && !clean_unreferenced_oci {
            continue;
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(NsepError::UnsafePath(format!(
                "refusing symlink or non-directory staging entry `{}`",
                path.display()
            )));
        }
        remove_dir_tree_nofollow(&staging_root, &name, 64)?;
        removed += 1;
    }
    if removed > 0 {
        sync_dir_nofollow(&staging_root)?;
    }
    Ok(removed)
}

fn cleanup_anti_rollback_temps_dir_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
) -> Result<usize> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: cleaning orphaned anti-rollback temp files requires exclusive enclave lock"
                .to_string(),
        ));
    }
    let arb_dir = enclave_dir.join("anti_rollback");
    match fs::symlink_metadata(&arb_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "anti_rollback directory `{}` must be a regular directory (not a symlink)",
                    arb_dir.display()
                )));
            }
        }
    }
    let store = FileAntiRollbackStore::new(arb_dir)?;
    store.cleanup_all_orphaned_temps_under_enclave_lock(lock)
}

fn read_optional_pending_activation(
    pending_path: &Path,
    scope_id: &str,
    vendor_id: &str,
    application_id: &str,
) -> Result<Option<PendingActivationTx>> {
    let Some(bytes) = read_optional_bounded_regular_file_nofollow(
        pending_path,
        MAX_PENDING_TX_JOURNAL_BYTES,
        BoundedReadKind::PendingActivation,
    )?
    else {
        return Ok(None);
    };
    let tx: PendingActivationTx = serde_json::from_slice(&bytes)?;
    if tx.format_version != PENDING_ACTIVATION_FORMAT_VERSION
        || tx.scope_id != scope_id
        || tx.vendor_id != vendor_id
        || tx.application_id != application_id
    {
        return Err(NsepError::AntiRollbackViolation(format!(
            "pending activation journal `{}` identity or format mismatch",
            pending_path.display()
        )));
    }
    validate_active_record_scope(&tx.target_record, vendor_id, application_id)?;
    if tx.target_record.release_sequence < tx.prev_release_sequence {
        return Err(NsepError::AntiRollbackViolation(
            "pending activation journal attempts release sequence rollback".to_string(),
        ));
    }
    if tx.advance_anti_rollback
        && (tx.next_anti_rollback_state.last_sequence != tx.expected_anti_rollback_seq + 1
            || tx.next_anti_rollback_state.min_release_sequence
                != tx.target_record.release_sequence
            || tx.next_anti_rollback_state.tail_hash != tx.target_record.capsule_digest)
    {
        return Err(NsepError::AntiRollbackViolation(
            "pending activation journal anti-rollback transition invariants failed".to_string(),
        ));
    }
    Ok(Some(tx))
}

fn active_matches_prev(active: &Option<ActiveDeploymentRecord>, tx: &PendingActivationTx) -> bool {
    match (active, tx.prev_release_sequence, &tx.prev_active_digest) {
        (None, 0, None) => true,
        (Some(act), seq, Some(dig)) if seq >= 1 => {
            act.release_sequence == seq && &act.capsule_digest == dig
        }
        _ => false,
    }
}

fn store_matches_prev(stored: &Option<AntiRollbackState>, tx: &PendingActivationTx) -> bool {
    match (
        stored,
        tx.expected_anti_rollback_seq,
        tx.prev_release_sequence,
        &tx.prev_active_digest,
    ) {
        (None, 0, 0, None) => true,
        (Some(st), exp_seq, prev_rel, Some(prev_dig)) if exp_seq >= 1 && prev_rel >= 1 => {
            st.last_sequence == exp_seq
                && st.min_release_sequence == prev_rel
                && &st.tail_hash == prev_dig
        }
        _ => false,
    }
}

fn reconcile_activation_state_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    expected_identity: Option<&EnclaveInstanceIdentity>,
    vendor_id: &str,
    application_id: &str,
) -> Result<ActivationRecoveryReport> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: reconcile_activation_state_locked requires exclusive enclave lock"
                .to_string(),
        ));
    }
    reconcile_activation_state_inner(
        enclave_dir,
        anti_rollback,
        expected_identity,
        vendor_id,
        application_id,
    )
}

fn reconcile_activation_state_inner(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    expected_identity: Option<&EnclaveInstanceIdentity>,
    vendor_id: &str,
    application_id: &str,
) -> Result<ActivationRecoveryReport> {
    let scope_id = release_scope_id(vendor_id, application_id)?;
    let cleaned_temp_files = if enclave_dir.exists() {
        ensure_dir_nofollow(enclave_dir)?;
        cleanup_deployments_temp_files(enclave_dir)?
    } else {
        0
    };

    let pending_path = pending_activation_path(enclave_dir, &scope_id)?;
    let mut stored_state = anti_rollback.load_state(&scope_id)?;
    let mut active_rec = read_active_deployment_raw(enclave_dir, vendor_id, application_id)?;
    let pending_tx =
        read_optional_pending_activation(&pending_path, &scope_id, vendor_id, application_id)?;

    let mut rolled_forward = false;
    let mut aborted_uncommitted = false;

    if let Some(tx) = pending_tx {
        if let Some(exp_id) = expected_identity {
            active_record_matches_identity(&tx.target_record, exp_id)?;
        }
        if tx.advance_anti_rollback {
            if stored_state
                .as_ref()
                .is_some_and(|st| st == &tx.next_anti_rollback_state)
            {
                if active_rec.as_ref() == Some(&tx.target_record)
                    || active_matches_prev(&active_rec, &tx)
                {
                    save_active_deployment_raw(enclave_dir, &tx.target_record)?;
                    remove_regular_file_nofollow(&pending_path)?;
                    active_rec = Some(tx.target_record);
                    rolled_forward = true;
                } else {
                    return Err(NsepError::AntiRollbackViolation(
                        "contradictory active deployment during forward activation recovery"
                            .to_string(),
                    ));
                }
            } else if store_matches_prev(&stored_state, &tx)
                && active_matches_prev(&active_rec, &tx)
            {
                remove_regular_file_nofollow(&pending_path)?;
                aborted_uncommitted = true;
            } else {
                return Err(NsepError::AntiRollbackViolation(
                    "pending activation journal disagrees with stored anti-rollback/deployment state"
                        .to_string(),
                ));
            }
        } else if stored_state.as_ref().is_some_and(|st| {
            st.min_release_sequence == tx.target_record.release_sequence
                && st.tail_hash == tx.target_record.capsule_digest
        }) && (active_rec.as_ref() == Some(&tx.target_record)
            || active_matches_prev(&active_rec, &tx))
        {
            save_active_deployment_raw(enclave_dir, &tx.target_record)?;
            remove_regular_file_nofollow(&pending_path)?;
            active_rec = Some(tx.target_record);
            rolled_forward = true;
        } else {
            return Err(NsepError::AntiRollbackViolation(
                "non-advancing pending activation journal inconsistent with store".to_string(),
            ));
        }
    }

    // Verify persistent consistency between committed ActiveDeploymentRecord and AntiRollbackState.
    match (&active_rec, &stored_state) {
        (None, None) => {}
        (Some(act), Some(st)) => {
            if st.min_release_sequence != act.release_sequence || st.tail_hash != act.capsule_digest
            {
                return Err(NsepError::AntiRollbackViolation(format!(
                    "contradictory active deployment (seq={}, digest={}) vs release floor (seq={}, digest={})",
                    act.release_sequence, act.capsule_digest, st.min_release_sequence, st.tail_hash
                )));
            }
        }
        (None, Some(st)) => {
            if st.min_release_sequence > 0 {
                return Err(NsepError::AntiRollbackViolation(format!(
                    "anti-rollback release floor {} exists without matching active deployment record",
                    st.min_release_sequence
                )));
            }
        }
        (Some(act), None) => {
            let legacy_matches = legacy_release_scope_id(vendor_id, application_id)
                .and_then(|leg| anti_rollback.load_state(&leg).transpose())
                .transpose()?
                .filter(|st| {
                    st.min_release_sequence == act.release_sequence
                        && st.tail_hash == act.capsule_digest
                });
            if let Some(leg_st) = legacy_matches {
                let migrated = AntiRollbackState {
                    last_sequence: 1,
                    last_exported_sequence: 0,
                    min_release_sequence: leg_st.min_release_sequence,
                    tail_hash: leg_st.tail_hash,
                    simulated: anti_rollback.is_simulated(),
                };
                anti_rollback.advance_state(&scope_id, 0, migrated.clone())?;
                stored_state = Some(migrated);
            } else {
                return Err(NsepError::AntiRollbackViolation(format!(
                    "active deployment record exists at release {} without corresponding anti-rollback floor",
                    act.release_sequence
                )));
            }
        }
    }

    let floor = stored_state.as_ref().map_or(0, |s| s.min_release_sequence);
    Ok(ActivationRecoveryReport {
        scope_id,
        rolled_forward,
        aborted_uncommitted,
        cleaned_temp_files,
        cleaned_staging_dirs: 0,
        cleaned_anti_rollback_temps: 0,
        active_deployment: active_rec,
        active_release_floor: floor,
        execution_recovery: None,
    })
}

fn enforce_active_release_floor_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    verified: &VerifiedCapsule,
    expected_identity: Option<&EnclaveInstanceIdentity>,
    anti_rollback: &dyn AntiRollbackStore,
) -> Result<()> {
    let report = reconcile_activation_state_locked(
        lock,
        enclave_dir,
        anti_rollback,
        expected_identity,
        &verified.manifest.vendor_id,
        &verified.manifest.application_id,
    )?;
    if let Some(active) = &report.active_deployment {
        if verified.manifest.release_sequence < active.release_sequence {
            return Err(NsepError::AntiRollbackViolation(format!(
                "capsule release_sequence {} is below active release floor {}",
                verified.manifest.release_sequence, active.release_sequence
            )));
        }
        if verified.manifest.release_sequence == active.release_sequence
            && verified.capsule_digest != active.capsule_digest
        {
            return Err(NsepError::AntiRollbackViolation(format!(
                "conflicting capsule digest `{}` for already-activated release_sequence {} (expected `{}`)",
                verified.capsule_digest, active.release_sequence, active.capsule_digest
            )));
        }
    }
    Ok(())
}

fn commit_activation_internal_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    verified: &VerifiedCapsule,
    enclave_capsule_dir: &Path,
    local_identity: &EnclaveInstanceIdentity,
    #[cfg(test)] fault: Option<ActivationFaultPoint>,
) -> Result<ActiveDeploymentRecord> {
    let vendor_id = &verified.manifest.vendor_id;
    let application_id = &verified.manifest.application_id;
    let reconciled = reconcile_activation_state_locked(
        lock,
        enclave_dir,
        anti_rollback,
        Some(local_identity),
        vendor_id,
        application_id,
    )?;

    let scope_id = reconciled.scope_id;
    let prev_active = reconciled.active_deployment;
    let stored_state = anti_rollback.load_state(&scope_id)?;

    let target_record = ActiveDeploymentRecord {
        vendor_id: vendor_id.clone(),
        application_id: application_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        release_sequence: verified.manifest.release_sequence,
        capsule_digest: verified.capsule_digest.clone(),
        imported_capsule_dir: enclave_capsule_dir.to_path_buf(),
        enclave_id: local_identity.enclave_id.clone(),
        enclave_identity_key_id: local_identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: local_identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: local_identity.identity_generation,
        enclave_identity_assurance: local_identity.assurance,
    };

    if let (Some(prev), Some(st)) = (&prev_active, &stored_state) {
        if prev == &target_record
            && st.min_release_sequence == target_record.release_sequence
            && st.tail_hash == target_record.capsule_digest
        {
            return Ok(target_record);
        }
        if verified.manifest.release_sequence < prev.release_sequence {
            return Err(NsepError::AntiRollbackViolation(format!(
                "capsule release_sequence {} is below active release floor {}",
                verified.manifest.release_sequence, prev.release_sequence
            )));
        }
        if verified.manifest.release_sequence == prev.release_sequence
            && verified.capsule_digest != prev.capsule_digest
        {
            return Err(NsepError::AntiRollbackViolation(format!(
                "conflicting capsule digest `{}` for active release_sequence {}",
                verified.capsule_digest, prev.release_sequence
            )));
        }
    }

    let expected_seq = stored_state.as_ref().map_or(0, |s| s.last_sequence);
    let prev_floor = stored_state.as_ref().map_or(0, |s| s.min_release_sequence);
    let advance_anti_rollback =
        stored_state.is_none() || verified.manifest.release_sequence > prev_floor;

    let next_state = if advance_anti_rollback {
        AntiRollbackState {
            last_sequence: expected_seq + 1,
            last_exported_sequence: 0,
            min_release_sequence: verified.manifest.release_sequence,
            tail_hash: verified.capsule_digest.clone(),
            simulated: anti_rollback.is_simulated(),
        }
    } else {
        stored_state
            .clone()
            .expect("non-advancing commit requires existing anti-rollback state")
    };

    let tx = PendingActivationTx {
        format_version: PENDING_ACTIVATION_FORMAT_VERSION.to_string(),
        scope_id: scope_id.clone(),
        vendor_id: vendor_id.clone(),
        application_id: application_id.clone(),
        target_record: target_record.clone(),
        prev_release_sequence: prev_active.as_ref().map_or(0, |p| p.release_sequence),
        prev_active_digest: prev_active.as_ref().map(|p| p.capsule_digest.clone()),
        expected_anti_rollback_seq: expected_seq,
        next_anti_rollback_state: next_state.clone(),
        advance_anti_rollback,
    };
    let tx_bytes = serde_json::to_vec_pretty(&tx)?;
    if tx_bytes.len() > MAX_PENDING_TX_JOURNAL_BYTES {
        return Err(NsepError::RuntimeError(format!(
            "pending activation journal exceeds maximum size ({MAX_PENDING_TX_JOURNAL_BYTES} bytes)"
        )));
    }

    #[cfg(test)]
    if matches!(fault, Some(ActivationFaultPoint::BeforePendingTxWrite)) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault before pending activation journal write",
        )));
    }

    ensure_dir_nofollow(enclave_dir)?;
    ensure_private_dir_nofollow(&enclave_dir.join("deployments"))?;
    let pending_path = pending_activation_path(enclave_dir, &scope_id)?;
    write_atomic_replace_nofollow(&pending_path, &tx_bytes)?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(ActivationFaultPoint::AfterPendingTxBeforeAdvanceStore)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after pending activation journal write before AntiRollbackStore advance",
        )));
    }

    if advance_anti_rollback {
        // Authoritative atomic commit point for active release floor + digest.
        anti_rollback.advance_state(&scope_id, expected_seq, next_state)?;
    }

    #[cfg(test)]
    if matches!(
        fault,
        Some(ActivationFaultPoint::AfterAdvanceStoreBeforeSaveActive)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after AntiRollbackStore advance before ActiveDeploymentRecord save",
        )));
    }

    save_active_deployment_raw(enclave_dir, &target_record)?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(ActivationFaultPoint::AfterSaveActiveBeforeDeletePendingTx)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after ActiveDeploymentRecord save before pending activation cleanup",
        )));
    }

    remove_regular_file_nofollow(&pending_path)?;
    Ok(target_record)
}

#[allow(clippy::too_many_arguments)]
fn copy_verified_capsule_internal(
    src_dir: &Path,
    dest_dir: &Path,
    verified: &VerifiedCapsule,
    trust_store: &TrustStore,
    expected_identity: Option<&EnclaveInstanceIdentity>,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<ImportFaultPoint>,
    write_hook: Option<WriteCorruptionHook<'_>>,
) -> Result<usize> {
    limits.validate()?;
    verified.validate_with_limits(limits)?;
    if sha256_prefixed(&verified.manifest_bytes) != verified.capsule_digest {
        return Err(NsepError::IntegrityFailure(
            "verified manifest bytes do not match authenticated capsule_digest".to_string(),
        ));
    }
    ensure_regular_dir_no_symlink(src_dir)?;

    let allow_rel_prov = verified
        .verified_provenance
        .as_ref()
        .is_some_and(|p| p.signer_role == KeyRole::VendorRelease);
    let existing_policy = OfflineVerificationPolicy {
        allow_vendor_release_key_for_provenance: allow_rel_prov,
        ..OfflineVerificationPolicy::default()
    };

    // Never overwrite existing destinations; verify identical valid capsules idempotently,
    // merge authenticated enclave-bound approvals (`RR-009`) atomically, and fail closed on any
    // corrupt, mismatched, conflicting, or unexpected existing entry.
    match fs::symlink_metadata(dest_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing destination `{}`: must be a regular directory (not a symlink or non-directory)",
                    dest_dir.display()
                )));
            }
            open_dir_nofollow(dest_dir)?;
            let existing = verify_capsule_with_policy_internal(
                dest_dir,
                trust_store,
                None,
                None,
                &existing_policy,
                limits,
                #[cfg(test)]
                None,
            )?;
            if existing.manifest_sha256 != verified.manifest_sha256
                || existing.capsule_digest != verified.capsule_digest
            {
                return Err(NsepError::IntegrityFailure(format!(
                    "existing capsule at `{}` has digest `{}` (expected `{}`); refusing overwrite",
                    dest_dir.display(),
                    existing.capsule_digest,
                    verified.capsule_digest
                )));
            }
            let merged = merge_reimport_approvals_locked(
                src_dir,
                dest_dir,
                verified,
                &existing,
                trust_store,
                expected_identity,
                limits,
            )?;
            if merged > 0 {
                let _reverified = verify_capsule_with_policy_internal(
                    dest_dir,
                    trust_store,
                    None,
                    None,
                    &existing_policy,
                    limits,
                    #[cfg(test)]
                    None,
                )?;
            }
            return Ok(merged);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(NsepError::Io(e)),
    }

    let dest_parent = dest_dir.parent().ok_or_else(|| {
        NsepError::UnsafePath(format!(
            "destination `{}` must have a parent capsules directory",
            dest_dir.display()
        ))
    })?;
    ensure_private_dir_nofollow(dest_parent)?;

    #[cfg(test)]
    if matches!(fault, Some(ImportFaultPoint::BeforeCreateTempDirs)) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault before creating import temp staging directory",
        )));
    }

    let stage_tmp = create_private_temp_dir_nofollow(dest_parent, IMPORT_TMP_PREFIX)?;
    let stage_root = stage_tmp.path();
    verify_private_staging_dir(stage_root)?;

    let sig_dir = stage_root.join("signatures");
    let approvals_dir = stage_root.join("approvals");
    ensure_private_dir_nofollow(&sig_dir)?;
    ensure_private_dir_nofollow(&approvals_dir)?;
    verify_private_staging_dir(&sig_dir)?;
    verify_private_staging_dir(&approvals_dir)?;

    let mut dirs_to_sync = Vec::new();
    if verified.is_sealed() {
        let sealed_dir = stage_root.join("sealed");
        let sealed_sha_dir = sealed_dir.join("sha256");
        ensure_private_dir_nofollow(&sealed_dir)?;
        ensure_private_dir_nofollow(&sealed_sha_dir)?;
        verify_private_staging_dir(&sealed_dir)?;
        verify_private_staging_dir(&sealed_sha_dir)?;
        dirs_to_sync.push(sealed_sha_dir);
        dirs_to_sync.push(sealed_dir);
    } else {
        let payload_dir = stage_root.join("payload");
        let payload_sha_dir = payload_dir.join("sha256");
        ensure_private_dir_nofollow(&payload_dir)?;
        ensure_private_dir_nofollow(&payload_sha_dir)?;
        verify_private_staging_dir(&payload_dir)?;
        verify_private_staging_dir(&payload_sha_dir)?;
        dirs_to_sync.push(payload_sha_dir);
        dirs_to_sync.push(payload_dir);
    }

    #[cfg(test)]
    if matches!(fault, Some(ImportFaultPoint::FailDuringCreateDirs)) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault during staged capsule directory creation",
        )));
    }

    write_atomic_noclobber_nofollow(
        &stage_root.join("manifest.cbor"),
        &verified.manifest_bytes,
        false,
    )?;

    let sig_file = open_regular_file_nofollow(src_dir, "signatures/vendor.dsse.json")?;
    let sig_bytes = read_bounded_opened_file(
        &sig_file,
        "signatures/vendor.dsse.json",
        limits.max_dsse_envelope_bytes,
        BoundedReadKind::DsseEnvelope,
    )?;
    write_atomic_noclobber_nofollow(&sig_dir.join("vendor.dsse.json"), &sig_bytes, false)?;

    if let Some(v2) = &verified.manifest_v2 {
        if let Some(sc) = &v2.supply_chain {
            if let Some(sbom_ref) = &sc.sbom {
                let sc_dir = stage_root.join("supply_chain");
                ensure_private_dir_nofollow(&sc_dir)?;
                verify_private_staging_dir(&sc_dir)?;
                let sbom_file = open_regular_file_nofollow(src_dir, "supply_chain/sbom.json")?;
                let sbom_bytes = read_bounded_opened_file(
                    &sbom_file,
                    "supply_chain/sbom.json",
                    limits.max_sbom_bytes,
                    BoundedReadKind::SbomJson,
                )?;
                if sha256_hex(&sbom_bytes) != sbom_ref.sbom_sha256 {
                    return Err(NsepError::SupplyChainError(
                        "supply_chain/sbom.json digest mismatches manifest commitment during import"
                            .to_string(),
                    ));
                }
                write_atomic_noclobber_nofollow(&sc_dir.join("sbom.json"), &sbom_bytes, false)?;
                dirs_to_sync.push(sc_dir);
            }
            if sc.provenance_attached {
                let prov_file =
                    open_regular_file_nofollow(src_dir, "signatures/provenance.dsse.json")?;
                let prov_bytes = read_bounded_opened_file(
                    &prov_file,
                    "signatures/provenance.dsse.json",
                    limits.max_dsse_envelope_bytes,
                    BoundedReadKind::DsseEnvelope,
                )?;
                write_atomic_noclobber_nofollow(
                    &sig_dir.join("provenance.dsse.json"),
                    &prov_bytes,
                    false,
                )?;
            }
        }
    }

    #[cfg(test)]
    if matches!(
        fault,
        Some(ImportFaultPoint::AfterCopyManifestBeforePayloads)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after copying manifest before streaming payloads",
        )));
    }

    copy_payloads_to_stage(
        src_dir,
        stage_root,
        verified,
        limits,
        #[cfg(test)]
        fault,
        write_hook,
    )?;

    copy_approvals_to_stage(src_dir, &approvals_dir, limits)?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(ImportFaultPoint::CrashLeavingTempDirAfterCopyPayloads)
    ) {
        let _ = stage_tmp.keep();
        return Err(NsepError::Io(std::io::Error::other(
            "simulated abrupt crash leaving .import-tmp-* staging dir behind",
        )));
    }

    #[cfg(test)]
    if matches!(
        fault,
        Some(ImportFaultPoint::AfterStagePayloadsBeforeSelfVerify)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault before staged capsule self-verification",
        )));
    }

    let allow_release_prov = verified
        .verified_provenance
        .as_ref()
        .is_some_and(|p| p.signer_role == KeyRole::VendorRelease);
    let self_policy = OfflineVerificationPolicy {
        allow_vendor_release_key_for_provenance: allow_release_prov,
        ..OfflineVerificationPolicy::default()
    };
    // Verify complete internal consistency & expected capsule digest BEFORE publication.
    let staged_verified = verify_capsule_with_policy_internal(
        stage_root,
        trust_store,
        None,
        None,
        &self_policy,
        limits,
        #[cfg(test)]
        None,
    )?;
    if staged_verified.manifest_sha256 != verified.manifest_sha256
        || staged_verified.capsule_digest != verified.capsule_digest
        || staged_verified.manifest_bytes != verified.manifest_bytes
    {
        return Err(NsepError::IntegrityFailure(format!(
            "staged capsule `{}` failed pre-publish digest consistency check (got `{}`)",
            verified.capsule_digest, staged_verified.capsule_digest
        )));
    }

    #[cfg(test)]
    if matches!(fault, Some(ImportFaultPoint::AfterSelfVerifyBeforeSync)) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after staged verification before directory sync",
        )));
    }

    for dir in &dirs_to_sync {
        sync_dir_nofollow(dir)?;
    }
    sync_dir_nofollow(&sig_dir)?;
    sync_dir_nofollow(&approvals_dir)?;
    sync_dir_nofollow(stage_root)?;

    #[cfg(test)]
    if matches!(fault, Some(ImportFaultPoint::AfterSyncBeforePublish)) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after sync before atomic publication",
        )));
    }

    #[cfg(test)]
    if matches!(fault, Some(ImportFaultPoint::FailAtPublish)) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected failure during final capsule publication",
        )));
    }

    match publish_dir_noclobber_nofollow(stage_root, dest_dir) {
        Ok(()) => {
            let _ = stage_tmp.keep();
            sync_dir_nofollow(dest_parent)?;
            Ok(0)
        }
        Err(NsepError::Io(ref e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if let Ok(existing) = verify_capsule_with_policy_internal(
                dest_dir,
                trust_store,
                None,
                None,
                &self_policy,
                limits,
                #[cfg(test)]
                None,
            ) {
                if existing.manifest_sha256 == verified.manifest_sha256
                    && existing.capsule_digest == verified.capsule_digest
                {
                    let merged = merge_reimport_approvals_locked(
                        src_dir,
                        dest_dir,
                        verified,
                        &existing,
                        trust_store,
                        expected_identity,
                        limits,
                    )?;
                    if merged > 0 {
                        let _reverified = verify_capsule_with_policy_internal(
                            dest_dir,
                            trust_store,
                            None,
                            None,
                            &self_policy,
                            limits,
                            #[cfg(test)]
                            None,
                        )?;
                    }
                    return Ok(merged);
                }
            }
            Err(NsepError::IntegrityFailure(format!(
                "destination `{}` exists or appeared concurrently without matching verified capsule; refusing overwrite",
                dest_dir.display()
            )))
        }
        Err(e) => Err(e),
    }
}

fn copy_payloads_to_stage(
    src_dir: &Path,
    stage_root: &Path,
    verified: &VerifiedCapsule,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<ImportFaultPoint>,
    write_hook: Option<WriteCorruptionHook<'_>>,
) -> Result<()> {
    if verified.is_sealed() {
        let v2 = verified.manifest_v2.as_ref().ok_or_else(|| {
            NsepError::SealingError("sealed VerifiedCapsule missing manifest_v2".to_string())
        })?;
        if v2.sealed_payloads.len() > limits.max_capsule_payload_count {
            return Err(NsepError::InvalidManifest(format!(
                "sealed capsule payload count {} exceeds maximum ({})",
                v2.sealed_payloads.len(),
                limits.max_capsule_payload_count
            )));
        }
        let mut total_ct = 0u64;
        let mut copied_blobs: BTreeMap<String, (u64, String)> = BTreeMap::new();
        for desc in &v2.sealed_payloads {
            desc.validate(limits)?;
            let max_ct_total = limits.max_capsule_total_bytes.saturating_add(
                v2.sealed_payloads.len() as u64 * crate::sealing::AEAD_TAG_BYTES * 64,
            );
            total_ct = checked_accumulate_payload_bytes(
                total_ct,
                desc.ciphertext_size,
                max_ct_total,
                &desc.logical_path,
            )?;
            if let Some((prev_size, prev_sha)) = copied_blobs.get(&desc.content_address) {
                if *prev_size != desc.ciphertext_size || prev_sha != &desc.ciphertext_sha256 {
                    return Err(NsepError::IntegrityFailure(format!(
                        "conflicting duplicate sealed content_address `{}`",
                        desc.content_address
                    )));
                }
                continue;
            }
            let src_rel = format!("sealed/{}", desc.content_address);
            let mut src_blob = open_regular_file_nofollow(src_dir, &src_rel)?;
            let mut dst_blob = create_staged_file_nofollow(stage_root, &src_rel)?;

            #[cfg(test)]
            if matches!(fault, Some(ImportFaultPoint::FailDuringPayloadCopy)) {
                return Err(NsepError::Io(std::io::Error::other(
                    "injected fault while copying sealed capsule blob",
                )));
            }

            stream_copy_and_verify_with_hook(
                &mut src_blob,
                &mut dst_blob,
                desc.ciphertext_size,
                &desc.ciphertext_sha256,
                &desc.logical_path,
                write_hook,
            )?;
            set_staged_file_permissions(&dst_blob, false)?;
            copied_blobs.insert(
                desc.content_address.clone(),
                (desc.ciphertext_size, desc.ciphertext_sha256.clone()),
            );
        }
        return Ok(());
    }

    if verified.manifest.payloads.len() > limits.max_capsule_payload_count {
        return Err(NsepError::InvalidManifest(format!(
            "capsule payload count {} exceeds maximum ({})",
            verified.manifest.payloads.len(),
            limits.max_capsule_payload_count
        )));
    }

    let mut total_bytes = 0u64;
    let mut copied_blobs: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for entry in &verified.manifest.payloads {
        validate_single_payload_size(
            entry.size,
            limits.max_capsule_payload_file_bytes,
            &entry.logical_path,
        )?;
        total_bytes = checked_accumulate_payload_bytes(
            total_bytes,
            entry.size,
            limits.max_capsule_total_bytes,
            &entry.logical_path,
        )?;
        let norm_path = normalize_relative_path(&entry.logical_path)?;
        if norm_path != entry.logical_path {
            return Err(NsepError::UnsafePath(format!(
                "non-canonical payload path `{}`",
                entry.logical_path
            )));
        }
        validate_sha256_hex(&entry.sha256)?;
        let expected_addr = format!("sha256/{}", entry.sha256);
        if entry.content_address != expected_addr {
            return Err(NsepError::InvalidManifest(format!(
                "payload `{}` content_address mismatch",
                entry.logical_path
            )));
        }

        if let Some((prev_size, prev_sha)) = copied_blobs.get(&entry.content_address) {
            if *prev_size != entry.size || prev_sha != &entry.sha256 {
                return Err(NsepError::IntegrityFailure(format!(
                    "conflicting duplicate content_address `{}`",
                    entry.content_address
                )));
            }
            continue;
        }

        let src_rel = format!("payload/{}", entry.content_address);
        let mut src_blob = open_regular_file_nofollow(src_dir, &src_rel)?;
        let mut dst_blob = create_staged_file_nofollow(stage_root, &src_rel)?;

        #[cfg(test)]
        if matches!(fault, Some(ImportFaultPoint::FailDuringPayloadCopy)) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault while copying capsule payload",
            )));
        }

        stream_copy_and_verify_with_hook(
            &mut src_blob,
            &mut dst_blob,
            entry.size,
            &entry.sha256,
            &entry.logical_path,
            write_hook,
        )?;
        set_staged_file_permissions(&dst_blob, false)?;
        copied_blobs.insert(
            entry.content_address.clone(),
            (entry.size, entry.sha256.clone()),
        );
    }

    #[cfg(not(test))]
    let _ = ();

    Ok(())
}

fn copy_approvals_to_stage(
    src_dir: &Path,
    approvals_dest: &Path,
    limits: &ResourceLimits,
) -> Result<()> {
    let approvals_src = src_dir.join("approvals");
    if !approvals_src.exists() {
        return Ok(());
    }
    ensure_dir_nofollow(&approvals_src)?;

    let mut entries: Vec<_> =
        fs::read_dir(&approvals_src)?.collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());

    for (copied_approvals, entry) in entries.into_iter().enumerate() {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "refusing non-regular or symlink approval `{}`",
                path.display()
            )));
        }
        if path.extension().is_none_or(|e| e != "json") {
            return Err(NsepError::ApprovalRequired(format!(
                "unexpected non-json approval artifact `{}`",
                path.display()
            )));
        }
        if copied_approvals >= limits.max_approval_files_per_capsule {
            return Err(NsepError::ApprovalRequired(format!(
                "approvals/ exceeds maximum file limit ({})",
                limits.max_approval_files_per_capsule
            )));
        }
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.contains('/')
            || file_name.contains('\\')
        {
            return Err(NsepError::UnsafePath(format!(
                "unsafe approval filename `{file_name}`"
            )));
        }
        let rel = format!("approvals/{file_name}");
        let file = open_regular_file_nofollow(src_dir, &rel)?;
        let app_bytes = read_bounded_opened_file(
            &file,
            &rel,
            limits.max_enterprise_approval_bytes,
            BoundedReadKind::EnterpriseApproval,
        )?;
        write_atomic_noclobber_nofollow(&approvals_dest.join(file_name), &app_bytes, false)?;
    }
    Ok(())
}

/// Validates and atomically merges new `approvals/*.json` artifacts on idempotent re-import (`RR-009`).
///
/// All candidate incoming approvals are verified in full (layout, bounded read, DSSE `EnterpriseApproval`
/// signature & role, `TrustStore` authorization, local `expected_identity` binding when initialized,
/// and non-conflict across both filenames and canonical approver+identity digests) BEFORE any file is
/// written into `dest_dir/approvals/` via same-directory `write_atomic_noclobber_nofollow` + `fsync`.
#[allow(clippy::too_many_arguments)]
fn merge_reimport_approvals_locked(
    src_dir: &Path,
    dest_dir: &Path,
    verified: &VerifiedCapsule,
    existing: &VerifiedCapsule,
    trust_store: &TrustStore,
    expected_identity: Option<&EnclaveInstanceIdentity>,
    limits: &ResourceLimits,
) -> Result<usize> {
    let approvals_src = src_dir.join("approvals");
    match fs::symlink_metadata(&approvals_src) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => ensure_dir_nofollow(&approvals_src)?,
    }
    let approvals_dest = dest_dir.join("approvals");
    ensure_dir_nofollow(&approvals_dest)?;

    let mut existing_files_by_name: BTreeMap<String, String> = BTreeMap::new();
    let mut existing_entries: Vec<_> =
        fs::read_dir(&approvals_dest)?.collect::<std::result::Result<Vec<_>, _>>()?;
    existing_entries.sort_by_key(|e| e.file_name());
    for entry in existing_entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "refusing non-regular or symlink existing approval `{}`",
                p.display()
            )));
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if p.extension().is_none_or(|e| e != "json") || fname.starts_with('.') {
            return Err(NsepError::ApprovalRequired(format!(
                "unexpected existing file `{}` in `{}`",
                fname,
                approvals_dest.display()
            )));
        }
        let rel = format!("approvals/{fname}");
        let f = open_regular_file_nofollow(dest_dir, &rel)?;
        let bytes = read_bounded_opened_file(
            &f,
            &rel,
            limits.max_enterprise_approval_bytes,
            BoundedReadKind::EnterpriseApproval,
        )?;
        existing_files_by_name.insert(fname, sha256_prefixed(&bytes));
    }

    let mut existing_signer_digests: BTreeMap<(String, String, String, u64), String> =
        BTreeMap::new();
    for (app, _) in &existing.verified_approvals {
        let cbor = to_canonical_cbor(app)?;
        let dig = sha256_prefixed(&cbor);
        let key = (
            app.enterprise_id.clone(),
            app.approved_by_key_id.clone(),
            app.enclave_identity_key_id.clone(),
            app.enclave_identity_generation,
        );
        existing_signer_digests.insert(key, dig);
    }

    let mut incoming_entries: Vec<_> =
        fs::read_dir(&approvals_src)?.collect::<std::result::Result<Vec<_>, _>>()?;
    incoming_entries.sort_by_key(|e| e.file_name());

    let mut to_write: Vec<(String, Vec<u8>)> = Vec::new();
    let mut incoming_signer_digests = existing_signer_digests;

    for entry in incoming_entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "refusing non-regular or symlink approval `{}`",
                p.display()
            )));
        }
        if p.extension().is_none_or(|e| e != "json") {
            return Err(NsepError::ApprovalRequired(format!(
                "unexpected non-json approval artifact `{}`",
                p.display()
            )));
        }
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if file_name.is_empty()
            || file_name.starts_with('.')
            || file_name == "."
            || file_name == ".."
            || file_name.contains('/')
            || file_name.contains('\\')
        {
            return Err(NsepError::UnsafePath(format!(
                "unsafe approval filename `{file_name}`"
            )));
        }
        let rel = format!("approvals/{file_name}");
        let file = open_regular_file_nofollow(src_dir, &rel)?;
        let app_bytes = read_bounded_opened_file(
            &file,
            &rel,
            limits.max_enterprise_approval_bytes,
            BoundedReadKind::EnterpriseApproval,
        )?;
        let incoming_sha = sha256_prefixed(&app_bytes);
        if let Some(existing_sha) = existing_files_by_name.get(&file_name) {
            if existing_sha == &incoming_sha {
                continue;
            }
            return Err(NsepError::IntegrityFailure(format!(
                "conflicting approval artifact `{file_name}` already exists in `{}` with different content",
                approvals_dest.display()
            )));
        }

        let env = Envelope::from_json(&app_bytes).map_err(|e| NsepError::Dsse(e.to_string()))?;
        if env.payload_type != ENTERPRISE_APPROVAL_PAYLOAD_TYPE {
            return Err(NsepError::ApprovalRequired(format!(
                "refusing to merge non-v2 approval payload type `{}` during capsule re-import",
                env.payload_type
            )));
        }
        let (approval, artifact) = verify_and_decode_cbor_dsse::<EnterpriseApproval>(
            &env,
            ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
            trust_store,
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            None,
        )?;
        approval.validate_against(&verified.manifest, &verified.manifest_sha256)?;
        if !artifact.accepted_records.iter().any(|r| {
            r.entity_id == approval.enterprise_id && r.key_id == approval.approved_by_key_id
        }) {
            return Err(NsepError::TrustViolation(format!(
                "approval key does not match enterprise_id `{}` and approved_by_key_id `{}`",
                approval.enterprise_id, approval.approved_by_key_id
            )));
        }
        if let Some(target_id) = expected_identity {
            approval.validate_enclave_binding(target_id)?;
        }
        let signer_key = (
            approval.enterprise_id.clone(),
            approval.approved_by_key_id.clone(),
            approval.enclave_identity_key_id.clone(),
            approval.enclave_identity_generation,
        );
        let cbor_dig = sha256_prefixed(&to_canonical_cbor(&approval)?);
        if let Some(prev_dig) = incoming_signer_digests.get(&signer_key) {
            if prev_dig == &cbor_dig {
                return Err(NsepError::IntegrityFailure(format!(
                    "duplicate enterprise approval `{file_name}` for already-present approver `{}` on enclave `{}`",
                    approval.approved_by_key_id, approval.enclave_identity_key_id
                )));
            }
            return Err(NsepError::IntegrityFailure(format!(
                "conflicting enterprise approval `{file_name}` for approver `{}` and enclave identity `{}` (gen {})",
                approval.approved_by_key_id,
                approval.enclave_identity_key_id,
                approval.enclave_identity_generation
            )));
        }
        incoming_signer_digests.insert(signer_key, cbor_dig);
        to_write.push((file_name, app_bytes));
    }

    if existing_files_by_name.len().saturating_add(to_write.len())
        > limits.max_approval_files_per_capsule
    {
        return Err(NsepError::ApprovalRequired(format!(
            "merged approvals/ would exceed maximum file limit ({})",
            limits.max_approval_files_per_capsule
        )));
    }
    if to_write.is_empty() {
        return Ok(0);
    }

    for (file_name, app_bytes) in &to_write {
        write_atomic_noclobber_nofollow(&approvals_dest.join(file_name), app_bytes, false)?;
    }
    sync_dir_nofollow(&approvals_dest)?;
    Ok(to_write.len())
}

fn extract_verified_capsule_sbom_components(
    capsule_dir: &Path,
    verified: &VerifiedCapsule,
    limits: &ResourceLimits,
) -> Result<Vec<SbomComponentDescriptor>> {
    if verified.verified_sbom.is_none() {
        return Ok(Vec::new());
    }
    let sbom_file = open_regular_file_nofollow(capsule_dir, "supply_chain/sbom.json")?;
    let sbom_bytes = read_bounded_opened_file(
        &sbom_file,
        "supply_chain/sbom.json",
        limits.max_sbom_bytes,
        BoundedReadKind::SbomJson,
    )?;
    let expected_ref = verified
        .manifest_v2
        .as_ref()
        .and_then(|v2| v2.supply_chain.as_ref())
        .and_then(|sc| sc.sbom.as_ref());
    let (_validated, components) = extract_sbom_components(&sbom_bytes, expected_ref, limits)?;
    Ok(components)
}

fn assess_verified_capsule_against_feed(
    capsule_dir: &Path,
    verified: &VerifiedCapsule,
    feed: Option<&VerifiedVulnerabilityFeed>,
    trusted_epoch_s: Option<u64>,
    max_feed_age_s: Option<u64>,
    limits: &ResourceLimits,
) -> Result<VulnerabilityAssessment> {
    if verified.verified_sbom.is_none() {
        return Ok(match feed {
            None => assess_sbom_against_feed(&[], None, trusted_epoch_s, max_feed_age_s),
            Some(vf) => VulnerabilityAssessment {
                assessed: false,
                feed_present: true,
                feed_id: Some(vf.bundle.feed_id.clone()),
                feed_sequence: Some(vf.bundle.feed_sequence),
                feed_digest: Some(vf.feed_digest.clone()),
                source_origin: Some(vf.bundle.source_origin.clone()),
                upstream_source_verified: vf.bundle.upstream_source_verified,
                freshness_status: compute_feed_freshness(vf, trusted_epoch_s, max_feed_age_s),
                total_components: 0,
                affected_count: 0,
                fixed_count: 0,
                not_affected_count: 0,
                unknown_count: 0,
                unmatched_count: 0,
                findings: Vec::new(),
            },
        });
    }
    let components = extract_verified_capsule_sbom_components(capsule_dir, verified, limits)?;
    Ok(assess_sbom_against_feed(
        &components,
        feed,
        trusted_epoch_s,
        max_feed_age_s,
    ))
}

fn parse_optional_max_feed_age_s(meta: &BTreeMap<String, String>) -> Result<Option<u64>> {
    match meta.get("max_feed_age_s") {
        None => Ok(None),
        Some(raw) => raw.parse::<u64>().map(Some).map_err(|e| {
            NsepError::PolicyError(format!(
                "invalid policy metadata.max_feed_age_s `{raw}`: {e}"
            ))
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_enclave_policy_and_record_assurance_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity: Option<&EnclaveInstanceIdentity>,
    stage: &str,
    runtime_mode: &str,
    verified: &VerifiedCapsule,
    capsule_dir: &Path,
    host_caps: PolicyHostCapabilityInput,
    options: &ControlPlaneOptions<'_>,
    expected_bundle_id: Option<&str>,
    limits: &ResourceLimits,
    enforce_decision: bool,
) -> Result<Option<Phase2dEvaluationReport>> {
    let Some(id) = identity else {
        if policy_dir(enclave_dir).exists() {
            return Err(NsepError::PolicyError(
                "enclave policy directory exists without initialized enclave identity".to_string(),
            ));
        }
        if options.assurance_signer.is_some() {
            return Err(NsepError::AssuranceError(
                "generating signed assurance evidence requires initialized enclave identity"
                    .to_string(),
            ));
        }
        return Ok(None);
    };

    let (enforcement_mode, active_policy_opt) =
        load_enforced_active_policy_locked(lock, enclave_dir, trust_store, id, limits)?;
    let max_feed_age_s = active_policy_opt
        .as_ref()
        .map(|p| parse_optional_max_feed_age_s(&p.bundle.metadata))
        .transpose()?
        .flatten();
    let active_feed =
        load_active_vulnerability_feed_locked(lock, enclave_dir, trust_store, id, limits)?;
    let vuln_assessment = assess_verified_capsule_against_feed(
        capsule_dir,
        verified,
        active_feed.as_ref(),
        options.trusted_epoch_s,
        max_feed_age_s,
        limits,
    )?;

    let Some(active_policy) = active_policy_opt.as_ref() else {
        if options.assurance_signer.is_some() {
            return Err(NsepError::AssuranceError(
                "generating signed EnterpriseAssuranceEvidenceV1 requires an installed active enterprise policy bundle"
                    .to_string(),
            ));
        }
        return Ok(Some(Phase2dEvaluationReport {
            enforcement_mode,
            policy_evaluated: false,
            policy_result: None,
            vulnerability_assessment: vuln_assessment,
            assurance_bundle_path: None,
            assurance_evidence_digest: None,
        }));
    };

    if let Some(req_bundle_id) = expected_bundle_id {
        if active_policy.bundle.bundle_id != req_bundle_id {
            return Err(NsepError::PolicyError(format!(
                "active policy bundle `{}` does not match expected `{req_bundle_id}`",
                active_policy.bundle.bundle_id
            )));
        }
    }

    let vuln_input = vuln_assessment.to_policy_input();
    let feed_fresh_ok = active_feed.is_some()
        && options.trusted_epoch_s.is_some()
        && vuln_assessment.freshness_status == "verified_fresh";
    let eval_input = build_policy_evaluation_input(
        stage,
        runtime_mode,
        verified,
        host_caps.clone(),
        vuln_input.clone(),
        options.trusted_epoch_s,
        feed_fresh_ok,
    );
    let result = evaluate_policy_bundle(active_policy, &eval_input, limits)?;

    let mut assurance_bundle_path = None;
    let mut assurance_evidence_digest = None;
    if let Some(signer) = options.assurance_signer {
        if !lock.is_exclusive() {
            return Err(NsepError::LockError(
                "recording signed assurance evidence requires exclusive enclave lock".to_string(),
            ));
        }
        let prefix = options
            .evidence_id_prefix
            .filter(|s| !s.is_empty())
            .unwrap_or("oort-ev");
        let short_dig = &verified.manifest_sha256[..12];
        let ev_id = format!("{prefix}-{stage}-{short_dig}");
        let (path, ev_verified) = persist_signed_assurance_evidence_locked(
            lock,
            enclave_dir,
            trust_store,
            id,
            signer,
            &ev_id,
            stage,
            runtime_mode,
            verified,
            vuln_input,
            &result,
            host_caps,
            PolicyTimeInput {
                trusted_time_available: options.trusted_epoch_s.is_some(),
                trusted_epoch_s: options.trusted_epoch_s,
                freshness_verified: eval_input.time.freshness_verified,
            },
            limits,
            #[cfg(test)]
            None,
        )?;
        assurance_bundle_path = Some(path);
        assurance_evidence_digest = Some(ev_verified.evidence_digest);
    }

    if enforce_decision && !result.decision.allows_execution(&result.obligations) {
        let unmet_obs: Vec<String> = result
            .obligations
            .iter()
            .filter(|o| o.mandatory && !o.satisfied)
            .map(|o| o.id.clone())
            .collect();
        return Err(NsepError::PolicyError(format!(
            "enterprise policy `{}` v{} (seq {}) rejected `{}` with decision `{}` (reasons: {}; unmet mandatory obligations: {})",
            result.bundle_id,
            result.policy_version,
            result.policy_sequence,
            stage,
            result.decision.as_str(),
            result.reason_codes.join(", "),
            if unmet_obs.is_empty() {
                "none".to_string()
            } else {
                unmet_obs.join(", ")
            }
        )));
    }

    Ok(Some(Phase2dEvaluationReport {
        enforcement_mode,
        policy_evaluated: true,
        policy_result: Some(result),
        vulnerability_assessment: vuln_assessment,
        assurance_bundle_path,
        assurance_evidence_digest,
    }))
}

fn load_enclave_identity_locked_verified(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    expected_enclave_id: Option<&str>,
) -> Result<EnclaveInstanceIdentity> {
    if let Some(cli_id) = expected_enclave_id {
        validate_non_empty_identifier("enclave_id", cli_id)?;
    }
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TrustViolation(format!(
                "enclave directory `{}` does not exist; initialize enclave identity first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => ensure_dir_nofollow(enclave_dir)?,
    }
    let identity_provider =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store_locked(
            lock,
            enclave_dir,
            trust_store,
        )?;
    let identity = identity_provider.instance_identity()?;
    if let Some(cli_enclave_id) = expected_enclave_id {
        if cli_enclave_id != identity.enclave_id {
            return Err(NsepError::TrustViolation(format!(
                "CLI --enclave-id `{cli_enclave_id}` cannot override persisted enclave identity `{}`",
                identity.enclave_id
            )));
        }
    }
    Ok(identity)
}

/// Configures the enterprise policy enforcement posture on `enclave_dir` under Level-0
/// `TrustStore` lock and Level-1 exclusive enclave lock.
pub fn configure_enclave_policy_mode_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    mode: PolicyEnforcementMode,
) -> Result<EnclavePolicyConfig> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    configure_enclave_policy_mode_locked(&lock_proof, enclave_dir, &identity, mode, &limits)
}

/// Installs a DSSE-signed enterprise Rego policy bundle into `<enclave_dir>/policy/` atomically
/// and crash-consistently under Level-0 `TrustStore` lock and Level-1 exclusive enclave lock.
pub fn install_policy_bundle_at_trust_store_path(
    bundle_path: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    enforce_mode: Option<PolicyEnforcementMode>,
) -> Result<InstalledPolicySummary> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    install_policy_bundle_locked(
        &lock_proof,
        bundle_path,
        enclave_dir,
        locked_ts.store(),
        &identity,
        enforce_mode,
        &limits,
        #[cfg(test)]
        None,
    )
}

/// Lists installed policy bundles, current policy rollback floor, and enforcement mode on `enclave_dir`.
pub fn list_installed_policies_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
) -> Result<(
    PolicyEnforcementMode,
    Option<PolicyRollbackState>,
    Vec<InstalledPolicySummary>,
)> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    list_installed_policies_locked(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        &identity,
        &limits,
    )
}

/// Returns the active enforced policy bundle (if installed) and posture on `enclave_dir`.
pub fn show_active_policy_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
) -> Result<(PolicyEnforcementMode, Option<VerifiedPolicyBundle>)> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    load_enforced_active_policy_locked(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        &identity,
        &limits,
    )
}

/// Atomically imports a DSSE-signed offline OSV vulnerability feed into `<enclave_dir>/vuln_feeds/`.
pub fn import_vulnerability_feed_at_trust_store_path(
    feed_path: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
) -> Result<InstalledVulnFeedSummary> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    import_vulnerability_feed_locked(
        &lock_proof,
        feed_path,
        enclave_dir,
        locked_ts.store(),
        &identity,
        &limits,
    )
}

/// Lists archived and active signed offline vulnerability feeds on `enclave_dir`.
pub fn list_installed_vulnerability_feeds_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
) -> Result<(
    Option<InstalledVulnFeedSummary>,
    Vec<InstalledVulnFeedSummary>,
)> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    list_installed_vulnerability_feeds_locked(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        &identity,
        &limits,
    )
}

/// Assesses a capsule's verified SBOM components against either an explicit offline OSV feed or
/// the enclave's active installed feed.
pub fn assess_capsule_vulnerabilities_at_trust_store_path(
    capsule_dir: &Path,
    enclave_dir: Option<&Path>,
    explicit_feed_path: Option<&Path>,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    trusted_epoch_s: Option<u64>,
    max_feed_age_s: Option<u64>,
) -> Result<VulnerabilityAssessment> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_regular_dir_no_symlink(capsule_dir)?;

    let explicit_feed = explicit_feed_path
        .map(|p| verify_vulnerability_feed_path(p, locked_ts.store(), None, &limits))
        .transpose()?;

    if let Some(enc_dir) = enclave_dir {
        ensure_dir_nofollow(enc_dir)?;
        let lock = acquire_enclave_lock(enc_dir, LockMode::Shared, default_lock_wait())?;
        let lock_proof = lock.proof();
        let identity = load_enclave_identity_locked_verified(
            &lock_proof,
            enc_dir,
            locked_ts.store(),
            expected_enclave_id,
        )?;
        let policy = OfflineVerificationPolicy::default();
        let verified = verify_capsule_with_policy_internal(
            capsule_dir,
            locked_ts.store(),
            Some(&identity),
            None,
            &policy,
            &limits,
            #[cfg(test)]
            None,
        )?;
        let enclave_feed = if explicit_feed.is_none() {
            load_active_vulnerability_feed_locked(
                &lock_proof,
                enc_dir,
                locked_ts.store(),
                &identity,
                &limits,
            )?
        } else {
            None
        };
        let feed_ref = explicit_feed.as_ref().or(enclave_feed.as_ref());
        assess_verified_capsule_against_feed(
            capsule_dir,
            &verified,
            feed_ref,
            trusted_epoch_s,
            max_feed_age_s,
            &limits,
        )
    } else {
        let verified = verify_capsule_with_policy(
            capsule_dir,
            locked_ts.store(),
            None,
            None,
            &OfflineVerificationPolicy::default(),
            &limits,
        )?;
        assess_verified_capsule_against_feed(
            capsule_dir,
            &verified,
            explicit_feed.as_ref(),
            trusted_epoch_s,
            max_feed_age_s,
            &limits,
        )
    }
}

/// Deterministically evaluates a capsule against either `enclave_dir`'s active installed policy or
/// an explicit DSSE-signed policy bundle, optionally generating signed assurance evidence if
/// `options.assurance_signer` is supplied.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_capsule_against_enclave_policy_at_trust_store_path(
    capsule_dir: &Path,
    enclave_dir: Option<&Path>,
    explicit_policy_path: Option<&Path>,
    explicit_feed_path: Option<&Path>,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    stage: &str,
    runtime_mode: &str,
    host_caps: Option<PolicyHostCapabilityInput>,
    options: &ControlPlaneOptions<'_>,
) -> Result<Phase2dEvaluationReport> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_regular_dir_no_symlink(capsule_dir)?;
    let hc = host_caps.unwrap_or_else(PolicyHostCapabilityInput::not_evaluated);

    if let Some(pol_path) = explicit_policy_path {
        if options.assurance_signer.is_some() && enclave_dir.is_none() {
            return Err(NsepError::AssuranceError(
                "generating durable enclave assurance evidence requires --enclave-dir".to_string(),
            ));
        }
        let pol = verify_policy_bundle_path(pol_path, locked_ts.store(), None, &limits)?;
        let feed = explicit_feed_path
            .map(|p| {
                verify_vulnerability_feed_path(
                    p,
                    locked_ts.store(),
                    Some(&pol.bundle.enterprise_id),
                    &limits,
                )
            })
            .transpose()?;
        let verified = verify_capsule_with_policy(
            capsule_dir,
            locked_ts.store(),
            None,
            options.recipient_provider,
            &options.policy,
            &limits,
        )?;
        let max_feed_age_s = parse_optional_max_feed_age_s(&pol.bundle.metadata)?;
        let vuln = assess_verified_capsule_against_feed(
            capsule_dir,
            &verified,
            feed.as_ref(),
            options.trusted_epoch_s,
            max_feed_age_s,
            &limits,
        )?;
        let vuln_in = vuln.to_policy_input();
        let feed_fresh_ok = feed.is_some()
            && options.trusted_epoch_s.is_some()
            && vuln.freshness_status == "verified_fresh";
        let eval_in = build_policy_evaluation_input(
            stage,
            runtime_mode,
            &verified,
            hc,
            vuln_in,
            options.trusted_epoch_s,
            feed_fresh_ok,
        );
        let res = evaluate_policy_bundle(&pol, &eval_in, &limits)?;
        return Ok(Phase2dEvaluationReport {
            enforcement_mode: PolicyEnforcementMode::Enforced,
            policy_evaluated: true,
            policy_result: Some(res),
            vulnerability_assessment: vuln,
            assurance_bundle_path: None,
            assurance_evidence_digest: None,
        });
    }

    let enc_dir = enclave_dir.ok_or_else(|| {
        NsepError::PolicyError(
            "policy evaluation requires either --enclave-dir or --policy".to_string(),
        )
    })?;
    ensure_dir_nofollow(enc_dir)?;
    let lock_mode = if options.assurance_signer.is_some() {
        LockMode::Exclusive
    } else {
        LockMode::Shared
    };
    let lock = acquire_enclave_lock(enc_dir, lock_mode, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enc_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    let verified = verify_capsule_with_policy_internal(
        capsule_dir,
        locked_ts.store(),
        Some(&identity),
        options.recipient_provider,
        &options.policy,
        &limits,
        #[cfg(test)]
        None,
    )?;
    evaluate_enclave_policy_and_record_assurance_locked(
        &lock_proof,
        enc_dir,
        locked_ts.store(),
        Some(&identity),
        stage,
        runtime_mode,
        &verified,
        capsule_dir,
        hc,
        options,
        None,
        &limits,
        false,
    )?
    .ok_or_else(|| NsepError::PolicyError("no policy evaluation report produced".to_string()))
}

/// Evaluates `capsule_dir` against the enclave's active policy and vulnerability feed and persists
/// a signed `EnterpriseAssuranceEvidenceV1` DSSE bundle atomically under `<enclave_dir>/assurance/`.
#[allow(clippy::too_many_arguments)]
pub fn generate_signed_assurance_evidence_at_trust_store_path(
    capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
    stage: &str,
    runtime_mode: &str,
    signer: &dyn KeyCustodyProvider,
    evidence_id_prefix: Option<&str>,
    trusted_epoch_s: Option<u64>,
    policy_options: &OfflineVerificationPolicy,
) -> Result<(PathBuf, VerifiedAssuranceEvidence)> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_regular_dir_no_symlink(capsule_dir)?;
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    let verified = verify_capsule_with_policy_internal(
        capsule_dir,
        locked_ts.store(),
        Some(&identity),
        None,
        policy_options,
        &limits,
        #[cfg(test)]
        None,
    )?;
    let opts = ControlPlaneOptions {
        policy: policy_options.clone(),
        recipient_provider: None,
        trusted_epoch_s,
        assurance_signer: Some(signer),
        evidence_id_prefix,
    };
    let rep = evaluate_enclave_policy_and_record_assurance_locked(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        Some(&identity),
        stage,
        runtime_mode,
        &verified,
        capsule_dir,
        PolicyHostCapabilityInput::not_evaluated(),
        &opts,
        None,
        &limits,
        false,
    )?
    .ok_or_else(|| {
        NsepError::AssuranceError("assurance generation produced no report".to_string())
    })?;
    let bpath = rep.assurance_bundle_path.ok_or_else(|| {
        NsepError::AssuranceError("assurance generation produced no bundle path".to_string())
    })?;
    let expectations = AssuranceVerifyExpectations {
        expected_enterprise_id: Some(&identity.enterprise_id),
        expected_capsule_digest: Some(&verified.capsule_digest),
        expected_policy_digest: None,
        expected_vuln_feed_digest: None,
    };
    let ev = verify_assurance_evidence_path(&bpath, locked_ts.store(), &expectations, &limits)?;
    Ok((bpath, ev))
}

/// Lists and verifies all stored signed Enterprise Assurance Evidence Bundles on `enclave_dir`.
pub fn list_assurance_evidence_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
    expected_enclave_id: Option<&str>,
) -> Result<Vec<(PathBuf, VerifiedAssuranceEvidence)>> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_dir_nofollow(enclave_dir)?;
    let lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let lock_proof = lock.proof();
    let identity = load_enclave_identity_locked_verified(
        &lock_proof,
        enclave_dir,
        locked_ts.store(),
        expected_enclave_id,
    )?;
    if lock_proof.is_exclusive() {
        let _ = reconcile_pending_assurance_locked(
            &lock_proof,
            enclave_dir,
            locked_ts.store(),
            &identity,
            &limits,
        )?;
    }
    let adir = assurance_dir(enclave_dir);
    let mut out = Vec::new();
    if adir.exists() {
        check_no_intermediate_user_symlinks(&adir)?;
        ensure_dir_nofollow(&adir)?;
        let expectations = AssuranceVerifyExpectations {
            expected_enterprise_id: Some(&identity.enterprise_id),
            ..AssuranceVerifyExpectations::default()
        };
        let mut entries: Vec<_> =
            fs::read_dir(&adir)?.collect::<std::result::Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with('.') || fname == "evidence_seq.json" {
                continue;
            }
            if fname.ends_with(".dsse.json") {
                let ev =
                    verify_assurance_evidence_path(&p, locked_ts.store(), &expectations, &limits)?;
                out.push((p, ev));
            }
        }
    }
    out.sort_by_key(|(_, e)| e.evidence.evaluation_sequence);
    Ok(out)
}

/// Verifies and atomically exports a signed Enterprise Assurance Evidence Bundle without
/// following symlinks or accidentally clobbering existing files unless `overwrite` is `true`.
pub fn export_assurance_evidence_at_trust_store_path(
    bundle_path: &Path,
    out_path: &Path,
    trust_store_path: &Path,
    enclave_dir_for_identity: Option<&Path>,
    overwrite: bool,
) -> Result<VerifiedAssuranceEvidence> {
    let limits = ResourceLimits::default();
    limits.validate()?;
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    if let Some(enc_dir) = enclave_dir_for_identity {
        ensure_dir_nofollow(enc_dir)?;
        let lock = acquire_enclave_lock(enc_dir, LockMode::Shared, default_lock_wait())?;
        let identity =
            load_enclave_identity_locked_verified(&lock.proof(), enc_dir, locked_ts.store(), None)?;
        let exp = AssuranceVerifyExpectations {
            expected_enterprise_id: Some(&identity.enterprise_id),
            ..AssuranceVerifyExpectations::default()
        };
        export_assurance_evidence_file(
            bundle_path,
            out_path,
            locked_ts.store(),
            &exp,
            overwrite,
            &limits,
        )
    } else {
        export_assurance_evidence_file(
            bundle_path,
            out_path,
            locked_ts.store(),
            &AssuranceVerifyExpectations::default(),
            overwrite,
            &limits,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::{approve_capsule, pack_capsule, verify_capsule_for_enclave, PackRequest};
    use crate::manifest::ExecutionRequirements;
    use crate::providers::{
        FileAntiRollbackStore, LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider,
    };
    use crate::trust::{KeyRole, TrustDomain};

    #[test]
    fn mid_stream_write_corruption_triggers_destination_digest_failure_and_cleans_up_staging() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let vendor = LocalSoftwareKeyProvider::generate(
            "v1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-x",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-x",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
        let cap = root.join("cap");
        pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: "app-x".to_string(),
                vendor_id: "vendor-x".to_string(),
                application_version: "0.1.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "run.sh".to_string(),
                )),
            },
            &vendor,
        )
        .unwrap();
        let enclave_dir = root.join("enclave");
        let enclave_id =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-x", "enclave-x")
                .unwrap();
        let target_id = enclave_id.instance_identity().unwrap();
        approve_capsule(&cap, &store, &ent, &target_id, "ok").unwrap();

        let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
        let imp = import_capsule(&cap, &enclave_dir, &store, &anti_rb).unwrap();
        let verified =
            verify_capsule_for_enclave(&imp.enclave_capsule_dir, &store, &enclave_id, true)
                .unwrap();

        // Pre-create a private `0o700` staging root with an unrelated directory to confirm cleanup
        // does not touch it, and verify staging fails closed if called with a Shared lock.
        let staging_root = enclave_dir.join("staging");
        ensure_private_dir_nofollow(&staging_root).unwrap();
        ensure_private_dir_nofollow(&staging_root.join("unrelated-existing")).unwrap();

        let shared_lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Shared, default_lock_wait()).unwrap();
        let shared_err = stage_verified_payloads(
            &shared_lock.proof(),
            &imp.enclave_capsule_dir,
            &enclave_dir,
            &verified,
        )
        .expect_err("Shared lock must not allow staging");
        assert!(matches!(shared_err, NsepError::LockError(_)));
        drop(shared_lock);

        let excl_lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait()).unwrap();

        // Simulate deterministic write corruption during streaming copy.
        let corrupt_hook = |buf: &mut [u8]| {
            if !buf.is_empty() {
                buf[0] ^= 0x5A;
            }
        };
        let err = stage_verified_payloads_with_hook(
            &excl_lock.proof(),
            &imp.enclave_capsule_dir,
            &enclave_dir,
            &verified,
            Some(&corrupt_hook),
        )
        .expect_err("destination corruption must be rejected");
        assert!(matches!(err, NsepError::IntegrityFailure(_)));

        // Staging root must have only `unrelated-existing`, no leftover `stage-*` partial dir.
        let entries: Vec<String> = fs::read_dir(&staging_root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["unrelated-existing".to_string()]);
        drop(excl_lock);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let weak_dir = root.join("enclave-weak-staging");
            let weak_arb = FileAntiRollbackStore::new(weak_dir.join("anti_rollback")).unwrap();
            let weak_id =
                LocalSoftwareEnclaveIdentityProvider::initialize(&weak_dir, "ent-x", "enclave-x")
                    .unwrap();
            approve_capsule(
                &cap,
                &store,
                &ent,
                &weak_id.instance_identity().unwrap(),
                "ok-weak",
            )
            .unwrap();
            let weak_imp = import_capsule(&cap, &weak_dir, &store, &weak_arb).unwrap();
            let weak_verified =
                verify_capsule_for_enclave(&weak_imp.enclave_capsule_dir, &store, &weak_id, true)
                    .unwrap();
            let weak_staging = weak_dir.join("staging");
            fs::create_dir(&weak_staging).unwrap();
            fs::set_permissions(&weak_staging, fs::Permissions::from_mode(0o755)).unwrap();
            let weak_lock =
                acquire_enclave_lock(&weak_dir, LockMode::Exclusive, default_lock_wait()).unwrap();
            let weak_err = stage_verified_payloads(
                &weak_lock.proof(),
                &weak_imp.enclave_capsule_dir,
                &weak_dir,
                &weak_verified,
            )
            .expect_err("pre-existing 0o755 staging root must be rejected");
            assert!(matches!(weak_err, NsepError::UnsafePath(_)));
        }
    }

    #[test]
    fn stage_verified_payloads_rejects_post_verify_tampering_symlinks_and_bad_entrypoint() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let vendor = LocalSoftwareKeyProvider::generate(
            "v-st",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-st",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-st",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-st",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("run.sh"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(src.join("data.bin"), b"payload-data-0123456789").unwrap();
        let cap = root.join("cap");
        pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: "app-st".to_string(),
                vendor_id: "vendor-st".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "run.sh".to_string(),
                )),
            },
            &vendor,
        )
        .unwrap();
        let enclave_dir = root.join("enclave");
        let enclave_id =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-st", "enclave-st")
                .unwrap();
        approve_capsule(
            &cap,
            &store,
            &ent,
            &enclave_id.instance_identity().unwrap(),
            "st-ok",
        )
        .unwrap();
        let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
        let imp = import_capsule(&cap, &enclave_dir, &store, &anti_rb).unwrap();
        let verified =
            verify_capsule_for_enclave(&imp.enclave_capsule_dir, &store, &enclave_id, true)
                .unwrap();

        let staging_root = enclave_dir.join("staging");
        ensure_private_dir_nofollow(&staging_root).unwrap();
        ensure_private_dir_nofollow(&staging_root.join("keep-unrelated")).unwrap();
        let lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait()).unwrap();

        // 1. Post-verify byte modification & truncation inside payload blob rejected.
        let second = verified
            .manifest
            .payloads
            .iter()
            .find(|p| p.logical_path == "data.bin")
            .unwrap();
        let second_blob = imp
            .enclave_capsule_dir
            .join("payload")
            .join(&second.content_address);
        let orig_second = fs::read(&second_blob).unwrap();

        let mut flipped = orig_second.clone();
        flipped[0] ^= 0xFF;
        fs::write(&second_blob, &flipped).unwrap();
        assert!(matches!(
            stage_verified_payloads(
                &lock.proof(),
                &imp.enclave_capsule_dir,
                &enclave_dir,
                &verified
            )
            .unwrap_err(),
            NsepError::IntegrityFailure(_)
        ));

        fs::write(&second_blob, &orig_second[..4]).unwrap();
        assert!(matches!(
            stage_verified_payloads(
                &lock.proof(),
                &imp.enclave_capsule_dir,
                &enclave_dir,
                &verified
            )
            .unwrap_err(),
            NsepError::IntegrityFailure(_)
        ));
        fs::write(&second_blob, &orig_second).unwrap();

        // 2. Unrelated directory inside staging/ remains untouched, no leftover stage-* dirs.
        let remaining: Vec<String> = fs::read_dir(&staging_root)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec!["keep-unrelated".to_string()]);

        // 3. Bad entrypoint rejected before staging dir creation.
        let mut bad_entry_verified = verified.clone();
        bad_entry_verified
            .manifest
            .execution_requirements
            .entrypoint = Some("nonexistent/payload.sh".to_string());
        assert!(matches!(
            stage_verified_payloads(
                &lock.proof(),
                &imp.enclave_capsule_dir,
                &enclave_dir,
                &bad_entry_verified,
            )
            .unwrap_err(),
            NsepError::InvalidManifest(_)
        ));

        // 4. Symlinked payload blob rejected cleanly.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            fs::remove_file(&second_blob).unwrap();
            symlink("/etc/hosts", &second_blob).unwrap();
            assert!(matches!(
                stage_verified_payloads(
                    &lock.proof(),
                    &imp.enclave_capsule_dir,
                    &enclave_dir,
                    &verified,
                )
                .unwrap_err(),
                NsepError::UnsafePath(_)
            ));
        }
    }
}

#[cfg(test)]
mod audit_008_tests {
    use super::*;
    use crate::capsule::{
        approve_capsule, pack_capsule, verify_capsule, verify_capsule_for_enclave, PackRequest,
    };
    use crate::manifest::ExecutionRequirements;
    use crate::providers::{
        AntiRollbackState, FileAntiRollbackStore, LocalSoftwareEnclaveIdentityProvider,
        LocalSoftwareKeyProvider, SimulatedAttestationProvider, SimulatedWorkloadRuntime,
    };
    use crate::trust::{KeyRole, TrustDomain};

    fn setup_fixture() -> (
        TempDir,
        PathBuf,
        LocalSoftwareKeyProvider,
        LocalSoftwareKeyProvider,
        TrustStore,
    ) {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let vendor = LocalSoftwareKeyProvider::generate(
            "vendor-008-k1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-008",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "ent-008-k1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "enclave-008",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();
        (tmp, root, vendor, ent, store)
    }

    fn build_cap(
        root: &Path,
        name: &str,
        vendor: &LocalSoftwareKeyProvider,
        ent: Option<(
            &TrustStore,
            &LocalSoftwareKeyProvider,
            &EnclaveInstanceIdentity,
        )>,
        seq: u64,
    ) -> (PathBuf, String) {
        let src = root.join(format!("src-{name}"));
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("run.sh"),
            format!("#!/bin/sh\necho \"audit-008-{name}-seq-{seq}\"\n"),
        )
        .unwrap();
        fs::write(
            src.join("weights.bin"),
            vec![(seq & 0xFF) as u8; 128 * 1024],
        )
        .unwrap();
        let cap = root.join(format!("cap-{name}"));
        let packed = pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: "app-008".to_string(),
                vendor_id: "vendor-008".to_string(),
                application_version: format!("0.{seq}.0"),
                release_sequence: seq,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "run.sh".to_string(),
                )),
            },
            vendor,
        )
        .unwrap();
        if let Some((store, signer, target_id)) = ent {
            approve_capsule(&cap, store, signer, target_id, "approved").unwrap();
        }
        (cap, packed.capsule_digest)
    }

    #[test]
    fn import_fault_points_leave_no_partial_capsule_and_preserve_existing_capsules() {
        let (_tmp, root, vendor, ent, store) = setup_fixture();
        let enclave = root.join("enclave");
        let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
            &enclave,
            "enclave-008",
            "enclave-008",
        )
        .unwrap();
        let target_id = enclave_id.instance_identity().unwrap();
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();

        // Import baseline valid capsule A cleanly first.
        let (cap_a, dig_a) = build_cap(&root, "a", &vendor, Some((&store, &ent, &target_id)), 1);
        let imp_a = import_capsule(&cap_a, &enclave, &store, &anti_rb).unwrap();
        assert!(imp_a.enclave_capsule_dir.exists());

        // Package distinct capsule B (seq = 2) and inject every non-crash failure point.
        let (cap_b, dig_b) = build_cap(&root, "b", &vendor, Some((&store, &ent, &target_id)), 2);
        let b_sha = dig_b.strip_prefix("sha256:").unwrap();
        let b_dest = enclave.join("capsules").join(b_sha);
        let b_inv = enclave.join("imports").join(format!("{b_sha}.json"));

        for fault in [
            ImportFaultPoint::BeforeCreateTempDirs,
            ImportFaultPoint::FailDuringCreateDirs,
            ImportFaultPoint::AfterCopyManifestBeforePayloads,
            ImportFaultPoint::FailDuringPayloadCopy,
            ImportFaultPoint::AfterStagePayloadsBeforeSelfVerify,
            ImportFaultPoint::AfterSelfVerifyBeforeSync,
            ImportFaultPoint::AfterSyncBeforePublish,
            ImportFaultPoint::FailAtPublish,
        ] {
            let err = import_capsule_internal(
                &cap_b,
                &enclave,
                &store,
                &anti_rb,
                &ResourceLimits::default(),
                Some(fault),
                None,
            )
            .expect_err("fault point must fail import");
            let _ = err;
            assert!(
                !b_dest.exists(),
                "no incomplete capsule dir visible after {fault:?}"
            );
            assert!(
                !b_inv.exists(),
                "no inventory record visible after {fault:?}"
            );
            // No leftover .import-tmp-* directories remain after normal error cleanup.
            let caps_entries: Vec<String> = fs::read_dir(enclave.join("capsules"))
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            let a_sha = dig_a.strip_prefix("sha256:").unwrap().to_string();
            assert_eq!(caps_entries, vec![a_sha]);
        }

        // Write-hook stream corruption during import fails verification/copy and leaves clean store.
        let corrupt_hook = |buf: &mut [u8]| {
            if !buf.is_empty() {
                buf[0] ^= 0x55;
            }
        };
        let hook_err = import_capsule_internal(
            &cap_b,
            &enclave,
            &store,
            &anti_rb,
            &ResourceLimits::default(),
            None,
            Some(&corrupt_hook),
        )
        .expect_err("stream corruption during import must fail");
        assert!(matches!(hook_err, NsepError::IntegrityFailure(_)));
        assert!(!b_dest.exists());
        assert!(!b_inv.exists());

        // Pre-existing valid capsule A remains 100% verifiable and intact.
        verify_capsule(&imp_a.enclave_capsule_dir, &store, true).unwrap();
        verify_capsule_for_enclave(&imp_a.enclave_capsule_dir, &store, &enclave_id, true).unwrap();
    }

    #[test]
    fn import_interruption_recovery_and_temp_isolation() {
        let (_tmp, root, vendor, ent, store) = setup_fixture();
        let enclave = root.join("enclave");
        let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
            &enclave,
            "enclave-008",
            "enclave-008",
        )
        .unwrap();
        let target_id = enclave_id.instance_identity().unwrap();
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
        let rt = SimulatedWorkloadRuntime;
        let (cap_v1, dig_v1) = build_cap(&root, "v1", &vendor, Some((&store, &ent, &target_id)), 1);
        let v1_sha = dig_v1.strip_prefix("sha256:").unwrap();

        // Transition 1: Abrupt crash before publication leaves `.import-tmp-*` in `capsules/`.
        import_capsule_internal(
            &cap_v1,
            &enclave,
            &store,
            &anti_rb,
            &ResourceLimits::default(),
            Some(ImportFaultPoint::CrashLeavingTempDirAfterCopyPayloads),
            None,
        )
        .unwrap_err();

        let leftover: Vec<_> = fs::read_dir(enclave.join("capsules"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftover.len(), 1);
        assert!(leftover[0].starts_with(IMPORT_TMP_PREFIX));

        // Abandoned temp directory cannot be mistaken for an imported capsule or deployed.
        assert!(load_imported_capsule(&enclave, &dig_v1).unwrap().is_none());
        assert!(list_imported_capsules(&enclave).unwrap().is_empty());
        assert!(matches!(
            deploy_capsule(&dig_v1, &enclave, &store, &enclave_id, &att, &anti_rb, &rt)
                .unwrap_err(),
            NsepError::IntegrityFailure(_)
        ));
        assert_eq!(
            active_release_floor(&enclave, &anti_rb, "vendor-008", "app-008").unwrap(),
            0
        );

        // Recovery cleans abandoned temp dir cleanly.
        let rep1 = recover_imported_capsules(&enclave, &store).unwrap();
        assert_eq!(rep1.removed_temp_dirs, 1);
        assert_eq!(rep1.verified_capsules, 0);
        assert_eq!(fs::read_dir(enclave.join("capsules")).unwrap().count(), 0);

        // Transition 2: Crash AFTER atomic capsule publication, BEFORE inventory write.
        import_capsule_internal(
            &cap_v1,
            &enclave,
            &store,
            &anti_rb,
            &ResourceLimits::default(),
            Some(ImportFaultPoint::AfterPublishBeforeInventoryWrite),
            None,
        )
        .unwrap_err();

        assert!(enclave.join("capsules").join(v1_sha).exists());
        assert!(load_imported_capsule(&enclave, &dig_v1).unwrap().is_none());

        // Recovery reconciles missing inventory metadata from the verified capsule dir.
        let rep2 = recover_imported_capsules(&enclave, &store).unwrap();
        assert_eq!(rep2.verified_capsules, 1);
        assert_eq!(rep2.reconciled_records, 1);
        let inv = load_imported_capsule(&enclave, &dig_v1)
            .unwrap()
            .expect("inventory backfilled by recovery");
        assert_eq!(inv.release_sequence, 1);
        assert_eq!(inv.capsule_digest, dig_v1);
    }

    #[test]
    fn activation_commit_crash_recovery_guarantees_floor_and_active_consistency() {
        let (_tmp, root, vendor, ent, store) = setup_fixture();
        let enclave = root.join("enclave");
        let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
            &enclave,
            "enclave-008",
            "enclave-008",
        )
        .unwrap();
        let target_id = enclave_id.instance_identity().unwrap();
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
        let rt = SimulatedWorkloadRuntime;

        let (cap_v1, dig_v1) = build_cap(&root, "v1", &vendor, Some((&store, &ent, &target_id)), 1);
        let (cap_v2, dig_v2) = build_cap(&root, "v2", &vendor, Some((&store, &ent, &target_id)), 2);
        import_capsule(&cap_v1, &enclave, &store, &anti_rb).unwrap();
        import_capsule(&cap_v2, &enclave, &store, &anti_rb).unwrap();

        // 1. Initial deployment crash BEFORE pending journal or BEFORE AntiRollbackStore commit.
        for fault in [
            ActivationFaultPoint::BeforePendingTxWrite,
            ActivationFaultPoint::AfterPendingTxBeforeAdvanceStore,
        ] {
            deploy_capsule_internal(
                &dig_v1,
                &enclave,
                &store,
                &enclave_id,
                &att,
                &anti_rb,
                &rt,
                &ResourceLimits::default(),
                Some(fault),
            )
            .unwrap_err();

            if matches!(
                fault,
                ActivationFaultPoint::AfterPendingTxBeforeAdvanceStore
            ) {
                assert!(
                    load_active_deployment(&enclave, "vendor-008", "app-008").is_err(),
                    "unresolved journal must block silent stale active reads"
                );
                let rep = recover_active_deployment(
                    &enclave,
                    &store,
                    &enclave_id,
                    &anti_rb,
                    "vendor-008",
                    "app-008",
                )
                .unwrap();
                assert!(rep.aborted_uncommitted);
                assert!(!rep.rolled_forward);
                assert_eq!(rep.active_release_floor, 0);
                assert!(rep.active_deployment.is_none());
            } else {
                assert_eq!(
                    active_release_floor(&enclave, &anti_rb, "vendor-008", "app-008").unwrap(),
                    0
                );
            }
        }

        // 2. Crash AFTER AntiRollbackStore commit BEFORE saving ActiveDeploymentRecord (0 -> 1).
        deploy_capsule_internal(
            &dig_v1,
            &enclave,
            &store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt,
            &ResourceLimits::default(),
            Some(ActivationFaultPoint::AfterAdvanceStoreBeforeSaveActive),
        )
        .unwrap_err();

        // Pending activation blocks stale read cleanly, then recovery rolls forward to v1 atomically.
        assert!(load_active_deployment(&enclave, "vendor-008", "app-008").is_err());
        let rec1 = recover_active_deployment(
            &enclave,
            &store,
            &enclave_id,
            &anti_rb,
            "vendor-008",
            "app-008",
        )
        .unwrap();
        assert!(rec1.rolled_forward);
        assert_eq!(rec1.active_release_floor, 1);
        assert_eq!(rec1.active_deployment.unwrap().capsule_digest, dig_v1);

        // 3. Upgrade 1 -> 2 crash AFTER AntiRollbackStore commit BEFORE ActiveDeploymentRecord save:
        // Attempting rollback to v1 immediately automatically reconciles forward to v2 and rejects v1!
        deploy_capsule_internal(
            &dig_v2,
            &enclave,
            &store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt,
            &ResourceLimits::default(),
            Some(ActivationFaultPoint::AfterAdvanceStoreBeforeSaveActive),
        )
        .unwrap_err();
        let rb_err = deploy_capsule(&dig_v1, &enclave, &store, &enclave_id, &att, &anti_rb, &rt)
            .expect_err(
                "rollback after committed floor must fail even if crash interrupted save_active",
            );
        assert!(matches!(rb_err, NsepError::AntiRollbackViolation(_)));
        let active_v2 = load_active_deployment(&enclave, "vendor-008", "app-008")
            .unwrap()
            .expect("active rolled forward to v2");
        assert_eq!(active_v2.release_sequence, 2);
        assert_eq!(active_v2.capsule_digest, dig_v2);

        // 4. Crash AfterSaveActiveBeforeDeletePendingTx on v3 also cleans up idempotently.
        let (cap_v3, dig_v3) = build_cap(&root, "v3", &vendor, Some((&store, &ent, &target_id)), 3);
        import_capsule(&cap_v3, &enclave, &store, &anti_rb).unwrap();
        deploy_capsule_internal(
            &dig_v3,
            &enclave,
            &store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt,
            &ResourceLimits::default(),
            Some(ActivationFaultPoint::AfterSaveActiveBeforeDeletePendingTx),
        )
        .unwrap_err();
        let rec3 = recover_active_deployment(
            &enclave,
            &store,
            &enclave_id,
            &anti_rb,
            "vendor-008",
            "app-008",
        )
        .unwrap();
        assert!(rec3.rolled_forward);
        assert_eq!(rec3.active_release_floor, 3);
        assert_eq!(rec3.active_deployment.unwrap().capsule_digest, dig_v3);

        // 5. Contradictory state without pending journal (store ahead without matching active) fails closed.
        let bad_enclave = root.join("bad-contradictory");
        let bad_id = LocalSoftwareEnclaveIdentityProvider::initialize(
            &bad_enclave,
            "enclave-008",
            "enclave-008",
        )
        .unwrap();
        let bad_rb = FileAntiRollbackStore::new(bad_enclave.join("anti_rollback")).unwrap();
        let scope = release_scope_id("vendor-008", "app-008").unwrap();
        bad_rb
            .advance_state(
                &scope,
                0,
                AntiRollbackState {
                    last_sequence: 1,
                    last_exported_sequence: 0,
                    min_release_sequence: 2,
                    tail_hash: dig_v2,
                    simulated: true,
                },
            )
            .unwrap();
        assert!(matches!(
            recover_active_deployment(
                &bad_enclave,
                &store,
                &bad_id,
                &bad_rb,
                "vendor-008",
                "app-008"
            )
            .unwrap_err(),
            NsepError::AntiRollbackViolation(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn umask_0022_import_and_staging_dirs_are_0700() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        if std::env::var_os("OORT_UMASK022_WORKER").is_none() {
            let exe = std::env::current_exe().expect("locate test binary");
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg("umask 0022 && exec \"$1\" \"control_plane::audit_008_tests::umask_0022_import_and_staging_dirs_are_0700\" --exact --nocapture")
                .arg("oort-umask022-harness")
                .arg(&exe)
                .env("OORT_UMASK022_WORKER", "1")
                .output()
                .expect("spawn umask 0022 subprocess");
            assert!(
                out.status.success(),
                "umask 0022 subprocess failed ({}):\nstdout:{}\nstderr:{}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("UMASK_0022_WORKER_VERIFIED"),
                "worker confirmation missing in stdout:\n{stdout}"
            );
            return;
        }

        let (_tmp, root, vendor, ent, store) = setup_fixture();

        // 1. Prove the child process truly runs with umask 0022 (ordinary mkdir -> 0755)
        //    and verify_private_staging_dir still rejects 0755 directories.
        let plain_probe = root.join("plain_umask_probe");
        fs::create_dir(&plain_probe).unwrap();
        let probe_mode = fs::symlink_metadata(&plain_probe)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            probe_mode, 0o755,
            "subprocess expected umask 0022 (mkdir should produce 0755, got {probe_mode:03o})"
        );
        assert!(matches!(
            verify_private_staging_dir(&plain_probe).unwrap_err(),
            NsepError::UnsafePath(_)
        ));

        // 2. Initialize enclave and prepare an approved capsule.
        let enclave = root.join("enclave-umask022");
        let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
            &enclave,
            "enclave-008",
            "enclave-008",
        )
        .unwrap();
        let target_id = enclave_id.instance_identity().unwrap();
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let (cap, _dig) = build_cap(&root, "umask", &vendor, Some((&store, &ent, &target_id)), 1);

        // 3. Simulate crash right after copying into `.import-tmp-*` under umask 0022:
        //    `.import-tmp-*` and all subdirectories must be exact 0700 from creation.
        let _crash_err = import_capsule_internal(
            &cap,
            &enclave,
            &store,
            &anti_rb,
            &ResourceLimits::default(),
            Some(ImportFaultPoint::CrashLeavingTempDirAfterCopyPayloads),
            None,
        )
        .expect_err("crash injection should leave .import-tmp-* behind");

        let capsules_dir = enclave.join("capsules");
        let mut import_tmps = Vec::new();
        for entry in fs::read_dir(&capsules_dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(IMPORT_TMP_PREFIX) {
                import_tmps.push(entry.path());
            }
        }
        assert_eq!(
            import_tmps.len(),
            1,
            "expected 1 left-behind .import-tmp-* dir"
        );
        let tmp_path = &import_tmps[0];
        let tmp_mode = fs::symlink_metadata(tmp_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            tmp_mode, 0o700,
            ".import-tmp-* must be created 0700 under umask 0022 (got {tmp_mode:03o})"
        );
        for sub in ["payload", "payload/sha256", "signatures", "approvals"] {
            let sub_mode = fs::symlink_metadata(tmp_path.join(sub))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                sub_mode, 0o700,
                "staged subdir `{sub}` must be 0700 under umask 0022 (got {sub_mode:03o})"
            );
        }

        // Safe recovery cleans up `.import-tmp-*`.
        let rec = recover_imported_capsules(&enclave, &store).unwrap();
        assert_eq!(rec.removed_temp_dirs, 1);
        assert!(!tmp_path.exists());

        // 4. Full import + stage_verified_payloads under umask 0022 succeed and keep `stage-*` 0700.
        let imp = import_capsule(&cap, &enclave, &store, &anti_rb).unwrap();
        assert!(imp.enclave_capsule_dir.exists());
        let verified =
            verify_capsule_for_enclave(&imp.enclave_capsule_dir, &store, &enclave_id, true)
                .unwrap();
        {
            let lock =
                acquire_enclave_lock(&enclave, LockMode::Exclusive, default_lock_wait()).unwrap();
            let staged = stage_verified_payloads(
                &lock.proof(),
                &imp.enclave_capsule_dir,
                &enclave,
                &verified,
            )
            .unwrap();
            let stage_mode = fs::symlink_metadata(staged.path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                stage_mode, 0o700,
                "staging stage-* dir must be 0700 under umask 0022 (got {stage_mode:03o})"
            );
            let staged_path = staged.path().to_path_buf();
            drop(staged);
            assert!(
                !staged_path.exists(),
                "dropping StagedWorkload must clean up stage-* via remove_dir_tree_nofollow"
            );
        }

        // 5. Parent symlink rejection in create_private_temp_dir_nofollow.
        let link_parent = root.join("symlink_parent");
        symlink(&plain_probe, &link_parent).unwrap();
        assert!(matches!(
            create_private_temp_dir_nofollow(&link_parent, ".import-tmp-").unwrap_err(),
            NsepError::UnsafePath(_)
        ));

        println!("UMASK_0022_WORKER_VERIFIED");
    }
}

#[cfg(test)]
mod audit_010_recovery_tests {
    use super::*;
    use crate::capsule::{approve_capsule, pack_capsule, PackRequest};
    use crate::manifest::ExecutionRequirements;
    use crate::providers::{
        FileAntiRollbackStore, LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider,
        SimulatedAttestationProvider, SimulatedWorkloadRuntime,
    };
    use crate::trust::{KeyRole, TrustDomain};

    #[test]
    fn recovery_rejects_pending_activation_and_active_record_after_identity_rotation() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let vendor = LocalSoftwareKeyProvider::generate(
            "v-rec-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-rec",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-rec-1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-rec",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let enclave = root.join("enclave-rec");
        let id1 = LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "ent-rec", "enc-rec")
            .unwrap();
        let pub1 = id1.instance_identity().unwrap();
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let att = SimulatedAttestationProvider::for_enclave(&pub1).unwrap();
        let rt = SimulatedWorkloadRuntime;

        let src = root.join("src-v1");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("run.sh"), b"#!/bin/sh\necho rec\n").unwrap();
        let cap1 = root.join("cap-v1");
        let packed1 = pack_capsule(
            &PackRequest {
                source_dir: src.clone(),
                output_dir: cap1.clone(),
                application_id: "app-rec".to_string(),
                vendor_id: "vendor-rec".to_string(),
                application_version: "0.1.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "run.sh".to_string(),
                )),
            },
            &vendor,
        )
        .unwrap();
        approve_capsule(&cap1, &store, &ent, &pub1, "approved for g1").unwrap();
        import_capsule(&cap1, &enclave, &store, &anti_rb).unwrap();

        // Scenario A: Crash AFTER AntiRollbackStore advance BEFORE ActiveDeploymentRecord save,
        // then rotate identity g1 -> g2 before recovery!
        deploy_capsule_internal(
            &packed1.capsule_digest,
            &enclave,
            &store,
            &id1,
            &att,
            &anti_rb,
            &rt,
            &ResourceLimits::default(),
            Some(ActivationFaultPoint::AfterAdvanceStoreBeforeSaveActive),
        )
        .unwrap_err();

        let id2 = LocalSoftwareEnclaveIdentityProvider::rotate_identity(
            &enclave,
            &store,
            &ent,
            "rotation during pending activation",
        )
        .unwrap();

        // Recovery under g2 MUST fail closed rather than silently rolling forward g1's pending tx!
        assert!(matches!(
            recover_active_deployment(&enclave, &store, &id2, &anti_rb, "vendor-rec", "app-rec")
                .unwrap_err(),
            NsepError::ApprovalRequired(_) | NsepError::TrustViolation(_)
        ));
        assert!(load_active_deployment(&enclave, "vendor-rec", "app-rec").is_err());

        // Also even re-approving cap1 for g2 must still fail deploy if stale g1 pending journal
        // remains unresolved (fail-closed pending identity continuity)!
        let imp_cap1_dir = enclave
            .join("capsules")
            .join(packed1.capsule_digest.strip_prefix("sha256:").unwrap());
        let pub2 = id2.instance_identity().unwrap();
        approve_capsule(&imp_cap1_dir, &store, &ent, &pub2, "reapproved g2").unwrap();
        assert!(matches!(
            deploy_capsule(
                &packed1.capsule_digest,
                &enclave,
                &store,
                &id2,
                &att,
                &anti_rb,
                &rt
            )
            .unwrap_err(),
            NsepError::ApprovalRequired(_) | NsepError::TrustViolation(_)
        ));

        // Scenario B: Clean committed activation under g1 followed by rotation g1 -> g2 ->
        // recover_active_deployment MUST fail closed until re-approved or updated under g2!
        let enclave_b = root.join("enclave-clean-rot");
        let bid1 = LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_b, "ent-rec", "enc-b")
            .unwrap();
        let bpub1 = bid1.instance_identity().unwrap();
        let b_arb = FileAntiRollbackStore::new(enclave_b.join("anti_rollback")).unwrap();
        let b_att = SimulatedAttestationProvider::for_enclave(&bpub1).unwrap();
        let cap_b1 = root.join("cap-b1");
        let packed_b1 = pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap_b1.clone(),
                application_id: "app-rec-b".to_string(),
                vendor_id: "vendor-rec".to_string(),
                application_version: "0.1.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "run.sh".to_string(),
                )),
            },
            &vendor,
        )
        .unwrap();
        approve_capsule(&cap_b1, &store, &ent, &bpub1, "approved b1").unwrap();
        import_capsule(&cap_b1, &enclave_b, &store, &b_arb).unwrap();
        deploy_capsule(
            &packed_b1.capsule_digest,
            &enclave_b,
            &store,
            &bid1,
            &b_att,
            &b_arb,
            &rt,
        )
        .unwrap();

        let bid2 = LocalSoftwareEnclaveIdentityProvider::rotate_identity(
            &enclave_b,
            &store,
            &ent,
            "scheduled rotation",
        )
        .unwrap();
        let bpub2 = bid2.instance_identity().unwrap();

        // Active deployment recovery under g2 must fail closed while active record/approval are g1!
        assert!(matches!(
            recover_active_deployment(&enclave_b, &store, &bid2, &b_arb, "vendor-rec", "app-rec-b")
                .unwrap_err(),
            NsepError::ApprovalRequired(_)
        ));

        // Explicit re-approval + re-deploy under g2 updates ActiveDeploymentRecord to g2 cleanly,
        // after which recovery succeeds!
        let imp_b1_dir = enclave_b
            .join("capsules")
            .join(packed_b1.capsule_digest.strip_prefix("sha256:").unwrap());
        approve_capsule(&imp_b1_dir, &store, &ent, &bpub2, "reapproved for g2").unwrap();
        deploy_capsule(
            &packed_b1.capsule_digest,
            &enclave_b,
            &store,
            &bid2,
            &b_att,
            &b_arb,
            &rt,
        )
        .unwrap();
        let rec_ok =
            recover_active_deployment(&enclave_b, &store, &bid2, &b_arb, "vendor-rec", "app-rec-b")
                .unwrap();
        assert_eq!(
            rec_ok
                .active_deployment
                .unwrap()
                .enclave_identity_generation,
            2
        );
    }

    #[test]
    fn rr008_pending_activation_after_rotation_fails_import_and_floor_and_rr005_cleans_temps() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let vendor = LocalSoftwareKeyProvider::generate(
            "v-008r",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-r",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-008r",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-r",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let enclave_dir = root.join("enclave-r8");
        let id1 =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-r", "enclave-r8")
                .unwrap();
        let pub1 = id1.instance_identity().unwrap();
        let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
        let att1 = SimulatedAttestationProvider::for_enclave(&pub1).unwrap();
        let rt = SimulatedWorkloadRuntime;

        let make_cap = |tag: &str, seq: u64| {
            let src = root.join(format!("src-{tag}"));
            fs::create_dir_all(&src).unwrap();
            fs::write(src.join("run.sh"), format!("#!/bin/sh\necho {tag}\n")).unwrap();
            let cap = root.join(format!("cap-{tag}"));
            let sum = pack_capsule(
                &PackRequest {
                    source_dir: src,
                    output_dir: cap.clone(),
                    application_id: "app-r8".to_string(),
                    vendor_id: "vendor-r".to_string(),
                    application_version: format!("1.0.{seq}"),
                    release_sequence: seq,
                    execution_requirements: ExecutionRequirements::simulated_demo(Some(
                        "run.sh".to_string(),
                    )),
                },
                &vendor,
            )
            .unwrap();
            (cap, sum.capsule_digest)
        };

        let (cap1, dig1) = make_cap("r1", 1);
        approve_capsule(&cap1, &store, &ent, &pub1, "rel1").unwrap();
        import_capsule(&cap1, &enclave_dir, &store, &arb).unwrap();

        // Simulate crash mid-deploy at g1 leaving PendingActivationTx on disk before commit.
        let deploy_lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait()).unwrap();
        let crash_err = deploy_capsule_locked(
            &deploy_lock,
            &dig1,
            &enclave_dir,
            &store,
            &id1,
            &att1,
            &arb,
            &rt,
            &ResourceLimits::default(),
            Some(ActivationFaultPoint::AfterPendingTxBeforeAdvanceStore),
        )
        .unwrap_err();
        assert!(matches!(crash_err, NsepError::Io(_)));
        drop(deploy_lock);

        let scope = release_scope_id("vendor-r", "app-r8").unwrap();
        let pending_tx_path = pending_activation_path(&enclave_dir, &scope).unwrap();
        assert!(pending_tx_path.exists());

        // Rotate identity g1 -> g2 without reconciling deployment first.
        let id2 = LocalSoftwareEnclaveIdentityProvider::rotate_identity(
            &enclave_dir,
            &store,
            &ent,
            "rot",
        )
        .unwrap();
        let pub2 = id2.instance_identity().unwrap();

        // Prepare release 2 bound to g2.
        let (cap2, _) = make_cap("r2", 2);
        approve_capsule(&cap2, &store, &ent, &pub2, "rel2").unwrap();

        // RR-008: BOTH active_release_floor AND import_capsule MUST fail closed WITHOUT deleting
        // or silently rolling forward the g1 PendingActivationTx!
        let floor_err = active_release_floor(&enclave_dir, &arb, "vendor-r", "app-r8").unwrap_err();
        assert!(matches!(floor_err, NsepError::ApprovalRequired(_)));
        assert!(
            pending_tx_path.exists(),
            "active_release_floor must never delete identity-mismatched PendingActivationTx"
        );

        let imp_err = import_capsule(&cap2, &enclave_dir, &store, &arb).unwrap_err();
        assert!(matches!(imp_err, NsepError::ApprovalRequired(_)));
        assert!(
            pending_tx_path.exists(),
            "import_capsule must never delete identity-mismatched PendingActivationTx"
        );

        // Clean g1 pending tx using recover_active_deployment under g1 only? Under g2 it also rejects!
        // Remove the simulated g1 pending tx only after verifying RR-008 preservation, then test
        // RR-005 recovery cleanup of orphaned staging/stage-* and anti_rollback/.state-tmp-*!
        remove_regular_file_nofollow(&pending_tx_path).unwrap();
        let staging_dir = enclave_dir.join("staging");
        ensure_private_dir_nofollow(&staging_dir).unwrap();
        ensure_private_dir_nofollow(&staging_dir.join("stage-orphaned-1")).unwrap();
        fs::write(staging_dir.join("stage-orphaned-1").join("blob"), b"abc").unwrap();
        ensure_private_dir_nofollow(&staging_dir.join("keep-custom")).unwrap();
        let arb_orphan = enclave_dir.join("anti_rollback").join(".state-tmp-legacy");
        fs::write(&arb_orphan, b"partial").unwrap();

        let rec =
            recover_local_enclave_deployment(&enclave_dir, &store, "vendor-r", "app-r8").unwrap();
        assert_eq!(rec.cleaned_staging_dirs, 1);
        assert_eq!(rec.cleaned_anti_rollback_temps, 1);
        assert!(!staging_dir.join("stage-orphaned-1").exists());
        assert!(staging_dir.join("keep-custom").exists());
        assert!(!arb_orphan.exists());
    }

    #[test]
    fn workstream_d_metering_before_activation_crash_preserves_floor_and_at_least_once_semantics() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let vendor = LocalSoftwareKeyProvider::generate(
            "v-wd",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-wd",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-wd",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-wd",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let enclave_dir = root.join("enclave-wd");
        let id =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-wd", "enclave-wd")
                .unwrap();
        let pub_id = id.instance_identity().unwrap();
        let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
        let att = SimulatedAttestationProvider::for_enclave(&pub_id).unwrap();
        let rt = crate::providers::SimulatedWorkloadRuntime;

        let src = root.join("src-wd");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("run.sh"), b"#!/bin/sh\necho wd\n").unwrap();
        let cap = root.join("cap-wd");
        let sum = crate::capsule::pack_capsule(
            &crate::capsule::PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: "app-wd".to_string(),
                vendor_id: "vendor-wd".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: crate::manifest::ExecutionRequirements::simulated_demo(
                    Some("run.sh".to_string()),
                ),
            },
            &vendor,
        )
        .unwrap();
        crate::capsule::approve_capsule(&cap, &store, &ent, &pub_id, "wd").unwrap();
        import_capsule(&cap, &enclave_dir, &store, &arb).unwrap();

        // Crash AFTER metering event recorded during deploy BEFORE activation PendingActivationTx:
        let deploy_lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait()).unwrap();
        let crash = deploy_capsule_locked(
            &deploy_lock,
            &sum.capsule_digest,
            &enclave_dir,
            &store,
            &id,
            &att,
            &arb,
            &rt,
            &ResourceLimits::default(),
            Some(ActivationFaultPoint::BeforePendingTxWrite),
        )
        .unwrap_err();
        assert!(matches!(crash, NsepError::Io(_)));
        drop(deploy_lock);

        // Activation floor remains 0 (no release committed), while durable execution metering already
        // recorded seq=1 (at-least-once metering semantics prior to activation commit).
        assert_eq!(
            active_release_floor(&enclave_dir, &arb, "vendor-wd", "app-wd").unwrap(),
            0
        );
        let ledger = UsageLedger::open_scoped(&enclave_dir, "vendor-wd", "app-wd").unwrap();
        assert_eq!(ledger.read_and_verify().unwrap().len(), 1);

        // Retrying deploy succeeds cleanly, commits release floor = 1, and records seq=2 cleanly.
        let ok = deploy_for_local_enclave(
            &sum.capsule_digest,
            &enclave_dir,
            &store,
            Some("enclave-wd"),
            &rt,
        )
        .unwrap();
        assert_eq!(ok.deployment.release_sequence, 1);
        assert_eq!(ok.usage_event.seq, 2);
        assert_eq!(
            active_release_floor(&enclave_dir, &arb, "vendor-wd", "app-wd").unwrap(),
            1
        );
        assert_eq!(ledger.read_and_verify().unwrap().len(), 2);
    }
}

#[cfg(test)]
mod oci_adapter_tests {
    use super::*;
    use crate::capsule::{approve_capsule, pack_capsule, PackRequest};
    use crate::manifest::{
        ExecutionRequirements, OciExecutionProfile, SimulationPolicy,
        EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3,
    };
    use crate::oci_runtime::adapter::OciAdapterTestOverrides;
    use crate::oci_runtime::probe::HostProbeEnvironment;
    use crate::oci_runtime::{
        load_pending_execution_tx, OciCgroupManager, OciRuntimeAdapter, OciRuntimeAdapterConfig,
        OciRuntimeKind, RuntimeBinaryConfig,
    };
    use crate::providers::{
        EnclaveIdentityProvider, KeyCustodyProvider, LocalSoftwareEnclaveIdentityProvider,
        LocalSoftwareKeyProvider, SimulatedAttestationProvider, SimulatedWorkloadRuntime,
        WorkloadRuntime,
    };
    use crate::trust::{KeyRole, TrustDomain, TrustStore};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;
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

    fn setup_mock_linux_host(
        root: &Path,
        mock_crun_path: &Path,
        script: &str,
    ) -> (HostProbeEnvironment, String) {
        let proc_root = root.join("proc");
        let cgroup_root = root.join("sys/fs/cgroup");
        let own_cgroup = cgroup_root.join("user.slice/user-1000.slice");
        let helpers = root.join("helpers");
        let bin_dir = mock_crun_path.parent().unwrap();

        fs::create_dir_all(proc_root.join("sys/user")).unwrap();
        fs::create_dir_all(proc_root.join("sys/kernel/seccomp")).unwrap();
        fs::create_dir_all(proc_root.join("self/ns")).unwrap();
        fs::create_dir_all(&own_cgroup).unwrap();
        fs::create_dir_all(&helpers).unwrap();
        fs::create_dir_all(bin_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(bin_dir, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&helpers, fs::Permissions::from_mode(0o755)).unwrap();
        }

        fs::write(proc_root.join("sys/kernel/osrelease"), "6.8.0-45-generic\n").unwrap();
        fs::write(proc_root.join("sys/user/max_user_namespaces"), "65535\n").unwrap();
        fs::write(
            proc_root.join("sys/kernel/unprivileged_userns_clone"),
            "1\n",
        )
        .unwrap();
        fs::write(proc_root.join("sys/user/max_net_namespaces"), "65535\n").unwrap();
        fs::write(proc_root.join("self/ns/net"), "net:[4026531992]").unwrap();
        fs::write(
            proc_root.join("self/status"),
            "Name:\toort-test\nSeccomp:\t0\nSeccomp_filters:\t0\n",
        )
        .unwrap();
        fs::write(
            proc_root.join("sys/kernel/seccomp/actions_avail"),
            "kill_process kill_thread trap errno user_notif trace log allow\n",
        )
        .unwrap();
        fs::write(
            proc_root.join("self/mounts"),
            format!(
                "/dev/sda1 / ext4 rw,relatime 0 0\ncgroup2 {} cgroup2 rw,nosuid,nodev,noexec 0 0\n",
                cgroup_root.display()
            ),
        )
        .unwrap();
        fs::write(
            cgroup_root.join("cgroup.controllers"),
            "cpuset cpu io memory pids\n",
        )
        .unwrap();
        fs::write(
            proc_root.join("self/cgroup"),
            "0::/user.slice/user-1000.slice\n",
        )
        .unwrap();
        fs::write(own_cgroup.join("cgroup.controllers"), "cpu memory pids\n").unwrap();

        #[cfg(unix)]
        let euid = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&helpers).map(|m| m.uid()).unwrap_or(1000)
        };
        #[cfg(not(unix))]
        let euid = 1000;

        let subuid_path = root.join("subuid");
        let subgid_path = root.join("subgid");
        fs::write(&subuid_path, format!("{euid}:100000:65536\n")).unwrap();
        fs::write(&subgid_path, format!("{euid}:100000:65536\n")).unwrap();

        let sh = detect_posix_shell();
        for helper in ["newuidmap", "newgidmap"] {
            let hp = helpers.join(helper);
            fs::write(&hp, format!("#!{sh}\nexit 0\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&hp, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        fs::write(mock_crun_path, script.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(mock_crun_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let bin_sha = hex::encode(Sha256::digest(script.as_bytes()));

        let env = HostProbeEnvironment {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            is_android_or_termux: false,
            proc_root,
            sysfs_cgroup_root: cgroup_root,
            subuid_path,
            subgid_path,
            helper_search_dirs: vec![helpers],
            helper_trusted_uids: [0, euid].into_iter().collect::<BTreeSet<u32>>(),
            effective_uid: euid,
            effective_username: None,
            systemd_user_session_present: true,
        };
        (env, bin_sha)
    }

    fn write_realistic_mock_crun_script(
        behavior_dir: &Path,
        start_marker: &Path,
        kill_marker: &Path,
    ) -> String {
        let sh = detect_posix_shell();
        // Simulates real `crun` detach semantics:
        // `create --bundle B --pid-file P cid` spawns a background child holding stdout/stderr pipes,
        // writes its PID to `--pid-file`, and parks until `start cid` touches `<state>/<cid>/go`.
        format!(
            "#!{sh}\n\
            if [ \"$1\" = \"--version\" ]; then echo 'crun version 1.14.4'; exit 0; fi\n\
            sub=\"\"; state_root=\"\"; bundle=\"\"; pidfile=\"\"; cid=\"\"; next_arg=\"\"\n\
            for arg in \"$@\"; do\n\
              if [ -n \"$next_arg\" ]; then\n\
                case \"$next_arg\" in\n\
                  root) state_root=\"$arg\" ;;\n\
                  bundle) bundle=\"$arg\" ;;\n\
                  pidfile) pidfile=\"$arg\" ;;\n\
                esac\n\
                next_arg=\"\"; continue\n\
              fi\n\
              case \"$arg\" in\n\
                --root) next_arg=\"root\" ;;\n\
                --bundle|-b) next_arg=\"bundle\" ;;\n\
                --pid-file) next_arg=\"pidfile\" ;;\n\
                --*) ;;\n\
                create|start|state|kill|delete) sub=\"$arg\" ;;\n\
                *) if [ -z \"$cid\" ]; then cid=\"$arg\"; fi ;;\n\
              esac\n\
            done\n\
            cdir=\"$state_root/$cid\"\n\
            if [ \"$sub\" = \"create\" ]; then\n\
              mkdir -p \"$cdir\"\n\
              printf '%s' \"$bundle\" > \"$cdir/bundle\"\n\
              echo 'created' > \"$cdir/status\"\n\
              rm -f \"$cdir/go\"\n\
              (\n\
                trap 'rm -f \"$cdir/go\"; echo killed > \"$cdir/status\"; exit 143' TERM\n\
                while [ ! -f \"$cdir/go\" ]; do sleep 0.02; done\n\
                mode='ok'\n\
                if [ -f '{bdir}/mode' ]; then mode=$(cat '{bdir}/mode'); fi\n\
                if [ \"$mode\" = \"fail7\" ]; then\n\
                  echo 'stderr fail7' >&2\n\
                  echo 'stopped' > \"$cdir/status\"\n\
                  exit 7\n\
                elif [ \"$mode\" = \"sleep\" ]; then\n\
                  exec sleep 15\n\
                else\n\
                  echo 'oci hello ok'\n\
                  echo 'stopped' > \"$cdir/status\"\n\
                  exit 0\n\
                fi\n\
              ) &\n\
              cpid=$!\n\
              echo \"$cpid\" > \"$cdir/pid\"\n\
              if [ -n \"$pidfile\" ]; then echo \"$cpid\" > \"$pidfile\"; fi\n\
              exit 0\n\
            fi\n\
            if [ \"$sub\" = \"start\" ]; then\n\
              if [ ! -d \"$cdir\" ]; then exit 1; fi\n\
              printf '%s\\n' \"$cid\" > '{start_m}'\n\
              echo 'running' > \"$cdir/status\"\n\
              touch \"$cdir/go\"\n\
              exit 0\n\
            fi\n\
            if [ \"$sub\" = \"state\" ]; then\n\
              if [ ! -d \"$cdir\" ]; then echo 'container does not exist' >&2; exit 1; fi\n\
              st=$(cat \"$cdir/status\" 2>/dev/null || echo 'stopped')\n\
              bun=$(cat \"$cdir/bundle\" 2>/dev/null || echo '')\n\
              pid=$(cat \"$cdir/pid\" 2>/dev/null || echo '0')\n\
              if [ \"$pid\" != \"0\" ] && [ \"$st\" != \"stopped\" ] && ! kill -0 \"$pid\" 2>/dev/null; then st='stopped'; fi\n\
              printf '{{\"ociVersion\":\"1.0.2\",\"id\":\"%s\",\"status\":\"%s\",\"pid\":%s,\"bundle\":\"%s\"}}\\n' \"$cid\" \"$st\" \"$pid\" \"$bun\"\n\
              exit 0\n\
            fi\n\
            if [ \"$sub\" = \"kill\" ]; then\n\
              printf '%s\\n' \"$cid\" >> '{kill_m}'\n\
              if [ -f \"$cdir/pid\" ]; then\n\
                pid=$(cat \"$cdir/pid\")\n\
                kill -9 \"$pid\" 2>/dev/null || true\n\
              fi\n\
              if [ -d \"$cdir\" ]; then echo 'stopped' > \"$cdir/status\"; fi\n\
              exit 0\n\
            fi\n\
            if [ \"$sub\" = \"delete\" ]; then\n\
              rm -rf \"$cdir\"\n\
              exit 0\n\
            fi\n\
            exit 0\n",
            bdir = behavior_dir.display(),
            start_m = start_marker.display(),
            kill_m = kill_marker.display()
        )
    }

    fn make_v3_capsule(
        root: &Path,
        keys: (
            &LocalSoftwareKeyProvider,
            &LocalSoftwareKeyProvider,
            &TrustStore,
        ),
        enclave_id_pub: &crate::providers::EnclaveInstanceIdentity,
        tag: &str,
        seq: u64,
        profile: OciExecutionProfile,
    ) -> (PathBuf, String) {
        let (vendor, ent, store) = keys;
        let src = root.join(format!("src-{tag}"));
        fs::create_dir_all(&src).unwrap();
        let entry = src.join("run.bin");
        fs::write(
            &entry,
            format!("#!{}\necho {}\n", detect_posix_shell(), tag),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&entry, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cap = root.join(format!("cap-{tag}"));
        let reqs = ExecutionRequirements {
            schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3.to_string(),
            entrypoint: Some("run.bin".to_string()),
            simulation_policy: SimulationPolicy::ProhibitSimulated,
            requires_attestation: false,
            min_memory_mb: 128,
            network_isolated: true,
            oci_profile: Some(profile),
        };
        let sum = pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: "oci-app".to_string(),
                vendor_id: vendor.entity_id().to_string(),
                application_version: format!("1.0.{seq}"),
                release_sequence: seq,
                execution_requirements: reqs,
            },
            vendor,
        )
        .unwrap();
        approve_capsule(&cap, store, ent, enclave_id_pub, tag).unwrap();
        (cap, sum.capsule_digest)
    }

    #[test]
    fn oci_adapter_deploy_v3_and_update_executes_subreaper_meters_runs_and_commits_floor() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let vendor = LocalSoftwareKeyProvider::generate(
            "v-oci",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-oci",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-oci",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-oci",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let enclave_dir = root.join("enclave");
        let id =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-oci", "enc-oci")
                .unwrap();
        let pub_id = id.instance_identity().unwrap();
        let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
        let att = SimulatedAttestationProvider::for_enclave(&pub_id).unwrap();

        let behavior_dir = root.join("behavior");
        fs::create_dir_all(&behavior_dir).unwrap();
        let start_marker = root.join("start-marker");
        let kill_marker = root.join("kill-marker");
        let mock_crun = root.join("trusted-bin/crun");
        let script = write_realistic_mock_crun_script(&behavior_dir, &start_marker, &kill_marker);
        let (probe_env, bin_sha) = setup_mock_linux_host(root, &mock_crun, &script);

        let mut adapter_cfg = OciRuntimeAdapterConfig::new(
            enclave_dir.clone(),
            RuntimeBinaryConfig {
                path: mock_crun,
                expected_sha256: Some(bin_sha),
                expected_kind: Some(OciRuntimeKind::Crun),
                version_timeout_ms: 2_000,
            },
        );
        adapter_cfg.cgroup_manager = OciCgroupManager::Cgroupfs;
        let oci = OciRuntimeAdapter::new_for_test_harness(
            adapter_cfg,
            &probe_env,
            OciAdapterTestOverrides {
                probe_env: Some(probe_env.clone()),
                sys_roots: None,
                skip_live_kernel_prestart: true,
                target_arch: Some("x86_64".to_string()),
            },
        )
        .unwrap();

        // Direct unlocked `deploy_and_run` must fail closed.
        let dummy_spec = crate::providers::DeploymentSpec {
            application_id: "oci-app".to_string(),
            vendor_id: "vendor-oci".to_string(),
            application_version: "1.0.1".to_string(),
            capsule_digest: "sha256:00".to_string(),
            staged_capsule_digest: "sha256:00".to_string(),
            staging_dir: enclave_dir.clone(),
            expected_payloads: std::collections::BTreeMap::new(),
            execution_requirements: ExecutionRequirements::simulated_demo(None),
            authenticated_manifest_cbor: Vec::new(),
            deployment_challenge: Vec::new(),
            attestation: None,
        };
        assert!(oci.deploy_and_run(&dummy_spec).is_err());

        // Pack & import v3 OCI release 1; simulated runtime must reject it.
        let (cap1, dig1) = make_v3_capsule(
            root,
            (&vendor, &ent, &store),
            &pub_id,
            "rel1",
            1,
            OciExecutionProfile::baseline_default(),
        );
        import_capsule(&cap1, &enclave_dir, &store, &arb).unwrap();
        assert!(deploy_for_local_enclave(
            &dig1,
            &enclave_dir,
            &store,
            Some("enc-oci"),
            &SimulatedWorkloadRuntime,
        )
        .is_err());

        // Deploy via OciRuntimeAdapter: runs mock container, meters `"runs"`, commits floor = 1.
        let deploy1 =
            deploy_for_local_enclave(&dig1, &enclave_dir, &store, Some("enc-oci"), &oci).unwrap();
        assert!(!deploy1.execution.simulated);
        assert_eq!(deploy1.usage_event.unit_kind, "runs");
        assert_eq!(deploy1.usage_event.seq, 1);
        assert!(deploy1.oci_outcome.is_some());
        assert_eq!(
            active_release_floor(&enclave_dir, &arb, "vendor-oci", "oci-app").unwrap(),
            1
        );
        assert!(deploy1.execution.stdout.contains("oci hello ok"));

        let scope = release_scope_id("vendor-oci", "oci-app").unwrap();
        assert!(load_pending_execution_tx(&enclave_dir, &scope)
            .unwrap()
            .is_none());
        let staging_left: Vec<_> = fs::read_dir(enclave_dir.join("staging"))
            .unwrap()
            .filter_map(std::result::Result::ok)
            .collect();
        assert!(staging_left.is_empty());

        // Update to release 2 via OciRuntimeAdapter.
        let (cap2, _dig2) = make_v3_capsule(
            root,
            (&vendor, &ent, &store),
            &pub_id,
            "rel2",
            2,
            OciExecutionProfile::baseline_default(),
        );
        let update2 =
            update_for_local_enclave(&cap2, &enclave_dir, &store, Some("enc-oci"), &oci).unwrap();
        assert_eq!(update2.deployment.release_sequence, 2);
        assert_eq!(update2.usage_event.unit_kind, "runs");
        assert_eq!(update2.usage_event.seq, 2);
        assert_eq!(
            active_release_floor(&enclave_dir, &arb, "vendor-oci", "oci-app").unwrap(),
            2
        );

        // Existing v2 `AllowSimulated` capsule also deploys cleanly under OciRuntimeAdapter using safe defaults.
        let src_v2 = root.join("src-v2");
        fs::create_dir_all(&src_v2).unwrap();
        let entry_v2 = src_v2.join("v2.bin");
        fs::write(&entry_v2, format!("#!{}\necho v2\n", detect_posix_shell())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&entry_v2, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cap_v2 = root.join("cap-v2");
        let sum_v2 = pack_capsule(
            &PackRequest {
                source_dir: src_v2,
                output_dir: cap_v2.clone(),
                application_id: "oci-app-v2".to_string(),
                vendor_id: "vendor-oci".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements {
                    schema_version: crate::manifest::EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V2
                        .to_string(),
                    entrypoint: Some("v2.bin".to_string()),
                    simulation_policy: SimulationPolicy::AllowSimulated,
                    requires_attestation: false,
                    min_memory_mb: 64,
                    network_isolated: true,
                    oci_profile: None,
                },
            },
            &vendor,
        )
        .unwrap();
        approve_capsule(&cap_v2, &store, &ent, &pub_id, "v2").unwrap();
        import_capsule(&cap_v2, &enclave_dir, &store, &arb).unwrap();
        let dep_v2 = deploy_for_local_enclave(
            &sum_v2.capsule_digest,
            &enclave_dir,
            &store,
            Some("enc-oci"),
            &oci,
        )
        .unwrap();
        assert!(!dep_v2.execution.simulated);
        assert_eq!(dep_v2.usage_event.unit_kind, "runs");
        let _ = att;
    }

    #[test]
    fn oci_prestart_failure_nonzero_exit_and_timeout_abort_without_floor_or_metering() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let vendor = LocalSoftwareKeyProvider::generate(
            "v-ocif",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-ocif",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-ocif",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-ocif",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let enclave_dir = root.join("enclave-f");
        let id =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-ocif", "enc-ocif")
                .unwrap();
        let pub_id = id.instance_identity().unwrap();
        let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();

        let behavior_dir = root.join("behavior-f");
        fs::create_dir_all(&behavior_dir).unwrap();
        let start_marker = root.join("start-marker-f");
        let kill_marker = root.join("kill-marker-f");
        let mock_crun = root.join("trusted-bin/crun");
        let script = write_realistic_mock_crun_script(&behavior_dir, &start_marker, &kill_marker);
        let (probe_env, bin_sha) = setup_mock_linux_host(root, &mock_crun, &script);

        let mut short_profile = OciExecutionProfile::baseline_default();
        short_profile.max_execution_seconds = 1;
        let (cap, dig) = make_v3_capsule(
            root,
            (&vendor, &ent, &store),
            &pub_id,
            "f1",
            1,
            short_profile,
        );
        import_capsule(&cap, &enclave_dir, &store, &arb).unwrap();

        // Case A: PreStartVerifier live kernel inspection fails (empty proc/cgroup SysInspectRoots) BEFORE `start`.
        let mut bad_roots_cfg = OciRuntimeAdapterConfig::new(
            enclave_dir.clone(),
            RuntimeBinaryConfig {
                path: mock_crun.clone(),
                expected_sha256: Some(bin_sha.clone()),
                expected_kind: Some(OciRuntimeKind::Crun),
                version_timeout_ms: 2_000,
            },
        );
        bad_roots_cfg.cgroup_manager = OciCgroupManager::Cgroupfs;
        let strict_prestart_fail_oci = OciRuntimeAdapter::new_for_test_harness(
            bad_roots_cfg,
            &probe_env,
            OciAdapterTestOverrides {
                probe_env: Some(probe_env.clone()),
                sys_roots: Some(crate::oci_runtime::SysInspectRoots {
                    proc_root: root.join("empty-proc"),
                    cgroup_root: root.join("empty-cg"),
                    host_euid: probe_env.effective_uid,
                    host_egid: probe_env.effective_uid,
                    host_self_ns_dir: root.join("empty-ns"),
                }),
                skip_live_kernel_prestart: false,
                target_arch: Some("x86_64".to_string()),
            },
        )
        .unwrap();
        assert!(deploy_for_local_enclave(
            &dig,
            &enclave_dir,
            &store,
            Some("enc-ocif"),
            &strict_prestart_fail_oci,
        )
        .is_err());
        assert!(
            !start_marker.exists(),
            "`oci start` must never execute if PreStartVerifier fails"
        );
        assert_eq!(
            active_release_floor(&enclave_dir, &arb, "vendor-ocif", "oci-app").unwrap(),
            0
        );

        // Construct mock-prestart adapter for exit=7 and timeout checks.
        let mut cfg = OciRuntimeAdapterConfig::new(
            enclave_dir.clone(),
            RuntimeBinaryConfig {
                path: mock_crun,
                expected_sha256: Some(bin_sha),
                expected_kind: Some(OciRuntimeKind::Crun),
                version_timeout_ms: 2_000,
            },
        );
        cfg.cgroup_manager = OciCgroupManager::Cgroupfs;
        cfg.graceful_stop_timeout_ms = 200;
        let oci = OciRuntimeAdapter::new_for_test_harness(
            cfg,
            &probe_env,
            OciAdapterTestOverrides {
                probe_env: Some(probe_env.clone()),
                sys_roots: None,
                skip_live_kernel_prestart: true,
                target_arch: Some("x86_64".to_string()),
            },
        )
        .unwrap();

        // Case B: Non-zero exit 7 leaves floor=0, zero usage events, and clean bundle/journal.
        fs::write(behavior_dir.join("mode"), "fail7").unwrap();
        assert!(
            deploy_for_local_enclave(&dig, &enclave_dir, &store, Some("enc-ocif"), &oci).is_err()
        );
        assert_eq!(
            active_release_floor(&enclave_dir, &arb, "vendor-ocif", "oci-app").unwrap(),
            0
        );
        let ledger =
            crate::metering::UsageLedger::open_scoped(&enclave_dir, "vendor-ocif", "oci-app")
                .unwrap();
        assert!(ledger.read_and_verify().unwrap().is_empty());

        // Case C: Execution exceeding `max_execution_seconds=1` is terminated cleanly via timeout.
        fs::write(behavior_dir.join("mode"), "sleep").unwrap();
        let timeout_err =
            deploy_for_local_enclave(&dig, &enclave_dir, &store, Some("enc-ocif"), &oci)
                .unwrap_err();
        assert!(timeout_err.to_string().contains("max_execution_seconds"));
        assert_eq!(
            active_release_floor(&enclave_dir, &arb, "vendor-ocif", "oci-app").unwrap(),
            0
        );
        assert!(ledger.read_and_verify().unwrap().is_empty());
        let scope = release_scope_id("vendor-ocif", "oci-app").unwrap();
        assert!(load_pending_execution_tx(&enclave_dir, &scope)
            .unwrap()
            .is_none());
    }

    #[test]
    fn oci_crash_orphan_reaper_completion_unknown_and_explicit_reconcile() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let vendor = LocalSoftwareKeyProvider::generate(
            "v-ocir",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-ocir",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-ocir",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-ocir",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let enclave_dir = root.join("enclave-r");
        let id =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-ocir", "enc-ocir")
                .unwrap();
        let pub_id = id.instance_identity().unwrap();
        let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();

        let behavior_dir = root.join("behavior-r");
        fs::create_dir_all(&behavior_dir).unwrap();
        let start_marker = root.join("start-marker-r");
        let kill_marker = root.join("kill-marker-r");
        let mock_crun = root.join("trusted-bin/crun");
        let script = write_realistic_mock_crun_script(&behavior_dir, &start_marker, &kill_marker);
        let (probe_env, bin_sha) = setup_mock_linux_host(root, &mock_crun, &script);

        let (cap, dig) = make_v3_capsule(
            root,
            (&vendor, &ent, &store),
            &pub_id,
            "r1",
            1,
            OciExecutionProfile::baseline_default(),
        );
        import_capsule(&cap, &enclave_dir, &store, &arb).unwrap();

        let scope = release_scope_id("vendor-ocir", "oci-app").unwrap();
        let staging = enclave_dir.join("staging");
        let bundle_dir = staging.join("oci-orphan-1");
        let oci_state = enclave_dir.join("oci-state");
        ensure_private_dir_nofollow(&staging).unwrap();
        ensure_private_dir_nofollow(&bundle_dir).unwrap();
        ensure_private_dir_nofollow(&oci_state).unwrap();

        // Spawn a live orphaned sleeper representing a crashed container in `Running`.
        let mut sleeper = std::process::Command::new(detect_posix_shell())
            .arg("-c")
            .arg("exec sleep 30")
            .spawn()
            .unwrap();
        let orphan_pid = sleeper.id();
        let cid = "oort-orphan-run-1";
        let cdir = oci_state.join(cid);
        fs::create_dir_all(&cdir).unwrap();
        fs::write(cdir.join("status"), "running").unwrap();
        fs::write(cdir.join("bundle"), bundle_dir.display().to_string()).unwrap();
        fs::write(cdir.join("pid"), orphan_pid.to_string()).unwrap();

        let tx = crate::oci_runtime::PendingExecutionTx {
            format_version: crate::oci_runtime::PENDING_EXECUTION_FORMAT_VERSION.to_string(),
            execution_id: "orphan-run-1".to_string(),
            container_id: cid.to_string(),
            scope_id: scope.clone(),
            vendor_id: "vendor-ocir".to_string(),
            application_id: "oci-app".to_string(),
            capsule_digest: dig.clone(),
            release_sequence: 1,
            enclave_id: pub_id.enclave_id.clone(),
            enclave_identity_key_id: pub_id.identity_key_id.clone(),
            enclave_identity_public_key_sha256: pub_id.identity_public_key_sha256.clone(),
            enclave_identity_generation: pub_id.identity_generation,
            runtime_kind: OciRuntimeKind::Crun,
            runtime_binary_path: mock_crun.clone(),
            runtime_binary_sha256: bin_sha.clone(),
            oci_state_root: oci_state.clone(),
            bundle_dir: bundle_dir.clone(),
            phase: crate::oci_runtime::ExecutionTxPhase::Running,
            container_pid: Some(orphan_pid),
            container_start_time_ticks: None,
            exit_code: None,
            delivery_note: "orphan test".to_string(),
        };
        let mut cfg = OciRuntimeAdapterConfig::new(
            enclave_dir.clone(),
            RuntimeBinaryConfig {
                path: mock_crun,
                expected_sha256: Some(bin_sha),
                expected_kind: Some(OciRuntimeKind::Crun),
                version_timeout_ms: 2_000,
            },
        );
        cfg.cgroup_manager = OciCgroupManager::Cgroupfs;
        let oci = OciRuntimeAdapter::new_for_test_harness(
            cfg,
            &probe_env,
            OciAdapterTestOverrides {
                probe_env: Some(probe_env.clone()),
                sys_roots: None,
                skip_live_kernel_prestart: true,
                target_arch: Some("x86_64".to_string()),
            },
        )
        .unwrap();

        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            let lp = lock.proof();
            tx.persist_locked(&lp, &enclave_dir).unwrap();
        }

        // Retry `deploy_for_local_enclave`: reaps live orphan & cleans bundle, but REFUSES automatic retry (`CompletionUnknown`).
        let barrier_err =
            deploy_for_local_enclave(&dig, &enclave_dir, &store, Some("enc-ocir"), &oci)
                .unwrap_err();
        assert!(barrier_err.to_string().contains("cleanup --reconcile"));
        let _ = sleeper.wait();
        assert!(fs::read_to_string(&kill_marker).unwrap().contains(cid));
        assert!(!bundle_dir.exists());
        assert!(!cdir.exists());
        assert_eq!(
            load_pending_execution_tx(&enclave_dir, &scope)
                .unwrap()
                .unwrap()
                .phase,
            crate::oci_runtime::ExecutionTxPhase::CompletionUnknown
        );

        // Recovery without `acknowledge_ambiguous` preserves the barrier.
        let rec_keep = recover_local_enclave_runtime_and_orphans(
            &enclave_dir,
            &store,
            None,
            None,
            OciCgroupManager::Cgroupfs,
            false,
        )
        .unwrap();
        assert_eq!(rec_keep.execution_recoveries.len(), 1);
        assert!(load_pending_execution_tx(&enclave_dir, &scope)
            .unwrap()
            .is_some());

        // Explicit `--reconcile` (`acknowledge_ambiguous = true`) clears barrier; deploy then succeeds!
        let rec_clear = recover_local_enclave_runtime_and_orphans(
            &enclave_dir,
            &store,
            None,
            None,
            OciCgroupManager::Cgroupfs,
            true,
        )
        .unwrap();
        assert_eq!(
            rec_clear.execution_recoveries[0].disposition,
            crate::oci_runtime::OrphanRecoveryDisposition::AmbiguousExecutionAcknowledgedAndCleared
        );
        assert!(load_pending_execution_tx(&enclave_dir, &scope)
            .unwrap()
            .is_none());

        let dep =
            deploy_for_local_enclave(&dig, &enclave_dir, &store, Some("enc-ocir"), &oci).unwrap();
        assert_eq!(dep.deployment.release_sequence, 1);
    }

    #[test]
    fn oci_identity_rotation_during_pending_execution_and_crash_around_metering() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let vendor = LocalSoftwareKeyProvider::generate(
            "v-ocim",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-ocim",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-ocim",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-ocim",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vendor.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();

        let enclave_dir = root.join("enclave-m");
        let id1 =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-ocim", "enc-ocim")
                .unwrap();
        let pub1 = id1.instance_identity().unwrap();
        let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
        let att1 = SimulatedAttestationProvider::for_enclave(&pub1).unwrap();

        let behavior_dir = root.join("behavior-m");
        fs::create_dir_all(&behavior_dir).unwrap();
        let start_marker = root.join("start-marker-m");
        let kill_marker = root.join("kill-marker-m");
        let mock_crun = root.join("trusted-bin/crun");
        let script = write_realistic_mock_crun_script(&behavior_dir, &start_marker, &kill_marker);
        let (probe_env, bin_sha) = setup_mock_linux_host(root, &mock_crun, &script);

        let (cap1, dig1) = make_v3_capsule(
            root,
            (&vendor, &ent, &store),
            &pub1,
            "m1",
            1,
            OciExecutionProfile::baseline_default(),
        );
        import_capsule(&cap1, &enclave_dir, &store, &arb).unwrap();

        let mut cfg = OciRuntimeAdapterConfig::new(
            enclave_dir.clone(),
            RuntimeBinaryConfig {
                path: mock_crun.clone(),
                expected_sha256: Some(bin_sha.clone()),
                expected_kind: Some(OciRuntimeKind::Crun),
                version_timeout_ms: 2_000,
            },
        );
        cfg.cgroup_manager = OciCgroupManager::Cgroupfs;
        let oci = OciRuntimeAdapter::new_for_test_harness(
            cfg,
            &probe_env,
            OciAdapterTestOverrides {
                probe_env: Some(probe_env.clone()),
                sys_roots: None,
                skip_live_kernel_prestart: true,
                target_arch: Some("x86_64".to_string()),
            },
        )
        .unwrap();

        // Part A: Crash right AFTER OCI container exit BEFORE metering (`AfterOciExitBeforeMetering`).
        let scope = release_scope_id("vendor-ocim", "oci-app").unwrap();
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            let err = deploy_capsule_locked(
                &lock,
                &dig1,
                &enclave_dir,
                &store,
                &id1,
                &att1,
                &arb,
                &oci,
                &ResourceLimits::default(),
                Some(ActivationFaultPoint::AfterOciExitBeforeMetering),
            )
            .unwrap_err();
            assert!(matches!(err, NsepError::Io(_)));
        }
        assert_eq!(
            active_release_floor(&enclave_dir, &arb, "vendor-ocim", "oci-app").unwrap(),
            0
        );
        let pending_a = load_pending_execution_tx(&enclave_dir, &scope)
            .unwrap()
            .unwrap();
        assert_eq!(
            pending_a.phase,
            crate::oci_runtime::ExecutionTxPhase::Exited
        );
        assert!(pending_a.bundle_dir.exists());

        // Create both an unreferenced abandoned `staging/oci-abandoned` and verify cleanup keeps referenced bundle until reconciled.
        let abandoned_bundle = enclave_dir.join("staging/oci-abandoned");
        ensure_private_dir_nofollow(&abandoned_bundle).unwrap();
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            let lp = lock.proof();
            let cleaned = cleanup_orphaned_staging_dirs_locked(&lp, &enclave_dir).unwrap();
            assert_eq!(cleaned, 1);
            assert!(!abandoned_bundle.exists());
            assert!(pending_a.bundle_dir.exists());
        }

        // Reconciling clears the `Exited` journal under `--reconcile`.
        let rec_a = recover_local_enclave_runtime_and_orphans(
            &enclave_dir,
            &store,
            None,
            None,
            OciCgroupManager::Cgroupfs,
            true,
        )
        .unwrap();
        assert_eq!(rec_a.execution_recoveries.len(), 1);
        assert!(!pending_a.bundle_dir.exists());

        // Part B: Crash AFTER metering BEFORE activation (`BeforePendingTxWrite`) -> preserves `runs` seq=1 and `Metered` phase.
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            let err = deploy_capsule_locked(
                &lock,
                &dig1,
                &enclave_dir,
                &store,
                &id1,
                &att1,
                &arb,
                &oci,
                &ResourceLimits::default(),
                Some(ActivationFaultPoint::BeforePendingTxWrite),
            )
            .unwrap_err();
            assert!(matches!(err, NsepError::Io(_)));
        }
        let ledger =
            crate::metering::UsageLedger::open_scoped(&enclave_dir, "vendor-ocim", "oci-app")
                .unwrap();
        let events = ledger.read_and_verify().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].unit_kind, "runs");
        assert_eq!(
            load_pending_execution_tx(&enclave_dir, &scope)
                .unwrap()
                .unwrap()
                .phase,
            crate::oci_runtime::ExecutionTxPhase::Metered
        );

        // Part C: Rotate enclave identity g1 -> g2 while pending `Metered` execution journal still exists!
        let id2 = LocalSoftwareEnclaveIdentityProvider::rotate_identity(
            &enclave_dir,
            &store,
            &ent,
            "rot-during-exec",
        )
        .unwrap();
        let _pub2 = id2.instance_identity().unwrap();
        let rec_rot = recover_local_enclave_runtime_and_orphans(
            &enclave_dir,
            &store,
            None,
            None,
            OciCgroupManager::Cgroupfs,
            false,
        )
        .unwrap();
        assert_eq!(rec_rot.execution_recoveries.len(), 1);
        assert!(rec_rot.execution_recoveries[0].identity_generation_mismatch);
        assert_eq!(
            rec_rot.execution_recoveries[0].disposition,
            crate::oci_runtime::OrphanRecoveryDisposition::CleanedStoppedOrphanRequiresReconciliation
        );
        // Clear barrier cleanly.
        let rec_rot_clear = recover_local_enclave_runtime_and_orphans(
            &enclave_dir,
            &store,
            None,
            None,
            OciCgroupManager::Cgroupfs,
            true,
        )
        .unwrap();
        assert_eq!(
            rec_rot_clear.execution_recoveries[0].disposition,
            crate::oci_runtime::OrphanRecoveryDisposition::AmbiguousExecutionAcknowledgedAndCleared
        );
    }

    #[test]
    fn phase2b_sealed_capsule_executes_under_oci_runtime_adapter_and_cleans_staging() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();

        let vendor_rel = LocalSoftwareKeyProvider::generate(
            "v-oci-seal",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-oci",
        )
        .unwrap();
        let vendor_prov = LocalSoftwareKeyProvider::generate(
            "vp-oci-seal",
            TrustDomain::Vendor,
            KeyRole::VendorProvenance,
            "vendor-oci",
        )
        .unwrap();
        let ent = LocalSoftwareKeyProvider::generate(
            "e-oci-seal",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-oci",
        )
        .unwrap();
        let rcpt =
            crate::providers::LocalSoftwareRecipientKeyProvider::generate("r-oci-1", "ent-oci")
                .unwrap();

        let mut store = TrustStore::new();
        store.add_key(vendor_rel.trusted_record()).unwrap();
        store.add_key(vendor_prov.trusted_record()).unwrap();
        store.add_key(ent.trusted_record()).unwrap();
        store.add_recipient(rcpt.trusted_record()).unwrap();

        let enclave_dir = root.join("enclave-oci-sealed");
        let id =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-oci", "enc-oci")
                .unwrap();
        let pub_id = id.instance_identity().unwrap();
        let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();

        let behavior_dir = root.join("behavior");
        fs::create_dir_all(&behavior_dir).unwrap();
        let start_marker = root.join("start-marker");
        let kill_marker = root.join("kill-marker");
        let mock_crun = root.join("trusted-bin/crun");
        let script = write_realistic_mock_crun_script(&behavior_dir, &start_marker, &kill_marker);
        let (probe_env, bin_sha) = setup_mock_linux_host(root, &mock_crun, &script);

        let mut adapter_cfg = OciRuntimeAdapterConfig::new(
            enclave_dir.clone(),
            RuntimeBinaryConfig {
                path: mock_crun,
                expected_sha256: Some(bin_sha),
                expected_kind: Some(OciRuntimeKind::Crun),
                version_timeout_ms: 2_000,
            },
        );
        adapter_cfg.cgroup_manager = OciCgroupManager::Cgroupfs;
        let oci = OciRuntimeAdapter::new_for_test_harness(
            adapter_cfg,
            &probe_env,
            OciAdapterTestOverrides {
                probe_env: Some(probe_env.clone()),
                sys_roots: None,
                skip_live_kernel_prestart: true,
                target_arch: Some("x86_64".to_string()),
            },
        )
        .unwrap();

        let src = root.join("src-oci-sealed");
        fs::create_dir_all(&src).unwrap();
        let entry_path = src.join("worker.bin");
        fs::write(
            &entry_path,
            format!("#!{}\necho ok\n", detect_posix_shell()),
        )
        .unwrap();
        let cap = root.join("cap-oci-sealed");
        let packed = crate::capsule::pack_capsule_v2(
            &crate::capsule::PackV2Request {
                base: PackRequest {
                    source_dir: src,
                    output_dir: cap.clone(),
                    application_id: "oci-sealed-app".to_string(),
                    vendor_id: "vendor-oci".to_string(),
                    application_version: "1.0.0".to_string(),
                    release_sequence: 1,
                    execution_requirements: ExecutionRequirements {
                        schema_version: crate::manifest::EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3
                            .to_string(),
                        entrypoint: Some("worker.bin".to_string()),
                        simulation_policy: SimulationPolicy::ProhibitSimulated,
                        requires_attestation: false,
                        min_memory_mb: 64,
                        network_isolated: true,
                        oci_profile: Some(OciExecutionProfile::baseline_default()),
                    },
                },
                sealing_enabled: true,
                recipients: vec![rcpt.trusted_record()],
                sbom: crate::capsule::PackSbomMode::LocalFileInventory,
                provenance: Some(crate::capsule::PackProvenanceConfig {
                    signer: &vendor_prov,
                    build_type: "https://nectrra.io/oort/build/v1".to_string(),
                    builder_id: "https://vendor-oci.example/builder/1".to_string(),
                    invocation_id: "oci-seal-1".to_string(),
                    resolved_dependencies: Vec::new(),
                }),
            },
            &vendor_rel,
        )
        .unwrap();

        approve_capsule(&cap, &store, &ent, &pub_id, "oci sealed").unwrap();
        import_capsule(&cap, &enclave_dir, &store, &arb).unwrap();

        // Missing recipient key fails closed before container execution.
        assert!(matches!(
            deploy_for_local_enclave_with_options(
                &packed.capsule_digest,
                &enclave_dir,
                &store,
                Some("enc-oci"),
                &oci,
                &ControlPlaneOptions {
                    policy: OfflineVerificationPolicy::phase2_strict(false),
                    recipient_provider: None,
                    ..ControlPlaneOptions::default()
                },
            )
            .unwrap_err(),
            NsepError::SealingError(_)
        ));

        // Passing `require_vendor_attested_sbom = true` rejects LocalFileInventory cleanly.
        assert!(matches!(
            deploy_for_local_enclave_with_options(
                &packed.capsule_digest,
                &enclave_dir,
                &store,
                Some("enc-oci"),
                &oci,
                &ControlPlaneOptions {
                    policy: OfflineVerificationPolicy::phase2_strict(true),
                    recipient_provider: Some(&rcpt),
                    ..ControlPlaneOptions::default()
                },
            )
            .unwrap_err(),
            NsepError::SupplyChainError(_)
        ));

        // Authorized sealed + SBOM + provenance deploy under OciRuntimeAdapter succeeds and cleans up staging.
        let dep = deploy_for_local_enclave_with_options(
            &packed.capsule_digest,
            &enclave_dir,
            &store,
            Some("enc-oci"),
            &oci,
            &ControlPlaneOptions {
                policy: OfflineVerificationPolicy::phase2_strict(false),
                recipient_provider: Some(&rcpt),
                ..ControlPlaneOptions::default()
            },
        )
        .unwrap();
        assert_eq!(dep.deployment.release_sequence, 1);
        assert_eq!(dep.usage_event.unit_kind, "runs");
        assert!(start_marker.exists());
        let staging_left: Vec<_> = fs::read_dir(enclave_dir.join("staging"))
            .unwrap()
            .filter_map(std::result::Result::ok)
            .collect();
        assert!(staging_left.is_empty());
    }
}
