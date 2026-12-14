//! Phase 2-D Offline Enterprise Policy-as-Code (`regorus` OPA/Rego v1).
//!
//! Enforces enterprise-owned, cryptographically signed policy bundles using bounded, deterministic
//! Rego evaluation with zero network, filesystem, OS clock, or RNG side effects (ADR 0006).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Once;
use std::time::Duration;

use dsse::Envelope;
use regorus::utils::limits::{
    set_time_source, ExecutionTimerConfig, PolicyLengthConfig, TimeSource,
};
use regorus::{Engine, Value as RegoValue};
use serde::{Deserialize, Serialize};

use crate::cbor::{from_canonical_cbor, sha256_prefixed, to_canonical_cbor};
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, ensure_dir_tree_nofollow, ensure_private_dir_nofollow,
    open_regular_file_path_nofollow, read_bounded_opened_file, read_bounded_regular_file_nofollow,
    sync_dir_nofollow, write_atomic_noclobber_nofollow, write_atomic_replace_nofollow,
    write_public_export_nofollow, BoundedReadKind,
};
use crate::limits::ResourceLimits;
use crate::lock::EnclaveLockProof;
use crate::manifest::{
    validate_non_empty_identifier, validate_sha256_hex, SealingMode, SimulationPolicy,
};
use crate::providers::{EnclaveInstanceIdentity, KeyCustodyProvider};
use crate::signing::{sign_cbor_dsse, verify_and_decode_cbor_dsse};
use crate::trust::{KeyRole, TrustDomain, TrustStore};
use crate::NSEP_PROTOCOL_VERSION_V0_2;

/// DSSE `payloadType` for canonical CBOR Enterprise policy bundles (`oort-policy-bundle/v1`).
pub const POLICY_BUNDLE_DSSE_PAYLOAD_TYPE: &str =
    "application/vnd.nectrra.oort.policy-bundle.v1+cbor";

/// Format version string for `PolicyBundleV1`.
pub const POLICY_BUNDLE_FORMAT_VERSION_V1: &str = "oort-policy-bundle/v1";

/// Selected deterministic policy engine identifier.
pub const POLICY_ENGINE_ID: &str = "regorus-rego-v1";

/// Exact pinned `regorus` engine version.
pub const POLICY_ENGINE_VERSION: &str = "0.11.0";

/// Policy evaluation input schema version.
pub const POLICY_INPUT_SCHEMA_VERSION_V1: &str = "oort-policy-input/v1";

/// Persistence format version for enclave policy enforcement mode configuration.
pub const ENCLAVE_POLICY_CONFIG_FORMAT_VERSION: &str = "oort-enclave-policy-config/v1";

/// Persistence format version for local policy sequence/digest floor state.
pub const POLICY_FLOOR_FORMAT_VERSION: &str = "oort-policy-floor/v1";

/// Persistence format version for WAL pending policy installation transactions.
pub const PENDING_POLICY_TX_FORMAT_VERSION: &str = "oort-pending-policy-install/v1";

const DEFAULT_MAX_LINES: usize = 10_000;
const DEFAULT_MAX_COL: u32 = 1024;
const WORK_UNIT_CHECK_INTERVAL: u32 = 32;

std::thread_local! {
    static THREAD_WORK_TICKS: Cell<u64> = const { Cell::new(0) };
}

struct DeterministicTickSource;

impl TimeSource for DeterministicTickSource {
    fn now(&self) -> Option<Duration> {
        THREAD_WORK_TICKS.with(|cell| {
            let next = cell.get().saturating_add(1);
            cell.set(next);
            Some(Duration::from_millis(next))
        })
    }
}

static DETERMINISTIC_TICK_SOURCE: DeterministicTickSource = DeterministicTickSource;
static INIT_TIME_SOURCE: Once = Once::new();

fn ensure_deterministic_tick_source() {
    INIT_TIME_SOURCE.call_once(|| {
        let _ = set_time_source(&DETERMINISTIC_TICK_SOURCE);
    });
}

/// Fault injection hooks inside [`install_policy_bundle_locked`] used by crash-recovery tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PolicyInstallFaultPoint {
    PendingTxWriteBeforeArchive,
    ArchiveBeforeActivePolicy,
    ActivePolicyBeforeFloor,
    FloorBeforePendingCleanup,
}

/// Canonical Enterprise-controlled offline policy bundle (`oort-policy-bundle/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleV1 {
    /// Exact bundle schema version ([`POLICY_BUNDLE_FORMAT_VERSION_V1`]).
    pub format_version: String,
    /// Protocol version (`"nsep/v0.2"`).
    pub protocol_version: String,
    /// Stable bundle identifier (e.g., `"corp-ai-baseline"`).
    pub bundle_id: String,
    /// Engine identifier (`"regorus-rego-v1"`).
    pub policy_engine: String,
    /// Expected engine version (`"0.11.0"`).
    pub policy_engine_version: String,
    /// Enterprise identifier owning this policy (must match `EnterprisePolicy` signer `entity_id`).
    pub enterprise_id: String,
    /// Human-readable semantic/release policy version (e.g., `"1.0.0"`).
    pub policy_version: String,
    /// Monotonic policy sequence number (`>= 1`) enforcing anti-rollback across installs.
    pub policy_sequence: u64,
    /// Expected input schema URI ([`POLICY_INPUT_SCHEMA_VERSION_V1`]).
    pub schema_version: String,
    /// Rego package path evaluated by OORT (e.g., `"oort.policy.v1"`).
    pub package_name: String,
    /// Top-level input keys required to be present before evaluation passes (`Indeterminate` if missing).
    pub required_inputs: Vec<String>,
    /// Optional expiration epoch in seconds under an explicitly supplied trusted clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_epoch_s: Option<u64>,
    /// Bounded operator/audit metadata map.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// OPA Rego v1 source evaluated deterministically under `regorus`.
    pub policy_rego: String,
}

impl PolicyBundleV1 {
    /// Validates structural bounds, engine compatibility, package matching, and Rego compilation.
    pub fn validate_and_compile(&self, limits: &ResourceLimits) -> Result<()> {
        limits.validate()?;
        if self.format_version != POLICY_BUNDLE_FORMAT_VERSION_V1 {
            return Err(NsepError::PolicyError(format!(
                "unsupported policy bundle format_version `{}` (expected `{POLICY_BUNDLE_FORMAT_VERSION_V1}`)",
                self.format_version
            )));
        }
        if self.protocol_version != NSEP_PROTOCOL_VERSION_V0_2 {
            return Err(NsepError::PolicyError(format!(
                "unsupported policy bundle protocol_version `{}` (expected `{NSEP_PROTOCOL_VERSION_V0_2}`)",
                self.protocol_version
            )));
        }
        validate_non_empty_identifier("bundle_id", &self.bundle_id)
            .map_err(|e| NsepError::PolicyError(format!("invalid policy bundle_id: {e}")))?;
        if self.policy_engine != POLICY_ENGINE_ID {
            return Err(NsepError::PolicyError(format!(
                "unsupported policy_engine `{}` (expected `{POLICY_ENGINE_ID}`)",
                self.policy_engine
            )));
        }
        if self.policy_engine_version != POLICY_ENGINE_VERSION {
            return Err(NsepError::PolicyError(format!(
                "unsupported policy_engine_version `{}` (expected `{POLICY_ENGINE_VERSION}`)",
                self.policy_engine_version
            )));
        }
        validate_non_empty_identifier("enterprise_id", &self.enterprise_id)
            .map_err(|e| NsepError::PolicyError(format!("invalid policy enterprise_id: {e}")))?;
        validate_non_empty_identifier("policy_version", &self.policy_version)
            .map_err(|e| NsepError::PolicyError(format!("invalid policy_version: {e}")))?;
        if self.policy_sequence == 0 {
            return Err(NsepError::PolicyError(
                "policy_sequence must be >= 1".to_string(),
            ));
        }
        if self.schema_version != POLICY_INPUT_SCHEMA_VERSION_V1 {
            return Err(NsepError::PolicyError(format!(
                "unsupported policy schema_version `{}` (expected `{POLICY_INPUT_SCHEMA_VERSION_V1}`)",
                self.schema_version
            )));
        }
        validate_rego_package_name(&self.package_name)?;
        if self.required_inputs.is_empty() || self.required_inputs.len() > 32 {
            return Err(NsepError::PolicyError(
                "policy required_inputs must contain 1..=32 entries".to_string(),
            ));
        }
        let mut seen_req = BTreeSet::new();
        for key in &self.required_inputs {
            validate_non_empty_identifier("required_input", key)
                .map_err(|e| NsepError::PolicyError(format!("invalid required_input: {e}")))?;
            if !seen_req.insert(key.as_str()) {
                return Err(NsepError::PolicyError(format!(
                    "duplicate required_input key `{key}` in policy bundle"
                )));
            }
        }
        if self.metadata.len() > 32 {
            return Err(NsepError::PolicyError(
                "policy metadata exceeds 32 entries".to_string(),
            ));
        }
        for (k, v) in &self.metadata {
            validate_bounded_policy_text("metadata key", k, 64)?;
            validate_bounded_policy_text("metadata value", v, 512)?;
        }
        if self.policy_rego.is_empty() || self.policy_rego.len() > limits.max_policy_source_bytes {
            return Err(NsepError::PolicyError(format!(
                "policy_rego byte size {} out of bounds 1..={}",
                self.policy_rego.len(),
                limits.max_policy_source_bytes
            )));
        }
        if !self
            .policy_rego
            .lines()
            .any(|l| l.trim() == format!("package {}", self.package_name))
        {
            return Err(NsepError::PolicyError(format!(
                "policy_rego missing exact `package {}` header matching package_name",
                self.package_name
            )));
        }

        // Compile & validate policy inside a sandboxed bounded `regorus` instance.
        let mut engine = build_sandboxed_rego_engine(&self.policy_rego, limits)?;
        let probe_rule = format!("data.{}.decision", self.package_name);
        let probe_input = RegoValue::from_json_str("{}").map_err(|e| {
            NsepError::PolicyError(format!("internal empty input build error: {e}"))
        })?;
        engine.set_input(probe_input);
        let probe_val = engine.eval_rule(probe_rule.clone()).map_err(|e| {
            NsepError::PolicyError(format!(
                "policy_rego failed bounded default evaluation of `{probe_rule}`: {e}"
            ))
        })?;
        if matches!(probe_val, RegoValue::Undefined) {
            return Err(NsepError::PolicyError(format!(
                "policy_rego must define deterministic default rule `{probe_rule}` (default-deny required)"
            )));
        }
        Ok(())
    }

    /// Encodes `self` into deterministic canonical CBOR and computes its `"sha256:<hex>"` digest.
    pub fn canonical_cbor_and_digest(&self) -> Result<(Vec<u8>, String)> {
        let cbor = to_canonical_cbor(self)?;
        let digest = sha256_prefixed(&cbor);
        Ok((cbor, digest))
    }
}

/// Verified offline policy bundle with cryptographic digest and signer provenance.
#[derive(Debug, Clone)]
pub struct VerifiedPolicyBundle {
    /// Authenticated `PolicyBundleV1` structure.
    pub bundle: PolicyBundleV1,
    /// Exact `"sha256:<hex>"` digest of canonical CBOR bundle bytes.
    pub policy_digest: String,
    /// Enterprise `KeyRole::EnterprisePolicy` key ID that signed this bundle.
    pub signer_key_id: String,
    /// Exact canonical CBOR bytes verified inside the DSSE envelope.
    pub canonical_cbor: Vec<u8>,
}

/// Summary of the currently installed policy bundle inside an enclave directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPolicySummary {
    /// Active policy enforcement posture on the enclave.
    pub mode: PolicyEnforcementMode,
    /// Installed bundle identifier.
    pub bundle_id: String,
    /// Policy semantic version string.
    pub policy_version: String,
    /// Installed monotonic sequence floor.
    pub policy_sequence: u64,
    /// Authenticated `"sha256:<hex>"` digest of canonical bundle bytes.
    pub policy_digest: String,
    /// Authenticated signer key ID (`KeyRole::EnterprisePolicy`).
    pub signer_key_id: String,
    /// Enterprise ID bound to this policy.
    pub enterprise_id: String,
    /// On-disk archive path under `<enclave_dir>/policy/bundles/`.
    pub archive_path: PathBuf,
}

/// Enterprise-configured policy enforcement posture for an enclave directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEnforcementMode {
    /// Policy checks are disabled (only valid when explicitly configured or prior to policy installation).
    Disabled,
    /// Evaluates active installed policy; if an active policy floor exists (`policy_floor.json`),
    /// fails closed on missing, tampered, or untrusted bundle state.
    Enforced,
    /// Strictly requires a verified, non-downgraded, non-expired active policy bundle for verify/import/deploy/update.
    /// CLI flags cannot override or downgrade `StrictRequired`.
    StrictRequired,
}

impl PolicyEnforcementMode {
    /// Returns stable snake_case identifier.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Enforced => "enforced",
            Self::StrictRequired => "strict_required",
        }
    }
}

/// Persisted enterprise policy configuration stored under `<enclave_dir>/policy/config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnclavePolicyConfig {
    /// Config format version ([`ENCLAVE_POLICY_CONFIG_FORMAT_VERSION`]).
    pub format_version: String,
    /// Enterprise ID bound to local enclave identity.
    pub enterprise_id: String,
    /// Policy enforcement posture (`disabled`, `enforced`, or `strict_required`).
    pub mode: PolicyEnforcementMode,
    /// Bound enclave identity key ID.
    pub enclave_identity_key_id: String,
    /// Bound enclave identity public-key SHA-256 fingerprint (`"sha256:<hex>"`).
    pub enclave_identity_public_key_sha256: String,
    /// Bound enclave identity generation (`>= 1`).
    pub enclave_identity_generation: u64,
}

/// Local software-backed policy monotonic floor record (`<enclave_dir>/policy/policy_floor.json`).
///
/// NOTE: Protects against application-level policy downgrades across cooperating OORT processes,
/// but cannot prevent offline disk/VM snapshot restoration by a privileged host administrator (`TA-1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRollbackState {
    /// Format version ([`POLICY_FLOOR_FORMAT_VERSION`]).
    pub format_version: String,
    /// Enterprise ID.
    pub enterprise_id: String,
    /// Bundle ID of active policy.
    pub active_bundle_id: String,
    /// Policy version string of active policy.
    pub active_policy_version: String,
    /// Monotonic highest committed policy sequence (`>= 1`).
    pub active_policy_sequence: u64,
    /// Exact `"sha256:<hex>"` digest of canonical CBOR bundle at `active_policy_sequence`.
    pub active_policy_digest: String,
    /// Bound enclave identity key ID.
    pub enclave_identity_key_id: String,
    /// Bound enclave identity public-key fingerprint.
    pub enclave_identity_public_key_sha256: String,
    /// Bound enclave identity generation.
    pub enclave_identity_generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingPolicyInstallTx {
    format_version: String,
    enterprise_id: String,
    bundle_id: String,
    policy_version: String,
    policy_sequence: u64,
    policy_digest: String,
    enclave_identity_key_id: String,
    enclave_identity_public_key_sha256: String,
    enclave_identity_generation: u64,
}

/// Deterministic four-state decision output produced by policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecisionKind {
    /// Policy permits the lifecycle transition without remaining mandatory obligations.
    Permit,
    /// Policy permits the transition subject to listed obligations (every mandatory obligation must be satisfied prior to execution).
    PermitWithObligations,
    /// Policy explicitly or default-denies the transition.
    Deny,
    /// Required facts, trusted time, host prerequisites, or vulnerability evidence were missing/ambiguous/budget-exhausted.
    Indeterminate,
}

impl PolicyDecisionKind {
    /// Returns the canonical snake-case string representation of this decision.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::PermitWithObligations => "permit_with_obligations",
            Self::Deny => "deny",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Returns true only when deployment/transition may proceed after obligation enforcement.
    pub fn allows_execution(self, obligations: &[PolicyObligation]) -> bool {
        match self {
            Self::Permit => obligations.iter().all(|o| !o.mandatory || o.satisfied),
            Self::PermitWithObligations => obligations.iter().all(|o| !o.mandatory || o.satisfied),
            Self::Deny | Self::Indeterminate => false,
        }
    }
}

/// Obligation emitted by an enterprise policy rule and tracked through pre-execution verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyObligation {
    /// Canonical obligation identifier (e.g., `"require_oci_runtime"`, `"manual_vuln_review"`).
    pub id: String,
    /// Human-readable reason / remediation guidance.
    pub description: String,
    /// True when unresolved completion MUST block execution.
    pub mandatory: bool,
    /// True only when OORT deterministically verified completion against current facts.
    pub satisfied: bool,
}

/// Verified non-spoofable capsule identity & manifest section fed to policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyCapsuleInput {
    /// Authenticated `"sha256:<hex>"` manifest digest (`capsule_digest`).
    pub digest: String,
    /// Lowercase SHA-256 hex digest of `manifest.cbor`.
    pub manifest_sha256: String,
    /// Protocol version (`"nsep/v0.1"` or `"nsep/v0.2"`).
    pub protocol_version: String,
    /// Sealing posture (`"plaintext"` or `"sealed"`).
    pub sealing_mode: String,
    /// Vendor entity identifier.
    pub vendor_id: String,
    /// Application identifier.
    pub application_id: String,
    /// Vendor semantic application version string.
    pub application_version: String,
    /// Monotonic release sequence counter.
    pub release_sequence: u64,
}

/// Verified cryptographic & recipient access facts (never unverified CLI claims).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerificationInput {
    /// True when TrustStore verified the vendor signature cleanly.
    pub vendor_authenticity_verified: bool,
    /// Trusted vendor signer key IDs that verified the manifest.
    pub vendor_signer_key_ids: Vec<String>,
    /// Sealing verification posture (`"not_sealed"` or `"sealed_ciphertext_verified"`).
    pub sealing_status: String,
    /// Associated sealing context SHA-256 digest when sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_context_sha256: Option<String>,
    /// Recipient unwrap/access status string.
    pub recipient_access_status: String,
    /// Enterprise recipient key ID when matched/unwrapped/revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_key_id: Option<String>,
    /// True if matched recipient key is marked revoked in TrustStore.
    pub recipient_revoked: bool,
}

/// Verified SBOM metadata section fed to policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySbomInput {
    /// True when `supply_chain/sbom.json` is attached and hash-verified.
    pub present: bool,
    /// SBOM format (`"cyclonedx_json"` or `"spdx_json"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Specification version string declared by the SBOM document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_version: Option<String>,
    /// Completeness claim (`"vendor_attested"` or `"local_file_inventory"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completeness: Option<String>,
    /// Lowercase SHA-256 hex digest of verified SBOM bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_sha256: Option<String>,
    /// Total parsed component entries in the SBOM.
    pub component_count: usize,
}

/// Verified SLSA / in-toto provenance facts fed to policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyProvenanceInput {
    /// True when `signatures/provenance.dsse.json` was attached.
    pub present: bool,
    /// True when provenance DSSE signature & subject digests verified cleanly.
    pub verified: bool,
    /// Trusted vendor provenance signer key ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_key_id: Option<String>,
    /// Signer role (`"vendor_provenance"` or `"vendor_release"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_role: Option<String>,
    /// Build platform identifier from SLSA metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_id: Option<String>,
    /// Build type URI from SLSA metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_type: Option<String>,
    /// Unique build invocation ID from SLSA metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    /// Subject artifact count verified inside in-toto subjects.
    pub subject_count: usize,
    /// Always `false` in software Phase 2 unless an independent rebuild oracle proves determinism.
    pub reproducibility_verified: bool,
    /// True when verified offline without online build queries.
    pub offline_generated: bool,
}

/// Verified enclave-bound `EnterpriseApproval` v2 section fed to policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyApprovalInput {
    /// True when one or more valid enclave-bound v2 approvals verified for target enclave.
    pub enclave_bound_verified: bool,
    /// Count of verified enclave-bound v2 approvals.
    pub approval_count: usize,
    /// Trusted `EnterpriseApproval` key IDs that authorized deployment.
    pub approver_key_ids: Vec<String>,
    /// Count of ignored legacy unbound v1 approval files inspected.
    pub legacy_v1_count: usize,
    /// Target enclave identifier bound inside the verified approval(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_enclave_id: Option<String>,
    /// Target enclave identity generation bound inside the verified approval(s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_identity_generation: Option<u64>,
}

/// Authenticated `ExecutionRequirements` facts fed to policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyExecReqInput {
    /// Authenticated schema version (`"1.0"`, `"2.0"`, or `"3.0"`).
    pub schema_version: String,
    /// Authenticated container entrypoint when present (`v3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrypoint: Option<String>,
    /// Execution simulation constraint (`"allow_simulated"`, `"prohibit_simulated"`, `"require_simulated"`).
    pub simulation_policy: String,
    /// True when manifest mandates attestation verification.
    pub requires_attestation: bool,
    /// Minimum memory requirement in MiB.
    pub min_memory_mb: u64,
    /// True when manifest demands strict network namespace isolation.
    pub network_isolated: bool,
    /// True when `oci_profile` constraints are attached.
    pub has_oci_profile: bool,
}

/// Honest host capability posture fed to policy evaluation (`ConfiguredUnverified` stays `"configured_unverified"`,
/// and `tier3_linux_oci_qualified` NEVER promotes Tier 1/2 mocked/unit results into Tier 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHostCapabilityInput {
    /// True when `HostCapabilityProbe` was evaluated for an OCI runtime target.
    pub evaluated: bool,
    /// Platform capability classification (`"unsupported"`, `"unavailable"`, `"configured_unverified"`, `"verified"`, or `"not_evaluated"`).
    pub platform_status: String,
    /// User namespace capability classification.
    pub user_namespaces_status: String,
    /// Cgroup v2 delegation capability classification.
    pub cgroups_v2_status: String,
    /// Network namespace capability classification.
    pub network_namespaces_status: String,
    /// Seccomp filter availability classification.
    pub seccomp_status: String,
    /// Pinned runtime binary status.
    pub runtime_binary_status: String,
    /// Private runtime state directory status.
    pub state_dir_status: String,
    /// True only when host prerequisite probe checks pass without claiming Tier 3 execution qualification.
    pub host_prerequisites_satisfied: bool,
    /// Always `false` in Phase 2 software control plane until Linux Tier 3 qualification passes (`blocked` in this baseline).
    pub tier3_linux_oci_qualified: bool,
}

impl PolicyHostCapabilityInput {
    /// Returns an honest placeholder when host runtime probing was not performed in a non-OCI stage.
    pub fn not_evaluated() -> Self {
        Self {
            evaluated: false,
            platform_status: "not_evaluated".to_string(),
            user_namespaces_status: "not_evaluated".to_string(),
            cgroups_v2_status: "not_evaluated".to_string(),
            network_namespaces_status: "not_evaluated".to_string(),
            seccomp_status: "not_evaluated".to_string(),
            runtime_binary_status: "not_evaluated".to_string(),
            state_dir_status: "not_evaluated".to_string(),
            host_prerequisites_satisfied: false,
            tier3_linux_oci_qualified: false,
        }
    }
}

/// Summarized offline OSV vulnerability intelligence facts fed into Rego policies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVulnerabilityInput {
    /// True only when both an SBOM and verified OSV feed were evaluated together.
    pub assessed: bool,
    /// True when a verified offline OSV feed bundle was present.
    pub feed_present: bool,
    /// Active offline feed identifier when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_id: Option<String>,
    /// Active offline feed monotonic sequence when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_sequence: Option<u64>,
    /// Active offline feed `"sha256:<hex>"` digest when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feed_digest: Option<String>,
    /// Honest feed freshness classification (`"unverified"`, `"verified_fresh"`, `"stale"`, etc.).
    pub freshness_status: String,
    /// Total SBOM components evaluated.
    pub total_components: usize,
    /// Count of components matching active non-withdrawn OSV affected ranges.
    pub affected_count: usize,
    /// Count of components satisfying OSV fixed version boundaries.
    pub fixed_count: usize,
    /// Count of components matching feed entries outside affected versions/ranges.
    pub not_affected_count: usize,
    /// Count of components whose status could not be proven safe (missing PURL, unsupported ecosystem, or GIT range).
    pub unknown_count: usize,
    /// Count of supported components with no matching records in the active feed.
    pub unmatched_count: usize,
    /// Sorted unique advisory IDs (`RUSTSEC-...`, `GHSA-...`, `CVE-...`) affecting components.
    pub affected_ids: Vec<String>,
    /// Sorted unique reasons explaining why components were classified `unknown`.
    pub unknown_reasons: Vec<String>,
}

impl PolicyVulnerabilityInput {
    /// Honest default when no offline vulnerability scan was run.
    pub fn not_assessed() -> Self {
        Self {
            assessed: false,
            feed_present: false,
            feed_id: None,
            feed_sequence: None,
            feed_digest: None,
            freshness_status: "unverified".to_string(),
            total_components: 0,
            affected_count: 0,
            fixed_count: 0,
            not_affected_count: 0,
            unknown_count: 0,
            unmatched_count: 0,
            affected_ids: Vec::new(),
            unknown_reasons: Vec::new(),
        }
    }
}

/// Trusted-time / freshness metadata supplied to policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyTimeInput {
    /// True ONLY when an explicit trusted epoch source was supplied (OS wall clocks never set this).
    pub trusted_time_available: bool,
    /// Explicitly supplied trusted Unix epoch seconds when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_epoch_s: Option<u64>,
    /// True only when policy expiration and feed freshness were deterministically verified.
    pub freshness_verified: bool,
}

/// Complete typed input structure consumed deterministically by Rego rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationInput {
    /// Policy input schema version ([`POLICY_INPUT_SCHEMA_VERSION_V1`]).
    pub schema_version: String,
    /// Lifecycle transition stage (`"import"`, `"verify"`, `"deploy"`, `"update"`, `"manual"`).
    pub stage: String,
    /// Target runtime posture (`"none"`, `"simulated"`, `"oci"`).
    pub runtime_mode: String,
    /// Verified capsule metadata.
    pub capsule: PolicyCapsuleInput,
    /// Verified cryptographic & recipient access status.
    pub verification: PolicyVerificationInput,
    /// Verified SBOM summary.
    pub sbom: PolicySbomInput,
    /// Verified provenance summary.
    pub provenance: PolicyProvenanceInput,
    /// Verified enclave-bound enterprise approval summary.
    pub enterprise_approval: PolicyApprovalInput,
    /// Authenticated execution requirements summary.
    pub execution_requirements: PolicyExecReqInput,
    /// Honest host capability probe status.
    pub host_capabilities: PolicyHostCapabilityInput,
    /// Offline OSV vulnerability summary.
    pub vulnerabilities: PolicyVulnerabilityInput,
    /// Trusted-time / freshness posture.
    pub time: PolicyTimeInput,
    /// Bounded non-security-override custom input attributes (empty by default).
    #[serde(default)]
    pub custom: BTreeMap<String, String>,
}

impl PolicyEvaluationInput {
    /// Returns canonical CBOR bytes and `"sha256:<hex>"` digest for deterministic evidence binding.
    pub fn canonical_cbor_and_digest(&self) -> Result<(Vec<u8>, String)> {
        let cbor = to_canonical_cbor(self)?;
        let digest = sha256_prefixed(&cbor);
        Ok((cbor, digest))
    }

    fn check_required_input(&self, key: &str) -> Result<bool> {
        match key {
            "capsule" => Ok(true),
            "verification" => Ok(true),
            "sbom" => Ok(self.sbom.present),
            "provenance" => Ok(self.provenance.present),
            "enterprise_approval" => Ok(true),
            "execution_requirements" => Ok(true),
            "host_capabilities" => Ok(self.host_capabilities.evaluated),
            "vulnerabilities" => {
                Ok(self.vulnerabilities.assessed && self.vulnerabilities.feed_present)
            }
            "time" => Ok(self.time.trusted_time_available),
            "stage" | "runtime_mode" => Ok(true),
            other => Err(NsepError::PolicyError(format!(
                "policy bundle declares unsupported required_input `{other}`"
            ))),
        }
    }
}

/// Deterministic evaluation outcome emitted by [`evaluate_policy_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationResult {
    /// Policy bundle identifier that produced this decision.
    pub bundle_id: String,
    /// Policy version string.
    pub policy_version: String,
    /// Policy monotonic sequence number.
    pub policy_sequence: u64,
    /// Exact `"sha256:<hex>"` digest of canonical CBOR bundle bytes.
    pub policy_digest: String,
    /// Engine ID (`"regorus-rego-v1"`).
    pub policy_engine: String,
    /// Engine version (`"0.11.0"`).
    pub policy_engine_version: String,
    /// Exact `"sha256:<hex>"` digest of canonical [`PolicyEvaluationInput`] CBOR bytes.
    pub input_digest: String,
    /// Final four-state deterministic decision (`permit`, `permit_with_obligations`, `deny`, `indeterminate`).
    pub decision: PolicyDecisionKind,
    /// Machine-readable reason strings explaining decision outcome.
    pub reason_codes: Vec<String>,
    /// Evaluated mandatory/advisory obligations attached to decision.
    pub obligations: Vec<PolicyObligation>,
}

/// Validates, compiles, and signs `bundle` using `EnterprisePolicy` DSSE key custody.
pub fn sign_policy_bundle_dsse(
    bundle: &PolicyBundleV1,
    signer: &dyn KeyCustodyProvider,
    limits: &ResourceLimits,
) -> Result<(Vec<u8>, Envelope, String)> {
    if signer.domain() != TrustDomain::Enterprise || signer.role() != KeyRole::EnterprisePolicy {
        return Err(NsepError::TrustViolation(format!(
            "policy signer `{}` must have Enterprise/EnterprisePolicy role (got {:?}/{:?})",
            signer.key_id(),
            signer.domain(),
            signer.role()
        )));
    }
    if signer.entity_id() != bundle.enterprise_id {
        return Err(NsepError::TrustViolation(format!(
            "policy signer entity_id `{}` mismatches bundle enterprise_id `{}`",
            signer.entity_id(),
            bundle.enterprise_id
        )));
    }
    bundle.validate_and_compile(limits)?;
    let (canonical_cbor, envelope) = sign_cbor_dsse(
        POLICY_BUNDLE_DSSE_PAYLOAD_TYPE,
        bundle,
        signer,
        TrustDomain::Enterprise,
        KeyRole::EnterprisePolicy,
    )?;
    let digest = sha256_prefixed(&canonical_cbor);
    let json_bytes = serde_json::to_vec(&envelope)?;
    if json_bytes.len() > limits.max_policy_bundle_bytes {
        return Err(NsepError::PolicyError(format!(
            "signed policy bundle size {} exceeds limit ({})",
            json_bytes.len(),
            limits.max_policy_bundle_bytes
        )));
    }
    Ok((canonical_cbor, envelope, digest))
}

/// Verifies signed policy bundle DSSE signature against `TrustStore` (`EnterprisePolicy` only),
/// checks schema/engine compatibility, compiles Rego rules, and computes canonical digest.
pub fn verify_policy_bundle_dsse(
    envelope: &Envelope,
    trust_store: &TrustStore,
    expected_enterprise_id: Option<&str>,
    limits: &ResourceLimits,
) -> Result<VerifiedPolicyBundle> {
    limits.validate()?;
    let env_json_len = serde_json::to_vec(envelope)?.len();
    if env_json_len > limits.max_policy_bundle_bytes {
        return Err(NsepError::PolicyError(format!(
            "policy DSSE envelope size {} exceeds limit ({})",
            env_json_len, limits.max_policy_bundle_bytes
        )));
    }
    let (bundle, art) = verify_and_decode_cbor_dsse::<PolicyBundleV1>(
        envelope,
        POLICY_BUNDLE_DSSE_PAYLOAD_TYPE,
        trust_store,
        TrustDomain::Enterprise,
        KeyRole::EnterprisePolicy,
        expected_enterprise_id,
    )?;
    let signer = art.accepted_records.first().ok_or_else(|| {
        NsepError::TrustViolation("DSSE verification returned zero accepted signer records".into())
    })?;
    if bundle.enterprise_id != signer.entity_id {
        return Err(NsepError::TrustViolation(format!(
            "policy bundle enterprise_id `{}` mismatches verified signer `{}` entity `{}`",
            bundle.enterprise_id, signer.key_id, signer.entity_id
        )));
    }
    bundle.validate_and_compile(limits)?;
    let policy_digest = sha256_prefixed(&art.payload_bytes);
    Ok(VerifiedPolicyBundle {
        bundle,
        policy_digest,
        signer_key_id: signer.key_id.clone(),
        canonical_cbor: art.payload_bytes,
    })
}

/// Reads and verifies a signed policy bundle JSON file atomically without following symlinks.
pub fn verify_policy_bundle_path(
    path: &Path,
    trust_store: &TrustStore,
    expected_enterprise_id: Option<&str>,
    limits: &ResourceLimits,
) -> Result<VerifiedPolicyBundle> {
    let raw = read_bounded_regular_file_nofollow(
        path,
        limits.max_policy_bundle_bytes,
        BoundedReadKind::PolicyBundle,
    )?;
    let env: Envelope = serde_json::from_slice(&raw)
        .map_err(|e| NsepError::PolicyError(format!("invalid policy bundle DSSE JSON: {e}")))?;
    verify_policy_bundle_dsse(&env, trust_store, expected_enterprise_id, limits)
}

/// Performs unverified bounded inspection of an on-disk policy bundle file.
pub fn inspect_policy_bundle_path(
    path: &Path,
    limits: &ResourceLimits,
) -> Result<serde_json::Value> {
    let raw = read_bounded_regular_file_nofollow(
        path,
        limits.max_policy_bundle_bytes,
        BoundedReadKind::PolicyBundle,
    )?;
    let env: Envelope = serde_json::from_slice(&raw)
        .map_err(|e| NsepError::PolicyError(format!("invalid policy bundle DSSE JSON: {e}")))?;
    if env.payload_type != POLICY_BUNDLE_DSSE_PAYLOAD_TYPE {
        return Err(NsepError::UnexpectedPayloadType {
            expected: POLICY_BUNDLE_DSSE_PAYLOAD_TYPE,
            found: env.payload_type,
        });
    }
    if env.signatures.is_empty() {
        return Err(NsepError::PolicyError(
            "policy bundle DSSE contains zero signatures".to_string(),
        ));
    }
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    use base64::Engine;
    let payload_bytes = STANDARD
        .decode(&env.payload)
        .or_else(|_| URL_SAFE.decode(&env.payload))
        .map_err(|e| NsepError::PolicyError(format!("invalid DSSE base64 payload: {e}")))?;
    let bundle: PolicyBundleV1 = from_canonical_cbor(&payload_bytes)?;
    bundle.validate_and_compile(limits)?;
    Ok(serde_json::json!({
        "verified": false,
        "notice": "unverified structural preview only; run `oort-cp policy verify` against TrustStore before trusting",
        "policy_digest": sha256_prefixed(&payload_bytes),
        "signature_count": env.signatures.len(),
        "bundle": {
            "format_version": bundle.format_version,
            "bundle_id": bundle.bundle_id,
            "enterprise_id": bundle.enterprise_id,
            "policy_version": bundle.policy_version,
            "policy_sequence": bundle.policy_sequence,
            "policy_engine": bundle.policy_engine,
            "policy_engine_version": bundle.policy_engine_version,
            "package_name": bundle.package_name,
            "required_inputs": bundle.required_inputs,
            "not_after_epoch_s": bundle.not_after_epoch_s,
            "metadata": bundle.metadata,
        }
    }))
}

/// Deterministically evaluates a verified policy bundle against internal verified inputs,
/// tracking missing required facts (`Indeterminate`), expiration under trusted time, default-deny
/// decision rules, and obligation satisfaction.
pub fn evaluate_policy_bundle(
    verified_bundle: &VerifiedPolicyBundle,
    input: &PolicyEvaluationInput,
    limits: &ResourceLimits,
) -> Result<PolicyEvaluationResult> {
    limits.validate()?;
    let bundle = &verified_bundle.bundle;
    bundle.validate_and_compile(limits)?;

    let (_cbor, input_digest) = input.canonical_cbor_and_digest()?;
    let input_json = serde_json::to_string(input)?;
    if input_json.len() > limits.max_policy_eval_input_bytes {
        return Err(NsepError::PolicyError(format!(
            "policy evaluation input JSON size {} exceeds limit ({})",
            input_json.len(),
            limits.max_policy_eval_input_bytes
        )));
    }

    let mut missing_reasons = Vec::new();
    if let Some(expiry) = bundle.not_after_epoch_s {
        if !input.time.trusted_time_available {
            missing_reasons.push("policy_expiration_trusted_time_unavailable".to_string());
        } else if let Some(now_epoch) = input.time.trusted_epoch_s {
            if now_epoch > expiry {
                return Ok(PolicyEvaluationResult {
                    bundle_id: bundle.bundle_id.clone(),
                    policy_version: bundle.policy_version.clone(),
                    policy_sequence: bundle.policy_sequence,
                    policy_digest: verified_bundle.policy_digest.clone(),
                    policy_engine: bundle.policy_engine.clone(),
                    policy_engine_version: bundle.policy_engine_version.clone(),
                    input_digest,
                    decision: PolicyDecisionKind::Deny,
                    reason_codes: vec!["policy_expired".to_string()],
                    obligations: Vec::new(),
                });
            }
        }
    }

    for req_key in &bundle.required_inputs {
        if !input.check_required_input(req_key)? {
            missing_reasons.push(format!("missing_required_input:{req_key}"));
        }
    }
    if !missing_reasons.is_empty() {
        return Ok(PolicyEvaluationResult {
            bundle_id: bundle.bundle_id.clone(),
            policy_version: bundle.policy_version.clone(),
            policy_sequence: bundle.policy_sequence,
            policy_digest: verified_bundle.policy_digest.clone(),
            policy_engine: bundle.policy_engine.clone(),
            policy_engine_version: bundle.policy_engine_version.clone(),
            input_digest,
            decision: PolicyDecisionKind::Indeterminate,
            reason_codes: missing_reasons,
            obligations: Vec::new(),
        });
    }

    let mut engine = build_sandboxed_rego_engine(&bundle.policy_rego, limits)?;
    let rego_input = RegoValue::from_json_str(&input_json)
        .map_err(|e| NsepError::PolicyError(format!("failed building Rego input value: {e}")))?;
    engine.set_input(rego_input);

    let pkg = &bundle.package_name;
    let dec_val = match engine.eval_rule(format!("data.{pkg}.decision")) {
        Ok(v) => v,
        Err(e) => {
            return Ok(PolicyEvaluationResult {
                bundle_id: bundle.bundle_id.clone(),
                policy_version: bundle.policy_version.clone(),
                policy_sequence: bundle.policy_sequence,
                policy_digest: verified_bundle.policy_digest.clone(),
                policy_engine: bundle.policy_engine.clone(),
                policy_engine_version: bundle.policy_engine_version.clone(),
                input_digest,
                decision: PolicyDecisionKind::Indeterminate,
                reason_codes: vec![format!("policy_evaluation_halted: {e}")],
                obligations: Vec::new(),
            });
        }
    };

    let mut reason_codes =
        extract_rego_string_list(&mut engine, &format!("data.{pkg}.reason_codes"));
    let deny_reasons = extract_rego_string_list(&mut engine, &format!("data.{pkg}.deny_reasons"));
    let indet_reasons =
        extract_rego_string_list(&mut engine, &format!("data.{pkg}.indeterminate_reasons"));
    for d in &deny_reasons {
        if !reason_codes.contains(d) {
            reason_codes.push(d.clone());
        }
    }
    for i in &indet_reasons {
        if !reason_codes.contains(i) {
            reason_codes.push(i.clone());
        }
    }

    let raw_obligations =
        extract_rego_obligations(&mut engine, &format!("data.{pkg}.obligations"))?;
    let obligations = resolve_obligations(raw_obligations, input);

    let mut decision = match dec_val.as_string() {
        Ok(s) if s.as_ref() == "permit" => PolicyDecisionKind::Permit,
        Ok(s) if s.as_ref() == "permit_with_obligations" => {
            PolicyDecisionKind::PermitWithObligations
        }
        Ok(s) if s.as_ref() == "indeterminate" => PolicyDecisionKind::Indeterminate,
        Ok(s) if s.as_ref() == "deny" => PolicyDecisionKind::Deny,
        _ => {
            if !reason_codes
                .iter()
                .any(|r| r == "invalid_or_missing_decision")
            {
                reason_codes.push("invalid_or_missing_decision".to_string());
            }
            PolicyDecisionKind::Deny
        }
    };

    if !deny_reasons.is_empty() || !indet_reasons.is_empty() {
        if !deny_reasons.is_empty() {
            decision = PolicyDecisionKind::Deny;
        } else if !indet_reasons.is_empty() && !matches!(decision, PolicyDecisionKind::Deny) {
            decision = PolicyDecisionKind::Indeterminate;
        }
    }

    if !obligations.is_empty() && matches!(decision, PolicyDecisionKind::Permit) {
        decision = PolicyDecisionKind::PermitWithObligations;
    }

    if reason_codes.is_empty() {
        reason_codes.push(match decision {
            PolicyDecisionKind::Permit => "policy_permitted".to_string(),
            PolicyDecisionKind::PermitWithObligations => {
                "policy_permitted_with_obligations".to_string()
            }
            PolicyDecisionKind::Deny => "policy_default_deny".to_string(),
            PolicyDecisionKind::Indeterminate => "policy_indeterminate".to_string(),
        });
    }

    Ok(PolicyEvaluationResult {
        bundle_id: bundle.bundle_id.clone(),
        policy_version: bundle.policy_version.clone(),
        policy_sequence: bundle.policy_sequence,
        policy_digest: verified_bundle.policy_digest.clone(),
        policy_engine: bundle.policy_engine.clone(),
        policy_engine_version: bundle.policy_engine_version.clone(),
        input_digest,
        decision,
        reason_codes,
        obligations,
    })
}

fn build_sandboxed_rego_engine(rego_source: &str, limits: &ResourceLimits) -> Result<Engine> {
    ensure_deterministic_tick_source();
    let max_bytes =
        std::num::NonZeroUsize::new(limits.max_policy_source_bytes).ok_or_else(|| {
            NsepError::PolicyError("max_policy_source_bytes must be >= 1".to_string())
        })?;
    let mut engine = Engine::new();
    engine.set_policy_length_config(PolicyLengthConfig {
        max_col: NonZeroU32::new(DEFAULT_MAX_COL).unwrap_or(NonZeroU32::MIN),
        max_file_bytes: max_bytes,
        max_lines: std::num::NonZeroUsize::new(DEFAULT_MAX_LINES)
            .unwrap_or(std::num::NonZeroUsize::MIN),
    });
    engine.set_strict_builtin_errors(true);
    engine.set_execution_timer_config(ExecutionTimerConfig {
        limit: Duration::from_millis(limits.max_policy_execution_work_units),
        check_interval: NonZeroU32::new(WORK_UNIT_CHECK_INTERVAL).unwrap_or(NonZeroU32::MIN),
    });
    engine
        .add_policy(
            "enterprise_policy.rego".to_string(),
            rego_source.to_string(),
        )
        .map_err(|e| {
            NsepError::PolicyError(format!(
                "invalid Rego policy syntax or built-in reference: {e}"
            ))
        })?;
    Ok(engine)
}

fn extract_rego_string_list(engine: &mut Engine, query: &str) -> Vec<String> {
    match engine.eval_rule(query.to_string()) {
        Ok(val) => match val.to_json_str() {
            Ok(js) => match serde_json::from_str::<serde_json::Value>(&js) {
                Ok(serde_json::Value::Array(arr)) => arr
                    .into_iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect(),
                _ => Vec::new(),
            },
            Err(_) => Vec::new(),
        },
        Err(_) => Vec::new(),
    }
}

fn extract_rego_obligations(
    engine: &mut Engine,
    query: &str,
) -> Result<Vec<(String, String, bool)>> {
    let Ok(val) = engine.eval_rule(query.to_string()) else {
        return Ok(Vec::new());
    };
    if matches!(val, RegoValue::Undefined) {
        return Ok(Vec::new());
    }
    let js = val.to_json_str().map_err(|e| {
        NsepError::PolicyError(format!("failed serializing policy obligations: {e}"))
    })?;
    let parsed: serde_json::Value = serde_json::from_str(&js).map_err(|e| {
        NsepError::PolicyError(format!("invalid policy obligations output JSON: {e}"))
    })?;
    let Some(arr) = parsed.as_array() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in arr {
        if let Some(id) = item.as_str() {
            out.push((id.to_string(), id.to_string(), true));
        } else if let Some(obj) = item.as_object() {
            let id = obj.get("id").and_then(|v| v.as_str()).ok_or_else(|| {
                NsepError::PolicyError("policy obligation object missing `id`".to_string())
            })?;
            let description = obj
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or(id);
            let mandatory = obj
                .get("mandatory")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            out.push((id.to_string(), description.to_string(), mandatory));
        }
    }
    Ok(out)
}

fn resolve_obligations(
    raw: Vec<(String, String, bool)>,
    input: &PolicyEvaluationInput,
) -> Vec<PolicyObligation> {
    raw.into_iter()
        .map(|(id, description, mandatory)| {
            let satisfied = match id.as_str() {
                "require_oci_runtime" => {
                    input.runtime_mode == "oci"
                        && input.host_capabilities.host_prerequisites_satisfied
                }
                "require_sealed_capsule" => input.capsule.sealing_mode == "sealed",
                "require_vendor_attested_sbom" => {
                    input.sbom.completeness.as_deref() == Some("vendor_attested")
                }
                "require_provenance" => input.provenance.verified,
                "require_approved_enclave" => input.enterprise_approval.enclave_bound_verified,
                "require_verified_vuln_feed_freshness" => input.time.freshness_verified,
                "require_zero_unknown_vulnerabilities" => {
                    input.vulnerabilities.assessed && input.vulnerabilities.unknown_count == 0
                }
                // Any unrecognized or manual external obligation defaults fail-closed (`satisfied: false`).
                _ => false,
            };
            PolicyObligation {
                id,
                description,
                mandatory,
                satisfied,
            }
        })
        .collect()
}

pub(crate) fn policy_dir(enclave_dir: &Path) -> PathBuf {
    enclave_dir.join("policy")
}

fn policy_config_path(enclave_dir: &Path) -> PathBuf {
    policy_dir(enclave_dir).join("config.json")
}

fn policy_floor_path(enclave_dir: &Path) -> PathBuf {
    policy_dir(enclave_dir).join("policy_floor.json")
}

fn active_policy_path(enclave_dir: &Path) -> PathBuf {
    policy_dir(enclave_dir).join("active_policy.dsse.json")
}

fn pending_install_tx_path(enclave_dir: &Path) -> PathBuf {
    policy_dir(enclave_dir).join(".pending_install.json")
}

fn policy_bundles_dir(enclave_dir: &Path) -> PathBuf {
    policy_dir(enclave_dir).join("bundles")
}

fn archive_policy_path(enclave_dir: &Path, policy_digest: &str) -> Result<PathBuf> {
    let hex_part = policy_digest.strip_prefix("sha256:").ok_or_else(|| {
        NsepError::PolicyError("policy digest missing `sha256:` prefix".to_string())
    })?;
    validate_sha256_hex(hex_part)?;
    Ok(policy_bundles_dir(enclave_dir).join(format!("{hex_part}.dsse.json")))
}

fn load_enclave_policy_config_unlocked(
    enclave_dir: &Path,
    expected_identity: &EnclaveInstanceIdentity,
    limits: &ResourceLimits,
) -> Result<Option<EnclavePolicyConfig>> {
    check_no_intermediate_user_symlinks(&policy_dir(enclave_dir))?;
    let path = policy_config_path(enclave_dir);
    match open_regular_file_path_nofollow(&path) {
        Ok(file) => {
            let bytes = read_bounded_opened_file(
                &file,
                "policy/config.json",
                limits.max_active_deployment_bytes,
                BoundedReadKind::EnclaveConfig,
            )?;
            let cfg: EnclavePolicyConfig = serde_json::from_slice(&bytes).map_err(|e| {
                NsepError::PolicyError(format!("corrupt enclave policy config.json: {e}"))
            })?;
            if cfg.format_version != ENCLAVE_POLICY_CONFIG_FORMAT_VERSION {
                return Err(NsepError::PolicyError(format!(
                    "unsupported enclave policy config version `{}`",
                    cfg.format_version
                )));
            }
            if cfg.enterprise_id != expected_identity.enterprise_id
                || cfg.enclave_identity_key_id != expected_identity.identity_key_id
                || cfg.enclave_identity_public_key_sha256
                    != expected_identity.identity_public_key_sha256
                || cfg.enclave_identity_generation != expected_identity.identity_generation
            {
                return Err(NsepError::PolicyError(
                    "enclave policy config identity binding mismatches current local enclave identity/generation"
                        .to_string(),
                ));
            }
            Ok(Some(cfg))
        }
        Err(NsepError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn load_policy_floor_unlocked(
    enclave_dir: &Path,
    expected_identity: &EnclaveInstanceIdentity,
    limits: &ResourceLimits,
) -> Result<Option<PolicyRollbackState>> {
    check_no_intermediate_user_symlinks(&policy_dir(enclave_dir))?;
    let path = policy_floor_path(enclave_dir);
    match open_regular_file_path_nofollow(&path) {
        Ok(file) => {
            let bytes = read_bounded_opened_file(
                &file,
                "policy/policy_floor.json",
                limits.max_active_deployment_bytes,
                BoundedReadKind::EnclaveConfig,
            )?;
            let floor: PolicyRollbackState = serde_json::from_slice(&bytes).map_err(|e| {
                NsepError::PolicyError(format!("corrupt policy/policy_floor.json: {e}"))
            })?;
            if floor.format_version != POLICY_FLOOR_FORMAT_VERSION {
                return Err(NsepError::PolicyError(format!(
                    "unsupported policy floor format_version `{}`",
                    floor.format_version
                )));
            }
            if floor.enterprise_id != expected_identity.enterprise_id
                || floor.enclave_identity_key_id != expected_identity.identity_key_id
                || floor.enclave_identity_public_key_sha256
                    != expected_identity.identity_public_key_sha256
                || floor.enclave_identity_generation != expected_identity.identity_generation
            {
                return Err(NsepError::PolicyError(
                    "policy floor enclave identity binding mismatches current local enclave identity/generation"
                        .to_string(),
                ));
            }
            Ok(Some(floor))
        }
        Err(NsepError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn sweep_policy_temp_files_locked(enclave_dir: &Path) {
    let pdir = policy_dir(enclave_dir);
    if let Ok(rd) = fs::read_dir(&pdir) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".policy-tmp-") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

fn reconcile_pending_policy_install_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity: &EnclaveInstanceIdentity,
    limits: &ResourceLimits,
) -> Result<()> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: reconcile_pending_policy_install_locked requires exclusive enclave lock"
                .to_string(),
        ));
    }
    sweep_policy_temp_files_locked(enclave_dir);
    check_no_intermediate_user_symlinks(&policy_dir(enclave_dir))?;
    let pending_path = pending_install_tx_path(enclave_dir);
    let pending_file = match open_regular_file_path_nofollow(&pending_path) {
        Ok(f) => f,
        Err(NsepError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };

    let bytes = read_bounded_opened_file(
        &pending_file,
        "policy/.pending_install.json",
        limits.max_active_deployment_bytes,
        BoundedReadKind::EnclaveConfig,
    )?;
    let tx: PendingPolicyInstallTx = serde_json::from_slice(&bytes).map_err(|e| {
        NsepError::PolicyError(format!("corrupt policy/.pending_install.json journal: {e}"))
    })?;
    if tx.format_version != PENDING_POLICY_TX_FORMAT_VERSION {
        return Err(NsepError::PolicyError(format!(
            "unsupported pending policy install journal version `{}`",
            tx.format_version
        )));
    }
    if tx.enterprise_id != identity.enterprise_id
        || tx.enclave_identity_key_id != identity.identity_key_id
        || tx.enclave_identity_public_key_sha256 != identity.identity_public_key_sha256
        || tx.enclave_identity_generation != identity.identity_generation
    {
        return Err(NsepError::PolicyError(
            "pending policy install journal does not match current enclave identity/generation"
                .to_string(),
        ));
    }

    let archive = archive_policy_path(enclave_dir, &tx.policy_digest)?;
    let active_path = active_policy_path(enclave_dir);
    let active_verified = verify_policy_bundle_path(
        &active_path,
        trust_store,
        Some(&identity.enterprise_id),
        limits,
    )
    .ok();

    match active_verified {
        Some(v)
            if v.policy_digest == tx.policy_digest
                && v.bundle.policy_sequence == tx.policy_sequence =>
        {
            // Roll forward policy floor cleanly using authenticated archived bytes.
            if !archive.exists() {
                let raw_active = read_bounded_regular_file_nofollow(
                    &active_path,
                    limits.max_policy_bundle_bytes,
                    BoundedReadKind::PolicyBundle,
                )?;
                ensure_private_dir_nofollow(&policy_bundles_dir(enclave_dir))?;
                write_atomic_noclobber_nofollow(&archive, &raw_active, false)?;
            }
            let floor = PolicyRollbackState {
                format_version: POLICY_FLOOR_FORMAT_VERSION.to_string(),
                enterprise_id: identity.enterprise_id.clone(),
                active_bundle_id: v.bundle.bundle_id.clone(),
                active_policy_version: v.bundle.policy_version.clone(),
                active_policy_sequence: v.bundle.policy_sequence,
                active_policy_digest: v.policy_digest.clone(),
                enclave_identity_key_id: identity.identity_key_id.clone(),
                enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
                enclave_identity_generation: identity.identity_generation,
            };
            let floor_bytes = serde_json::to_vec_pretty(&floor)?;
            write_atomic_replace_nofollow(&policy_floor_path(enclave_dir), &floor_bytes)?;
            sync_dir_nofollow(&policy_dir(enclave_dir))?;
        }
        _ => {
            // Crashed before active_policy.dsse.json finished publishing; abort incomplete journal cleanly.
        }
    }
    let _ = fs::remove_file(&pending_path);
    sync_dir_nofollow(&policy_dir(enclave_dir))?;
    Ok(())
}

/// Configures enclave policy enforcement mode (`Disabled`, `Enforced`, or `StrictRequired`)
/// under exclusive `L1` enclave lock.
pub(crate) fn configure_enclave_policy_mode_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    identity: &EnclaveInstanceIdentity,
    mode: PolicyEnforcementMode,
    limits: &ResourceLimits,
) -> Result<EnclavePolicyConfig> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "configure_enclave_policy_mode_locked requires exclusive enclave lock".to_string(),
        ));
    }
    ensure_dir_tree_nofollow(enclave_dir, false)?;
    let pdir = policy_dir(enclave_dir);
    ensure_private_dir_nofollow(&pdir)?;
    if matches!(mode, PolicyEnforcementMode::Disabled)
        && load_policy_floor_unlocked(enclave_dir, identity, limits)?.is_some()
    {
        return Err(NsepError::PolicyError(
            "cannot silently downgrade enclave to `disabled` once a policy floor has been committed"
                .to_string(),
        ));
    }
    let cfg = EnclavePolicyConfig {
        format_version: ENCLAVE_POLICY_CONFIG_FORMAT_VERSION.to_string(),
        enterprise_id: identity.enterprise_id.clone(),
        mode,
        enclave_identity_key_id: identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: identity.identity_generation,
    };
    let bytes = serde_json::to_vec_pretty(&cfg)?;
    write_atomic_replace_nofollow(&policy_config_path(enclave_dir), &bytes)?;
    sync_dir_nofollow(&pdir)?;
    Ok(cfg)
}

/// Atomically installs a signed enterprise policy bundle inside `<enclave_dir>/policy/` with
/// monotonic `policy_sequence` anti-rollback, equivocation checks, and WAL crash recovery.
#[allow(clippy::too_many_arguments)]
pub(crate) fn install_policy_bundle_locked(
    lock: &EnclaveLockProof<'_>,
    bundle_path: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity: &EnclaveInstanceIdentity,
    enforce_mode: Option<PolicyEnforcementMode>,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<PolicyInstallFaultPoint>,
) -> Result<InstalledPolicySummary> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "install_policy_bundle_locked requires exclusive enclave lock".to_string(),
        ));
    }
    ensure_dir_tree_nofollow(enclave_dir, false)?;
    let pdir = policy_dir(enclave_dir);
    let bdir = policy_bundles_dir(enclave_dir);
    ensure_private_dir_nofollow(&pdir)?;
    ensure_private_dir_nofollow(&bdir)?;

    reconcile_pending_policy_install_locked(lock, enclave_dir, trust_store, identity, limits)?;

    let raw_bundle = read_bounded_regular_file_nofollow(
        bundle_path,
        limits.max_policy_bundle_bytes,
        BoundedReadKind::PolicyBundle,
    )?;
    let env: Envelope = serde_json::from_slice(&raw_bundle)
        .map_err(|e| NsepError::PolicyError(format!("invalid policy bundle JSON: {e}")))?;
    let verified =
        verify_policy_bundle_dsse(&env, trust_store, Some(&identity.enterprise_id), limits)?;

    let existing_floor = load_policy_floor_unlocked(enclave_dir, identity, limits)?;
    if let Some(floor) = &existing_floor {
        if verified.bundle.policy_sequence < floor.active_policy_sequence {
            return Err(NsepError::AntiRollbackViolation(format!(
                "policy rollback rejected: candidate sequence {} < active floor {}",
                verified.bundle.policy_sequence, floor.active_policy_sequence
            )));
        }
        if verified.bundle.policy_sequence == floor.active_policy_sequence
            && verified.policy_digest != floor.active_policy_digest
        {
            return Err(NsepError::PolicyError(format!(
                "conflicting policy digest `{}` for already committed policy_sequence {} (expected `{}`)",
                verified.policy_digest, floor.active_policy_sequence, floor.active_policy_digest
            )));
        }
    }

    let archive = archive_policy_path(enclave_dir, &verified.policy_digest)?;
    if existing_floor.as_ref().is_some_and(|f| {
        f.active_policy_sequence == verified.bundle.policy_sequence
            && f.active_policy_digest == verified.policy_digest
    }) {
        let cfg = load_enclave_policy_config_unlocked(enclave_dir, identity, limits)?;
        let effective_mode = enforce_mode
            .or_else(|| cfg.as_ref().map(|c| c.mode))
            .unwrap_or(PolicyEnforcementMode::Enforced);
        return Ok(InstalledPolicySummary {
            mode: effective_mode,
            bundle_id: verified.bundle.bundle_id,
            policy_version: verified.bundle.policy_version,
            policy_sequence: verified.bundle.policy_sequence,
            policy_digest: verified.policy_digest,
            signer_key_id: verified.signer_key_id,
            enterprise_id: verified.bundle.enterprise_id,
            archive_path: archive,
        });
    }

    let tx = PendingPolicyInstallTx {
        format_version: PENDING_POLICY_TX_FORMAT_VERSION.to_string(),
        enterprise_id: identity.enterprise_id.clone(),
        bundle_id: verified.bundle.bundle_id.clone(),
        policy_version: verified.bundle.policy_version.clone(),
        policy_sequence: verified.bundle.policy_sequence,
        policy_digest: verified.policy_digest.clone(),
        enclave_identity_key_id: identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: identity.identity_generation,
    };
    write_atomic_replace_nofollow(
        &pending_install_tx_path(enclave_dir),
        &serde_json::to_vec_pretty(&tx)?,
    )?;
    #[cfg(test)]
    if matches!(
        fault,
        Some(PolicyInstallFaultPoint::PendingTxWriteBeforeArchive)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after policy pending tx write",
        )));
    }

    match write_atomic_noclobber_nofollow(&archive, &raw_bundle, false) {
        Ok(()) => {}
        Err(NsepError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = verify_policy_bundle_path(
                &archive,
                trust_store,
                Some(&identity.enterprise_id),
                limits,
            )?;
            if existing.policy_digest != verified.policy_digest {
                return Err(NsepError::IntegrityFailure(
                    "existing archived policy bundle digest mismatches".to_string(),
                ));
            }
        }
        Err(e) => return Err(e),
    }
    #[cfg(test)]
    if matches!(
        fault,
        Some(PolicyInstallFaultPoint::ArchiveBeforeActivePolicy)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after policy archive write",
        )));
    }

    write_atomic_replace_nofollow(&active_policy_path(enclave_dir), &raw_bundle)?;
    #[cfg(test)]
    if matches!(
        fault,
        Some(PolicyInstallFaultPoint::ActivePolicyBeforeFloor)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after active_policy write before floor update",
        )));
    }

    let floor = PolicyRollbackState {
        format_version: POLICY_FLOOR_FORMAT_VERSION.to_string(),
        enterprise_id: identity.enterprise_id.clone(),
        active_bundle_id: verified.bundle.bundle_id.clone(),
        active_policy_version: verified.bundle.policy_version.clone(),
        active_policy_sequence: verified.bundle.policy_sequence,
        active_policy_digest: verified.policy_digest.clone(),
        enclave_identity_key_id: identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: identity.identity_generation,
    };
    write_atomic_replace_nofollow(
        &policy_floor_path(enclave_dir),
        &serde_json::to_vec_pretty(&floor)?,
    )?;

    let existing_cfg = load_enclave_policy_config_unlocked(enclave_dir, identity, limits)?;
    let next_mode = match (enforce_mode, existing_cfg.as_ref().map(|c| c.mode)) {
        (Some(PolicyEnforcementMode::Disabled), Some(PolicyEnforcementMode::StrictRequired)) => {
            return Err(NsepError::PolicyError(
                "cannot weaken strict_required enclave policy mode to disabled during install"
                    .to_string(),
            ));
        }
        (Some(m), _) => m,
        (None, Some(PolicyEnforcementMode::StrictRequired)) => {
            PolicyEnforcementMode::StrictRequired
        }
        (None, _) => PolicyEnforcementMode::Enforced,
    };
    let cfg = EnclavePolicyConfig {
        format_version: ENCLAVE_POLICY_CONFIG_FORMAT_VERSION.to_string(),
        enterprise_id: identity.enterprise_id.clone(),
        mode: next_mode,
        enclave_identity_key_id: identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: identity.identity_generation,
    };
    write_atomic_replace_nofollow(
        &policy_config_path(enclave_dir),
        &serde_json::to_vec_pretty(&cfg)?,
    )?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(PolicyInstallFaultPoint::FloorBeforePendingCleanup)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after policy floor update before pending cleanup",
        )));
    }

    let _ = fs::remove_file(pending_install_tx_path(enclave_dir));
    sync_dir_nofollow(&bdir)?;
    sync_dir_nofollow(&pdir)?;

    Ok(InstalledPolicySummary {
        mode: next_mode,
        bundle_id: verified.bundle.bundle_id,
        policy_version: verified.bundle.policy_version,
        policy_sequence: verified.bundle.policy_sequence,
        policy_digest: verified.policy_digest,
        signer_key_id: verified.signer_key_id,
        enterprise_id: verified.bundle.enterprise_id,
        archive_path: archive,
    })
}

/// Resolves the mandatory active enterprise policy inside `enclave_dir` during verify/import/deploy/update.
///
/// Fails closed if `EnclavePolicyConfig` is `StrictRequired` (or `Enforced` with a committed floor)
/// and `active_policy.dsse.json` is missing, tampered, untrusted, or mismatched to `policy_floor`.
pub(crate) fn load_enforced_active_policy_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity: &EnclaveInstanceIdentity,
    limits: &ResourceLimits,
) -> Result<(PolicyEnforcementMode, Option<VerifiedPolicyBundle>)> {
    if lock.is_exclusive() {
        reconcile_pending_policy_install_locked(lock, enclave_dir, trust_store, identity, limits)?;
    }
    let cfg = load_enclave_policy_config_unlocked(enclave_dir, identity, limits)?;
    let floor = load_policy_floor_unlocked(enclave_dir, identity, limits)?;
    let mode = cfg.as_ref().map(|c| c.mode).unwrap_or_else(|| {
        if floor.is_some() {
            PolicyEnforcementMode::Enforced
        } else {
            PolicyEnforcementMode::Disabled
        }
    });

    match (mode, floor) {
        (PolicyEnforcementMode::Disabled, None) => Ok((PolicyEnforcementMode::Disabled, None)),
        (PolicyEnforcementMode::Disabled, Some(_)) => Err(NsepError::PolicyError(
            "contradictory enclave policy state: config is disabled while policy_floor exists"
                .to_string(),
        )),
        (PolicyEnforcementMode::StrictRequired, None) => Err(NsepError::PolicyError(
            "enclave policy mode is strict_required, but no active policy bundle is installed"
                .to_string(),
        )),
        (PolicyEnforcementMode::Enforced, None) => {
            if active_policy_path(enclave_dir).exists() {
                return Err(NsepError::PolicyError(
                    "active_policy.dsse.json present without committed policy_floor.json"
                        .to_string(),
                ));
            }
            Ok((PolicyEnforcementMode::Enforced, None))
        }
        (
            mode @ (PolicyEnforcementMode::Enforced | PolicyEnforcementMode::StrictRequired),
            Some(floor),
        ) => {
            let active = verify_policy_bundle_path(
                &active_policy_path(enclave_dir),
                trust_store,
                Some(&identity.enterprise_id),
                limits,
            )?;
            if active.bundle.policy_sequence != floor.active_policy_sequence
                || active.policy_digest != floor.active_policy_digest
            {
                return Err(NsepError::PolicyError(format!(
                    "active policy (`{}`, seq {}) does not match committed floor (`{}`, seq {})",
                    active.policy_digest,
                    active.bundle.policy_sequence,
                    floor.active_policy_digest,
                    floor.active_policy_sequence
                )));
            }
            Ok((mode, Some(active)))
        }
    }
}

/// Lists archived policy bundles installed inside `<enclave_dir>/policy/bundles/`.
pub(crate) fn list_installed_policies_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity: &EnclaveInstanceIdentity,
    limits: &ResourceLimits,
) -> Result<(
    PolicyEnforcementMode,
    Option<PolicyRollbackState>,
    Vec<InstalledPolicySummary>,
)> {
    let (mode, _) =
        load_enforced_active_policy_locked(lock, enclave_dir, trust_store, identity, limits)
            .unwrap_or((PolicyEnforcementMode::Disabled, None));
    let floor = load_policy_floor_unlocked(enclave_dir, identity, limits)?;
    let bdir = policy_bundles_dir(enclave_dir);
    let mut items = Vec::new();
    if bdir.exists() {
        check_no_intermediate_user_symlinks(&bdir)?;
        for entry in fs::read_dir(&bdir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "json") {
                let v = verify_policy_bundle_path(
                    &path,
                    trust_store,
                    Some(&identity.enterprise_id),
                    limits,
                )?;
                items.push(InstalledPolicySummary {
                    mode,
                    bundle_id: v.bundle.bundle_id,
                    policy_version: v.bundle.policy_version,
                    policy_sequence: v.bundle.policy_sequence,
                    policy_digest: v.policy_digest,
                    signer_key_id: v.signer_key_id,
                    enterprise_id: v.bundle.enterprise_id,
                    archive_path: path,
                });
            }
        }
    }
    items.sort_by_key(|a| a.policy_sequence);
    Ok((mode, floor, items))
}

fn validate_rego_package_name(pkg: &str) -> Result<()> {
    if pkg.is_empty() || pkg.len() > 128 {
        return Err(NsepError::PolicyError(
            "policy package_name length must be 1..=128".to_string(),
        ));
    }
    for seg in pkg.split('.') {
        if seg.is_empty() || !seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(NsepError::PolicyError(format!(
                "invalid Rego package_name `{pkg}`"
            )));
        }
    }
    Ok(())
}

fn validate_bounded_policy_text(label: &str, s: &str, max_len: usize) -> Result<()> {
    if s.is_empty() || s.len() > max_len {
        return Err(NsepError::PolicyError(format!(
            "{label} length {} out of valid range 1..={max_len}",
            s.len()
        )));
    }
    if s.chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
    {
        return Err(NsepError::PolicyError(format!(
            "{label} contains forbidden control characters"
        )));
    }
    Ok(())
}

/// Converts a verified `OfflineVerificationReport`, host capability summary, and vulnerability scan
/// into the canonical non-spoofable [`PolicyEvaluationInput`].
#[allow(clippy::too_many_arguments)]
pub fn build_policy_evaluation_input(
    stage: &str,
    runtime_mode: &str,
    verified: &crate::capsule::VerifiedCapsule,
    host_caps: PolicyHostCapabilityInput,
    vulns: PolicyVulnerabilityInput,
    trusted_epoch_s: Option<u64>,
    bundle_max_feed_age_ok: bool,
) -> PolicyEvaluationInput {
    use crate::capsule::{
        ApprovalVerificationState, ProvenanceVerificationState, RecipientAccessState,
        SbomVerificationState, SealingVerificationState,
    };

    let sealing_mode = match verified.sealing_mode {
        SealingMode::Plaintext => "plaintext",
        SealingMode::Sealed => "sealed",
    };
    let (sealing_status, seal_ctx_sha) = match &verified.verification_report.sealing {
        SealingVerificationState::NotSealed => ("not_sealed".to_string(), None),
        SealingVerificationState::SealedCiphertextVerified {
            seal_context_sha256,
            ..
        } => (
            "sealed_ciphertext_verified".to_string(),
            Some(seal_context_sha256.clone()),
        ),
    };
    let (rcpt_status, rcpt_key_id, rcpt_revoked) =
        match &verified.verification_report.recipient_access {
            RecipientAccessState::NotApplicable => ("not_applicable".to_string(), None, false),
            RecipientAccessState::NoProviderSupplied => {
                ("no_provider_supplied".to_string(), None, false)
            }
            RecipientAccessState::MatchedActiveInTrustStore {
                recipient_key_id, ..
            } => (
                "matched_active".to_string(),
                Some(recipient_key_id.clone()),
                false,
            ),
            RecipientAccessState::UnwrappedVerified {
                recipient_key_id, ..
            } => (
                "unwrapped_verified".to_string(),
                Some(recipient_key_id.clone()),
                false,
            ),
            RecipientAccessState::RevokedRecipient {
                recipient_key_id, ..
            } => ("revoked".to_string(), Some(recipient_key_id.clone()), true),
            RecipientAccessState::MissingAuthorizedRecipient => {
                ("missing_authorized_recipient".to_string(), None, false)
            }
        };

    let sbom = match &verified.verification_report.sbom {
        SbomVerificationState::Absent => PolicySbomInput {
            present: false,
            format: None,
            spec_version: None,
            completeness: None,
            sbom_sha256: None,
            component_count: 0,
        },
        SbomVerificationState::Verified(s) => PolicySbomInput {
            present: true,
            format: Some(s.format.as_str().to_string()),
            spec_version: Some(s.spec_version.clone()),
            completeness: Some(s.completeness.as_str().to_string()),
            sbom_sha256: Some(s.sbom_sha256.clone()),
            component_count: s.component_count,
        },
    };

    let provenance = match &verified.verification_report.provenance {
        ProvenanceVerificationState::Absent => PolicyProvenanceInput {
            present: false,
            verified: false,
            signer_key_id: None,
            signer_role: None,
            builder_id: None,
            build_type: None,
            invocation_id: None,
            subject_count: 0,
            reproducibility_verified: false,
            offline_generated: false,
        },
        ProvenanceVerificationState::Verified(p) => PolicyProvenanceInput {
            present: true,
            verified: true,
            signer_key_id: Some(p.signer_key_id.clone()),
            signer_role: Some(match p.signer_role {
                KeyRole::VendorProvenance => "vendor_provenance".to_string(),
                KeyRole::VendorRelease => "vendor_release".to_string(),
                _ => "other".to_string(),
            }),
            builder_id: Some(p.builder_id.clone()),
            build_type: Some(p.build_type.clone()),
            invocation_id: Some(p.invocation_id.clone()),
            subject_count: p.subject_count,
            reproducibility_verified: p.reproducibility_verified,
            offline_generated: true,
        },
    };

    let approvals = match &verified.verification_report.approvals {
        ApprovalVerificationState::VerifiedEnclaveBound {
            count,
            approver_key_ids,
        } => {
            let first = verified.verified_approvals.first();
            PolicyApprovalInput {
                enclave_bound_verified: *count > 0,
                approval_count: *count,
                approver_key_ids: approver_key_ids.clone(),
                legacy_v1_count: verified.legacy_unbound_approvals.len(),
                target_enclave_id: first.map(|a| a.0.enclave_id.clone()),
                target_identity_generation: first.map(|a| a.0.enclave_identity_generation),
            }
        }
        ApprovalVerificationState::NotRequiredAndAbsent { legacy_v1_count } => {
            PolicyApprovalInput {
                enclave_bound_verified: false,
                approval_count: 0,
                approver_key_ids: Vec::new(),
                legacy_v1_count: *legacy_v1_count,
                target_enclave_id: None,
                target_identity_generation: None,
            }
        }
    };

    let reqs = &verified.manifest.execution_requirements;
    let sim_pol = match reqs.simulation_policy {
        SimulationPolicy::AllowSimulated => "allow_simulated",
        SimulationPolicy::ProhibitSimulated => "prohibit_simulated",
        SimulationPolicy::RequireSimulated => "require_simulated",
    };

    PolicyEvaluationInput {
        schema_version: POLICY_INPUT_SCHEMA_VERSION_V1.to_string(),
        stage: stage.to_string(),
        runtime_mode: runtime_mode.to_string(),
        capsule: PolicyCapsuleInput {
            digest: verified.capsule_digest.clone(),
            manifest_sha256: verified.manifest_sha256.clone(),
            protocol_version: verified.manifest.protocol_version.clone(),
            sealing_mode: sealing_mode.to_string(),
            vendor_id: verified.manifest.vendor_id.clone(),
            application_id: verified.manifest.application_id.clone(),
            application_version: verified.manifest.application_version.clone(),
            release_sequence: verified.manifest.release_sequence,
        },
        verification: PolicyVerificationInput {
            vendor_authenticity_verified: verified.verification_report.vendor_authenticity_verified,
            vendor_signer_key_ids: verified.verification_report.vendor_signer_key_ids.clone(),
            sealing_status,
            seal_context_sha256: seal_ctx_sha,
            recipient_access_status: rcpt_status,
            recipient_key_id: rcpt_key_id,
            recipient_revoked: rcpt_revoked,
        },
        sbom,
        provenance,
        enterprise_approval: approvals,
        execution_requirements: PolicyExecReqInput {
            schema_version: reqs.schema_version.clone(),
            entrypoint: reqs.entrypoint.clone(),
            simulation_policy: sim_pol.to_string(),
            requires_attestation: reqs.requires_attestation,
            min_memory_mb: reqs.min_memory_mb,
            network_isolated: reqs.network_isolated,
            has_oci_profile: reqs.oci_profile.is_some(),
        },
        host_capabilities: host_caps,
        vulnerabilities: vulns,
        time: PolicyTimeInput {
            trusted_time_available: trusted_epoch_s.is_some(),
            trusted_epoch_s,
            freshness_verified: trusted_epoch_s.is_some() && bundle_max_feed_age_ok,
        },
        custom: BTreeMap::new(),
    }
}

/// Converts a `HostCapabilityReport` honestly into [`PolicyHostCapabilityInput`], preserving
/// `ConfiguredUnverified` without promoting it to `Verified` or Tier 3 OCI qualification.
pub fn host_capability_input_from_report(
    report: &crate::oci_runtime::HostCapabilityReport,
) -> PolicyHostCapabilityInput {
    use crate::oci_runtime::HostCapabilityStatus;
    let map_status = |s: HostCapabilityStatus| match s {
        HostCapabilityStatus::Unsupported => "unsupported",
        HostCapabilityStatus::Unavailable => "unavailable",
        HostCapabilityStatus::ConfiguredUnverified => "configured_unverified",
        HostCapabilityStatus::Verified => "verified",
    };
    PolicyHostCapabilityInput {
        evaluated: true,
        platform_status: map_status(report.platform.status).to_string(),
        user_namespaces_status: map_status(report.user_namespaces.status).to_string(),
        cgroups_v2_status: map_status(report.cgroups_v2.status).to_string(),
        network_namespaces_status: map_status(report.network_namespaces.status).to_string(),
        seccomp_status: map_status(report.seccomp.status).to_string(),
        runtime_binary_status: map_status(report.runtime_binary.status).to_string(),
        state_dir_status: report.runtime_state_dir.as_ref().map_or_else(
            || "not_evaluated".to_string(),
            |s| map_status(s.status).to_string(),
        ),
        host_prerequisites_satisfied: report.host_prerequisites_satisfied(),
        tier3_linux_oci_qualified: false,
    }
}

/// Request parameters used to pack and sign an Enterprise Rego policy bundle from a `.rego` file.
#[derive(Debug, Clone)]
pub struct PackPolicyBundleRequest {
    /// Logical policy bundle identifier.
    pub bundle_id: String,
    /// Human-readable semantic policy version.
    pub policy_version: String,
    /// Monotonic policy sequence (`>= 1`).
    pub policy_sequence: u64,
    /// Owning enterprise entity identifier matching `EnterprisePolicy` signer.
    pub enterprise_id: String,
    /// Rego package name evaluated by OORT (e.g., `"oort.policy.v1"`).
    pub package_name: String,
    /// Top-level input keys required before evaluation (`Indeterminate` if absent).
    pub required_inputs: Vec<String>,
    /// Optional policy expiration timestamp under trusted clock (Unix epoch seconds).
    pub not_after_epoch_s: Option<u64>,
    /// Optional metadata key-value pairs (e.g., `max_feed_age_s`).
    pub metadata: BTreeMap<String, String>,
}

/// Reads bounded non-symlink Rego source from `rego_source_path`, compiles and signs a canonical
/// `PolicyBundleV1` DSSE envelope, and atomically writes `out_path` without following symlinks.
pub fn pack_policy_bundle_to_path(
    request: &PackPolicyBundleRequest,
    rego_source_path: &Path,
    signer: &dyn KeyCustodyProvider,
    out_path: &Path,
    overwrite: bool,
    limits: &ResourceLimits,
) -> Result<VerifiedPolicyBundle> {
    limits.validate()?;
    let rego_bytes = read_bounded_regular_file_nofollow(
        rego_source_path,
        limits.max_policy_source_bytes,
        BoundedReadKind::PolicyBundle,
    )?;
    let policy_rego = String::from_utf8(rego_bytes).map_err(|e| {
        NsepError::PolicyError(format!(
            "Rego source `{}` is not valid UTF-8: {e}",
            rego_source_path.display()
        ))
    })?;
    let bundle = PolicyBundleV1 {
        format_version: POLICY_BUNDLE_FORMAT_VERSION_V1.to_string(),
        protocol_version: NSEP_PROTOCOL_VERSION_V0_2.to_string(),
        bundle_id: request.bundle_id.clone(),
        policy_engine: POLICY_ENGINE_ID.to_string(),
        policy_engine_version: POLICY_ENGINE_VERSION.to_string(),
        enterprise_id: request.enterprise_id.clone(),
        policy_version: request.policy_version.clone(),
        policy_sequence: request.policy_sequence,
        schema_version: POLICY_INPUT_SCHEMA_VERSION_V1.to_string(),
        package_name: request.package_name.clone(),
        required_inputs: request.required_inputs.clone(),
        not_after_epoch_s: request.not_after_epoch_s,
        metadata: request.metadata.clone(),
        policy_rego,
    };
    let (cbor, env, policy_digest) = sign_policy_bundle_dsse(&bundle, signer, limits)?;
    let json_bytes = serde_json::to_vec_pretty(&env)?;
    if json_bytes.len() > limits.max_policy_bundle_bytes {
        return Err(NsepError::PolicyError(format!(
            "signed policy bundle JSON size {} exceeds maximum ({})",
            json_bytes.len(),
            limits.max_policy_bundle_bytes
        )));
    }
    write_public_export_nofollow(out_path, &json_bytes, overwrite)?;
    Ok(VerifiedPolicyBundle {
        bundle,
        policy_digest,
        signer_key_id: signer.key_id().to_string(),
        canonical_cbor: cbor,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::{
        pack_capsule_v2_with_limits, verify_capsule_with_limits, PackSbomMode, PackV2Request,
    };
    use crate::limits::ResourceLimits;
    use crate::lock::{acquire_enclave_lock, default_lock_wait, LockMode};
    use crate::manifest::ExecutionRequirements;
    use crate::providers::{
        EnclaveIdentityProvider, LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider,
        LocalSoftwareRecipientKeyProvider,
    };
    use tempfile::TempDir;

    fn sample_policy_input(
        stage: &str,
        runtime_mode: &str,
        enclave_dir: &Path,
        trust_store: &TrustStore,
        vendor_key: &LocalSoftwareKeyProvider,
        trusted_epoch_s: Option<u64>,
    ) -> PolicyEvaluationInput {
        let cap_src = enclave_dir.join("_unit_src");
        let cap_dir = enclave_dir.join("_unit_cap");
        fs::create_dir_all(cap_src.join("bin")).unwrap();
        fs::write(cap_src.join("bin/run.sh"), "#!/bin/sh\necho ok\n").unwrap();
        let rcpt = LocalSoftwareRecipientKeyProvider::generate("r1", "ent-p").unwrap();
        let mut reqs = ExecutionRequirements::simulated_demo(Some("bin/run.sh".to_string()));
        reqs.requires_attestation = false;
        let v2_req = PackV2Request {
            base: crate::capsule::PackRequest {
                source_dir: cap_src,
                output_dir: cap_dir.clone(),
                application_id: "app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: reqs,
            },
            sealing_enabled: true,
            recipients: vec![rcpt.trusted_record()],
            sbom: PackSbomMode::LocalFileInventory,
            provenance: None,
        };
        if !cap_dir.exists() {
            let _ = pack_capsule_v2_with_limits(&v2_req, vendor_key, &ResourceLimits::default())
                .unwrap();
        }
        let verified =
            verify_capsule_with_limits(&cap_dir, trust_store, false, &ResourceLimits::default())
                .unwrap();
        build_policy_evaluation_input(
            stage,
            runtime_mode,
            &verified,
            PolicyHostCapabilityInput::not_evaluated(),
            PolicyVulnerabilityInput::not_assessed(),
            trusted_epoch_s,
            false,
        )
    }

    fn make_policy_bundle(
        bundle_id: &str,
        seq: u64,
        ver: &str,
        enterprise_id: &str,
        rego: &str,
        req_inputs: Vec<&str>,
        not_after_epoch_s: Option<u64>,
    ) -> PolicyBundleV1 {
        PolicyBundleV1 {
            format_version: POLICY_BUNDLE_FORMAT_VERSION_V1.to_string(),
            protocol_version: NSEP_PROTOCOL_VERSION_V0_2.to_string(),
            bundle_id: bundle_id.to_string(),
            policy_engine: POLICY_ENGINE_ID.to_string(),
            policy_engine_version: POLICY_ENGINE_VERSION.to_string(),
            enterprise_id: enterprise_id.to_string(),
            policy_version: ver.to_string(),
            policy_sequence: seq,
            schema_version: POLICY_INPUT_SCHEMA_VERSION_V1.to_string(),
            package_name: "oort.policy.v1".to_string(),
            required_inputs: req_inputs.into_iter().map(String::from).collect(),
            not_after_epoch_s,
            metadata: BTreeMap::new(),
            policy_rego: rego.to_string(),
        }
    }

    #[test]
    fn rego_policy_sandbox_bounds_runaway_eval_and_forbids_network_builtins() {
        let pol_key = LocalSoftwareKeyProvider::generate(
            "ep-1",
            TrustDomain::Enterprise,
            KeyRole::EnterprisePolicy,
            "ent-p",
        )
        .unwrap();
        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vk-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "acme-ai",
        )
        .unwrap();
        let mut ts = TrustStore::new();
        ts.add_key(pol_key.trusted_record()).unwrap();
        ts.add_key(vendor_key.trusted_record()).unwrap();

        let tmp = TempDir::new().unwrap();
        let input = sample_policy_input("deploy", "simulated", tmp.path(), &ts, &vendor_key, None);

        // Disallowed builtin (`http.send`) or oversized Rego fails validation cleanly.
        let net_rego = r#"package oort.policy.v1
decision := "permit" if {
    _ := http.send({"method": "GET", "url": "https://example.invalid"})
}
"#;
        let bad_bundle = make_policy_bundle("b-net", 1, "1.0.0", "ent-p", net_rego, vec![], None);
        assert!(matches!(
            bad_bundle.validate_and_compile(&ResourceLimits::default()),
            Err(NsepError::PolicyError(_))
        ));

        // Comprehension inside `deploy` branch passes compile-time `{}` check, then exceeds
        // small work-unit budget (`2`) during `evaluate_policy_bundle` -> Indeterminate cleanly.
        let spin_rego = r#"package oort.policy.v1
import rego.v1
default decision := "deny"
decision := "permit" if {
    input.stage == "deploy"
    xs := numbers.range(1, 30)
    hits := [x | some a in xs; some b in xs; some c in xs; x := a + b + c]
    count(hits) >= 0
}
"#;
        let spin_bundle = make_policy_bundle(
            "b-spin",
            1,
            "1.0.0",
            "ent-p",
            spin_rego,
            vec!["verification"],
            None,
        );
        let (_cbor, env, _) =
            sign_policy_bundle_dsse(&spin_bundle, &pol_key, &ResourceLimits::default()).unwrap();
        let verified_pol =
            verify_policy_bundle_dsse(&env, &ts, Some("ent-p"), &ResourceLimits::default())
                .unwrap();
        let tight_limits = ResourceLimits {
            max_policy_execution_work_units: 2,
            ..ResourceLimits::default()
        };
        let eval = evaluate_policy_bundle(&verified_pol, &input, &tight_limits).unwrap();
        assert_eq!(eval.decision, PolicyDecisionKind::Indeterminate);
        assert!(eval
            .reason_codes
            .iter()
            .any(|r| r.contains("policy_evaluation_halted")));
    }

    #[test]
    fn policy_expiration_and_required_inputs_fail_closed_honestly() {
        let pol_key = LocalSoftwareKeyProvider::generate(
            "ep-2",
            TrustDomain::Enterprise,
            KeyRole::EnterprisePolicy,
            "ent-p",
        )
        .unwrap();
        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vk-2",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "acme-ai",
        )
        .unwrap();
        let mut ts = TrustStore::new();
        ts.add_key(pol_key.trusted_record()).unwrap();
        ts.add_key(vendor_key.trusted_record()).unwrap();

        let tmp = TempDir::new().unwrap();
        let limits = ResourceLimits::default();
        let rego = r#"package oort.policy.v1
default decision := "deny"
decision := "permit" if { input.verification.vendor_authenticity_verified }
"#;
        let bundle = make_policy_bundle(
            "b-exp",
            1,
            "1.0.0",
            "ent-p",
            rego,
            vec!["vulnerabilities"],
            Some(1_700_000_000),
        );
        let (_cbor, env, _) = sign_policy_bundle_dsse(&bundle, &pol_key, &limits).unwrap();
        let verified = verify_policy_bundle_dsse(&env, &ts, Some("ent-p"), &limits).unwrap();

        // Missing trusted_epoch_s yields Indeterminate (`policy_expiration_trusted_time_unavailable`),
        // NEVER silently trusting wall clock!
        let in_no_time =
            sample_policy_input("deploy", "simulated", tmp.path(), &ts, &vendor_key, None);
        let res1 = evaluate_policy_bundle(&verified, &in_no_time, &limits).unwrap();
        assert_eq!(res1.decision, PolicyDecisionKind::Indeterminate);
        assert!(res1
            .reason_codes
            .contains(&"policy_expiration_trusted_time_unavailable".to_string()));

        // Past expiry yields Deny (`policy_expired`).
        let in_expired = sample_policy_input(
            "deploy",
            "simulated",
            tmp.path(),
            &ts,
            &vendor_key,
            Some(1_700_000_100),
        );
        let res2 = evaluate_policy_bundle(&verified, &in_expired, &limits).unwrap();
        assert_eq!(res2.decision, PolicyDecisionKind::Deny);
        assert_eq!(res2.reason_codes, vec!["policy_expired".to_string()]);

        // Valid trusted time but missing required `vulnerabilities` feed -> Indeterminate.
        let in_missing_vuln = sample_policy_input(
            "deploy",
            "simulated",
            tmp.path(),
            &ts,
            &vendor_key,
            Some(1_699_999_000),
        );
        let res3 = evaluate_policy_bundle(&verified, &in_missing_vuln, &limits).unwrap();
        assert_eq!(res3.decision, PolicyDecisionKind::Indeterminate);
        assert!(res3
            .reason_codes
            .contains(&"missing_required_input:vulnerabilities".to_string()));
    }

    #[test]
    fn policy_install_crash_recovery_all_four_fault_points_and_identity_rotation() {
        let tmp = TempDir::new().unwrap();
        let enclave_dir = tmp.path().join("enc");
        let pol_key = LocalSoftwareKeyProvider::generate(
            "ep-3",
            TrustDomain::Enterprise,
            KeyRole::EnterprisePolicy,
            "ent-p",
        )
        .unwrap();
        let app_key = LocalSoftwareKeyProvider::generate(
            "ea-3",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-p",
        )
        .unwrap();
        let mut ts = TrustStore::new();
        ts.add_key(pol_key.trusted_record()).unwrap();
        ts.add_key(app_key.trusted_record()).unwrap();

        let id_prov =
            LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-p", "enc-1")
                .unwrap();
        let id1 = id_prov.instance_identity().unwrap();
        let limits = ResourceLimits::default();

        let b1 = make_policy_bundle(
            "corp-base",
            1,
            "1.0.0",
            "ent-p",
            "package oort.policy.v1\ndefault decision := \"permit\"\n",
            vec!["verification"],
            None,
        );
        let b2 = make_policy_bundle(
            "corp-base",
            2,
            "2.0.0",
            "ent-p",
            "package oort.policy.v1\ndefault decision := \"deny\"\n",
            vec!["verification"],
            None,
        );
        let b1_path = tmp.path().join("b1.dsse.json");
        let b2_path = tmp.path().join("b2.dsse.json");
        let (_c1, e1, d1) = sign_policy_bundle_dsse(&b1, &pol_key, &limits).unwrap();
        let (_c2, e2, d2) = sign_policy_bundle_dsse(&b2, &pol_key, &limits).unwrap();
        fs::write(&b1_path, serde_json::to_vec_pretty(&e1).unwrap()).unwrap();
        fs::write(&b2_path, serde_json::to_vec_pretty(&e2).unwrap()).unwrap();

        // Install v1 cleanly first.
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            let s1 = install_policy_bundle_locked(
                &lock.proof(),
                &b1_path,
                &enclave_dir,
                &ts,
                &id1,
                Some(PolicyEnforcementMode::Enforced),
                &limits,
                None,
            )
            .unwrap();
            assert_eq!(s1.policy_sequence, 1);
            assert_eq!(s1.policy_digest, d1);
        }

        // Crash at AfterPendingTxBeforeArchive -> aborts cleanly back to v1!
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            assert!(install_policy_bundle_locked(
                &lock.proof(),
                &b2_path,
                &enclave_dir,
                &ts,
                &id1,
                None,
                &limits,
                Some(PolicyInstallFaultPoint::PendingTxWriteBeforeArchive),
            )
            .is_err());
            let (mode, active) =
                load_enforced_active_policy_locked(&lock.proof(), &enclave_dir, &ts, &id1, &limits)
                    .unwrap();
            assert_eq!(mode, PolicyEnforcementMode::Enforced);
            assert_eq!(active.unwrap().policy_digest, d1);
        }

        // Crash at AfterArchiveBeforeActivePolicy -> aborts cleanly back to v1!
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            assert!(install_policy_bundle_locked(
                &lock.proof(),
                &b2_path,
                &enclave_dir,
                &ts,
                &id1,
                None,
                &limits,
                Some(PolicyInstallFaultPoint::ArchiveBeforeActivePolicy),
            )
            .is_err());
            let (_mode, active) =
                load_enforced_active_policy_locked(&lock.proof(), &enclave_dir, &ts, &id1, &limits)
                    .unwrap();
            assert_eq!(active.unwrap().policy_digest, d1);
        }

        // Crash at AfterActivePolicyBeforeFloor -> rolls forward to v2 consistently with floor!
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            assert!(install_policy_bundle_locked(
                &lock.proof(),
                &b2_path,
                &enclave_dir,
                &ts,
                &id1,
                None,
                &limits,
                Some(PolicyInstallFaultPoint::ActivePolicyBeforeFloor),
            )
            .is_err());
            let (_mode, active) =
                load_enforced_active_policy_locked(&lock.proof(), &enclave_dir, &ts, &id1, &limits)
                    .unwrap();
            let v = active.unwrap();
            assert_eq!(v.bundle.policy_sequence, 2);
            assert_eq!(v.policy_digest, d2);
        }

        // Install v3 with crash at AfterFloorBeforePendingCleanup -> rolls forward cleanly!
        let b3 = make_policy_bundle(
            "corp-base",
            3,
            "3.0.0",
            "ent-p",
            "package oort.policy.v1\ndefault decision := \"permit\"\n",
            vec!["verification"],
            None,
        );
        let b3_path = tmp.path().join("b3.dsse.json");
        let (_c3, e3, d3) = sign_policy_bundle_dsse(&b3, &pol_key, &limits).unwrap();
        fs::write(&b3_path, serde_json::to_vec_pretty(&e3).unwrap()).unwrap();
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            assert!(install_policy_bundle_locked(
                &lock.proof(),
                &b3_path,
                &enclave_dir,
                &ts,
                &id1,
                None,
                &limits,
                Some(PolicyInstallFaultPoint::FloorBeforePendingCleanup),
            )
            .is_err());
            let (_mode, active) =
                load_enforced_active_policy_locked(&lock.proof(), &enclave_dir, &ts, &id1, &limits)
                    .unwrap();
            assert_eq!(active.unwrap().policy_digest, d3);
            assert!(!pending_install_tx_path(&enclave_dir).exists());
        }

        // Pending tx left from gen 1 MUST fail closed if identity rotates to gen 2!
        let b4 = make_policy_bundle(
            "corp-base",
            4,
            "4.0.0",
            "ent-p",
            "package oort.policy.v1\ndefault decision := \"permit\"\n",
            vec!["verification"],
            None,
        );
        let b4_path = tmp.path().join("b4.dsse.json");
        let (_c4, e4, _) = sign_policy_bundle_dsse(&b4, &pol_key, &limits).unwrap();
        fs::write(&b4_path, serde_json::to_vec_pretty(&e4).unwrap()).unwrap();
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            assert!(install_policy_bundle_locked(
                &lock.proof(),
                &b4_path,
                &enclave_dir,
                &ts,
                &id1,
                None,
                &limits,
                Some(PolicyInstallFaultPoint::PendingTxWriteBeforeArchive),
            )
            .is_err());
        }
        let rot = LocalSoftwareEnclaveIdentityProvider::rotate_identity(
            &enclave_dir,
            &ts,
            &app_key,
            "rotate gen 2 test",
        )
        .unwrap()
        .instance_identity()
        .unwrap();
        {
            let lock = acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait())
                .unwrap();
            assert!(matches!(
                reconcile_pending_policy_install_locked(
                    &lock.proof(),
                    &enclave_dir,
                    &ts,
                    &rot,
                    &limits
                ),
                Err(NsepError::PolicyError(_))
            ));
        }
    }
}
