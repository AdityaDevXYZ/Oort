//! Phase 2-D Signed Enterprise Assurance Evidence Bundles (`oort-assurance-evidence/v1`).
//!
//! Captures deterministic offline policy evaluation results alongside cryptographic verification
//! evidence, vulnerability summaries, honest host capability state, and enterprise approval
//! references into a canonical DSSE-signed bundle verified strictly under `KeyRole::EnterpriseAssurance`.
//!
//! Never includes private signing keys, DEKs, plaintext payloads, or fabricated compliance claims.

use std::fs;
use std::path::{Path, PathBuf};

use dsse::Envelope;
use serde::{Deserialize, Serialize};

use crate::capsule::{
    ApprovalVerificationState, ProvenanceVerificationState, RecipientAccessState,
    SbomVerificationState, SealingVerificationState, VerifiedCapsule,
};
use crate::cbor::{from_canonical_cbor, sha256_hex, sha256_prefixed, to_canonical_cbor};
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
    validate_non_empty_identifier, validate_sha256_hex, ExecutionRequirements, SealingMode,
};
use crate::policy::{
    PolicyDecisionKind, PolicyEvaluationResult, PolicyHostCapabilityInput, PolicyObligation,
    PolicyTimeInput, PolicyVulnerabilityInput,
};
use crate::providers::{EnclaveInstanceIdentity, KeyCustodyProvider};
use crate::signing::{sign_cbor_dsse, verify_and_decode_cbor_dsse};
use crate::trust::{KeyRole, TrustDomain, TrustStore};
use crate::NSEP_PROTOCOL_VERSION_V0_2;

/// DSSE `payloadType` for canonical CBOR Enterprise Assurance Evidence Bundles.
pub const ASSURANCE_EVIDENCE_DSSE_PAYLOAD_TYPE: &str =
    "application/vnd.nectrra.oort.assurance-evidence.v1+cbor";

/// Schema version identifier for [`EnterpriseAssuranceEvidenceV1`].
pub const ASSURANCE_EVIDENCE_FORMAT_VERSION_V1: &str = "oort-assurance-evidence/v1";

/// Sequence tracking format version under `<enclave_dir>/assurance/evidence_seq.json`.
pub const ASSURANCE_SEQ_FORMAT_VERSION: &str = "oort-assurance-seq/v1";

/// Crash-recovery journal format version under `<enclave_dir>/assurance/.pending_assurance.json`.
pub const PENDING_ASSURANCE_TX_FORMAT_VERSION: &str = "oort-pending-assurance/v1";

/// Non-collapsed assurance snapshot of capsule verification outcomes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssuranceVerificationSummary {
    /// Authenticated capsule protocol version (`"nsep/v0.1"` or `"nsep/v0.2"`).
    pub protocol_version: String,
    /// Sealing posture (`"plaintext"` or `"sealed"`).
    pub sealing_mode: String,
    /// True when TrustStore verified the vendor signature cleanly.
    pub vendor_authenticity_verified: bool,
    /// Vendor signer key IDs that verified the manifest.
    pub vendor_signer_key_ids: Vec<String>,
    /// Ciphertext/sealing verification state string.
    pub sealing_status: String,
    /// Authenticated sealing context SHA-256 hex digest when sealed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_context_sha256: Option<String>,
    /// Enterprise recipient unwrap/key status string.
    pub recipient_access_status: String,
    /// Recipient key ID when matched/unwrapped/revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_key_id: Option<String>,
    /// True when `supply_chain/sbom.json` was attached and hash-verified.
    pub sbom_present: bool,
    /// Attached SBOM completeness posture (`"vendor_attested"` or `"local_file_inventory"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_completeness: Option<String>,
    /// Lowercase SHA-256 hex digest of verified SBOM bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbom_sha256: Option<String>,
    /// True when `signatures/provenance.dsse.json` was attached.
    pub provenance_present: bool,
    /// True when DSSE provenance verified cleanly.
    pub provenance_verified: bool,
    /// Signer role authenticating provenance (`"vendor_provenance"` or `"vendor_release"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_signer_role: Option<String>,
    /// Always `false` in Phase 2 unless an independent rebuild oracle verified bit-reproducibility.
    pub reproducibility_verified: bool,
}

/// Authenticated enterprise approval reference stored in evidence (zero secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnterpriseApprovalRef {
    /// Authorizing `EnterpriseApproval` key ID.
    pub approved_by_key_id: String,
    /// Bound local enclave identity key ID.
    pub enclave_identity_key_id: String,
    /// Bound local enclave identity generation (`>= 1`).
    pub enclave_identity_generation: u64,
    /// Approved `"sha256:<hex>"` capsule digest.
    pub capsule_digest: String,
    /// Operator approval audit note.
    pub note: String,
}

/// Canonical, DSSE-signed Enterprise Assurance Evidence Bundle (`oort-assurance-evidence/v1`).
///
/// NOTE: Software-backed evidence bundles aid assessors and enterprise auditability, but do NOT
/// constitute automated regulatory certification and remain subject to host admin trust (`TA-1`)
/// until hardware TPM/TEE signing in Phase 3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnterpriseAssuranceEvidenceV1 {
    /// Format schema identifier ([`ASSURANCE_EVIDENCE_FORMAT_VERSION_V1`]).
    pub format_version: String,
    /// NSEP protocol version (`"nsep/v0.2"`).
    pub protocol_version: String,
    /// Operator/system evidence record identifier.
    pub evidence_id: String,
    /// Owning enterprise identifier matching local enclave identity and `EnterpriseAssurance` signer.
    pub enterprise_id: String,
    /// Local OORT enclave instance identifier.
    pub enclave_id: String,
    /// Local enclave identity key ID active during evaluation.
    pub enclave_identity_key_id: String,
    /// Local enclave identity public-key SHA-256 fingerprint (`"sha256:<hex>"`).
    pub enclave_identity_public_key_sha256: String,
    /// Local enclave identity generation (`>= 1`).
    pub enclave_identity_generation: u64,
    /// Enterprise `KeyRole::EnterpriseAssurance` signer key ID.
    pub signer_key_id: String,
    /// Monotonic local assurance ledger sequence number (`>= 1`).
    pub evaluation_sequence: u64,
    /// Lifecycle transition stage evaluated (`"import"`, `"verify"`, `"deploy"`, `"update"`, `"manual"`).
    pub stage: String,
    /// Target runtime posture evaluated (`"none"`, `"simulated"`, `"oci"`).
    pub runtime_mode: String,
    /// Subject capsule `"sha256:<hex>"` manifest digest.
    pub capsule_digest: String,
    /// Subject capsule lowercase SHA-256 hex manifest digest.
    pub manifest_sha256: String,
    /// Vendor identifier from verified capsule manifest.
    pub vendor_id: String,
    /// Application identifier from verified capsule manifest.
    pub application_id: String,
    /// Semantic version string from verified capsule manifest.
    pub application_version: String,
    /// Monotonic release sequence from verified capsule manifest.
    pub release_sequence: u64,
    /// Non-collapsed verification posture across signature, sealing, SBOM, and provenance.
    pub verification: AssuranceVerificationSummary,
    /// Summarized offline OSV vulnerability intelligence status.
    pub vulnerabilities: PolicyVulnerabilityInput,
    /// Evaluated active policy bundle identifier.
    pub policy_bundle_id: String,
    /// Evaluated policy version string.
    pub policy_version: String,
    /// Evaluated policy monotonic sequence number.
    pub policy_sequence: u64,
    /// Exact `"sha256:<hex>"` digest of canonical CBOR evaluated policy bundle bytes.
    pub policy_digest: String,
    /// Policy engine identifier (`"regorus-rego-v1"`).
    pub policy_engine: String,
    /// Policy engine version string (`"0.11.0"`).
    pub policy_engine_version: String,
    /// Exact `"sha256:<hex>"` digest of canonical [`PolicyEvaluationInput`] CBOR bytes.
    pub evaluation_input_digest: String,
    /// Deterministic policy decision outcome (`permit`, `permit_with_obligations`, `deny`, `indeterminate`).
    pub decision: PolicyDecisionKind,
    /// Policy reason codes recorded by the evaluation engine.
    pub reason_codes: Vec<String>,
    /// Policy obligations tracked during evaluation.
    pub obligations: Vec<PolicyObligation>,
    /// Honest host capability posture observed during evaluation.
    pub host_capabilities: PolicyHostCapabilityInput,
    /// Authenticated execution requirements enforced for the subject capsule.
    pub execution_requirements: ExecutionRequirements,
    /// Non-secret metadata references to verified enclave-bound enterprise approvals.
    pub enterprise_approval_refs: Vec<EnterpriseApprovalRef>,
    /// Trusted-time / feed-freshness posture observed during evaluation.
    pub time_metadata: PolicyTimeInput,
}

impl EnterpriseAssuranceEvidenceV1 {
    /// Validates digests, identity bindings, and strict non-contradiction across decision and facts.
    pub fn validate(&self) -> Result<()> {
        if self.format_version != ASSURANCE_EVIDENCE_FORMAT_VERSION_V1 {
            return Err(NsepError::AssuranceError(format!(
                "unsupported assurance evidence format_version `{}` (expected `{ASSURANCE_EVIDENCE_FORMAT_VERSION_V1}`)",
                self.format_version
            )));
        }
        if self.protocol_version != NSEP_PROTOCOL_VERSION_V0_2 {
            return Err(NsepError::AssuranceError(format!(
                "unsupported assurance protocol_version `{}`",
                self.protocol_version
            )));
        }
        validate_non_empty_identifier("evidence_id", &self.evidence_id)
            .map_err(|e| NsepError::AssuranceError(format!("invalid evidence_id: {e}")))?;
        validate_non_empty_identifier("enterprise_id", &self.enterprise_id)
            .map_err(|e| NsepError::AssuranceError(format!("invalid enterprise_id: {e}")))?;
        validate_non_empty_identifier("enclave_id", &self.enclave_id)
            .map_err(|e| NsepError::AssuranceError(format!("invalid enclave_id: {e}")))?;
        validate_non_empty_identifier("signer_key_id", &self.signer_key_id)
            .map_err(|e| NsepError::AssuranceError(format!("invalid signer_key_id: {e}")))?;
        if self.evaluation_sequence == 0 {
            return Err(NsepError::AssuranceError(
                "evaluation_sequence must be >= 1".to_string(),
            ));
        }
        validate_prefixed_sha256("capsule_digest", &self.capsule_digest)?;
        validate_sha256_hex(&self.manifest_sha256).map_err(|e| {
            NsepError::AssuranceError(format!("invalid manifest_sha256 in evidence: {e}"))
        })?;
        if self.capsule_digest != format!("sha256:{}", self.manifest_sha256) {
            return Err(NsepError::AssuranceError(
                "evidence capsule_digest mismatches manifest_sha256".to_string(),
            ));
        }
        validate_prefixed_sha256("policy_digest", &self.policy_digest)?;
        validate_prefixed_sha256("evaluation_input_digest", &self.evaluation_input_digest)?;
        validate_prefixed_sha256(
            "enclave_identity_public_key_sha256",
            &self.enclave_identity_public_key_sha256,
        )?;
        if let Some(fd) = &self.vulnerabilities.feed_digest {
            validate_prefixed_sha256("vulnerabilities.feed_digest", fd)?;
        }
        if let Some(sbom_sha) = &self.verification.sbom_sha256 {
            validate_sha256_hex(sbom_sha).map_err(|e| {
                NsepError::AssuranceError(format!("invalid verification.sbom_sha256: {e}"))
            })?;
        }
        // Fail closed on forged / contradictory decision states:
        if matches!(self.decision, PolicyDecisionKind::Permit)
            && !self.obligations.iter().all(|o| !o.mandatory || o.satisfied)
        {
            return Err(NsepError::AssuranceError(
                "contradictory assurance evidence: unconditional Permit with unsatisfied mandatory obligation"
                    .to_string(),
            ));
        }
        if self.decision.allows_execution(&self.obligations)
            && !self.verification.vendor_authenticity_verified
        {
            return Err(NsepError::AssuranceError(
                "contradictory assurance evidence: permitting decision without vendor authenticity verification"
                    .to_string(),
            ));
        }
        if matches!(self.decision, PolicyDecisionKind::PermitWithObligations)
            && self.obligations.is_empty()
        {
            return Err(NsepError::AssuranceError(
                "contradictory assurance evidence: PermitWithObligations with zero obligations"
                    .to_string(),
            ));
        }
        if self.host_capabilities.tier3_linux_oci_qualified {
            return Err(NsepError::AssuranceError(
                "assurance evidence cannot assert tier3_linux_oci_qualified in Phase 2 software control plane"
                    .to_string(),
            ));
        }
        if self.verification.reproducibility_verified {
            return Err(NsepError::AssuranceError(
                "assurance evidence cannot assert reproducibility_verified without independent rebuild oracle"
                    .to_string(),
            ));
        }
        self.execution_requirements.validate(None)?;
        Ok(())
    }

    /// Encodes canonical CBOR bytes and computes `"sha256:<hex>"` digest.
    pub fn canonical_cbor_and_digest(&self) -> Result<(Vec<u8>, String)> {
        let cbor = to_canonical_cbor(self)?;
        let digest = sha256_prefixed(&cbor);
        Ok((cbor, digest))
    }
}

/// Verification result returned by [`verify_assurance_evidence_dsse`].
#[derive(Debug, Clone)]
pub struct VerifiedAssuranceEvidence {
    /// Authenticated, validated [`EnterpriseAssuranceEvidenceV1`] payload.
    pub evidence: EnterpriseAssuranceEvidenceV1,
    /// Exact `"sha256:<hex>"` digest of canonical CBOR evidence bytes.
    pub evidence_digest: String,
    /// Enterprise `KeyRole::EnterpriseAssurance` signer key ID.
    pub signer_key_id: String,
}

/// Expectations checked during offline assurance evidence verification.
#[derive(Debug, Clone, Default)]
pub struct AssuranceVerifyExpectations<'a> {
    /// Optional required enterprise identifier bound inside the evidence and TrustStore signer.
    pub expected_enterprise_id: Option<&'a str>,
    /// Optional required subject capsule `"sha256:<hex>"` digest.
    pub expected_capsule_digest: Option<&'a str>,
    /// Optional required policy `"sha256:<hex>"` digest.
    pub expected_policy_digest: Option<&'a str>,
    /// Optional required active vulnerability feed `"sha256:<hex>"` digest.
    pub expected_vuln_feed_digest: Option<&'a str>,
}

/// Fault injection points for atomic evidence persistence recovery tests.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AssurancePersistFaultPoint {
    PendingWriteBeforeBundleWrite,
    BundleWriteBeforeSeqAdvance,
    SeqAdvanceBeforePendingCleanup,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssuranceSequenceState {
    format_version: String,
    enterprise_id: String,
    last_sequence: u64,
    last_evidence_digest: String,
    enclave_identity_key_id: String,
    enclave_identity_public_key_sha256: String,
    enclave_identity_generation: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingAssuranceTx {
    format_version: String,
    enterprise_id: String,
    evaluation_sequence: u64,
    evidence_digest: String,
    bundle_filename: String,
    enclave_identity_key_id: String,
    enclave_identity_public_key_sha256: String,
    enclave_identity_generation: u64,
}

/// Builds a non-spoofable [`EnterpriseAssuranceEvidenceV1`] from verified NSEP artifacts and
/// policy evaluation outputs (zero private key material or secrets).
#[allow(clippy::too_many_arguments)]
pub fn build_assurance_evidence(
    evidence_id: &str,
    evaluation_sequence: u64,
    stage: &str,
    runtime_mode: &str,
    identity: &EnclaveInstanceIdentity,
    signer_key_id: &str,
    verified: &VerifiedCapsule,
    vulns: PolicyVulnerabilityInput,
    policy_result: &PolicyEvaluationResult,
    host_caps: PolicyHostCapabilityInput,
    time_meta: PolicyTimeInput,
) -> Result<EnterpriseAssuranceEvidenceV1> {
    let sealing_mode_str = match verified.sealing_mode {
        SealingMode::Plaintext => "plaintext".to_string(),
        SealingMode::Sealed => "sealed".to_string(),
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
    let (rcpt_status, rcpt_key_id) = match &verified.verification_report.recipient_access {
        RecipientAccessState::NotApplicable => ("not_applicable".to_string(), None),
        RecipientAccessState::NoProviderSupplied => ("no_provider_supplied".to_string(), None),
        RecipientAccessState::MatchedActiveInTrustStore {
            recipient_key_id, ..
        } => ("matched_active".to_string(), Some(recipient_key_id.clone())),
        RecipientAccessState::UnwrappedVerified {
            recipient_key_id, ..
        } => (
            "unwrapped_verified".to_string(),
            Some(recipient_key_id.clone()),
        ),
        RecipientAccessState::RevokedRecipient {
            recipient_key_id, ..
        } => ("revoked".to_string(), Some(recipient_key_id.clone())),
        RecipientAccessState::MissingAuthorizedRecipient => {
            ("missing_authorized_recipient".to_string(), None)
        }
    };
    let (sbom_present, sbom_completeness, sbom_sha256) = match &verified.verification_report.sbom {
        SbomVerificationState::Absent => (false, None, None),
        SbomVerificationState::Verified(s) => (
            true,
            Some(s.completeness.as_str().to_string()),
            Some(s.sbom_sha256.clone()),
        ),
    };
    let (prov_present, prov_verified, prov_role, repro_verified) =
        match &verified.verification_report.provenance {
            ProvenanceVerificationState::Absent => (false, false, None, false),
            ProvenanceVerificationState::Verified(p) => (
                true,
                true,
                Some(match p.signer_role {
                    KeyRole::VendorProvenance => "vendor_provenance".to_string(),
                    KeyRole::VendorRelease => "vendor_release".to_string(),
                    _ => "other".to_string(),
                }),
                p.reproducibility_verified,
            ),
        };
    let approval_refs: Vec<EnterpriseApprovalRef> = verified
        .verified_approvals
        .iter()
        .map(|(a, _keys)| EnterpriseApprovalRef {
            approved_by_key_id: a.approved_by_key_id.clone(),
            enclave_identity_key_id: a.enclave_identity_key_id.clone(),
            enclave_identity_generation: a.enclave_identity_generation,
            capsule_digest: a.capsule_digest.clone(),
            note: a.note.clone(),
        })
        .collect();

    if matches!(
        verified.verification_report.approvals,
        ApprovalVerificationState::VerifiedEnclaveBound { .. }
    ) && approval_refs.is_empty()
    {
        return Err(NsepError::AssuranceError(
            "internal invariant mismatch: verified approval summary without references".to_string(),
        ));
    }

    let ev = EnterpriseAssuranceEvidenceV1 {
        format_version: ASSURANCE_EVIDENCE_FORMAT_VERSION_V1.to_string(),
        protocol_version: NSEP_PROTOCOL_VERSION_V0_2.to_string(),
        evidence_id: evidence_id.to_string(),
        enterprise_id: identity.enterprise_id.clone(),
        enclave_id: identity.enclave_id.clone(),
        enclave_identity_key_id: identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: identity.identity_generation,
        signer_key_id: signer_key_id.to_string(),
        evaluation_sequence,
        stage: stage.to_string(),
        runtime_mode: runtime_mode.to_string(),
        capsule_digest: verified.capsule_digest.clone(),
        manifest_sha256: verified.manifest_sha256.clone(),
        vendor_id: verified.manifest.vendor_id.clone(),
        application_id: verified.manifest.application_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        release_sequence: verified.manifest.release_sequence,
        verification: AssuranceVerificationSummary {
            protocol_version: verified.manifest.protocol_version.clone(),
            sealing_mode: sealing_mode_str,
            vendor_authenticity_verified: verified.verification_report.vendor_authenticity_verified,
            vendor_signer_key_ids: verified.verification_report.vendor_signer_key_ids.clone(),
            sealing_status,
            seal_context_sha256: seal_ctx_sha,
            recipient_access_status: rcpt_status,
            recipient_key_id: rcpt_key_id,
            sbom_present,
            sbom_completeness,
            sbom_sha256,
            provenance_present: prov_present,
            provenance_verified: prov_verified,
            provenance_signer_role: prov_role,
            reproducibility_verified: repro_verified,
        },
        vulnerabilities: vulns,
        policy_bundle_id: policy_result.bundle_id.clone(),
        policy_version: policy_result.policy_version.clone(),
        policy_sequence: policy_result.policy_sequence,
        policy_digest: policy_result.policy_digest.clone(),
        policy_engine: policy_result.policy_engine.clone(),
        policy_engine_version: policy_result.policy_engine_version.clone(),
        evaluation_input_digest: policy_result.input_digest.clone(),
        decision: policy_result.decision,
        reason_codes: policy_result.reason_codes.clone(),
        obligations: policy_result.obligations.clone(),
        host_capabilities: host_caps,
        execution_requirements: verified.manifest.execution_requirements.clone(),
        enterprise_approval_refs: approval_refs,
        time_metadata: time_meta,
    };
    ev.validate()?;
    Ok(ev)
}

/// Signs `evidence` into canonical CBOR + DSSE envelope strictly using `KeyRole::EnterpriseAssurance`.
pub fn sign_assurance_evidence_dsse(
    evidence: &EnterpriseAssuranceEvidenceV1,
    signer: &dyn KeyCustodyProvider,
    limits: &ResourceLimits,
) -> Result<(Vec<u8>, Envelope, String)> {
    limits.validate()?;
    if signer.domain() != TrustDomain::Enterprise || signer.role() != KeyRole::EnterpriseAssurance {
        return Err(NsepError::TrustViolation(format!(
            "assurance signer `{}` must have Enterprise/EnterpriseAssurance role (got {:?}/{:?})",
            signer.key_id(),
            signer.domain(),
            signer.role()
        )));
    }
    if signer.entity_id() != evidence.enterprise_id {
        return Err(NsepError::TrustViolation(format!(
            "assurance signer entity `{}` mismatches evidence enterprise `{}`",
            signer.entity_id(),
            evidence.enterprise_id
        )));
    }
    if signer.key_id() != evidence.signer_key_id {
        return Err(NsepError::TrustViolation(format!(
            "assurance signer key_id `{}` mismatches evidence.signer_key_id `{}`",
            signer.key_id(),
            evidence.signer_key_id
        )));
    }
    evidence.validate()?;
    let (cbor, env) = sign_cbor_dsse(
        ASSURANCE_EVIDENCE_DSSE_PAYLOAD_TYPE,
        evidence,
        signer,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseAssurance,
    )?;
    let digest = sha256_prefixed(&cbor);
    let len = serde_json::to_vec(&env)?.len();
    if len > limits.max_assurance_bundle_bytes {
        return Err(NsepError::AssuranceError(format!(
            "signed assurance evidence bundle size {len} exceeds limit ({})",
            limits.max_assurance_bundle_bytes
        )));
    }
    Ok((cbor, env, digest))
}

/// Independently verifies an offline Enterprise Assurance Evidence DSSE envelope against `TrustStore`.
pub fn verify_assurance_evidence_dsse(
    envelope: &Envelope,
    trust_store: &TrustStore,
    expectations: &AssuranceVerifyExpectations<'_>,
    limits: &ResourceLimits,
) -> Result<VerifiedAssuranceEvidence> {
    limits.validate()?;
    let env_len = serde_json::to_vec(envelope)?.len();
    if env_len > limits.max_assurance_bundle_bytes {
        return Err(NsepError::AssuranceError(format!(
            "assurance evidence envelope size {env_len} exceeds limit ({})",
            limits.max_assurance_bundle_bytes
        )));
    }
    let (ev, art) = verify_and_decode_cbor_dsse::<EnterpriseAssuranceEvidenceV1>(
        envelope,
        ASSURANCE_EVIDENCE_DSSE_PAYLOAD_TYPE,
        trust_store,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseAssurance,
        expectations.expected_enterprise_id,
    )?;
    let signer = art.accepted_records.first().ok_or_else(|| {
        NsepError::TrustViolation("DSSE verification returned zero accepted signer records".into())
    })?;
    if ev.enterprise_id != signer.entity_id || ev.signer_key_id != signer.key_id {
        return Err(NsepError::TrustViolation(format!(
            "assurance evidence signer mismatch: payload `({}/{})` vs DSSE key `({}/{})`",
            ev.enterprise_id, ev.signer_key_id, signer.entity_id, signer.key_id
        )));
    }
    ev.validate()?;

    if let Some(exp_cap) = expectations.expected_capsule_digest {
        if ev.capsule_digest != exp_cap {
            return Err(NsepError::AssuranceError(format!(
                "assurance evidence capsule_digest `{}` mismatches expected `{exp_cap}`",
                ev.capsule_digest
            )));
        }
    }
    if let Some(exp_pol) = expectations.expected_policy_digest {
        if ev.policy_digest != exp_pol {
            return Err(NsepError::AssuranceError(format!(
                "assurance evidence policy_digest `{}` mismatches expected `{exp_pol}`",
                ev.policy_digest
            )));
        }
    }
    if let Some(exp_feed) = expectations.expected_vuln_feed_digest {
        if ev.vulnerabilities.feed_digest.as_deref() != Some(exp_feed) {
            return Err(NsepError::AssuranceError(format!(
                "assurance evidence vulnerability feed digest `{:?}` mismatches expected `{exp_feed}`",
                ev.vulnerabilities.feed_digest
            )));
        }
    }

    Ok(VerifiedAssuranceEvidence {
        evidence_digest: sha256_prefixed(&art.payload_bytes),
        signer_key_id: signer.key_id.clone(),
        evidence: ev,
    })
}

/// Reads and verifies an on-disk signed Enterprise Assurance Evidence Bundle safely.
pub fn verify_assurance_evidence_path(
    path: &Path,
    trust_store: &TrustStore,
    expectations: &AssuranceVerifyExpectations<'_>,
    limits: &ResourceLimits,
) -> Result<VerifiedAssuranceEvidence> {
    let raw = read_bounded_regular_file_nofollow(
        path,
        limits.max_assurance_bundle_bytes,
        BoundedReadKind::AssuranceEvidence,
    )?;
    let env: Envelope = serde_json::from_slice(&raw)
        .map_err(|e| NsepError::AssuranceError(format!("invalid assurance DSSE JSON: {e}")))?;
    verify_assurance_evidence_dsse(&env, trust_store, expectations, limits)
}

/// Performs unverified bounded structural preview of an Assurance Evidence Bundle.
pub fn inspect_assurance_evidence_path(
    path: &Path,
    limits: &ResourceLimits,
) -> Result<serde_json::Value> {
    let raw = read_bounded_regular_file_nofollow(
        path,
        limits.max_assurance_bundle_bytes,
        BoundedReadKind::AssuranceEvidence,
    )?;
    let env: Envelope = serde_json::from_slice(&raw)
        .map_err(|e| NsepError::AssuranceError(format!("invalid assurance DSSE JSON: {e}")))?;
    if env.payload_type != ASSURANCE_EVIDENCE_DSSE_PAYLOAD_TYPE {
        return Err(NsepError::UnexpectedPayloadType {
            expected: ASSURANCE_EVIDENCE_DSSE_PAYLOAD_TYPE,
            found: env.payload_type,
        });
    }
    if env.signatures.is_empty() {
        return Err(NsepError::AssuranceError(
            "assurance bundle DSSE contains zero signatures".to_string(),
        ));
    }
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    use base64::Engine;
    let payload_bytes = STANDARD
        .decode(&env.payload)
        .or_else(|_| URL_SAFE.decode(&env.payload))
        .map_err(|e| NsepError::AssuranceError(format!("invalid DSSE base64 payload: {e}")))?;
    let ev: EnterpriseAssuranceEvidenceV1 = from_canonical_cbor(&payload_bytes)?;
    ev.validate()?;
    Ok(serde_json::json!({
        "verified": false,
        "notice": "unverified structural preview only; run `oort-cp assurance verify` against TrustStore before trusting",
        "evidence_digest": sha256_prefixed(&payload_bytes),
        "signature_count": env.signatures.len(),
        "evidence": ev,
    }))
}

pub(crate) fn assurance_dir(enclave_dir: &Path) -> PathBuf {
    enclave_dir.join("assurance")
}

fn assurance_seq_path(enclave_dir: &Path) -> PathBuf {
    assurance_dir(enclave_dir).join("evidence_seq.json")
}

fn pending_assurance_tx_path(enclave_dir: &Path) -> PathBuf {
    assurance_dir(enclave_dir).join(".pending_assurance.json")
}

fn load_assurance_seq_unlocked(
    enclave_dir: &Path,
    identity: &EnclaveInstanceIdentity,
    limits: &ResourceLimits,
) -> Result<Option<AssuranceSequenceState>> {
    check_no_intermediate_user_symlinks(&assurance_dir(enclave_dir))?;
    let p = assurance_seq_path(enclave_dir);
    match open_regular_file_path_nofollow(&p) {
        Ok(f) => {
            let bytes = read_bounded_opened_file(
                &f,
                "assurance/evidence_seq.json",
                limits.max_active_deployment_bytes,
                BoundedReadKind::EnclaveConfig,
            )?;
            let st: AssuranceSequenceState = serde_json::from_slice(&bytes).map_err(|e| {
                NsepError::AssuranceError(format!("corrupt evidence_seq.json: {e}"))
            })?;
            if st.format_version != ASSURANCE_SEQ_FORMAT_VERSION
                || st.enterprise_id != identity.enterprise_id
                || st.enclave_identity_key_id != identity.identity_key_id
                || st.enclave_identity_public_key_sha256 != identity.identity_public_key_sha256
                || st.enclave_identity_generation != identity.identity_generation
            {
                return Err(NsepError::AssuranceError(
                    "assurance sequence identity binding mismatches current enclave".to_string(),
                ));
            }
            Ok(Some(st))
        }
        Err(NsepError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

pub(crate) fn reconcile_pending_assurance_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity: &EnclaveInstanceIdentity,
    limits: &ResourceLimits,
) -> Result<u64> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "reconcile_pending_assurance_locked requires exclusive enclave lock".to_string(),
        ));
    }
    let adir = assurance_dir(enclave_dir);
    if let Ok(rd) = fs::read_dir(&adir) {
        for entry in rd.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".assurance-tmp-")
            {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    check_no_intermediate_user_symlinks(&assurance_dir(enclave_dir))?;
    let pending_p = pending_assurance_tx_path(enclave_dir);
    if let Ok(pf) = open_regular_file_path_nofollow(&pending_p) {
        let bytes = read_bounded_opened_file(
            &pf,
            "assurance/.pending_assurance.json",
            limits.max_active_deployment_bytes,
            BoundedReadKind::EnclaveConfig,
        )?;
        let tx: PendingAssuranceTx = serde_json::from_slice(&bytes).map_err(|e| {
            NsepError::AssuranceError(format!("corrupt .pending_assurance.json: {e}"))
        })?;
        if tx.format_version != PENDING_ASSURANCE_TX_FORMAT_VERSION
            || tx.enterprise_id != identity.enterprise_id
            || tx.enclave_identity_key_id != identity.identity_key_id
            || tx.enclave_identity_public_key_sha256 != identity.identity_public_key_sha256
            || tx.enclave_identity_generation != identity.identity_generation
        {
            return Err(NsepError::AssuranceError(
                "pending assurance transaction identity mismatches current enclave".to_string(),
            ));
        }

        let target = adir.join(&tx.bundle_filename);
        if let Ok(v) = verify_assurance_evidence_path(
            &target,
            trust_store,
            &AssuranceVerifyExpectations {
                expected_enterprise_id: Some(&identity.enterprise_id),
                ..AssuranceVerifyExpectations::default()
            },
            limits,
        ) {
            if v.evidence_digest == tx.evidence_digest
                && v.evidence.evaluation_sequence == tx.evaluation_sequence
            {
                let st = AssuranceSequenceState {
                    format_version: ASSURANCE_SEQ_FORMAT_VERSION.to_string(),
                    enterprise_id: identity.enterprise_id.clone(),
                    last_sequence: tx.evaluation_sequence,
                    last_evidence_digest: tx.evidence_digest,
                    enclave_identity_key_id: identity.identity_key_id.clone(),
                    enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
                    enclave_identity_generation: identity.identity_generation,
                };
                write_atomic_replace_nofollow(
                    &assurance_seq_path(enclave_dir),
                    &serde_json::to_vec_pretty(&st)?,
                )?;
            }
        }
        let _ = fs::remove_file(&pending_p);
        sync_dir_nofollow(&adir)?;
    }

    Ok(load_assurance_seq_unlocked(enclave_dir, identity, limits)?
        .map(|s| s.last_sequence)
        .unwrap_or(0))
}

/// Persists an evaluated & signed Enterprise Assurance Evidence Bundle atomically and
/// crash-consistently inside `<enclave_dir>/assurance/` under exclusive `L1` enclave lock.
#[allow(clippy::too_many_arguments)]
pub(crate) fn persist_signed_assurance_evidence_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    identity: &EnclaveInstanceIdentity,
    signer: &dyn KeyCustodyProvider,
    evidence_id: &str,
    stage: &str,
    runtime_mode: &str,
    verified: &VerifiedCapsule,
    vulns: PolicyVulnerabilityInput,
    policy_result: &PolicyEvaluationResult,
    host_caps: PolicyHostCapabilityInput,
    time_meta: PolicyTimeInput,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<AssurancePersistFaultPoint>,
) -> Result<(PathBuf, VerifiedAssuranceEvidence)> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "persist_signed_assurance_evidence_locked requires exclusive enclave lock".to_string(),
        ));
    }
    ensure_dir_tree_nofollow(enclave_dir, false)?;
    let adir = assurance_dir(enclave_dir);
    ensure_private_dir_nofollow(&adir)?;

    let last_seq =
        reconcile_pending_assurance_locked(lock, enclave_dir, trust_store, identity, limits)?;
    let next_seq = last_seq.checked_add(1).ok_or_else(|| {
        NsepError::AssuranceError("assurance evaluation_sequence overflow".to_string())
    })?;

    let ev = build_assurance_evidence(
        evidence_id,
        next_seq,
        stage,
        runtime_mode,
        identity,
        signer.key_id(),
        verified,
        vulns,
        policy_result,
        host_caps,
        time_meta,
    )?;
    let (cbor, env, ev_digest) = sign_assurance_evidence_dsse(&ev, signer, limits)?;
    let short_hex = &sha256_hex(&cbor)[..16];
    let bundle_filename = format!("evidence-{next_seq:08}-{short_hex}.dsse.json");
    let bundle_path = adir.join(&bundle_filename);
    let env_bytes = serde_json::to_vec_pretty(&env)?;

    let tx = PendingAssuranceTx {
        format_version: PENDING_ASSURANCE_TX_FORMAT_VERSION.to_string(),
        enterprise_id: identity.enterprise_id.clone(),
        evaluation_sequence: next_seq,
        evidence_digest: ev_digest.clone(),
        bundle_filename,
        enclave_identity_key_id: identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: identity.identity_generation,
    };
    write_atomic_replace_nofollow(
        &pending_assurance_tx_path(enclave_dir),
        &serde_json::to_vec_pretty(&tx)?,
    )?;
    #[cfg(test)]
    if matches!(
        fault,
        Some(AssurancePersistFaultPoint::PendingWriteBeforeBundleWrite)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after pending assurance tx write",
        )));
    }

    write_atomic_noclobber_nofollow(&bundle_path, &env_bytes, false)?;
    #[cfg(test)]
    if matches!(
        fault,
        Some(AssurancePersistFaultPoint::BundleWriteBeforeSeqAdvance)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after assurance bundle write before sequence advance",
        )));
    }

    let st = AssuranceSequenceState {
        format_version: ASSURANCE_SEQ_FORMAT_VERSION.to_string(),
        enterprise_id: identity.enterprise_id.clone(),
        last_sequence: next_seq,
        last_evidence_digest: ev_digest.clone(),
        enclave_identity_key_id: identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: identity.identity_generation,
    };
    write_atomic_replace_nofollow(
        &assurance_seq_path(enclave_dir),
        &serde_json::to_vec_pretty(&st)?,
    )?;
    #[cfg(test)]
    if matches!(
        fault,
        Some(AssurancePersistFaultPoint::SeqAdvanceBeforePendingCleanup)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after assurance sequence advance before cleanup",
        )));
    }

    let _ = fs::remove_file(pending_assurance_tx_path(enclave_dir));
    sync_dir_nofollow(&adir)?;

    Ok((
        bundle_path,
        VerifiedAssuranceEvidence {
            evidence: ev,
            evidence_digest: ev_digest,
            signer_key_id: signer.key_id().to_string(),
        },
    ))
}

/// Atomically exports a signed Enterprise Assurance Evidence Bundle to an operator-selected output
/// path without following symlinks or accidentally clobbering existing files unless `overwrite` is set.
pub fn export_assurance_evidence_file(
    source_bundle_path: &Path,
    dest_out_path: &Path,
    trust_store: &TrustStore,
    expectations: &AssuranceVerifyExpectations<'_>,
    overwrite: bool,
    limits: &ResourceLimits,
) -> Result<VerifiedAssuranceEvidence> {
    let raw = read_bounded_regular_file_nofollow(
        source_bundle_path,
        limits.max_assurance_bundle_bytes,
        BoundedReadKind::AssuranceEvidence,
    )?;
    let env: Envelope = serde_json::from_slice(&raw)
        .map_err(|e| NsepError::AssuranceError(format!("invalid assurance DSSE JSON: {e}")))?;
    let verified = verify_assurance_evidence_dsse(&env, trust_store, expectations, limits)?;

    write_public_export_nofollow(dest_out_path, &raw, overwrite)?;
    Ok(verified)
}

fn validate_prefixed_sha256(label: &str, value: &str) -> Result<()> {
    let hex_part = value.strip_prefix("sha256:").ok_or_else(|| {
        NsepError::AssuranceError(format!(
            "{label} `{value}` must use `sha256:<64-hex>` format"
        ))
    })?;
    validate_sha256_hex(hex_part)
        .map_err(|e| NsepError::AssuranceError(format!("{label} `{value}` invalid hex: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::{
        pack_capsule_v2_with_limits, verify_capsule_with_limits, PackRequest, PackSbomMode,
        PackV2Request,
    };
    use crate::lock::{acquire_enclave_lock, default_lock_wait, LockMode};
    use crate::manifest::ExecutionRequirements;
    use crate::policy::{PolicyEvaluationResult, PolicyObligation, PolicyVulnerabilityInput};
    use crate::providers::{
        EnclaveIdentityProvider, LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider,
        LocalSoftwareRecipientKeyProvider,
    };
    use tempfile::TempDir;

    fn make_verified_capsule(
        root: &Path,
        trust_store: &TrustStore,
        vendor_key: &LocalSoftwareKeyProvider,
    ) -> crate::capsule::VerifiedCapsule {
        let src = root.join("src");
        let cap = root.join("cap");
        if !cap.exists() {
            fs::create_dir_all(src.join("bin")).unwrap();
            fs::write(src.join("bin/run.sh"), "#!/bin/sh\necho ok\n").unwrap();
            let rcpt = LocalSoftwareRecipientKeyProvider::generate("r-ev", "ent-ev").unwrap();
            let mut reqs = ExecutionRequirements::simulated_demo(Some("bin/run.sh".to_string()));
            reqs.requires_attestation = false;
            let req = PackV2Request {
                base: PackRequest {
                    source_dir: src,
                    output_dir: cap.clone(),
                    application_id: "ev-app".to_string(),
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
            pack_capsule_v2_with_limits(&req, vendor_key, &ResourceLimits::default()).unwrap();
        }
        verify_capsule_with_limits(&cap, trust_store, false, &ResourceLimits::default()).unwrap()
    }

    #[test]
    fn assurance_evidence_rejects_contradictory_facts_before_and_after_deserialization() {
        let tmp = TempDir::new().unwrap();
        let ass_key = LocalSoftwareKeyProvider::generate(
            "ea-1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseAssurance,
            "ent-ev",
        )
        .unwrap();
        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vk-ev",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "acme-ai",
        )
        .unwrap();
        let mut ts = TrustStore::new();
        ts.add_key(ass_key.trusted_record()).unwrap();
        ts.add_key(vendor_key.trusted_record()).unwrap();

        let id = LocalSoftwareEnclaveIdentityProvider::initialize(
            &tmp.path().join("enc"),
            "ent-ev",
            "e1",
        )
        .unwrap()
        .instance_identity()
        .unwrap();
        let mut verified = make_verified_capsule(tmp.path(), &ts, &vendor_key);

        let fake_digest = sha256_prefixed(b"policy");
        let bad_permit_res = PolicyEvaluationResult {
            bundle_id: "pol-1".to_string(),
            policy_version: "1.0.0".to_string(),
            policy_sequence: 1,
            policy_digest: fake_digest.clone(),
            policy_engine: "regorus-rego-v1".to_string(),
            policy_engine_version: "0.11.0".to_string(),
            input_digest: sha256_prefixed(b"input"),
            decision: PolicyDecisionKind::Permit,
            reason_codes: vec!["ok".to_string()],
            obligations: vec![PolicyObligation {
                id: "require_sealed_capsule".to_string(),
                description: "must be sealed".to_string(),
                mandatory: true,
                satisfied: false, // Unmet mandatory obligation cannot coexist with unconditional Permit!
            }],
        };
        let err_unmet = build_assurance_evidence(
            "ev-bad-1",
            1,
            "deploy",
            "simulated",
            &id,
            "ea-1",
            &verified,
            PolicyVulnerabilityInput::not_assessed(),
            &bad_permit_res,
            PolicyHostCapabilityInput::not_evaluated(),
            PolicyTimeInput {
                trusted_time_available: false,
                trusted_epoch_s: None,
                freshness_verified: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err_unmet, NsepError::AssuranceError(_)));

        // Contradictory PermitWithObligations with zero obligations fails too.
        let mut pol_res = bad_permit_res.clone();
        pol_res.decision = PolicyDecisionKind::PermitWithObligations;
        pol_res.obligations.clear();
        assert!(build_assurance_evidence(
            "ev-bad-empty-obs",
            1,
            "deploy",
            "simulated",
            &id,
            "ea-1",
            &verified,
            PolicyVulnerabilityInput::not_assessed(),
            &pol_res,
            PolicyHostCapabilityInput::not_evaluated(),
            PolicyTimeInput {
                trusted_time_available: false,
                trusted_epoch_s: None,
                freshness_verified: false,
            },
        )
        .is_err());

        // Contradictory Tier 3 claim or unverified vendor authenticity on Permit rejected.
        let mut permit_res = pol_res;
        permit_res.decision = PolicyDecisionKind::Permit;
        let mut hc_tier3 = PolicyHostCapabilityInput::not_evaluated();
        hc_tier3.tier3_linux_oci_qualified = true;
        assert!(build_assurance_evidence(
            "ev-bad-2",
            1,
            "deploy",
            "oci",
            &id,
            "ea-1",
            &verified,
            PolicyVulnerabilityInput::not_assessed(),
            &permit_res,
            hc_tier3,
            PolicyTimeInput {
                trusted_time_available: false,
                trusted_epoch_s: None,
                freshness_verified: false,
            },
        )
        .is_err());

        verified.verification_report.vendor_authenticity_verified = false;
        assert!(build_assurance_evidence(
            "ev-bad-3",
            1,
            "deploy",
            "simulated",
            &id,
            "ea-1",
            &verified,
            PolicyVulnerabilityInput::not_assessed(),
            &permit_res,
            PolicyHostCapabilityInput::not_evaluated(),
            PolicyTimeInput {
                trusted_time_available: false,
                trusted_epoch_s: None,
                freshness_verified: false,
            },
        )
        .is_err());
    }

    #[test]
    fn assurance_persist_crash_recovery_handles_all_three_fault_points() {
        let tmp = TempDir::new().unwrap();
        let enclave = tmp.path().join("enc");
        let ass_key = LocalSoftwareKeyProvider::generate(
            "ea-2",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseAssurance,
            "ent-ev",
        )
        .unwrap();
        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vk-ev2",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "acme-ai",
        )
        .unwrap();
        let mut ts = TrustStore::new();
        ts.add_key(ass_key.trusted_record()).unwrap();
        ts.add_key(vendor_key.trusted_record()).unwrap();
        let limits = ResourceLimits::default();

        let id = LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "ent-ev", "e1")
            .unwrap()
            .instance_identity()
            .unwrap();
        let verified = make_verified_capsule(tmp.path(), &ts, &vendor_key);
        let pol_res = PolicyEvaluationResult {
            bundle_id: "pol-1".to_string(),
            policy_version: "1.0.0".to_string(),
            policy_sequence: 1,
            policy_digest: sha256_prefixed(b"policy"),
            policy_engine: "regorus-rego-v1".to_string(),
            policy_engine_version: "0.11.0".to_string(),
            input_digest: sha256_prefixed(b"input"),
            decision: PolicyDecisionKind::Permit,
            reason_codes: vec!["ok".to_string()],
            obligations: vec![],
        };
        let tmeta = PolicyTimeInput {
            trusted_time_available: false,
            trusted_epoch_s: None,
            freshness_verified: false,
        };

        // Crash 1: AfterPendingWriteBeforeBundleWrite -> aborts back to seq 0, no orphan bundle left.
        {
            let lock =
                acquire_enclave_lock(&enclave, LockMode::Exclusive, default_lock_wait()).unwrap();
            assert!(persist_signed_assurance_evidence_locked(
                &lock.proof(),
                &enclave,
                &ts,
                &id,
                &ass_key,
                "ev-1",
                "deploy",
                "simulated",
                &verified,
                PolicyVulnerabilityInput::not_assessed(),
                &pol_res,
                PolicyHostCapabilityInput::not_evaluated(),
                tmeta.clone(),
                &limits,
                Some(AssurancePersistFaultPoint::PendingWriteBeforeBundleWrite),
            )
            .is_err());
            let recovered_seq =
                reconcile_pending_assurance_locked(&lock.proof(), &enclave, &ts, &id, &limits)
                    .unwrap();
            assert_eq!(recovered_seq, 0);
        }

        // Crash 2: AfterBundleWriteBeforeSeqAdvance -> rolls forward to seq 1 cleanly!
        {
            let lock =
                acquire_enclave_lock(&enclave, LockMode::Exclusive, default_lock_wait()).unwrap();
            assert!(persist_signed_assurance_evidence_locked(
                &lock.proof(),
                &enclave,
                &ts,
                &id,
                &ass_key,
                "ev-1",
                "deploy",
                "simulated",
                &verified,
                PolicyVulnerabilityInput::not_assessed(),
                &pol_res,
                PolicyHostCapabilityInput::not_evaluated(),
                tmeta.clone(),
                &limits,
                Some(AssurancePersistFaultPoint::BundleWriteBeforeSeqAdvance),
            )
            .is_err());
            let recovered_seq =
                reconcile_pending_assurance_locked(&lock.proof(), &enclave, &ts, &id, &limits)
                    .unwrap();
            assert_eq!(recovered_seq, 1);
        }

        // Crash 3: AfterSeqAdvanceBeforePendingCleanup -> rolls forward next seq = 2!
        {
            let lock =
                acquire_enclave_lock(&enclave, LockMode::Exclusive, default_lock_wait()).unwrap();
            assert!(persist_signed_assurance_evidence_locked(
                &lock.proof(),
                &enclave,
                &ts,
                &id,
                &ass_key,
                "ev-2",
                "update",
                "simulated",
                &verified,
                PolicyVulnerabilityInput::not_assessed(),
                &pol_res,
                PolicyHostCapabilityInput::not_evaluated(),
                tmeta,
                &limits,
                Some(AssurancePersistFaultPoint::SeqAdvanceBeforePendingCleanup),
            )
            .is_err());
            let recovered_seq =
                reconcile_pending_assurance_locked(&lock.proof(), &enclave, &ts, &id, &limits)
                    .unwrap();
            assert_eq!(recovered_seq, 2);
            assert!(!pending_assurance_tx_path(&enclave).exists());
        }
    }
}
