//! DSSE signing and verification wrappers for NSEP artifacts.
//!
//! Ensures every signature covers `PAE(payload_type, payload)` and strictly checks
//! `payload_type` before returning the exact authenticated bytes decoded by `dsse::verify`.
//!
//! Each candidate verifier is evaluated individually so accepted [`TrustedKeyRecord`] entries
//! are bound directly to the exact cryptographic key that validated the signature, never
//! resolved via untrusted `keyid` hints or `key_id` string lookup.

use dsse::{Ed25519Verifier, Envelope, Verifier};

use crate::cbor::{from_canonical_cbor, to_canonical_cbor};
use crate::error::{NsepError, Result};
use crate::providers::KeyCustodyProvider;
use crate::trust::{KeyRole, TrustDomain, TrustStore, TrustedKeyRecord};

/// DSSE payload type for NSEP v0.1 Capsule Manifests (`manifest.cbor`).
pub const CAPSULE_MANIFEST_PAYLOAD_TYPE: &str =
    "application/vnd.nectrra.nsep.capsule-manifest.v1+cbor";

/// DSSE payload type for legacy unbound NSEP v0.1 Enterprise Deployment Approvals.
///
/// Retained solely for inspectability and read-only legacy verification; cannot satisfy the
/// AUDIT-010 enclave-bound execution policy.
pub const ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE: &str =
    "application/vnd.nectrra.nsep.enterprise-approval.v1+cbor";

/// DSSE payload type for enclave-bound NSEP v0.1 Enterprise Deployment Approvals (schema v2).
pub const ENTERPRISE_APPROVAL_PAYLOAD_TYPE: &str =
    "application/vnd.nectrra.nsep.enterprise-approval.v2+cbor";

/// DSSE payload type for Enterprise-authenticated enclave identity rotation records.
pub const ENCLAVE_IDENTITY_ROTATION_PAYLOAD_TYPE: &str =
    "application/vnd.nectrra.nsep.enclave-identity-rotation.v1+cbor";

/// DSSE payload type for NSEP v0.1 Offline Usage Receipts.
pub const USAGE_RECEIPT_PAYLOAD_TYPE: &str = "application/vnd.nectrra.nsep.usage-receipt.v1+cbor";

/// Adapter bridging [`KeyCustodyProvider`] to [`dsse::Signer`].
struct CustodyDsseSigner<'a> {
    provider: &'a dyn KeyCustodyProvider,
}

impl dsse::Signer for CustodyDsseSigner<'_> {
    fn sign(&self, message: &[u8]) -> dsse::Result<Vec<u8>> {
        self.provider
            .sign_pae(message)
            .map_err(|e| dsse::Error::InvalidKey(e.to_string()))
    }

    fn key_id(&self) -> Option<String> {
        Some(self.provider.key_id().to_string())
    }
}

/// Signs raw canonical bytes into a DSSE [`Envelope`] after verifying the custody provider's
/// trust domain and role match the expected authorization policy.
pub fn sign_bytes_dsse(
    payload_type: &'static str,
    payload_bytes: &[u8],
    custody: &dyn KeyCustodyProvider,
    expected_domain: TrustDomain,
    expected_role: KeyRole,
) -> Result<Envelope> {
    if custody.domain() != expected_domain || custody.role() != expected_role {
        return Err(NsepError::TrustViolation(format!(
            "key `{}` ({:?}/{:?}) is not authorized for required {:?}/{:?}",
            custody.key_id(),
            custody.domain(),
            custody.role(),
            expected_domain,
            expected_role
        )));
    }
    let signer = CustodyDsseSigner { provider: custody };
    dsse::sign(payload_type, payload_bytes, &signer).map_err(|e| NsepError::Dsse(e.to_string()))
}

/// Serializes `value` to canonical CBOR and wraps it in a signed DSSE [`Envelope`].
pub fn sign_cbor_dsse<T: serde::Serialize>(
    payload_type: &'static str,
    value: &T,
    custody: &dyn KeyCustodyProvider,
    expected_domain: TrustDomain,
    expected_role: KeyRole,
) -> Result<(Vec<u8>, Envelope)> {
    let cbor = to_canonical_cbor(value)?;
    let env = sign_bytes_dsse(payload_type, &cbor, custody, expected_domain, expected_role)?;
    Ok((cbor, env))
}

/// Verified DSSE output containing the authenticating key record and exact authenticated payload bytes.
#[derive(Debug, Clone)]
pub struct VerifiedDsseArtifact {
    /// Authenticated DSSE payload type.
    pub payload_type: String,
    /// Exact payload bytes authenticated by the PAE signature.
    pub payload_bytes: Vec<u8>,
    /// Key record(s) from the [`TrustStore`] whose cryptographic public key verified the signature.
    pub accepted_records: Vec<TrustedKeyRecord>,
}

/// Verifies `envelope` against an explicit slice of `(TrustedKeyRecord, Ed25519Verifier)`
/// candidates by checking each candidate individually.
///
/// Associates each accepted signature strictly with the exact candidate record whose public key
/// verified the PAE signature (never resolving signer identity via `key_id` string lookup), and
/// enforces `required_domain`, `required_role`, and optional `expected_entity_id` on every
/// candidate and verified record.
pub fn verify_dsse_with_candidates(
    envelope: &Envelope,
    expected_payload_type: &'static str,
    candidates: &[(TrustedKeyRecord, Ed25519Verifier)],
    required_domain: TrustDomain,
    required_role: KeyRole,
    expected_entity_id: Option<&str>,
) -> Result<VerifiedDsseArtifact> {
    if required_domain != required_role.required_domain() {
        return Err(NsepError::TrustViolation(format!(
            "invalid domain/role query: {:?} cannot perform {:?}",
            required_domain, required_role
        )));
    }
    if envelope.payload_type != expected_payload_type {
        return Err(NsepError::UnexpectedPayloadType {
            expected: expected_payload_type,
            found: envelope.payload_type.clone(),
        });
    }
    if candidates.is_empty() {
        return Err(NsepError::TrustViolation(format!(
            "no active trusted keys for domain={required_domain:?}, role={required_role:?}, entity={expected_entity_id:?}"
        )));
    }

    let mut accepted_records = Vec::new();
    let mut verified_payload_type: Option<String> = None;
    let mut verified_payload_bytes: Option<Vec<u8>> = None;
    let mut last_no_sig_err: Option<dsse::Error> = None;

    for (record, verifier) in candidates {
        if !record.active
            || record.domain != required_domain
            || record.role != required_role
            || expected_entity_id.is_some_and(|e| record.entity_id != e)
        {
            continue;
        }
        record.validate()?;

        let single_key: [&dyn Verifier; 1] = [verifier as &dyn Verifier];
        match dsse::verify(envelope, &single_key, 1) {
            Ok(verified) => {
                if verified.payload_type != expected_payload_type {
                    return Err(NsepError::UnexpectedPayloadType {
                        expected: expected_payload_type,
                        found: verified.payload_type,
                    });
                }
                match (&verified_payload_type, &verified_payload_bytes) {
                    (None, None) => {
                        verified_payload_type = Some(verified.payload_type);
                        verified_payload_bytes = Some(verified.payload);
                    }
                    (Some(prev_ty), Some(prev_bytes)) => {
                        if prev_ty != &verified.payload_type || prev_bytes != &verified.payload {
                            return Err(NsepError::Dsse(
                                "inconsistent verified DSSE payload across candidate keys"
                                    .to_string(),
                            ));
                        }
                    }
                    _ => {
                        return Err(NsepError::Dsse(
                            "internal DSSE verification state inconsistency".to_string(),
                        ));
                    }
                }
                accepted_records.push(record.clone());
            }
            Err(err @ dsse::Error::NoValidSignature { .. }) => {
                last_no_sig_err = Some(err);
            }
            Err(other) => {
                return Err(NsepError::Dsse(other.to_string()));
            }
        }
    }

    if accepted_records.is_empty() {
        return Err(match last_no_sig_err {
            Some(err) => NsepError::Dsse(err.to_string()),
            None => NsepError::TrustViolation(format!(
                "no active matching trusted keys for domain={required_domain:?}, role={required_role:?}, entity={expected_entity_id:?}"
            )),
        });
    }

    let (Some(payload_type), Some(payload_bytes)) = (verified_payload_type, verified_payload_bytes)
    else {
        return Err(NsepError::Dsse(
            "verified payload missing after candidate verification".to_string(),
        ));
    };

    Ok(VerifiedDsseArtifact {
        payload_type,
        payload_bytes,
        accepted_records,
    })
}

/// Verifies a DSSE [`Envelope`] against role-bound keys in `trust_store` and requires an exact
/// `expected_payload_type` match.
pub fn verify_dsse_envelope(
    envelope: &Envelope,
    expected_payload_type: &'static str,
    trust_store: &TrustStore,
    required_domain: TrustDomain,
    required_role: KeyRole,
    expected_entity_id: Option<&str>,
) -> Result<VerifiedDsseArtifact> {
    if envelope.payload_type != expected_payload_type {
        return Err(NsepError::UnexpectedPayloadType {
            expected: expected_payload_type,
            found: envelope.payload_type.clone(),
        });
    }

    trust_store.validate()?;
    let candidates =
        trust_store.verifiers_for(required_domain, required_role, expected_entity_id)?;

    verify_dsse_with_candidates(
        envelope,
        expected_payload_type,
        &candidates,
        required_domain,
        required_role,
        expected_entity_id,
    )
}

/// Verifies a DSSE [`Envelope`] and strictly decodes its authenticated canonical CBOR payload as `T`.
pub fn verify_and_decode_cbor_dsse<T: serde::de::DeserializeOwned>(
    envelope: &Envelope,
    expected_payload_type: &'static str,
    trust_store: &TrustStore,
    required_domain: TrustDomain,
    required_role: KeyRole,
    expected_entity_id: Option<&str>,
) -> Result<(T, VerifiedDsseArtifact)> {
    let artifact = verify_dsse_envelope(
        envelope,
        expected_payload_type,
        trust_store,
        required_domain,
        required_role,
        expected_entity_id,
    )?;
    let decoded = from_canonical_cbor::<T>(&artifact.payload_bytes)?;
    Ok((decoded, artifact))
}

/// Strict structural unverified inspection of a DSSE envelope's canonical CBOR payload for CLI
/// `inspect` commands (requires non-empty signatures, canonical base64, known NSEP `payloadType`,
/// and matching canonical CBOR payload decoding).
pub fn inspect_dsse_envelope_strict(envelope: &Envelope) -> Result<serde_json::Value> {
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    use base64::Engine;

    if envelope.signatures.is_empty() {
        return Err(NsepError::Dsse(
            "DSSE envelope contains no signatures".to_string(),
        ));
    }
    let raw = STANDARD
        .decode(&envelope.payload)
        .or_else(|_| URL_SAFE.decode(&envelope.payload))
        .map_err(|e| NsepError::Dsse(format!("invalid DSSE base64 payload: {e}")))?;

    match envelope.payload_type.as_str() {
        USAGE_RECEIPT_PAYLOAD_TYPE => {
            let receipt = from_canonical_cbor::<crate::metering::UsageReceipt>(&raw)?;
            receipt.validate()?;
            Ok(serde_json::to_value(receipt)?)
        }
        CAPSULE_MANIFEST_PAYLOAD_TYPE => {
            let doc = crate::manifest::CapsuleManifestDocument::from_canonical_cbor_with_limits(
                &raw,
                &crate::limits::ResourceLimits::default(),
            )?;
            match doc {
                crate::manifest::CapsuleManifestDocument::V1(manifest) => {
                    Ok(serde_json::to_value(*manifest)?)
                }
                crate::manifest::CapsuleManifestDocument::V2(manifest) => {
                    Ok(serde_json::to_value(*manifest)?)
                }
            }
        }
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE => {
            let approval = from_canonical_cbor::<crate::manifest::EnterpriseApproval>(&raw)?;
            if approval.schema_version != crate::manifest::ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2
                || !matches!(
                    approval.protocol_version.as_str(),
                    crate::NSEP_PROTOCOL_VERSION | crate::NSEP_PROTOCOL_VERSION_V0_2
                )
            {
                return Err(NsepError::ApprovalRequired(format!(
                    "unsupported enterprise approval schema `{}` / protocol `{}`",
                    approval.schema_version, approval.protocol_version
                )));
            }
            Ok(serde_json::to_value(approval)?)
        }
        ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE => {
            let legacy = from_canonical_cbor::<crate::manifest::LegacyEnterpriseApprovalV1>(&raw)?;
            if legacy.protocol_version != crate::NSEP_PROTOCOL_VERSION {
                return Err(NsepError::ApprovalRequired(format!(
                    "unsupported legacy v1 approval protocol_version `{}`",
                    legacy.protocol_version
                )));
            }
            Ok(serde_json::to_value(legacy)?)
        }
        ENCLAVE_IDENTITY_ROTATION_PAYLOAD_TYPE => {
            let rotation =
                from_canonical_cbor::<crate::providers::EnclaveIdentityRotationStatement>(&raw)?;
            if rotation.format_version != crate::providers::ENCLAVE_IDENTITY_ROTATION_FORMAT_VERSION
                || rotation.protocol_version != crate::NSEP_PROTOCOL_VERSION
            {
                return Err(NsepError::TrustViolation(format!(
                    "unsupported rotation statement format `{}` / protocol `{}`",
                    rotation.format_version, rotation.protocol_version
                )));
            }
            Ok(serde_json::to_value(rotation)?)
        }
        crate::supply_chain::IN_TOTO_DSSE_PAYLOAD_TYPE => {
            let stmt = serde_json::from_slice::<crate::supply_chain::InTotoStatementV1>(&raw)
                .map_err(|e| {
                    NsepError::SupplyChainError(format!("invalid in-toto provenance JSON: {e}"))
                })?;
            if stmt.statement_type != crate::supply_chain::IN_TOTO_STATEMENT_TYPE_V1
                || stmt.predicate_type != crate::supply_chain::SLSA_PROVENANCE_PREDICATE_V1
            {
                return Err(NsepError::SupplyChainError(format!(
                    "unsupported in-toto statement `_type={}` `predicateType={}`",
                    stmt.statement_type, stmt.predicate_type
                )));
            }
            Ok(serde_json::to_value(stmt)?)
        }
        crate::policy::POLICY_BUNDLE_DSSE_PAYLOAD_TYPE => {
            let bundle = from_canonical_cbor::<crate::policy::PolicyBundleV1>(&raw)?;
            bundle.validate_and_compile(&crate::limits::ResourceLimits::default())?;
            Ok(serde_json::to_value(bundle)?)
        }
        crate::vulnerability::VULN_FEED_DSSE_PAYLOAD_TYPE => {
            let feed =
                from_canonical_cbor::<crate::vulnerability::VulnerabilityFeedBundleV1>(&raw)?;
            feed.validate(&crate::limits::ResourceLimits::default())?;
            Ok(serde_json::to_value(feed)?)
        }
        crate::assurance::ASSURANCE_EVIDENCE_DSSE_PAYLOAD_TYPE => {
            let ev = from_canonical_cbor::<crate::assurance::EnterpriseAssuranceEvidenceV1>(&raw)?;
            ev.validate()?;
            Ok(serde_json::to_value(ev)?)
        }
        other => Err(NsepError::UnexpectedPayloadType {
            expected: "known NSEP DSSE payloadType",
            found: other.to_string(),
        }),
    }
}

/// Best-effort unverified JSON preview of a DSSE envelope's canonical CBOR payload for CLI `inspect`.
pub fn inspect_dsse_preview_json(envelope: &Envelope) -> serde_json::Value {
    inspect_dsse_envelope_strict(envelope).unwrap_or_else(|_| {
        serde_json::Value::String("<binary or unsupported payload>".to_string())
    })
}
