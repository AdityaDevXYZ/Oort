//! NSEP v0.1 Sealed Capsule packaging, offline verification, approval, and inspection.
//!
//! For Phase 1, a Sealed Capsule is a deterministic directory bundle containing:
//! - `manifest.cbor`
//! - `payload/sha256/<hex>`
//! - `signatures/vendor.dsse.json`
//! - `approvals/`

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use dsse::Envelope;
use serde::Serialize;

use crate::cbor::{from_canonical_cbor, sha256_hex};
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, create_private_temp_dir_nofollow, ensure_dir_nofollow,
    ensure_dir_tree_nofollow, ensure_private_dir_nofollow, hash_opened_file_chunked,
    open_regular_file_nofollow, path_parent_or_dot, publish_dir_noclobber_nofollow,
    read_bounded_regular_file_nofollow, set_dir_public_readable_nofollow,
    stream_package_payload_nofollow, sync_dir_nofollow, validate_new_dir_output_path_syntax,
    write_atomic_noclobber_nofollow, write_atomic_replace_nofollow, BoundedReadKind,
};
#[cfg(test)]
use crate::fs_safe::{AfterChunkHook, StreamStats};
use crate::limits::{
    checked_accumulate_payload_bytes, validate_single_payload_size, ResourceLimits,
};
use crate::lock::{
    acquire_enclave_lock, acquire_external_capsule_read_lock, acquire_external_capsule_write_lock,
    default_lock_wait, detect_enclave_root_for_capsule, CapsuleLockGuard, EnclaveLockGuard,
    EnclaveLockProof, LockMode,
};
use crate::manifest::{
    infer_media_type, normalize_relative_path, validate_non_empty_identifier, validate_sha256_hex,
    CapsuleManifest, CapsuleManifestDocument, CapsuleManifestV2, EnterpriseApproval,
    ExecutionRequirements, LegacyEnterpriseApprovalV1, PayloadEntry, SealingMode,
};
use crate::providers::{
    validate_enclave_identity_and_challenge,
    validate_enclave_identity_and_challenge_with_trust_store_locked, EnclaveIdentityProvider,
    EnclaveInstanceIdentity, KeyCustodyAssurance, KeyCustodyProvider,
    LocalSoftwareEnclaveIdentityProvider, RecipientKeyProvider,
};
use crate::sealing::{
    decrypt_plaintext_digest_table, encrypt_plaintext_digest_table, expected_ciphertext_size,
    generate_capsule_dek, generate_random_bytes, stream_encrypt_payload_to_sealed,
    wrap_dek_for_recipient, PlaintextDigestEntry, SealContext, SealSupplyChainBinding,
    SealedPayloadDescriptor, SealingHeader, SEALING_CIPHER_SUITE_HPKE_XCHACHA20,
};
use crate::signing::{
    inspect_dsse_envelope_strict, sign_bytes_dsse, sign_cbor_dsse, verify_and_decode_cbor_dsse,
    verify_dsse_envelope, CAPSULE_MANIFEST_PAYLOAD_TYPE,
    ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE, ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
};
use crate::supply_chain::{
    generate_local_file_inventory_sbom, sign_provenance_dsse, validate_sbom_json_bytes,
    validate_sbom_json_bytes_with_declared, verify_provenance_dsse, InTotoStatementV1,
    InTotoSubject, LocalInventoryItem, OortProvenanceHonesty, ProvenanceBindingExpectation,
    SbomCompleteness, SbomReference, SlsaBuildDefinition, SlsaBuildExternalParameters,
    SlsaBuildMetadata, SlsaBuilder, SlsaProvenancePredicateV1, SlsaResourceDescriptor,
    SlsaRunDetails, SupplyChainMetadata, ValidatedSbom, VerifiedProvenance,
    IN_TOTO_DSSE_PAYLOAD_TYPE, IN_TOTO_STATEMENT_TYPE_V1, SLSA_PROVENANCE_PREDICATE_V1,
};
use crate::trust::{
    KeyRole, RecipientKeyStatus, TrustDomain, TrustStore, TrustedKeyRecord,
    TrustedRecipientKeyRecord,
};
use crate::{NSEP_PROTOCOL_VERSION, NSEP_PROTOCOL_VERSION_V0_2};

/// Input specification for packaging a directory of payload artifacts into a Sealed Capsule.
#[derive(Debug, Clone)]
pub struct PackRequest {
    /// Source directory whose regular files will be packaged deterministically.
    pub source_dir: PathBuf,
    /// Output directory where the Sealed Capsule bundle will be created.
    pub output_dir: PathBuf,
    /// Application identifier.
    pub application_id: String,
    /// Vendor identifier (must match `vendor_signer.entity_id()`).
    pub vendor_id: String,
    /// Application version string.
    pub application_version: String,
    /// Monotonic release sequence (`>= 1`).
    pub release_sequence: u64,
    /// Execution requirements declared for the capsule.
    pub execution_requirements: ExecutionRequirements,
}

/// Summary returned after packaging a Sealed Capsule.
#[derive(Debug, Clone, Serialize)]
pub struct PackedCapsuleSummary {
    /// Output bundle directory.
    pub capsule_dir: PathBuf,
    /// Canonical `"sha256:<hex>"` digest of `manifest.cbor`.
    pub capsule_digest: String,
    /// Number of packaged payload files.
    pub payload_count: usize,
    /// Vendor signing key ID.
    pub vendor_key_id: String,
}

/// Fail-closed offline verification policy configuring Phase 1 and Phase 2-B/2-C enforcement gates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OfflineVerificationPolicy {
    /// Require at least one valid enclave-bound v2 `EnterpriseApproval`.
    pub require_approval: bool,
    /// Require an authenticated `nsep/v0.2` [`SealingMode::Sealed`] capsule (rejects `v0.1` and unsealed `v0.2`).
    pub require_sealed: bool,
    /// Require attached valid `supply_chain/sbom.json`.
    pub require_sbom: bool,
    /// Require attached SBOM to declare [`SbomCompleteness::VendorAttested`] (rejects local file inventories).
    pub require_vendor_attested_sbom: bool,
    /// Require attached DSSE-signed `signatures/provenance.dsse.json`.
    pub require_provenance: bool,
    /// Explicit fallback policy allowing `KeyRole::VendorRelease` to sign provenance when `VendorProvenance` is absent.
    pub allow_vendor_release_key_for_provenance: bool,
    /// Require an active enterprise recipient match and cryptographic DEK unwrap verification in memory.
    pub require_recipient_unwrap: bool,
}

impl OfflineVerificationPolicy {
    /// Returns a strict Phase 2-B/2-C policy requiring sealed capsules, SBOM, provenance, and
    /// enclave-bound enterprise approval.
    pub fn phase2_strict(require_vendor_attested_sbom: bool) -> Self {
        Self {
            require_approval: true,
            require_sealed: true,
            require_sbom: true,
            require_vendor_attested_sbom,
            require_provenance: true,
            allow_vendor_release_key_for_provenance: false,
            require_recipient_unwrap: true,
        }
    }
}

/// Protocol and sealing layout classification reported by offline capsule verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapsuleFormatState {
    /// Phase 1 / `nsep/v0.1` plaintext capsule.
    V0_1Plaintext,
    /// Phase 2-C `nsep/v0.2` unsealed plaintext capsule.
    V0_2Plaintext,
    /// Phase 2-B/2-C `nsep/v0.2` confidentiality-sealed capsule.
    V0_2Sealed,
}

/// Confidentiality & ciphertext integrity verification state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SealingVerificationState {
    /// Capsule payloads are plaintext (`nsep/v0.1` or unsealed `nsep/v0.2`).
    NotSealed,
    /// Sealed ciphertext descriptors, HKDF salt binding, cipher suite, and `sealed/sha256/*` blobs verified.
    SealedCiphertextVerified {
        /// Authenticated cipher suite identifier.
        cipher_suite: String,
        /// `"sha256:<hex>"` digest of canonical CBOR `SealContext`.
        seal_context_sha256: String,
        /// Number of enterprise recipient DEK envelopes carried in header.
        recipient_count: usize,
    },
}

/// Enterprise recipient authorization & DEK unwrap state (distinct from ciphertext integrity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RecipientAccessState {
    /// Not applicable (unsealed capsule).
    NotApplicable,
    /// Sealed capsule checked without supplying a local target identity or `RecipientKeyProvider`.
    NoProviderSupplied,
    /// An active `Enterprise` recipient key in `TrustStore` matches the target enterprise envelope.
    MatchedActiveInTrustStore {
        /// Matching recipient `key_id`.
        recipient_key_id: String,
        /// Authorized enterprise entity ID.
        enterprise_id: String,
    },
    /// Supplied `RecipientKeyProvider` cryptographically unwrapped DEK & authenticated plaintext digest table in memory.
    UnwrappedVerified {
        /// Recipient `key_id` that unwrapped the DEK.
        recipient_key_id: String,
        /// Enterprise ID bound to the recipient.
        enterprise_id: String,
        /// Key custody assurance level (`SimulatedSoftware` vs `HardwareHsmOrTpm`).
        assurance: KeyCustodyAssurance,
    },
    /// Matching recipient key in `TrustStore` has been explicitly revoked.
    RevokedRecipient {
        /// Revoked recipient `key_id`.
        recipient_key_id: String,
        /// Recorded revocation reason.
        reason: String,
        /// Revocation generation counter.
        generation: u64,
    },
    /// No active authorized recipient key in `TrustStore` / provider matches this capsule.
    MissingAuthorizedRecipient,
}

/// Offline SBOM validation state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SbomVerificationState {
    /// No SBOM attached in this capsule.
    Absent,
    /// Attached SBOM passed schema, size/depth, hash, and honest completeness verification.
    Verified(ValidatedSbom),
}

/// Offline SLSA/in-toto provenance verification state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProvenanceVerificationState {
    /// No provenance attestation attached in this capsule.
    Absent,
    /// Attached provenance DSSE envelope verified cleanly against vendor authority and artifacts.
    Verified(VerifiedProvenance),
}

/// Enclave-bound enterprise approval verification state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ApprovalVerificationState {
    /// One or more enclave-bound v2 enterprise approvals verified cleanly.
    VerifiedEnclaveBound {
        /// Verified v2 approval count.
        count: usize,
        /// Approver key IDs.
        approver_key_ids: Vec<String>,
    },
    /// Approval was not required for this check and no valid v2 enclave-bound approval applied.
    NotRequiredAndAbsent {
        /// Count of legacy unbound v1 approvals inspected (never accepted for deployment).
        legacy_v1_count: usize,
    },
}

/// Non-collapsed offline assurance summary separating metadata, vendor authenticity, sealing,
/// recipient authorization, SBOM, provenance, and enterprise approval outcomes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OfflineVerificationReport {
    /// Capsule format & confidentiality classification.
    pub capsule_format: CapsuleFormatState,
    /// Protocol version string (`"nsep/v0.1"` or `"nsep/v0.2"`).
    pub protocol_version: String,
    /// Canonical `"sha256:<hex>"` capsule manifest digest.
    pub capsule_digest: String,
    /// True only when `signatures/vendor.dsse.json` verified under an active `VendorRelease` key.
    pub vendor_authenticity_verified: bool,
    /// Authenticated vendor release key ID(s).
    pub vendor_signer_key_ids: Vec<String>,
    /// Sealing cipher & encrypted blob status.
    pub sealing: SealingVerificationState,
    /// Recipient authorization & unwrap verification state.
    pub recipient_access: RecipientAccessState,
    /// Supply-chain SBOM verification state.
    pub sbom: SbomVerificationState,
    /// Supply-chain provenance verification state.
    pub provenance: ProvenanceVerificationState,
    /// Enterprise deployment approval verification state.
    pub approvals: ApprovalVerificationState,
}

/// SBOM input option when packaging a `nsep/v0.2` capsule via [`pack_capsule_v2`].
#[derive(Debug, Clone)]
pub enum PackSbomMode {
    /// Omit `supply_chain/sbom.json`.
    None,
    /// Generate an honest [`SbomCompleteness::LocalFileInventory`] CycloneDX v1.6 file inventory.
    LocalFileInventory,
    /// Attach an externally supplied CycloneDX v1.5/v1.6 or SPDX v2.3 JSON document with an explicit
    /// completeness classification (validated strictly before signing/sealing).
    Provided {
        /// Raw UTF-8 JSON bytes of the SBOM document.
        bytes: Vec<u8>,
        /// Explicit completeness level (must match internal markers; local inventories cannot claim `VendorAttested`).
        completeness: SbomCompleteness,
    },
}

/// Optional vendor provenance configuration when packaging `nsep/v0.2` capsules.
#[derive(Clone)]
pub struct PackProvenanceConfig<'a> {
    /// Vendor signing key (`TrustDomain::Vendor` with role `VendorProvenance` or `VendorRelease`).
    pub signer: &'a dyn KeyCustodyProvider,
    /// SLSA `buildDefinition.buildType` URI.
    pub build_type: String,
    /// SLSA `runDetails.builder.id` URI.
    pub builder_id: String,
    /// Unique build `invocationId`.
    pub invocation_id: String,
    /// Optional resolved dependency descriptors committed inside `buildDefinition`.
    pub resolved_dependencies: Vec<SlsaResourceDescriptor>,
}

/// Input specification for packaging a Phase 2-B/2-C `nsep/v0.2` capsule.
#[derive(Clone)]
pub struct PackV2Request<'a> {
    /// Base package paths, release identity, and execution requirements.
    pub base: PackRequest,
    /// Encrypt payload artifacts using RFC 9180 HPKE + `StreamBE32<XChaCha20Poly1305>`.
    pub sealing_enabled: bool,
    /// Active `Enterprise` recipient records authorized to unwrap the capsule DEK (required when `sealing_enabled == true`).
    pub recipients: Vec<TrustedRecipientKeyRecord>,
    /// Supply-chain SBOM attachment mode.
    pub sbom: PackSbomMode,
    /// Optional DSSE-signed SLSA Provenance v1 / in-toto v1 attestation.
    pub provenance: Option<PackProvenanceConfig<'a>>,
}

/// Result of offline capsule verification.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedCapsule {
    /// Validated `CapsuleManifest` projection (unencrypted payloads for `v0.1`/`v0.2` plaintext;
    /// empty `payloads` for sealed `v0.2` capsules).
    pub manifest: CapsuleManifest,
    /// Validated `nsep/v0.2` manifest when `protocol_version == "nsep/v0.2"`.
    pub manifest_v2: Option<CapsuleManifestV2>,
    /// Sealing posture (`Plaintext` or `Sealed`).
    pub sealing_mode: SealingMode,
    /// Exact canonical CBOR bytes of `manifest.cbor`.
    pub manifest_bytes: Vec<u8>,
    /// Lowercase SHA-256 hex digest of `manifest.cbor`.
    pub manifest_sha256: String,
    /// `"sha256:<hex>"` digest of `manifest.cbor`.
    pub capsule_digest: String,
    /// Trusted vendor key record(s) that signed `signatures/vendor.dsse.json`.
    pub vendor_signers: Vec<TrustedKeyRecord>,
    /// Verified enclave-bound v2 enterprise approvals found under `approvals/`.
    pub verified_approvals: Vec<(EnterpriseApproval, Vec<TrustedKeyRecord>)>,
    /// Legacy unbound v1 enterprise approvals found under `approvals/` (retained inspectable and
    /// verifiable under original v1 signature rules; never authorizes deployment).
    pub legacy_unbound_approvals: Vec<(LegacyEnterpriseApprovalV1, Vec<TrustedKeyRecord>)>,
    /// Validated SBOM summary when attached.
    pub verified_sbom: Option<ValidatedSbom>,
    /// Validated SLSA/in-toto provenance summary when attached.
    pub verified_provenance: Option<VerifiedProvenance>,
    /// Non-collapsed offline assurance report covering authenticity, sealing, recipient access,
    /// SBOM, provenance, and enterprise authorization.
    pub verification_report: OfflineVerificationReport,
}

impl VerifiedCapsule {
    /// Returns `true` if this capsule uses Phase 2-B payload sealing (`nsep/v0.2` `Sealed`).
    pub fn is_sealed(&self) -> bool {
        self.sealing_mode == SealingMode::Sealed
    }

    /// Returns the authenticated protocol version (`"nsep/v0.1"` or `"nsep/v0.2"`).
    pub fn protocol_version(&self) -> &str {
        self.manifest.protocol_version.as_str()
    }

    /// Validates this verified capsule's internal manifest and digest consistency under explicit limits.
    pub fn validate_with_limits(&self, limits: &ResourceLimits) -> Result<()> {
        limits.validate()?;
        if crate::cbor::sha256_prefixed(&self.manifest_bytes) != self.capsule_digest {
            return Err(NsepError::IntegrityFailure(
                "verified manifest bytes do not match authenticated capsule_digest".to_string(),
            ));
        }
        match &self.manifest_v2 {
            Some(v2) => {
                v2.validate_with_limits(limits)?;
                if v2.sealing_mode != self.sealing_mode {
                    return Err(NsepError::SealingError(
                        "VerifiedCapsule sealing_mode disagrees with manifest_v2".to_string(),
                    ));
                }
                Ok(())
            }
            None => {
                if self.sealing_mode != SealingMode::Plaintext {
                    return Err(NsepError::SealingError(
                        "nsep/v0.1 VerifiedCapsule cannot use Sealed mode".to_string(),
                    ));
                }
                self.manifest.validate()
            }
        }
    }
}

/// Human-readable inspection summary of a capsule directory (for CLI `inspect`).
#[derive(Debug, Clone, Serialize)]
pub struct CapsuleInspection {
    /// Note clarifying canonical CBOR vs JSON display.
    pub encoding_note: String,
    /// Protocol version (`"nsep/v0.1"` or `"nsep/v0.2"`).
    pub protocol_version: String,
    /// Sealing posture (`plaintext` or `sealed`).
    pub sealing_mode: SealingMode,
    /// Number of sealed encrypted payload descriptors (`0` when unsealed).
    pub sealed_payload_count: usize,
    /// Recipient `key_id` list when sealed.
    pub recipient_key_ids: Vec<String>,
    /// `"sha256:<hex>"` digest of `manifest.cbor` on disk.
    pub manifest_digest: String,
    /// Decoded manifest contents (`payloads` empty for sealed capsules; see `manifest_v2`).
    pub manifest: CapsuleManifest,
    /// Full decoded `nsep/v0.2` manifest when present.
    pub manifest_v2: Option<CapsuleManifestV2>,
    /// Validated SBOM summary when present.
    pub sbom: Option<ValidatedSbom>,
    /// Provenance DSSE signer key ID hints when `signatures/provenance.dsse.json` is present.
    pub provenance_keyids: Vec<Option<String>>,
    /// `payloadType` declared in `signatures/vendor.dsse.json`.
    pub vendor_signature_payload_type: String,
    /// Key ID hints in `signatures/vendor.dsse.json`.
    pub vendor_signature_keyids: Vec<Option<String>>,
    /// Approval files discovered under `approvals/`.
    pub approval_files: Vec<String>,
}

/// Packages `request.source_dir` into a deterministic NSEP v0.1 Sealed Capsule directory and
/// signs `manifest.cbor` with `vendor_signer` (`Vendor` + `VendorRelease`) using [`ResourceLimits::default`].
pub fn pack_capsule(
    request: &PackRequest,
    vendor_signer: &dyn KeyCustodyProvider,
) -> Result<PackedCapsuleSummary> {
    pack_capsule_with_limits(request, vendor_signer, &ResourceLimits::default())
}

/// Packages `request.source_dir` into a deterministic Sealed Capsule using streaming I/O and the
/// specified [`ResourceLimits`].
pub fn pack_capsule_with_limits(
    request: &PackRequest,
    vendor_signer: &dyn KeyCustodyProvider,
    limits: &ResourceLimits,
) -> Result<PackedCapsuleSummary> {
    pack_capsule_internal(
        request,
        vendor_signer,
        limits,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
}

/// Packages `request.base.source_dir` into a Phase 2-B/2-C `nsep/v0.2` capsule (plaintext or
/// HPKE/`StreamBE32<XChaCha20Poly1305>` sealed, with optional SBOM and SLSA provenance) using
/// [`ResourceLimits::default`].
pub fn pack_capsule_v2(
    request: &PackV2Request<'_>,
    vendor_signer: &dyn KeyCustodyProvider,
) -> Result<PackedCapsuleSummary> {
    pack_capsule_v2_with_limits(request, vendor_signer, &ResourceLimits::default())
}

/// Packages an `nsep/v0.2` capsule with explicit [`ResourceLimits`].
pub fn pack_capsule_v2_with_limits(
    request: &PackV2Request<'_>,
    vendor_signer: &dyn KeyCustodyProvider,
    limits: &ResourceLimits,
) -> Result<PackedCapsuleSummary> {
    pack_capsule_v2_internal(request, vendor_signer, limits)
}

fn validate_pack_common_and_discover(
    request: &PackRequest,
    vendor_signer: &dyn KeyCustodyProvider,
    limits: &ResourceLimits,
) -> Result<(PathBuf, BTreeMap<String, PathBuf>)> {
    limits.validate()?;
    if vendor_signer.domain() != TrustDomain::Vendor
        || vendor_signer.role() != KeyRole::VendorRelease
    {
        return Err(NsepError::TrustViolation(format!(
            "pack requires a Vendor/VendorRelease key, got {:?}/{:?}",
            vendor_signer.domain(),
            vendor_signer.role()
        )));
    }
    if vendor_signer.entity_id() != request.vendor_id {
        return Err(NsepError::TrustViolation(format!(
            "vendor signer entity `{}` does not match manifest vendor_id `{}`",
            vendor_signer.entity_id(),
            request.vendor_id
        )));
    }
    validate_non_empty_identifier("application_id", &request.application_id)?;
    validate_non_empty_identifier("vendor_id", &request.vendor_id)?;
    if request.application_version.trim().is_empty()
        || request.application_version.chars().any(|c| c.is_control())
    {
        return Err(NsepError::InvalidManifest(
            "application_version must be non-empty without control characters".to_string(),
        ));
    }
    if request.release_sequence == 0 {
        return Err(NsepError::InvalidManifest(
            "release_sequence must be >= 1".to_string(),
        ));
    }
    request.execution_requirements.validate(None)?;

    let output_dir = validate_new_dir_output_path_syntax(&request.output_dir)?;
    match fs::symlink_metadata(&output_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "output_dir `{}` must not target an existing symlink or file",
                    output_dir.display()
                )));
            }
            return Err(NsepError::UnsafePath(format!(
                "output_dir `{}` already exists; refusing overwrite or non-atomic reuse",
                output_dir.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(NsepError::Io(e)),
    }

    ensure_dir_nofollow(&request.source_dir)?;
    let mut discovered: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut discovered_lower: BTreeSet<String> = BTreeSet::new();
    let mut initial_total_bytes = 0u64;
    collect_regular_files_no_symlinks(
        &request.source_dir,
        &request.source_dir,
        &mut discovered,
        &mut discovered_lower,
        limits,
        &mut initial_total_bytes,
    )?;
    if discovered.is_empty() {
        return Err(NsepError::InvalidManifest(
            "source_dir contains no regular files to package".to_string(),
        ));
    }
    let known_paths: BTreeSet<String> = discovered.keys().cloned().collect();
    request
        .execution_requirements
        .validate(Some(&known_paths))?;
    Ok((output_dir, discovered))
}

pub(crate) fn pack_capsule_internal(
    request: &PackRequest,
    vendor_signer: &dyn KeyCustodyProvider,
    limits: &ResourceLimits,
    #[cfg(test)] mut stats_out: Option<&mut Vec<(String, StreamStats)>>,
    #[cfg(test)] after_first_chunk: Option<AfterChunkHook<'_>>,
) -> Result<PackedCapsuleSummary> {
    let (output_dir, discovered) =
        validate_pack_common_and_discover(request, vendor_signer, limits)?;

    let out_parent = path_parent_or_dot(&output_dir);
    ensure_dir_tree_nofollow(out_parent, false)?;

    let stage_tmp = create_private_temp_dir_nofollow(out_parent, ".pack-tmp-")?;
    let stage_root = stage_tmp.path();
    let payload_dir = stage_root.join("payload");
    let payload_sha_dir = payload_dir.join("sha256");
    let sig_dir = stage_root.join("signatures");
    let approvals_dir = stage_root.join("approvals");
    ensure_private_dir_nofollow(&payload_dir)?;
    ensure_private_dir_nofollow(&payload_sha_dir)?;
    ensure_private_dir_nofollow(&sig_dir)?;
    ensure_private_dir_nofollow(&approvals_dir)?;

    let mut payloads = Vec::with_capacity(discovered.len());
    let mut streamed_total_bytes = 0u64;

    for (logical_path, src_path) in discovered {
        let (file_len, digest, stream_stats) = stream_package_payload_nofollow(
            &src_path,
            &payload_sha_dir,
            &logical_path,
            limits,
            streamed_total_bytes,
            #[cfg(test)]
            after_first_chunk,
        )?;
        streamed_total_bytes = checked_accumulate_payload_bytes(
            streamed_total_bytes,
            file_len,
            limits.max_capsule_total_bytes,
            &logical_path,
        )?;
        #[cfg(test)]
        if let Some(ref mut vec_out) = stats_out {
            vec_out.push((logical_path.clone(), stream_stats));
        }
        #[cfg(not(test))]
        let _ = stream_stats;

        let content_address = format!("sha256/{digest}");
        payloads.push(PayloadEntry {
            logical_path: logical_path.clone(),
            content_address,
            media_type: infer_media_type(&logical_path).to_string(),
            size: file_len,
            sha256: digest,
        });
    }

    let manifest = CapsuleManifest {
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        application_id: request.application_id.clone(),
        vendor_id: request.vendor_id.clone(),
        application_version: request.application_version.clone(),
        release_sequence: request.release_sequence,
        payloads,
        execution_requirements: request.execution_requirements.clone(),
    };
    let (manifest_bytes, capsule_digest) = manifest.canonical_bytes_and_digest()?;
    if manifest_bytes.len() > limits.max_manifest_cbor_bytes {
        return Err(NsepError::InvalidManifest(format!(
            "encoded manifest.cbor size {} bytes exceeds maximum allowed ({} bytes)",
            manifest_bytes.len(),
            limits.max_manifest_cbor_bytes
        )));
    }

    let envelope = sign_bytes_dsse(
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        &manifest_bytes,
        vendor_signer,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
    )?;
    let env_json = serde_json::to_vec_pretty(&envelope)?;
    if env_json.len() > limits.max_dsse_envelope_bytes {
        return Err(NsepError::Dsse(format!(
            "encoded vendor DSSE envelope size {} bytes exceeds maximum allowed ({} bytes)",
            env_json.len(),
            limits.max_dsse_envelope_bytes
        )));
    }

    write_atomic_noclobber_nofollow(&stage_root.join("manifest.cbor"), &manifest_bytes, true)?;
    write_atomic_noclobber_nofollow(&sig_dir.join("vendor.dsse.json"), &env_json, true)?;

    let mut self_store = TrustStore::new();
    self_store.add_key(TrustedKeyRecord {
        key_id: vendor_signer.key_id().to_string(),
        domain: vendor_signer.domain(),
        role: vendor_signer.role(),
        entity_id: vendor_signer.entity_id().to_string(),
        public_key_b64: STANDARD.encode(vendor_signer.public_key_bytes()),
        active: true,
    })?;
    let self_verified = verify_capsule_internal(
        stage_root,
        &self_store,
        None,
        false,
        limits,
        #[cfg(test)]
        None,
    )?;
    if self_verified.capsule_digest != capsule_digest {
        return Err(NsepError::IntegrityFailure(
            "staged capsule failed pre-publish self-verification".to_string(),
        ));
    }

    sync_dir_nofollow(&payload_sha_dir)?;
    sync_dir_nofollow(&payload_dir)?;
    sync_dir_nofollow(&sig_dir)?;
    sync_dir_nofollow(&approvals_dir)?;
    sync_dir_nofollow(stage_root)?;

    set_dir_public_readable_nofollow(&payload_sha_dir)?;
    set_dir_public_readable_nofollow(&payload_dir)?;
    set_dir_public_readable_nofollow(&sig_dir)?;
    set_dir_public_readable_nofollow(&approvals_dir)?;
    set_dir_public_readable_nofollow(stage_root)?;

    publish_dir_noclobber_nofollow(stage_root, &output_dir).map_err(|e| match e {
        NsepError::Io(ref io_e) if io_e.kind() == std::io::ErrorKind::AlreadyExists => {
            NsepError::UnsafePath(format!(
                "output_dir `{}` already exists; refusing overwrite",
                output_dir.display()
            ))
        }
        other => other,
    })?;
    let _ = stage_tmp.keep();
    sync_dir_nofollow(out_parent)?;

    Ok(PackedCapsuleSummary {
        capsule_dir: output_dir,
        capsule_digest,
        payload_count: manifest.payloads.len(),
        vendor_key_id: vendor_signer.key_id().to_string(),
    })
}

fn pack_capsule_v2_internal(
    request: &PackV2Request<'_>,
    vendor_signer: &dyn KeyCustodyProvider,
    limits: &ResourceLimits,
) -> Result<PackedCapsuleSummary> {
    let base = &request.base;
    let (output_dir, discovered) = validate_pack_common_and_discover(base, vendor_signer, limits)?;

    if request.sealing_enabled {
        if request.recipients.is_empty() {
            return Err(NsepError::SealingError(
                "sealing_enabled requires at least one authorized Enterprise recipient".to_string(),
            ));
        }
        if request.recipients.len() > limits.max_sealed_recipients {
            return Err(NsepError::SealingError(format!(
                "recipient count {} exceeds max_sealed_recipients ({})",
                request.recipients.len(),
                limits.max_sealed_recipients
            )));
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_pks = BTreeSet::new();
        for rcpt in &request.recipients {
            let pk = rcpt.validate()?;
            if rcpt.domain != TrustDomain::Enterprise {
                return Err(NsepError::TrustViolation(format!(
                    "recipient `{}` must belong to Enterprise domain",
                    rcpt.key_id
                )));
            }
            if !matches!(rcpt.status, RecipientKeyStatus::Active) {
                return Err(NsepError::TrustViolation(format!(
                    "cannot seal capsule for revoked recipient `{}`",
                    rcpt.key_id
                )));
            }
            if !seen_ids.insert(rcpt.key_id.as_str()) || !seen_pks.insert(pk) {
                return Err(NsepError::SealingError(format!(
                    "duplicate recipient key `{}` in PackV2Request",
                    rcpt.key_id
                )));
            }
        }
    } else if !request.recipients.is_empty() {
        return Err(NsepError::SealingError(
            "recipients supplied while sealing_enabled is false".to_string(),
        ));
    }

    if let Some(prov) = &request.provenance {
        if prov.signer.domain() != TrustDomain::Vendor
            || !matches!(
                prov.signer.role(),
                KeyRole::VendorProvenance | KeyRole::VendorRelease
            )
        {
            return Err(NsepError::TrustViolation(format!(
                "provenance signer must be Vendor/VendorProvenance or Vendor/VendorRelease, got {:?}/{:?}",
                prov.signer.domain(),
                prov.signer.role()
            )));
        }
        if prov.signer.entity_id() != base.vendor_id {
            return Err(NsepError::TrustViolation(format!(
                "provenance signer entity `{}` mismatches manifest vendor_id `{}`",
                prov.signer.entity_id(),
                base.vendor_id
            )));
        }
    }

    let out_parent = path_parent_or_dot(&output_dir);
    ensure_dir_tree_nofollow(out_parent, false)?;

    let stage_tmp = create_private_temp_dir_nofollow(out_parent, ".pack-tmp-")?;
    let stage_root = stage_tmp.path();
    let sig_dir = stage_root.join("signatures");
    let approvals_dir = stage_root.join("approvals");
    ensure_private_dir_nofollow(&sig_dir)?;
    ensure_private_dir_nofollow(&approvals_dir)?;

    let sbom_bundle: Option<(Vec<u8>, SbomReference)> = match &request.sbom {
        PackSbomMode::None => None,
        PackSbomMode::LocalFileInventory => {
            let mut items = Vec::with_capacity(discovered.len());
            for (logical_path, src_path) in &discovered {
                let mut f = crate::fs_safe::open_regular_file_path_nofollow(src_path)?;
                let (len, hex_digest, _) =
                    hash_opened_file_chunked(&mut f, limits.stream_chunk_size_bytes)?;
                items.push(LocalInventoryItem {
                    logical_path: logical_path.clone(),
                    size: len,
                    sha256: hex_digest,
                });
            }
            Some(generate_local_file_inventory_sbom(
                &base.vendor_id,
                &base.application_id,
                &base.application_version,
                &items,
            )?)
        }
        PackSbomMode::Provided {
            bytes,
            completeness,
        } => {
            let validated =
                validate_sbom_json_bytes_with_declared(bytes, None, Some(*completeness), limits)?;
            if validated.completeness != *completeness {
                return Err(NsepError::SupplyChainError(format!(
                    "provided SBOM completeness `{:?}` disagrees with validated `{:?}`",
                    completeness, validated.completeness
                )));
            }
            let reference = SbomReference {
                format: validated.format,
                spec_version: validated.spec_version,
                completeness: validated.completeness,
                sbom_sha256: validated.sbom_sha256,
                sbom_size: bytes.len() as u64,
            };
            reference.validate(limits)?;
            Some((bytes.clone(), reference))
        }
    };

    let supply_chain_meta = if sbom_bundle.is_some() || request.provenance.is_some() {
        Some(SupplyChainMetadata {
            sbom: sbom_bundle.as_ref().map(|(_, r)| r.clone()),
            provenance_attached: request.provenance.is_some(),
        })
    } else {
        None
    };

    let mut artifact_digests: BTreeMap<String, String> = BTreeMap::new();
    let mut dirs_to_sync_and_chmod = vec![sig_dir.clone(), approvals_dir.clone()];

    if let Some((sbom_bytes, _)) = &sbom_bundle {
        let sc_dir = stage_root.join("supply_chain");
        ensure_private_dir_nofollow(&sc_dir)?;
        write_atomic_noclobber_nofollow(&sc_dir.join("sbom.json"), sbom_bytes, true)?;
        dirs_to_sync_and_chmod.push(sc_dir);
    }

    let (sealing_mode, payloads, sealed_payloads, sealing_header, payload_count) = if request
        .sealing_enabled
    {
        let sealed_dir = stage_root.join("sealed");
        let sealed_sha_dir = sealed_dir.join("sha256");
        ensure_private_dir_nofollow(&sealed_dir)?;
        ensure_private_dir_nofollow(&sealed_sha_dir)?;

        let dek = generate_capsule_dek()?;
        let hkdf_salt = generate_random_bytes::<32>()?;
        let sc_binding = sbom_bundle.as_ref().map(|(_, r)| SealSupplyChainBinding {
            sbom_format: r.format.as_str().to_string(),
            sbom_spec_version: r.spec_version.clone(),
            sbom_completeness: r.completeness.as_str().to_string(),
            sbom_sha256: r.sbom_sha256.clone(),
        });
        let seal_ctx = SealContext {
            protocol_version: NSEP_PROTOCOL_VERSION_V0_2.to_string(),
            vendor_id: base.vendor_id.clone(),
            application_id: base.application_id.clone(),
            application_version: base.application_version.clone(),
            release_sequence: base.release_sequence,
            execution_requirements: base.execution_requirements.clone(),
            cipher_suite: SEALING_CIPHER_SUITE_HPKE_XCHACHA20.to_string(),
            hkdf_salt_b64: STANDARD.encode(*hkdf_salt),
            supply_chain_binding: sc_binding,
        };
        let (seal_ctx_cbor, seal_ctx_sha256) = seal_ctx.canonical_cbor_and_sha256()?;

        let mut sealed_descs = Vec::with_capacity(discovered.len());
        let mut digest_entries = Vec::with_capacity(discovered.len());
        let mut pt_total = 0u64;
        for (logical_path, src_path) in &discovered {
            let media_type = infer_media_type(logical_path);
            let executable = Some(logical_path) == base.execution_requirements.entrypoint.as_ref()
                || media_type == "application/x-sh";
            let (desc, pt_entry) = stream_encrypt_payload_to_sealed(
                src_path,
                &sealed_sha_dir,
                logical_path,
                executable,
                &dek,
                &hkdf_salt,
                &seal_ctx_sha256,
                limits,
                pt_total,
            )?;
            pt_total = checked_accumulate_payload_bytes(
                pt_total,
                pt_entry.plaintext_size,
                limits.max_capsule_total_bytes,
                logical_path,
            )?;
            artifact_digests.insert(
                format!("sealed/{}", desc.content_address),
                desc.ciphertext_sha256.clone(),
            );
            sealed_descs.push(desc);
            digest_entries.push(pt_entry);
        }

        let (table_nonce_b64, enc_table_b64) = encrypt_plaintext_digest_table(
            &digest_entries,
            &dek,
            &hkdf_salt,
            &seal_ctx_sha256,
            limits,
        )?;
        let mut wrapped_recipients = Vec::with_capacity(request.recipients.len());
        for rcpt in &request.recipients {
            wrapped_recipients.push(wrap_dek_for_recipient(
                rcpt,
                &dek,
                &seal_ctx_cbor,
                &seal_ctx_sha256,
            )?);
        }
        drop(dek);

        let header = SealingHeader {
            cipher_suite: SEALING_CIPHER_SUITE_HPKE_XCHACHA20.to_string(),
            seal_context_sha256: seal_ctx_sha256,
            hkdf_salt_b64: STANDARD.encode(*hkdf_salt),
            digest_table_nonce_b64: table_nonce_b64,
            encrypted_plaintext_digests_b64: enc_table_b64,
            recipients: wrapped_recipients,
        };
        dirs_to_sync_and_chmod.push(sealed_sha_dir);
        dirs_to_sync_and_chmod.push(sealed_dir);
        let cnt = sealed_descs.len();
        (
            SealingMode::Sealed,
            Vec::new(),
            sealed_descs,
            Some(header),
            cnt,
        )
    } else {
        let payload_dir = stage_root.join("payload");
        let payload_sha_dir = payload_dir.join("sha256");
        ensure_private_dir_nofollow(&payload_dir)?;
        ensure_private_dir_nofollow(&payload_sha_dir)?;

        let mut pt_payloads = Vec::with_capacity(discovered.len());
        let mut streamed_total_bytes = 0u64;
        for (logical_path, src_path) in &discovered {
            let (file_len, digest, _) = stream_package_payload_nofollow(
                src_path,
                &payload_sha_dir,
                logical_path,
                limits,
                streamed_total_bytes,
                #[cfg(test)]
                None,
            )?;
            streamed_total_bytes = checked_accumulate_payload_bytes(
                streamed_total_bytes,
                file_len,
                limits.max_capsule_total_bytes,
                logical_path,
            )?;
            let content_address = format!("sha256/{digest}");
            artifact_digests.insert(format!("payload/{content_address}"), digest.clone());
            pt_payloads.push(PayloadEntry {
                logical_path: logical_path.clone(),
                content_address,
                media_type: infer_media_type(logical_path).to_string(),
                size: file_len,
                sha256: digest,
            });
        }
        dirs_to_sync_and_chmod.push(payload_sha_dir);
        dirs_to_sync_and_chmod.push(payload_dir);
        let cnt = pt_payloads.len();
        (SealingMode::Plaintext, pt_payloads, Vec::new(), None, cnt)
    };

    let manifest = CapsuleManifestV2 {
        protocol_version: NSEP_PROTOCOL_VERSION_V0_2.to_string(),
        application_id: base.application_id.clone(),
        vendor_id: base.vendor_id.clone(),
        application_version: base.application_version.clone(),
        release_sequence: base.release_sequence,
        sealing_mode,
        payloads,
        sealed_payloads,
        sealing: sealing_header,
        supply_chain: supply_chain_meta,
        execution_requirements: base.execution_requirements.clone(),
    };
    manifest.validate_with_limits(limits)?;
    let (manifest_bytes, capsule_digest) = manifest.canonical_bytes_and_digest()?;
    if manifest_bytes.len() > limits.max_manifest_cbor_bytes {
        return Err(NsepError::InvalidManifest(format!(
            "encoded manifest.cbor size {} bytes exceeds maximum allowed ({} bytes)",
            manifest_bytes.len(),
            limits.max_manifest_cbor_bytes
        )));
    }
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    let vendor_env = sign_bytes_dsse(
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        &manifest_bytes,
        vendor_signer,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
    )?;
    let env_json = serde_json::to_vec_pretty(&vendor_env)?;
    if env_json.len() > limits.max_dsse_envelope_bytes {
        return Err(NsepError::Dsse(format!(
            "encoded vendor DSSE envelope size {} exceeds maximum allowed ({})",
            env_json.len(),
            limits.max_dsse_envelope_bytes
        )));
    }
    write_atomic_noclobber_nofollow(&stage_root.join("manifest.cbor"), &manifest_bytes, true)?;
    write_atomic_noclobber_nofollow(&sig_dir.join("vendor.dsse.json"), &env_json, true)?;

    let mut self_store = TrustStore::new();
    self_store.add_key(TrustedKeyRecord {
        key_id: vendor_signer.key_id().to_string(),
        domain: vendor_signer.domain(),
        role: vendor_signer.role(),
        entity_id: vendor_signer.entity_id().to_string(),
        public_key_b64: STANDARD.encode(vendor_signer.public_key_bytes()),
        active: true,
    })?;
    for rcpt in &request.recipients {
        self_store.add_recipient(rcpt.clone())?;
    }

    let mut allow_release_for_prov = false;
    if let Some(prov_cfg) = &request.provenance {
        if prov_cfg.signer.role() == KeyRole::VendorRelease {
            allow_release_for_prov = true;
        }
        if prov_cfg.signer.key_id() != vendor_signer.key_id() {
            self_store.add_key(TrustedKeyRecord {
                key_id: prov_cfg.signer.key_id().to_string(),
                domain: prov_cfg.signer.domain(),
                role: prov_cfg.signer.role(),
                entity_id: prov_cfg.signer.entity_id().to_string(),
                public_key_b64: STANDARD.encode(prov_cfg.signer.public_key_bytes()),
                active: true,
            })?;
        }
        let mut subjects = vec![InTotoSubject {
            name: "manifest.cbor".to_string(),
            digest: [("sha256".to_string(), manifest_sha256.clone())].into(),
        }];
        if let Some((_, ref r)) = sbom_bundle {
            subjects.push(InTotoSubject {
                name: "supply_chain/sbom.json".to_string(),
                digest: [("sha256".to_string(), r.sbom_sha256.clone())].into(),
            });
        }
        for (name, sha) in &artifact_digests {
            subjects.push(InTotoSubject {
                name: name.clone(),
                digest: [("sha256".to_string(), sha.clone())].into(),
            });
        }
        let stmt = InTotoStatementV1 {
            statement_type: IN_TOTO_STATEMENT_TYPE_V1.to_string(),
            subject: subjects,
            predicate_type: SLSA_PROVENANCE_PREDICATE_V1.to_string(),
            predicate: SlsaProvenancePredicateV1 {
                build_definition: SlsaBuildDefinition {
                    build_type: prov_cfg.build_type.clone(),
                    external_parameters: SlsaBuildExternalParameters {
                        vendor_id: base.vendor_id.clone(),
                        application_id: base.application_id.clone(),
                        application_version: base.application_version.clone(),
                        release_sequence: base.release_sequence,
                        sealing_mode: if request.sealing_enabled {
                            "sealed".to_string()
                        } else {
                            "plaintext".to_string()
                        },
                        sbom_sha256: sbom_bundle.as_ref().map(|(_, r)| r.sbom_sha256.clone()),
                        sbom_completeness: sbom_bundle
                            .as_ref()
                            .map(|(_, r)| r.completeness.as_str().to_string()),
                    },
                    internal_parameters: BTreeMap::new(),
                    resolved_dependencies: prov_cfg.resolved_dependencies.clone(),
                },
                run_details: SlsaRunDetails {
                    builder: SlsaBuilder {
                        id: prov_cfg.builder_id.clone(),
                        version: BTreeMap::new(),
                    },
                    metadata: SlsaBuildMetadata {
                        invocation_id: prov_cfg.invocation_id.clone(),
                        started_on: None,
                        finished_on: None,
                    },
                    byproducts: Vec::new(),
                    oort_assurance: Some(OortProvenanceHonesty {
                        reproducibility_verified: false,
                        offline_generated: true,
                    }),
                },
            },
        };
        let prov_env = sign_provenance_dsse(&stmt, prov_cfg.signer)?;
        let prov_json = serde_json::to_vec_pretty(&prov_env)?;
        if prov_json.len() > limits.max_dsse_envelope_bytes {
            return Err(NsepError::SupplyChainError(
                "encoded provenance DSSE envelope exceeds maximum DSSE limit".to_string(),
            ));
        }
        write_atomic_noclobber_nofollow(&sig_dir.join("provenance.dsse.json"), &prov_json, true)?;
    }

    let policy = OfflineVerificationPolicy {
        require_approval: false,
        require_sealed: request.sealing_enabled,
        require_sbom: sbom_bundle.is_some(),
        require_vendor_attested_sbom: false,
        require_provenance: request.provenance.is_some(),
        allow_vendor_release_key_for_provenance: allow_release_for_prov,
        require_recipient_unwrap: false,
    };
    let self_verified = verify_capsule_with_policy_internal(
        stage_root,
        &self_store,
        None,
        None,
        &policy,
        limits,
        #[cfg(test)]
        None,
    )?;
    if self_verified.capsule_digest != capsule_digest {
        return Err(NsepError::IntegrityFailure(
            "staged nsep/v0.2 capsule failed pre-publish self-verification".to_string(),
        ));
    }

    for dir in &dirs_to_sync_and_chmod {
        sync_dir_nofollow(dir)?;
    }
    sync_dir_nofollow(stage_root)?;
    for dir in &dirs_to_sync_and_chmod {
        set_dir_public_readable_nofollow(dir)?;
    }
    set_dir_public_readable_nofollow(stage_root)?;

    publish_dir_noclobber_nofollow(stage_root, &output_dir).map_err(|e| match e {
        NsepError::Io(ref io_e) if io_e.kind() == std::io::ErrorKind::AlreadyExists => {
            NsepError::UnsafePath(format!(
                "output_dir `{}` already exists; refusing overwrite",
                output_dir.display()
            ))
        }
        other => other,
    })?;
    let _ = stage_tmp.keep();
    sync_dir_nofollow(out_parent)?;

    Ok(PackedCapsuleSummary {
        capsule_dir: output_dir,
        capsule_digest,
        payload_count,
        vendor_key_id: vendor_signer.key_id().to_string(),
    })
}

/// Unwraps the DEK for an already-verified sealed capsule using `trust_store` (verifying `Active`
/// status) and `recipient_provider`, decrypts the authenticated [`PlaintextDigestEntry`] table in
/// memory, and validates 1:1 framing consistency against `sealed_payloads`.
pub fn unwrap_capsule_dek_in_memory(
    verified: &VerifiedCapsule,
    trust_store: &TrustStore,
    recipient_provider: &dyn RecipientKeyProvider,
    limits: &ResourceLimits,
) -> Result<(zeroize::Zeroizing<[u8; 32]>, Vec<PlaintextDigestEntry>)> {
    trust_store.validate()?;
    limits.validate()?;
    let v2 = verified.manifest_v2.as_ref().ok_or_else(|| {
        NsepError::SealingError("cannot unwrap DEK of an unsealed nsep/v0.1 capsule".to_string())
    })?;
    if v2.sealing_mode != SealingMode::Sealed {
        return Err(NsepError::SealingError(
            "cannot unwrap DEK of an unsealed plaintext capsule".to_string(),
        ));
    }
    let header = v2.sealing.as_ref().ok_or_else(|| {
        NsepError::SealingError("sealed manifest missing SealingHeader".to_string())
    })?;
    let seal_ctx = v2.seal_context()?.ok_or_else(|| {
        NsepError::SealingError("sealed manifest missing SealContext".to_string())
    })?;
    let (seal_ctx_cbor, seal_ctx_sha256) = seal_ctx.canonical_cbor_and_sha256()?;
    if header.seal_context_sha256 != seal_ctx_sha256 {
        return Err(NsepError::SealingError(
            "SealingHeader seal_context_sha256 disagrees with SealContext".to_string(),
        ));
    }

    if recipient_provider.domain() != TrustDomain::Enterprise {
        return Err(NsepError::TrustViolation(format!(
            "recipient provider `{}` belongs to non-Enterprise domain {:?}",
            recipient_provider.key_id(),
            recipient_provider.domain()
        )));
    }
    let trust_rec = trust_store
        .lookup_recipient(recipient_provider.entity_id(), recipient_provider.key_id())?
        .ok_or_else(|| {
            NsepError::TrustViolation(format!(
                "recipient key `{}` for enterprise `{}` is not registered in TrustStore",
                recipient_provider.key_id(),
                recipient_provider.entity_id()
            ))
        })?;
    match &trust_rec.status {
        RecipientKeyStatus::Active => {}
        RecipientKeyStatus::Revoked { reason, generation } => {
            return Err(NsepError::TrustViolation(format!(
                "recipient key `{}` is revoked (generation {generation}): {reason}",
                trust_rec.key_id
            )));
        }
    }
    if trust_rec.decoded_public_key_bytes()? != recipient_provider.public_key_bytes() {
        return Err(NsepError::TrustViolation(format!(
            "recipient provider `{}` public key does not match TrustStore record",
            recipient_provider.key_id()
        )));
    }

    let provider_pk_sha = recipient_provider.public_key_sha256();
    let wrapped = header
        .recipients
        .iter()
        .find(|w| {
            w.recipient_key_id == recipient_provider.key_id()
                && w.enterprise_id == recipient_provider.entity_id()
                && w.recipient_public_key_sha256 == provider_pk_sha
        })
        .ok_or_else(|| {
            NsepError::SealingError(format!(
                "capsule does not wrap DEK for authorized recipient `{}` (enterprise `{}`)",
                recipient_provider.key_id(),
                recipient_provider.entity_id()
            ))
        })?;

    let dek = recipient_provider.unwrap_dek(wrapped, &seal_ctx_cbor, &seal_ctx_sha256)?;
    let hkdf_salt = seal_ctx.validate_and_salt()?;
    let digest_entries = decrypt_plaintext_digest_table(header, &dek, &hkdf_salt, limits)?;

    if digest_entries.len() != v2.sealed_payloads.len() {
        return Err(NsepError::SealingError(format!(
            "decrypted digest table count {} mismatches sealed_payloads count {}",
            digest_entries.len(),
            v2.sealed_payloads.len()
        )));
    }
    let mut entry_map: BTreeMap<&str, &PlaintextDigestEntry> = BTreeMap::new();
    for entry in &digest_entries {
        entry_map.insert(entry.logical_path.as_str(), entry);
    }
    for desc in &v2.sealed_payloads {
        let pt_entry = entry_map.get(desc.logical_path.as_str()).ok_or_else(|| {
            NsepError::SealingError(format!(
                "decrypted digest table missing entry for `{}`",
                desc.logical_path
            ))
        })?;
        let (exp_chunks, exp_ct) =
            expected_ciphertext_size(pt_entry.plaintext_size, desc.chunk_plaintext_size)?;
        if exp_chunks != desc.chunk_count || exp_ct != desc.ciphertext_size {
            return Err(NsepError::SealingError(format!(
                "sealed payload `{}` framing ({}, {}) contradicts plaintext length {}",
                desc.logical_path, desc.chunk_count, desc.ciphertext_size, pt_entry.plaintext_size
            )));
        }
    }

    Ok((dek, digest_entries))
}

pub(crate) fn unwrap_owned_unsealed_capsule(
    verified: &VerifiedCapsule,
    trust_store: &TrustStore,
    recipient_provider: &dyn RecipientKeyProvider,
    limits: &ResourceLimits,
) -> Result<crate::sealing::OwnedUnsealedCapsule> {
    let (dek, entries) =
        unwrap_capsule_dek_in_memory(verified, trust_store, recipient_provider, limits)?;
    let v2 = verified
        .manifest_v2
        .as_ref()
        .ok_or_else(|| NsepError::SealingError("missing v0.2 manifest after unwrap".to_string()))?;
    let header = v2
        .sealing
        .as_ref()
        .ok_or_else(|| NsepError::SealingError("missing SealingHeader after unwrap".to_string()))?;
    let seal_ctx = v2
        .seal_context()?
        .ok_or_else(|| NsepError::SealingError("missing SealContext after unwrap".to_string()))?;
    let hkdf_salt = seal_ctx.validate_and_salt()?;
    let mut digests = BTreeMap::new();
    for entry in entries {
        digests.insert(entry.logical_path.clone(), entry);
    }
    Ok(crate::sealing::OwnedUnsealedCapsule {
        dek,
        hkdf_salt,
        seal_context_sha256: header.seal_context_sha256.clone(),
        digests,
    })
}

/// Verifies a capsule with an explicit [`OfflineVerificationPolicy`] and optional
/// [`RecipientKeyProvider`], returning a [`VerifiedCapsule`] containing the full non-collapsed
/// [`OfflineVerificationReport`].
pub fn verify_capsule_with_policy(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    target_identity: Option<&EnclaveInstanceIdentity>,
    recipient_provider: Option<&dyn RecipientKeyProvider>,
    policy: &OfflineVerificationPolicy,
    limits: &ResourceLimits,
) -> Result<VerifiedCapsule> {
    limits.validate()?;
    if let Some(id) = target_identity {
        id.validate()?;
    }
    let _lock = acquire_capsule_lock(capsule_dir, false)?;
    verify_capsule_with_policy_internal(
        capsule_dir,
        trust_store,
        target_identity,
        recipient_provider,
        policy,
        limits,
        #[cfg(test)]
        None,
    )
}

/// Variant of [`verify_capsule_for_local_enclave_at_trust_store_path`] enforcing explicit
/// Phase 2-B/2-C [`OfflineVerificationPolicy`] and optional [`RecipientKeyProvider`].
pub fn verify_capsule_for_local_enclave_with_policy_at_trust_store_path(
    capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    recipient_provider: Option<&dyn RecipientKeyProvider>,
    policy: &OfflineVerificationPolicy,
    limits: &ResourceLimits,
) -> Result<VerifiedCapsule> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    ensure_regular_dir_no_symlink(capsule_dir)?;
    let lock =
        LocalSoftwareEnclaveIdentityProvider::acquire_enclave_lock_for_identity_load(enclave_dir)?;
    let identity_provider =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store_locked(
            &lock.proof(),
            enclave_dir,
            locked_ts.store(),
        )?;
    let target_identity = identity_provider.instance_identity()?;
    if detect_enclave_root_for_capsule(capsule_dir).as_deref() == Some(enclave_dir) {
        verify_capsule_with_policy_internal(
            capsule_dir,
            locked_ts.store(),
            Some(&target_identity),
            recipient_provider,
            policy,
            limits,
            #[cfg(test)]
            None,
        )
    } else {
        drop(lock);
        verify_capsule_with_policy(
            capsule_dir,
            locked_ts.store(),
            Some(&target_identity),
            recipient_provider,
            policy,
            limits,
        )
    }
}

pub(crate) fn verify_capsule_with_policy_under_enclave_lock(
    _lock: &EnclaveLockProof<'_>,
    capsule_dir: &Path,
    trust_store: &TrustStore,
    target_identity: Option<&EnclaveInstanceIdentity>,
    recipient_provider: Option<&dyn RecipientKeyProvider>,
    policy: &OfflineVerificationPolicy,
    limits: &ResourceLimits,
) -> Result<VerifiedCapsule> {
    verify_capsule_with_policy_internal(
        capsule_dir,
        trust_store,
        target_identity,
        recipient_provider,
        policy,
        limits,
        #[cfg(test)]
        None,
    )
}

/// Verifies a Sealed Capsule directory completely offline against `trust_store` using
/// [`ResourceLimits::default`].
///
/// When `require_approval` is `true`, requires at least one valid v2 enclave-bound
/// [`EnterpriseApproval`] (schema-level verification only; for local execution authorization,
/// prefer [`verify_capsule_for_enclave`] or [`verify_capsule_against_identity_with_limits`]).
pub fn verify_capsule(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    require_approval: bool,
) -> Result<VerifiedCapsule> {
    verify_capsule_with_limits(
        capsule_dir,
        trust_store,
        require_approval,
        &ResourceLimits::default(),
    )
}

enum CapsuleLockHandle {
    Enclave { _guard: EnclaveLockGuard },
    External { _guard: Option<CapsuleLockGuard> },
}

fn acquire_capsule_lock(capsule_dir: &Path, write_intended: bool) -> Result<CapsuleLockHandle> {
    ensure_regular_dir_no_symlink(capsule_dir)?;
    ensure_dir_nofollow(capsule_dir)?;
    let wait = default_lock_wait();
    if let Some(enclave_dir) = detect_enclave_root_for_capsule(capsule_dir) {
        let mode = if write_intended {
            LockMode::Exclusive
        } else {
            LockMode::Shared
        };
        acquire_enclave_lock(&enclave_dir, mode, wait)
            .map(|guard| CapsuleLockHandle::Enclave { _guard: guard })
    } else if write_intended {
        acquire_external_capsule_write_lock(capsule_dir, wait).map(|guard| {
            CapsuleLockHandle::External {
                _guard: Some(guard),
            }
        })
    } else {
        acquire_external_capsule_read_lock(capsule_dir, wait)
            .map(|guard| CapsuleLockHandle::External { _guard: guard })
    }
}

/// Verifies a Sealed Capsule directory offline using bounded metadata reads, streaming SHA-256
/// payload verification, advisory read locking, and the supplied [`ResourceLimits`].
pub fn verify_capsule_with_limits(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    require_approval: bool,
    limits: &ResourceLimits,
) -> Result<VerifiedCapsule> {
    limits.validate()?;
    let _lock = acquire_capsule_lock(capsule_dir, false)?;
    verify_capsule_internal(
        capsule_dir,
        trust_store,
        None,
        require_approval,
        limits,
        #[cfg(test)]
        None,
    )
}

/// Verifies a Sealed Capsule offline against `trust_store` **and** cryptographically enforces that
/// an enterprise approval is bound to the live local [`EnclaveIdentityProvider`] instance.
pub fn verify_capsule_for_enclave(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    require_approval: bool,
) -> Result<VerifiedCapsule> {
    verify_capsule_for_enclave_with_limits(
        capsule_dir,
        trust_store,
        identity_provider,
        None,
        require_approval,
        &ResourceLimits::default(),
    )
}

/// Bounded-limits variant of [`verify_capsule_for_enclave`] optionally verifying persisted disk
/// state under `expected_enclave_dir`.
pub fn verify_capsule_for_enclave_with_limits(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    identity_provider: &dyn EnclaveIdentityProvider,
    expected_enclave_dir: Option<&Path>,
    require_approval: bool,
    limits: &ResourceLimits,
) -> Result<VerifiedCapsule> {
    limits.validate()?;
    if identity_provider.is_simulated() {
        if let Some(dir) = expected_enclave_dir {
            let lock =
                LocalSoftwareEnclaveIdentityProvider::acquire_enclave_lock_for_identity_load(dir)?;
            let target_identity = validate_enclave_identity_and_challenge_with_trust_store_locked(
                Some(lock.proof()),
                identity_provider,
                Some(dir),
                Some(trust_store),
                None,
            )?;
            if detect_enclave_root_for_capsule(capsule_dir).as_deref() == Some(dir) {
                return verify_capsule_internal(
                    capsule_dir,
                    trust_store,
                    Some(&target_identity),
                    require_approval,
                    limits,
                    #[cfg(test)]
                    None,
                );
            }
            drop(lock);
            return verify_capsule_against_identity_with_limits(
                capsule_dir,
                trust_store,
                &target_identity,
                require_approval,
                limits,
            );
        }
    }
    let target_identity =
        validate_enclave_identity_and_challenge(identity_provider, expected_enclave_dir, None)?;
    verify_capsule_against_identity_with_limits(
        capsule_dir,
        trust_store,
        &target_identity,
        require_approval,
        limits,
    )
}

/// Verifies a Sealed Capsule offline against `trust_store` and the persisted software enclave
/// identity stored in `enclave_dir` under a single coordinated advisory lock.
pub fn verify_capsule_for_local_enclave(
    capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    require_approval: bool,
) -> Result<VerifiedCapsule> {
    let limits = ResourceLimits::default();
    ensure_regular_dir_no_symlink(capsule_dir)?;
    let lock =
        LocalSoftwareEnclaveIdentityProvider::acquire_enclave_lock_for_identity_load(enclave_dir)?;
    let identity_provider =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store_locked(
            &lock.proof(),
            enclave_dir,
            trust_store,
        )?;
    let target_identity = identity_provider.instance_identity()?;
    if detect_enclave_root_for_capsule(capsule_dir).as_deref() == Some(enclave_dir) {
        verify_capsule_internal(
            capsule_dir,
            trust_store,
            Some(&target_identity),
            require_approval,
            &limits,
            #[cfg(test)]
            None,
        )
    } else {
        drop(lock);
        verify_capsule_against_identity_with_limits(
            capsule_dir,
            trust_store,
            &target_identity,
            require_approval,
            &limits,
        )
    }
}

/// Verifies a Sealed Capsule offline while continuously holding Level-0 shared lock on
/// `trust_store_path` across identity load and capsule verification.
pub fn verify_capsule_for_local_enclave_at_trust_store_path(
    capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    require_approval: bool,
) -> Result<VerifiedCapsule> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    verify_capsule_for_local_enclave(
        capsule_dir,
        enclave_dir,
        locked_ts.store(),
        require_approval,
    )
}

/// Verifies a Sealed Capsule offline against `trust_store` and a validated target
/// [`EnclaveInstanceIdentity`].
pub fn verify_capsule_against_identity_with_limits(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    target_identity: &EnclaveInstanceIdentity,
    require_approval: bool,
    limits: &ResourceLimits,
) -> Result<VerifiedCapsule> {
    limits.validate()?;
    target_identity.validate()?;
    let _lock = acquire_capsule_lock(capsule_dir, false)?;
    verify_capsule_internal(
        capsule_dir,
        trust_store,
        Some(target_identity),
        require_approval,
        limits,
        #[cfg(test)]
        None,
    )
}

pub(crate) fn verify_capsule_with_enclave_lock(
    _lock: &EnclaveLockProof<'_>,
    capsule_dir: &Path,
    trust_store: &TrustStore,
    target_identity: Option<&EnclaveInstanceIdentity>,
    require_approval: bool,
    limits: &ResourceLimits,
) -> Result<VerifiedCapsule> {
    verify_capsule_internal(
        capsule_dir,
        trust_store,
        target_identity,
        require_approval,
        limits,
        #[cfg(test)]
        None,
    )
}

struct ValidatedCapsuleLayout {
    manifest_path: PathBuf,
    sig_path: PathBuf,
    provenance_sig_path: Option<PathBuf>,
    sbom_path: Option<PathBuf>,
    payload_dir: Option<PathBuf>,
    payload_sha_dir: Option<PathBuf>,
    sealed_dir: Option<PathBuf>,
    sealed_sha_dir: Option<PathBuf>,
    approval_paths: Vec<PathBuf>,
}

fn validate_capsule_layout(
    capsule_dir: &Path,
    limits: &ResourceLimits,
) -> Result<ValidatedCapsuleLayout> {
    ensure_regular_dir_no_symlink(capsule_dir)?;
    ensure_dir_nofollow(capsule_dir)?;

    let mut seen_manifest = false;
    let mut seen_payload = false;
    let mut seen_sealed = false;
    let mut seen_supply_chain = false;
    let mut seen_signatures = false;
    let mut seen_approvals = false;

    for entry in fs::read_dir(capsule_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let name = entry.file_name().into_string().map_err(|os| {
            NsepError::UnsafePath(format!(
                "non-UTF-8 entry `{}` at capsule root `{}`",
                os.to_string_lossy(),
                capsule_dir.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(NsepError::UnsafePath(format!(
                "refusing symlink `{}` at capsule root",
                path.display()
            )));
        }
        match name.as_str() {
            "manifest.cbor" => {
                if !meta.is_file() {
                    return Err(NsepError::UnsafePath(format!(
                        "`{}` must be a regular file",
                        path.display()
                    )));
                }
                seen_manifest = true;
            }
            "payload" => {
                if !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "`{}` must be a regular directory",
                        path.display()
                    )));
                }
                seen_payload = true;
            }
            "sealed" => {
                if !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "`{}` must be a regular directory",
                        path.display()
                    )));
                }
                seen_sealed = true;
            }
            "supply_chain" => {
                if !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "`{}` must be a regular directory",
                        path.display()
                    )));
                }
                seen_supply_chain = true;
            }
            "signatures" => {
                if !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "`{}` must be a regular directory",
                        path.display()
                    )));
                }
                seen_signatures = true;
            }
            "approvals" => {
                if !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "`{}` must be a regular directory",
                        path.display()
                    )));
                }
                seen_approvals = true;
            }
            other => {
                if !meta.is_file() && !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "unexpected non-regular object `{}` at capsule root",
                        path.display()
                    )));
                }
                return Err(NsepError::IntegrityFailure(format!(
                    "unexpected root entry `{other}` in sealed capsule `{}`",
                    capsule_dir.display()
                )));
            }
        }
    }

    if !seen_manifest || !seen_signatures || !seen_approvals || (!seen_payload && !seen_sealed) {
        let mut missing = Vec::new();
        if !seen_manifest {
            missing.push("manifest.cbor");
        }
        if !seen_payload && !seen_sealed {
            missing.push("payload/ or sealed/");
        }
        if !seen_signatures {
            missing.push("signatures/");
        }
        if !seen_approvals {
            missing.push("approvals/");
        }
        return Err(NsepError::IntegrityFailure(format!(
            "capsule `{}` is missing required layout entry(s): {}",
            capsule_dir.display(),
            missing.join(", ")
        )));
    }
    if seen_payload && seen_sealed {
        return Err(NsepError::IntegrityFailure(format!(
            "capsule `{}` illegally mixes `payload/` and `sealed/` directories",
            capsule_dir.display()
        )));
    }

    let manifest_path = capsule_dir.join("manifest.cbor");
    let signatures_dir = capsule_dir.join("signatures");
    let sig_path = signatures_dir.join("vendor.dsse.json");
    let approvals_dir = capsule_dir.join("approvals");

    ensure_dir_nofollow(&signatures_dir)?;
    ensure_dir_nofollow(&approvals_dir)?;

    let mut seen_vendor_sig = false;
    let mut provenance_sig_path = None;
    for entry in fs::read_dir(&signatures_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "unexpected non-regular or symlink entry `{}` in signatures/",
                path.display()
            )));
        }
        let name = entry.file_name().into_string().map_err(|os| {
            NsepError::UnsafePath(format!(
                "non-UTF-8 entry `{}` in signatures/",
                os.to_string_lossy()
            ))
        })?;
        match name.as_str() {
            "vendor.dsse.json" => seen_vendor_sig = true,
            "provenance.dsse.json" => provenance_sig_path = Some(path),
            _ => {
                return Err(NsepError::IntegrityFailure(format!(
                    "unexpected entry `{name}` in signatures/ (expected only vendor.dsse.json or provenance.dsse.json)"
                )));
            }
        }
    }
    if !seen_vendor_sig {
        return Err(NsepError::IntegrityFailure(format!(
            "missing required signatures/vendor.dsse.json in `{}`",
            capsule_dir.display()
        )));
    }

    let sbom_path = if seen_supply_chain {
        let sc_dir = capsule_dir.join("supply_chain");
        ensure_dir_nofollow(&sc_dir)?;
        let mut found_sbom: Option<PathBuf> = None;
        for entry in fs::read_dir(&sc_dir)? {
            let entry = entry?;
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "unexpected non-regular or symlink entry `{}` in supply_chain/",
                    path.display()
                )));
            }
            let name = entry.file_name().into_string().map_err(|os| {
                NsepError::UnsafePath(format!(
                    "non-UTF-8 entry `{}` in supply_chain/",
                    os.to_string_lossy()
                ))
            })?;
            if name != "sbom.json" {
                return Err(NsepError::SupplyChainError(format!(
                    "unexpected entry `{name}` in supply_chain/ (expected only sbom.json)"
                )));
            }
            found_sbom = Some(path);
        }
        if found_sbom.is_none() {
            return Err(NsepError::SupplyChainError(
                "supply_chain/ directory cannot be empty (missing sbom.json)".to_string(),
            ));
        }
        found_sbom
    } else {
        None
    };

    let (payload_dir, payload_sha_dir) = if seen_payload {
        let dir = capsule_dir.join("payload");
        let sha_dir = validate_single_sha256_subdir(&dir, "payload", capsule_dir)?;
        (Some(dir), Some(sha_dir))
    } else {
        (None, None)
    };

    let (sealed_dir, sealed_sha_dir) = if seen_sealed {
        let dir = capsule_dir.join("sealed");
        let sha_dir = validate_single_sha256_subdir(&dir, "sealed", capsule_dir)?;
        (Some(dir), Some(sha_dir))
    } else {
        (None, None)
    };

    let mut approval_paths = Vec::new();
    for entry in fs::read_dir(&approvals_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "unexpected non-regular or symlink file `{}` in approvals/",
                path.display()
            )));
        }
        let name = entry.file_name().into_string().map_err(|os| {
            NsepError::UnsafePath(format!(
                "non-UTF-8 entry `{}` in approvals/",
                os.to_string_lossy()
            ))
        })?;
        if name.starts_with('.')
            || name.trim() != name
            || name.chars().any(|c| c.is_control())
            || name.contains('/')
            || name.contains('\\')
        {
            return Err(NsepError::UnsafePath(format!(
                "unsafe or hidden approval filename `{name}` in approvals/"
            )));
        }
        if !name.ends_with(".json") {
            return Err(NsepError::ApprovalRequired(format!(
                "unexpected non-json approval artifact `{}`",
                path.display()
            )));
        }
        if approval_paths.len() >= limits.max_approval_files_per_capsule {
            return Err(NsepError::ApprovalRequired(format!(
                "approvals/ exceeds maximum file limit ({})",
                limits.max_approval_files_per_capsule
            )));
        }
        approval_paths.push(path);
    }
    approval_paths.sort();

    Ok(ValidatedCapsuleLayout {
        manifest_path,
        sig_path,
        provenance_sig_path,
        sbom_path,
        payload_dir,
        payload_sha_dir,
        sealed_dir,
        sealed_sha_dir,
        approval_paths,
    })
}

fn validate_single_sha256_subdir(
    parent_dir: &Path,
    parent_label: &str,
    capsule_dir: &Path,
) -> Result<PathBuf> {
    ensure_dir_nofollow(parent_dir)?;
    let mut seen_sha256_dir = false;
    for entry in fs::read_dir(parent_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(NsepError::UnsafePath(format!(
                "unexpected non-directory or symlink entry `{}` in {parent_label}/",
                path.display()
            )));
        }
        let name = entry.file_name().into_string().map_err(|os| {
            NsepError::UnsafePath(format!(
                "non-UTF-8 entry `{}` in {parent_label}/",
                os.to_string_lossy()
            ))
        })?;
        if name != "sha256" {
            return Err(NsepError::IntegrityFailure(format!(
                "unexpected directory `{name}` in {parent_label}/ (expected only {parent_label}/sha256)"
            )));
        }
        seen_sha256_dir = true;
    }
    if !seen_sha256_dir {
        return Err(NsepError::IntegrityFailure(format!(
            "missing required {parent_label}/sha256 directory in `{}`",
            capsule_dir.display()
        )));
    }
    let sha_dir = parent_dir.join("sha256");
    ensure_dir_nofollow(&sha_dir)?;
    Ok(sha_dir)
}

fn verify_capsule_payloads_and_blobs(
    payload_dir: &Path,
    payload_sha_dir: &Path,
    manifest: &CapsuleManifest,
    limits: &ResourceLimits,
    #[cfg(test)] mut stats_out: Option<&mut Vec<(String, StreamStats)>>,
) -> Result<()> {
    let mut expected_digests = BTreeSet::new();
    let mut total_payload_bytes = 0u64;
    for entry in &manifest.payloads {
        validate_single_payload_size(
            entry.size,
            limits.max_capsule_payload_file_bytes,
            &entry.logical_path,
        )?;
        total_payload_bytes = checked_accumulate_payload_bytes(
            total_payload_bytes,
            entry.size,
            limits.max_capsule_total_bytes,
            &entry.logical_path,
        )?;

        let mut payload_file = open_regular_file_nofollow(payload_dir, &entry.content_address)?;
        let initial_len = payload_file.metadata()?.len();
        if initial_len != entry.size {
            return Err(NsepError::IntegrityFailure(format!(
                "payload `{}` size mismatch: expected {}, actual {initial_len}",
                entry.logical_path, entry.size
            )));
        }

        let (actual_len, actual_hex, stream_stats) =
            hash_opened_file_chunked(&mut payload_file, limits.stream_chunk_size_bytes)?;
        let final_len = payload_file.metadata()?.len();
        if final_len != actual_len || actual_len != entry.size {
            return Err(NsepError::IntegrityFailure(format!(
                "payload `{}` size mismatch after streaming: expected {}, streamed {actual_len}, final {final_len}",
                entry.logical_path, entry.size
            )));
        }
        if actual_hex != entry.sha256 {
            return Err(NsepError::IntegrityFailure(format!(
                "payload `{}` SHA-256 mismatch: expected {}, actual {actual_hex}",
                entry.logical_path, entry.sha256
            )));
        }

        #[cfg(test)]
        if let Some(ref mut vec_out) = stats_out {
            vec_out.push((entry.logical_path.clone(), stream_stats));
        }
        #[cfg(not(test))]
        let _ = stream_stats;

        expected_digests.insert(entry.sha256.clone());
    }

    verify_sha256_blob_dir_entries(payload_sha_dir, &expected_digests, "payload", limits)
}

fn verify_sealed_blobs(
    sealed_dir: &Path,
    sealed_sha_dir: &Path,
    sealed_payloads: &[SealedPayloadDescriptor],
    limits: &ResourceLimits,
) -> Result<()> {
    let mut expected_digests = BTreeSet::new();
    for desc in sealed_payloads {
        desc.validate(limits)?;
        let mut blob_file = open_regular_file_nofollow(sealed_dir, &desc.content_address)?;
        let initial_len = blob_file.metadata()?.len();
        if initial_len != desc.ciphertext_size {
            return Err(NsepError::IntegrityFailure(format!(
                "sealed payload `{}` size mismatch: expected {}, actual {initial_len}",
                desc.logical_path, desc.ciphertext_size
            )));
        }
        let (actual_len, actual_hex, _) =
            hash_opened_file_chunked(&mut blob_file, limits.stream_chunk_size_bytes)?;
        let final_len = blob_file.metadata()?.len();
        if final_len != actual_len || actual_len != desc.ciphertext_size {
            return Err(NsepError::IntegrityFailure(format!(
                "sealed payload `{}` size changed concurrently during verification",
                desc.logical_path
            )));
        }
        if actual_hex != desc.ciphertext_sha256 {
            return Err(NsepError::IntegrityFailure(format!(
                "sealed payload `{}` ciphertext SHA-256 mismatch: expected {}, actual {actual_hex}",
                desc.logical_path, desc.ciphertext_sha256
            )));
        }
        expected_digests.insert(desc.ciphertext_sha256.clone());
    }
    verify_sha256_blob_dir_entries(sealed_sha_dir, &expected_digests, "sealed", limits)
}

fn verify_sha256_blob_dir_entries(
    sha_dir: &Path,
    expected_digests: &BTreeSet<String>,
    dir_label: &str,
    limits: &ResourceLimits,
) -> Result<()> {
    let mut seen_blobs = 0usize;
    for entry in fs::read_dir(sha_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "unexpected non-regular or symlink entry `{}` in {dir_label}/sha256",
                path.display()
            )));
        }
        seen_blobs = seen_blobs
            .checked_add(1)
            .ok_or_else(|| NsepError::IntegrityFailure("payload blob count overflow".into()))?;
        if seen_blobs > limits.max_capsule_payload_count {
            return Err(NsepError::InvalidManifest(format!(
                "{dir_label}/sha256 contains more than {} blobs",
                limits.max_capsule_payload_count
            )));
        }
        let name = entry.file_name().into_string().map_err(|os| {
            NsepError::UnsafePath(format!(
                "non-UTF-8 filename `{}` in {dir_label}/sha256",
                os.to_string_lossy()
            ))
        })?;
        if validate_sha256_hex(&name).is_err() {
            return Err(NsepError::IntegrityFailure(format!(
                "malformed content-addressed filename `{name}` in {dir_label}/sha256"
            )));
        }
        if !expected_digests.contains(&name) {
            return Err(NsepError::IntegrityFailure(format!(
                "unreferenced blob `{name}` found in {dir_label}/sha256"
            )));
        }
    }
    Ok(())
}

pub(crate) fn verify_capsule_internal(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    target_identity: Option<&EnclaveInstanceIdentity>,
    require_approval: bool,
    limits: &ResourceLimits,
    #[cfg(test)] stats_out: Option<&mut Vec<(String, StreamStats)>>,
) -> Result<VerifiedCapsule> {
    let policy = OfflineVerificationPolicy {
        require_approval,
        ..OfflineVerificationPolicy::default()
    };
    verify_capsule_with_policy_internal(
        capsule_dir,
        trust_store,
        target_identity,
        None,
        &policy,
        limits,
        #[cfg(test)]
        stats_out,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_capsule_with_policy_internal(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    target_identity: Option<&EnclaveInstanceIdentity>,
    recipient_provider: Option<&dyn RecipientKeyProvider>,
    policy: &OfflineVerificationPolicy,
    limits: &ResourceLimits,
    #[cfg(test)] stats_out: Option<&mut Vec<(String, StreamStats)>>,
) -> Result<VerifiedCapsule> {
    limits.validate()?;
    let layout = validate_capsule_layout(capsule_dir, limits)?;

    let disk_manifest_bytes = read_bounded_regular_file_nofollow(
        &layout.manifest_path,
        limits.max_manifest_cbor_bytes,
        BoundedReadKind::ManifestCbor,
    )?;
    let sig_bytes = read_bounded_regular_file_nofollow(
        &layout.sig_path,
        limits.max_dsse_envelope_bytes,
        BoundedReadKind::DsseEnvelope,
    )?;
    let vendor_env = Envelope::from_json(&sig_bytes).map_err(|e| NsepError::Dsse(e.to_string()))?;

    // Verify DSSE signature first against VendorRelease keys, then decode the authenticated bytes.
    let verified_sig = verify_dsse_envelope(
        &vendor_env,
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        trust_store,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        None,
    )?;

    if verified_sig.payload_bytes != disk_manifest_bytes {
        return Err(NsepError::IntegrityFailure(
            "manifest.cbor on disk does not match DSSE-authenticated manifest bytes".to_string(),
        ));
    }

    let doc = CapsuleManifestDocument::from_canonical_cbor_with_limits(
        &verified_sig.payload_bytes,
        limits,
    )?;
    let manifest = doc.projection();
    let manifest_v2 = match &doc {
        CapsuleManifestDocument::V1(_) => None,
        CapsuleManifestDocument::V2(v2) => Some(v2.as_ref().clone()),
    };
    let sealing_mode = doc.sealing_mode();

    // Confirm signing vendor key belongs to the manifest's declared vendor_id.
    let matching_signers: Vec<TrustedKeyRecord> = verified_sig
        .accepted_records
        .into_iter()
        .filter(|rec| rec.entity_id == manifest.vendor_id)
        .collect();
    if matching_signers.is_empty() {
        return Err(NsepError::TrustViolation(format!(
            "vendor signature key does not belong to manifest vendor_id `{}`",
            manifest.vendor_id
        )));
    }

    // Strict layout-to-manifest cross-validation (no smuggling between v0.1 and v0.2).
    let mut artifact_digests = BTreeMap::new();
    let (capsule_format, sealing_state) = match &doc {
        CapsuleManifestDocument::V1(v1) => {
            if layout.sealed_dir.is_some()
                || layout.sbom_path.is_some()
                || layout.provenance_sig_path.is_some()
            {
                return Err(NsepError::IntegrityFailure(
                    "nsep/v0.1 capsule must not contain sealed/, supply_chain/, or provenance signatures"
                        .to_string(),
                ));
            }
            let p_dir = layout.payload_dir.as_ref().ok_or_else(|| {
                NsepError::IntegrityFailure("missing payload/ directory for v0.1 capsule".into())
            })?;
            let p_sha_dir = layout.payload_sha_dir.as_ref().ok_or_else(|| {
                NsepError::IntegrityFailure("missing payload/sha256/ directory".into())
            })?;
            verify_capsule_payloads_and_blobs(
                p_dir,
                p_sha_dir,
                v1,
                limits,
                #[cfg(test)]
                stats_out,
            )?;
            for entry in &v1.payloads {
                artifact_digests.insert(
                    format!("payload/{}", entry.content_address),
                    entry.sha256.clone(),
                );
            }
            (
                CapsuleFormatState::V0_1Plaintext,
                SealingVerificationState::NotSealed,
            )
        }
        CapsuleManifestDocument::V2(v2) => match v2.sealing_mode {
            SealingMode::Plaintext => {
                if layout.sealed_dir.is_some() {
                    return Err(NsepError::IntegrityFailure(
                        "plaintext v0.2 capsule cannot contain sealed/ directory".to_string(),
                    ));
                }
                let p_dir = layout.payload_dir.as_ref().ok_or_else(|| {
                    NsepError::IntegrityFailure(
                        "missing payload/ directory for plaintext v0.2 capsule".into(),
                    )
                })?;
                let p_sha_dir = layout.payload_sha_dir.as_ref().ok_or_else(|| {
                    NsepError::IntegrityFailure("missing payload/sha256/ directory".into())
                })?;
                verify_capsule_payloads_and_blobs(
                    p_dir,
                    p_sha_dir,
                    &manifest,
                    limits,
                    #[cfg(test)]
                    stats_out,
                )?;
                for entry in &v2.payloads {
                    artifact_digests.insert(
                        format!("payload/{}", entry.content_address),
                        entry.sha256.clone(),
                    );
                }
                (
                    CapsuleFormatState::V0_2Plaintext,
                    SealingVerificationState::NotSealed,
                )
            }
            SealingMode::Sealed => {
                if layout.payload_dir.is_some() {
                    return Err(NsepError::SealingError(
                        "sealed v0.2 capsule must not contain plaintext payload/ directory"
                            .to_string(),
                    ));
                }
                let s_dir = layout.sealed_dir.as_ref().ok_or_else(|| {
                    NsepError::SealingError(
                        "missing sealed/ directory for sealed v0.2 capsule".into(),
                    )
                })?;
                let s_sha_dir = layout.sealed_sha_dir.as_ref().ok_or_else(|| {
                    NsepError::SealingError("missing sealed/sha256/ directory".into())
                })?;
                verify_sealed_blobs(s_dir, s_sha_dir, &v2.sealed_payloads, limits)?;
                for desc in &v2.sealed_payloads {
                    artifact_digests.insert(
                        format!("sealed/{}", desc.content_address),
                        desc.ciphertext_sha256.clone(),
                    );
                }
                let hdr = v2.sealing.as_ref().ok_or_else(|| {
                    NsepError::SealingError("sealed v0.2 manifest missing sealing header".into())
                })?;
                (
                    CapsuleFormatState::V0_2Sealed,
                    SealingVerificationState::SealedCiphertextVerified {
                        cipher_suite: hdr.cipher_suite.clone(),
                        seal_context_sha256: hdr.seal_context_sha256.clone(),
                        recipient_count: hdr.recipients.len(),
                    },
                )
            }
        },
    };

    if policy.require_sealed && sealing_mode != SealingMode::Sealed {
        return Err(NsepError::SealingError(format!(
            "sealing policy requires a confidentiality-sealed nsep/v0.2 capsule (found {} / {:?})",
            manifest.protocol_version, sealing_mode
        )));
    }

    let manifest_sha256 = sha256_hex(&verified_sig.payload_bytes);
    let capsule_digest = format!("sha256:{manifest_sha256}");

    // Supply-chain SBOM verification (fail closed on manifest-vs-disk mismatch).
    let expected_sbom_ref = manifest_v2
        .as_ref()
        .and_then(|v2| v2.supply_chain.as_ref())
        .and_then(|sc| sc.sbom.as_ref());
    let verified_sbom = match (expected_sbom_ref, layout.sbom_path.as_ref()) {
        (Some(sbom_ref), Some(sbom_file)) => {
            let sbom_bytes = read_bounded_regular_file_nofollow(
                sbom_file,
                limits.max_sbom_bytes,
                BoundedReadKind::SbomJson,
            )?;
            let parsed = validate_sbom_json_bytes(&sbom_bytes, Some(sbom_ref), limits)?;
            Some(parsed)
        }
        (Some(_), None) => {
            return Err(NsepError::SupplyChainError(
                "manifest declares supply_chain.sbom but supply_chain/sbom.json is missing"
                    .to_string(),
            ));
        }
        (None, Some(_)) => {
            return Err(NsepError::SupplyChainError(
                "supply_chain/sbom.json exists on disk without authenticated manifest commitment"
                    .to_string(),
            ));
        }
        (None, None) => None,
    };

    if policy.require_sbom && verified_sbom.is_none() {
        return Err(NsepError::SupplyChainError(
            "verification policy requires an attached verified SBOM (`supply_chain/sbom.json`)"
                .to_string(),
        ));
    }
    if policy.require_vendor_attested_sbom {
        match &verified_sbom {
            Some(sbom) if sbom.completeness.is_vendor_attested() => {}
            Some(sbom) => {
                return Err(NsepError::SupplyChainError(format!(
                    "policy requires `vendor_attested` SBOM, found `{:?}`",
                    sbom.completeness
                )));
            }
            None => {
                return Err(NsepError::SupplyChainError(
                    "policy requires a `vendor_attested` SBOM (none present)".to_string(),
                ));
            }
        }
    }

    // Supply-chain in-toto / SLSA provenance verification.
    let expected_prov_attached = manifest_v2
        .as_ref()
        .and_then(|v2| v2.supply_chain.as_ref())
        .is_some_and(|sc| sc.provenance_attached);
    let verified_provenance = match (expected_prov_attached, layout.provenance_sig_path.as_ref()) {
        (true, Some(prov_path)) => {
            let prov_bytes = read_bounded_regular_file_nofollow(
                prov_path,
                limits.max_dsse_envelope_bytes,
                BoundedReadKind::DsseEnvelope,
            )?;
            let prov_env = Envelope::from_json(&prov_bytes).map_err(|e| {
                NsepError::SupplyChainError(format!("invalid provenance DSSE JSON: {e}"))
            })?;
            let sealing_str = if sealing_mode == SealingMode::Sealed {
                "sealed"
            } else {
                "plaintext"
            };
            let exp_sbom = verified_sbom
                .as_ref()
                .map(|s| (s.sbom_sha256.as_str(), s.completeness));
            let mut full_art = artifact_digests;
            full_art.insert("manifest.cbor".to_string(), manifest_sha256.clone());
            if let Some((sbom_sha, _)) = exp_sbom {
                full_art.insert("supply_chain/sbom.json".to_string(), sbom_sha.to_string());
            }
            let binding = ProvenanceBindingExpectation {
                vendor_id: &manifest.vendor_id,
                application_id: &manifest.application_id,
                application_version: &manifest.application_version,
                release_sequence: manifest.release_sequence,
                sealing_mode: sealing_str,
                manifest_sha256: &manifest_sha256,
                expected_sbom: exp_sbom,
                artifact_digests: full_art,
                allow_vendor_release_key: policy.allow_vendor_release_key_for_provenance,
            };
            Some(verify_provenance_dsse(
                &prov_env,
                trust_store,
                &binding,
                limits,
            )?)
        }
        (true, None) => {
            return Err(NsepError::SupplyChainError(
                "manifest declares provenance_attached=true but signatures/provenance.dsse.json is missing"
                    .to_string(),
            ));
        }
        (false, Some(_)) => {
            return Err(NsepError::SupplyChainError(
                "signatures/provenance.dsse.json exists without authenticated manifest provenance commitment"
                    .to_string(),
            ));
        }
        (false, None) => None,
    };

    if policy.require_provenance && verified_provenance.is_none() {
        return Err(NsepError::SupplyChainError(
            "verification policy requires verified DSSE in-toto/SLSA provenance (`signatures/provenance.dsse.json`)"
                .to_string(),
        ));
    }

    let mut verified_approvals = Vec::new();
    let mut legacy_unbound_approvals = Vec::new();
    let mut foreign_enclave_approvals = 0usize;

    for path in layout.approval_paths {
        let bytes = read_bounded_regular_file_nofollow(
            &path,
            limits.max_enterprise_approval_bytes,
            BoundedReadKind::EnterpriseApproval,
        )?;
        let env = Envelope::from_json(&bytes).map_err(|e| NsepError::Dsse(e.to_string()))?;

        if env.payload_type == ENTERPRISE_APPROVAL_PAYLOAD_TYPE {
            let (approval, artifact) = verify_and_decode_cbor_dsse::<EnterpriseApproval>(
                &env,
                ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
                trust_store,
                TrustDomain::Enterprise,
                KeyRole::EnterpriseApproval,
                None,
            )?;
            approval.validate_against(&manifest, &manifest_sha256)?;
            if !artifact.accepted_records.iter().any(|r| {
                r.entity_id == approval.enterprise_id && r.key_id == approval.approved_by_key_id
            }) {
                return Err(NsepError::TrustViolation(format!(
                    "approval key does not match enterprise_id `{}` and approved_by_key_id `{}`",
                    approval.enterprise_id, approval.approved_by_key_id
                )));
            }
            if let Some(target) = target_identity {
                if approval.validate_enclave_binding(target).is_ok() {
                    verified_approvals.push((approval, artifact.accepted_records));
                } else {
                    foreign_enclave_approvals = foreign_enclave_approvals.saturating_add(1);
                }
            } else {
                verified_approvals.push((approval, artifact.accepted_records));
            }
        } else if env.payload_type == ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE {
            let (legacy, artifact) = verify_and_decode_cbor_dsse::<LegacyEnterpriseApprovalV1>(
                &env,
                ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE,
                trust_store,
                TrustDomain::Enterprise,
                KeyRole::EnterpriseApproval,
                None,
            )?;
            legacy.validate_against(&manifest, &manifest_sha256)?;
            if !artifact.accepted_records.iter().any(|r| {
                r.entity_id == legacy.enterprise_id && r.key_id == legacy.approved_by_key_id
            }) {
                return Err(NsepError::TrustViolation(format!(
                    "legacy v1 approval key does not match enterprise_id `{}` and approved_by_key_id `{}`",
                    legacy.enterprise_id, legacy.approved_by_key_id
                )));
            }
            legacy_unbound_approvals.push((legacy, artifact.accepted_records));
        } else {
            return Err(NsepError::UnexpectedPayloadType {
                expected: ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
                found: env.payload_type,
            });
        }
    }

    if policy.require_approval && verified_approvals.is_empty() {
        if let Some(target) = target_identity {
            if foreign_enclave_approvals > 0 {
                return Err(NsepError::ApprovalRequired(format!(
                    "capsule has no enterprise approval bound to local enclave `{}` (id key `{}`, gen {}); found {foreign_enclave_approvals} approval(s) for other enclave identities/generations",
                    target.enclave_id,
                    target.identity_key_id,
                    target.identity_generation
                )));
            }
        }
        if !legacy_unbound_approvals.is_empty() {
            return Err(NsepError::ApprovalRequired(
                "capsule contains only legacy unbound v1 enterprise approval(s) which cannot authorize deployment; re-approve for the target enclave identity using v2"
                    .to_string(),
            ));
        }
        return Err(NsepError::ApprovalRequired(
            "capsule has no valid enclave-bound enterprise deployment approval in approvals/"
                .to_string(),
        ));
    }

    // Build preliminary VerifiedCapsule so recipient unwrapping can operate only after all
    // vendor, layout, ciphertext digest, supply-chain, and approval checks have passed.
    let approval_state = if !verified_approvals.is_empty() {
        ApprovalVerificationState::VerifiedEnclaveBound {
            count: verified_approvals.len(),
            approver_key_ids: verified_approvals
                .iter()
                .map(|(a, _)| a.approved_by_key_id.clone())
                .collect(),
        }
    } else {
        ApprovalVerificationState::NotRequiredAndAbsent {
            legacy_v1_count: legacy_unbound_approvals.len(),
        }
    };
    let vendor_signer_key_ids: Vec<String> =
        matching_signers.iter().map(|s| s.key_id.clone()).collect();

    let sbom_state = match &verified_sbom {
        Some(s) => SbomVerificationState::Verified(s.clone()),
        None => SbomVerificationState::Absent,
    };
    let prov_state = match &verified_provenance {
        Some(p) => ProvenanceVerificationState::Verified(p.clone()),
        None => ProvenanceVerificationState::Absent,
    };

    let mut result = VerifiedCapsule {
        manifest,
        manifest_v2,
        sealing_mode,
        manifest_bytes: verified_sig.payload_bytes,
        manifest_sha256,
        capsule_digest: capsule_digest.clone(),
        vendor_signers: matching_signers,
        verified_approvals,
        legacy_unbound_approvals,
        verified_sbom,
        verified_provenance,
        verification_report: OfflineVerificationReport {
            capsule_format,
            protocol_version: doc.projection().protocol_version,
            capsule_digest,
            vendor_authenticity_verified: true,
            vendor_signer_key_ids,
            sealing: sealing_state,
            recipient_access: RecipientAccessState::NotApplicable,
            sbom: sbom_state,
            provenance: prov_state,
            approvals: approval_state,
        },
    };

    let recipient_access = if sealing_mode == SealingMode::Sealed {
        if let Some(provider) = recipient_provider {
            if let Some(target) = target_identity {
                if provider.entity_id() != target.enterprise_id {
                    return Err(NsepError::TrustViolation(format!(
                        "recipient provider enterprise `{}` mismatches local enclave enterprise `{}`",
                        provider.entity_id(),
                        target.enterprise_id
                    )));
                }
            }
            let (_dek, _entries) =
                unwrap_capsule_dek_in_memory(&result, trust_store, provider, limits)?;
            RecipientAccessState::UnwrappedVerified {
                recipient_key_id: provider.key_id().to_string(),
                enterprise_id: provider.entity_id().to_string(),
                assurance: provider.assurance(),
            }
        } else {
            if policy.require_recipient_unwrap {
                return Err(NsepError::SealingError(
                    "verification policy `require_recipient_unwrap` requires an authorized RecipientKeyProvider"
                        .to_string(),
                ));
            }
            evaluate_recipient_status_without_provider(
                &result,
                trust_store,
                target_identity.map(|t| t.enterprise_id.as_str()),
            )?
        }
    } else {
        if policy.require_recipient_unwrap {
            return Err(NsepError::SealingError(
                "cannot satisfy `require_recipient_unwrap` on an unsealed capsule".to_string(),
            ));
        }
        RecipientAccessState::NotApplicable
    };
    result.verification_report.recipient_access = recipient_access;
    Ok(result)
}

fn evaluate_recipient_status_without_provider(
    verified: &VerifiedCapsule,
    trust_store: &TrustStore,
    enterprise_id: Option<&str>,
) -> Result<RecipientAccessState> {
    let Some(v2) = &verified.manifest_v2 else {
        return Ok(RecipientAccessState::NotApplicable);
    };
    let Some(header) = &v2.sealing else {
        return Ok(RecipientAccessState::NotApplicable);
    };
    let Some(ent_id) = enterprise_id else {
        return Ok(RecipientAccessState::NoProviderSupplied);
    };

    let mut revoked_seen: Option<(String, String, u64)> = None;
    for wrapped in &header.recipients {
        if wrapped.enterprise_id != ent_id {
            continue;
        }
        if let Some(rec) = trust_store.lookup_recipient(ent_id, &wrapped.recipient_key_id)? {
            match rec.status {
                RecipientKeyStatus::Active => {
                    if rec.public_key_sha256 == wrapped.recipient_public_key_sha256 {
                        return Ok(RecipientAccessState::MatchedActiveInTrustStore {
                            recipient_key_id: rec.key_id,
                            enterprise_id: rec.entity_id,
                        });
                    }
                }
                RecipientKeyStatus::Revoked { reason, generation } => {
                    revoked_seen = Some((rec.key_id, reason, generation));
                }
            }
        }
    }
    if let Some((key_id, reason, generation)) = revoked_seen {
        return Ok(RecipientAccessState::RevokedRecipient {
            recipient_key_id: key_id,
            reason,
            generation,
        });
    }
    Ok(RecipientAccessState::MissingAuthorizedRecipient)
}

/// Signs and writes an enclave-bound v2 [`EnterpriseApproval`] artifact into
/// `<capsule_dir>/approvals/`.
///
/// Always verifies `target_identity`, enterprise domain/entity alignment, and the capsule's
/// vendor signature and payload integrity before issuing approval.
pub fn approve_capsule(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    enterprise_signer: &dyn KeyCustodyProvider,
    target_identity: &EnclaveInstanceIdentity,
    note: &str,
) -> Result<PathBuf> {
    validate_approve_preconditions(enterprise_signer, target_identity, note)?;
    let _lock = acquire_capsule_lock(capsule_dir, true)?;
    approve_capsule_unlocked_inner(
        capsule_dir,
        trust_store,
        enterprise_signer,
        target_identity,
        note,
    )
}

/// Loads `enclave_dir`'s enclave identity and signs/persists an enclave-bound v2
/// [`EnterpriseApproval`] for `capsule_dir` cleanly under advisory locking.
pub fn approve_capsule_for_local_enclave(
    capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store: &TrustStore,
    enterprise_signer: &dyn KeyCustodyProvider,
    note: &str,
) -> Result<(PathBuf, EnclaveInstanceIdentity)> {
    ensure_regular_dir_no_symlink(capsule_dir)?;
    if note.len() > 512 || note.chars().any(|c| c.is_control()) {
        return Err(NsepError::ApprovalRequired(
            "enterprise approval note must be <= 512 bytes without control characters".to_string(),
        ));
    }
    if enterprise_signer.domain() != TrustDomain::Enterprise
        || enterprise_signer.role() != KeyRole::EnterpriseApproval
    {
        return Err(NsepError::TrustViolation(format!(
            "approve requires an Enterprise/EnterpriseApproval key, got {:?}/{:?}",
            enterprise_signer.domain(),
            enterprise_signer.role()
        )));
    }

    if detect_enclave_root_for_capsule(capsule_dir).as_deref() == Some(enclave_dir) {
        let lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
        let provider =
            LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store_locked(
                &lock.proof(),
                enclave_dir,
                trust_store,
            )?;
        let target_identity = provider.instance_identity()?;
        validate_approve_preconditions(enterprise_signer, &target_identity, note)?;
        let approval_path = approve_capsule_unlocked_inner(
            capsule_dir,
            trust_store,
            enterprise_signer,
            &target_identity,
            note,
        )?;
        Ok((approval_path, target_identity))
    } else {
        let target_identity =
            LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_trust_store(
                enclave_dir,
                trust_store,
            )?
            .instance_identity()?;
        let approval_path = approve_capsule(
            capsule_dir,
            trust_store,
            enterprise_signer,
            &target_identity,
            note,
        )?;
        Ok((approval_path, target_identity))
    }
}

/// Variant of [`approve_capsule_for_local_enclave`] that continuously holds Level-0 shared lock on
/// `trust_store_path` across identity verification and approval signing.
pub fn approve_capsule_for_local_enclave_at_trust_store_path(
    capsule_dir: &Path,
    enclave_dir: &Path,
    trust_store_path: &Path,
    enterprise_signer: &dyn KeyCustodyProvider,
    note: &str,
) -> Result<(PathBuf, EnclaveInstanceIdentity)> {
    let locked_ts = TrustStore::open_locked(trust_store_path)?;
    approve_capsule_for_local_enclave(
        capsule_dir,
        enclave_dir,
        locked_ts.store(),
        enterprise_signer,
        note,
    )
}

fn validate_approve_preconditions(
    enterprise_signer: &dyn KeyCustodyProvider,
    target_identity: &EnclaveInstanceIdentity,
    note: &str,
) -> Result<()> {
    target_identity.validate()?;
    if note.len() > 512 || note.chars().any(|c| c.is_control()) {
        return Err(NsepError::ApprovalRequired(
            "enterprise approval note must be <= 512 bytes without control characters".to_string(),
        ));
    }
    if enterprise_signer.domain() != TrustDomain::Enterprise
        || enterprise_signer.role() != KeyRole::EnterpriseApproval
    {
        return Err(NsepError::TrustViolation(format!(
            "approve requires an Enterprise/EnterpriseApproval key, got {:?}/{:?}",
            enterprise_signer.domain(),
            enterprise_signer.role()
        )));
    }
    if enterprise_signer.entity_id() != target_identity.enterprise_id {
        return Err(NsepError::TrustViolation(format!(
            "enterprise signer entity_id `{}` does not match target enclave enterprise_id `{}`",
            enterprise_signer.entity_id(),
            target_identity.enterprise_id
        )));
    }
    Ok(())
}

fn approve_capsule_unlocked_inner(
    capsule_dir: &Path,
    trust_store: &TrustStore,
    enterprise_signer: &dyn KeyCustodyProvider,
    target_identity: &EnclaveInstanceIdentity,
    note: &str,
) -> Result<PathBuf> {
    validate_approve_preconditions(enterprise_signer, target_identity, note)?;
    let verified = verify_capsule_internal(
        capsule_dir,
        trust_store,
        None,
        false,
        &ResourceLimits::default(),
        #[cfg(test)]
        None,
    )?;
    let approval = EnterpriseApproval {
        schema_version: crate::manifest::ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2.to_string(),
        protocol_version: verified.manifest.protocol_version.clone(),
        capsule_digest: verified.capsule_digest.clone(),
        manifest_sha256: verified.manifest_sha256.clone(),
        application_id: verified.manifest.application_id.clone(),
        vendor_id: verified.manifest.vendor_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        release_sequence: verified.manifest.release_sequence,
        enterprise_id: enterprise_signer.entity_id().to_string(),
        approved_by_key_id: enterprise_signer.key_id().to_string(),
        enclave_id: target_identity.enclave_id.clone(),
        enclave_identity_key_id: target_identity.identity_key_id.clone(),
        enclave_identity_public_key_sha256: target_identity.identity_public_key_sha256.clone(),
        enclave_identity_generation: target_identity.identity_generation,
        enclave_identity_assurance: target_identity.assurance,
        note: note.to_string(),
    };
    approval.validate_for_enclave(
        &verified.manifest,
        &verified.manifest_sha256,
        target_identity,
    )?;

    let (_cbor, envelope) = sign_cbor_dsse(
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        &approval,
        enterprise_signer,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )?;

    // Ensure the generated approval verifies cleanly against the provided TrustStore.
    let (decoded, _) = verify_and_decode_cbor_dsse::<EnterpriseApproval>(
        &envelope,
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        trust_store,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        Some(enterprise_signer.entity_id()),
    )?;
    decoded.validate_for_enclave(
        &verified.manifest,
        &verified.manifest_sha256,
        target_identity,
    )?;

    crate::manifest::validate_non_empty_identifier("key_id", enterprise_signer.key_id())?;
    let approval_path = capsule_dir.join("approvals").join(format!(
        "enterprise-{}-{}.dsse.json",
        enterprise_signer.key_id(),
        target_identity.identity_key_id
    ));
    let env_bytes = serde_json::to_vec_pretty(&envelope)?;
    if env_bytes.len() > ResourceLimits::default().max_enterprise_approval_bytes {
        return Err(NsepError::ApprovalRequired(format!(
            "encoded enterprise approval exceeds maximum size ({} bytes)",
            ResourceLimits::default().max_enterprise_approval_bytes
        )));
    }
    write_atomic_replace_nofollow(&approval_path, &env_bytes)?;
    Ok(approval_path)
}

/// Reads and parses a `.dsse.json` [`Envelope`] safely using bounded I/O (`MAX_DSSE_ENVELOPE_BYTES`).
pub fn read_dsse_envelope_bounded(path: &Path) -> Result<Envelope> {
    let bytes = read_bounded_regular_file_nofollow(
        path,
        ResourceLimits::default().max_dsse_envelope_bytes,
        BoundedReadKind::DsseEnvelope,
    )?;
    Envelope::from_json(&bytes).map_err(|e| NsepError::Dsse(e.to_string()))
}

/// Inspects a capsule directory without requiring trust verification, enforcing strict layout,
/// canonical CBOR manifest validation, vendor DSSE structure consistency, and streaming payload
/// integrity before returning structured JSON data.
pub fn inspect_capsule(capsule_dir: &Path) -> Result<CapsuleInspection> {
    inspect_capsule_with_limits(capsule_dir, &ResourceLimits::default())
}

/// Inspects a capsule directory safely under a shared advisory lock using explicit [`ResourceLimits`].
pub fn inspect_capsule_with_limits(
    capsule_dir: &Path,
    limits: &ResourceLimits,
) -> Result<CapsuleInspection> {
    limits.validate()?;
    let _lock = acquire_capsule_lock(capsule_dir, false)?;
    let layout = validate_capsule_layout(capsule_dir, limits)?;

    let manifest_bytes = read_bounded_regular_file_nofollow(
        &layout.manifest_path,
        limits.max_manifest_cbor_bytes,
        BoundedReadKind::ManifestCbor,
    )?;
    let sig_bytes = read_bounded_regular_file_nofollow(
        &layout.sig_path,
        limits.max_dsse_envelope_bytes,
        BoundedReadKind::DsseEnvelope,
    )?;
    let env = Envelope::from_json(&sig_bytes).map_err(|e| NsepError::Dsse(e.to_string()))?;
    if env.payload_type != CAPSULE_MANIFEST_PAYLOAD_TYPE {
        return Err(NsepError::UnexpectedPayloadType {
            expected: CAPSULE_MANIFEST_PAYLOAD_TYPE,
            found: env.payload_type,
        });
    }
    if env.signatures.is_empty() {
        return Err(NsepError::Dsse(
            "signatures/vendor.dsse.json contains no signatures".to_string(),
        ));
    }
    let env_manifest_bytes = STANDARD
        .decode(&env.payload)
        .or_else(|_| URL_SAFE.decode(&env.payload))
        .map_err(|e| NsepError::Dsse(format!("invalid vendor DSSE payload base64: {e}")))?;
    if env_manifest_bytes != manifest_bytes {
        return Err(NsepError::IntegrityFailure(
            "manifest.cbor on disk does not match signatures/vendor.dsse.json payload bytes"
                .to_string(),
        ));
    }

    let manifest_sha256 = sha256_hex(&manifest_bytes);
    let manifest_digest = format!("sha256:{manifest_sha256}");
    let doc = CapsuleManifestDocument::from_canonical_cbor_with_limits(&manifest_bytes, limits)?;
    let manifest = doc.projection();
    let (manifest_v2, sealing_mode, sealed_payload_count, recipient_key_ids) = match &doc {
        CapsuleManifestDocument::V1(_) => (None, SealingMode::Plaintext, 0usize, Vec::new()),
        CapsuleManifestDocument::V2(v2) => {
            let rcpt_ids = v2
                .sealing
                .as_ref()
                .map(|h| {
                    h.recipients
                        .iter()
                        .map(|r| r.recipient_key_id.clone())
                        .collect()
                })
                .unwrap_or_default();
            (
                Some(v2.as_ref().clone()),
                v2.sealing_mode,
                v2.sealed_payloads.len(),
                rcpt_ids,
            )
        }
    };

    match &doc {
        CapsuleManifestDocument::V1(v1) => {
            if layout.sealed_dir.is_some()
                || layout.sbom_path.is_some()
                || layout.provenance_sig_path.is_some()
            {
                return Err(NsepError::IntegrityFailure(
                    "nsep/v0.1 capsule contains unsupported v0.2 layout entries".to_string(),
                ));
            }
            let p_dir = layout
                .payload_dir
                .as_ref()
                .ok_or_else(|| NsepError::IntegrityFailure("missing payload/ directory".into()))?;
            let p_sha_dir = layout.payload_sha_dir.as_ref().ok_or_else(|| {
                NsepError::IntegrityFailure("missing payload/sha256/ directory".into())
            })?;
            verify_capsule_payloads_and_blobs(
                p_dir,
                p_sha_dir,
                v1,
                limits,
                #[cfg(test)]
                None,
            )?;
        }
        CapsuleManifestDocument::V2(v2) => match v2.sealing_mode {
            SealingMode::Plaintext => {
                if layout.sealed_dir.is_some() {
                    return Err(NsepError::IntegrityFailure(
                        "plaintext v0.2 capsule cannot contain sealed/ directory".to_string(),
                    ));
                }
                let p_dir = layout.payload_dir.as_ref().ok_or_else(|| {
                    NsepError::IntegrityFailure("missing payload/ directory".into())
                })?;
                let p_sha_dir = layout.payload_sha_dir.as_ref().ok_or_else(|| {
                    NsepError::IntegrityFailure("missing payload/sha256/ directory".into())
                })?;
                verify_capsule_payloads_and_blobs(
                    p_dir,
                    p_sha_dir,
                    &manifest,
                    limits,
                    #[cfg(test)]
                    None,
                )?;
            }
            SealingMode::Sealed => {
                if layout.payload_dir.is_some() {
                    return Err(NsepError::SealingError(
                        "sealed v0.2 capsule must not contain payload/ directory".to_string(),
                    ));
                }
                let s_dir = layout
                    .sealed_dir
                    .as_ref()
                    .ok_or_else(|| NsepError::SealingError("missing sealed/ directory".into()))?;
                let s_sha_dir = layout.sealed_sha_dir.as_ref().ok_or_else(|| {
                    NsepError::SealingError("missing sealed/sha256/ directory".into())
                })?;
                verify_sealed_blobs(s_dir, s_sha_dir, &v2.sealed_payloads, limits)?;
            }
        },
    }

    let expected_sbom_ref = manifest_v2
        .as_ref()
        .and_then(|v2| v2.supply_chain.as_ref())
        .and_then(|sc| sc.sbom.as_ref());
    let sbom = match (expected_sbom_ref, layout.sbom_path.as_ref()) {
        (Some(sbom_ref), Some(sbom_path)) => {
            let sbom_bytes = read_bounded_regular_file_nofollow(
                sbom_path,
                limits.max_sbom_bytes,
                BoundedReadKind::SbomJson,
            )?;
            Some(validate_sbom_json_bytes(
                &sbom_bytes,
                Some(sbom_ref),
                limits,
            )?)
        }
        (Some(_), None) => {
            return Err(NsepError::SupplyChainError(
                "manifest declares supply_chain.sbom but supply_chain/sbom.json is missing"
                    .to_string(),
            ));
        }
        (None, Some(_)) => {
            return Err(NsepError::SupplyChainError(
                "supply_chain/sbom.json exists without manifest commitment".to_string(),
            ));
        }
        (None, None) => None,
    };

    let expected_prov_attached = manifest_v2
        .as_ref()
        .and_then(|v2| v2.supply_chain.as_ref())
        .is_some_and(|sc| sc.provenance_attached);
    let provenance_keyids = match (expected_prov_attached, layout.provenance_sig_path.as_ref()) {
        (true, Some(prov_path)) => {
            let prov_bytes = read_bounded_regular_file_nofollow(
                prov_path,
                limits.max_dsse_envelope_bytes,
                BoundedReadKind::DsseEnvelope,
            )?;
            let prov_env = Envelope::from_json(&prov_bytes)
                .map_err(|e| NsepError::SupplyChainError(e.to_string()))?;
            if prov_env.payload_type != IN_TOTO_DSSE_PAYLOAD_TYPE || prov_env.signatures.is_empty()
            {
                return Err(NsepError::SupplyChainError(
                    "invalid provenance DSSE envelope payloadType or missing signatures"
                        .to_string(),
                ));
            }
            prov_env.signatures.into_iter().map(|s| s.keyid).collect()
        }
        (true, None) => {
            return Err(NsepError::SupplyChainError(
                "manifest declares provenance_attached=true without signatures/provenance.dsse.json"
                    .to_string(),
            ));
        }
        (false, Some(_)) => {
            return Err(NsepError::SupplyChainError(
                "signatures/provenance.dsse.json exists without manifest commitment".to_string(),
            ));
        }
        (false, None) => Vec::new(),
    };

    let mut approval_files = Vec::with_capacity(layout.approval_paths.len());
    for app_path in layout.approval_paths {
        let bytes = read_bounded_regular_file_nofollow(
            &app_path,
            limits.max_enterprise_approval_bytes,
            BoundedReadKind::EnterpriseApproval,
        )?;
        let app_env = Envelope::from_json(&bytes).map_err(|e| NsepError::Dsse(e.to_string()))?;
        if app_env.signatures.is_empty() {
            return Err(NsepError::Dsse(format!(
                "approval envelope `{}` contains no signatures",
                app_path.display()
            )));
        }
        let raw_payload = STANDARD
            .decode(&app_env.payload)
            .or_else(|_| URL_SAFE.decode(&app_env.payload))
            .map_err(|e| NsepError::Dsse(format!("invalid approval DSSE base64 payload: {e}")))?;
        if app_env.payload_type == ENTERPRISE_APPROVAL_PAYLOAD_TYPE {
            let approval: EnterpriseApproval = from_canonical_cbor(&raw_payload)?;
            approval.validate_against(&manifest, &manifest_sha256)?;
        } else if app_env.payload_type == ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE {
            let legacy: LegacyEnterpriseApprovalV1 = from_canonical_cbor(&raw_payload)?;
            legacy.validate_against(&manifest, &manifest_sha256)?;
        } else {
            return Err(NsepError::UnexpectedPayloadType {
                expected: ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
                found: app_env.payload_type,
            });
        }
        if let Some(name) = app_path.file_name().and_then(|n| n.to_str()) {
            approval_files.push(name.to_string());
        }
    }

    let protocol_version = manifest.protocol_version.clone();
    Ok(CapsuleInspection {
        encoding_note: "Human-readable JSON projection with strict layout, manifest, supply-chain metadata, and payload/ciphertext integrity checks (signatures unverified against TrustStore; run `verify` to authenticate).".to_string(),
        protocol_version,
        sealing_mode,
        sealed_payload_count,
        recipient_key_ids,
        manifest_digest,
        manifest,
        manifest_v2,
        sbom,
        provenance_keyids,
        vendor_signature_payload_type: env.payload_type,
        vendor_signature_keyids: env.signatures.into_iter().map(|s| s.keyid).collect(),
        approval_files,
    })
}

/// Centralized strict CLI `inspect` handler supporting either a Sealed Capsule directory or a
/// standalone `.dsse.json` envelope without following symlinks or accepting malformed artifacts.
pub fn inspect_path_strict(path: &Path) -> Result<serde_json::Value> {
    if path.as_os_str().is_empty() || path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(NsepError::UnsafePath(
            "inspect path must be non-empty without NUL bytes".to_string(),
        ));
    }
    check_no_intermediate_user_symlinks(path_parent_or_dot(path))?;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(NsepError::UnsafePath(format!(
            "refusing to inspect symlink `{}`",
            path.display()
        )));
    }
    if meta.is_dir() {
        let info = inspect_capsule(path)?;
        Ok(serde_json::to_value(info)?)
    } else if meta.is_file() {
        let env = read_dsse_envelope_bounded(path)?;
        let decoded_payload = inspect_dsse_envelope_strict(&env)?;
        Ok(serde_json::json!({
            "encoding_note": "Unverified inspection preview; use `verify` or `receipt verify` to authenticate signatures.",
            "payloadType": env.payload_type,
            "signatures": env.signatures,
            "decoded_preview": decoded_payload,
        }))
    } else {
        Err(NsepError::UnsafePath(format!(
            "refusing to inspect non-regular filesystem object `{}`",
            path.display()
        )))
    }
}

/// Recursively collects regular files inside `dir` without ever following symlinks, enforcing
/// strict UTF-8 relative paths, case-collision freedom, payload count, and aggregate byte limits.
fn collect_regular_files_no_symlinks(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, PathBuf>,
    out_lower: &mut BTreeSet<String>,
    limits: &ResourceLimits,
    total_bytes: &mut u64,
) -> Result<()> {
    ensure_dir_nofollow(dir)?;
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
        .map(|res| res.map(|e| e.path()))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(NsepError::UnsafePath(format!(
                "refusing to follow symlink during packaging: `{}`",
                path.display()
            )));
        }
        if meta.is_dir() {
            collect_regular_files_no_symlinks(root, &path, out, out_lower, limits, total_bytes)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).map_err(|_| {
                NsepError::UnsafePath(format!("path `{}` escapes source root", path.display()))
            })?;
            let mut segments = Vec::new();
            for comp in rel.components() {
                let seg = comp.as_os_str().to_str().ok_or_else(|| {
                    NsepError::UnsafePath(format!(
                        "non-UTF-8 filename `{}` is not permitted in capsule payloads",
                        path.display()
                    ))
                })?;
                if seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || seg.contains('/')
                    || seg.contains('\\')
                    || seg.chars().any(|c| c.is_control())
                {
                    return Err(NsepError::UnsafePath(format!(
                        "unsafe filename segment `{seg}` in source path `{}`",
                        path.display()
                    )));
                }
                segments.push(seg);
            }
            let rel_posix = segments.join("/");
            let normalized = normalize_relative_path(&rel_posix)?;
            if out.contains_key(&normalized) {
                return Err(NsepError::UnsafePath(format!(
                    "duplicate normalized path `{normalized}`"
                )));
            }
            if !out_lower.insert(normalized.to_ascii_lowercase()) {
                return Err(NsepError::UnsafePath(format!(
                    "case-conflicting source payload path `{normalized}`"
                )));
            }
            if out.len() >= limits.max_capsule_payload_count {
                return Err(NsepError::InvalidManifest(format!(
                    "source directory exceeds maximum payload count ({})",
                    limits.max_capsule_payload_count
                )));
            }
            let file_len = meta.len();
            validate_single_payload_size(
                file_len,
                limits.max_capsule_payload_file_bytes,
                &normalized,
            )?;
            *total_bytes = checked_accumulate_payload_bytes(
                *total_bytes,
                file_len,
                limits.max_capsule_total_bytes,
                &normalized,
            )?;
            out.insert(normalized, path);
        } else {
            return Err(NsepError::UnsafePath(format!(
                "unsupported non-regular filesystem object `{}`",
                path.display()
            )));
        }
    }
    Ok(())
}

pub(crate) fn ensure_regular_dir_no_symlink(path: &Path) -> Result<()> {
    ensure_dir_nofollow(path)
}

/// Validates that `path` exists as a regular directory without symlinks along intermediate
/// user-controlled components (`O_NOFOLLOW` on Unix).
pub fn ensure_existing_dir_nofollow(path: &Path) -> Result<()> {
    ensure_dir_nofollow(path)
}

#[cfg(test)]
mod audit_007_tests {
    use super::*;
    use crate::limits::STREAM_CHUNK_SIZE_BYTES;
    use crate::providers::LocalSoftwareKeyProvider;
    use sha2::{Digest, Sha256};
    use std::cell::Cell;
    use std::io::Write as _;

    fn write_large_deterministic_file(path: &Path, size_bytes: usize) -> String {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        let mut f = fs::File::create(path).expect("create large payload");
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        let mut remaining = size_bytes;
        let mut state: u64 = 0x1234_5678_9abc_def0;
        while remaining > 0 {
            let take = remaining.min(buf.len());
            for byte in &mut buf[..take] {
                state = state
                    .wrapping_mul(2862933555777941757)
                    .wrapping_add(3037000493);
                *byte = (state >> 32) as u8;
            }
            f.write_all(&buf[..take]).expect("write chunk");
            hasher.update(&buf[..take]);
            remaining -= take;
        }
        f.sync_all().expect("sync large payload");
        hex::encode(hasher.finalize())
    }

    #[test]
    fn pack_and_verify_stream_multi_megabyte_payload_in_64kib_chunks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src_dir = tmp.path().join("src");
        let cap_dir = tmp.path().join("capsule");
        let payload_len = 4 * 1024 * 1024 + 123;
        let expected_sha = write_large_deterministic_file(
            &src_dir.join("models").join("weights.bin"),
            payload_len,
        );

        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vendor-stream-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "nectrra-stream-vendor",
        )
        .expect("generate key");
        let mut store = TrustStore::new();
        store
            .add_key(vendor_key.trusted_record())
            .expect("register vendor key");

        let req = PackRequest {
            source_dir: src_dir,
            output_dir: cap_dir.clone(),
            application_id: "com.nectrra.stream-test".to_string(),
            vendor_id: "nectrra-stream-vendor".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "models/weights.bin".to_string(),
            )),
        };

        let limits = ResourceLimits::default();
        let mut pack_stats = Vec::new();
        let summary =
            pack_capsule_internal(&req, &vendor_key, &limits, Some(&mut pack_stats), None)
                .expect("pack large capsule");

        assert_eq!(summary.payload_count, 1);
        assert_eq!(pack_stats.len(), 1);
        assert_eq!(pack_stats[0].0, "models/weights.bin");
        assert!(pack_stats[0].1.chunks_read >= 64);
        assert_eq!(pack_stats[0].1.total_bytes, payload_len as u64);
        assert!(pack_stats[0].1.max_chunk_bytes <= STREAM_CHUNK_SIZE_BYTES);

        let mut verify_stats = Vec::new();
        let verified = verify_capsule_internal(
            &cap_dir,
            &store,
            None,
            false,
            &limits,
            Some(&mut verify_stats),
        )
        .expect("verify large capsule");

        assert_eq!(verified.manifest.payloads.len(), 1);
        assert_eq!(verified.manifest.payloads[0].sha256, expected_sha);
        assert_eq!(verified.manifest.payloads[0].size, payload_len as u64);
        assert_eq!(verify_stats.len(), 1);
        assert_eq!(verify_stats[0].0, "models/weights.bin");
        assert!(verify_stats[0].1.chunks_read >= 64);
        assert_eq!(verify_stats[0].1.total_bytes, payload_len as u64);
        assert!(verify_stats[0].1.max_chunk_bytes <= STREAM_CHUNK_SIZE_BYTES);
    }

    #[test]
    fn failed_pack_due_to_mid_stream_mutation_leaves_no_partial_capsule() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src_dir = tmp.path().join("src");
        let cap_dir = tmp.path().join("capsule-out");
        let payload_path = src_dir.join("weights.bin");
        let _ = write_large_deterministic_file(&payload_path, 256 * 1024);

        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vendor-mut-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "nectrra-mut-vendor",
        )
        .expect("generate key");

        let req = PackRequest {
            source_dir: src_dir,
            output_dir: cap_dir.clone(),
            application_id: "com.nectrra.mut-test".to_string(),
            vendor_id: "nectrra-mut-vendor".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "weights.bin".to_string(),
            )),
        };

        let mutated = Cell::new(false);
        let hook = |chunk_idx: u64| {
            if chunk_idx == 1 && !mutated.get() {
                mutated.set(true);
                let mut f = fs::OpenOptions::new()
                    .append(true)
                    .open(&payload_path)
                    .expect("append source during pack");
                f.write_all(&[0xCC; 128]).expect("write extra bytes");
                f.sync_all().expect("sync extra bytes");
            }
        };

        let err = pack_capsule_internal(
            &req,
            &vendor_key,
            &ResourceLimits::default(),
            None,
            Some(&hook),
        )
        .expect_err("mid-pack source modification must fail");
        assert!(matches!(err, NsepError::IntegrityFailure(_)), "got: {err}");
        assert!(
            !cap_dir.exists(),
            "new output directory `{}` must be removed after failed pack",
            cap_dir.display()
        );
    }
}
