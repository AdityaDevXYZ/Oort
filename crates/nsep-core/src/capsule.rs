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
    CapsuleManifest, EnterpriseApproval, ExecutionRequirements, LegacyEnterpriseApprovalV1,
    PayloadEntry,
};
use crate::providers::{
    validate_enclave_identity_and_challenge,
    validate_enclave_identity_and_challenge_with_trust_store_locked, EnclaveIdentityProvider,
    EnclaveInstanceIdentity, KeyCustodyProvider, LocalSoftwareEnclaveIdentityProvider,
};
use crate::signing::{
    inspect_dsse_envelope_strict, sign_bytes_dsse, sign_cbor_dsse, verify_and_decode_cbor_dsse,
    verify_dsse_envelope, CAPSULE_MANIFEST_PAYLOAD_TYPE,
    ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE, ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
};
use crate::trust::{KeyRole, TrustDomain, TrustStore, TrustedKeyRecord};
use crate::NSEP_PROTOCOL_VERSION;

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

/// Result of offline capsule verification.
#[derive(Debug, Clone, Serialize)]
pub struct VerifiedCapsule {
    /// Validated `CapsuleManifest` decoded strictly from `manifest.cbor`.
    pub manifest: CapsuleManifest,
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
}

/// Human-readable inspection summary of a capsule directory (for CLI `inspect`).
#[derive(Debug, Clone, Serialize)]
pub struct CapsuleInspection {
    /// Note clarifying canonical CBOR vs JSON display.
    pub encoding_note: String,
    /// `"sha256:<hex>"` digest of `manifest.cbor` on disk.
    pub manifest_digest: String,
    /// Decoded manifest contents.
    pub manifest: CapsuleManifest,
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

pub(crate) fn pack_capsule_internal(
    request: &PackRequest,
    vendor_signer: &dyn KeyCustodyProvider,
    limits: &ResourceLimits,
    #[cfg(test)] mut stats_out: Option<&mut Vec<(String, StreamStats)>>,
    #[cfg(test)] after_first_chunk: Option<AfterChunkHook<'_>>,
) -> Result<PackedCapsuleSummary> {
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
    payload_dir: PathBuf,
    payload_sha_dir: PathBuf,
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

    if !seen_manifest || !seen_payload || !seen_signatures || !seen_approvals {
        let mut missing = Vec::new();
        if !seen_manifest {
            missing.push("manifest.cbor");
        }
        if !seen_payload {
            missing.push("payload/");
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

    let manifest_path = capsule_dir.join("manifest.cbor");
    let signatures_dir = capsule_dir.join("signatures");
    let sig_path = signatures_dir.join("vendor.dsse.json");
    let payload_dir = capsule_dir.join("payload");
    let payload_sha_dir = payload_dir.join("sha256");
    let approvals_dir = capsule_dir.join("approvals");

    ensure_dir_nofollow(&signatures_dir)?;
    ensure_dir_nofollow(&payload_dir)?;
    ensure_dir_nofollow(&approvals_dir)?;

    let mut seen_vendor_sig = false;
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
        if name != "vendor.dsse.json" {
            return Err(NsepError::IntegrityFailure(format!(
                "unexpected entry `{name}` in signatures/ (expected only vendor.dsse.json)"
            )));
        }
        seen_vendor_sig = true;
    }
    if !seen_vendor_sig {
        return Err(NsepError::IntegrityFailure(format!(
            "missing required signatures/vendor.dsse.json in `{}`",
            capsule_dir.display()
        )));
    }

    let mut seen_sha256_dir = false;
    for entry in fs::read_dir(&payload_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(NsepError::UnsafePath(format!(
                "unexpected non-directory or symlink entry `{}` in payload/",
                path.display()
            )));
        }
        let name = entry.file_name().into_string().map_err(|os| {
            NsepError::UnsafePath(format!(
                "non-UTF-8 entry `{}` in payload/",
                os.to_string_lossy()
            ))
        })?;
        if name != "sha256" {
            return Err(NsepError::IntegrityFailure(format!(
                "unexpected directory `{name}` in payload/ (expected only payload/sha256)"
            )));
        }
        seen_sha256_dir = true;
    }
    if !seen_sha256_dir {
        return Err(NsepError::IntegrityFailure(format!(
            "missing required payload/sha256 directory in `{}`",
            capsule_dir.display()
        )));
    }
    ensure_dir_nofollow(&payload_sha_dir)?;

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
        payload_dir,
        payload_sha_dir,
        approval_paths,
    })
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

    let mut seen_blobs = 0usize;
    for entry in fs::read_dir(payload_sha_dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "unexpected non-regular or symlink entry `{}` in payload/sha256",
                path.display()
            )));
        }
        seen_blobs = seen_blobs
            .checked_add(1)
            .ok_or_else(|| NsepError::IntegrityFailure("payload blob count overflow".into()))?;
        if seen_blobs > limits.max_capsule_payload_count {
            return Err(NsepError::InvalidManifest(format!(
                "payload/sha256 contains more than {} blobs",
                limits.max_capsule_payload_count
            )));
        }
        let name = entry.file_name().into_string().map_err(|os| {
            NsepError::UnsafePath(format!(
                "non-UTF-8 filename `{}` in payload/sha256",
                os.to_string_lossy()
            ))
        })?;
        if validate_sha256_hex(&name).is_err() {
            return Err(NsepError::IntegrityFailure(format!(
                "malformed content-addressed payload filename `{name}` in payload/sha256"
            )));
        }
        if !expected_digests.contains(&name) {
            return Err(NsepError::IntegrityFailure(format!(
                "unreferenced payload blob `{name}` found in payload/sha256"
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

    let manifest: CapsuleManifest = from_canonical_cbor(&verified_sig.payload_bytes)?;
    manifest.validate()?;
    if manifest.payloads.len() > limits.max_capsule_payload_count {
        return Err(NsepError::InvalidManifest(format!(
            "manifest payload count {} exceeds maximum permitted ({})",
            manifest.payloads.len(),
            limits.max_capsule_payload_count
        )));
    }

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

    verify_capsule_payloads_and_blobs(
        &layout.payload_dir,
        &layout.payload_sha_dir,
        &manifest,
        limits,
        #[cfg(test)]
        stats_out,
    )?;

    let manifest_sha256 = sha256_hex(&verified_sig.payload_bytes);
    let capsule_digest = format!("sha256:{manifest_sha256}");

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

    if require_approval && verified_approvals.is_empty() {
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

    Ok(VerifiedCapsule {
        manifest,
        manifest_bytes: verified_sig.payload_bytes,
        manifest_sha256,
        capsule_digest,
        vendor_signers: matching_signers,
        verified_approvals,
        legacy_unbound_approvals,
    })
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
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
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
    let manifest: CapsuleManifest = from_canonical_cbor(&manifest_bytes)?;
    manifest.validate()?;
    if manifest.payloads.len() > limits.max_capsule_payload_count {
        return Err(NsepError::InvalidManifest(format!(
            "manifest payload count {} exceeds maximum permitted ({})",
            manifest.payloads.len(),
            limits.max_capsule_payload_count
        )));
    }

    verify_capsule_payloads_and_blobs(
        &layout.payload_dir,
        &layout.payload_sha_dir,
        &manifest,
        limits,
        #[cfg(test)]
        None,
    )?;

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

    Ok(CapsuleInspection {
        encoding_note: "Human-readable JSON projection with strict layout, manifest, and payload integrity checks (signatures unverified against TrustStore; run `verify` to authenticate).".to_string(),
        manifest_digest,
        manifest,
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
