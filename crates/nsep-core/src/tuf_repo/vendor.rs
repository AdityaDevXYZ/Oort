//! Vendor-side offline TUF v1.0.37 repository authoring, target bundling (`oort-capsule-bundle/v1`),
//! detached ceremony integration, transactional staging, and atomic publication.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::capsule::verify_capsule_with_policy;
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, create_private_temp_dir_nofollow, ensure_dir_nofollow,
    ensure_dir_tree_nofollow, ensure_private_dir_nofollow, open_dir_nofollow,
    open_regular_file_path_nofollow, path_parent_or_dot, read_bounded_regular_file_nofollow,
    read_optional_bounded_regular_file_nofollow, remove_regular_file_nofollow, sync_dir_nofollow,
    validate_new_dir_output_path_syntax, write_atomic_noclobber_nofollow,
    write_atomic_replace_nofollow, BoundedReadKind,
};
use crate::limits::{
    checked_accumulate_payload_bytes, validate_single_payload_size, ResourceLimits,
};
use crate::trust::TrustStore;
use crate::tuf_repo::keys::{
    collect_tuf_detached_signatures, prepare_tuf_signing_request, sign_tuf_request_with_key,
    LocalSoftwareTufKey, TufDetachedSignature, TufKeyRecord, TufSignatureEntry,
    TUF_DETACHED_SIG_FORMAT_VERSION,
};
use crate::tuf_repo::metadata::{
    parse_signed_tuf_json, verify_parsed_signatures, TufMetaFileDesc, TufRoleDefinition,
    TufRootMetadata, TufRootRoles, TufSnapshotMetadata, TufTargetFileDesc, TufTargetsMetadata,
    TufTimestampMetadata,
};
use crate::tuf_repo::{
    canonical_tuf_json_bytes, consistent_target_relative_path, sha256_hex_bytes,
    split_safe_relative_components, validate_tuf_repo_id, validate_tuf_role_name,
    validate_tuf_target_path, DualHashWriter, TufTimestamp, TUF_AUTHORED_SPEC_VERSION,
};

const AUTHOR_STATE_FORMAT: &str = "oort-tuf-author-state/v1";
const PUBLISH_TX_FORMAT: &str = "oort-tuf-publish-tx/v1";
const CAPSULE_BUNDLE_MAGIC: &[u8; 8] = b"OORTCAP1";
const CAPSULE_BUNDLE_EOF: &[u8; 8] = b"CAP1EOF!";

/// Authoring workspace configuration for [`init_offline_tuf_repository`].
#[derive(Debug, Clone)]
pub struct VendorRepoInitRequest {
    /// Logical repository identifier (safe filename segment, e.g. `"vendor-alpha-prod"`).
    pub repository_id: String,
    /// Vendor identifier owning releases distributed through this repository.
    pub vendor_id: String,
    /// Enable TUF §6.2 consistent snapshots (recommended `true`).
    pub consistent_snapshot: bool,
    /// Public key dictionary indexed by canonical `keyid`.
    pub keys: BTreeMap<String, TufKeyRecord>,
    /// Role threshold and key IDs for `root`.
    pub root_role: TufRoleDefinition,
    /// Role threshold and key IDs for `targets`.
    pub targets_role: TufRoleDefinition,
    /// Role threshold and key IDs for `snapshot`.
    pub snapshot_role: TufRoleDefinition,
    /// Role threshold and key IDs for `timestamp`.
    pub timestamp_role: TufRoleDefinition,
    /// ISO-8601 UTC expiration timestamp for initial `root`, `targets`, `snapshot`, `timestamp`.
    pub initial_expires_iso8601: String,
}

/// Summary returned by [`init_offline_tuf_repository`].
#[derive(Debug, Clone, Serialize)]
pub struct VendorRepoInitSummary {
    /// Initialized repository root directory.
    pub repo_dir: PathBuf,
    /// Repository ID.
    pub repository_id: String,
    /// Consistent snapshot setting.
    pub consistent_snapshot: bool,
    /// Initial Root version (`1`).
    pub root_version: u32,
}

/// Summary returned when registering a file or NSEP capsule bundle into the authoring state.
#[derive(Debug, Clone, Serialize)]
pub struct VendorTargetRegistrationSummary {
    /// Normalized TUF target path (`TARGETPATH`).
    pub target_path: String,
    /// Exact byte length.
    pub length: u64,
    /// Lowercase SHA-256 hex digest.
    pub sha256: String,
    /// Lowercase SHA-512 hex digest.
    pub sha512: String,
    /// Whether this target wraps an NSEP capsule bundle (`oort-capsule-bundle/v1`).
    pub is_oort_capsule_bundle: bool,
}

/// Authoritative authoring-state report for `oort-pkg repository inspect`.
#[derive(Debug, Clone, Serialize)]
pub struct VendorRepoInspectReport {
    /// Repository ID.
    pub repository_id: String,
    /// Vendor ID.
    pub vendor_id: String,
    /// Consistent snapshot setting.
    pub consistent_snapshot: bool,
    /// Current Root version.
    pub root_version: u32,
    /// Current Targets version.
    pub targets_version: u32,
    /// Current Snapshot version.
    pub snapshot_version: u32,
    /// Current Timestamp version.
    pub timestamp_version: u32,
    /// Registered targets (`path -> desc`).
    pub targets: BTreeMap<String, TufTargetFileDesc>,
    /// Whether published `metadata/` currently passes offline verification cleanly.
    pub published_metadata_present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VendorAuthorState {
    format_version: String,
    repository_id: String,
    vendor_id: String,
    consistent_snapshot: bool,
    root: TufRootMetadata,
    targets: TufTargetsMetadata,
    snapshot_version: u32,
    snapshot_expires: String,
    timestamp_version: u32,
    timestamp_expires: String,
    #[serde(default)]
    staged_target_files: BTreeMap<String, StagedTargetEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagedTargetEntry {
    staged_blob_name: String,
    length: u64,
    sha256: String,
    sha512: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishTransactionJournal {
    format_version: String,
    repository_id: String,
    in_progress: bool,
}

fn author_meta_dir(repo_dir: &Path) -> PathBuf {
    repo_dir.join(".oort-repo-author")
}

fn author_state_path(repo_dir: &Path) -> PathBuf {
    author_meta_dir(repo_dir).join("author_state.json")
}

fn author_blobs_dir(repo_dir: &Path) -> PathBuf {
    author_meta_dir(repo_dir).join("blobs")
}

fn repo_metadata_dir(repo_dir: &Path) -> PathBuf {
    repo_dir.join("metadata")
}

fn repo_targets_dir(repo_dir: &Path) -> PathBuf {
    repo_dir.join("targets")
}

fn repo_ceremony_dir(repo_dir: &Path) -> PathBuf {
    repo_dir.join("ceremony")
}

fn load_author_state(repo_dir: &Path, limits: &ResourceLimits) -> Result<VendorAuthorState> {
    let raw = read_bounded_regular_file_nofollow(
        &author_state_path(repo_dir),
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let state: VendorAuthorState = serde_json::from_slice(&raw)?;
    if state.format_version != AUTHOR_STATE_FORMAT {
        return Err(NsepError::TufInvalid(format!(
            "unsupported vendor author_state format `{}`",
            state.format_version
        )));
    }
    validate_tuf_repo_id(&state.repository_id)?;
    let _ = state.root.validate()?;
    let _ = state.targets.validate(limits)?;
    Ok(state)
}

fn save_author_state(repo_dir: &Path, state: &VendorAuthorState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state)?;
    write_atomic_replace_nofollow(&author_state_path(repo_dir), &bytes)?;
    sync_dir_nofollow(&author_meta_dir(repo_dir))
}

/// Initializes a clean offline TUF vendor repository workspace (`<repo_dir>/`).
///
/// Enforces strict role separation during vendor authoring (`root`, `targets`, `snapshot`, and
/// `timestamp` must not share identical keys) and refuses to overwrite an existing repository.
pub fn init_offline_tuf_repository(
    repo_dir: &Path,
    request: &VendorRepoInitRequest,
) -> Result<VendorRepoInitSummary> {
    validate_tuf_repo_id(&request.repository_id)?;
    if request.vendor_id.trim().is_empty() {
        return Err(NsepError::TufInvalid(
            "vendor_id must be non-empty".to_string(),
        ));
    }
    let _ = TufTimestamp::parse_rfc3339_utc(&request.initial_expires_iso8601)?;

    // Reject reusing identical signing keys across distinct top-level TUF roles during OORT authoring.
    enforce_author_role_key_separation(&[
        ("root", &request.root_role),
        ("targets", &request.targets_role),
        ("snapshot", &request.snapshot_role),
        ("timestamp", &request.timestamp_role),
    ])?;

    let root = TufRootMetadata {
        meta_type: "root".to_string(),
        spec_version: TUF_AUTHORED_SPEC_VERSION.to_string(),
        version: 1,
        expires: request.initial_expires_iso8601.clone(),
        consistent_snapshot: request.consistent_snapshot,
        keys: request.keys.clone(),
        roles: TufRootRoles {
            root: request.root_role.clone(),
            snapshot: request.snapshot_role.clone(),
            targets: request.targets_role.clone(),
            timestamp: request.timestamp_role.clone(),
            extra: BTreeMap::new(),
        },
        extra: BTreeMap::new(),
    };
    let _ = root.validate()?;

    let clean_repo = validate_new_dir_output_path_syntax(repo_dir)?;
    if clean_repo.exists() || fs::symlink_metadata(&clean_repo).is_ok() {
        if author_state_path(&clean_repo).exists() {
            return Err(NsepError::TufInvalid(format!(
                "TUF authoring repository already exists at `{}`",
                clean_repo.display()
            )));
        }
        ensure_dir_nofollow(&clean_repo)?;
    } else {
        check_no_intermediate_user_symlinks(path_parent_or_dot(&clean_repo))?;
        ensure_dir_tree_nofollow(&clean_repo, true)?;
    }

    ensure_private_dir_nofollow(&author_meta_dir(&clean_repo))?;
    ensure_private_dir_nofollow(&author_blobs_dir(&clean_repo))?;
    ensure_dir_tree_nofollow(&repo_metadata_dir(&clean_repo), true)?;
    ensure_dir_tree_nofollow(&repo_targets_dir(&clean_repo), true)?;
    ensure_dir_tree_nofollow(&repo_ceremony_dir(&clean_repo), true)?;

    let targets = TufTargetsMetadata {
        meta_type: "targets".to_string(),
        spec_version: TUF_AUTHORED_SPEC_VERSION.to_string(),
        version: 1,
        expires: request.initial_expires_iso8601.clone(),
        targets: BTreeMap::new(),
        delegations: None,
        extra: BTreeMap::new(),
    };

    let state = VendorAuthorState {
        format_version: AUTHOR_STATE_FORMAT.to_string(),
        repository_id: request.repository_id.clone(),
        vendor_id: request.vendor_id.clone(),
        consistent_snapshot: request.consistent_snapshot,
        root,
        targets,
        snapshot_version: 1,
        snapshot_expires: request.initial_expires_iso8601.clone(),
        timestamp_version: 1,
        timestamp_expires: request.initial_expires_iso8601.clone(),
        staged_target_files: BTreeMap::new(),
    };
    let state_bytes = serde_json::to_vec_pretty(&state)?;
    write_atomic_noclobber_nofollow(&author_state_path(&clean_repo), &state_bytes, false)?;
    sync_dir_nofollow(&author_meta_dir(&clean_repo))?;

    Ok(VendorRepoInitSummary {
        repo_dir: clean_repo,
        repository_id: request.repository_id.clone(),
        consistent_snapshot: request.consistent_snapshot,
        root_version: 1,
    })
}

fn enforce_author_role_key_separation(roles: &[(&str, &TufRoleDefinition)]) -> Result<()> {
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for (role_name, def) in roles {
        for kid in &def.keyids {
            if let Some(other_role) = seen.insert(kid.as_str(), *role_name) {
                return Err(NsepError::TrustViolation(format!(
                    "keyid `{kid}` cannot be shared between TUF roles `{other_role}` and `{role_name}` in vendor authoring"
                )));
            }
        }
    }
    Ok(())
}

/// Inspects vendor repository state safely without modifying files.
pub fn inspect_vendor_tuf_repository(repo_dir: &Path) -> Result<VendorRepoInspectReport> {
    let limits = ResourceLimits::default();
    let state = load_author_state(repo_dir, &limits)?;
    let published_metadata_present = repo_metadata_dir(repo_dir).join("timestamp.json").exists();
    Ok(VendorRepoInspectReport {
        repository_id: state.repository_id,
        vendor_id: state.vendor_id,
        consistent_snapshot: state.consistent_snapshot,
        root_version: state.root.version,
        targets_version: state.targets.version,
        snapshot_version: state.snapshot_version,
        timestamp_version: state.timestamp_version,
        targets: state.targets.targets,
        published_metadata_present,
    })
}

/// Reads only the public `root` metadata definition from `.oort-repo-author/author_state.json`.
/// Never contains or returns any private signing key material.
pub fn read_vendor_tuf_root_definition(repo_dir: &Path) -> Result<TufRootMetadata> {
    let limits = ResourceLimits::default();
    let state = load_author_state(repo_dir, &limits)?;
    Ok(state.root)
}

/// Streams a verified regular file into `.oort-repo-author/blobs/` and registers it in TUF `targets`.
pub fn add_file_target_to_repo(
    repo_dir: &Path,
    source_file: &Path,
    target_path: &str,
    custom_metadata: Option<BTreeMap<String, serde_json::Value>>,
    limits: &ResourceLimits,
) -> Result<VendorTargetRegistrationSummary> {
    limits.validate()?;
    let norm_path = validate_tuf_target_path(target_path)?;
    let mut state = load_author_state(repo_dir, limits)?;
    if state.targets.targets.len() >= limits.max_tuf_target_count
        && !state.targets.targets.contains_key(&norm_path)
    {
        return Err(NsepError::TufInvalid(format!(
            "cannot exceed max_tuf_target_count {}",
            limits.max_tuf_target_count
        )));
    }

    let mut src = open_regular_file_path_nofollow(source_file)?;
    let src_len = src.metadata()?.len();
    validate_single_payload_size(src_len, limits.max_tuf_target_bytes, &norm_path)?;

    let blobs_dir = author_blobs_dir(repo_dir);
    ensure_private_dir_nofollow(&blobs_dir)?;
    let tmp = create_private_temp_dir_nofollow(&blobs_dir, ".blob-tmp-")?;
    let tmp_blob = tmp.path().join("blob.bin");
    let dst = File::create(&tmp_blob)?;

    let (copied_bytes, sha256, sha512) =
        stream_copy_dual_hash(&mut src, dst, src_len, limits, &norm_path)?;
    let blob_name = format!("{sha256}.blob");
    let final_blob = blobs_dir.join(&blob_name);
    if !final_blob.exists() {
        fs::rename(&tmp_blob, &final_blob)?;
        sync_dir_nofollow(&blobs_dir)?;
    }

    let mut hashes = BTreeMap::new();
    hashes.insert("sha256".to_string(), sha256.clone());
    hashes.insert("sha512".to_string(), sha512.clone());

    state.targets.targets.insert(
        norm_path.clone(),
        TufTargetFileDesc {
            length: copied_bytes,
            hashes,
            custom: custom_metadata,
        },
    );
    state.staged_target_files.insert(
        norm_path.clone(),
        StagedTargetEntry {
            staged_blob_name: blob_name,
            length: copied_bytes,
            sha256: sha256.clone(),
            sha512: sha512.clone(),
        },
    );
    save_author_state(repo_dir, &state)?;

    Ok(VendorTargetRegistrationSummary {
        target_path: norm_path,
        length: copied_bytes,
        sha256,
        sha512,
        is_oort_capsule_bundle: false,
    })
}

/// Verifies an offline NSEP capsule directory against `trust_store`, packages it into a
/// deterministic canonical single-file `oort-capsule-bundle/v1` archive via bounded 64 KiB
/// streaming, and registers it with authenticated NSEP metadata inside `targets`.
pub fn add_capsule_bundle_target_to_repo(
    repo_dir: &Path,
    capsule_dir: &Path,
    trust_store: &TrustStore,
    target_path: Option<&str>,
    limits: &ResourceLimits,
) -> Result<VendorTargetRegistrationSummary> {
    limits.validate()?;
    let state = load_author_state(repo_dir, limits)?;
    let verified = verify_capsule_with_policy(
        capsule_dir,
        trust_store,
        None,
        None,
        &crate::capsule::OfflineVerificationPolicy::default(),
        limits,
    )?;
    if verified.manifest.vendor_id != state.vendor_id {
        return Err(NsepError::TrustViolation(format!(
            "capsule vendor_id `{}` does not match repository vendor_id `{}`",
            verified.manifest.vendor_id, state.vendor_id
        )));
    }

    let default_target = format!(
        "{}/{}/v{}-{}.oortcap",
        verified.manifest.vendor_id,
        verified.manifest.application_id,
        verified.manifest.release_sequence,
        &verified.manifest_sha256[..12],
    );
    let chosen_target = target_path.unwrap_or(&default_target);
    let norm_target = validate_tuf_target_path(chosen_target)?;

    let blobs_dir = author_blobs_dir(repo_dir);
    ensure_private_dir_nofollow(&blobs_dir)?;
    let tmp = create_private_temp_dir_nofollow(&blobs_dir, ".cap-tmp-")?;
    let archive_path = tmp.path().join("capsule.oortcap");
    pack_oort_capsule_bundle(capsule_dir, &archive_path, limits)?;

    let mut custom = BTreeMap::new();
    custom.insert(
        "oort_capsule".to_string(),
        serde_json::json!({
            "bundle_format": "oort-capsule-bundle/v1",
            "protocol_version": verified.protocol_version(),
            "sealing_mode": verified.sealing_mode,
            "vendor_id": verified.manifest.vendor_id,
            "application_id": verified.manifest.application_id,
            "application_version": verified.manifest.application_version,
            "release_sequence": verified.manifest.release_sequence,
            "capsule_digest": verified.capsule_digest,
            "manifest_sha256": verified.manifest_sha256,
        }),
    );

    let mut reg =
        add_file_target_to_repo(repo_dir, &archive_path, &norm_target, Some(custom), limits)?;
    reg.is_oort_capsule_bundle = true;
    Ok(reg)
}

/// Removes a registered target from pending vendor `targets` metadata.
pub fn remove_target_from_repo(repo_dir: &Path, target_path: &str) -> Result<bool> {
    let limits = ResourceLimits::default();
    let norm_path = validate_tuf_target_path(target_path)?;
    let mut state = load_author_state(repo_dir, &limits)?;
    let removed = state.targets.targets.remove(&norm_path).is_some();
    state.staged_target_files.remove(&norm_path);
    if removed {
        save_author_state(repo_dir, &state)?;
    }
    Ok(removed)
}

/// Prepares next unsigned role JSON or ceremony sign-request (increments role version if `bump_version`).
///
/// Updates `author_state` root keys/thresholds when `new_root_update` is provided (for Root rotation).
pub fn prepare_vendor_role_metadata(
    repo_dir: &Path,
    role_name: &str,
    expires_iso8601: Option<&str>,
    bump_version: bool,
    updated_keys: Option<BTreeMap<String, TufKeyRecord>>,
    updated_roles: Option<TufRootRoles>,
) -> Result<Vec<u8>> {
    prepare_vendor_role_metadata_with_refs(
        repo_dir,
        role_name,
        expires_iso8601,
        bump_version,
        updated_keys,
        updated_roles,
        None,
        None,
    )
}

/// Variant of [`prepare_vendor_role_metadata`] accepting optional pre-signed `targets` / `snapshot`
/// JSON bytes when conducting an end-to-end detached ceremony prior to repository publication.
#[allow(clippy::too_many_arguments)]
pub fn prepare_vendor_role_metadata_with_refs(
    repo_dir: &Path,
    role_name: &str,
    expires_iso8601: Option<&str>,
    bump_version: bool,
    updated_keys: Option<BTreeMap<String, TufKeyRecord>>,
    updated_roles: Option<TufRootRoles>,
    targets_signed_bytes: Option<&[u8]>,
    snapshot_signed_bytes: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let limits = ResourceLimits::default();
    let mut state = load_author_state(repo_dir, &limits)?;
    let role = validate_tuf_role_name(role_name)?;

    if let Some(exp) = expires_iso8601 {
        let _ = TufTimestamp::parse_rfc3339_utc(exp)?;
    }

    let signed_val = match role.as_str() {
        "root" => {
            if bump_version {
                state.root.version = state
                    .root
                    .version
                    .checked_add(1)
                    .ok_or_else(|| NsepError::TufInvalid("root version u32 overflow".into()))?;
            }
            if let Some(exp) = expires_iso8601 {
                state.root.expires = exp.to_string();
            }
            if let Some(k) = updated_keys {
                state.root.keys = k;
            }
            if let Some(r) = updated_roles {
                enforce_author_role_key_separation(&[
                    ("root", &r.root),
                    ("targets", &r.targets),
                    ("snapshot", &r.snapshot),
                    ("timestamp", &r.timestamp),
                ])?;
                state.root.roles = r;
            }
            let _ = state.root.validate()?;
            serde_json::to_value(&state.root)?
        }
        "targets" => {
            if bump_version {
                state.targets.version =
                    state.targets.version.checked_add(1).ok_or_else(|| {
                        NsepError::TufInvalid("targets version u32 overflow".into())
                    })?;
            }
            if let Some(exp) = expires_iso8601 {
                state.targets.expires = exp.to_string();
            }
            let _ = state.targets.validate(&limits)?;
            serde_json::to_value(&state.targets)?
        }
        "snapshot" => {
            if bump_version {
                state.snapshot_version = state
                    .snapshot_version
                    .checked_add(1)
                    .ok_or_else(|| NsepError::TufInvalid("snapshot version u32 overflow".into()))?;
            }
            if let Some(exp) = expires_iso8601 {
                state.snapshot_expires = exp.to_string();
            }
            let (t_len, t_hashes) = if let Some(raw_targets) = targets_signed_bytes {
                let parsed = parse_signed_tuf_json::<TufTargetsMetadata>(raw_targets, "targets")?;
                if parsed.typed.version != state.targets.version {
                    return Err(NsepError::TufInvalid(format!(
                        "provided signed targets version {} != expected {}",
                        parsed.typed.version, state.targets.version
                    )));
                }
                (
                    Some(raw_targets.len() as u64),
                    Some(single_sha256_map(raw_targets)),
                )
            } else {
                let targets_signed_path =
                    repo_metadata_dir(repo_dir).join(if state.consistent_snapshot {
                        format!("{}.targets.json", state.targets.version)
                    } else {
                        "targets.json".to_string()
                    });
                read_optional_bounded_regular_file_nofollow(
                    &targets_signed_path,
                    limits.max_tuf_metadata_bytes,
                    BoundedReadKind::TufMetadata,
                )?
                .map(|b| (Some(b.len() as u64), Some(single_sha256_map(&b))))
                .unwrap_or((None, None))
            };
            let mut meta = BTreeMap::new();
            meta.insert(
                "targets.json".to_string(),
                TufMetaFileDesc {
                    version: state.targets.version,
                    length: t_len,
                    hashes: t_hashes,
                    extra: BTreeMap::new(),
                },
            );
            let snap = TufSnapshotMetadata {
                meta_type: "snapshot".to_string(),
                spec_version: TUF_AUTHORED_SPEC_VERSION.to_string(),
                version: state.snapshot_version,
                expires: state.snapshot_expires.clone(),
                meta,
                extra: BTreeMap::new(),
            };
            let _ = snap.validate()?;
            serde_json::to_value(&snap)?
        }
        "timestamp" => {
            if bump_version {
                state.timestamp_version =
                    state.timestamp_version.checked_add(1).ok_or_else(|| {
                        NsepError::TufInvalid("timestamp version u32 overflow".into())
                    })?;
            }
            if let Some(exp) = expires_iso8601 {
                state.timestamp_expires = exp.to_string();
            }
            let snap_bytes = if let Some(raw_snap) = snapshot_signed_bytes {
                let parsed = parse_signed_tuf_json::<TufSnapshotMetadata>(raw_snap, "snapshot")?;
                if parsed.typed.version != state.snapshot_version {
                    return Err(NsepError::TufInvalid(format!(
                        "provided signed snapshot version {} != expected {}",
                        parsed.typed.version, state.snapshot_version
                    )));
                }
                raw_snap.to_vec()
            } else {
                let snap_signed_path =
                    repo_metadata_dir(repo_dir).join(if state.consistent_snapshot {
                        format!("{}.snapshot.json", state.snapshot_version)
                    } else {
                        "snapshot.json".to_string()
                    });
                read_optional_bounded_regular_file_nofollow(
                    &snap_signed_path,
                    limits.max_tuf_metadata_bytes,
                    BoundedReadKind::TufMetadata,
                )?
                .ok_or_else(|| {
                    NsepError::TufUnavailable(format!(
                        "cannot prepare timestamp before signed snapshot exists at `{}` (or pass --snapshot-file)",
                        snap_signed_path.display()
                    ))
                })?
            };
            let mut meta = BTreeMap::new();
            meta.insert(
                "snapshot.json".to_string(),
                TufMetaFileDesc {
                    version: state.snapshot_version,
                    length: Some(snap_bytes.len() as u64),
                    hashes: Some(single_sha256_map(&snap_bytes)),
                    extra: BTreeMap::new(),
                },
            );
            let ts = TufTimestampMetadata {
                meta_type: "timestamp".to_string(),
                spec_version: TUF_AUTHORED_SPEC_VERSION.to_string(),
                version: state.timestamp_version,
                expires: state.timestamp_expires.clone(),
                meta,
                extra: BTreeMap::new(),
            };
            let _ = ts.validate()?;
            serde_json::to_value(&ts)?
        }
        other => {
            return Err(NsepError::TufInvalid(format!(
                "unsupported role `{other}` for `prepare_vendor_role_metadata`"
            )));
        }
    };

    save_author_state(repo_dir, &state)?;
    let env = serde_json::json!({
        "signatures": [],
        "signed": signed_val,
    });
    Ok(serde_json::to_vec_pretty(&env)?)
}

fn single_sha256_map(bytes: &[u8]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert("sha256".to_string(), sha256_hex_bytes(bytes));
    map
}

/// Options supplying keys or detached ceremony envelopes to [`publish_vendor_tuf_repository`].
#[derive(Debug, Default)]
pub struct PublishRepoCredentials<'a> {
    /// Optional direct signing keys for `root` (needed when signing new/rotated root directly).
    pub root_keys: &'a [&'a LocalSoftwareTufKey],
    /// Optional prior `root` keys when publishing a rotated `root` version > 1 directly.
    pub prior_root_keys: &'a [&'a LocalSoftwareTufKey],
    /// Optional direct signing keys for `targets`.
    pub targets_keys: &'a [&'a LocalSoftwareTufKey],
    /// Optional direct signing keys for `snapshot`.
    pub snapshot_keys: &'a [&'a LocalSoftwareTufKey],
    /// Optional direct signing keys for `timestamp`.
    pub timestamp_keys: &'a [&'a LocalSoftwareTufKey],
    /// Optional pre-signed raw JSON bytes (from detached offline ceremony `collect-signatures`), keyed by role (`"root"`, `"targets"`, `"snapshot"`, `"timestamp"`).
    pub pre_signed_roles: BTreeMap<String, Vec<u8>>,
    /// When `true`, increments `targets`, `snapshot`, and `timestamp` versions if already published.
    pub bump_versions: bool,
}

/// Summary produced after publishing a complete signed offline TUF repository.
#[derive(Debug, Clone, Serialize)]
pub struct VendorPublishSummary {
    /// Repository directory (`<repo_dir>/`).
    pub repo_dir: PathBuf,
    /// Repository ID.
    pub repository_id: String,
    /// Consistent snapshot setting.
    pub consistent_snapshot: bool,
    /// Published Root version.
    pub root_version: u32,
    /// Published Targets version.
    pub targets_version: u32,
    /// Published Snapshot version.
    pub snapshot_version: u32,
    /// Published Timestamp version.
    pub timestamp_version: u32,
    /// Published target count.
    pub target_count: usize,
}

/// Atomically signs/collects and publishes complete TUF repository (`root`, `targets`, `snapshot`,
/// `timestamp`, and target artifacts) into `<repo_dir>/{metadata,targets}` cleanly.
pub fn publish_vendor_tuf_repository(
    repo_dir: &Path,
    creds: &PublishRepoCredentials<'_>,
    limits: &ResourceLimits,
) -> Result<VendorPublishSummary> {
    limits.validate()?;
    let mut state = load_author_state(repo_dir, limits)?;

    if creds.bump_versions && repo_metadata_dir(repo_dir).join("timestamp.json").exists() {
        state.targets.version = state
            .targets
            .version
            .checked_add(1)
            .ok_or_else(|| NsepError::TufInvalid("targets version u32 overflow".into()))?;
        state.snapshot_version = state
            .snapshot_version
            .checked_add(1)
            .ok_or_else(|| NsepError::TufInvalid("snapshot version u32 overflow".into()))?;
        state.timestamp_version = state
            .timestamp_version
            .checked_add(1)
            .ok_or_else(|| NsepError::TufInvalid("timestamp version u32 overflow".into()))?;
    }

    // Validate all declared targets exist in staging blobs and match exact SHA-256 / SHA-512 / size before writing anything.
    for (t_path, desc) in &state.targets.targets {
        let staged = state.staged_target_files.get(t_path).ok_or_else(|| {
            NsepError::TufUnavailable(format!(
                "registered target `{t_path}` has no staged blob in vendor author state"
            ))
        })?;
        let blob_path = author_blobs_dir(repo_dir).join(&staged.staged_blob_name);
        let mut f = open_regular_file_path_nofollow(&blob_path)?;
        let (actual_len, actual_sha256, actual_sha512) = stream_hash_regular_file(&mut f, limits)?;
        if actual_len != desc.length
            || desc.sha256_hex() != Some(actual_sha256.as_str())
            || staged.sha512 != actual_sha512
        {
            return Err(NsepError::TufInvalid(format!(
                "staged target blob `{t_path}` failed integrity verification before publish"
            )));
        }
    }

    // 1. Obtain & strictly verify signed Root JSON.
    let root_bytes = if let Some(pre) = creds.pre_signed_roles.get("root") {
        let parsed = parse_signed_tuf_json::<TufRootMetadata>(pre, "root")?;
        let _ = parsed.typed.validate()?;
        if parsed.typed.version != state.root.version {
            return Err(NsepError::TufInvalid(format!(
                "pre-signed root version {} != author_state root version {}",
                parsed.typed.version, state.root.version
            )));
        }
        verify_parsed_signatures(
            "root(self)",
            &parsed,
            parsed.typed.roles.root.threshold,
            &parsed.typed.roles.root.keyids,
            &parsed.typed.keys,
        )?;
        // Also verify against prior root if version > 1 and prior root was already published.
        if parsed.typed.version > 1 {
            let prev_path =
                repo_metadata_dir(repo_dir).join(format!("{}.root.json", parsed.typed.version - 1));
            if let Some(prev_raw) = read_optional_bounded_regular_file_nofollow(
                &prev_path,
                limits.max_tuf_root_bytes,
                BoundedReadKind::TufMetadata,
            )? {
                let prev = parse_signed_tuf_json::<TufRootMetadata>(&prev_raw, "prior_root")?;
                verify_parsed_signatures(
                    "root(prior)",
                    &parsed,
                    prev.typed.roles.root.threshold,
                    &prev.typed.roles.root.keyids,
                    &prev.typed.keys,
                )?;
            }
        }
        pre.clone()
    } else {
        let root_val = serde_json::to_value(&state.root)?;
        let raw_unsigned = serde_json::to_vec(&root_val)?;
        if state.root.version > 1 {
            let prev_path =
                repo_metadata_dir(repo_dir).join(format!("{}.root.json", state.root.version - 1));
            if let Some(prev_raw) = read_optional_bounded_regular_file_nofollow(
                &prev_path,
                limits.max_tuf_root_bytes,
                BoundedReadKind::TufMetadata,
            )? {
                let prev = parse_signed_tuf_json::<TufRootMetadata>(&prev_raw, "prior_root")?;
                let mut auth_union: Vec<String> = Vec::new();
                let mut seen_auth = BTreeSet::new();
                for k in prev
                    .typed
                    .roles
                    .root
                    .keyids
                    .iter()
                    .chain(state.root.roles.root.keyids.iter())
                {
                    if seen_auth.insert(k.as_str()) {
                        auth_union.push(k.clone());
                    }
                }
                let req = prepare_tuf_signing_request(None, &raw_unsigned, 1, &auth_union)?;
                let mut signers: Vec<&LocalSoftwareTufKey> = Vec::new();
                let mut seen_signer = BTreeSet::new();
                for k in creds.prior_root_keys.iter().chain(creds.root_keys.iter()) {
                    if seen_signer.insert(k.key_id()) {
                        signers.push(*k);
                    }
                }
                let mut frags = Vec::new();
                for key in signers {
                    if seen_auth.contains(key.key_id()) {
                        frags.push(sign_tuf_request_with_key(&req, key, false)?);
                    }
                }
                crate::tuf_repo::keys::collect_tuf_rotated_root_signatures(
                    &prev.typed.keys,
                    &prev.typed.roles.root.keyids,
                    prev.typed.roles.root.threshold,
                    &raw_unsigned,
                    &frags,
                )?
            } else {
                let mut signers: Vec<&LocalSoftwareTufKey> = Vec::new();
                signers.extend_from_slice(creds.prior_root_keys);
                signers.extend_from_slice(creds.root_keys);
                sign_role_json_directly(
                    &root_val,
                    &signers,
                    &state.root.keys,
                    &state.root.roles.root,
                    "root",
                )?
            }
        } else {
            let mut signers: Vec<&LocalSoftwareTufKey> = Vec::new();
            signers.extend_from_slice(creds.prior_root_keys);
            signers.extend_from_slice(creds.root_keys);
            sign_role_json_directly(
                &root_val,
                &signers,
                &state.root.keys,
                &state.root.roles.root,
                "root",
            )?
        }
    };

    // 2. Obtain & strictly verify signed Targets JSON.
    let targets_bytes = if let Some(pre) = creds.pre_signed_roles.get("targets") {
        let parsed = parse_signed_tuf_json::<TufTargetsMetadata>(pre, "targets")?;
        let _ = parsed.typed.validate(limits)?;
        if parsed.typed.version != state.targets.version {
            return Err(NsepError::TufInvalid(format!(
                "pre-signed targets version {} != expected {}",
                parsed.typed.version, state.targets.version
            )));
        }
        verify_parsed_signatures(
            "targets",
            &parsed,
            state.root.roles.targets.threshold,
            &state.root.roles.targets.keyids,
            &state.root.keys,
        )?;
        pre.clone()
    } else {
        let targets_val = serde_json::to_value(&state.targets)?;
        sign_role_json_directly(
            &targets_val,
            creds.targets_keys,
            &state.root.keys,
            &state.root.roles.targets,
            "targets",
        )?
    };

    // 3. Build, obtain & verify Snapshot JSON pinning exact signed targets length & hashes.
    let snapshot_bytes = if let Some(pre) = creds.pre_signed_roles.get("snapshot") {
        let parsed = parse_signed_tuf_json::<TufSnapshotMetadata>(pre, "snapshot")?;
        let _ = parsed.typed.validate()?;
        if parsed.typed.version != state.snapshot_version {
            return Err(NsepError::TufInvalid(format!(
                "pre-signed snapshot version {} != expected {}",
                parsed.typed.version, state.snapshot_version
            )));
        }
        let t_desc = parsed.typed.targets_desc()?;
        if t_desc.version != state.targets.version {
            return Err(NsepError::TufInvalid(
                "pre-signed snapshot targets version mismatch".to_string(),
            ));
        }
        t_desc.verify_raw_bytes(&targets_bytes, "targets.json")?;
        verify_parsed_signatures(
            "snapshot",
            &parsed,
            state.root.roles.snapshot.threshold,
            &state.root.roles.snapshot.keyids,
            &state.root.keys,
        )?;
        pre.clone()
    } else {
        let mut meta = BTreeMap::new();
        meta.insert(
            "targets.json".to_string(),
            TufMetaFileDesc {
                version: state.targets.version,
                length: Some(targets_bytes.len() as u64),
                hashes: Some(single_sha256_map(&targets_bytes)),
                extra: BTreeMap::new(),
            },
        );
        let snap = TufSnapshotMetadata {
            meta_type: "snapshot".to_string(),
            spec_version: TUF_AUTHORED_SPEC_VERSION.to_string(),
            version: state.snapshot_version,
            expires: state.snapshot_expires.clone(),
            meta,
            extra: BTreeMap::new(),
        };
        let snap_val = serde_json::to_value(&snap)?;
        sign_role_json_directly(
            &snap_val,
            creds.snapshot_keys,
            &state.root.keys,
            &state.root.roles.snapshot,
            "snapshot",
        )?
    };

    // 4. Build, obtain & verify Timestamp JSON pinning exact signed snapshot length & hashes.
    let timestamp_bytes = if let Some(pre) = creds.pre_signed_roles.get("timestamp") {
        let parsed = parse_signed_tuf_json::<TufTimestampMetadata>(pre, "timestamp")?;
        let (_exp, snap_desc) = parsed.typed.validate()?;
        if parsed.typed.version != state.timestamp_version {
            return Err(NsepError::TufInvalid(format!(
                "pre-signed timestamp version {} != expected {}",
                parsed.typed.version, state.timestamp_version
            )));
        }
        if snap_desc.version != state.snapshot_version {
            return Err(NsepError::TufInvalid(
                "pre-signed timestamp snapshot version mismatch".to_string(),
            ));
        }
        snap_desc.verify_raw_bytes(&snapshot_bytes, "snapshot.json")?;
        verify_parsed_signatures(
            "timestamp",
            &parsed,
            state.root.roles.timestamp.threshold,
            &state.root.roles.timestamp.keyids,
            &state.root.keys,
        )?;
        pre.clone()
    } else {
        let mut meta = BTreeMap::new();
        meta.insert(
            "snapshot.json".to_string(),
            TufMetaFileDesc {
                version: state.snapshot_version,
                length: Some(snapshot_bytes.len() as u64),
                hashes: Some(single_sha256_map(&snapshot_bytes)),
                extra: BTreeMap::new(),
            },
        );
        let ts = TufTimestampMetadata {
            meta_type: "timestamp".to_string(),
            spec_version: TUF_AUTHORED_SPEC_VERSION.to_string(),
            version: state.timestamp_version,
            expires: state.timestamp_expires.clone(),
            meta,
            extra: BTreeMap::new(),
        };
        let ts_val = serde_json::to_value(&ts)?;
        sign_role_json_directly(
            &ts_val,
            creds.timestamp_keys,
            &state.root.keys,
            &state.root.roles.timestamp,
            "timestamp",
        )?
    };

    // 5. Commit targets & metadata atomically (write targets & immutable versioned metadata BEFORE
    // committing `timestamp.json` last so partial crashes never publish incomplete chain).
    let tx_path = author_meta_dir(repo_dir).join(".publish_tx.json");
    let tx = PublishTransactionJournal {
        format_version: PUBLISH_TX_FORMAT.to_string(),
        repository_id: state.repository_id.clone(),
        in_progress: true,
    };
    write_atomic_replace_nofollow(&tx_path, &serde_json::to_vec_pretty(&tx)?)?;
    sync_dir_nofollow(&author_meta_dir(repo_dir))?;

    let meta_dir = repo_metadata_dir(repo_dir);
    let targets_dir = repo_targets_dir(repo_dir);
    ensure_dir_tree_nofollow(&meta_dir, true)?;
    ensure_dir_tree_nofollow(&targets_dir, true)?;

    // Stage and atomically publish target files per TUF §6.2.
    for (t_path, staged) in &state.staged_target_files {
        let rel =
            consistent_target_relative_path(t_path, &staged.sha256, state.consistent_snapshot)?;
        let (dirs, leaf) = split_safe_relative_components(&rel)?;
        let mut cur_dir = targets_dir.clone();
        for d in dirs {
            cur_dir.push(d);
        }
        ensure_dir_tree_nofollow(&cur_dir, false)?;
        let dest_path = cur_dir.join(leaf);
        if !(state.consistent_snapshot && dest_path.exists()) {
            let blob_path = author_blobs_dir(repo_dir).join(&staged.staged_blob_name);
            copy_regular_blob_atomic(
                &blob_path,
                &dest_path,
                staged.length,
                &staged.sha256,
                limits,
            )?;
        }
    }

    // Write versioned root (<N>.root.json) and top-level metadata BEFORE timestamp.json.
    write_atomic_replace_nofollow(
        &meta_dir.join(format!("{}.root.json", state.root.version)),
        &root_bytes,
    )?;
    if state.root.version == 1 {
        write_atomic_replace_nofollow(&meta_dir.join("root.json"), &root_bytes)?;
    }

    let targets_fname = if state.consistent_snapshot {
        format!("{}.targets.json", state.targets.version)
    } else {
        "targets.json".to_string()
    };
    let snapshot_fname = if state.consistent_snapshot {
        format!("{}.snapshot.json", state.snapshot_version)
    } else {
        "snapshot.json".to_string()
    };
    write_atomic_replace_nofollow(&meta_dir.join(targets_fname), &targets_bytes)?;
    write_atomic_replace_nofollow(&meta_dir.join(snapshot_fname), &snapshot_bytes)?;
    sync_dir_nofollow(&meta_dir)?;

    // Final commit point: publish unversioned `timestamp.json` referencing verified snapshot.
    write_atomic_replace_nofollow(&meta_dir.join("timestamp.json"), &timestamp_bytes)?;
    sync_dir_nofollow(&meta_dir)?;

    save_author_state(repo_dir, &state)?;
    remove_regular_file_nofollow(&tx_path)?;
    sync_dir_nofollow(&author_meta_dir(repo_dir))?;

    Ok(VendorPublishSummary {
        repo_dir: repo_dir.to_path_buf(),
        repository_id: state.repository_id,
        consistent_snapshot: state.consistent_snapshot,
        root_version: state.root.version,
        targets_version: state.targets.version,
        snapshot_version: state.snapshot_version,
        timestamp_version: state.timestamp_version,
        target_count: state.targets.targets.len(),
    })
}

fn sign_role_json_directly(
    signed_val: &serde_json::Value,
    keys: &[&LocalSoftwareTufKey],
    trusted_keys: &BTreeMap<String, TufKeyRecord>,
    role_def: &TufRoleDefinition,
    role_name: &str,
) -> Result<Vec<u8>> {
    let raw_unsigned = serde_json::to_vec(signed_val)?;
    let req =
        prepare_tuf_signing_request(None, &raw_unsigned, role_def.threshold, &role_def.keyids)?;
    let mut frags: Vec<TufDetachedSignature> = Vec::new();
    let mut used = BTreeSet::new();
    for key in keys {
        if role_def.keyids.iter().any(|k| k == key.key_id()) && used.insert(key.key_id()) {
            frags.push(sign_tuf_request_with_key(&req, key, false)?);
        }
    }
    if frags.len() < role_def.threshold as usize {
        return Err(NsepError::TufInvalid(format!(
            "missing private signing keys for vendor role `{role_name}`: signed {}, required {}",
            frags.len(),
            role_def.threshold
        )));
    }
    let mut sig_entries: Vec<TufSignatureEntry> = frags
        .iter()
        .map(|f| {
            debug_assert_eq!(f.format_version, TUF_DETACHED_SIG_FORMAT_VERSION);
            TufSignatureEntry {
                keyid: f.key_id.clone(),
                sig: f.sig_hex.clone(),
            }
        })
        .collect();
    sig_entries.sort_by(|a, b| a.keyid.cmp(&b.keyid));
    collect_tuf_detached_signatures(
        &raw_unsigned,
        trusted_keys,
        &role_def.keyids,
        role_def.threshold,
        &frags,
    )
}

/// Verifies that an authored/published repository directory has a valid published metadata chain,
/// zero incomplete publish transaction journal, and every target blob matching its TUF hashes.
pub fn verify_published_vendor_tuf_repository(
    repo_dir: &Path,
    trusted_epoch_s: Option<u64>,
    limits: &ResourceLimits,
) -> Result<crate::tuf_repo::VerifiedTufBundle> {
    let tx_path = author_meta_dir(repo_dir).join(".publish_tx.json");
    if tx_path.exists() {
        return Err(NsepError::TufInvalid(format!(
            "incomplete publish transaction journal present at `{}`",
            tx_path.display()
        )));
    }
    let root_1_raw = read_bounded_regular_file_nofollow(
        &repo_metadata_dir(repo_dir).join("1.root.json"),
        limits.max_tuf_root_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let clock = crate::tuf_repo::ManualTrustedTime::new(trusted_epoch_s);
    crate::tuf_repo::client::verify_offline_tuf_repository_with_trusted_root(
        &root_1_raw,
        repo_dir,
        &clock,
        true,
        limits,
    )
}

/// Returns canonical OLPC JSON payload bytes and SHA-256 of any `TufSigningRequest` or `signed` JSON.
pub fn canonical_payload_digest_of_signed(raw: &[u8]) -> Result<String> {
    let val = crate::tuf_repo::keys::extract_signed_value_json(raw)?;
    let canon = canonical_tuf_json_bytes(&val)?;
    Ok(sha256_hex_bytes(&canon))
}

fn stream_copy_dual_hash(
    src: &mut File,
    mut dst: File,
    expected_len: u64,
    limits: &ResourceLimits,
    label: &str,
) -> Result<(u64, String, String)> {
    let chunk_size = limits.stream_chunk_size_bytes;
    let mut buf = vec![0u8; chunk_size];
    let mut hasher = DualHashWriter::new();
    let mut total: u64 = 0;

    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or_else(|| {
            NsepError::TufInvalid(format!("target `{label}` byte count overflow"))
        })?;
        if total > limits.max_tuf_target_bytes || total > expected_len {
            return Err(NsepError::TufInvalid(format!(
                "target `{label}` size {total} grew unexpectedly beyond declared length {expected_len}"
            )));
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    if total != expected_len {
        return Err(NsepError::TufInvalid(format!(
            "target `{label}` size {total} changed concurrently from {expected_len}"
        )));
    }
    dst.flush()?;
    dst.sync_all()?;
    let (len, s256, s512) = hasher.finish();
    Ok((len, s256, s512))
}

fn stream_hash_regular_file(
    src: &mut File,
    limits: &ResourceLimits,
) -> Result<(u64, String, String)> {
    let chunk_size = limits.stream_chunk_size_bytes;
    let mut buf = vec![0u8; chunk_size];
    let mut hasher = DualHashWriter::new();
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        let (len, _, _) = (0u64, (), ());
        let _ = len;
    }
    Ok(hasher.finish())
}

fn copy_regular_blob_atomic(
    src_blob: &Path,
    dest_path: &Path,
    expected_len: u64,
    expected_sha256: &str,
    limits: &ResourceLimits,
) -> Result<()> {
    let parent = path_parent_or_dot(dest_path);
    ensure_dir_nofollow(parent)?;
    let mut src = open_regular_file_path_nofollow(src_blob)?;
    let tmp = create_private_temp_dir_nofollow(parent, ".tgt-pub-")?;
    let staged_file = tmp.path().join("target.bin");
    let dst = File::create(&staged_file)?;
    let (len, s256, _) = stream_copy_dual_hash(
        &mut src,
        dst,
        expected_len,
        limits,
        &dest_path.display().to_string(),
    )?;
    if len != expected_len || s256 != expected_sha256 {
        return Err(NsepError::TufInvalid(format!(
            "staged blob integrity failure publishing `{}`",
            dest_path.display()
        )));
    }
    fs::rename(&staged_file, dest_path)?;
    sync_dir_nofollow(parent)?;
    Ok(())
}

struct BundleMember {
    rel: String,
    abs_path: Option<PathBuf>,
}

/// Deterministically bundles an NSEP capsule directory into a single canonical binary stream
/// (`OORTCAP1`) via bounded 64 KiB chunking so multi-GB model capsules stream in `O(1)` memory.
pub(crate) fn pack_oort_capsule_bundle(
    capsule_dir: &Path,
    out_bundle_file: &Path,
    limits: &ResourceLimits,
) -> Result<()> {
    let _dir_fd = open_dir_nofollow(capsule_dir)?;
    let mut entries: Vec<BundleMember> = Vec::new();
    collect_capsule_entries_sorted(capsule_dir, "", &mut entries, limits)?;
    if entries.is_empty() {
        return Err(NsepError::TufInvalid(format!(
            "cannot bundle empty capsule directory `{}`",
            capsule_dir.display()
        )));
    }
    entries.sort_by(|a, b| {
        a.rel
            .cmp(&b.rel)
            .then_with(|| a.abs_path.is_some().cmp(&b.abs_path.is_some()))
    });

    let out_f = File::create(out_bundle_file)?;
    let mut w = BufWriter::new(out_f);
    w.write_all(CAPSULE_BUNDLE_MAGIC)?;
    let count = u32::try_from(entries.len())
        .map_err(|_| NsepError::TufInvalid("capsule entry count exceeds u32::MAX".to_string()))?;
    w.write_all(&count.to_le_bytes())?;

    let mut total_bytes: u64 = 0;
    let mut chunk = vec![0u8; limits.stream_chunk_size_bytes];
    for member in entries {
        let kind: u8 = if member.abs_path.is_some() { 0 } else { 1 };
        w.write_all(&[kind])?;
        let path_bytes = member.rel.as_bytes();
        let path_len = u32::try_from(path_bytes.len()).map_err(|_| {
            NsepError::TufInvalid(format!("capsule member path `{}` too long", member.rel))
        })?;
        w.write_all(&path_len.to_le_bytes())?;
        w.write_all(path_bytes)?;

        let Some(abs_path) = member.abs_path else {
            continue;
        };

        let mut src = open_regular_file_path_nofollow(&abs_path)?;
        let len = src.metadata()?.len();
        validate_single_payload_size(len, limits.max_capsule_payload_file_bytes, &member.rel)?;
        total_bytes = checked_accumulate_payload_bytes(
            total_bytes,
            len,
            limits.max_capsule_total_bytes,
            &member.rel,
        )?;
        w.write_all(&len.to_le_bytes())?;

        let mut remaining = len;
        let mut hasher = Sha256::new();
        while remaining > 0 {
            let to_read = remaining.min(chunk.len() as u64) as usize;
            let n = src.read(&mut chunk[..to_read])?;
            if n == 0 {
                return Err(NsepError::IntegrityFailure(format!(
                    "unexpected EOF reading capsule file `{}` during bundling",
                    member.rel
                )));
            }
            hasher.update(&chunk[..n]);
            w.write_all(&chunk[..n])?;
            remaining -= n as u64;
        }
        let digest = hasher.finalize();
        w.write_all(&digest)?;
    }
    w.write_all(CAPSULE_BUNDLE_EOF)?;
    w.flush()?;
    let inner = w.into_inner().map_err(|e| NsepError::Io(e.into_error()))?;
    inner.sync_all()?;
    Ok(())
}

fn collect_capsule_entries_sorted(
    dir: &Path,
    rel_prefix: &str,
    out: &mut Vec<BundleMember>,
    limits: &ResourceLimits,
) -> Result<()> {
    let max_entries = limits
        .max_capsule_payload_count
        .saturating_add(limits.max_approval_files_per_capsule)
        .saturating_add(64);
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name_os = entry.file_name();
        let name = name_os.to_str().ok_or_else(|| {
            NsepError::UnsafePath("non-UTF-8 entry inside capsule directory".to_string())
        })?;
        if name.starts_with('.') {
            return Err(NsepError::UnsafePath(format!(
                "hidden dot-entry `{name}` disallowed in capsule bundle"
            )));
        }
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(NsepError::UnsafePath(format!(
                "symlink `{}` disallowed in capsule bundle",
                path.display()
            )));
        }
        if meta.is_dir() {
            let norm = validate_tuf_target_path(&rel)?;
            out.push(BundleMember {
                rel: norm,
                abs_path: None,
            });
            if out.len() > max_entries {
                return Err(NsepError::InvalidManifest(format!(
                    "capsule entry count exceeds bounded limit {max_entries}"
                )));
            }
            collect_capsule_entries_sorted(&path, &rel, out, limits)?;
        } else if meta.is_file() {
            let norm = validate_tuf_target_path(&rel)?;
            out.push(BundleMember {
                rel: norm,
                abs_path: Some(path),
            });
            if out.len() > max_entries {
                return Err(NsepError::InvalidManifest(format!(
                    "capsule entry count exceeds bounded limit {max_entries}"
                )));
            }
        } else {
            return Err(NsepError::UnsafePath(format!(
                "non-regular filesystem object `{}` disallowed in capsule bundle",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Safely unpacks a bounded canonical `oort-capsule-bundle/v1` archive into `dest_dir` with strict
/// symlink, traversal, size, count, and streaming SHA-256 entry integrity verification.
pub(crate) fn unpack_oort_capsule_bundle(
    bundle_file: &Path,
    dest_dir: &Path,
    limits: &ResourceLimits,
) -> Result<()> {
    let f = open_regular_file_path_nofollow(bundle_file)?;
    let mut r = BufReader::new(f);

    let mut magic = [0u8; 8];
    r.read_exact(&mut magic).map_err(|_| {
        NsepError::TufInvalid("truncated or invalid OORT capsule bundle header".into())
    })?;
    if &magic != CAPSULE_BUNDLE_MAGIC {
        return Err(NsepError::TufInvalid(
            "file is not an `oort-capsule-bundle/v1` (`OORTCAP1`) archive".to_string(),
        ));
    }

    let mut count_buf = [0u8; 4];
    r.read_exact(&mut count_buf)?;
    let entry_count = u32::from_le_bytes(count_buf) as usize;
    let max_entries = limits
        .max_capsule_payload_count
        .saturating_add(limits.max_approval_files_per_capsule)
        .saturating_add(64);
    if entry_count == 0 || entry_count > max_entries {
        return Err(NsepError::TufInvalid(format!(
            "capsule bundle entry count {entry_count} outside valid range 1..={max_entries}"
        )));
    }

    let _ = open_dir_nofollow(dest_dir)?;
    let mut seen_dirs = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    let mut total_bytes: u64 = 0;
    let mut chunk = vec![0u8; limits.stream_chunk_size_bytes];

    for _ in 0..entry_count {
        let mut kind_buf = [0u8; 1];
        r.read_exact(&mut kind_buf)?;
        let kind = kind_buf[0];
        if kind > 1 {
            return Err(NsepError::TufInvalid(format!(
                "unsupported entry kind {kind} inside OORT capsule bundle"
            )));
        }

        let mut plen_buf = [0u8; 4];
        r.read_exact(&mut plen_buf)?;
        let plen = u32::from_le_bytes(plen_buf) as usize;
        if plen == 0 || plen > 1024 {
            return Err(NsepError::TufInvalid(format!(
                "invalid capsule bundle member path length {plen}"
            )));
        }
        let mut pbytes = vec![0u8; plen];
        r.read_exact(&mut pbytes)?;
        let rel_raw = std::str::from_utf8(&pbytes).map_err(|_| {
            NsepError::TufInvalid("non-UTF-8 path inside OORT capsule bundle".to_string())
        })?;
        let rel = validate_tuf_target_path(rel_raw)?;

        if kind == 1 {
            if !seen_dirs.insert(rel.clone()) || seen_files.contains(&rel) {
                return Err(NsepError::TufInvalid(format!(
                    "duplicate or conflicting directory path `{rel}` inside OORT capsule bundle"
                )));
            }
            let (dirs, leaf) = split_safe_relative_components(&rel)?;
            let mut cur_dir = dest_dir.to_path_buf();
            for d in dirs {
                cur_dir.push(d);
            }
            cur_dir.push(leaf);
            ensure_dir_tree_nofollow(&cur_dir, true)?;
            continue;
        }

        if !seen_files.insert(rel.clone()) || seen_dirs.contains(&rel) {
            return Err(NsepError::TufInvalid(format!(
                "duplicate or conflicting file path `{rel}` inside OORT capsule bundle"
            )));
        }

        let mut flen_buf = [0u8; 8];
        r.read_exact(&mut flen_buf)?;
        let flen = u64::from_le_bytes(flen_buf);
        validate_single_payload_size(flen, limits.max_capsule_payload_file_bytes, &rel)?;
        total_bytes = checked_accumulate_payload_bytes(
            total_bytes,
            flen,
            limits.max_capsule_total_bytes,
            &rel,
        )?;

        let (dirs, leaf) = split_safe_relative_components(&rel)?;
        let mut cur_dir = dest_dir.to_path_buf();
        for d in dirs {
            cur_dir.push(d);
        }
        ensure_dir_tree_nofollow(&cur_dir, true)?;
        let out_path = cur_dir.join(leaf);
        let mut out_file = crate::fs_safe::create_staged_file_nofollow(dest_dir, &rel)?;

        let mut rem = flen;
        let mut hasher = Sha256::new();
        while rem > 0 {
            let n = rem.min(chunk.len() as u64) as usize;
            r.read_exact(&mut chunk[..n])?;
            hasher.update(&chunk[..n]);
            out_file.write_all(&chunk[..n])?;
            rem -= n as u64;
        }
        out_file.flush()?;
        out_file.sync_all()?;

        let mut expected_sha = [0u8; 32];
        r.read_exact(&mut expected_sha)?;
        let actual_sha: [u8; 32] = hasher.finalize().into();
        if actual_sha != expected_sha {
            return Err(NsepError::IntegrityFailure(format!(
                "capsule bundle member `{rel}` SHA-256 mismatch at `{}`",
                out_path.display()
            )));
        }
    }

    let mut eof_magic = [0u8; 8];
    r.read_exact(&mut eof_magic)
        .map_err(|_| NsepError::TufInvalid("missing EOF trailer in OORT capsule bundle".into()))?;
    if &eof_magic != CAPSULE_BUNDLE_EOF {
        return Err(NsepError::TufInvalid(
            "corrupt EOF trailer inside OORT capsule bundle".to_string(),
        ));
    }
    let mut trailing = [0u8; 1];
    if r.read(&mut trailing)? != 0 {
        return Err(NsepError::TufInvalid(
            "unexpected trailing bytes after EOF inside OORT capsule bundle".to_string(),
        ));
    }
    sync_dir_nofollow(dest_dir)?;
    Ok(())
}
