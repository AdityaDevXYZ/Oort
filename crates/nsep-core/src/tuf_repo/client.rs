//! Enterprise-side offline TUF v1.0.37 verification, out-of-band trusted Root bootstrap,
//! WAL crash recovery, acyclic locking (`TsLock -> L1 Enclave -> L2 TufRepo -> L3 AntiRollback`),
//! target integrity export, and gated NSEP + Phase 2-D pipeline handoff.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::control_plane::{
    import_capsule_to_local_enclave_with_options_at_trust_store_path, ControlPlaneOptions,
    ImportedCapsuleSummary,
};
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, create_private_temp_dir_nofollow, ensure_dir_nofollow,
    ensure_dir_tree_nofollow, ensure_private_dir_nofollow, open_dir_nofollow,
    open_regular_file_path_nofollow, path_parent_or_dot, read_bounded_regular_file_nofollow,
    read_optional_bounded_regular_file_nofollow, remove_dir_tree_nofollow,
    remove_regular_file_nofollow, sync_dir_nofollow, validate_regular_file_path_syntax,
    verify_private_staging_dir, write_atomic_noclobber_nofollow, write_atomic_replace_nofollow,
    BoundedReadKind,
};
use crate::limits::{validate_single_payload_size, ResourceLimits};
use crate::lock::{
    acquire_enclave_lock, acquire_tuf_repo_lock_under_enclave, default_lock_wait, EnclaveLockProof,
    LockMode, TufRepoLockProof,
};
use crate::manifest::validate_sha256_hex;
use crate::tuf_repo::metadata::{
    parse_signed_tuf_json, verify_bytes_against_hashes, verify_parsed_signatures, TufRootMetadata,
    TufSnapshotMetadata, TufTargetFileDesc, TufTargetsMetadata, TufTimestampMetadata,
    VerifiedTufBundle,
};
use crate::tuf_repo::vendor::unpack_oort_capsule_bundle;
use crate::tuf_repo::{
    consistent_target_relative_path, sha256_hex_bytes, split_safe_relative_components,
    validate_tuf_repo_id, validate_tuf_role_name, validate_tuf_target_path, DualHashWriter,
    ManualTrustedTime, RepositoryOutcomeKind, TrustedTimeProvider, TrustedUpdateClock,
    TufTimestamp,
};

const REPO_STATE_FORMAT: &str = "oort-tuf-repo-state/v1";
const PENDING_TX_FORMAT: &str = "oort-tuf-pending-tx/v1";

/// Deterministic crash-injection hooks for WAL recovery testing of TUF enclave updates.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TufUpdateFaultPoint {
    AfterPendingTxBeforeMetadataWrite,
    AfterRootWriteBeforeSnapshot,
    AfterMetadataBeforeStateCommit,
    AfterStateCommitBeforePendingCleanup,
    DuringTargetStreamCopy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TufWalPhase {
    Prepared,
    MetadataCommitted,
}

/// Persistent monotonic rollback and metadata state saved per bootstrapped repository inside
/// `<enclave_dir>/tuf/repos/<repo_id>/repo_state.json`.
///
/// **Honest Simulation Boundary:** File-backed monotonic floors under cooperative OS `flock`
/// prevent transfer rollback and cooperating process races, not privileged host disk snapshot
/// restoration (`TA-1`) prior to Phase 3 hardware counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRepoStateSummary {
    /// Format identifier (`"oort-tuf-repo-state/v1"`).
    pub format_version: String,
    /// Bootstrapped logical repository ID.
    pub repository_id: String,
    /// Active `consistent_snapshot` mode from verified Root.
    pub consistent_snapshot: bool,
    /// Out-of-band bootstrap Root SHA-256 hex digest.
    pub bootstrap_root_sha256: String,
    /// Initial out-of-band bootstrap Root integer version.
    pub bootstrap_root_version: u32,
    /// Current verified Root version.
    pub root_version: u32,
    /// Current verified Root ISO-8601 expiration.
    pub root_expires: String,
    /// Current verified Timestamp version (`0` before first update or immediately after fast-forward purge).
    pub timestamp_version: u32,
    /// Snapshot version pinned in the last verified Timestamp (`0` if Timestamp purged/absent).
    pub timestamp_snapshot_version: u32,
    /// Expiration of last verified Timestamp (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_expires: Option<String>,
    /// Current verified Snapshot version (`0` before first update or immediately after fast-forward purge).
    pub snapshot_version: u32,
    /// Expiration of last verified Snapshot (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_expires: Option<String>,
    /// Current verified top-level Targets version (`0` before first update).
    pub targets_version: u32,
    /// Expiration of last verified top-level Targets (if any).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets_expires: Option<String>,
    /// Snapshot `meta` role version floor map preserved across updates per TUF §5.5.3.
    #[serde(default)]
    pub snapshot_role_versions: BTreeMap<String, u32>,
    /// Last trusted update-start epoch accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_trusted_epoch_s: Option<u64>,
    /// Classification of last trusted time source used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_trusted_time_source: Option<String>,
    /// Count of §5.3.11 fast-forward metadata purges triggered by Snapshot/Timestamp key rotation.
    pub fast_forward_recovery_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingTufUpdateTx {
    format_version: String,
    repository_id: String,
    phase: TufWalPhase,
    prev_state: TufRepoStateSummary,
    next_state: TufRepoStateSummary,
    had_prior_timestamp: bool,
    had_prior_snapshot: bool,
    had_prior_targets: bool,
    delegated_roles_backed_up: Vec<String>,
    delegated_roles_staged: Vec<String>,
    rotated_root_versions_staged: Vec<u32>,
}

/// Summary returned after out-of-band trusted Root bootstrap (`oort-cp repository trust`).
#[derive(Debug, Clone, Serialize)]
pub struct TufRepoBootstrapSummary {
    /// Repository ID registered in enclave.
    pub repository_id: String,
    /// Enclave TUF repository directory.
    pub enclave_repo_dir: PathBuf,
    /// SHA-256 hex digest of pinned bootstrap `root.json`.
    pub bootstrap_root_sha256: String,
    /// Initial trusted Root version.
    pub root_version: u32,
    /// Consistent snapshot mode declared in trusted Root.
    pub consistent_snapshot: bool,
    /// Root expiration string (informative; not checked until update per TUF §5.2).
    pub root_expires: String,
}

/// Report returned by non-mutating transfer-media inspection (`oort-cp repository inspect`).
#[derive(Debug, Clone, Serialize)]
pub struct TufRepoInspectReport {
    /// Repository directory inspected.
    pub source_repo_dir: PathBuf,
    /// Outcome classification (`verified` / `invalid` / `unavailable` / `unsupported` / `expired` / `indeterminate`).
    pub outcome: RepositoryOutcomeKind,
    /// Latest Root version parsed cleanly.
    pub latest_root_version: Option<u32>,
    /// Consistent snapshot setting in latest Root.
    pub consistent_snapshot: Option<bool>,
    /// Timestamp version (if present).
    pub timestamp_version: Option<u32>,
    /// Snapshot version (if present).
    pub snapshot_version: Option<u32>,
    /// Targets version (if present).
    pub targets_version: Option<u32>,
    /// Declared targets list (`path -> length + sha256`).
    pub declared_targets: BTreeMap<String, TufTargetFileDesc>,
    /// Diagnostic messages or verification result details.
    pub notes: Vec<String>,
}

/// Summary returned by an enclave offline repository verification & update transaction.
#[derive(Debug, Clone, Serialize)]
pub struct TufRepoUpdateReport {
    /// Explicit outcome (`verified`).
    pub outcome: RepositoryOutcomeKind,
    /// Repository ID updated.
    pub repository_id: String,
    /// Enclave persisted TUF state after atomic WAL commit.
    pub state: TufRepoStateSummary,
    /// Count of sequential Root rotations applied (`N -> ... -> N+k`).
    pub rotated_root_versions: Vec<u32>,
    /// True if Timestamp or Snapshot key rotation purged old cached metadata (§5.3.11).
    pub fast_forward_recovery_purged: bool,
    /// Trusted update-start epoch captured once at §5.1.
    pub update_start_clock: TrustedUpdateClock,
    /// Verified target paths reachable in current repository view.
    pub verified_target_count: usize,
}

/// Summary of one listed verified target inside an updated enclave repository.
#[derive(Debug, Clone, Serialize)]
pub struct TufTargetListingEntry {
    /// Normalized target path (`TARGETPATH`).
    pub target_path: String,
    /// Authoritative signing role (`"targets"` or delegated role name).
    pub signing_role: String,
    /// Exact byte length.
    pub length: u64,
    /// Lowercase hex hashes (`sha256`, `sha512`, ...).
    pub hashes: BTreeMap<String, String>,
    /// Custom authenticated metadata (if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<BTreeMap<String, serde_json::Value>>,
}

/// Enclave inspection view merging persisted `repo_state.json` and active `targets` metadata.
#[derive(Debug, Clone, Serialize)]
pub struct EnclaveTufRepoInspection {
    /// Persisted enclave rollback/bootstrap state.
    pub state: TufRepoStateSummary,
    /// Whether an interrupted WAL transaction existed before recovery.
    pub had_pending_wal: bool,
    /// Verified targets currently trusted in enclave metadata cache (empty before first update).
    pub targets: Vec<TufTargetListingEntry>,
}

/// Output summary after verified TUF target export (`oort-cp repository export-target`).
#[derive(Debug, Clone, Serialize)]
pub struct TufTargetExportReport {
    /// Repository ID.
    pub repository_id: String,
    /// Normalized TUF target path exported.
    pub target_path: String,
    /// Signing role that authenticated the target (`"targets"` or delegation).
    pub signing_role: String,
    /// Destination path written atomically without symlinks.
    pub destination: PathBuf,
    /// Exact verified byte length written.
    pub verified_bytes: u64,
    /// Verified lowercase SHA-256 hex digest.
    pub sha256: String,
    /// Verified lowercase SHA-512 hex digest.
    pub sha512: String,
}

/// Combined TUF + NSEP + Phase 2-D enclave import summary (`oort-cp repository import`).
#[derive(Debug, Clone, Serialize)]
pub struct TufTargetImportSummary {
    /// TUF update/verification report confirming chain validity before extraction.
    pub tuf_update: TufRepoUpdateReport,
    /// Verified TUF target path imported.
    pub target_path: String,
    /// Exact verified target SHA-256 before unpacking.
    pub target_sha256: String,
    /// Downstream NSEP capsule import + Phase 2-C supply-chain + Phase 2-D policy report.
    pub nsep_import: ImportedCapsuleSummary,
}

fn enclave_tuf_repos_dir(enclave_dir: &Path) -> PathBuf {
    enclave_dir.join("tuf").join("repos")
}

pub(crate) fn enclave_tuf_repo_dir(enclave_dir: &Path, repo_id: &str) -> PathBuf {
    enclave_tuf_repos_dir(enclave_dir).join(repo_id)
}

fn repo_state_path(repo_enclave_dir: &Path) -> PathBuf {
    repo_enclave_dir.join("repo_state.json")
}

fn pending_tx_path(repo_enclave_dir: &Path) -> PathBuf {
    repo_enclave_dir.join(".pending_tuf_tx.json")
}

fn wal_backup_dir(repo_enclave_dir: &Path) -> PathBuf {
    repo_enclave_dir.join(".wal_backup")
}

fn wal_stage_dir(repo_enclave_dir: &Path) -> PathBuf {
    repo_enclave_dir.join(".wal_stage")
}

fn ensure_local_source_repo_dirs(source_repo_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let raw = source_repo_dir.to_string_lossy();
    if raw.contains("://") {
        return Err(NsepError::TufUnsupported(format!(
            "remote/network repository location `{raw}` is unsupported; only local offline transfer directories are permitted"
        )));
    }
    let _repo_fd = open_dir_nofollow(source_repo_dir)?;
    let meta_dir = source_repo_dir.join("metadata");
    match fs::symlink_metadata(&meta_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TufUnavailable(format!(
                "source repository metadata directory `{}` does not exist",
                meta_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {
            let _ = open_dir_nofollow(&meta_dir)?;
        }
    }
    let targets_dir = source_repo_dir.join("targets");
    Ok((meta_dir, targets_dir))
}

fn ensure_valid_repo_enclave_root(enclave_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(enclave_dir) {
        Ok(_) => ensure_dir_nofollow(enclave_dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            check_no_intermediate_user_symlinks(path_parent_or_dot(enclave_dir))?;
            ensure_private_dir_nofollow(enclave_dir)
        }
        Err(e) => Err(NsepError::Io(e)),
    }
}

/// Bootstraps trust in a vendor repository from an explicit out-of-band initial `root.json` file.
///
/// Never loads untrusted root files implicitly from transfer media without explicit operator trust.
/// Enforces global lock order `TsLock(Shared/optional) -> L1(Exclusive) -> L2(TufRepo Exclusive)`.
pub fn bootstrap_trusted_root_at_trust_store_path(
    enclave_dir: &Path,
    _trust_store_path: Option<&Path>,
    repo_id: &str,
    trusted_root_path: &Path,
    expected_root_sha256: Option<&str>,
    limits: &ResourceLimits,
) -> Result<TufRepoBootstrapSummary> {
    limits.validate()?;
    validate_tuf_repo_id(repo_id)?;
    if let Some(exp) = expected_root_sha256 {
        validate_sha256_hex(exp)
            .map_err(|e| NsepError::TufInvalid(format!("invalid expected_root_sha256: {e}")))?;
    }

    let root_bytes = read_bounded_regular_file_nofollow(
        trusted_root_path,
        limits.max_tuf_root_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let actual_sha = sha256_hex_bytes(&root_bytes);
    if let Some(exp) = expected_root_sha256 {
        if actual_sha != exp {
            return Err(NsepError::TufInvalid(format!(
                "bootstrap root SHA-256 mismatch: expected `{exp}`, got `{actual_sha}`"
            )));
        }
    }

    let parsed = parse_signed_tuf_json::<TufRootMetadata>(&root_bytes, "bootstrap_root")?;
    let _exp = parsed.typed.validate()?;
    verify_parsed_signatures(
        "root(bootstrap)",
        &parsed,
        parsed.typed.roles.root.threshold,
        &parsed.typed.roles.root.keyids,
        &parsed.typed.keys,
    )?;

    ensure_valid_repo_enclave_root(enclave_dir)?;
    let enclave_lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    let enclave_proof = enclave_lock.proof();
    let tuf_lock = acquire_tuf_repo_lock_under_enclave(
        &enclave_proof,
        enclave_dir,
        repo_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;

    let _ = &tuf_lock;
    let repo_dir = enclave_tuf_repo_dir(enclave_dir, repo_id);
    if repo_state_path(&repo_dir).exists()
        || fs::symlink_metadata(repo_state_path(&repo_dir)).is_ok()
    {
        return Err(NsepError::TufInvalid(format!(
            "TUF repository `{repo_id}` is already bootstrapped inside `{}`; rotate root via authenticated `repository update` rather than overwriting trust bootstrap",
            enclave_dir.display()
        )));
    }

    ensure_dir_tree_nofollow(&repo_dir, true)?;
    ensure_private_dir_nofollow(&repo_dir.join("delegations"))?;

    let state = TufRepoStateSummary {
        format_version: REPO_STATE_FORMAT.to_string(),
        repository_id: repo_id.to_string(),
        consistent_snapshot: parsed.typed.consistent_snapshot,
        bootstrap_root_sha256: actual_sha.clone(),
        bootstrap_root_version: parsed.typed.version,
        root_version: parsed.typed.version,
        root_expires: parsed.typed.expires.clone(),
        timestamp_version: 0,
        timestamp_snapshot_version: 0,
        timestamp_expires: None,
        snapshot_version: 0,
        snapshot_expires: None,
        targets_version: 0,
        targets_expires: None,
        snapshot_role_versions: BTreeMap::new(),
        last_trusted_epoch_s: None,
        last_trusted_time_source: None,
        fast_forward_recovery_count: 0,
    };

    write_atomic_noclobber_nofollow(&repo_dir.join("bootstrap_root.json"), &root_bytes, false)?;
    write_atomic_noclobber_nofollow(&repo_dir.join("root.json"), &root_bytes, false)?;
    write_atomic_noclobber_nofollow(
        &repo_dir.join(format!("{}.root.json", parsed.typed.version)),
        &root_bytes,
        false,
    )?;
    write_atomic_noclobber_nofollow(
        &repo_state_path(&repo_dir),
        &serde_json::to_vec_pretty(&state)?,
        false,
    )?;
    sync_dir_nofollow(&repo_dir)?;

    Ok(TufRepoBootstrapSummary {
        repository_id: repo_id.to_string(),
        enclave_repo_dir: repo_dir,
        bootstrap_root_sha256: actual_sha,
        root_version: parsed.typed.version,
        consistent_snapshot: parsed.typed.consistent_snapshot,
        root_expires: parsed.typed.expires,
    })
}

/// Non-mutating structural inspection of an offline transfer TUF repository directory (`metadata/` + `targets/`).
///
/// Does not establish cryptographic trust without an out-of-band Root; if an optional
/// `trusted_root` + `trusted_epoch_s` are supplied, runs full §5 read-only verification.
pub fn inspect_offline_tuf_repository(
    source_repo_dir: &Path,
    trusted_root_path: Option<&Path>,
    trusted_epoch_s: Option<u64>,
    limits: &ResourceLimits,
) -> Result<TufRepoInspectReport> {
    limits.validate()?;
    let (meta_dir, _targets_dir) = ensure_local_source_repo_dirs(source_repo_dir)?;
    let mut notes = Vec::new();

    if let Some(root_p) = trusted_root_path {
        let root_raw = read_bounded_regular_file_nofollow(
            root_p,
            limits.max_tuf_root_bytes,
            BoundedReadKind::TufMetadata,
        )?;
        let clock = ManualTrustedTime::new(trusted_epoch_s);
        match verify_offline_tuf_repository_with_trusted_root(
            &root_raw,
            source_repo_dir,
            &clock,
            false,
            limits,
        ) {
            Ok(bundle) => {
                let mut declared = BTreeMap::new();
                for (p, role, desc) in bundle.list_all_targets() {
                    declared.insert(format!("{p} [{role}]"), desc);
                }
                notes.push(format!(
                    "verified full TUF chain against out-of-band root (trusted epoch: {})",
                    bundle.update_start_clock.epoch_s
                ));
                return Ok(TufRepoInspectReport {
                    source_repo_dir: source_repo_dir.to_path_buf(),
                    outcome: RepositoryOutcomeKind::Verified,
                    latest_root_version: Some(bundle.root.version),
                    consistent_snapshot: Some(bundle.root.consistent_snapshot),
                    timestamp_version: Some(bundle.timestamp.version),
                    snapshot_version: Some(bundle.snapshot.version),
                    targets_version: Some(bundle.targets.version),
                    declared_targets: declared,
                    notes,
                });
            }
            Err(err) => {
                let outcome = RepositoryOutcomeKind::from_error(&err);
                notes.push(err.to_string());
                return Ok(TufRepoInspectReport {
                    source_repo_dir: source_repo_dir.to_path_buf(),
                    outcome,
                    latest_root_version: None,
                    consistent_snapshot: None,
                    timestamp_version: None,
                    snapshot_version: None,
                    targets_version: None,
                    declared_targets: BTreeMap::new(),
                    notes,
                });
            }
        }
    }

    // Unverified structural inspection (clearly annotated as unverified without out-of-band root).
    notes.push("structural inspection only — NOT cryptographically trusted without --root and --trusted-epoch-s".to_string());

    let mut highest_root: Option<(u32, TufRootMetadata)> = None;
    for entry in fs::read_dir(&meta_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if let Some(ver_str) = name_str.strip_suffix(".root.json") {
            if let Ok(ver) = ver_str.parse::<u32>() {
                let raw = read_bounded_regular_file_nofollow(
                    &entry.path(),
                    limits.max_tuf_root_bytes,
                    BoundedReadKind::TufMetadata,
                )?;
                let parsed = parse_signed_tuf_json::<TufRootMetadata>(&raw, &name_str)?;
                let _ = parsed.typed.validate()?;
                if highest_root.as_ref().is_none_or(|(hv, _)| ver > *hv) {
                    highest_root = Some((ver, parsed.typed));
                }
            }
        }
    }
    let ts_raw = read_optional_bounded_regular_file_nofollow(
        &meta_dir.join("timestamp.json"),
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let ts_parsed = ts_raw
        .as_deref()
        .map(|b| parse_signed_tuf_json::<TufTimestampMetadata>(b, "timestamp.json"))
        .transpose()?;
    let consistent = highest_root.as_ref().map(|(_, r)| r.consistent_snapshot);
    let snap_ver = ts_parsed
        .as_ref()
        .and_then(|t| t.typed.snapshot_desc().ok().map(|d| d.version));
    let snap_path = match (consistent, snap_ver) {
        (Some(true), Some(v)) => meta_dir.join(format!("{v}.snapshot.json")),
        _ => meta_dir.join("snapshot.json"),
    };
    let snap_raw = read_optional_bounded_regular_file_nofollow(
        &snap_path,
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let snap_parsed = snap_raw
        .as_deref()
        .map(|b| parse_signed_tuf_json::<TufSnapshotMetadata>(b, "snapshot"))
        .transpose()?;
    let targets_ver = snap_parsed
        .as_ref()
        .and_then(|s| s.typed.targets_desc().ok().map(|d| d.version));
    let targets_path = match (consistent, targets_ver) {
        (Some(true), Some(v)) => meta_dir.join(format!("{v}.targets.json")),
        _ => meta_dir.join("targets.json"),
    };
    let targets_raw = read_optional_bounded_regular_file_nofollow(
        &targets_path,
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let targets_parsed = targets_raw
        .as_deref()
        .map(|b| parse_signed_tuf_json::<TufTargetsMetadata>(b, "targets"))
        .transpose()?;

    let mut declared = BTreeMap::new();
    if let Some(tp) = &targets_parsed {
        for (p, d) in &tp.typed.targets {
            declared.insert(p.clone(), d.clone());
        }
    }

    Ok(TufRepoInspectReport {
        source_repo_dir: source_repo_dir.to_path_buf(),
        outcome: RepositoryOutcomeKind::Indeterminate,
        latest_root_version: highest_root.as_ref().map(|(v, _)| *v),
        consistent_snapshot: consistent,
        timestamp_version: ts_parsed.as_ref().map(|t| t.typed.version),
        snapshot_version: snap_parsed.as_ref().map(|s| s.typed.version),
        targets_version: targets_parsed.as_ref().map(|t| t.typed.version),
        declared_targets: declared,
        notes,
    })
}

/// Verifies an offline TUF repository starting from explicit raw trusted Root bytes without
/// mutating enclave storage (`verify_only`, used by `oort-pkg` & stateless verification checks).
///
/// When `verify_target_blobs` is `true`, also streams and checks every listed target file on disk.
pub fn verify_offline_tuf_repository_with_trusted_root(
    trusted_root_raw: &[u8],
    source_repo_dir: &Path,
    trusted_time: &dyn TrustedTimeProvider,
    verify_target_blobs: bool,
    limits: &ResourceLimits,
) -> Result<VerifiedTufBundle> {
    limits.validate()?;
    let (_meta_dir, targets_dir) = ensure_local_source_repo_dirs(source_repo_dir)?;
    let init_parsed = parse_signed_tuf_json::<TufRootMetadata>(trusted_root_raw, "trusted_root")?;
    let _ = init_parsed.typed.validate()?;
    verify_parsed_signatures(
        "root(initial)",
        &init_parsed,
        init_parsed.typed.roles.root.threshold,
        &init_parsed.typed.roles.root.keyids,
        &init_parsed.typed.keys,
    )?;

    let update_start = trusted_time.capture_update_start_time()?;
    let bundle = execute_tuf_verification_workflow(
        update_start,
        init_parsed.typed,
        trusted_root_raw.to_vec(),
        None,
        None,
        &BTreeMap::new(),
        source_repo_dir,
        limits,
    )?;

    if verify_target_blobs {
        let _tfd = open_dir_nofollow(&targets_dir)?;
        for (target_path, _role, desc) in bundle.list_all_targets() {
            verify_target_file_on_disk(
                &targets_dir,
                &target_path,
                &desc,
                bundle.root.consistent_snapshot,
                limits,
            )?;
        }
    }

    Ok(bundle)
}

/// Core TUF v1.0.37 §5 verification engine parameterized over trusted prior state + fixed update-start time.
#[allow(clippy::too_many_arguments)]
fn execute_tuf_verification_workflow(
    update_start: TrustedUpdateClock,
    initial_root: TufRootMetadata,
    initial_root_raw: Vec<u8>,
    mut prior_timestamp: Option<(TufTimestampMetadata, Vec<u8>)>,
    mut prior_snapshot: Option<(TufSnapshotMetadata, Vec<u8>)>,
    prior_snapshot_role_versions: &BTreeMap<String, u32>,
    source_repo_dir: &Path,
    limits: &ResourceLimits,
) -> Result<VerifiedTufBundle> {
    let (meta_dir, _targets_dir) = ensure_local_source_repo_dirs(source_repo_dir)?;
    let mut current_root = initial_root;
    let mut current_root_raw = initial_root_raw;
    let mut rotated_roots: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    let mut fast_forward_purged = false;
    let mut prior_roles_snapshot_versions = prior_snapshot_role_versions.clone();

    // TUF §5.3: Sequential Root chain walk N+1 .. <= max_tuf_root_updates.
    for _step in 0..limits.max_tuf_root_updates {
        let next_ver = current_root.version.checked_add(1).ok_or_else(|| {
            NsepError::TufInvalid("TUF root version overflowed u32::MAX".to_string())
        })?;
        let next_root_path = meta_dir.join(format!("{next_ver}.root.json"));
        let Some(next_raw) = read_optional_bounded_regular_file_nofollow(
            &next_root_path,
            limits.max_tuf_root_bytes,
            BoundedReadKind::TufMetadata,
        )?
        else {
            break;
        };

        let next_parsed =
            parse_signed_tuf_json::<TufRootMetadata>(&next_raw, &format!("{next_ver}.root.json"))?;
        let _ = next_parsed.typed.validate()?;

        // §5.3.4: Signed by BOTH old root threshold AND new root threshold (distinct keyids checked).
        verify_parsed_signatures(
            &format!("root.v{next_ver}(old_root)"),
            &next_parsed,
            current_root.roles.root.threshold,
            &current_root.roles.root.keyids,
            &current_root.keys,
        )?;
        verify_parsed_signatures(
            &format!("root.v{next_ver}(new_root)"),
            &next_parsed,
            next_parsed.typed.roles.root.threshold,
            &next_parsed.typed.roles.root.keyids,
            &next_parsed.typed.keys,
        )?;

        // §5.3.5: Sequential version MUST be exactly N+1.
        if next_parsed.typed.version != next_ver {
            return Err(NsepError::TufInvalid(format!(
                "TUF root version mismatch: file `{next_ver}.root.json` claims version {} (expected {next_ver})",
                next_parsed.typed.version
            )));
        }

        // §5.3.11 / §5.1.9: If Snapshot or Timestamp keys/thresholds rotated, purge prior timestamp/snapshot state.
        if next_parsed
            .typed
            .timestamp_or_snapshot_rotated_since(&current_root)
        {
            fast_forward_purged = true;
            prior_timestamp = None;
            prior_snapshot = None;
            prior_roles_snapshot_versions.clear();
        }

        rotated_roots.insert(next_ver, next_raw.clone());
        current_root = next_parsed.typed;
        current_root_raw = next_raw;
    }

    // Fail closed if source metadata advertises skipped root version (e.g., 3.root.json when missing 2.root.json).
    let expected_next_ver = current_root.version.saturating_add(1);
    for entry in fs::read_dir(&meta_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let fname_str = fname.to_string_lossy();
        if let Some(ver_str) = fname_str.strip_suffix(".root.json") {
            if let Ok(ver) = ver_str.parse::<u32>() {
                if ver > expected_next_ver {
                    return Err(NsepError::TufInvalid(format!(
                        "skipped TUF root version detected: found `{ver}.root.json` while missing `{expected_next_ver}.root.json` (TUF §5.3)"
                    )));
                }
            }
        }
    }

    // §5.3.10: Check expiration of FINAL current_root AFTER walking chain.
    let root_expires = TufTimestamp::parse_rfc3339_utc(&current_root.expires)?;
    if root_expires.is_expired_at(&update_start) {
        return Err(NsepError::TufExpired(format!(
            "TUF root metadata v{} expired at `{}` relative to update start epoch {}",
            current_root.version, current_root.expires, update_start.epoch_s
        )));
    }

    // TUF §5.4: Update Timestamp role.
    let ts_path = meta_dir.join("timestamp.json");
    let ts_raw = read_optional_bounded_regular_file_nofollow(
        &ts_path,
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?
    .ok_or_else(|| {
        NsepError::TufUnavailable(format!(
            "TUF timestamp.json missing at `{}`",
            ts_path.display()
        ))
    })?;
    let ts_parsed = parse_signed_tuf_json::<TufTimestampMetadata>(&ts_raw, "timestamp.json")?;
    verify_parsed_signatures(
        "timestamp",
        &ts_parsed,
        current_root.roles.timestamp.threshold,
        &current_root.roles.timestamp.keyids,
        &current_root.keys,
    )?;
    let (ts_expires, ts_snap_desc) = ts_parsed.typed.validate()?;
    if let Some((prev_ts, _prev_ts_raw)) = &prior_timestamp {
        if ts_parsed.typed.version < prev_ts.version {
            return Err(NsepError::TufInvalid(format!(
                "attempted TUF timestamp rollback: new version {} < trusted version {}",
                ts_parsed.typed.version, prev_ts.version
            )));
        }
        // §5.4.3.2: Snapshot version inside Timestamp MUST NOT roll back!
        let prev_snap_desc = prev_ts.snapshot_desc()?;
        if ts_snap_desc.version < prev_snap_desc.version {
            return Err(NsepError::TufInvalid(format!(
                "attempted TUF snapshot-version rollback via timestamp: new {} < previous {} (TUF §5.4.3.2)",
                ts_snap_desc.version, prev_snap_desc.version
            )));
        }
    }
    if ts_expires.is_expired_at(&update_start) {
        return Err(NsepError::TufExpired(format!(
            "TUF timestamp metadata v{} expired at `{}` relative to update start epoch {}",
            ts_parsed.typed.version, ts_parsed.typed.expires, update_start.epoch_s
        )));
    }

    // TUF §5.5: Update Snapshot role.
    let snap_filename = if current_root.consistent_snapshot {
        format!("{}.snapshot.json", ts_snap_desc.version)
    } else {
        "snapshot.json".to_string()
    };
    let snap_max_bytes = ts_snap_desc
        .length
        .map(|l| l.min(limits.max_tuf_metadata_bytes as u64) as usize)
        .unwrap_or(limits.max_tuf_metadata_bytes);
    let snap_raw = read_optional_bounded_regular_file_nofollow(
        &meta_dir.join(&snap_filename),
        snap_max_bytes,
        BoundedReadKind::TufMetadata,
    )?
    .ok_or_else(|| {
        NsepError::TufUnavailable(format!(
            "TUF snapshot `{snap_filename}` referenced by timestamp missing"
        ))
    })?;
    ts_snap_desc.verify_raw_bytes(&snap_raw, &snap_filename)?;
    let snap_parsed = parse_signed_tuf_json::<TufSnapshotMetadata>(&snap_raw, &snap_filename)?;
    verify_parsed_signatures(
        "snapshot",
        &snap_parsed,
        current_root.roles.snapshot.threshold,
        &current_root.roles.snapshot.keyids,
        &current_root.keys,
    )?;
    let snap_expires = snap_parsed.typed.validate()?;
    if snap_parsed.typed.version != ts_snap_desc.version {
        return Err(NsepError::TufInvalid(format!(
            "mix-and-match: `{snap_filename}` version {} != timestamp pinned snapshot version {}",
            snap_parsed.typed.version, ts_snap_desc.version
        )));
    }
    if let Some((prev_snap, _)) = &prior_snapshot {
        if snap_parsed.typed.version < prev_snap.version {
            return Err(NsepError::TufInvalid(format!(
                "attempted TUF snapshot rollback: new v{} < trusted v{}",
                snap_parsed.typed.version, prev_snap.version
            )));
        }
    }
    // §5.5.3: Enforce monotonic non-rollback and presence of ALL previously recorded meta roles (targets + delegations)!
    for (role_file, prev_ver) in &prior_roles_snapshot_versions {
        let Some(new_desc) = snap_parsed.typed.meta.get(role_file) else {
            return Err(NsepError::TufInvalid(format!(
                "TUF snapshot rollback/truncation: previously trusted role `{role_file}` (v{prev_ver}) omitted from new snapshot v{} (TUF §5.5.3)",
                snap_parsed.typed.version
            )));
        };
        if new_desc.version < *prev_ver {
            return Err(NsepError::TufInvalid(format!(
                "attempted TUF `{role_file}` rollback in snapshot: new v{} < trusted v{prev_ver} (TUF §5.5.3)",
                new_desc.version
            )));
        }
    }
    if snap_expires.is_expired_at(&update_start) {
        return Err(NsepError::TufExpired(format!(
            "TUF snapshot metadata v{} expired at `{}` relative to update start epoch {}",
            snap_parsed.typed.version, snap_parsed.typed.expires, update_start.epoch_s
        )));
    }

    // TUF §5.6: Update Top-Level Targets role.
    let targets_desc = snap_parsed.typed.targets_desc()?;
    let targets_filename = if current_root.consistent_snapshot {
        format!("{}.targets.json", targets_desc.version)
    } else {
        "targets.json".to_string()
    };
    let targets_max_bytes = targets_desc
        .length
        .map(|l| l.min(limits.max_tuf_metadata_bytes as u64) as usize)
        .unwrap_or(limits.max_tuf_metadata_bytes);
    let targets_raw = read_optional_bounded_regular_file_nofollow(
        &meta_dir.join(&targets_filename),
        targets_max_bytes,
        BoundedReadKind::TufMetadata,
    )?
    .ok_or_else(|| {
        NsepError::TufUnavailable(format!(
            "TUF targets `{targets_filename}` referenced by snapshot missing"
        ))
    })?;
    targets_desc.verify_raw_bytes(&targets_raw, &targets_filename)?;
    let targets_parsed =
        parse_signed_tuf_json::<TufTargetsMetadata>(&targets_raw, &targets_filename)?;
    verify_parsed_signatures(
        "targets",
        &targets_parsed,
        current_root.roles.targets.threshold,
        &current_root.roles.targets.keyids,
        &current_root.keys,
    )?;
    let targets_expires = targets_parsed.typed.validate(limits)?;
    if targets_parsed.typed.version != targets_desc.version {
        return Err(NsepError::TufInvalid(format!(
            "mix-and-match: `{targets_filename}` version {} != snapshot pinned version {}",
            targets_parsed.typed.version, targets_desc.version
        )));
    }
    if targets_expires.is_expired_at(&update_start) {
        return Err(NsepError::TufExpired(format!(
            "TUF targets metadata v{} expired at `{}` relative to update start epoch {}",
            targets_parsed.typed.version, targets_parsed.typed.expires, update_start.epoch_s
        )));
    }

    // §5.6.7: Verify declared delegated target roles listed in snapshot.meta lazily/completely.
    let mut delegated_targets: BTreeMap<String, (TufTargetsMetadata, Vec<u8>)> = BTreeMap::new();
    let mut remaining_visits = limits.max_tuf_delegation_visits;
    verify_delegated_children(
        &targets_parsed.typed,
        &meta_dir,
        current_root.consistent_snapshot,
        &update_start,
        &snap_parsed.typed,
        limits,
        &mut remaining_visits,
        &mut delegated_targets,
    )?;

    let next_snapshot_role_versions = snap_parsed
        .typed
        .meta
        .iter()
        .map(|(k, v)| (k.clone(), v.version))
        .collect();

    Ok(VerifiedTufBundle {
        update_start_clock: update_start,
        root: current_root,
        root_raw: current_root_raw,
        rotated_roots,
        timestamp: ts_parsed.typed,
        timestamp_raw: ts_raw,
        snapshot: snap_parsed.typed,
        snapshot_raw: snap_raw,
        targets: targets_parsed.typed,
        targets_raw,
        delegated_targets,
        trusted_snapshot_role_versions: next_snapshot_role_versions,
        fast_forward_recovery_purged: fast_forward_purged,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_delegated_children(
    parent: &TufTargetsMetadata,
    meta_dir: &Path,
    consistent_snapshot: bool,
    update_start: &TrustedUpdateClock,
    snapshot: &TufSnapshotMetadata,
    limits: &ResourceLimits,
    remaining_visits: &mut usize,
    verified_out: &mut BTreeMap<String, (TufTargetsMetadata, Vec<u8>)>,
) -> Result<()> {
    let Some(delegations) = &parent.delegations else {
        return Ok(());
    };
    for role in &delegations.roles {
        if verified_out.contains_key(&role.name) {
            continue;
        }
        if *remaining_visits == 0 {
            return Err(NsepError::TufInvalid(
                "TUF delegated role traversal exceeded max_tuf_delegation_visits".to_string(),
            ));
        }
        *remaining_visits -= 1;

        let meta_key = format!("{}.json", role.name);
        let Some(role_desc) = snapshot.meta.get(&meta_key) else {
            // Unlisted optional delegation: skip unless needed at resolve_target (which fails closed).
            continue;
        };
        let filename = if consistent_snapshot {
            format!("{}.{}", role_desc.version, meta_key)
        } else {
            meta_key.clone()
        };
        let max_bytes = role_desc
            .length
            .map(|l| l.min(limits.max_tuf_metadata_bytes as u64) as usize)
            .unwrap_or(limits.max_tuf_metadata_bytes);
        let Some(raw) = read_optional_bounded_regular_file_nofollow(
            &meta_dir.join(&filename),
            max_bytes,
            BoundedReadKind::TufMetadata,
        )?
        else {
            continue;
        };
        role_desc.verify_raw_bytes(&raw, &filename)?;
        let parsed = parse_signed_tuf_json::<TufTargetsMetadata>(&raw, &filename)?;
        verify_parsed_signatures(
            &format!("delegation `{}`", role.name),
            &parsed,
            role.threshold,
            &role.keyids,
            &delegations.keys,
        )?;
        let exp = parsed.typed.validate(limits)?;
        if parsed.typed.version != role_desc.version {
            return Err(NsepError::TufInvalid(format!(
                "delegated role `{filename}` version {} != snapshot pinned version {}",
                parsed.typed.version, role_desc.version
            )));
        }
        if exp.is_expired_at(update_start) {
            return Err(NsepError::TufExpired(format!(
                "delegated targets `{}` expired at `{}` relative to update start epoch {}",
                role.name, parsed.typed.expires, update_start.epoch_s
            )));
        }
        let cloned = parsed.typed.clone();
        verified_out.insert(role.name.clone(), (parsed.typed, raw));
        verify_delegated_children(
            &cloned,
            meta_dir,
            consistent_snapshot,
            update_start,
            snapshot,
            limits,
            remaining_visits,
            verified_out,
        )?;
    }
    Ok(())
}

/// Performs WAL-protected enclave TUF update under `TsLock -> L1 Enclave -> L2 TufRepo` locking.
pub fn update_enclave_tuf_repository_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: Option<&Path>,
    repo_id: &str,
    source_repo_dir: &Path,
    trusted_time: &dyn TrustedTimeProvider,
    limits: &ResourceLimits,
) -> Result<TufRepoUpdateReport> {
    update_enclave_tuf_repository_internal(
        enclave_dir,
        trust_store_path,
        repo_id,
        source_repo_dir,
        trusted_time,
        limits,
        #[cfg(test)]
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn update_enclave_tuf_repository_internal(
    enclave_dir: &Path,
    trust_store_path: Option<&Path>,
    repo_id: &str,
    source_repo_dir: &Path,
    trusted_time: &dyn TrustedTimeProvider,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<TufUpdateFaultPoint>,
) -> Result<TufRepoUpdateReport> {
    limits.validate()?;
    validate_tuf_repo_id(repo_id)?;
    let _ts_lock = if let Some(ts_path) = trust_store_path {
        Some(crate::trust::TrustStore::open_locked(ts_path)?)
    } else {
        None
    };

    ensure_dir_nofollow(enclave_dir)?;
    let enclave_lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let enclave_proof = enclave_lock.proof();
    let tuf_lock = acquire_tuf_repo_lock_under_enclave(
        &enclave_proof,
        enclave_dir,
        repo_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;

    update_enclave_tuf_locked(
        &enclave_proof,
        &tuf_lock.proof(),
        enclave_dir,
        repo_id,
        source_repo_dir,
        trusted_time,
        limits,
        #[cfg(test)]
        fault,
    )
}

/// Dry-run verifies a candidate offline TUF source repository against an already-bootstrapped
/// enclave's trusted root and rollback floors under `TsLock -> L1 Shared -> L2 Exclusive`,
/// without committing state updates into the enclave.
pub fn verify_enclave_tuf_source_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: Option<&Path>,
    repo_id: &str,
    source_repo_dir: &Path,
    trusted_time: &dyn TrustedTimeProvider,
    verify_target_blobs: bool,
    limits: &ResourceLimits,
) -> Result<VerifiedTufBundle> {
    limits.validate()?;
    validate_tuf_repo_id(repo_id)?;
    let _ts_lock = if let Some(ts_path) = trust_store_path {
        Some(crate::trust::TrustStore::open_locked(ts_path)?)
    } else {
        None
    };

    ensure_dir_nofollow(enclave_dir)?;
    let enclave_lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let enclave_proof = enclave_lock.proof();
    let tuf_lock = acquire_tuf_repo_lock_under_enclave(
        &enclave_proof,
        enclave_dir,
        repo_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;
    if !tuf_lock.proof().is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: enclave TUF verify requires exclusive L2 TufRepoLock".to_string(),
        ));
    }

    let repo_dir = enclave_tuf_repo_dir(enclave_dir, repo_id);
    if !repo_state_path(&repo_dir).exists() {
        return Err(NsepError::TufUnavailable(format!(
            "TUF repository `{repo_id}` is not bootstrapped in `{}` (run `oort-cp repository trust` first)",
            enclave_dir.display()
        )));
    }
    let _ = open_dir_nofollow(&repo_dir)?;
    let _recovered_wal = recover_enclave_tuf_repo_locked(&repo_dir, limits)?;
    let (_prev_state, bundle) = load_prior_and_verify_source_locked(
        &repo_dir,
        repo_id,
        source_repo_dir,
        trusted_time,
        limits,
    )?;

    if verify_target_blobs {
        let (_meta_dir, targets_dir) = ensure_local_source_repo_dirs(source_repo_dir)?;
        let _tfd = open_dir_nofollow(&targets_dir)?;
        for (target_path, _role, desc) in bundle.list_all_targets() {
            verify_target_file_on_disk(
                &targets_dir,
                &target_path,
                &desc,
                bundle.root.consistent_snapshot,
                limits,
            )?;
        }
    }

    Ok(bundle)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn update_enclave_tuf_locked(
    _enclave_lock: &EnclaveLockProof<'_>,
    tuf_lock: &TufRepoLockProof<'_>,
    enclave_dir: &Path,
    repo_id: &str,
    source_repo_dir: &Path,
    trusted_time: &dyn TrustedTimeProvider,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<TufUpdateFaultPoint>,
) -> Result<TufRepoUpdateReport> {
    if !tuf_lock.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: TUF repository update requires exclusive L2 TufRepoLock".to_string(),
        ));
    }
    let repo_dir = enclave_tuf_repo_dir(enclave_dir, repo_id);
    if !repo_state_path(&repo_dir).exists() {
        return Err(NsepError::TufUnavailable(format!(
            "TUF repository `{repo_id}` is not bootstrapped in `{}` (run `oort-cp repository trust` first)",
            enclave_dir.display()
        )));
    }
    let _ = open_dir_nofollow(&repo_dir)?;

    // Step 0: Recover any interrupted prior WAL transaction cleanly before trusting state.
    let _recovered_wal = recover_enclave_tuf_repo_locked(&repo_dir, limits)?;

    // Steps 1-3: Capture start clock, verify monotonic trusted time, and execute full §5 chain verification.
    let (prev_state, bundle) = load_prior_and_verify_source_locked(
        &repo_dir,
        repo_id,
        source_repo_dir,
        trusted_time,
        limits,
    )?;

    let next_state = TufRepoStateSummary {
        format_version: REPO_STATE_FORMAT.to_string(),
        repository_id: repo_id.to_string(),
        consistent_snapshot: bundle.root.consistent_snapshot,
        bootstrap_root_sha256: prev_state.bootstrap_root_sha256.clone(),
        bootstrap_root_version: prev_state.bootstrap_root_version,
        root_version: bundle.root.version,
        root_expires: bundle.root.expires.clone(),
        timestamp_version: bundle.timestamp.version,
        timestamp_snapshot_version: bundle.timestamp.snapshot_desc()?.version,
        timestamp_expires: Some(bundle.timestamp.expires.clone()),
        snapshot_version: bundle.snapshot.version,
        snapshot_expires: Some(bundle.snapshot.expires.clone()),
        targets_version: bundle.targets.version,
        targets_expires: Some(bundle.targets.expires.clone()),
        snapshot_role_versions: bundle.trusted_snapshot_role_versions.clone(),
        last_trusted_epoch_s: Some(bundle.update_start_clock.epoch_s),
        last_trusted_time_source: Some(bundle.update_start_clock.source.clone()),
        fast_forward_recovery_count: prev_state.fast_forward_recovery_count.saturating_add(
            if bundle.fast_forward_recovery_purged {
                1
            } else {
                0
            },
        ),
    };

    // Step 4: Two-phase crash-consistent WAL commit into enclave TUF store.
    commit_tuf_update_wal_locked(
        &repo_dir,
        &prev_state,
        &next_state,
        &bundle,
        #[cfg(test)]
        fault,
    )?;

    let rotated_versions: Vec<u32> = bundle.rotated_roots.keys().copied().collect();
    let target_count = bundle.list_all_targets().len();

    Ok(TufRepoUpdateReport {
        outcome: RepositoryOutcomeKind::Verified,
        repository_id: repo_id.to_string(),
        state: next_state,
        rotated_root_versions: rotated_versions,
        fast_forward_recovery_purged: bundle.fast_forward_recovery_purged,
        update_start_clock: bundle.update_start_clock,
        verified_target_count: target_count,
    })
}

fn load_prior_and_verify_source_locked(
    repo_dir: &Path,
    repo_id: &str,
    source_repo_dir: &Path,
    trusted_time: &dyn TrustedTimeProvider,
    limits: &ResourceLimits,
) -> Result<(TufRepoStateSummary, VerifiedTufBundle)> {
    // Step 1 (§5.1): Capture fixed trusted update-start instant BEFORE any verification or mutation.
    let update_start = trusted_time.capture_update_start_time()?;

    // Step 2 (§5.2): Load persisted trusted state and metadata.
    let prev_state = load_enclave_repo_state(repo_dir, limits)?;
    if prev_state.repository_id != repo_id {
        return Err(NsepError::TufInvalid(format!(
            "persisted repo_state id `{}` != requested `{repo_id}`",
            prev_state.repository_id
        )));
    }
    if let Some(prev_epoch) = prev_state.last_trusted_epoch_s {
        if update_start.epoch_s < prev_epoch {
            return Err(NsepError::TufTimeIndeterminate(format!(
                "supplied trusted epoch {} regressed below persisted enclave epoch {prev_epoch} (anti-freeze protection)",
                update_start.epoch_s
            )));
        }
    }
    let trusted_root_raw = read_bounded_regular_file_nofollow(
        &repo_dir.join("root.json"),
        limits.max_tuf_root_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let parsed_root = parse_signed_tuf_json::<TufRootMetadata>(&trusted_root_raw, "enclave_root")?;
    let _ = parsed_root.typed.validate()?;
    if parsed_root.typed.version != prev_state.root_version {
        return Err(NsepError::TufInvalid(format!(
            "corrupted enclave TUF state: root.json v{} != repo_state.root_version {}",
            parsed_root.typed.version, prev_state.root_version
        )));
    }

    let prior_ts = load_optional_signed::<TufTimestampMetadata>(
        &repo_dir.join("timestamp.json"),
        limits.max_tuf_metadata_bytes,
        "enclave_timestamp",
    )?;
    let prior_snap = load_optional_signed::<TufSnapshotMetadata>(
        &repo_dir.join("snapshot.json"),
        limits.max_tuf_metadata_bytes,
        "enclave_snapshot",
    )?;

    // Step 3 (§5.3-5.6): Run complete verification over offline transfer directory.
    let bundle = execute_tuf_verification_workflow(
        update_start,
        parsed_root.typed,
        trusted_root_raw,
        prior_ts,
        prior_snap,
        &prev_state.snapshot_role_versions,
        source_repo_dir,
        limits,
    )?;
    Ok((prev_state, bundle))
}

fn load_enclave_repo_state(
    repo_dir: &Path,
    limits: &ResourceLimits,
) -> Result<TufRepoStateSummary> {
    let raw = read_bounded_regular_file_nofollow(
        &repo_state_path(repo_dir),
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let st: TufRepoStateSummary = serde_json::from_slice(&raw)?;
    if st.format_version != REPO_STATE_FORMAT {
        return Err(NsepError::TufInvalid(format!(
            "unsupported enclave TUF repo_state format `{}`",
            st.format_version
        )));
    }
    Ok(st)
}

fn load_optional_signed<T: for<'de> Deserialize<'de>>(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Option<(T, Vec<u8>)>> {
    match read_optional_bounded_regular_file_nofollow(
        path,
        max_bytes,
        BoundedReadKind::TufMetadata,
    )? {
        Some(raw) => {
            let parsed = parse_signed_tuf_json::<T>(&raw, label)?;
            Ok(Some((parsed.typed, raw)))
        }
        None => Ok(None),
    }
}

fn commit_tuf_update_wal_locked(
    repo_dir: &Path,
    prev_state: &TufRepoStateSummary,
    next_state: &TufRepoStateSummary,
    bundle: &VerifiedTufBundle,
    #[cfg(test)] fault: Option<TufUpdateFaultPoint>,
) -> Result<()> {
    let backup = wal_backup_dir(repo_dir);
    let stage = wal_stage_dir(repo_dir);
    if backup.exists() {
        remove_dir_tree_nofollow(repo_dir, ".wal_backup", 64)?;
    }
    if stage.exists() {
        remove_dir_tree_nofollow(repo_dir, ".wal_stage", 64)?;
    }
    ensure_private_dir_nofollow(&backup)?;
    ensure_private_dir_nofollow(&backup.join("delegations"))?;
    ensure_private_dir_nofollow(&stage)?;
    ensure_private_dir_nofollow(&stage.join("delegations"))?;
    ensure_private_dir_nofollow(&repo_dir.join("delegations"))?;

    // Backup previous live metadata for rollback on crash during Prepared phase.
    copy_if_exists_atomic(&repo_dir.join("root.json"), &backup.join("root.json"))?;
    let had_ts = copy_if_exists_atomic(
        &repo_dir.join("timestamp.json"),
        &backup.join("timestamp.json"),
    )?;
    let had_snap = copy_if_exists_atomic(
        &repo_dir.join("snapshot.json"),
        &backup.join("snapshot.json"),
    )?;
    let had_tgt =
        copy_if_exists_atomic(&repo_dir.join("targets.json"), &backup.join("targets.json"))?;
    let mut backed_del = Vec::new();
    let del_dir = repo_dir.join("delegations");
    if del_dir.exists() {
        for entry in fs::read_dir(&del_dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if let Some(stem) = fname.strip_suffix(".json") {
                if validate_tuf_role_name(stem).is_ok() {
                    copy_if_exists_atomic(&entry.path(), &backup.join("delegations").join(&fname))?;
                    backed_del.push(stem.to_string());
                }
            }
        }
    }

    // Stage new verified metadata artifacts.
    write_atomic_replace_nofollow(&stage.join("root.json"), &bundle.root_raw)?;
    write_atomic_replace_nofollow(&stage.join("timestamp.json"), &bundle.timestamp_raw)?;
    write_atomic_replace_nofollow(&stage.join("snapshot.json"), &bundle.snapshot_raw)?;
    write_atomic_replace_nofollow(&stage.join("targets.json"), &bundle.targets_raw)?;
    let mut staged_rot = Vec::new();
    for (ver, raw) in &bundle.rotated_roots {
        write_atomic_replace_nofollow(&stage.join(format!("{ver}.root.json")), raw)?;
        staged_rot.push(*ver);
    }
    let mut staged_del = Vec::new();
    for (role, (_meta, raw)) in &bundle.delegated_targets {
        write_atomic_replace_nofollow(
            &stage.join("delegations").join(format!("{role}.json")),
            raw,
        )?;
        staged_del.push(role.clone());
    }
    sync_dir_nofollow(&stage.join("delegations"))?;
    sync_dir_nofollow(&stage)?;
    sync_dir_nofollow(&backup.join("delegations"))?;
    sync_dir_nofollow(&backup)?;

    let mut pending = PendingTufUpdateTx {
        format_version: PENDING_TX_FORMAT.to_string(),
        repository_id: next_state.repository_id.clone(),
        phase: TufWalPhase::Prepared,
        prev_state: prev_state.clone(),
        next_state: next_state.clone(),
        had_prior_timestamp: had_ts,
        had_prior_snapshot: had_snap,
        had_prior_targets: had_tgt,
        delegated_roles_backed_up: backed_del,
        delegated_roles_staged: staged_del,
        rotated_root_versions_staged: staged_rot,
    };
    write_atomic_replace_nofollow(
        &pending_tx_path(repo_dir),
        &serde_json::to_vec_pretty(&pending)?,
    )?;
    sync_dir_nofollow(repo_dir)?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(TufUpdateFaultPoint::AfterPendingTxBeforeMetadataWrite)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected WAL fault AfterPendingTxBeforeMetadataWrite",
        )));
    }

    // Write live root (plus rotated chain files) first.
    write_atomic_replace_nofollow(&repo_dir.join("root.json"), &bundle.root_raw)?;
    for (ver, raw) in &bundle.rotated_roots {
        write_atomic_replace_nofollow(&repo_dir.join(format!("{ver}.root.json")), raw)?;
    }

    #[cfg(test)]
    if matches!(
        fault,
        Some(TufUpdateFaultPoint::AfterRootWriteBeforeSnapshot)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected WAL fault AfterRootWriteBeforeSnapshot",
        )));
    }

    // Write remaining verified metadata files.
    write_atomic_replace_nofollow(&repo_dir.join("timestamp.json"), &bundle.timestamp_raw)?;
    write_atomic_replace_nofollow(&repo_dir.join("snapshot.json"), &bundle.snapshot_raw)?;
    write_atomic_replace_nofollow(&repo_dir.join("targets.json"), &bundle.targets_raw)?;

    // Synchronize delegations folder atomically inside phase.
    if del_dir.exists() {
        for entry in fs::read_dir(&del_dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if let Some(stem) = fname.strip_suffix(".json") {
                if !bundle.delegated_targets.contains_key(stem) {
                    let _ = remove_regular_file_nofollow(&entry.path());
                }
            }
        }
    }
    for (role, (_meta, raw)) in &bundle.delegated_targets {
        write_atomic_replace_nofollow(&del_dir.join(format!("{role}.json")), raw)?;
    }
    sync_dir_nofollow(&del_dir)?;
    sync_dir_nofollow(repo_dir)?;

    // Commit-point flip: mark MetadataCommitted BEFORE writing final repo_state.json!
    pending.phase = TufWalPhase::MetadataCommitted;
    write_atomic_replace_nofollow(
        &pending_tx_path(repo_dir),
        &serde_json::to_vec_pretty(&pending)?,
    )?;
    sync_dir_nofollow(repo_dir)?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(TufUpdateFaultPoint::AfterMetadataBeforeStateCommit)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected WAL fault AfterMetadataBeforeStateCommit",
        )));
    }

    write_atomic_replace_nofollow(
        &repo_state_path(repo_dir),
        &serde_json::to_vec_pretty(next_state)?,
    )?;
    sync_dir_nofollow(repo_dir)?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(TufUpdateFaultPoint::AfterStateCommitBeforePendingCleanup)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected WAL fault AfterStateCommitBeforePendingCleanup",
        )));
    }

    cleanup_wal_artifacts(repo_dir)?;
    Ok(())
}

fn recover_enclave_tuf_repo_locked(repo_dir: &Path, limits: &ResourceLimits) -> Result<bool> {
    let tx_p = pending_tx_path(repo_dir);
    let Some(raw) = read_optional_bounded_regular_file_nofollow(
        &tx_p,
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufTxJournal,
    )?
    else {
        cleanup_wal_artifacts(repo_dir)?;
        return Ok(false);
    };

    let tx: PendingTufUpdateTx = serde_json::from_slice(&raw)?;
    if tx.format_version != PENDING_TX_FORMAT {
        return Err(NsepError::TufInvalid(format!(
            "unsupported TUF pending WAL tx format `{}`",
            tx.format_version
        )));
    }

    let backup = wal_backup_dir(repo_dir);
    let stage = wal_stage_dir(repo_dir);

    match tx.phase {
        TufWalPhase::Prepared => {
            // Crash occurred prior to MetadataCommitted: roll back strictly to pre-update snapshot.
            let _ = copy_if_exists_atomic(&backup.join("root.json"), &repo_dir.join("root.json"))?;
            restore_or_remove(
                tx.had_prior_timestamp,
                &backup.join("timestamp.json"),
                &repo_dir.join("timestamp.json"),
            )?;
            restore_or_remove(
                tx.had_prior_snapshot,
                &backup.join("snapshot.json"),
                &repo_dir.join("snapshot.json"),
            )?;
            restore_or_remove(
                tx.had_prior_targets,
                &backup.join("targets.json"),
                &repo_dir.join("targets.json"),
            )?;
            for ver in &tx.rotated_root_versions_staged {
                if *ver > tx.prev_state.root_version {
                    let p = repo_dir.join(format!("{ver}.root.json"));
                    if p.exists() {
                        let _ = remove_regular_file_nofollow(&p);
                    }
                }
            }
            let del_dir = repo_dir.join("delegations");
            if del_dir.exists() {
                for role in &tx.delegated_roles_staged {
                    if !tx.delegated_roles_backed_up.contains(role) {
                        let p = del_dir.join(format!("{role}.json"));
                        if p.exists() {
                            let _ = remove_regular_file_nofollow(&p);
                        }
                    }
                }
            }
            for role in &tx.delegated_roles_backed_up {
                let _ = copy_if_exists_atomic(
                    &backup.join("delegations").join(format!("{role}.json")),
                    &del_dir.join(format!("{role}.json")),
                )?;
            }
            write_atomic_replace_nofollow(
                &repo_state_path(repo_dir),
                &serde_json::to_vec_pretty(&tx.prev_state)?,
            )?;
        }
        TufWalPhase::MetadataCommitted => {
            // All new verified metadata files were already committed & synced; ensure staged files
            // (in case cleanup/copy was verified) and commit next_state atomically forward.
            let _ = copy_if_exists_atomic(&stage.join("root.json"), &repo_dir.join("root.json"))?;
            let _ = copy_if_exists_atomic(
                &stage.join("timestamp.json"),
                &repo_dir.join("timestamp.json"),
            )?;
            let _ = copy_if_exists_atomic(
                &stage.join("snapshot.json"),
                &repo_dir.join("snapshot.json"),
            )?;
            let _ =
                copy_if_exists_atomic(&stage.join("targets.json"), &repo_dir.join("targets.json"))?;
            for role in &tx.delegated_roles_staged {
                let _ = copy_if_exists_atomic(
                    &stage.join("delegations").join(format!("{role}.json")),
                    &repo_dir.join("delegations").join(format!("{role}.json")),
                )?;
            }
            write_atomic_replace_nofollow(
                &repo_state_path(repo_dir),
                &serde_json::to_vec_pretty(&tx.next_state)?,
            )?;
        }
    }

    sync_dir_nofollow(repo_dir)?;
    cleanup_wal_artifacts(repo_dir)?;
    Ok(true)
}

fn cleanup_wal_artifacts(repo_dir: &Path) -> Result<()> {
    let tx = pending_tx_path(repo_dir);
    if tx.exists() {
        remove_regular_file_nofollow(&tx)?;
    }
    let backup = wal_backup_dir(repo_dir);
    if backup.exists() {
        remove_dir_tree_nofollow(repo_dir, ".wal_backup", 64)?;
    }
    let stage = wal_stage_dir(repo_dir);
    if stage.exists() {
        remove_dir_tree_nofollow(repo_dir, ".wal_stage", 64)?;
    }
    Ok(())
}

fn copy_if_exists_atomic(src: &Path, dst: &Path) -> Result<bool> {
    if !src.exists() {
        return Ok(false);
    }
    let bytes = read_bounded_regular_file_nofollow(
        src,
        ResourceLimits::default().max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    write_atomic_replace_nofollow(dst, &bytes)?;
    Ok(true)
}

fn restore_or_remove(had_prior: bool, backup_src: &Path, live_dst: &Path) -> Result<()> {
    if had_prior {
        let _ = copy_if_exists_atomic(backup_src, live_dst)?;
    } else if live_dst.exists() {
        let _ = remove_regular_file_nofollow(live_dst);
    }
    Ok(())
}

/// Inspects persisted enclave TUF state cleanly (recovers any interrupted WAL first under exclusive L2).
pub fn inspect_trusted_enclave_tuf_state_at_trust_store_path(
    enclave_dir: &Path,
    repo_id: &str,
    limits: &ResourceLimits,
) -> Result<EnclaveTufRepoInspection> {
    limits.validate()?;
    validate_tuf_repo_id(repo_id)?;
    ensure_dir_nofollow(enclave_dir)?;
    let enclave_lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let enclave_proof = enclave_lock.proof();
    let tuf_lock = acquire_tuf_repo_lock_under_enclave(
        &enclave_proof,
        enclave_dir,
        repo_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;
    let _ = &tuf_lock;

    let repo_dir = enclave_tuf_repo_dir(enclave_dir, repo_id);
    if !repo_state_path(&repo_dir).exists() {
        return Err(NsepError::TufUnavailable(format!(
            "TUF repository `{repo_id}` not bootstrapped in enclave `{}`",
            enclave_dir.display()
        )));
    }
    let had_pending_wal = recover_enclave_tuf_repo_locked(&repo_dir, limits)?;
    let state = load_enclave_repo_state(&repo_dir, limits)?;
    let targets = load_committed_target_entries(&repo_dir, limits)?;

    Ok(EnclaveTufRepoInspection {
        state,
        had_pending_wal,
        targets,
    })
}

/// Lists all verified target artifacts currently trusted in enclave state (`trusted_epoch_s` required
/// to guarantee expired targets/metadata fail closed cleanly as `TufExpired` / `TufTimeIndeterminate`).
pub fn list_verified_tuf_targets(
    enclave_dir: &Path,
    repo_id: &str,
    trusted_time: &dyn TrustedTimeProvider,
    limits: &ResourceLimits,
) -> Result<Vec<TufTargetListingEntry>> {
    limits.validate()?;
    validate_tuf_repo_id(repo_id)?;
    let start = trusted_time.capture_update_start_time()?;

    ensure_dir_nofollow(enclave_dir)?;
    let enclave_lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let enclave_proof = enclave_lock.proof();
    let _tuf_lock = acquire_tuf_repo_lock_under_enclave(
        &enclave_proof,
        enclave_dir,
        repo_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;

    let repo_dir = enclave_tuf_repo_dir(enclave_dir, repo_id);
    if !repo_state_path(&repo_dir).exists() {
        return Err(NsepError::TufUnavailable(format!(
            "TUF repository `{repo_id}` not bootstrapped in enclave"
        )));
    }
    let _ = recover_enclave_tuf_repo_locked(&repo_dir, limits)?;
    let bundle = load_and_reverify_committed_bundle_at_clock(&repo_dir, start, limits)?;
    Ok(bundle
        .list_all_targets()
        .into_iter()
        .map(|(target_path, signing_role, desc)| TufTargetListingEntry {
            target_path,
            signing_role,
            length: desc.length,
            hashes: desc.hashes,
            custom: desc.custom,
        })
        .collect())
}

fn load_committed_target_entries(
    repo_dir: &Path,
    limits: &ResourceLimits,
) -> Result<Vec<TufTargetListingEntry>> {
    let Some(t_raw) = read_optional_bounded_regular_file_nofollow(
        &repo_dir.join("targets.json"),
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?
    else {
        return Ok(Vec::new());
    };
    let parsed = parse_signed_tuf_json::<TufTargetsMetadata>(&t_raw, "enclave_targets")?;
    let mut entries: Vec<TufTargetListingEntry> = parsed
        .typed
        .targets
        .into_iter()
        .map(|(p, desc)| TufTargetListingEntry {
            target_path: p,
            signing_role: "targets".to_string(),
            length: desc.length,
            hashes: desc.hashes,
            custom: desc.custom,
        })
        .collect();
    let del_dir = repo_dir.join("delegations");
    if del_dir.exists() {
        for entry in fs::read_dir(&del_dir)? {
            let entry = entry?;
            let fname = entry.file_name().to_string_lossy().into_owned();
            if let Some(role) = fname.strip_suffix(".json") {
                let raw = read_bounded_regular_file_nofollow(
                    &entry.path(),
                    limits.max_tuf_metadata_bytes,
                    BoundedReadKind::TufMetadata,
                )?;
                let d_parsed = parse_signed_tuf_json::<TufTargetsMetadata>(&raw, &fname)?;
                for (p, desc) in d_parsed.typed.targets {
                    entries.push(TufTargetListingEntry {
                        target_path: p,
                        signing_role: role.to_string(),
                        length: desc.length,
                        hashes: desc.hashes,
                        custom: desc.custom,
                    });
                }
            }
        }
    }
    Ok(entries)
}

fn load_and_reverify_committed_bundle_at_clock(
    repo_dir: &Path,
    clock: TrustedUpdateClock,
    limits: &ResourceLimits,
) -> Result<VerifiedTufBundle> {
    let state = load_enclave_repo_state(repo_dir, limits)?;
    if let Some(prev_epoch) = state.last_trusted_epoch_s {
        if clock.epoch_s < prev_epoch {
            return Err(NsepError::TufTimeIndeterminate(format!(
                "supplied trusted epoch {} regressed below persisted enclave epoch {prev_epoch} (anti-freeze protection)",
                clock.epoch_s
            )));
        }
    }
    let root_raw = read_bounded_regular_file_nofollow(
        &repo_dir.join("root.json"),
        limits.max_tuf_root_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    let root_p = parse_signed_tuf_json::<TufRootMetadata>(&root_raw, "enclave_root")?;
    let root_exp = root_p.typed.validate()?;
    verify_parsed_signatures(
        "root(enclave)",
        &root_p,
        root_p.typed.roles.root.threshold,
        &root_p.typed.roles.root.keyids,
        &root_p.typed.keys,
    )?;
    if root_exp.is_expired_at(&clock) {
        return Err(NsepError::TufExpired(format!(
            "persisted TUF root v{} expired at `{}` relative to trusted epoch {}",
            root_p.typed.version, root_p.typed.expires, clock.epoch_s
        )));
    }

    let ts_raw = read_optional_bounded_regular_file_nofollow(
        &repo_dir.join("timestamp.json"),
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?
    .ok_or_else(|| {
        NsepError::TufUnavailable(
            "enclave TUF cache has no verified timestamp.json; run `oort-cp repository update` first".to_string(),
        )
    })?;
    let ts_p = parse_signed_tuf_json::<TufTimestampMetadata>(&ts_raw, "enclave_timestamp")?;
    verify_parsed_signatures(
        "timestamp(enclave)",
        &ts_p,
        root_p.typed.roles.timestamp.threshold,
        &root_p.typed.roles.timestamp.keyids,
        &root_p.typed.keys,
    )?;
    let (ts_exp, snap_desc) = ts_p.typed.validate()?;
    if ts_exp.is_expired_at(&clock) {
        return Err(NsepError::TufExpired(format!(
            "persisted TUF timestamp v{} expired at `{}` relative to trusted epoch {}",
            ts_p.typed.version, ts_p.typed.expires, clock.epoch_s
        )));
    }

    let snap_raw = read_bounded_regular_file_nofollow(
        &repo_dir.join("snapshot.json"),
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    snap_desc.verify_raw_bytes(&snap_raw, "enclave_snapshot")?;
    let snap_p = parse_signed_tuf_json::<TufSnapshotMetadata>(&snap_raw, "enclave_snapshot")?;
    verify_parsed_signatures(
        "snapshot(enclave)",
        &snap_p,
        root_p.typed.roles.snapshot.threshold,
        &root_p.typed.roles.snapshot.keyids,
        &root_p.typed.keys,
    )?;
    let snap_exp = snap_p.typed.validate()?;
    if snap_p.typed.version != snap_desc.version {
        return Err(NsepError::TufInvalid(
            "persisted enclave snapshot version disagrees with timestamp".to_string(),
        ));
    }
    if snap_exp.is_expired_at(&clock) {
        return Err(NsepError::TufExpired(format!(
            "persisted TUF snapshot v{} expired at `{}` relative to trusted epoch {}",
            snap_p.typed.version, snap_p.typed.expires, clock.epoch_s
        )));
    }

    let tgt_desc = snap_p.typed.targets_desc()?;
    let tgt_raw = read_bounded_regular_file_nofollow(
        &repo_dir.join("targets.json"),
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )?;
    tgt_desc.verify_raw_bytes(&tgt_raw, "enclave_targets")?;
    let tgt_p = parse_signed_tuf_json::<TufTargetsMetadata>(&tgt_raw, "enclave_targets")?;
    verify_parsed_signatures(
        "targets(enclave)",
        &tgt_p,
        root_p.typed.roles.targets.threshold,
        &root_p.typed.roles.targets.keyids,
        &root_p.typed.keys,
    )?;
    let tgt_exp = tgt_p.typed.validate(limits)?;
    if tgt_p.typed.version != tgt_desc.version {
        return Err(NsepError::TufInvalid(
            "persisted enclave targets version disagrees with snapshot".to_string(),
        ));
    }
    if tgt_exp.is_expired_at(&clock) {
        return Err(NsepError::TufExpired(format!(
            "persisted TUF targets v{} expired at `{}` relative to trusted epoch {}",
            tgt_p.typed.version, tgt_p.typed.expires, clock.epoch_s
        )));
    }

    let mut delegated_targets = BTreeMap::new();
    let mut rem = limits.max_tuf_delegation_visits;
    verify_delegated_children(
        &tgt_p.typed,
        &repo_dir.join("delegations"),
        false,
        &clock,
        &snap_p.typed,
        limits,
        &mut rem,
        &mut delegated_targets,
    )?;

    Ok(VerifiedTufBundle {
        update_start_clock: clock,
        root: root_p.typed,
        root_raw,
        rotated_roots: BTreeMap::new(),
        timestamp: ts_p.typed,
        timestamp_raw: ts_raw,
        snapshot: snap_p.typed,
        snapshot_raw: snap_raw,
        targets: tgt_p.typed,
        targets_raw: tgt_raw,
        delegated_targets,
        trusted_snapshot_role_versions: state.snapshot_role_versions,
        fast_forward_recovery_purged: false,
    })
}

/// Streams and cryptographically verifies a target artifact on disk against `desc`.
pub(crate) fn verify_target_file_on_disk(
    targets_dir: &Path,
    target_path: &str,
    desc: &TufTargetFileDesc,
    consistent_snapshot: bool,
    limits: &ResourceLimits,
) -> Result<(PathBuf, u64, String, String)> {
    let sha256_expected = desc.sha256_hex().ok_or_else(|| {
        NsepError::TufUnsupported(format!(
            "TUF target `{target_path}` does not declare `sha256` hash required for consistent resolution"
        ))
    })?;
    let rel_disk =
        consistent_target_relative_path(target_path, sha256_expected, consistent_snapshot)?;
    let (dirs, leaf) = split_safe_relative_components(&rel_disk)?;
    let mut src_path = targets_dir.to_path_buf();
    for d in dirs {
        src_path.push(d);
    }
    src_path.push(leaf);

    check_no_intermediate_user_symlinks(path_parent_or_dot(&src_path))?;
    let mut f = match fs::symlink_metadata(&src_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TufUnavailable(format!(
                "verified TUF target file missing at `{}`",
                src_path.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => open_regular_file_path_nofollow(&src_path)?,
    };
    let meta_len = f.metadata()?.len();
    if meta_len != desc.length {
        return Err(NsepError::TufInvalid(format!(
            "TUF target `{target_path}` size mismatch: metadata declares {}, disk file `{}` is {meta_len}",
            desc.length,
            src_path.display()
        )));
    }
    validate_single_payload_size(meta_len, limits.max_tuf_target_bytes, target_path)?;

    let mut hasher = DualHashWriter::new();
    let mut buf = vec![0u8; limits.stream_chunk_size_bytes];
    let mut total: u64 = 0;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or_else(|| {
            NsepError::TufInvalid("byte counter overflow verifying target".to_string())
        })?;
        if total > desc.length {
            return Err(NsepError::TufInvalid(format!(
                "TUF target `{target_path}` grew concurrently beyond declared length {}",
                desc.length
            )));
        }
        hasher.update(&buf[..n]);
    }
    if total != desc.length {
        return Err(NsepError::TufInvalid(format!(
            "TUF target `{target_path}` truncated/changed concurrently: read {total}, expected {}",
            desc.length
        )));
    }
    let (verified_len, actual_sha256, actual_sha512) = hasher.finish();
    let mut computed_map = BTreeMap::new();
    for alg in desc.hashes.keys() {
        match alg.as_str() {
            "sha256" => {
                computed_map.insert("sha256", actual_sha256.as_str());
            }
            "sha512" => {
                computed_map.insert("sha512", actual_sha512.as_str());
            }
            _ => {}
        }
    }
    for (alg, expected) in &desc.hashes {
        if let Some(actual) = computed_map.get(alg.as_str()) {
            if *actual != expected.as_str() {
                return Err(NsepError::TufInvalid(format!(
                    "TUF target `{target_path}` {alg} digest mismatch: expected `{expected}`, got `{actual}`"
                )));
            }
        }
    }
    let _ = verify_bytes_against_hashes;
    Ok((src_path, verified_len, actual_sha256, actual_sha512))
}

/// Streams and exports one verified TUF target file to `destination_file` cleanly using atomic
/// no-clobber/explicit-replace + symlink-safe operations after re-verifying TUF trust chain and digests.
#[allow(clippy::too_many_arguments)]
pub fn export_verified_tuf_target_at_trust_store_path(
    enclave_dir: &Path,
    repo_id: &str,
    source_repo_dir: &Path,
    target_path: &str,
    destination_file: &Path,
    overwrite: bool,
    trusted_time: &dyn TrustedTimeProvider,
    limits: &ResourceLimits,
) -> Result<TufTargetExportReport> {
    limits.validate()?;
    validate_tuf_repo_id(repo_id)?;
    let norm_target = validate_tuf_target_path(target_path)?;
    validate_regular_file_path_syntax(destination_file)?;

    let update_report = update_enclave_tuf_repository_at_trust_store_path(
        enclave_dir,
        None,
        repo_id,
        source_repo_dir,
        trusted_time,
        limits,
    )?;
    let (_meta_dir, targets_dir) = ensure_local_source_repo_dirs(source_repo_dir)?;

    ensure_dir_nofollow(enclave_dir)?;
    let enclave_lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
    let ep = enclave_lock.proof();
    let _tuf_lock = acquire_tuf_repo_lock_under_enclave(
        &ep,
        enclave_dir,
        repo_id,
        LockMode::Shared,
        default_lock_wait(),
    )?;

    let repo_dir = enclave_tuf_repo_dir(enclave_dir, repo_id);
    let bundle = load_and_reverify_committed_bundle_at_clock(
        &repo_dir,
        update_report.update_start_clock,
        limits,
    )?;
    let desc = bundle.resolve_target(&norm_target, limits)?;
    let signing_role = bundle
        .list_all_targets()
        .into_iter()
        .find(|(p, _, _)| p == &norm_target)
        .map(|(_, r, _)| r)
        .unwrap_or_else(|| "targets".to_string());

    let (src_disk_path, _, _, _) = verify_target_file_on_disk(
        &targets_dir,
        &norm_target,
        &desc,
        bundle.root.consistent_snapshot,
        limits,
    )?;

    let (written, s256, s512) = stream_verified_copy_atomic_export(
        &src_disk_path,
        destination_file,
        &desc,
        &norm_target,
        overwrite,
        limits,
        #[cfg(test)]
        None,
    )?;

    Ok(TufTargetExportReport {
        repository_id: repo_id.to_string(),
        target_path: norm_target,
        signing_role,
        destination: destination_file.to_path_buf(),
        verified_bytes: written,
        sha256: s256,
        sha512: s512,
    })
}

fn stream_verified_copy_atomic_export(
    src_disk_path: &Path,
    dest_file: &Path,
    desc: &TufTargetFileDesc,
    label: &str,
    overwrite: bool,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<TufUpdateFaultPoint>,
) -> Result<(u64, String, String)> {
    let parent = path_parent_or_dot(dest_file);
    ensure_dir_nofollow(parent)?;
    if let Ok(meta) = fs::symlink_metadata(dest_file) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(NsepError::UnsafePath(format!(
                "export destination `{}` must be a regular non-symlink file",
                dest_file.display()
            )));
        }
        if !overwrite {
            return Err(NsepError::UnsafePath(format!(
                "export destination `{}` already exists (pass `--force` to replace atomically)",
                dest_file.display()
            )));
        }
    }

    let tmp = create_private_temp_dir_nofollow(parent, ".tuf-exp-")?;
    let staged = tmp.path().join("export.bin");
    let mut src = open_regular_file_path_nofollow(src_disk_path)?;
    let mut dst = File::create(&staged)?;
    let mut hasher = DualHashWriter::new();
    let mut buf = vec![0u8; limits.stream_chunk_size_bytes];
    let mut total: u64 = 0;
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or_else(|| {
            NsepError::TufInvalid("byte counter overflow during target export".to_string())
        })?;
        if total > desc.length {
            return Err(NsepError::TufInvalid(format!(
                "target `{label}` grew concurrently beyond declared length {}",
                desc.length
            )));
        }
        #[cfg(test)]
        if matches!(fault, Some(TufUpdateFaultPoint::DuringTargetStreamCopy)) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault DuringTargetStreamCopy",
            )));
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
    }
    dst.flush()?;
    dst.sync_all()?;
    drop(dst);

    let (len, s256, s512) = hasher.finish();
    if len != desc.length {
        return Err(NsepError::TufInvalid(format!(
            "target `{label}` size mismatch after copy: {len} != {}",
            desc.length
        )));
    }
    for (alg, exp) in &desc.hashes {
        if alg == "sha256" && &s256 != exp {
            return Err(NsepError::TufInvalid(format!(
                "target `{label}` SHA-256 mismatch after copy"
            )));
        }
        if alg == "sha512" && &s512 != exp {
            return Err(NsepError::TufInvalid(format!(
                "target `{label}` SHA-512 mismatch after copy"
            )));
        }
    }
    verify_private_staging_dir(tmp.path())?;
    if overwrite {
        fs::rename(&staged, dest_file)?;
    } else if fs::hard_link(&staged, dest_file).is_err() {
        if dest_file.exists() {
            return Err(NsepError::UnsafePath(format!(
                "destination `{}` appeared concurrently",
                dest_file.display()
            )));
        }
        fs::rename(&staged, dest_file)?;
    }
    sync_dir_nofollow(parent)?;
    Ok((len, s256, s512))
}

/// Complete offline Phase 3-A -> NSEP pipeline handoff:
///
/// 1. Executes full offline TUF repository update/verification (capturing `--trusted-epoch-s` at §5.1).
/// 2. Resolves & cryptographically verifies exact target length and SHA-256/SHA-512 digests on disk.
/// 3. Extracts the verified `oort-capsule-bundle/v1` archive into an enclave-private `0o700` staging
///    directory (or uses an unpacked directory ONLY if bundle format matches).
/// 4. Verifies authenticated `custom.oort_capsule` metadata (if declared) matches NSEP manifest.
/// 5. Releases the TUF lock cleanly (`0 -> 1 -> 2` dropped before NSEP's `L3`) and passes the
///    extracted capsule directory directly into
///    [`import_capsule_to_local_enclave_with_options_at_trust_store_path`] under strict NSEP +
///    Phase 2-B/C/D checks (NO DEK unwrapping, NO OCI execution, approval/policy gates preserved!).
#[allow(clippy::too_many_arguments)]
pub fn import_tuf_target_into_nsep_enclave_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: &Path,
    repo_id: &str,
    source_repo_dir: &Path,
    target_path: &str,
    trusted_time: &dyn TrustedTimeProvider,
    nsep_options: &ControlPlaneOptions<'_>,
    limits: &ResourceLimits,
) -> Result<TufTargetImportSummary> {
    limits.validate()?;
    validate_tuf_repo_id(repo_id)?;
    let norm_target = validate_tuf_target_path(target_path)?;

    // Ensure Phase 2-D Rego policy / assurance receives the exact same trusted clock if unset.
    let start_clock = trusted_time.capture_update_start_time()?;
    let pinned_clock = ManualTrustedTime::new(Some(start_clock.epoch_s));
    let mut effective_options = nsep_options.clone();
    if effective_options.trusted_epoch_s.is_none() {
        effective_options.trusted_epoch_s = Some(start_clock.epoch_s);
    }

    // 1. Update & commit verified TUF metadata chain inside enclave (L1 Shared -> L2 TufRepo Exclusive).
    let tuf_update = update_enclave_tuf_repository_at_trust_store_path(
        enclave_dir,
        Some(trust_store_path),
        repo_id,
        source_repo_dir,
        &pinned_clock,
        limits,
    )?;

    // 2. Stage & hash-verify exact target bytes into an enclave-private `staging/` PrivateTempDir.
    let (_meta_dir, targets_dir) = ensure_local_source_repo_dirs(source_repo_dir)?;
    let staging_parent = enclave_dir.join("staging");
    ensure_private_dir_nofollow(&staging_parent)?;
    let stage_td = create_private_temp_dir_nofollow(&staging_parent, ".tuf-import-")?;
    let verified_bundle_file = stage_td.path().join("target.oortcap");
    let extracted_capsule_dir = stage_td.path().join("capsule");
    ensure_private_dir_nofollow(&extracted_capsule_dir)?;

    let (target_sha256, custom_oort) = {
        let enclave_lock =
            acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
        let ep = enclave_lock.proof();
        let _tuf_lock = acquire_tuf_repo_lock_under_enclave(
            &ep,
            enclave_dir,
            repo_id,
            LockMode::Shared,
            default_lock_wait(),
        )?;
        let repo_dir = enclave_tuf_repo_dir(enclave_dir, repo_id);
        let bundle = load_and_reverify_committed_bundle_at_clock(&repo_dir, start_clock, limits)?;
        let desc = bundle.resolve_target(&norm_target, limits)?;
        let (src_disk_path, _, _, _) = verify_target_file_on_disk(
            &targets_dir,
            &norm_target,
            &desc,
            bundle.root.consistent_snapshot,
            limits,
        )?;
        let (_len, s256, _s512) = stream_verified_copy_atomic_export(
            &src_disk_path,
            &verified_bundle_file,
            &desc,
            &norm_target,
            false,
            limits,
            #[cfg(test)]
            None,
        )?;
        let custom = desc
            .custom
            .as_ref()
            .and_then(|m| m.get("oort_capsule"))
            .cloned();
        (s256, custom)
    }; // Drop L1 Shared + L2 TufRepo locks cleanly before NSEP acquires TsLock -> L1 Exclusive -> L3!

    // 3. Unpack verified bounded OORT capsule bundle into private staging subdirectory.
    unpack_oort_capsule_bundle(&verified_bundle_file, &extracted_capsule_dir, limits)?;

    // 4. Validate optional authenticated TUF `custom.oort_capsule` claims against the cryptographically
    //    verified NSEP capsule BEFORE mutating enclave storage.
    if let Some(custom_val) = custom_oort {
        let verified_cap = {
            let locked_ts = crate::trust::TrustStore::open_locked(trust_store_path)?;
            crate::capsule::verify_capsule_with_policy(
                &extracted_capsule_dir,
                locked_ts.store(),
                None,
                effective_options.recipient_provider,
                &effective_options.policy,
                limits,
            )?
        };
        if let Some(decl_vendor) = custom_val.get("vendor_id").and_then(|v| v.as_str()) {
            if decl_vendor != verified_cap.manifest.vendor_id {
                return Err(NsepError::TufInvalid(format!(
                    "TUF custom.oort_capsule vendor_id `{decl_vendor}` disagrees with verified NSEP manifest `{}`",
                    verified_cap.manifest.vendor_id
                )));
            }
        }
        if let Some(decl_app) = custom_val.get("application_id").and_then(|v| v.as_str()) {
            if decl_app != verified_cap.manifest.application_id {
                return Err(NsepError::TufInvalid(format!(
                    "TUF custom.oort_capsule application_id `{decl_app}` disagrees with verified NSEP manifest `{}`",
                    verified_cap.manifest.application_id
                )));
            }
        }
        if let Some(decl_seq) = custom_val.get("release_sequence").and_then(|v| v.as_u64()) {
            if decl_seq != verified_cap.manifest.release_sequence {
                return Err(NsepError::TufInvalid(format!(
                    "TUF custom.oort_capsule release_sequence {decl_seq} disagrees with verified NSEP manifest {}",
                    verified_cap.manifest.release_sequence
                )));
            }
        }
        if let Some(decl_dig) = custom_val.get("capsule_digest").and_then(|v| v.as_str()) {
            if decl_dig != verified_cap.capsule_digest {
                return Err(NsepError::TufInvalid(format!(
                    "TUF custom.oort_capsule capsule_digest `{decl_dig}` disagrees with verified NSEP `{}`",
                    verified_cap.capsule_digest
                )));
            }
        }
    }

    // 5. Hand off unpacked capsule strictly to existing NSEP + Phase 2-B/C/D pipeline (ZERO bypass!).
    let nsep_import = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &extracted_capsule_dir,
        enclave_dir,
        trust_store_path,
        &effective_options,
    )?;

    Ok(TufTargetImportSummary {
        tuf_update,
        target_path: norm_target,
        target_sha256,
        nsep_import,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuf_repo::keys::LocalSoftwareTufKey;
    use crate::tuf_repo::metadata::TufRoleDefinition;
    use crate::tuf_repo::vendor::{
        add_file_target_to_repo, init_offline_tuf_repository, publish_vendor_tuf_repository,
        PublishRepoCredentials, VendorRepoInitRequest,
    };
    use tempfile::TempDir;

    fn build_two_publish_repo(root: &Path) -> (PathBuf, PathBuf) {
        let vendor_repo = root.join("vendor_repo");
        let enclave_dir = root.join("enclave");
        fs::create_dir_all(&enclave_dir).unwrap();

        let k_root = LocalSoftwareTufKey::generate("vendor-a", "root").unwrap();
        let k_tgt = LocalSoftwareTufKey::generate("vendor-a", "targets").unwrap();
        let k_snap = LocalSoftwareTufKey::generate("vendor-a", "snapshot").unwrap();
        let k_ts = LocalSoftwareTufKey::generate("vendor-a", "timestamp").unwrap();

        let mut keys = BTreeMap::new();
        keys.insert(
            k_root.key_id().to_string(),
            k_root.public_key_record().clone(),
        );
        keys.insert(
            k_tgt.key_id().to_string(),
            k_tgt.public_key_record().clone(),
        );
        keys.insert(
            k_snap.key_id().to_string(),
            k_snap.public_key_record().clone(),
        );
        keys.insert(k_ts.key_id().to_string(), k_ts.public_key_record().clone());

        init_offline_tuf_repository(
            &vendor_repo,
            &VendorRepoInitRequest {
                repository_id: "wal-test-repo".to_string(),
                vendor_id: "vendor-a".to_string(),
                consistent_snapshot: true,
                keys,
                root_role: TufRoleDefinition {
                    threshold: 1,
                    keyids: vec![k_root.key_id().to_string()],
                },
                targets_role: TufRoleDefinition {
                    threshold: 1,
                    keyids: vec![k_tgt.key_id().to_string()],
                },
                snapshot_role: TufRoleDefinition {
                    threshold: 1,
                    keyids: vec![k_snap.key_id().to_string()],
                },
                timestamp_role: TufRoleDefinition {
                    threshold: 1,
                    keyids: vec![k_ts.key_id().to_string()],
                },
                initial_expires_iso8601: "2035-01-01T00:00:00Z".to_string(),
            },
        )
        .unwrap();

        let f1 = root.join("artifact-v1.bin");
        fs::write(&f1, b"artifact-payload-v1").unwrap();
        add_file_target_to_repo(
            &vendor_repo,
            &f1,
            "art/model.bin",
            None,
            &ResourceLimits::default(),
        )
        .unwrap();
        publish_vendor_tuf_repository(
            &vendor_repo,
            &PublishRepoCredentials {
                root_keys: &[&k_root],
                targets_keys: &[&k_tgt],
                snapshot_keys: &[&k_snap],
                timestamp_keys: &[&k_ts],
                bump_versions: false,
                ..Default::default()
            },
            &ResourceLimits::default(),
        )
        .unwrap();

        let limits = ResourceLimits::default();
        bootstrap_trusted_root_at_trust_store_path(
            &enclave_dir,
            None,
            "wal-test-repo",
            &vendor_repo.join("metadata").join("1.root.json"),
            None,
            &limits,
        )
        .unwrap();
        let clock1 = ManualTrustedTime::new(Some(1_760_000_000));
        update_enclave_tuf_repository_at_trust_store_path(
            &enclave_dir,
            None,
            "wal-test-repo",
            &vendor_repo,
            &clock1,
            &limits,
        )
        .unwrap();

        // Prepare v2 publication
        let f2 = root.join("artifact-v2.bin");
        fs::write(&f2, b"artifact-payload-v2-updated").unwrap();
        add_file_target_to_repo(&vendor_repo, &f2, "art/model.bin", None, &limits).unwrap();
        publish_vendor_tuf_repository(
            &vendor_repo,
            &PublishRepoCredentials {
                root_keys: &[&k_root],
                targets_keys: &[&k_tgt],
                snapshot_keys: &[&k_snap],
                timestamp_keys: &[&k_ts],
                bump_versions: true,
                ..Default::default()
            },
            &limits,
        )
        .unwrap();

        (vendor_repo, enclave_dir)
    }

    #[test]
    fn wal_crash_recovery_covers_all_fault_points_without_mixed_versions() {
        let limits = ResourceLimits::default();
        let clock2 = ManualTrustedTime::new(Some(1_760_000_100));

        // Phase Prepared faults -> must cleanly roll back to v1!
        for fp in [
            TufUpdateFaultPoint::AfterPendingTxBeforeMetadataWrite,
            TufUpdateFaultPoint::AfterRootWriteBeforeSnapshot,
        ] {
            let tmp = TempDir::new().unwrap();
            let (vendor_repo, enclave_dir) = build_two_publish_repo(tmp.path());
            let err = update_enclave_tuf_repository_internal(
                &enclave_dir,
                None,
                "wal-test-repo",
                &vendor_repo,
                &clock2,
                &limits,
                Some(fp),
            )
            .expect_err("injected WAL fault must abort update");
            assert!(matches!(err, NsepError::Io(_)));

            let recovered = inspect_trusted_enclave_tuf_state_at_trust_store_path(
                &enclave_dir,
                "wal-test-repo",
                &limits,
            )
            .unwrap();
            assert!(
                recovered.had_pending_wal,
                "fault {fp:?} must trigger WAL recovery"
            );
            assert_eq!(recovered.state.timestamp_version, 1, "must roll back to v1");
            assert_eq!(recovered.state.snapshot_version, 1);
            assert_eq!(recovered.state.targets_version, 1);

            // Subsequent retry without fault must succeed cleanly to v2.
            let ok2 = update_enclave_tuf_repository_internal(
                &enclave_dir,
                None,
                "wal-test-repo",
                &vendor_repo,
                &clock2,
                &limits,
                None,
            )
            .unwrap();
            assert_eq!(ok2.state.targets_version, 2);
        }

        // Phase MetadataCommitted faults -> must roll forward atomically to v2!
        for fp in [
            TufUpdateFaultPoint::AfterMetadataBeforeStateCommit,
            TufUpdateFaultPoint::AfterStateCommitBeforePendingCleanup,
        ] {
            let tmp = TempDir::new().unwrap();
            let (vendor_repo, enclave_dir) = build_two_publish_repo(tmp.path());
            let err = update_enclave_tuf_repository_internal(
                &enclave_dir,
                None,
                "wal-test-repo",
                &vendor_repo,
                &clock2,
                &limits,
                Some(fp),
            )
            .expect_err("injected fault after MetadataCommitted commit point must abort");
            assert!(matches!(err, NsepError::Io(_)));

            let recovered = inspect_trusted_enclave_tuf_state_at_trust_store_path(
                &enclave_dir,
                "wal-test-repo",
                &limits,
            )
            .unwrap();
            assert!(
                recovered.had_pending_wal,
                "fault {fp:?} must trigger WAL recovery"
            );
            assert_eq!(
                recovered.state.timestamp_version, 2,
                "must roll forward to v2"
            );
            assert_eq!(recovered.state.snapshot_version, 2);
            assert_eq!(recovered.state.targets_version, 2);
        }

        let tmp = TempDir::new().unwrap();
        let (vendor_repo, enclave_dir) = build_two_publish_repo(tmp.path());
        update_enclave_tuf_repository_at_trust_store_path(
            &enclave_dir,
            None,
            "wal-test-repo",
            &vendor_repo,
            &clock2,
            &limits,
        )
        .unwrap();

        // Target stream copy fault must leave zero partial or overwritten destination file.
        let dest = tmp.path().join("export.bin");
        fs::write(&dest, b"pre-existing-safe-file").unwrap();
        let enclave_lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Shared, default_lock_wait()).unwrap();
        let e_proof = enclave_lock.proof();
        let _t_lock = acquire_tuf_repo_lock_under_enclave(
            &e_proof,
            &enclave_dir,
            "wal-test-repo",
            LockMode::Exclusive,
            default_lock_wait(),
        )
        .unwrap();
        let bundle = load_and_reverify_committed_bundle_at_clock(
            &enclave_tuf_repo_dir(&enclave_dir, "wal-test-repo"),
            clock2.capture_update_start_time().unwrap(),
            &limits,
        )
        .unwrap();
        let desc = bundle.resolve_target("art/model.bin", &limits).unwrap();
        let (src_path, _, _, _) = verify_target_file_on_disk(
            &vendor_repo.join("targets"),
            "art/model.bin",
            &desc,
            bundle.root.consistent_snapshot,
            &limits,
        )
        .unwrap();
        let copy_err = stream_verified_copy_atomic_export(
            &src_path,
            &dest,
            &desc,
            "art/model.bin",
            true,
            &limits,
            Some(TufUpdateFaultPoint::DuringTargetStreamCopy),
        )
        .expect_err("injected stream fault must fail");
        assert!(matches!(copy_err, NsepError::Io(_)));
        assert_eq!(
            fs::read(&dest).unwrap(),
            b"pre-existing-safe-file",
            "failed atomic stream copy must preserve existing destination untouched"
        );
    }
}
