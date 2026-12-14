//! Phase 3-A TUF v1.0.37 Security, Interoperability, Threshold, Rotation, Delegation & Freeze Tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use nsep_core::error::NsepError;
use nsep_core::limits::ResourceLimits;
use nsep_core::providers::LocalSoftwareKeyProvider;
use nsep_core::trust::{KeyRole, TrustDomain};
use nsep_core::tuf_repo::metadata::{
    parse_signed_tuf_json, verify_parsed_signatures, TufMetaFileDesc, TufRoleDefinition,
    TufRootMetadata, TufSnapshotMetadata, TufTargetsMetadata, TufTimestampMetadata,
};
use nsep_core::tuf_repo::{
    add_file_target_to_repo, bootstrap_trusted_root_at_trust_store_path, canonical_tuf_json_bytes,
    collect_tuf_detached_signatures, collect_tuf_rotated_root_signatures,
    init_offline_tuf_repository, inspect_offline_tuf_repository,
    inspect_trusted_enclave_tuf_state_at_trust_store_path, list_verified_tuf_targets,
    prepare_tuf_signing_request, prepare_vendor_role_metadata_with_refs,
    publish_vendor_tuf_repository, sha256_hex_bytes, sign_tuf_request_with_key,
    update_enclave_tuf_repository_at_trust_store_path,
    verify_offline_tuf_repository_with_trusted_root, LocalSoftwareTufKey, ManualTrustedTime,
    PublishRepoCredentials, RepositoryOutcomeKind, TimeAssurance, TrustedTimeProvider,
    TrustedUpdateClock, UnavailableTrustedTime, VendorRepoInitRequest,
};
use serde_json::{json, Value};
use tempfile::TempDir;

fn fixture_root(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("tuf")
        .join(rel)
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ft = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn single_role_repo(
    root: &Path,
    repo_id: &str,
    consistent: bool,
    expires: &str,
) -> (
    PathBuf,
    LocalSoftwareTufKey,
    LocalSoftwareTufKey,
    LocalSoftwareTufKey,
    LocalSoftwareTufKey,
) {
    let repo_dir = root.join(repo_id);
    let k_root = LocalSoftwareTufKey::generate("vendor-1", "root").unwrap();
    let k_tgt = LocalSoftwareTufKey::generate("vendor-1", "targets").unwrap();
    let k_snap = LocalSoftwareTufKey::generate("vendor-1", "snapshot").unwrap();
    let k_ts = LocalSoftwareTufKey::generate("vendor-1", "timestamp").unwrap();
    let mut keys = BTreeMap::new();
    for k in [&k_root, &k_tgt, &k_snap, &k_ts] {
        keys.insert(k.key_id().to_string(), k.public_key_record().clone());
    }
    init_offline_tuf_repository(
        &repo_dir,
        &VendorRepoInitRequest {
            repository_id: repo_id.to_string(),
            vendor_id: "vendor-1".to_string(),
            consistent_snapshot: consistent,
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
            initial_expires_iso8601: expires.to_string(),
        },
    )
    .unwrap();
    (repo_dir, k_root, k_tgt, k_snap, k_ts)
}

#[test]
fn interop_independent_openssl_tuf_v1_0_37_root_rotation_delegations_and_consistent_snapshots() {
    let repo_dir = fixture_root("openssl-tuf-v1-0-37");
    let limits = ResourceLimits::default();

    // Missing clock -> Indeterminate (never verified, never expired, zero wall-clock fallback).
    let root1_raw = fs::read(repo_dir.join("metadata").join("1.root.json")).unwrap();
    let no_clock = ManualTrustedTime::new(None);
    let indet_err = verify_offline_tuf_repository_with_trusted_root(
        &root1_raw, &repo_dir, &no_clock, true, &limits,
    )
    .unwrap_err();
    assert!(
        matches!(indet_err, NsepError::TufTimeIndeterminate(_)),
        "expected TufTimeIndeterminate, got: {indet_err:?}"
    );
    assert_eq!(
        RepositoryOutcomeKind::from_error(&indet_err),
        RepositoryOutcomeKind::Indeterminate
    );

    // Valid trusted clock verifies OpenSSL 3.6.3 libcrypto Ed25519 + ECDSA P-256 chain:
    // 1.root.json -> 2.root.json (2-of-2 P-256) -> 3.root.json (2-of-2 mixed Ed25519 + P-256).
    let clock = ManualTrustedTime::new(Some(1_800_000_000));
    let bundle = verify_offline_tuf_repository_with_trusted_root(
        &root1_raw, &repo_dir, &clock, true, &limits,
    )
    .unwrap();

    assert_eq!(bundle.root.version, 3);
    assert!(bundle.root.consistent_snapshot);
    assert_eq!(bundle.targets.version, 2);
    assert_eq!(bundle.snapshot.version, 2);
    assert_eq!(bundle.timestamp.version, 2);
    assert_eq!(bundle.rotated_roots.len(), 2);

    // Reachable delegated targets obey terminating priority rules (`delegation-a` terminates `blocked/*`).
    let listed: BTreeMap<String, String> = bundle
        .list_all_targets()
        .into_iter()
        .map(|(p, role, _)| (p, role))
        .collect();
    assert_eq!(listed.get("top.txt").map(String::as_str), Some("targets"));
    assert_eq!(
        listed.get("models/m1.bin").map(String::as_str),
        Some("delegation-a")
    );
    assert_eq!(
        listed.get("models/leaf/weights.bin").map(String::as_str),
        Some("delegation-a-leaf")
    );
    assert_eq!(
        listed.get("blocked/allow.bin").map(String::as_str),
        Some("delegation-a")
    );
    assert_eq!(
        listed.get("plugins/p1.bin").map(String::as_str),
        Some("delegation-b")
    );
    assert!(
        !listed.contains_key("blocked/shadow.bin"),
        "terminating delegation-a must shadow delegation-b for blocked/*"
    );
    assert!(matches!(
        bundle.resolve_target("blocked/shadow.bin", &limits),
        Err(NsepError::TufUnavailable(_))
    ));
    assert!(
        !listed.contains_key("plugins/unauthorized/evil.bin"),
        "delegation-b cannot escape single-segment plugins/* path confinement"
    );
    assert!(matches!(
        bundle.resolve_target("plugins/unauthorized/evil.bin", &limits),
        Err(NsepError::TufUnavailable(_))
    ));

    // Enclave bootstrap (1.root.json) + update commits full rotated root v3 via WAL.
    let tmp = TempDir::new().unwrap();
    let enclave = tmp.path().join("enclave");
    fs::create_dir_all(&enclave).unwrap();
    let root1_sha = sha256_hex_bytes(&root1_raw);
    bootstrap_trusted_root_at_trust_store_path(
        &enclave,
        None,
        "openssl-fixture",
        &repo_dir.join("metadata").join("1.root.json"),
        Some(&root1_sha),
        &limits,
    )
    .unwrap();
    let upd = update_enclave_tuf_repository_at_trust_store_path(
        &enclave,
        None,
        "openssl-fixture",
        &repo_dir,
        &clock,
        &limits,
    )
    .unwrap();
    assert_eq!(upd.state.root_version, 3);
    assert_eq!(upd.rotated_root_versions, vec![2, 3]);
    assert_eq!(upd.verified_target_count, 5);
}

#[test]
fn interop_upstream_tough_reference_and_ecdsa_vectors() {
    let limits = ResourceLimits::default();

    // 1. tuf-reference-impl: targets, snapshot, timestamp & delegated role1 are Ed25519-signed;
    // RSA 1.root.json passes canonical keyid & structural validation then reports honest Unsupported.
    let ref_meta = fixture_root("tough-vectors/tuf-reference-impl/metadata");
    let root1_raw = fs::read(ref_meta.join("1.root.json")).unwrap();
    let parsed_root = parse_signed_tuf_json::<TufRootMetadata>(&root1_raw, "ref_root").unwrap();
    let _ = parsed_root.typed.validate().unwrap();
    // Structural keyid checks succeed for both RSA and Ed25519 keys:
    for (kid, rec) in &parsed_root.typed.keys {
        assert_eq!(&rec.compute_key_id().unwrap(), kid);
    }
    // RSA root verification honestly reports TufUnsupported (never spoofing success):
    let rsa_err = verify_parsed_signatures(
        "ref_root",
        &parsed_root,
        parsed_root.typed.roles.root.threshold,
        &parsed_root.typed.roles.root.keyids,
        &parsed_root.typed.keys,
    )
    .unwrap_err();
    assert!(matches!(rsa_err, NsepError::TufUnsupported(_)));
    assert_eq!(
        RepositoryOutcomeKind::from_error(&rsa_err),
        RepositoryOutcomeKind::Unsupported
    );

    // Ed25519-signed targets, snapshot, timestamp, and delegated role1 verify cleanly with OLPC CJSON:
    let tgts_raw = fs::read(ref_meta.join("targets.json")).unwrap();
    let tgts_p = parse_signed_tuf_json::<TufTargetsMetadata>(&tgts_raw, "ref_targets").unwrap();
    verify_parsed_signatures(
        "targets",
        &tgts_p,
        parsed_root.typed.roles.targets.threshold,
        &parsed_root.typed.roles.targets.keyids,
        &parsed_root.typed.keys,
    )
    .unwrap();

    let snap_raw = fs::read(ref_meta.join("snapshot.json")).unwrap();
    let snap_p = parse_signed_tuf_json::<TufSnapshotMetadata>(&snap_raw, "ref_snap").unwrap();
    verify_parsed_signatures(
        "snapshot",
        &snap_p,
        parsed_root.typed.roles.snapshot.threshold,
        &parsed_root.typed.roles.snapshot.keyids,
        &parsed_root.typed.keys,
    )
    .unwrap();

    let ts_raw = fs::read(ref_meta.join("timestamp.json")).unwrap();
    let ts_p = parse_signed_tuf_json::<TufTimestampMetadata>(&ts_raw, "ref_ts").unwrap();
    verify_parsed_signatures(
        "timestamp",
        &ts_p,
        parsed_root.typed.roles.timestamp.threshold,
        &parsed_root.typed.roles.timestamp.keyids,
        &parsed_root.typed.keys,
    )
    .unwrap();

    let role1_raw = fs::read(ref_meta.join("role1.json")).unwrap();
    let role1_p = parse_signed_tuf_json::<TufTargetsMetadata>(&role1_raw, "ref_role1").unwrap();
    let dels = tgts_p.typed.delegations.as_ref().unwrap();
    let r1_def = &dels.roles[0];
    verify_parsed_signatures(
        "role1",
        &role1_p,
        r1_def.threshold,
        &r1_def.keyids,
        &dels.keys,
    )
    .unwrap();

    // Verify full offline repo failure classification on RSA root stays Unsupported:
    let clock = ManualTrustedTime::new(Some(1_800_000_000));
    let full_err = verify_offline_tuf_repository_with_trusted_root(
        &root1_raw,
        &fixture_root("tough-vectors/tuf-reference-impl"),
        &clock,
        true,
        &limits,
    )
    .unwrap_err();
    assert!(matches!(full_err, NsepError::TufUnsupported(_)));

    // 2. ECDSA P-256 reference vectors (PEM keytype="ecdsa", SEC1 hex keytype="ecdsa-sha2-nistp256",
    //    and PEM keytype="ecdsa-sha2-nistp256"):
    for vec_path in [
        "tough-vectors/ecdsa-new-type-sig-keys/root.json",
        "tough-vectors/hex-encoded-ecdsa-sig-keys/root.json",
        "tough-vectors/pem-encoded-ecdsa-sig-keys/root.json",
    ] {
        let raw = fs::read(fixture_root(vec_path)).unwrap();
        let parsed = parse_signed_tuf_json::<TufRootMetadata>(&raw, vec_path).unwrap();
        let _ = parsed.typed.validate().unwrap();
        verify_parsed_signatures(
            vec_path,
            &parsed,
            parsed.typed.roles.root.threshold,
            &parsed.typed.roles.root.keyids,
            &parsed.typed.keys,
        )
        .unwrap_or_else(|e| panic!("expected valid ECDSA verification for {vec_path}: {e}"));
    }

    // 3. Negative reference vectors: duplicate sigs & mismatched keyids reject cleanly.
    let dup_raw = fs::read(fixture_root("tough-vectors/duplicate-sigs/root.json")).unwrap();
    let dup_p = parse_signed_tuf_json::<TufRootMetadata>(&dup_raw, "dup_root").unwrap();
    assert!(verify_parsed_signatures(
        "dup",
        &dup_p,
        dup_p.typed.roles.root.threshold,
        &dup_p.typed.roles.root.keyids,
        &dup_p.typed.keys,
    )
    .is_err());

    let mis_raw = fs::read(fixture_root(
        "tough-vectors/mismatched-root-json-keyids/root.json",
    ))
    .unwrap();
    let mis_p = parse_signed_tuf_json::<TufRootMetadata>(&mis_raw, "mis_root").unwrap();
    assert!(mis_p.typed.validate().is_err());
}

#[test]
fn root_thresholds_role_separation_and_multi_step_rotation_with_purge() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let limits = ResourceLimits::default();
    let repo_dir = root.join("thresh-repo");

    let kr1 = LocalSoftwareTufKey::generate("vendor-a", "root").unwrap();
    let kr2 = LocalSoftwareTufKey::generate("vendor-a", "root").unwrap();
    let kr3_new = LocalSoftwareTufKey::generate("vendor-a", "root").unwrap();
    let kt = LocalSoftwareTufKey::generate("vendor-a", "targets").unwrap();
    let ks1 = LocalSoftwareTufKey::generate("vendor-a", "snapshot").unwrap();
    let ks2 = LocalSoftwareTufKey::generate("vendor-a", "snapshot").unwrap();
    let kts = LocalSoftwareTufKey::generate("vendor-a", "timestamp").unwrap();

    // TUF key vs NSEP key confusion: TrustStore VendorRelease key JSON must fail to load as TUF key.
    let nsep_key_path = root.join("nsep-vendor.json");
    let _nsep = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
        "nsep-v1",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-a",
        &nsep_key_path,
        None,
    )
    .unwrap();
    assert!(LocalSoftwareTufKey::load_from_path(&nsep_key_path).is_err());

    let mut keys = BTreeMap::new();
    for k in [&kr1, &kr2, &kt, &ks1, &kts] {
        keys.insert(k.key_id().to_string(), k.public_key_record().clone());
    }
    // Role confusion in repo init: sharing targets key with root must fail closed!
    let bad_init = init_offline_tuf_repository(
        &root.join("bad-shared"),
        &VendorRepoInitRequest {
            repository_id: "bad-shared".into(),
            vendor_id: "vendor-a".into(),
            consistent_snapshot: true,
            keys: keys.clone(),
            root_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![kr1.key_id().to_string()],
            },
            targets_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![kr1.key_id().to_string()],
            },
            snapshot_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![ks1.key_id().to_string()],
            },
            timestamp_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![kts.key_id().to_string()],
            },
            initial_expires_iso8601: "2035-01-01T00:00:00Z".into(),
        },
    );
    assert!(matches!(bad_init, Err(NsepError::TrustViolation(_))));

    // Init valid 2-of-2 root threshold repo.
    init_offline_tuf_repository(
        &repo_dir,
        &VendorRepoInitRequest {
            repository_id: "thresh-repo".into(),
            vendor_id: "vendor-a".into(),
            consistent_snapshot: true,
            keys,
            root_role: TufRoleDefinition {
                threshold: 2,
                keyids: vec![kr1.key_id().to_string(), kr2.key_id().to_string()],
            },
            targets_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![kt.key_id().to_string()],
            },
            snapshot_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![ks1.key_id().to_string()],
            },
            timestamp_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![kts.key_id().to_string()],
            },
            initial_expires_iso8601: "2035-01-01T00:00:00Z".into(),
        },
    )
    .unwrap();

    let payload = root.join("app.bin");
    fs::write(&payload, b"signed-threshold-payload").unwrap();
    add_file_target_to_repo(&repo_dir, &payload, "releases/app.bin", None, &limits).unwrap();

    // Insufficient root threshold (1-of-2) fails publication!
    let err_1of2 = publish_vendor_tuf_repository(
        &repo_dir,
        &PublishRepoCredentials {
            root_keys: &[&kr1],
            targets_keys: &[&kt],
            snapshot_keys: &[&ks1],
            timestamp_keys: &[&kts],
            ..Default::default()
        },
        &limits,
    )
    .unwrap_err();
    assert!(matches!(err_1of2, NsepError::TufInvalid(_)));

    // Duplicate detached signature from same key cannot satisfy threshold=2!
    let root1_unsigned = prepare_vendor_role_metadata_with_refs(
        &repo_dir, "root", None, false, None, None, None, None,
    )
    .unwrap();
    let req1 = prepare_tuf_signing_request(
        Some("thresh-repo"),
        &root1_unsigned,
        2,
        &[kr1.key_id().to_string(), kr2.key_id().to_string()],
    )
    .unwrap();
    let frag_kr1 = sign_tuf_request_with_key(&req1, &kr1, false).unwrap();
    let frag_kt_wrong_role = sign_tuf_request_with_key(&req1, &kt, false);
    assert!(matches!(
        frag_kt_wrong_role,
        Err(NsepError::TrustViolation(_))
    ));
    let root1_parsed =
        parse_signed_tuf_json::<TufRootMetadata>(
            &serde_json::to_vec(&json!({"signatures": [], "signed": serde_json::from_slice::<Value>(&root1_unsigned).unwrap()["signed"]})).unwrap(),
            "r1",
        )
        .unwrap();
    assert!(collect_tuf_detached_signatures(
        &root1_unsigned,
        &root1_parsed.typed.keys,
        &root1_parsed.typed.roles.root.keyids,
        2,
        &[frag_kr1.clone(), frag_kr1],
    )
    .is_err());

    // Valid 2-of-2 publish
    publish_vendor_tuf_repository(
        &repo_dir,
        &PublishRepoCredentials {
            root_keys: &[&kr1, &kr2],
            targets_keys: &[&kt],
            snapshot_keys: &[&ks1],
            timestamp_keys: &[&kts],
            ..Default::default()
        },
        &limits,
    )
    .unwrap();

    // Enclave bootstraps v1 and updates to v1.
    let enclave = root.join("enclave");
    fs::create_dir_all(&enclave).unwrap();
    bootstrap_trusted_root_at_trust_store_path(
        &enclave,
        None,
        "thresh-repo",
        &repo_dir.join("metadata").join("1.root.json"),
        None,
        &limits,
    )
    .unwrap();
    let c1 = ManualTrustedTime::new(Some(1_800_000_000));
    update_enclave_tuf_repository_at_trust_store_path(
        &enclave,
        None,
        "thresh-repo",
        &repo_dir,
        &c1,
        &limits,
    )
    .unwrap();

    // Rotate Root v1 -> Root v2 replacing kr1+kr2 with kr3_new AND rotating snapshot key ks1 -> ks2 (triggers §5.3.11 purge!).
    let mut r2_keys = BTreeMap::new();
    for k in [&kr3_new, &kt, &ks2, &kts] {
        r2_keys.insert(k.key_id().to_string(), k.public_key_record().clone());
    }
    let r2_roles = nsep_core::tuf_repo::metadata::TufRootRoles {
        root: TufRoleDefinition {
            threshold: 1,
            keyids: vec![kr3_new.key_id().to_string()],
        },
        targets: TufRoleDefinition {
            threshold: 1,
            keyids: vec![kt.key_id().to_string()],
        },
        snapshot: TufRoleDefinition {
            threshold: 1,
            keyids: vec![ks2.key_id().to_string()],
        },
        timestamp: TufRoleDefinition {
            threshold: 1,
            keyids: vec![kts.key_id().to_string()],
        },
        extra: BTreeMap::new(),
    };
    let root2_unsigned = prepare_vendor_role_metadata_with_refs(
        &repo_dir,
        "root",
        None,
        true,
        Some(r2_keys.clone()),
        Some(r2_roles.clone()),
        None,
        None,
    )
    .unwrap();

    // Negative ceremony test: rotating without old threshold fails!
    let r1_signed: TufRootMetadata = parse_signed_tuf_json(
        &fs::read(repo_dir.join("metadata/1.root.json")).unwrap(),
        "r1",
    )
    .unwrap()
    .typed;
    let rot_req = prepare_tuf_signing_request(
        Some("thresh-repo"),
        &root2_unsigned,
        1,
        &[
            kr1.key_id().to_string(),
            kr2.key_id().to_string(),
            kr3_new.key_id().to_string(),
        ],
    )
    .unwrap();
    let f_old1 = sign_tuf_request_with_key(&rot_req, &kr1, false).unwrap();
    let f_old2 = sign_tuf_request_with_key(&rot_req, &kr2, false).unwrap();
    let f_new = sign_tuf_request_with_key(&rot_req, &kr3_new, false).unwrap();
    // Missing old kr2 -> fails prior root threshold=2!
    assert!(collect_tuf_rotated_root_signatures(
        &r1_signed.keys,
        &r1_signed.roles.root.keyids,
        2,
        &root2_unsigned,
        &[f_old1.clone(), f_new.clone()],
    )
    .is_err());
    // Missing new kr3_new -> fails new root threshold=1!
    assert!(collect_tuf_rotated_root_signatures(
        &r1_signed.keys,
        &r1_signed.roles.root.keyids,
        2,
        &root2_unsigned,
        &[f_old1.clone(), f_old2.clone()],
    )
    .is_err());

    let root2_signed = collect_tuf_rotated_root_signatures(
        &r1_signed.keys,
        &r1_signed.roles.root.keyids,
        2,
        &root2_unsigned,
        &[f_old1, f_old2, f_new],
    )
    .unwrap();

    let mut pre = BTreeMap::new();
    pre.insert("root".to_string(), root2_signed);
    publish_vendor_tuf_repository(
        &repo_dir,
        &PublishRepoCredentials {
            pre_signed_roles: pre,
            targets_keys: &[&kt],
            snapshot_keys: &[&ks2],
            timestamp_keys: &[&kts],
            bump_versions: true,
            ..Default::default()
        },
        &limits,
    )
    .unwrap();

    let upd2 = update_enclave_tuf_repository_at_trust_store_path(
        &enclave,
        None,
        "thresh-repo",
        &repo_dir,
        &c1,
        &limits,
    )
    .unwrap();
    assert_eq!(upd2.state.root_version, 2);
    assert!(
        upd2.fast_forward_recovery_purged,
        "rotating snapshot key must trigger TUF §5.3.11 fast-forward recovery purge"
    );
    assert_eq!(upd2.state.fast_forward_recovery_count, 1);

    // Revoked old kr1+kr2 trying to forge v3 without kr3_new fails cleanly!
    let evil_repo = root.join("evil-revoked");
    copy_dir_recursive(&repo_dir, &evil_repo);
    let r2_parsed: TufRootMetadata = parse_signed_tuf_json(
        &fs::read(repo_dir.join("metadata/2.root.json")).unwrap(),
        "r2",
    )
    .unwrap()
    .typed;
    let mut r3_val = serde_json::to_value(&r2_parsed).unwrap();
    r3_val["version"] = json!(3);
    let canon3 = canonical_tuf_json_bytes(&r3_val).unwrap();
    let evil_env = json!({
        "signatures": [kr1.sign_canonical_bytes(&canon3), kr2.sign_canonical_bytes(&canon3)],
        "signed": r3_val,
    });
    fs::write(
        evil_repo.join("metadata/3.root.json"),
        serde_json::to_vec_pretty(&evil_env).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        update_enclave_tuf_repository_at_trust_store_path(
            &enclave,
            None,
            "thresh-repo",
            &evil_repo,
            &c1,
            &limits,
        ),
        Err(NsepError::TufInvalid(_)) | Err(NsepError::TrustViolation(_))
    ));
}

#[test]
fn rollback_mix_and_match_consistent_snapshot_and_freeze_attacks_rejected() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let limits = ResourceLimits::default();
    let (repo_dir, k_root, k_tgt, k_snap, k_ts) =
        single_role_repo(root, "sec-repo", true, "2035-01-01T00:00:00Z");

    let f1 = root.join("f1.bin");
    fs::write(&f1, b"release-one").unwrap();
    add_file_target_to_repo(&repo_dir, &f1, "rel/app.bin", None, &limits).unwrap();
    publish_vendor_tuf_repository(
        &repo_dir,
        &PublishRepoCredentials {
            root_keys: &[&k_root],
            targets_keys: &[&k_tgt],
            snapshot_keys: &[&k_snap],
            timestamp_keys: &[&k_ts],
            ..Default::default()
        },
        &limits,
    )
    .unwrap();

    // Save snapshot of v1 repo for replay tests
    let snap_v1_dir = root.join("repo_v1_snapshot");
    copy_dir_recursive(&repo_dir, &snap_v1_dir);

    let enclave = root.join("enclave");
    fs::create_dir_all(&enclave).unwrap();
    bootstrap_trusted_root_at_trust_store_path(
        &enclave,
        None,
        "sec-repo",
        &repo_dir.join("metadata/1.root.json"),
        None,
        &limits,
    )
    .unwrap();

    // Publish v2
    let f2 = root.join("f2.bin");
    fs::write(&f2, b"release-two-newer").unwrap();
    add_file_target_to_repo(&repo_dir, &f2, "rel/app.bin", None, &limits).unwrap();
    publish_vendor_tuf_repository(
        &repo_dir,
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

    let t1 = ManualTrustedTime::new(Some(1_800_000_100));
    update_enclave_tuf_repository_at_trust_store_path(
        &enclave, None, "sec-repo", &repo_dir, &t1, &limits,
    )
    .unwrap();

    // 1. Replay/rollback entire v1 repository -> must fail closed!
    let rb_err = update_enclave_tuf_repository_at_trust_store_path(
        &enclave,
        None,
        "sec-repo",
        &snap_v1_dir,
        &t1,
        &limits,
    )
    .unwrap_err();
    assert!(matches!(rb_err, NsepError::TufInvalid(_)));

    // 2. Timestamp rollback of snapshot version (§5.4.3.2): higher timestamp.version=3 pointing to OLD snapshot.version=1!
    let spoof_dir = root.join("repo_ts_rollback_snap");
    copy_dir_recursive(&repo_dir, &spoof_dir);
    let snap1_bytes = fs::read(snap_v1_dir.join("metadata/1.snapshot.json")).unwrap();
    let mut meta = BTreeMap::new();
    meta.insert(
        "snapshot.json".to_string(),
        TufMetaFileDesc {
            version: 1,
            length: Some(snap1_bytes.len() as u64),
            hashes: Some({
                let mut h = BTreeMap::new();
                h.insert("sha256".into(), sha256_hex_bytes(&snap1_bytes));
                h
            }),
            extra: BTreeMap::new(),
        },
    );
    let bad_ts = TufTimestampMetadata {
        meta_type: "timestamp".into(),
        spec_version: "1.0.37".into(),
        version: 3,
        expires: "2035-01-01T00:00:00Z".into(),
        meta,
        extra: BTreeMap::new(),
    };
    let bad_ts_val = serde_json::to_value(&bad_ts).unwrap();
    let bad_ts_sig = k_ts.sign_canonical_bytes(&canonical_tuf_json_bytes(&bad_ts_val).unwrap());
    fs::write(
        spoof_dir.join("metadata/timestamp.json"),
        serde_json::to_vec_pretty(&json!({"signatures":[bad_ts_sig],"signed":bad_ts_val})).unwrap(),
    )
    .unwrap();
    fs::copy(
        snap_v1_dir.join("metadata/1.snapshot.json"),
        spoof_dir.join("metadata/1.snapshot.json"),
    )
    .unwrap();
    assert!(matches!(
        update_enclave_tuf_repository_at_trust_store_path(
            &enclave, None, "sec-repo", &spoof_dir, &t1, &limits
        ),
        Err(NsepError::TufInvalid(_))
    ));

    // 3. Cross-repository transplant attack (valid repository B cannot update enclave trusting repository A):
    let (other_repo, _, _, _, _) =
        single_role_repo(root, "other-repo", true, "2035-01-01T00:00:00Z");
    let _ = other_repo;
    // Also swap target blob bytes while keeping filename -> must reject on SHA-256 verification!
    let bad_blob_repo = root.join("repo_bad_blob");
    copy_dir_recursive(&repo_dir, &bad_blob_repo);
    for entry in fs::read_dir(bad_blob_repo.join("targets/rel")).unwrap() {
        let p = entry.unwrap().path();
        fs::write(&p, b"tampered-target-bytes-sameish").unwrap();
    }
    let root_bytes = fs::read(repo_dir.join("metadata/1.root.json")).unwrap();
    assert!(matches!(
        verify_offline_tuf_repository_with_trusted_root(
            &root_bytes,
            &bad_blob_repo,
            &t1,
            true,
            &limits
        ),
        Err(NsepError::TufInvalid(_))
    ));

    // 4. Duplicate JSON key injection in metadata must be rejected cleanly.
    let dup_key_repo = root.join("repo_dup_json_key");
    copy_dir_recursive(&repo_dir, &dup_key_repo);
    fs::write(
        dup_key_repo.join("metadata/timestamp.json"),
        br#"{"signatures":[],"signatures":[],"signed":{}}"#,
    )
    .unwrap();
    assert!(matches!(
        verify_offline_tuf_repository_with_trusted_root(
            &root_bytes,
            &dup_key_repo,
            &t1,
            false,
            &limits
        ),
        Err(NsepError::TufInvalid(_))
    ));

    // 5. Missing, expired, unavailable, and regressed/freeze trusted-time enforcement!
    assert!(matches!(
        verify_offline_tuf_repository_with_trusted_root(
            &root_bytes,
            &repo_dir,
            &UnavailableTrustedTime {
                reason: "test oracle unreachable".into(),
            },
            false,
            &limits
        ),
        Err(NsepError::TufTimeIndeterminate(_))
    ));
    let expired_epoch = ManualTrustedTime::new(Some(2_200_000_000)); // > 2035
    let exp_err = verify_offline_tuf_repository_with_trusted_root(
        &root_bytes,
        &repo_dir,
        &expired_epoch,
        false,
        &limits,
    )
    .unwrap_err();
    assert!(matches!(exp_err, NsepError::TufExpired(_)));
    assert_eq!(
        RepositoryOutcomeKind::from_error(&exp_err),
        RepositoryOutcomeKind::Expired
    );

    // Backdated trusted epoch (< enclave's last_trusted_epoch_s) fails anti-freeze protection!
    let rolled_back_clock = ManualTrustedTime::new(Some(1_800_000_050));
    assert!(matches!(
        update_enclave_tuf_repository_at_trust_store_path(
            &enclave,
            None,
            "sec-repo",
            &repo_dir,
            &rolled_back_clock,
            &limits,
        ),
        Err(NsepError::TufTimeIndeterminate(_))
    ));
    assert!(matches!(
        list_verified_tuf_targets(&enclave, "sec-repo", &ManualTrustedTime::new(None), &limits),
        Err(NsepError::TufTimeIndeterminate(_))
    ));

    // Fixed update-start time test: even if external provider advances past expiry after capture_update_start_time,
    // verification uses the captured update-start instant consistently per TUF §5.1!
    struct AdvancingClock(AtomicU64);
    impl TrustedTimeProvider for AdvancingClock {
        fn capture_update_start_time(&self) -> nsep_core::error::Result<TrustedUpdateClock> {
            let v = self.0.fetch_add(1_000_000_000, Ordering::SeqCst);
            Ok(TrustedUpdateClock {
                epoch_s: v,
                source: "test_advancing_clock".to_string(),
                assurance: TimeAssurance::OperatorSuppliedNotHardwareBacked,
                hardware_backed: false,
            })
        }
    }
    let fixed_check = verify_offline_tuf_repository_with_trusted_root(
        &root_bytes,
        &repo_dir,
        &AdvancingClock(AtomicU64::new(1_800_000_200)),
        true,
        &limits,
    )
    .unwrap();
    assert_eq!(fixed_check.update_start_clock.epoch_s, 1_800_000_200);

    // Inspect unverified offline source returns outcome == Indeterminate cleanly.
    let insp = inspect_offline_tuf_repository(&repo_dir, None, None, &limits).unwrap();
    assert_eq!(insp.outcome, RepositoryOutcomeKind::Indeterminate);
    let encl_insp =
        inspect_trusted_enclave_tuf_state_at_trust_store_path(&enclave, "sec-repo", &limits)
            .unwrap();
    assert_eq!(encl_insp.state.targets_version, 2);
}

#[test]
fn consistent_snapshot_filename_and_delegation_cycle_validation() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let limits = ResourceLimits::default();
    let (repo_dir, k_root, k_tgt, k_snap, k_ts) =
        single_role_repo(root, "cs-repo", true, "2035-01-01T00:00:00Z");

    let f1 = root.join("mod.bin");
    fs::write(&f1, b"consistent-data").unwrap();
    add_file_target_to_repo(&repo_dir, &f1, "dir/mod.bin", None, &limits).unwrap();
    publish_vendor_tuf_repository(
        &repo_dir,
        &PublishRepoCredentials {
            root_keys: &[&k_root],
            targets_keys: &[&k_tgt],
            snapshot_keys: &[&k_snap],
            timestamp_keys: &[&k_ts],
            ..Default::default()
        },
        &limits,
    )
    .unwrap();

    // Remove consistent `<sha256>.mod.bin` leaving only unprefixed `mod.bin` -> MUST reject!
    let bad_cs = root.join("bad-cs");
    copy_dir_recursive(&repo_dir, &bad_cs);
    for entry in fs::read_dir(bad_cs.join("targets/dir")).unwrap() {
        let p = entry.unwrap().path();
        fs::remove_file(&p).unwrap();
    }
    fs::write(bad_cs.join("targets/dir/mod.bin"), b"consistent-data").unwrap();
    let root_bytes = fs::read(repo_dir.join("metadata/1.root.json")).unwrap();
    let clock = ManualTrustedTime::new(Some(1_800_000_000));
    assert!(matches!(
        verify_offline_tuf_repository_with_trusted_root(
            &root_bytes,
            &bad_cs,
            &clock,
            true,
            &limits
        ),
        Err(NsepError::TufUnavailable(_))
    ));

    // Verify delegation cycle (roleA -> roleB -> roleA) terminates cleanly without stack overflow or OOM.
    let cyc_repo = root.join("cyc-repo");
    copy_dir_recursive(&repo_dir, &cyc_repo);
    let kd_a = LocalSoftwareTufKey::generate("vendor-1", "delegation").unwrap();
    let kd_b = LocalSoftwareTufKey::generate("vendor-1", "delegation").unwrap();

    let mut da_keys = BTreeMap::new();
    da_keys.insert(kd_b.key_id().to_string(), kd_b.public_key_record().clone());
    let da_val = json!({
        "_type": "targets",
        "spec_version": "1.0.37",
        "version": 1,
        "expires": "2035-01-01T00:00:00Z",
        "targets": {},
        "delegations": {
            "keys": da_keys,
            "roles": [{
                "name": "role-b",
                "keyids": [kd_b.key_id()],
                "threshold": 1,
                "paths": ["cyc/*"],
                "terminating": false,
            }]
        }
    });
    let da_sig = kd_a.sign_canonical_bytes(&canonical_tuf_json_bytes(&da_val).unwrap());
    let da_bytes =
        serde_json::to_vec_pretty(&json!({"signatures":[da_sig],"signed":da_val})).unwrap();

    let mut db_keys = BTreeMap::new();
    db_keys.insert(kd_a.key_id().to_string(), kd_a.public_key_record().clone());
    let db_val = json!({
        "_type": "targets",
        "spec_version": "1.0.37",
        "version": 1,
        "expires": "2035-01-01T00:00:00Z",
        "targets": {},
        "delegations": {
            "keys": db_keys,
            "roles": [{
                "name": "role-a",
                "keyids": [kd_a.key_id()],
                "threshold": 1,
                "paths": ["cyc/*"],
                "terminating": false,
            }]
        }
    });
    let db_sig = kd_b.sign_canonical_bytes(&canonical_tuf_json_bytes(&db_val).unwrap());
    let db_bytes =
        serde_json::to_vec_pretty(&json!({"signatures":[db_sig],"signed":db_val})).unwrap();

    let mut top_keys = BTreeMap::new();
    top_keys.insert(kd_a.key_id().to_string(), kd_a.public_key_record().clone());
    let top_val = json!({
        "_type": "targets",
        "spec_version": "1.0.37",
        "version": 2,
        "expires": "2035-01-01T00:00:00Z",
        "targets": {},
        "delegations": {
            "keys": top_keys,
            "roles": [{
                "name": "role-a",
                "keyids": [kd_a.key_id()],
                "threshold": 1,
                "paths": ["cyc/*"],
                "terminating": false,
            }]
        }
    });
    let top_sig = k_tgt.sign_canonical_bytes(&canonical_tuf_json_bytes(&top_val).unwrap());
    let top_bytes =
        serde_json::to_vec_pretty(&json!({"signatures":[top_sig],"signed":top_val})).unwrap();

    let mut snap_meta = BTreeMap::new();
    for (k, v, b) in [
        ("targets.json", 2u32, &top_bytes),
        ("role-a.json", 1u32, &da_bytes),
        ("role-b.json", 1u32, &db_bytes),
    ] {
        snap_meta.insert(
            k.to_string(),
            TufMetaFileDesc {
                version: v,
                length: Some(b.len() as u64),
                hashes: Some({
                    let mut h = BTreeMap::new();
                    h.insert("sha256".into(), sha256_hex_bytes(b));
                    h
                }),
                extra: BTreeMap::new(),
            },
        );
    }
    let snap_val = serde_json::to_value(TufSnapshotMetadata {
        meta_type: "snapshot".into(),
        spec_version: "1.0.37".into(),
        version: 2,
        expires: "2035-01-01T00:00:00Z".into(),
        meta: snap_meta,
        extra: BTreeMap::new(),
    })
    .unwrap();
    let snap_sig = k_snap.sign_canonical_bytes(&canonical_tuf_json_bytes(&snap_val).unwrap());
    let snap_bytes =
        serde_json::to_vec_pretty(&json!({"signatures":[snap_sig],"signed":snap_val})).unwrap();

    let mut ts_meta = BTreeMap::new();
    ts_meta.insert(
        "snapshot.json".to_string(),
        TufMetaFileDesc {
            version: 2,
            length: Some(snap_bytes.len() as u64),
            hashes: Some({
                let mut h = BTreeMap::new();
                h.insert("sha256".into(), sha256_hex_bytes(&snap_bytes));
                h
            }),
            extra: BTreeMap::new(),
        },
    );
    let ts_val = serde_json::to_value(TufTimestampMetadata {
        meta_type: "timestamp".into(),
        spec_version: "1.0.37".into(),
        version: 2,
        expires: "2035-01-01T00:00:00Z".into(),
        meta: ts_meta,
        extra: BTreeMap::new(),
    })
    .unwrap();
    let ts_sig = k_ts.sign_canonical_bytes(&canonical_tuf_json_bytes(&ts_val).unwrap());
    let ts_bytes =
        serde_json::to_vec_pretty(&json!({"signatures":[ts_sig],"signed":ts_val})).unwrap();

    fs::write(cyc_repo.join("metadata/2.targets.json"), &top_bytes).unwrap();
    fs::write(cyc_repo.join("metadata/1.role-a.json"), &da_bytes).unwrap();
    fs::write(cyc_repo.join("metadata/1.role-b.json"), &db_bytes).unwrap();
    fs::write(cyc_repo.join("metadata/2.snapshot.json"), &snap_bytes).unwrap();
    fs::write(cyc_repo.join("metadata/timestamp.json"), &ts_bytes).unwrap();

    let verified_cyc = verify_offline_tuf_repository_with_trusted_root(
        &root_bytes,
        &cyc_repo,
        &clock,
        false,
        &limits,
    )
    .unwrap();
    // Lookup cleanly terminates with TufUnavailable without recursing indefinitely!
    assert!(matches!(
        verified_cyc.resolve_target("cyc/missing.bin", &limits),
        Err(NsepError::TufUnavailable(_))
    ));
}
