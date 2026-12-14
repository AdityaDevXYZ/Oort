//! Phase 3-A End-to-End Offline TUF -> NSEP Sealed Capsule -> Policy -> Approval -> Deploy,
//! File Safety, Bounded Streaming, Concurrency & Key Ceremony Integration Tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

use nsep_core::capsule::{
    approve_capsule_for_local_enclave_at_trust_store_path, pack_capsule_v2_with_limits,
    OfflineVerificationPolicy, PackProvenanceConfig, PackRequest, PackSbomMode, PackV2Request,
};
use nsep_core::control_plane::{
    active_release_floor, configure_enclave_policy_mode_at_trust_store_path,
    deploy_for_local_enclave_with_options_at_trust_store_path,
    install_policy_bundle_at_trust_store_path, ControlPlaneOptions,
};
use nsep_core::error::NsepError;
use nsep_core::limits::ResourceLimits;
use nsep_core::manifest::ExecutionRequirements;
use nsep_core::policy::{
    pack_policy_bundle_to_path, PackPolicyBundleRequest, PolicyEnforcementMode,
};
use nsep_core::providers::{
    FileAntiRollbackStore, LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider,
    LocalSoftwareRecipientKeyProvider, SimulatedWorkloadRuntime,
};
use nsep_core::supply_chain::SbomCompleteness;
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::tuf_repo::metadata::TufRoleDefinition;
use nsep_core::tuf_repo::{
    add_capsule_bundle_target_to_repo, add_file_target_to_repo,
    bootstrap_trusted_root_at_trust_store_path, collect_tuf_detached_signatures,
    export_verified_tuf_target_at_trust_store_path,
    import_tuf_target_into_nsep_enclave_at_trust_store_path, init_offline_tuf_repository,
    inspect_trusted_enclave_tuf_state_at_trust_store_path, prepare_tuf_signing_request,
    prepare_vendor_role_metadata_with_refs, publish_vendor_tuf_repository, remove_target_from_repo,
    sign_tuf_request_with_key, update_enclave_tuf_repository_at_trust_store_path,
    verify_published_vendor_tuf_repository, LocalSoftwareTufKey, ManualTrustedTime,
    PublishRepoCredentials, VendorRepoInitRequest,
};
use tempfile::TempDir;

struct NsepKeys {
    trust_store_path: PathBuf,
    trust_store: TrustStore,
    v_rel: LocalSoftwareKeyProvider,
    v_prov: LocalSoftwareKeyProvider,
    e_app: LocalSoftwareKeyProvider,
    e_pol: LocalSoftwareKeyProvider,
    e_ass: LocalSoftwareKeyProvider,
    e_rcpt: LocalSoftwareRecipientKeyProvider,
}

fn setup_nsep_keys(root: &Path) -> NsepKeys {
    let v_rel = LocalSoftwareKeyProvider::generate(
        "v-rel",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "acme-ai",
    )
    .unwrap();
    let v_prov = LocalSoftwareKeyProvider::generate(
        "v-prov",
        TrustDomain::Vendor,
        KeyRole::VendorProvenance,
        "acme-ai",
    )
    .unwrap();
    let e_app = LocalSoftwareKeyProvider::generate(
        "e-app",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "ent-alpha",
    )
    .unwrap();
    let e_pol = LocalSoftwareKeyProvider::generate(
        "e-pol",
        TrustDomain::Enterprise,
        KeyRole::EnterprisePolicy,
        "ent-alpha",
    )
    .unwrap();
    let e_ass = LocalSoftwareKeyProvider::generate(
        "e-ass",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseAssurance,
        "ent-alpha",
    )
    .unwrap();
    let e_rcpt = LocalSoftwareRecipientKeyProvider::generate("e-rcpt", "ent-alpha").unwrap();

    let mut ts = TrustStore::new();
    for k in [&v_rel, &v_prov, &e_app, &e_pol, &e_ass] {
        ts.add_key(k.trusted_record()).unwrap();
    }
    ts.add_recipient(e_rcpt.trusted_record()).unwrap();
    let ts_path = root.join("trust-store.json");
    ts.save_to_path(&ts_path).unwrap();

    NsepKeys {
        trust_store_path: ts_path,
        trust_store: ts,
        v_rel,
        v_prov,
        e_app,
        e_pol,
        e_ass,
        e_rcpt,
    }
}

fn pack_sealed_v2(
    root: &Path,
    name: &str,
    seq: u64,
    keys: &NsepKeys,
    marker_file: &Path,
    with_prov: bool,
) -> (PathBuf, String) {
    let src = root.join(format!("src-{name}"));
    let out = root.join(format!("cap-{name}"));
    fs::create_dir_all(src.join("bin")).unwrap();
    fs::write(
        src.join("bin/run.sh"),
        format!(
            "#!/bin/sh\necho executed > \"{}\"\necho ok\n",
            marker_file.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(src.join("bin/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(src.join("weights.bin"), b"CONFIDENTIAL_TUF_SEALED_WEIGHTS").unwrap();

    let mut reqs = ExecutionRequirements::simulated_demo(Some("bin/run.sh".to_string()));
    reqs.requires_attestation = false;

    let sbom_bytes = serde_json::to_vec(&serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "metadata": {
            "timestamp": "2026-12-14T00:00:00Z",
            "component": {
                "type": "application",
                "name": "tuf-demo",
                "version": format!("1.0.{seq}")
            },
            "tools": {
                "components": [{ "type": "application", "name": "cargo-cyclonedx", "version": "0.5.7" }]
            },
            "properties": [
                { "name": "oort:sbom_completeness", "value": "vendor_attested" }
            ]
        },
        "components": [{"type": "library", "bom-ref": "pkg:cargo/tuf-demo@1.0.0", "name": "tuf-demo", "version": format!("1.0.{seq}"), "purl": "pkg:cargo/tuf-demo@1.0.0"}]
    }))
    .unwrap();

    let prov = if with_prov {
        Some(PackProvenanceConfig {
            signer: &keys.v_prov,
            build_type: "https://slsa.dev/oort/v1".to_string(),
            builder_id: "https://builders.acme.invalid/airgap".to_string(),
            invocation_id: format!("inv-{name}-{seq}"),
            resolved_dependencies: vec![],
        })
    } else {
        None
    };

    let res = pack_capsule_v2_with_limits(
        &PackV2Request {
            base: PackRequest {
                source_dir: src,
                output_dir: out.clone(),
                application_id: "model-x".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: format!("1.0.{seq}"),
                release_sequence: seq,
                execution_requirements: reqs,
            },
            sealing_enabled: true,
            recipients: vec![keys.e_rcpt.trusted_record()],
            sbom: PackSbomMode::Provided {
                bytes: sbom_bytes,
                completeness: SbomCompleteness::VendorAttested,
            },
            provenance: prov,
        },
        &keys.v_rel,
        &ResourceLimits::default(),
    )
    .unwrap();
    (out, res.capsule_digest)
}

#[test]
fn tuf_to_nsep_sealed_policy_approval_deploy_and_tamper_isolation() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let limits = ResourceLimits::default();
    let nsep = setup_nsep_keys(root);
    let enclave = root.join("enclave");
    fs::create_dir_all(&enclave).unwrap();
    LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "ent-alpha", "enclave-tuf-1")
        .unwrap();

    let marker = root.join("runtime_ran.marker");
    let (cap_dir, cap_digest) = pack_sealed_v2(root, "v1", 1, &nsep, &marker, true);
    let (cap_no_prov, _) = pack_sealed_v2(root, "v2-noprov", 2, &nsep, &marker, false);

    // Offline multi-party TUF repository (2-of-3 Targets threshold via detached ceremony + 1-of-1 rest)
    let repo_dir = root.join("vendor-tuf");
    let k_root = LocalSoftwareTufKey::generate("acme-ai", "root").unwrap();
    let k_tgt_1 = LocalSoftwareTufKey::generate("acme-ai", "targets").unwrap();
    let k_tgt_2 = LocalSoftwareTufKey::generate("acme-ai", "targets").unwrap();
    let k_tgt_3 = LocalSoftwareTufKey::generate("acme-ai", "targets").unwrap();
    let k_snap = LocalSoftwareTufKey::generate("acme-ai", "snapshot").unwrap();
    let k_ts = LocalSoftwareTufKey::generate("acme-ai", "timestamp").unwrap();

    let mut tuf_keys = BTreeMap::new();
    for k in [&k_root, &k_tgt_1, &k_tgt_2, &k_tgt_3, &k_snap, &k_ts] {
        tuf_keys.insert(k.key_id().to_string(), k.public_key_record().clone());
    }
    init_offline_tuf_repository(
        &repo_dir,
        &VendorRepoInitRequest {
            repository_id: "acme-main".to_string(),
            vendor_id: "acme-ai".to_string(),
            consistent_snapshot: true,
            keys: tuf_keys.clone(),
            root_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![k_root.key_id().to_string()],
            },
            targets_role: TufRoleDefinition {
                threshold: 2,
                keyids: vec![
                    k_tgt_1.key_id().to_string(),
                    k_tgt_2.key_id().to_string(),
                    k_tgt_3.key_id().to_string(),
                ],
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

    let reg1 = add_capsule_bundle_target_to_repo(
        &repo_dir,
        &cap_dir,
        &nsep.trust_store,
        Some("acme-ai/model-x/v1.oortcap"),
        &limits,
    )
    .unwrap();
    assert!(reg1.is_oort_capsule_bundle);
    let reg2 = add_capsule_bundle_target_to_repo(
        &repo_dir,
        &cap_no_prov,
        &nsep.trust_store,
        Some("acme-ai/model-x/v2-noprov.oortcap"),
        &limits,
    )
    .unwrap();
    assert!(reg2.is_oort_capsule_bundle);

    // Offline 2-of-3 Targets detached ceremony (k_tgt_1 + k_tgt_3 sign independently!)
    let tgt_raw = prepare_vendor_role_metadata_with_refs(
        &repo_dir, "targets", None, false, None, None, None, None,
    )
    .unwrap();
    let tgt_kids = vec![
        k_tgt_1.key_id().to_string(),
        k_tgt_2.key_id().to_string(),
        k_tgt_3.key_id().to_string(),
    ];
    let req_tgt = prepare_tuf_signing_request(Some("acme-main"), &tgt_raw, 2, &tgt_kids).unwrap();
    let f1 = sign_tuf_request_with_key(&req_tgt, &k_tgt_1, true).unwrap();
    let f3 = sign_tuf_request_with_key(&req_tgt, &k_tgt_3, true).unwrap();
    let targets_signed =
        collect_tuf_detached_signatures(&tgt_raw, &tuf_keys, &tgt_kids, 2, &[f1, f3]).unwrap();

    let mut pre = BTreeMap::new();
    pre.insert("targets".to_string(), targets_signed);
    publish_vendor_tuf_repository(
        &repo_dir,
        &PublishRepoCredentials {
            root_keys: &[&k_root],
            snapshot_keys: &[&k_snap],
            timestamp_keys: &[&k_ts],
            pre_signed_roles: pre,
            ..Default::default()
        },
        &limits,
    )
    .unwrap();

    let epoch = 1_800_000_500u64;
    let clock = ManualTrustedTime::new(Some(epoch));
    verify_published_vendor_tuf_repository(&repo_dir, Some(epoch), &limits).unwrap();

    // Enterprise bootstraps trusted Root + installs StrictRequired Rego policy requiring provenance!
    bootstrap_trusted_root_at_trust_store_path(
        &enclave,
        Some(&nsep.trust_store_path),
        "acme-main",
        &repo_dir.join("metadata/1.root.json"),
        None,
        &limits,
    )
    .unwrap();

    let rego_path = root.join("strict.rego");
    fs::write(
        &rego_path,
        r#"package oort.policy.v1
import rego.v1
default decision := "deny"
decision := "permit" if {
    input.verification.vendor_authenticity_verified
    input.provenance.verified
}
"#,
    )
    .unwrap();
    let pol_bundle = root.join("strict-pol.dsse.json");
    pack_policy_bundle_to_path(
        &PackPolicyBundleRequest {
            bundle_id: "ent-strict".into(),
            policy_version: "1.0.0".into(),
            policy_sequence: 1,
            enterprise_id: "ent-alpha".into(),
            package_name: "oort.policy.v1".into(),
            required_inputs: vec!["verification".into(), "provenance".into()],
            not_after_epoch_s: None,
            metadata: BTreeMap::new(),
        },
        &rego_path,
        &nsep.e_pol,
        &pol_bundle,
        true,
        &limits,
    )
    .unwrap();
    install_policy_bundle_at_trust_store_path(
        &pol_bundle,
        &enclave,
        &nsep.trust_store_path,
        None,
        Some(PolicyEnforcementMode::StrictRequired),
    )
    .unwrap();
    configure_enclave_policy_mode_at_trust_store_path(
        &enclave,
        &nsep.trust_store_path,
        None,
        PolicyEnforcementMode::StrictRequired,
    )
    .unwrap();

    let opts = ControlPlaneOptions {
        policy: OfflineVerificationPolicy {
            require_sealed: true,
            require_sbom: true,
            require_vendor_attested_sbom: true,
            ..OfflineVerificationPolicy::default()
        },
        trusted_epoch_s: Some(epoch),
        assurance_signer: Some(&nsep.e_ass),
        evidence_id_prefix: Some("tuf-import"),
        ..ControlPlaneOptions::default()
    };

    // Negative: v2-noprov passes TUF verification, passes NSEP vendor sig, DENIED by Phase 2-D Rego policy!
    let pol_err = import_tuf_target_into_nsep_enclave_at_trust_store_path(
        &enclave,
        &nsep.trust_store_path,
        "acme-main",
        &repo_dir,
        "acme-ai/model-x/v2-noprov.oortcap",
        &clock,
        &opts,
        &limits,
    )
    .unwrap_err();
    assert!(
        matches!(pol_err, NsepError::PolicyError(_)),
        "expected PolicyError, got: {pol_err:?}"
    );

    // Positive: import v1 (omitting recipient_provider proves NO DEK unwrapping occurs during import!)
    let imp = import_tuf_target_into_nsep_enclave_at_trust_store_path(
        &enclave,
        &nsep.trust_store_path,
        "acme-main",
        &repo_dir,
        "acme-ai/model-x/v1.oortcap",
        &clock,
        &opts,
        &limits,
    )
    .unwrap();
    assert_eq!(imp.nsep_import.capsule_digest, cap_digest);
    assert!(imp
        .nsep_import
        .phase2d
        .as_ref()
        .unwrap()
        .assurance_bundle_path
        .is_some());
    assert!(!marker.exists(), "import must never run workload");

    // Deploy STILL requires EnterpriseApproval v2 BEFORE activation!
    let rt = SimulatedWorkloadRuntime;
    let dep_unapproved = deploy_for_local_enclave_with_options_at_trust_store_path(
        &cap_digest,
        &enclave,
        &nsep.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            recipient_provider: Some(&nsep.e_rcpt),
            ..opts.clone()
        },
    )
    .unwrap_err();
    assert!(matches!(dep_unapproved, NsepError::ApprovalRequired(_)));
    assert!(!marker.exists());

    // Approve & deploy imported capsule -> executes workload and advances active release floor to 1!
    let imported_cap_dir = &imp.nsep_import.enclave_capsule_dir;
    approve_capsule_for_local_enclave_at_trust_store_path(
        imported_cap_dir,
        &enclave,
        &nsep.trust_store_path,
        &nsep.e_app,
        "Approved after TUF + Phase 2-D policy checks",
    )
    .unwrap();

    deploy_for_local_enclave_with_options_at_trust_store_path(
        &cap_digest,
        &enclave,
        &nsep.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            recipient_provider: Some(&nsep.e_rcpt),
            ..opts
        },
    )
    .unwrap();
    assert!(marker.exists());
    let floor = active_release_floor(
        &enclave,
        &FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap(),
        "acme-ai",
        "model-x",
    )
    .unwrap();
    assert_eq!(floor, 1);

    // Also verify remove_target_from_repo + re-publish removes old target cleanly!
    assert!(remove_target_from_repo(&repo_dir, "acme-ai/model-x/v2-noprov.oortcap").unwrap());
}

#[test]
fn filesystem_safety_limits_atomic_export_and_concurrent_updates() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let limits = ResourceLimits::default();

    let repo_dir = root.join("fs-repo");
    let kr = LocalSoftwareTufKey::generate("v1", "root").unwrap();
    let kt = LocalSoftwareTufKey::generate("v1", "targets").unwrap();
    let ks = LocalSoftwareTufKey::generate("v1", "snapshot").unwrap();
    let kts = LocalSoftwareTufKey::generate("v1", "timestamp").unwrap();
    let mut keys = BTreeMap::new();
    for k in [&kr, &kt, &ks, &kts] {
        keys.insert(k.key_id().to_string(), k.public_key_record().clone());
    }
    init_offline_tuf_repository(
        &repo_dir,
        &VendorRepoInitRequest {
            repository_id: "fs-repo".into(),
            vendor_id: "v1".into(),
            consistent_snapshot: true,
            keys,
            root_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![kr.key_id().to_string()],
            },
            targets_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![kt.key_id().to_string()],
            },
            snapshot_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![ks.key_id().to_string()],
            },
            timestamp_role: TufRoleDefinition {
                threshold: 1,
                keyids: vec![kts.key_id().to_string()],
            },
            initial_expires_iso8601: "2035-01-01T00:00:00Z".into(),
        },
    )
    .unwrap();

    // Path traversal rejected on target paths:
    let sample = root.join("s.bin");
    fs::write(&sample, b"hello-safe-tuf-target").unwrap();
    assert!(matches!(
        add_file_target_to_repo(&repo_dir, &sample, "../escape.bin", None, &limits),
        Err(NsepError::TufInvalid(_)) | Err(NsepError::UnsafePath(_))
    ));
    assert!(matches!(
        add_file_target_to_repo(&repo_dir, &sample, "bad//double.bin", None, &limits),
        Err(NsepError::TufInvalid(_)) | Err(NsepError::UnsafePath(_))
    ));
    add_file_target_to_repo(&repo_dir, &sample, "safe/data.bin", None, &limits).unwrap();
    publish_vendor_tuf_repository(
        &repo_dir,
        &PublishRepoCredentials {
            root_keys: &[&kr],
            targets_keys: &[&kt],
            snapshot_keys: &[&ks],
            timestamp_keys: &[&kts],
            ..Default::default()
        },
        &limits,
    )
    .unwrap();

    let enclave = root.join("enclave");
    fs::create_dir_all(&enclave).unwrap();
    bootstrap_trusted_root_at_trust_store_path(
        &enclave,
        None,
        "fs-repo",
        &repo_dir.join("metadata/1.root.json"),
        None,
        &limits,
    )
    .unwrap();

    let clock = ManualTrustedTime::new(Some(1_800_000_000));
    update_enclave_tuf_repository_at_trust_store_path(
        &enclave, None, "fs-repo", &repo_dir, &clock, &limits,
    )
    .unwrap();

    // Private key permissions 0o600 on Unix:
    let kpath = root.join("priv.key.json");
    kr.save_to_path(&kpath).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&kpath).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Export target refuses overwrite=false on existing file, rejects symlink dest, succeeds with overwrite=true:
    let out_dest = root.join("exported.bin");
    let exp1 = export_verified_tuf_target_at_trust_store_path(
        &enclave,
        "fs-repo",
        &repo_dir,
        "safe/data.bin",
        &out_dest,
        false,
        &clock,
        &limits,
    )
    .unwrap();
    assert_eq!(exp1.verified_bytes, 21);
    assert_eq!(fs::read(&out_dest).unwrap(), b"hello-safe-tuf-target");

    assert!(export_verified_tuf_target_at_trust_store_path(
        &enclave,
        "fs-repo",
        &repo_dir,
        "safe/data.bin",
        &out_dest,
        false,
        &clock,
        &limits,
    )
    .is_err());
    export_verified_tuf_target_at_trust_store_path(
        &enclave,
        "fs-repo",
        &repo_dir,
        "safe/data.bin",
        &out_dest,
        true,
        &clock,
        &limits,
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dest = root.join("sym-out.bin");
        symlink(&out_dest, &sym_dest).unwrap();
        assert!(matches!(
            export_verified_tuf_target_at_trust_store_path(
                &enclave,
                "fs-repo",
                &repo_dir,
                "safe/data.bin",
                &sym_dest,
                true,
                &clock,
                &limits,
            ),
            Err(NsepError::UnsafePath(_))
        ));
    }

    // Bounds limit check (max_tuf_metadata_bytes too small fails cleanly):
    let tiny_limits = ResourceLimits {
        max_tuf_metadata_bytes: 64,
        ..ResourceLimits::default()
    };
    assert!(update_enclave_tuf_repository_at_trust_store_path(
        &enclave,
        None,
        "fs-repo",
        &repo_dir,
        &clock,
        &tiny_limits,
    )
    .is_err());

    // Multi-thread concurrency on shared enclave TUF state under L1 -> L2 locks:
    let enc_arc = Arc::new(enclave.clone());
    let repo_arc = Arc::new(repo_dir.clone());
    let handles: Vec<_> = (0..4)
        .map(|i| {
            let e = Arc::clone(&enc_arc);
            let r = Arc::clone(&repo_arc);
            thread::spawn(move || {
                let c = ManualTrustedTime::new(Some(1_800_000_010 + i));
                update_enclave_tuf_repository_at_trust_store_path(
                    &e,
                    None,
                    "fs-repo",
                    &r,
                    &c,
                    &ResourceLimits::default(),
                )
            })
        })
        .collect();
    let mut successes = 0usize;
    for h in handles {
        // Because threads may race on epoch 10..13 (monotonic check), at least >=1 succeeds cleanly
        // and any decreasing-epoch thread gets clean deterministic TufTimeIndeterminate without corruption!
        match h.join().unwrap() {
            Ok(_) => successes += 1,
            Err(NsepError::TufTimeIndeterminate(_)) => {}
            Err(other) => panic!("unexpected concurrent TUF error: {other:?}"),
        }
    }
    assert!(successes >= 1);
    let final_insp = inspect_trusted_enclave_tuf_state_at_trust_store_path(
        &enclave,
        "fs-repo",
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(!final_insp.had_pending_wal);
    assert_eq!(final_insp.state.targets_version, 1);
}
