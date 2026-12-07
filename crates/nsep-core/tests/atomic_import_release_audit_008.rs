//! Integration tests for AUDIT-008: separation of imported capsule state from
//! active release floor state, atomic capsule import publication, crash-consistent
//! activation invariants, equivocation detection, and symlink/corruption safety.

use std::fs;
use std::path::{Path, PathBuf};

use nsep_core::capsule::{approve_capsule, pack_capsule, verify_capsule, PackRequest};
use nsep_core::control_plane::{
    active_release_floor, deploy_capsule, import_capsule, list_imported_capsules,
    load_active_deployment, load_imported_capsule, recover_active_deployment,
    recover_imported_capsules, release_scope_id, update_capsule,
};
use nsep_core::error::NsepError;
use nsep_core::manifest::{ExecutionRequirements, SimulationPolicy};
use nsep_core::metering::{
    export_signed_receipt, verify_signed_receipt, ReceiptVerifyOptions, UsageLedger,
};
use nsep_core::providers::{
    AntiRollbackStore, EnclaveIdentityProvider, EnclaveInstanceIdentity, FileAntiRollbackStore,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider, SimulatedAttestationProvider,
    SimulatedWorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use tempfile::TempDir;

struct Audit008Fixture {
    _tmp: TempDir,
    root: PathBuf,
    vendor_a: LocalSoftwareKeyProvider,
    vendor_b: LocalSoftwareKeyProvider,
    ent_approval: LocalSoftwareKeyProvider,
    ent_metering: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl Audit008Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().expect("create tempdir");
        let root = tmp.path().to_path_buf();

        let vendor_a = LocalSoftwareKeyProvider::generate(
            "vendor-008-a",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-alpha",
        )
        .unwrap();
        let vendor_b = LocalSoftwareKeyProvider::generate(
            "vendor-008-b",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-beta",
        )
        .unwrap();
        let ent_approval = LocalSoftwareKeyProvider::generate(
            "ent-app-008",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "enclave-008",
        )
        .unwrap();
        let ent_metering = LocalSoftwareKeyProvider::generate(
            "ent-mtr-008",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "enclave-008",
        )
        .unwrap();

        let mut trust_store = TrustStore::new();
        trust_store.add_key(vendor_a.trusted_record()).unwrap();
        trust_store.add_key(vendor_b.trusted_record()).unwrap();
        trust_store.add_key(ent_approval.trusted_record()).unwrap();
        trust_store.add_key(ent_metering.trusted_record()).unwrap();

        Self {
            _tmp: tmp,
            root,
            vendor_a,
            vendor_b,
            ent_approval,
            ent_metering,
            trust_store,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_custom_capsule(
        &self,
        dir_name: &str,
        vendor_signer: &LocalSoftwareKeyProvider,
        vendor_id: &str,
        app_id: &str,
        seq: u64,
        target_id: Option<&EnclaveInstanceIdentity>,
        reqs: Option<ExecutionRequirements>,
        script_body: &str,
        extra_bytes: &[u8],
    ) -> (PathBuf, String) {
        let src = self.root.join(format!("src-{dir_name}"));
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("run.sh"), script_body).unwrap();
        fs::write(src.join("model.bin"), extra_bytes).unwrap();

        let cap = self.root.join(format!("cap-{dir_name}"));
        let packed = pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: app_id.to_string(),
                vendor_id: vendor_id.to_string(),
                application_version: format!("0.{seq}.0"),
                release_sequence: seq,
                execution_requirements: reqs.unwrap_or_else(|| {
                    ExecutionRequirements::simulated_demo(Some("run.sh".into()))
                }),
            },
            vendor_signer,
        )
        .unwrap();

        if let Some(id) = target_id {
            approve_capsule(&cap, &self.trust_store, &self.ent_approval, id, "approved").unwrap();
        }
        (cap, packed.capsule_digest)
    }

    fn build_vendor_a_capsule(
        &self,
        dir_name: &str,
        app_id: &str,
        seq: u64,
        target_id: Option<&EnclaveInstanceIdentity>,
    ) -> (PathBuf, String) {
        self.build_custom_capsule(
            dir_name,
            &self.vendor_a,
            "vendor-alpha",
            app_id,
            seq,
            target_id,
            None,
            &format!("#!/bin/sh\necho \"running {dir_name} seq={seq}\"\n"),
            format!("weights-{dir_name}-{seq}").as_bytes(),
        )
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let meta = fs::symlink_metadata(entry.path()).unwrap();
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[test]
fn import_does_not_advance_release_floor_and_allows_approved_lower_deploy() {
    let fx = Audit008Fixture::new();
    let enclave = fx.root.join("enclave-floor-sep");
    let enclave_id =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "enclave-008", "enclave-008")
            .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
    let rt = SimulatedWorkloadRuntime;
    let rel_scope = release_scope_id("vendor-alpha", "app-release").unwrap();

    // A. Import higher-sequence UNAPPROVED capsule v5 BEFORE any activation.
    let (cap_v5, dig_v5) = fx.build_vendor_a_capsule("v5", "app-release", 5, None);
    let imp_v5 = import_capsule(&cap_v5, &enclave, &fx.trust_store, &anti_rb).unwrap();
    assert_eq!(imp_v5.release_sequence, 5);

    // Importing v5 MUST NOT advance the active release floor or create an active deployment.
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-release").unwrap(),
        0
    );
    assert!(anti_rb.load_state(&rel_scope).unwrap().is_none());
    assert!(
        load_active_deployment(&enclave, "vendor-alpha", "app-release")
            .unwrap()
            .is_none()
    );
    // Inventory record IS present for inspection only.
    assert_eq!(
        load_imported_capsule(&enclave, &dig_v5)
            .unwrap()
            .expect("inventory record")
            .release_sequence,
        5
    );

    // B. Now import & deploy ALREADY-APPROVED lower release v2 (permitted since active floor == 0).
    let (cap_v2, dig_v2) = fx.build_vendor_a_capsule("v2", "app-release", 2, Some(&target_id));
    let _imp_v2 = import_capsule(&cap_v2, &enclave, &fx.trust_store, &anti_rb).unwrap();
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-release").unwrap(),
        0,
        "importing v2 still keeps floor at 0 before activation"
    );

    let dep_v2 = deploy_capsule(
        &dig_v2,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .expect("deploying approved lower v2 must succeed despite unapproved higher v5 import");
    assert_eq!(dep_v2.deployment.release_sequence, 2);
    assert_eq!(dep_v2.deployment.capsule_digest, dig_v2);
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-release").unwrap(),
        2
    );

    // C. Import unapproved higher v7 while v2 is active: floor MUST remain at 2!
    let (cap_v7, dig_v7) = fx.build_vendor_a_capsule("v7", "app-release", 7, None);
    let imp_v7 = import_capsule(&cap_v7, &enclave, &fx.trust_store, &anti_rb).unwrap();
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-release").unwrap(),
        2
    );
    assert_eq!(
        load_active_deployment(&enclave, "vendor-alpha", "app-release")
            .unwrap()
            .unwrap()
            .capsule_digest,
        dig_v2
    );
    // Re-deploying active v2 continues to work idempotently cleanly.
    let re_v2 = deploy_capsule(
        &dig_v2,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    assert_eq!(re_v2.usage_event.seq, 2);

    // D. Approve imported v7 and deploy/activate it -> floor MUST advance to 7.
    approve_capsule(
        &imp_v7.enclave_capsule_dir,
        &fx.trust_store,
        &fx.ent_approval,
        &target_id,
        "approved v7",
    )
    .unwrap();
    let dep_v7 = deploy_capsule(
        &dig_v7,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .expect("activating approved v7 succeeds");
    assert_eq!(dep_v7.deployment.release_sequence, 7);
    assert_eq!(dep_v7.deployment.capsule_digest, dig_v7);
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-release").unwrap(),
        7
    );

    // E. Rollback to older v2 (deploy or update) or import/deploy unactivated v5 MUST be rejected!
    assert!(matches!(
        deploy_capsule(
            &dig_v2,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt
        )
        .unwrap_err(),
        NsepError::AntiRollbackViolation(_)
    ));
    assert!(matches!(
        deploy_capsule(
            &dig_v5,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt
        )
        .unwrap_err(),
        NsepError::ApprovalRequired(_) | NsepError::AntiRollbackViolation(_)
    ));
    let (cap_v3, _) = fx.build_vendor_a_capsule("v3", "app-release", 3, Some(&target_id));
    assert!(matches!(
        import_capsule(&cap_v3, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
        NsepError::AntiRollbackViolation(_)
    ));
    assert!(matches!(
        update_capsule(
            &cap_v2,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt
        )
        .unwrap_err(),
        NsepError::UpdateRejected(_)
    ));

    // S. Metering receipt export across v2 -> v7 lifecycle completes cleanly.
    let ledger = UsageLedger::open_scoped(&enclave, "vendor-alpha", "app-release").unwrap();
    let r1 = fx.root.join("rcpt-s1.dsse.json");
    let rcpt1 = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering,
        "enclave-008",
        "vendor-alpha",
        "app-release",
        &r1,
    )
    .unwrap();
    verify_signed_receipt(&r1, &fx.trust_store, &ReceiptVerifyOptions::default()).unwrap();
    assert_eq!(rcpt1.seq_start, 1);
    assert_eq!(rcpt1.seq_end, 2);

    let r2 = fx.root.join("rcpt-s2.dsse.json");
    let rcpt2 = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering,
        "enclave-008",
        "vendor-alpha",
        "app-release",
        &r2,
    )
    .unwrap();
    verify_signed_receipt(&r2, &fx.trust_store, &ReceiptVerifyOptions::default()).unwrap();
    assert_eq!(rcpt2.seq_start, 3);
    assert_eq!(rcpt2.seq_end, 3);
}

#[test]
fn failed_approval_staging_attestation_and_runtime_do_not_advance_release_floor() {
    let fx = Audit008Fixture::new();
    let enclave = fx.root.join("enclave-failures");
    let enclave_id =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "enclave-008", "enclave-008")
            .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
    let rt = SimulatedWorkloadRuntime;

    // 1. Activate v1 cleanly (floor == 1).
    let (cap_v1, dig_v1) = fx.build_vendor_a_capsule("f-v1", "app-fail", 1, Some(&target_id));
    import_capsule(&cap_v1, &enclave, &fx.trust_store, &anti_rb).unwrap();
    deploy_capsule(
        &dig_v1,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-fail").unwrap(),
        1
    );

    // 2. Unapproved v2 deploy fails -> floor stays 1.
    let (cap_v2_unapp, dig_v2_unapp) = fx.build_vendor_a_capsule("f-v2-unapp", "app-fail", 2, None);
    import_capsule(&cap_v2_unapp, &enclave, &fx.trust_store, &anti_rb).unwrap();
    assert!(matches!(
        deploy_capsule(
            &dig_v2_unapp,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt
        )
        .unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-fail").unwrap(),
        1
    );

    // 3. Strict requirements (runtime initialization / attestation policy violation) fail -> floor stays 1.
    let strict_reqs = ExecutionRequirements {
        simulation_policy: SimulationPolicy::ProhibitSimulated,
        requires_attestation: true,
        network_isolated: true,
        min_memory_mb: 64,
        ..ExecutionRequirements::simulated_demo(Some("run.sh".into()))
    };
    let (cap_v3_strict, dig_v3_strict) = fx.build_custom_capsule(
        "f-v3-strict",
        &fx.vendor_a,
        "vendor-alpha",
        "app-fail",
        3,
        Some(&target_id),
        Some(strict_reqs),
        "#!/bin/sh\necho never\n",
        b"strict-weights",
    );
    import_capsule(&cap_v3_strict, &enclave, &fx.trust_store, &anti_rb).unwrap();
    assert!(matches!(
        deploy_capsule(
            &dig_v3_strict,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-fail").unwrap(),
        1
    );

    // 4. Runtime execution non-zero exit fails -> floor stays 1.
    let (cap_v4_exit1, dig_v4_exit1) = fx.build_custom_capsule(
        "f-v4-exit1",
        &fx.vendor_a,
        "vendor-alpha",
        "app-fail",
        4,
        Some(&target_id),
        None,
        "#!/bin/sh\necho failing 1>&2\nexit 1\n",
        b"bad-exit-weights",
    );
    import_capsule(&cap_v4_exit1, &enclave, &fx.trust_store, &anti_rb).unwrap();
    assert!(matches!(
        deploy_capsule(
            &dig_v4_exit1,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-fail").unwrap(),
        1
    );

    // 5. Staging failure (post-import payload tampering) fails -> floor stays 1.
    let (cap_v5_tamper, dig_v5_tamper) =
        fx.build_vendor_a_capsule("f-v5-tamper", "app-fail", 5, Some(&target_id));
    let imp_v5 = import_capsule(&cap_v5_tamper, &enclave, &fx.trust_store, &anti_rb).unwrap();
    let v5_ver = verify_capsule(&imp_v5.enclave_capsule_dir, &fx.trust_store, true).unwrap();
    let v5_blob = imp_v5
        .enclave_capsule_dir
        .join("payload")
        .join(&v5_ver.manifest.payloads[0].content_address);
    fs::write(&v5_blob, b"corrupted-after-import").unwrap();
    assert!(matches!(
        deploy_capsule(
            &dig_v5_tamper,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt
        )
        .unwrap_err(),
        NsepError::IntegrityFailure(_)
    ));
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-fail").unwrap(),
        1
    );
    assert_eq!(
        load_active_deployment(&enclave, "vendor-alpha", "app-fail")
            .unwrap()
            .unwrap()
            .capsule_digest,
        dig_v1
    );
}

#[test]
fn idempotent_import_conflicting_digest_equivocation_and_non_authoritative_inventory() {
    let fx = Audit008Fixture::new();
    let enclave = fx.root.join("enclave-equivocation");
    let enclave_id =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "enclave-008", "enclave-008")
            .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
    let rt = SimulatedWorkloadRuntime;

    // Two distinct valid capsules claiming the SAME (vendor-alpha, app-eq, release_sequence=1).
    let (cap_d1, dig_d1) = fx.build_custom_capsule(
        "eq-d1",
        &fx.vendor_a,
        "vendor-alpha",
        "app-eq",
        1,
        Some(&target_id),
        None,
        "#!/bin/sh\necho d1\n",
        b"payload-release-1-canonical",
    );
    let (cap_d1_alt, dig_d1_alt) = fx.build_custom_capsule(
        "eq-d1-alt",
        &fx.vendor_a,
        "vendor-alpha",
        "app-eq",
        1,
        Some(&target_id),
        None,
        "#!/bin/sh\necho d1-alt\n",
        b"payload-release-1-equivocation",
    );
    assert_ne!(dig_d1, dig_d1_alt);

    // G / M. Repeated import of D1 preserves valid destination idempotently without overwriting.
    let imp_d1 = import_capsule(&cap_d1, &enclave, &fx.trust_store, &anti_rb).unwrap();
    #[cfg(unix)]
    let orig_manifest_ino = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(imp_d1.enclave_capsule_dir.join("manifest.cbor"))
            .unwrap()
            .ino()
    };
    let imp_d1_again = import_capsule(&cap_d1, &enclave, &fx.trust_store, &anti_rb).unwrap();
    assert_eq!(imp_d1_again.capsule_digest, imp_d1.capsule_digest);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let after_ino = fs::metadata(imp_d1_again.enclave_capsule_dir.join("manifest.cbor"))
            .unwrap()
            .ino();
        assert_eq!(
            after_ino, orig_manifest_ino,
            "idempotent re-import must not overwrite existing valid capsule"
        );
    }

    // Importing D1_alt BEFORE activation is allowed (inventory does not act as rollback authority).
    import_capsule(&cap_d1_alt, &enclave, &fx.trust_store, &anti_rb).unwrap();
    assert_eq!(list_imported_capsules(&enclave).unwrap().len(), 2);

    // Activate D1 cleanly -> release_sequence=1 bound to dig_d1.
    deploy_capsule(
        &dig_d1,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();

    // Re-importing D1 after activation succeeds idempotently; re-deploying D1 succeeds idempotently.
    import_capsule(&cap_d1, &enclave, &fx.trust_store, &anti_rb).unwrap();
    deploy_capsule(
        &dig_d1,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();

    // H. Conflicting capsule D1_alt claiming same release_sequence=1 MUST fail deploy AND import!
    assert!(matches!(
        deploy_capsule(
            &dig_d1_alt,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &att,
            &anti_rb,
            &rt
        )
        .unwrap_err(),
        NsepError::AntiRollbackViolation(_)
    ));
    let (cap_d1_alt2, _) = fx.build_custom_capsule(
        "eq-d1-alt2",
        &fx.vendor_a,
        "vendor-alpha",
        "app-eq",
        1,
        Some(&target_id),
        None,
        "#!/bin/sh\necho alt2\n",
        b"payload-release-1-third",
    );
    assert!(matches!(
        import_capsule(&cap_d1_alt2, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
        NsepError::AntiRollbackViolation(_)
    ));

    // Tampering non-authoritative imported inventory metadata does NOT lower active release floor
    // or permit rollback.
    let d1_sha = dig_d1.strip_prefix("sha256:").unwrap();
    let inv_path = enclave.join("imports").join(format!("{d1_sha}.json"));
    let mut tampered_rec: serde_json::Value =
        serde_json::from_slice(&fs::read(&inv_path).unwrap()).unwrap();
    tampered_rec["release_sequence"] = serde_json::json!(99);
    fs::write(&inv_path, serde_json::to_vec(&tampered_rec).unwrap()).unwrap();

    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-eq").unwrap(),
        1
    );
    // Activation recovery / deployment still honors cryptographic manifest + active deployment.
    deploy_capsule(
        &dig_d1,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    // Inventory recovery catches the tampered inventory mismatch fail-closed.
    assert!(matches!(
        recover_imported_capsules(&enclave, &fx.trust_store).unwrap_err(),
        NsepError::IntegrityFailure(_)
    ));
}

#[test]
fn release_floors_remain_isolated_across_vendors_apps_and_delimiter_collisions() {
    let mut fx = Audit008Fixture::new();
    let enclave = fx.root.join("enclave-isolation");
    let enclave_id =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "enclave-008", "enclave-008")
            .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
    let rt = SimulatedWorkloadRuntime;

    // Register extra vendors testing `__` delimiter ambiguity as well.
    let v_underscored = LocalSoftwareKeyProvider::generate(
        "v-under",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "org__a",
    )
    .unwrap();
    let v_plain = LocalSoftwareKeyProvider::generate(
        "v-plain",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "org",
    )
    .unwrap();
    fx.trust_store
        .add_key(v_underscored.trusted_record())
        .unwrap();
    fx.trust_store.add_key(v_plain.trusted_record()).unwrap();

    assert_ne!(
        release_scope_id("org__a", "b").unwrap(),
        release_scope_id("org", "a__b").unwrap()
    );

    let (cap_a1, dig_a1) = fx.build_vendor_a_capsule("iso-a1-10", "app-one", 10, Some(&target_id));
    let (cap_a2, dig_a2) = fx.build_vendor_a_capsule("iso-a2-1", "app-two", 1, Some(&target_id));
    let (cap_b1, dig_b1) = fx.build_custom_capsule(
        "iso-b1-1",
        &fx.vendor_b,
        "vendor-beta",
        "app-one",
        1,
        Some(&target_id),
        None,
        "#!/bin/sh\necho beta\n",
        b"beta-1",
    );
    let (cap_u1, dig_u1) = fx.build_custom_capsule(
        "iso-under-1",
        &v_underscored,
        "org__a",
        "b",
        5,
        Some(&target_id),
        None,
        "#!/bin/sh\necho under\n",
        b"under-5",
    );
    let (cap_p1, dig_p1) = fx.build_custom_capsule(
        "iso-plain-1",
        &v_plain,
        "org",
        "a__b",
        1,
        Some(&target_id),
        None,
        "#!/bin/sh\necho plain\n",
        b"plain-1",
    );
    let store = &fx.trust_store;

    import_capsule(&cap_a1, &enclave, store, &anti_rb).unwrap();
    import_capsule(&cap_a2, &enclave, store, &anti_rb).unwrap();
    import_capsule(&cap_b1, &enclave, store, &anti_rb).unwrap();
    import_capsule(&cap_u1, &enclave, store, &anti_rb).unwrap();
    import_capsule(&cap_p1, &enclave, store, &anti_rb).unwrap();

    deploy_capsule(&dig_a1, &enclave, store, &enclave_id, &att, &anti_rb, &rt).unwrap();
    deploy_capsule(&dig_a2, &enclave, store, &enclave_id, &att, &anti_rb, &rt).unwrap();
    deploy_capsule(&dig_b1, &enclave, store, &enclave_id, &att, &anti_rb, &rt).unwrap();
    deploy_capsule(&dig_u1, &enclave, store, &enclave_id, &att, &anti_rb, &rt).unwrap();
    deploy_capsule(&dig_p1, &enclave, store, &enclave_id, &att, &anti_rb, &rt).unwrap();

    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-one").unwrap(),
        10
    );
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-alpha", "app-two").unwrap(),
        1
    );
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "vendor-beta", "app-one").unwrap(),
        1
    );
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "org__a", "b").unwrap(),
        5
    );
    assert_eq!(
        active_release_floor(&enclave, &anti_rb, "org", "a__b").unwrap(),
        1
    );
}

#[test]
fn corrupt_existing_destination_symlinks_non_regular_and_permissions_enforced() {
    let fx = Audit008Fixture::new();
    let enclave = fx.root.join("enclave-safety");
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let (cap_ok, dig_ok) = fx.build_vendor_a_capsule("safe-ok", "app-safe", 1, None);
    let ok_sha = dig_ok.strip_prefix("sha256:").unwrap();

    // P1. Source digest mismatch before publish fails cleanly and leaves no dir in capsules/.
    let cap_bad_hash = fx.root.join("cap-bad-hash");
    copy_dir_recursive(&cap_ok, &cap_bad_hash);
    let first_blob = fs::read_dir(cap_bad_hash.join("payload").join("sha256"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut bytes = fs::read(&first_blob).unwrap();
    bytes[0] ^= 0xFF;
    fs::write(&first_blob, &bytes).unwrap();
    assert!(matches!(
        import_capsule(&cap_bad_hash, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
        NsepError::IntegrityFailure(_)
    ));
    assert!(!enclave.join("capsules").join(ok_sha).exists());

    // P2. Source truncated blob fails cleanly.
    let cap_trunc = fx.root.join("cap-trunc");
    copy_dir_recursive(&cap_ok, &cap_trunc);
    let trunc_blob = fs::read_dir(cap_trunc.join("payload").join("sha256"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(&trunc_blob, b"short").unwrap();
    assert!(matches!(
        import_capsule(&cap_trunc, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
        NsepError::IntegrityFailure(_)
    ));

    // O. Non-regular directory entry inside approvals/ rejected cleanly.
    let cap_bad_obj = fx.root.join("cap-bad-obj");
    copy_dir_recursive(&cap_ok, &cap_bad_obj);
    fs::create_dir(cap_bad_obj.join("approvals").join("subdir")).unwrap();
    assert!(matches!(
        import_capsule(&cap_bad_obj, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
        NsepError::UnsafePath(_)
    ));

    // Symlink rejections on Unix (symlinked payload, manifest, signature, and dir inside payload/sha256).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let cap_sym = fx.root.join("cap-sym-blob");
        copy_dir_recursive(&cap_ok, &cap_sym);
        let sym_blob = fs::read_dir(cap_sym.join("payload").join("sha256"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let outside = fx.root.join("outside-data.bin");
        fs::write(&outside, b"outside").unwrap();
        fs::remove_file(&sym_blob).unwrap();
        symlink(&outside, &sym_blob).unwrap();
        assert!(matches!(
            import_capsule(&cap_sym, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
            NsepError::UnsafePath(_)
        ));

        let cap_sym_manifest = fx.root.join("cap-sym-manifest");
        copy_dir_recursive(&cap_ok, &cap_sym_manifest);
        let manifest_orig = cap_ok.join("manifest.cbor");
        fs::remove_file(cap_sym_manifest.join("manifest.cbor")).unwrap();
        symlink(&manifest_orig, cap_sym_manifest.join("manifest.cbor")).unwrap();
        assert!(matches!(
            import_capsule(&cap_sym_manifest, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
            NsepError::UnsafePath(_)
        ));

        let cap_sym_sig = fx.root.join("cap-sym-sig");
        copy_dir_recursive(&cap_ok, &cap_sym_sig);
        let sig_orig = cap_ok.join("signatures").join("vendor.dsse.json");
        fs::remove_file(cap_sym_sig.join("signatures").join("vendor.dsse.json")).unwrap();
        symlink(
            &sig_orig,
            cap_sym_sig.join("signatures").join("vendor.dsse.json"),
        )
        .unwrap();
        assert!(matches!(
            import_capsule(&cap_sym_sig, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
            NsepError::UnsafePath(_)
        ));

        let cap_dir_blob = fx.root.join("cap-dir-blob");
        copy_dir_recursive(&cap_ok, &cap_dir_blob);
        fs::create_dir(cap_dir_blob.join("payload").join("sha256").join("subdir")).unwrap();
        assert!(matches!(
            import_capsule(&cap_dir_blob, &enclave, &fx.trust_store, &anti_rb).unwrap_err(),
            NsepError::UnsafePath(_)
        ));
    }

    // N1. Pre-existing corrupt directory at capsules/<sha256> fails closed & preserves its data.
    let enclave_n1 = fx.root.join("enclave-corrupt-dest");
    let arb_n1 = FileAntiRollbackStore::new(enclave_n1.join("anti_rollback")).unwrap();
    let corrupt_dest = enclave_n1.join("capsules").join(ok_sha);
    fs::create_dir_all(&corrupt_dest).unwrap();
    let marker = corrupt_dest.join("unrelated-keep.txt");
    fs::write(&marker, b"do-not-delete").unwrap();
    assert!(import_capsule(&cap_ok, &enclave_n1, &fx.trust_store, &arb_n1).is_err());
    assert_eq!(fs::read(&marker).unwrap(), b"do-not-delete");

    // N2. Pre-existing regular file at capsules/<sha256> fails closed & preserves file contents.
    let enclave_n2 = fx.root.join("enclave-file-dest");
    let arb_n2 = FileAntiRollbackStore::new(enclave_n2.join("anti_rollback")).unwrap();
    fs::create_dir_all(enclave_n2.join("capsules")).unwrap();
    let file_dest = enclave_n2.join("capsules").join(ok_sha);
    fs::write(&file_dest, b"existing-regular-file").unwrap();
    assert!(matches!(
        import_capsule(&cap_ok, &enclave_n2, &fx.trust_store, &arb_n2).unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert_eq!(fs::read(&file_dest).unwrap(), b"existing-regular-file");

    // N3. Pre-existing symlink at capsules/<sha256> fails closed & preserves symlink.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let enclave_n3 = fx.root.join("enclave-symlink-dest");
        let arb_n3 = FileAntiRollbackStore::new(enclave_n3.join("anti_rollback")).unwrap();
        fs::create_dir_all(enclave_n3.join("capsules")).unwrap();
        let link_dest = enclave_n3.join("capsules").join(ok_sha);
        symlink(&cap_ok, &link_dest).unwrap();
        assert!(matches!(
            import_capsule(&cap_ok, &enclave_n3, &fx.trust_store, &arb_n3).unwrap_err(),
            NsepError::UnsafePath(_)
        ));
        assert!(fs::symlink_metadata(&link_dest)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    // Verify clean import applies private owner-only Unix permissions (0o700 dirs, 0o600 files).
    let enclave_clean = fx.root.join("enclave-perms");
    let enclave_clean_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_clean,
        "enclave-008",
        "enclave-008",
    )
    .unwrap();
    let target_clean_id = enclave_clean_id.instance_identity().unwrap();
    let (cap_ok_approved, dig_ok_approved) =
        fx.build_vendor_a_capsule("safe-ok-approved", "app-safe", 1, Some(&target_clean_id));
    let arb_clean = FileAntiRollbackStore::new(enclave_clean.join("anti_rollback")).unwrap();
    let imp_clean = import_capsule(
        &cap_ok_approved,
        &enclave_clean,
        &fx.trust_store,
        &arb_clean,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for dir in [
            enclave_clean.join("capsules"),
            enclave_clean.join("imports"),
            imp_clean.enclave_capsule_dir.clone(),
            imp_clean.enclave_capsule_dir.join("payload"),
            imp_clean.enclave_capsule_dir.join("payload").join("sha256"),
            imp_clean.enclave_capsule_dir.join("signatures"),
            imp_clean.enclave_capsule_dir.join("approvals"),
        ] {
            let mode = fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode & 0o077,
                0,
                "directory `{}` must have owner-only permissions (got {mode:03o})",
                dir.display()
            );
        }
        let m_mode = fs::symlink_metadata(imp_clean.enclave_capsule_dir.join("manifest.cbor"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m_mode & 0o077, 0);
    }

    // Also run recover_active_deployment and deploy to verify S cleanly.
    let rep = recover_active_deployment(
        &enclave_clean,
        &fx.trust_store,
        &enclave_clean_id,
        &arb_clean,
        "vendor-alpha",
        "app-safe",
    )
    .unwrap();
    assert_eq!(rep.active_release_floor, 0);
    let att = SimulatedAttestationProvider::for_enclave(&target_clean_id).unwrap();
    let rt = SimulatedWorkloadRuntime;
    let dep = deploy_capsule(
        &dig_ok_approved,
        &enclave_clean,
        &fx.trust_store,
        &enclave_clean_id,
        &att,
        &arb_clean,
        &rt,
    )
    .unwrap();
    assert_eq!(dep.deployment.release_sequence, 1);
    assert_eq!(
        active_release_floor(&enclave_clean, &arb_clean, "vendor-alpha", "app-safe").unwrap(),
        1
    );
}
