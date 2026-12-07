//! Regression tests for AUDIT-001: application-scoped usage ledgers,
//! collision-resistant scope derivation, contiguous receipt batching across
//! capsule updates, and non-destructive legacy ledger handling.

use std::fs;
use std::path::Path;

use nsep_core::capsule::{approve_capsule, pack_capsule, PackRequest};
use nsep_core::control_plane::{deploy_capsule, import_capsule, update_capsule};
use nsep_core::error::NsepError;
use nsep_core::manifest::ExecutionRequirements;
use nsep_core::metering::{
    export_signed_receipt, metering_scope_id, migrate_legacy_metering_if_present,
    verify_signed_receipt, ReceiptVerifyOptions, UsageEvent, UsageLedger,
};
use nsep_core::providers::{
    AntiRollbackState, AntiRollbackStore, DeploymentExecutionResult, DeploymentSpec,
    EnclaveIdentityProvider, EnclaveInstanceIdentity, FileAntiRollbackStore,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider, MemoryEnforcementCapability,
    NetworkIsolationCapability, RuntimeAttestationCapability, RuntimeCapabilities,
    RuntimeSimulationKind, SimulatedAttestationProvider, SimulatedWorkloadRuntime, WorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use tempfile::TempDir;

struct MultiAppFixture {
    _tmp: TempDir,
    root: std::path::PathBuf,
    vendor_key: LocalSoftwareKeyProvider,
    ent_approval_key: LocalSoftwareKeyProvider,
    ent_metering_key: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl MultiAppFixture {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().to_path_buf();

        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vendor-rel-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-one",
        )
        .expect("vendor key");
        let ent_approval_key = LocalSoftwareKeyProvider::generate(
            "ent-app-1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "enclave-one",
        )
        .expect("approval key");
        let ent_metering_key = LocalSoftwareKeyProvider::generate(
            "ent-meter-1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "enclave-one",
        )
        .expect("metering key");

        let mut trust_store = TrustStore::new();
        trust_store.add_key(vendor_key.trusted_record()).unwrap();
        trust_store
            .add_key(ent_approval_key.trusted_record())
            .unwrap();
        trust_store
            .add_key(ent_metering_key.trusted_record())
            .unwrap();

        Self {
            _tmp: tmp,
            root,
            vendor_key,
            ent_approval_key,
            ent_metering_key,
            trust_store,
        }
    }

    fn build_approved_capsule(
        &self,
        name: &str,
        app_id: &str,
        version: &str,
        sequence: u64,
        target_id: &EnclaveInstanceIdentity,
    ) -> std::path::PathBuf {
        let src = self.root.join(format!("src-{name}"));
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("run.sh"),
            format!("#!/bin/sh\necho \"{app_id}-{version}\"\n"),
        )
        .unwrap();
        let cap = self.root.join(format!("cap-{name}"));
        pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: app_id.to_string(),
                vendor_id: "vendor-one".to_string(),
                application_version: version.to_string(),
                release_sequence: sequence,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "run.sh".to_string(),
                )),
            },
            &self.vendor_key,
        )
        .unwrap();
        approve_capsule(
            &cap,
            &self.trust_store,
            &self.ent_approval_key,
            target_id,
            "ok",
        )
        .unwrap();
        cap
    }
}

#[test]
fn scope_id_is_unambiguous_and_collision_resistant() {
    let s1 = metering_scope_id("a__b", "c").expect("valid");
    let s2 = metering_scope_id("a", "b__c").expect("valid");
    assert_ne!(
        s1, s2,
        "delimiter-shifted identifiers must produce distinct scope IDs"
    );
    assert!(s1.starts_with("metering-"));
    assert_eq!(s1.len(), 9 + 64);

    assert!(metering_scope_id("", "app").is_err());
    assert!(metering_scope_id("vendor", "../bad").is_err());
}

#[test]
fn multiple_apps_deploy_meter_and_export_independently_in_one_enclave() {
    let fx = MultiAppFixture::new();
    let enclave_dir = fx.root.join("enclave");
    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enclave-one",
        "enclave-one",
    )
    .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
    let rt = SimulatedWorkloadRuntime;

    let cap_a = fx.build_approved_capsule("a-v1", "app-alpha", "0.1.0", 1, &target_id);
    let cap_b = fx.build_approved_capsule("b-v1", "app-beta", "0.1.0", 1, &target_id);

    let imp_a = import_capsule(&cap_a, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let imp_b = import_capsule(&cap_b, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();

    // Deploy App A twice and App B once in the same enclave.
    let dep_a1 = deploy_capsule(
        &imp_a.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    let dep_b1 = deploy_capsule(
        &imp_b.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    let dep_a2 = deploy_capsule(
        &imp_a.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();

    // Independent 1-based sequence continuity per app.
    assert_eq!(dep_a1.usage_event.seq, 1);
    assert_eq!(dep_a2.usage_event.seq, 2);
    assert_eq!(dep_b1.usage_event.seq, 1);

    // Export receipts independently for App A and App B.
    let ledger_a = UsageLedger::open_scoped(&enclave_dir, "vendor-one", "app-alpha").unwrap();
    let ledger_b = UsageLedger::open_scoped(&enclave_dir, "vendor-one", "app-beta").unwrap();

    let rcpt_a_path = fx.root.join("rcpt-a.dsse.json");
    let rcpt_b_path = fx.root.join("rcpt-b.dsse.json");

    let rcpt_a = export_signed_receipt(
        &ledger_a,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-alpha",
        &rcpt_a_path,
    )
    .unwrap();
    let rcpt_b = export_signed_receipt(
        &ledger_b,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-beta",
        &rcpt_b_path,
    )
    .unwrap();

    assert_eq!(rcpt_a.application_id, "app-alpha");
    assert_eq!(rcpt_a.seq_start, 1);
    assert_eq!(rcpt_a.seq_end, 2);
    assert_eq!(rcpt_a.total_units, 20);

    assert_eq!(rcpt_b.application_id, "app-beta");
    assert_eq!(rcpt_b.seq_start, 1);
    assert_eq!(rcpt_b.seq_end, 1);
    assert_eq!(rcpt_b.total_units, 10);

    verify_signed_receipt(
        &rcpt_a_path,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_vendor_id: Some("vendor-one".to_string()),
            expected_capsule_digest: Some(imp_a.capsule_digest),
            expected_min_seq_start: Some(1),
        },
    )
    .unwrap();
    verify_signed_receipt(
        &rcpt_b_path,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_vendor_id: Some("vendor-one".to_string()),
            expected_capsule_digest: Some(imp_b.capsule_digest),
            expected_min_seq_start: Some(1),
        },
    )
    .unwrap();
}

#[test]
fn events_from_one_app_cannot_advance_or_contaminate_another_app() {
    let fx = MultiAppFixture::new();
    let enclave_dir = fx.root.join("enclave");
    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enclave-one",
        "enclave-one",
    )
    .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
    let rt = SimulatedWorkloadRuntime;

    let cap_a = fx.build_approved_capsule("a-v1", "app-alpha", "0.1.0", 1, &target_id);
    let cap_b = fx.build_approved_capsule("b-v1", "app-beta", "0.1.0", 1, &target_id);
    let imp_a = import_capsule(&cap_a, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let imp_b = import_capsule(&cap_b, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();

    deploy_capsule(
        &imp_a.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    deploy_capsule(
        &imp_b.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();

    let ledger_a = UsageLedger::open_scoped(&enclave_dir, "vendor-one", "app-alpha").unwrap();
    let ledger_b = UsageLedger::open_scoped(&enclave_dir, "vendor-one", "app-beta").unwrap();

    // Swapping app-alpha's ledger file into app-beta's ledger path must fail verification.
    let saved_b = fs::read(ledger_b.path()).unwrap();
    fs::copy(ledger_a.path(), ledger_b.path()).unwrap();
    let mismatch_err = ledger_b
        .read_and_verify()
        .expect_err("mismatched identity ledger file must be rejected");
    assert!(matches!(mismatch_err, NsepError::MeteringError(_)));

    // Restore app-beta's ledger and verify mismatched meta file is also rejected.
    fs::write(ledger_b.path(), saved_b).unwrap();
    let meta_b_path = ledger_b.path().with_extension("meta.json");
    let bad_meta = fs::read_to_string(&meta_b_path)
        .unwrap()
        .replace("app-beta", "app-alpha");
    fs::write(&meta_b_path, bad_meta).unwrap();
    assert!(matches!(
        UsageLedger::open_scoped(&enclave_dir, "vendor-one", "app-beta").unwrap_err(),
        NsepError::MeteringError(_)
    ));
}

#[test]
fn receipt_export_across_capsule_updates_exports_contiguous_groups_in_order() {
    let fx = MultiAppFixture::new();
    let enclave_dir = fx.root.join("enclave");
    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enclave-one",
        "enclave-one",
    )
    .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
    let rt = SimulatedWorkloadRuntime;

    let cap_v1 = fx.build_approved_capsule("app-v1", "my-ai-app", "0.1.0", 1, &target_id);
    let cap_v2 = fx.build_approved_capsule("app-v2", "my-ai-app", "0.2.0", 2, &target_id);

    let imp_v1 = import_capsule(&cap_v1, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();

    // Record 2 events on v1 (seq 1, 2), then update to v2 and record 1 event on v2 (seq 3),
    // all BEFORE exporting any receipt.
    let d1 = deploy_capsule(
        &imp_v1.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    let d2 = deploy_capsule(
        &imp_v1.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    let d3 = update_capsule(
        &cap_v2,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();

    assert_eq!(d1.usage_event.seq, 1);
    assert_eq!(d2.usage_event.seq, 2);
    assert_eq!(d3.usage_event.seq, 3);

    let ledger = UsageLedger::open_scoped(&enclave_dir, "vendor-one", "my-ai-app").unwrap();
    let rcpt1_path = fx.root.join("rcpt-v1.dsse.json");
    let rcpt2_path = fx.root.join("rcpt-v2.dsse.json");

    // First export covers contiguous v1 group [1..=2] only.
    let r1 = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "my-ai-app",
        &rcpt1_path,
    )
    .expect("first export must succeed");
    assert_eq!(r1.seq_start, 1);
    assert_eq!(r1.seq_end, 2);
    assert_eq!(r1.total_units, 20);
    assert_eq!(r1.capsule_digest, imp_v1.capsule_digest);
    assert_eq!(r1.ledger_tail_hash, d2.usage_event.event_hash);

    // Second export covers contiguous v2 group [3..=3].
    let r2 = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "my-ai-app",
        &rcpt2_path,
    )
    .expect("second export must succeed");
    assert_eq!(r2.seq_start, 3);
    assert_eq!(r2.seq_end, 3);
    assert_eq!(r2.total_units, 10);
    assert_eq!(r2.capsule_digest, d3.deployment.capsule_digest);
    assert_eq!(r2.ledger_tail_hash, d3.usage_event.event_hash);

    // Non-overlapping continuity check.
    assert_eq!(r2.seq_start, r1.seq_end + 1);

    // Both receipts verify independently with continuity floor enforced.
    verify_signed_receipt(
        &rcpt1_path,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_vendor_id: Some("vendor-one".to_string()),
            expected_capsule_digest: Some(imp_v1.capsule_digest),
            expected_min_seq_start: Some(1),
        },
    )
    .unwrap();
    verify_signed_receipt(
        &rcpt2_path,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_vendor_id: Some("vendor-one".to_string()),
            expected_capsule_digest: Some(d3.deployment.capsule_digest),
            expected_min_seq_start: Some(r1.seq_end + 1),
        },
    )
    .unwrap();

    // Third export has no remaining unexported events and fails.
    let err = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "my-ai-app",
        &fx.root.join("rcpt-none.dsse.json"),
    )
    .expect_err("third export must fail");
    assert!(matches!(err, NsepError::AntiRollbackViolation(_)));
}

struct FixedUnitsRuntime(u64);

impl WorkloadRuntime for FixedUnitsRuntime {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            runtime_id: "fixed-units-test-rt".to_string(),
            expected_enclave_id: None,
            simulation: RuntimeSimulationKind::Simulated,
            attestation: RuntimeAttestationCapability::SimulatedOnly,
            network_isolation: NetworkIsolationCapability::None,
            memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
        }
    }

    fn is_simulated(&self) -> bool {
        true
    }

    fn deploy_and_run(
        &self,
        _spec: &DeploymentSpec,
    ) -> nsep_core::error::Result<DeploymentExecutionResult> {
        Ok(DeploymentExecutionResult {
            entrypoint: None,
            exit_code: 0,
            simulated: true,
            stdout: String::new(),
            synthetic_usage_units: self.0,
            notice: "test".to_string(),
        })
    }
}

#[test]
fn tampered_ledger_and_inconsistent_anti_rollback_are_rejected() {
    let fx = MultiAppFixture::new();
    let enclave_dir = fx.root.join("enclave");
    let id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enclave-one",
        "enclave-one",
    )
    .unwrap();
    let pub_id = id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&pub_id).unwrap();
    let cap_a = fx.build_approved_capsule("tamper-a", "app-alpha", "1.0.0", 1, &pub_id);
    let imp_a = import_capsule(&cap_a, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let rt = FixedUnitsRuntime(10);
    let dep = deploy_capsule(
        &imp_a.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    let ledger = UsageLedger::open_scoped(&enclave_dir, "vendor-one", "app-alpha").unwrap();
    let ev1 = dep.usage_event;

    // Tamper units in the ledger file -> hash check rejects.
    let raw = fs::read_to_string(ledger.path()).unwrap();
    let tampered = raw.replace("\"units\":10", "\"units\":1");
    fs::write(ledger.path(), tampered).unwrap();
    assert!(matches!(
        ledger.read_and_verify().unwrap_err(),
        NsepError::MeteringError(_)
    ));

    // Restore valid ledger, then desynchronize AntiRollbackStore tail hash -> export rejects.
    fs::write(ledger.path(), raw).unwrap();
    let scope_id = metering_scope_id("vendor-one", "app-alpha").unwrap();
    let bad_state = AntiRollbackState {
        last_sequence: 2,
        last_exported_sequence: 0,
        min_release_sequence: 0,
        tail_hash: ev1.event_hash,
        simulated: true,
    };
    anti_rb.advance_state(&scope_id, 1, bad_state).unwrap();
    let err = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-alpha",
        &fx.root.join("bad-rcpt.dsse.json"),
    )
    .expect_err("inconsistent anti-rollback state must be rejected");
    assert!(matches!(err, NsepError::AntiRollbackViolation(_)));
}

#[test]
fn legacy_global_ledger_migration_and_incompatible_rejection() {
    let fx = MultiAppFixture::new();

    // Case 1: Verified single-app legacy global ledger migrates cleanly and preserves records.
    let enclave_ok = fx.root.join("enclave-legacy-ok");
    let legacy_file = enclave_ok.join("metering").join("usage-ledger.jsonl");
    fs::create_dir_all(legacy_file.parent().unwrap()).unwrap();
    let anti_rb_ok = FileAntiRollbackStore::new(enclave_ok.join("anti_rollback")).unwrap();
    let digest = format!("sha256:{}", "b".repeat(64));
    let mut ev1 = UsageEvent {
        seq: 1,
        capsule_digest: digest.clone(),
        application_id: "legacy-app".to_string(),
        vendor_id: "vendor-one".to_string(),
        unit_kind: "synthetic_demo_runs".to_string(),
        units: 15,
        prev_event_hash: "genesis".to_string(),
        event_hash: String::new(),
        simulated_metering: true,
    };
    ev1.event_hash = ev1.compute_hash();
    fs::write(
        &legacy_file,
        format!("{}\n", serde_json::to_string(&ev1).unwrap()),
    )
    .unwrap();
    anti_rb_ok
        .advance_state(
            "metering__vendor-one__legacy-app",
            0,
            AntiRollbackState {
                last_sequence: 1,
                last_exported_sequence: 0,
                min_release_sequence: 1,
                tail_hash: ev1.event_hash.clone(),
                simulated: true,
            },
        )
        .unwrap();

    // Opening scoped directly before migration refuses rather than silently ignoring legacy records.
    assert!(matches!(
        UsageLedger::open_scoped(&enclave_ok, "vendor-one", "legacy-app").unwrap_err(),
        NsepError::MeteringError(_)
    ));

    // Verified migration moves state non-destructively and archives legacy file.
    migrate_legacy_metering_if_present(&enclave_ok, &anti_rb_ok).unwrap();
    assert!(!legacy_file.exists());
    assert!(enclave_ok
        .join("metering")
        .join("usage-ledger.jsonl.migrated")
        .exists());

    let migrated_ledger =
        UsageLedger::open_scoped(&enclave_ok, "vendor-one", "legacy-app").unwrap();
    let events = migrated_ledger.read_and_verify().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].units, 15);

    let rcpt_path = fx.root.join("legacy-rcpt.dsse.json");
    let rcpt = export_signed_receipt(
        &migrated_ledger,
        &anti_rb_ok,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "legacy-app",
        &rcpt_path,
    )
    .unwrap();
    assert_eq!(rcpt.total_units, 15);

    // Case 2: Mixed-app or corrupted legacy global ledger is rejected non-destructively.
    let enclave_bad = fx.root.join("enclave-legacy-bad");
    let bad_legacy_file = enclave_bad.join("metering").join("usage-ledger.jsonl");
    fs::create_dir_all(bad_legacy_file.parent().unwrap()).unwrap();
    let anti_rb_bad = FileAntiRollbackStore::new(enclave_bad.join("anti_rollback")).unwrap();
    let mut ev2 = UsageEvent {
        seq: 2,
        capsule_digest: digest,
        application_id: "other-app".to_string(),
        vendor_id: "vendor-one".to_string(),
        unit_kind: "synthetic_demo_runs".to_string(),
        units: 10,
        prev_event_hash: ev1.event_hash.clone(),
        event_hash: String::new(),
        simulated_metering: true,
    };
    ev2.event_hash = ev2.compute_hash();
    let mixed_content = format!(
        "{}\n{}\n",
        serde_json::to_string(&ev1).unwrap(),
        serde_json::to_string(&ev2).unwrap()
    );
    fs::write(&bad_legacy_file, &mixed_content).unwrap();

    let err = migrate_legacy_metering_if_present(&enclave_bad, &anti_rb_bad)
        .expect_err("mixed legacy ledger must be rejected");
    assert!(matches!(err, NsepError::MeteringError(_)));
    // Verify original data was not deleted or altered.
    assert_eq!(fs::read_to_string(&bad_legacy_file).unwrap(), mixed_content);
    let _ = Path::new("");
}
