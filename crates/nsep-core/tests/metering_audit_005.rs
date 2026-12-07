//! Integration tests verifying crash-consistent metering, FileAntiRollbackStore atomic
//! transitions, idempotent receipt export outbox recovery, symlink safety, and fail-closed
//! corruption handling for AUDIT-005.

use std::fs;
use std::path::{Path, PathBuf};

use nsep_core::capsule::{approve_capsule, pack_capsule, PackRequest};
use nsep_core::cbor::sha256_prefixed;
use nsep_core::control_plane::{
    deploy_capsule, import_capsule, list_imported_capsules, update_capsule,
};
use nsep_core::error::NsepError;
use nsep_core::manifest::ExecutionRequirements;
use nsep_core::metering::{
    export_signed_receipt, metering_scope_id, recover_scoped_metering, verify_signed_receipt,
    ReceiptVerifyOptions, UsageEvent, UsageLedger,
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

struct Audit005Fixture {
    _tmp: TempDir,
    root: PathBuf,
    vendor_key: LocalSoftwareKeyProvider,
    ent_approval_key: LocalSoftwareKeyProvider,
    ent_metering_key: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl Audit005Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vendor-one-key",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-one",
        )
        .unwrap();
        let ent_approval_key = LocalSoftwareKeyProvider::generate(
            "ent-approval-key",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "enterprise-one",
        )
        .unwrap();
        let ent_metering_key = LocalSoftwareKeyProvider::generate(
            "ent-metering-key",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "enclave-one",
        )
        .unwrap();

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
    ) -> PathBuf {
        let src_dir = self.root.join(format!("src-{name}"));
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("run.sh"),
            format!("#!/bin/sh\necho \"{app_id}-{version}\"\n"),
        )
        .unwrap();

        let cap_dir = self.root.join(format!("cap-{name}"));
        pack_capsule(
            &PackRequest {
                source_dir: src_dir,
                output_dir: cap_dir.clone(),
                vendor_id: "vendor-one".to_string(),
                application_id: app_id.to_string(),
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
            &cap_dir,
            &self.trust_store,
            &self.ent_approval_key,
            target_id,
            "ok",
        )
        .unwrap();
        cap_dir
    }
}

fn build_event(
    seq: u64,
    prev_hash: &str,
    digest: &str,
    vendor_id: &str,
    app_id: &str,
    units: u64,
) -> UsageEvent {
    let mut ev = UsageEvent {
        seq,
        capsule_digest: digest.to_string(),
        application_id: app_id.to_string(),
        vendor_id: vendor_id.to_string(),
        unit_kind: "synthetic_demo_runs".to_string(),
        units,
        prev_event_hash: prev_hash.to_string(),
        event_hash: String::new(),
        simulated_metering: true,
    };
    ev.event_hash = ev.compute_hash();
    ev
}

struct NoForkUnitsRt(u64);

impl WorkloadRuntime for NoForkUnitsRt {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            runtime_id: "audit-005-nofork-rt".to_string(),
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
            notice: "audit-005 test".to_string(),
        })
    }
}

fn ensure_enclave_and_capsule_digest(
    fx: &Audit005Fixture,
    enclave: &Path,
    anti_rb: &FileAntiRollbackStore,
    tag: &str,
    app_id: &str,
) -> String {
    let id = if enclave.join("identity").exists() {
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(enclave).unwrap()
    } else {
        LocalSoftwareEnclaveIdentityProvider::initialize(enclave, "enterprise-one", "enclave-one")
            .unwrap()
    };
    let pub_id = id.instance_identity().unwrap();
    if let Some(existing) = list_imported_capsules(enclave)
        .unwrap()
        .into_iter()
        .find(|r| r.vendor_id == "vendor-one" && r.application_id == app_id)
    {
        return existing.capsule_digest;
    }
    let cap = fx.build_approved_capsule(tag, app_id, "1.0.0", 1, &pub_id);
    import_capsule(&cap, enclave, &fx.trust_store, anti_rb)
        .unwrap()
        .capsule_digest
}

fn record_via_deploy(
    fx: &Audit005Fixture,
    enclave: &Path,
    anti_rb: &FileAntiRollbackStore,
    tag: &str,
    app_id: &str,
    units: u64,
) -> (UsageEvent, String) {
    let digest = ensure_enclave_and_capsule_digest(fx, enclave, anti_rb, tag, app_id);
    let id = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(enclave).unwrap();
    let pub_id = id.instance_identity().unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&pub_id).unwrap();
    let rt = NoForkUnitsRt(units);
    let summary =
        deploy_capsule(&digest, enclave, &fx.trust_store, &id, &att, anti_rb, &rt).unwrap();
    (summary.usage_event, digest)
}

#[test]
fn ledger_one_event_ahead_of_state_recovers_monotonically_including_uninitialized_state() {
    let fx = Audit005Fixture::new();
    let enclave_a = fx.root.join("enclave-a");
    let anti_rb_a = FileAntiRollbackStore::new(enclave_a.join("anti_rollback")).unwrap();
    let scope_a = metering_scope_id("vendor-one", "app-a").unwrap();
    let digest = ensure_enclave_and_capsule_digest(&fx, &enclave_a, &anti_rb_a, "rec1-a", "app-a");

    // Case 1: Ledger already committed ev1 (seq=1), state file was not yet created (seq=0).
    let ledger_a = UsageLedger::open_scoped(&enclave_a, "vendor-one", "app-a").unwrap();
    let ev1 = build_event(1, "genesis", &digest, "vendor-one", "app-a", 10);
    fs::write(
        ledger_a.path(),
        format!("{}\n", serde_json::to_string(&ev1).unwrap()),
    )
    .unwrap();

    let rep = recover_scoped_metering(&enclave_a, &anti_rb_a, "vendor-one", "app-a").unwrap();
    assert!(rep.rolled_forward_usage_state);
    assert_eq!(rep.committed_sequence, 1);
    assert_eq!(rep.exported_sequence, 0);
    assert_eq!(
        anti_rb_a
            .load_state(&scope_a)
            .unwrap()
            .unwrap()
            .last_sequence,
        1
    );

    let (ev2, _) = record_via_deploy(&fx, &enclave_a, &anti_rb_a, "rec1-a", "app-a", 12);
    assert_eq!(ev2.seq, 2);

    // Case 2: Ledger is at seq=3 while state is at seq=2 (preserving last_exported_sequence=1).
    let rcpt1_path = fx.root.join("rcpt1.dsse.json");
    let _r1 = export_signed_receipt(
        &ledger_a,
        &anti_rb_a,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-a",
        &rcpt1_path,
    )
    .unwrap();
    assert_eq!(
        anti_rb_a
            .load_state(&scope_a)
            .unwrap()
            .unwrap()
            .last_exported_sequence,
        2
    );

    let ev3 = build_event(3, &ev2.event_hash, &digest, "vendor-one", "app-a", 7);
    let mut raw = fs::read_to_string(ledger_a.path()).unwrap();
    raw.push_str(&format!("{}\n", serde_json::to_string(&ev3).unwrap()));
    fs::write(ledger_a.path(), raw).unwrap();

    let rep3 = recover_scoped_metering(&enclave_a, &anti_rb_a, "vendor-one", "app-a").unwrap();
    assert!(rep3.rolled_forward_usage_state);
    assert_eq!(rep3.committed_sequence, 3);
    assert_eq!(rep3.exported_sequence, 2);
    let st3 = anti_rb_a.load_state(&scope_a).unwrap().unwrap();
    assert_eq!(st3.last_sequence, 3);
    assert_eq!(st3.last_exported_sequence, 2);
    assert_eq!(st3.tail_hash, ev3.event_hash);

    let r2 = export_signed_receipt(
        &ledger_a,
        &anti_rb_a,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-a",
        &fx.root.join("rcpt2.dsse.json"),
    )
    .unwrap();
    assert_eq!(r2.seq_start, 3);
    assert_eq!(r2.seq_end, 3);
    assert_eq!(r2.total_units, 7);
}

#[test]
fn ledger_two_or_more_events_ahead_fails_closed() {
    let fx = Audit005Fixture::new();
    let enclave = fx.root.join("enclave-2ahead");
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let digest = format!("sha256:{}", "b".repeat(64));

    let ledger = UsageLedger::open_scoped(&enclave, "vendor-one", "app-a").unwrap();
    let ev1 = build_event(1, "genesis", &digest, "vendor-one", "app-a", 10);
    let ev2 = build_event(2, &ev1.event_hash, &digest, "vendor-one", "app-a", 10);
    let content = format!(
        "{}\n{}\n",
        serde_json::to_string(&ev1).unwrap(),
        serde_json::to_string(&ev2).unwrap()
    );
    fs::write(ledger.path(), &content).unwrap();

    // State missing -> 2 events ahead -> fail closed without destroying ledger.
    let err = recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a")
        .expect_err("2 events ahead of missing state must fail closed");
    assert!(matches!(err, NsepError::AntiRollbackViolation(_)));
    assert_eq!(fs::read_to_string(ledger.path()).unwrap(), content);

    // State at seq=2, ledger at seq=4 -> 2 events ahead -> fail closed.
    let ev3 = build_event(3, &ev2.event_hash, &digest, "vendor-one", "app-a", 5);
    let ev4 = build_event(4, &ev3.event_hash, &digest, "vendor-one", "app-a", 5);
    let scope = metering_scope_id("vendor-one", "app-a").unwrap();
    anti_rb
        .advance_state(
            &scope,
            0,
            AntiRollbackState {
                last_sequence: 2,
                last_exported_sequence: 0,
                min_release_sequence: 0,
                tail_hash: ev2.event_hash.clone(),
                simulated: true,
            },
        )
        .unwrap();
    let content4 = format!(
        "{content}{}\n{}\n",
        serde_json::to_string(&ev3).unwrap(),
        serde_json::to_string(&ev4).unwrap()
    );
    fs::write(ledger.path(), &content4).unwrap();

    let err4 = recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a")
        .expect_err("2 events ahead of stored seq 2 must fail closed");
    assert!(matches!(err4, NsepError::AntiRollbackViolation(_)));
    assert_eq!(
        anti_rb.load_state(&scope).unwrap().unwrap().last_sequence,
        2
    );
}

#[test]
fn state_ahead_of_ledger_or_corrupt_state_file_fails_closed() {
    let fx = Audit005Fixture::new();
    let enclave = fx.root.join("enclave-state-ahead");
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let scope = metering_scope_id("vendor-one", "app-a").unwrap();

    let (ev1, _) = record_via_deploy(&fx, &enclave, &anti_rb, "state-ahead", "app-a", 10);

    // Advance state monotonically to seq=2 externally while ledger still only has seq=1.
    anti_rb
        .advance_state(
            &scope,
            1,
            AntiRollbackState {
                last_sequence: 2,
                last_exported_sequence: 0,
                min_release_sequence: 0,
                tail_hash: ev1.event_hash.clone(),
                simulated: true,
            },
        )
        .unwrap();

    let err = recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a")
        .expect_err("state ahead of ledger must fail closed");
    assert!(matches!(err, NsepError::AntiRollbackViolation(_)));

    // Corrupt state file (last_exported_sequence > last_sequence) rejected on load_state & recover.
    let state_path = enclave
        .join("anti_rollback")
        .join(format!("{scope}.state.json"));
    fs::write(
        &state_path,
        serde_json::to_vec(&AntiRollbackState {
            last_sequence: 1,
            last_exported_sequence: 5,
            min_release_sequence: 0,
            tail_hash: ev1.event_hash.clone(),
            simulated: true,
        })
        .unwrap(),
    )
    .unwrap();
    assert!(matches!(
        anti_rb.load_state(&scope).unwrap_err(),
        NsepError::AntiRollbackViolation(_)
    ));

    // Malformed JSON in state file rejected.
    fs::write(&state_path, b"{not valid json").unwrap();
    assert!(matches!(
        anti_rb.load_state(&scope).unwrap_err(),
        NsepError::Json(_)
    ));

    #[cfg(unix)]
    {
        let decoy = fx.root.join("decoy-state.json");
        fs::write(&decoy, b"{}").unwrap();
        fs::remove_file(&state_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &state_path).unwrap();
        assert!(matches!(
            anti_rb.load_state(&scope).unwrap_err(),
            NsepError::UnsafePath(_)
        ));
    }
}

#[test]
fn incomplete_trailing_line_without_matching_pending_record_fails_closed() {
    let fx = Audit005Fixture::new();
    let enclave = fx.root.join("enclave-partial-fail");
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let scope = metering_scope_id("vendor-one", "app-a").unwrap();

    let (_, digest) = record_via_deploy(&fx, &enclave, &anti_rb, "partial-fail", "app-a", 10);
    let ledger = UsageLedger::open_scoped(&enclave, "vendor-one", "app-a").unwrap();

    // Append incomplete partial trailing bytes WITHOUT pending_record.json.
    let mut raw = fs::read(ledger.path()).unwrap();
    raw.extend_from_slice(br#"{"seq":2,"capsule_digest":"sha256:part"#);
    fs::write(ledger.path(), &raw).unwrap();

    let read_err = ledger
        .read_and_verify()
        .expect_err("unterminated line must fail read_and_verify");
    assert!(matches!(read_err, NsepError::MeteringError(_)));

    let rec_err = recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a")
        .expect_err("recovery must fail closed without pending_record.json");
    assert!(matches!(rec_err, NsepError::MeteringError(_)));
    // Must not truncate uncommitted/unknown bytes destructively!
    assert_eq!(fs::read(ledger.path()).unwrap(), raw);

    // Also reject when pending_record.json exists but trailing bytes do NOT match it.
    let ev2 = build_event(
        2,
        &anti_rb.load_state(&scope).unwrap().unwrap().tail_hash,
        &digest,
        "vendor-one",
        "app-a",
        99,
    );
    let pending_json = serde_json::json!({
        "format_version": "nsep-pending-usage-record/v1",
        "scope_id": scope,
        "prev_seq": 1,
        "prev_hash": anti_rb.load_state(&scope).unwrap().unwrap().tail_hash,
        "event": ev2,
        "next_state": {
            "last_sequence": 2,
            "last_exported_sequence": 0,
            "min_release_sequence": 0,
            "tail_hash": ev2.event_hash,
            "simulated": true
        }
    });
    let pending_path = ledger.path().with_file_name(format!(
        "{}.pending_record.json",
        metering_scope_id("vendor-one", "app-a").unwrap()
    ));
    fs::write(&pending_path, serde_json::to_vec(&pending_json).unwrap()).unwrap();

    let mismatch_err = recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a")
        .expect_err("non-matching trailing prefix must fail closed");
    assert!(matches!(mismatch_err, NsepError::MeteringError(_)));
    assert_eq!(fs::read(ledger.path()).unwrap(), raw);
}

#[test]
fn corrupted_event_hash_and_corrupted_journals_fail_closed() {
    let fx = Audit005Fixture::new();
    let enclave = fx.root.join("enclave-corrupt");
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let scope = metering_scope_id("vendor-one", "app-a").unwrap();

    let _ = record_via_deploy(&fx, &enclave, &anti_rb, "corrupt-j", "app-a", 10);
    let ledger = UsageLedger::open_scoped(&enclave, "vendor-one", "app-a").unwrap();

    // Corrupt pending_record.json -> fail closed, file preserved.
    let pending_rec_path = enclave
        .join("metering")
        .join("ledgers")
        .join(format!("{scope}.pending_record.json"));
    fs::write(&pending_rec_path, b"{corrupt pending record").unwrap();
    assert!(matches!(
        recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a").unwrap_err(),
        NsepError::MeteringError(_)
    ));
    assert!(pending_rec_path.exists());
    fs::remove_file(&pending_rec_path).unwrap();

    // Corrupt pending_export.json -> fail closed, file preserved.
    let pending_exp_path = enclave
        .join("metering")
        .join("ledgers")
        .join(format!("{scope}.pending_export.json"));
    fs::write(&pending_exp_path, b"{corrupt pending export").unwrap();
    assert!(matches!(
        recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a").unwrap_err(),
        NsepError::MeteringError(_)
    ));
    assert!(pending_exp_path.exists());
    fs::remove_file(&pending_exp_path).unwrap();

    // Tamper event hash inside committed ledger -> fail closed.
    let saved = fs::read_to_string(ledger.path()).unwrap();
    let tampered = saved.replace("\"units\":10", "\"units\":999");
    fs::write(ledger.path(), &tampered).unwrap();
    assert!(matches!(
        recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a").unwrap_err(),
        NsepError::MeteringError(_)
    ));
    assert_eq!(fs::read_to_string(ledger.path()).unwrap(), tampered);
}

#[test]
fn leftover_tmp_files_do_not_corrupt_or_block_recovery_or_exports() {
    let fx = Audit005Fixture::new();
    let enclave = fx.root.join("enclave-leftover-tmp");
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let scope = metering_scope_id("vendor-one", "app-a").unwrap();

    let _ = record_via_deploy(&fx, &enclave, &anti_rb, "leftover-tmp", "app-a", 10);
    let ledger = UsageLedger::open_scoped(&enclave, "vendor-one", "app-a").unwrap();

    // Drop arbitrary `.state-tmp-*` and `.tmp-*` junk files as from interrupted renames.
    fs::write(
        enclave.join("anti_rollback").join(".state-tmp-stale1"),
        b"truncated{",
    )
    .unwrap();
    fs::write(
        enclave.join("metering").join("ledgers").join(".tmp-stale2"),
        b"partial",
    )
    .unwrap();
    let outbox_scope_dir = enclave.join("metering").join("outbox").join(&scope);
    fs::create_dir_all(&outbox_scope_dir).unwrap();
    fs::write(outbox_scope_dir.join(".tmp-stale3"), b"partial").unwrap();

    // Recovery, recording, and export must all succeed unaffected.
    let rep = recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a").unwrap();
    assert_eq!(rep.committed_sequence, 1);

    let (ev2, _) = record_via_deploy(&fx, &enclave, &anti_rb, "leftover-tmp", "app-a", 5);
    assert_eq!(ev2.seq, 2);

    let rcpt = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-a",
        &fx.root.join("out-tmp-test.dsse.json"),
    )
    .unwrap();
    assert_eq!(rcpt.total_units, 15);
}

#[test]
fn pending_export_outbox_failure_modes_and_symlink_and_clobber_protections() {
    let fx = Audit005Fixture::new();
    let enclave = fx.root.join("enclave-export-edge");
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let scope = metering_scope_id("vendor-one", "app-a").unwrap();

    let (ev1, _) = record_via_deploy(&fx, &enclave, &anti_rb, "export-edge", "app-a", 20);
    let ledger = UsageLedger::open_scoped(&enclave, "vendor-one", "app-a").unwrap();

    // 1. Fresh export refuses pre-existing regular file WITHOUT creating outbox or advancing checkpoint.
    let existing_out = fx.root.join("already-here.dsse.json");
    fs::write(&existing_out, b"precious user file").unwrap();
    let err = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-a",
        &existing_out,
    )
    .expect_err("must not overwrite pre-existing output file");
    assert!(matches!(err, NsepError::MeteringError(_)));
    assert_eq!(fs::read(&existing_out).unwrap(), b"precious user file");
    assert_eq!(
        anti_rb
            .load_state(&scope)
            .unwrap()
            .unwrap()
            .last_exported_sequence,
        0
    );

    // 2. Fresh export refuses symlink output path without creating outbox or overwriting symlink target.
    #[cfg(unix)]
    {
        let victim = fx.root.join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        let link = fx.root.join("link-out.dsse.json");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let sym_err = export_signed_receipt(
            &ledger,
            &anti_rb,
            &fx.ent_metering_key,
            "enclave-one",
            "vendor-one",
            "app-a",
            &link,
        )
        .expect_err("symlink output path must fail closed");
        assert!(matches!(sym_err, NsepError::UnsafePath(_)));
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    }

    // 3. Export cleanly once to obtain valid signed outbox + verify missing/tampered outbox handling.
    let valid_out = fx.root.join("valid-out.dsse.json");
    let rcpt = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-a",
        &valid_out,
    )
    .unwrap();
    assert_eq!(rcpt.seq_end, 1);

    // Verify recovery handles a tampered/missing outbox referenced by pending_export_tx safely.
    let (ev2, digest) = record_via_deploy(&fx, &enclave, &anti_rb, "export-edge", "app-a", 5);
    assert_eq!(ev2.seq, 2);

    let pending_exp_path = enclave
        .join("metering")
        .join("ledgers")
        .join(format!("{scope}.pending_export.json"));
    let fake_tx = serde_json::json!({
        "format_version": "nsep-pending-export-tx/v1",
        "scope_id": scope,
        "vendor_id": "vendor-one",
        "application_id": "app-a",
        "enclave_id": "enclave-one",
        "receipt_id": "rcpt-fake-2-2",
        "seq_start": 2,
        "seq_end": 2,
        "capsule_digest": digest,
        "unit_kind": "synthetic_demo_runs",
        "total_units": 5,
        "ledger_tail_hash": ev2.event_hash,
        "expected_prev_exported_seq": 1,
        "outbox_receipt_sha256": format!("sha256:{}", "0".repeat(64)),
        "stage": "PersistedInOutbox"
    });
    fs::write(&pending_exp_path, serde_json::to_vec(&fake_tx).unwrap()).unwrap();
    // Missing outbox -> fail closed.
    assert!(matches!(
        recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a").unwrap_err(),
        NsepError::MeteringError(_)
    ));

    // Plant outbox with wrong SHA-256 -> fail closed (IntegrityFailure).
    let outbox_2 = enclave
        .join("metering")
        .join("outbox")
        .join(&scope)
        .join("rcpt-2-2.dsse.json");
    fs::write(&outbox_2, fs::read(&valid_out).unwrap()).unwrap();
    assert!(matches!(
        recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a").unwrap_err(),
        NsepError::IntegrityFailure(_)
    ));

    // Plant valid signed outbox for seq 2..=2, write CheckpointAdvanced tx while state.last_exported_sequence is still 1 -> fail closed with AntiRollbackViolation!
    let rcpt_2_2 = nsep_core::metering::UsageReceipt {
        protocol_version: nsep_core::NSEP_PROTOCOL_VERSION.to_string(),
        receipt_id: "rcpt-fake-2-2".to_string(),
        vendor_id: "vendor-one".to_string(),
        application_id: "app-a".to_string(),
        capsule_digest: digest.clone(),
        enclave_id: "enclave-one".to_string(),
        seq_start: 2,
        seq_end: 2,
        total_units: 5,
        unit_kind: "synthetic_demo_runs".to_string(),
        ledger_tail_hash: ev2.event_hash,
        simulated_metering: true,
    };
    let (_cbor, env_2_2) = nsep_core::signing::sign_cbor_dsse(
        nsep_core::signing::USAGE_RECEIPT_PAYLOAD_TYPE,
        &rcpt_2_2,
        &fx.ent_metering_key,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseMetering,
    )
    .unwrap();
    let outbox_bytes_2_2 = serde_json::to_vec_pretty(&env_2_2).unwrap();
    let good_sha = sha256_prefixed(&outbox_bytes_2_2);
    fs::write(&outbox_2, &outbox_bytes_2_2).unwrap();

    let mut bad_stage_tx = fake_tx;
    bad_stage_tx["outbox_receipt_sha256"] = serde_json::Value::String(good_sha);
    bad_stage_tx["stage"] = serde_json::Value::String("CheckpointAdvanced".to_string());
    fs::write(
        &pending_exp_path,
        serde_json::to_vec(&bad_stage_tx).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-a").unwrap_err(),
        NsepError::AntiRollbackViolation(_)
    ));

    let _ = ev1;
}

#[test]
fn multi_app_isolation_recovery_idempotency_and_contiguous_update_export_preserved() {
    let fx = Audit005Fixture::new();
    let enclave = fx.root.join("enclave-multi");
    let enclave_id =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "enterprise-one", "enclave-one")
            .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&target_id).unwrap();
    let rt = SimulatedWorkloadRuntime;

    let cap_a1 = fx.build_approved_capsule("a1", "app-alpha", "0.1.0", 1, &target_id);
    let cap_a2 = fx.build_approved_capsule("a2", "app-alpha", "0.2.0", 2, &target_id);
    let cap_b1 = fx.build_approved_capsule("b1", "app-beta", "0.1.0", 1, &target_id);

    let imp_a1 = import_capsule(&cap_a1, &enclave, &fx.trust_store, &anti_rb).unwrap();
    let imp_b1 = import_capsule(&cap_b1, &enclave, &fx.trust_store, &anti_rb).unwrap();

    deploy_capsule(
        &imp_a1.capsule_digest,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    deploy_capsule(
        &imp_b1.capsule_digest,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();

    // Corrupt app-alpha's pending_record.json to simulate a crash on app-alpha ONLY.
    let scope_a = metering_scope_id("vendor-one", "app-alpha").unwrap();
    let pending_a = enclave
        .join("metering")
        .join("ledgers")
        .join(format!("{scope_a}.pending_record.json"));
    fs::write(&pending_a, b"{broken alpha journal").unwrap();

    // App B continues deploying and exporting receipts completely isolated from App A.
    let ledger_b = UsageLedger::open_scoped(&enclave, "vendor-one", "app-beta").unwrap();
    let rcpt_b = export_signed_receipt(
        &ledger_b,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-beta",
        &fx.root.join("rcpt-b.dsse.json"),
    )
    .unwrap();
    assert_eq!(rcpt_b.application_id, "app-beta");
    assert_eq!(rcpt_b.seq_end, 1);

    // Clear broken manual journal on App A, record one more event on v1 + update to v2.
    fs::remove_file(&pending_a).unwrap();
    for i in 0..3 {
        let rep = recover_scoped_metering(&enclave, &anti_rb, "vendor-one", "app-alpha").unwrap();
        assert_eq!(rep.committed_sequence, 1, "idempotency check iteration {i}");
        assert!(!rep.truncated_partial_write);
        assert!(!rep.rolled_forward_usage_state);
    }

    deploy_capsule(
        &imp_a1.capsule_digest,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();
    update_capsule(
        &cap_a2,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .unwrap();

    let ledger_a = UsageLedger::open_scoped(&enclave, "vendor-one", "app-alpha").unwrap();
    let out_a1 = fx.root.join("rcpt-a-v1.dsse.json");
    let out_a2 = fx.root.join("rcpt-a-v2.dsse.json");

    let r_a1 = export_signed_receipt(
        &ledger_a,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-alpha",
        &out_a1,
    )
    .unwrap();
    assert_eq!(r_a1.seq_start, 1);
    assert_eq!(r_a1.seq_end, 2);
    assert_eq!(r_a1.total_units, 20);

    let r_a2 = export_signed_receipt(
        &ledger_a,
        &anti_rb,
        &fx.ent_metering_key,
        "enclave-one",
        "vendor-one",
        "app-alpha",
        &out_a2,
    )
    .unwrap();
    assert_eq!(r_a2.seq_start, 3);
    assert_eq!(r_a2.seq_end, 3);
    assert_eq!(r_a2.total_units, 10);

    let _ = Path::new("");
    verify_signed_receipt(
        &out_a2,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_vendor_id: Some("vendor-one".to_string()),
            expected_capsule_digest: None,
            expected_min_seq_start: Some(r_a1.seq_end + 1),
        },
    )
    .unwrap();
}
