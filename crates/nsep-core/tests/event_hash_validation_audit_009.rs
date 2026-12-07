//! Adversarial security regression tests for AUDIT-009: unambiguous canonical CBOR
//! event hash construction, strict centralized validation across ledger/recovery/receipt
//! boundaries, explicit hash versioning, and legacy compatibility.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use dsse::Envelope;
use nsep_core::capsule::{approve_capsule, pack_capsule, PackRequest};
use nsep_core::cbor::sha256_prefixed;
use nsep_core::control_plane::{deploy_capsule, import_capsule, list_imported_capsules};
use nsep_core::error::NsepError;
use nsep_core::manifest::ExecutionRequirements;
use nsep_core::metering::{
    export_signed_receipt, metering_scope_id, migrate_legacy_metering_if_present,
    recover_scoped_metering, validate_metering_unit_kind, validate_sha256_prefixed,
    verify_signed_receipt, EventHashVersion, ReceiptVerifyOptions, UsageEvent, UsageLedger,
    UsageReceipt, USAGE_EVENT_HASH_DOMAIN, USAGE_EVENT_HASH_VERSION_V2,
};
use nsep_core::providers::{
    AntiRollbackState, AntiRollbackStore, DeploymentExecutionResult, DeploymentSpec,
    EnclaveIdentityProvider, FileAntiRollbackStore, LocalSoftwareEnclaveIdentityProvider,
    LocalSoftwareKeyProvider, MemoryEnforcementCapability, NetworkIsolationCapability,
    RuntimeAttestationCapability, RuntimeCapabilities, RuntimeSimulationKind,
    SimulatedAttestationProvider, WorkloadRuntime,
};
use nsep_core::signing::{sign_cbor_dsse, USAGE_RECEIPT_PAYLOAD_TYPE};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::NSEP_PROTOCOL_VERSION;
use tempfile::TempDir;

struct MeteringFixture {
    _tmp: TempDir,
    root: PathBuf,
    enclave: PathBuf,
    anti_rb: FileAntiRollbackStore,
    metering_key: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
    digest: String,
}

impl MeteringFixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let enclave = root.join("enclave");
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let metering_key = LocalSoftwareKeyProvider::generate(
            "ent-meter-009",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "enclave-009",
        )
        .unwrap();
        let mut trust_store = TrustStore::new();
        trust_store.add_key(metering_key.trusted_record()).unwrap();
        let digest = sha256_prefixed(b"audit-009-capsule-manifest");
        Self {
            _tmp: tmp,
            root,
            enclave,
            anti_rb,
            metering_key,
            trust_store,
            digest,
        }
    }

    fn ledger(&self, vendor: &str, app: &str) -> UsageLedger {
        UsageLedger::open_scoped(&self.enclave, vendor, app).unwrap()
    }
}

fn legacy_v1_unversioned_json(ev: &UsageEvent) -> String {
    let legacy_hash = ev
        .try_compute_legacy_v1_hash()
        .expect("legacy helper expects valid fields");
    serde_json::to_string(&serde_json::json!({
        "seq": ev.seq,
        "capsule_digest": ev.capsule_digest,
        "application_id": ev.application_id,
        "vendor_id": ev.vendor_id,
        "unit_kind": ev.unit_kind,
        "units": ev.units,
        "prev_event_hash": ev.prev_event_hash,
        "event_hash": legacy_hash,
        "simulated_metering": ev.simulated_metering,
    }))
    .unwrap()
}

#[test]
fn rejects_delimiters_control_chars_unicode_and_non_canonical_fields_everywhere() {
    let fx = MeteringFixture::new();
    let base = UsageEvent {
        seq: 1,
        capsule_digest: fx.digest.clone(),
        application_id: "app-009".to_string(),
        vendor_id: "vendor-009".to_string(),
        unit_kind: "synthetic_demo_runs".to_string(),
        units: 5,
        prev_event_hash: "genesis".to_string(),
        event_hash: String::new(),
        simulated_metering: true,
    };

    // B & C & D & E & F & G & H & I across every string & numeric field on UsageEvent.
    let bad_vectors: Vec<(&str, UsageEvent)> = vec![
        // Delimiters in string fields
        (
            "pipe_in_digest",
            UsageEvent {
                capsule_digest: format!("{}|app=evil", fx.digest),
                ..base.clone()
            },
        ),
        (
            "eq_in_vendor",
            UsageEvent {
                vendor_id: "v=evil".to_string(),
                ..base.clone()
            },
        ),
        (
            "pipe_in_app",
            UsageEvent {
                application_id: "a|evil".to_string(),
                ..base.clone()
            },
        ),
        (
            "pipe_in_unit",
            UsageEvent {
                unit_kind: "runs|units=9".to_string(),
                ..base.clone()
            },
        ),
        // Control chars (\n, \r, \0, \t)
        (
            "newline_in_app",
            UsageEvent {
                application_id: "app\n009".to_string(),
                ..base.clone()
            },
        ),
        (
            "cr_in_vendor",
            UsageEvent {
                vendor_id: "vendor\r009".to_string(),
                ..base.clone()
            },
        ),
        (
            "nul_in_digest",
            UsageEvent {
                capsule_digest: format!("sha256:{}\0", "a".repeat(63)),
                ..base.clone()
            },
        ),
        // Unicode & implicit normalization check (NFC vs NFD, trailing whitespace, uppercase hex)
        (
            "unicode_nfc_vendor",
            UsageEvent {
                vendor_id: "vend\u{00e9}r".to_string(),
                ..base.clone()
            },
        ),
        (
            "unicode_nfd_app",
            UsageEvent {
                application_id: "appe\u{0301}".to_string(),
                ..base.clone()
            },
        ),
        (
            "trailing_space_vendor",
            UsageEvent {
                vendor_id: "vendor-009 ".to_string(),
                ..base.clone()
            },
        ),
        (
            "uppercase_capsule_digest",
            UsageEvent {
                capsule_digest: format!("sha256:{}", "A".repeat(64)),
                ..base.clone()
            },
        ),
        (
            "uppercase_prefix_digest",
            UsageEvent {
                capsule_digest: format!("SHA256:{}", "a".repeat(64)),
                ..base.clone()
            },
        ),
        (
            "short_capsule_digest",
            UsageEvent {
                capsule_digest: format!("sha256:{}", "a".repeat(63)),
                ..base.clone()
            },
        ),
        (
            "non_hex_capsule_digest",
            UsageEvent {
                capsule_digest: format!("sha256:{}", "g".repeat(64)),
                ..base.clone()
            },
        ),
        // Empty, dot, traversal, oversized identifiers
        (
            "empty_vendor",
            UsageEvent {
                vendor_id: "".to_string(),
                ..base.clone()
            },
        ),
        (
            "dotdot_app",
            UsageEvent {
                application_id: "..".to_string(),
                ..base.clone()
            },
        ),
        (
            "slash_app",
            UsageEvent {
                application_id: "a/b".to_string(),
                ..base.clone()
            },
        ),
        (
            "oversized_129_vendor",
            UsageEvent {
                vendor_id: "v".repeat(129),
                ..base.clone()
            },
        ),
        // Numeric and prev_event_hash & bool boundaries
        (
            "seq_zero",
            UsageEvent {
                seq: 0,
                ..base.clone()
            },
        ),
        (
            "units_zero",
            UsageEvent {
                units: 0,
                ..base.clone()
            },
        ),
        (
            "seq1_non_genesis",
            UsageEvent {
                seq: 1,
                prev_event_hash: fx.digest.clone(),
                ..base.clone()
            },
        ),
        (
            "seq2_genesis",
            UsageEvent {
                seq: 2,
                prev_event_hash: "genesis".to_string(),
                ..base.clone()
            },
        ),
        (
            "seq2_uppercase_prev",
            UsageEvent {
                seq: 2,
                prev_event_hash: format!("sha256:{}", "B".repeat(64)),
                ..base.clone()
            },
        ),
        (
            "non_simulated_flag",
            UsageEvent {
                simulated_metering: false,
                ..base.clone()
            },
        ),
        // Unsupported unit kinds
        (
            "unsupported_unit_usd",
            UsageEvent {
                unit_kind: "usd_dollars".to_string(),
                ..base.clone()
            },
        ),
        (
            "unsupported_unit_prefix_only",
            UsageEvent {
                unit_kind: "inference_token_batch_".to_string(),
                ..base.clone()
            },
        ),
        (
            "unsupported_unit_upper",
            UsageEvent {
                unit_kind: "SYNTHETIC_DEMO_RUNS".to_string(),
                ..base.clone()
            },
        ),
    ];

    for (label, mut ev) in bad_vectors {
        ev.event_hash = ev.compute_hash();
        assert!(
            ev.validate_content().is_err(),
            "{label}: validate_content must reject"
        );
        assert!(
            ev.try_compute_hash().is_err(),
            "{label}: try_compute_hash must reject"
        );
        assert!(ev.validate().is_err(), "{label}: validate must reject");
    }

    // Valid allowlisted unit_kinds succeed without implicit modification.
    for ok_unit in [
        "synthetic_demo_runs",
        "runs",
        "tokens",
        "inference_tokens",
        "compute_seconds",
        "inference_token_batch",
        "inference_token_batch_v1",
    ] {
        validate_metering_unit_kind(ok_unit).expect("allowlisted unit_kind");
    }
    validate_sha256_prefixed("capsule_digest", &fx.digest).unwrap();
    assert_eq!(USAGE_EVENT_HASH_DOMAIN, "nsep.usage_event.hash");
    assert_eq!(USAGE_EVENT_HASH_VERSION_V2, 2);
}

struct FixedUnitsRt(u64);

impl WorkloadRuntime for FixedUnitsRt {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            runtime_id: "audit-009-nofork-rt".to_string(),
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
            notice: "audit-009 test".to_string(),
        })
    }
}

fn prepare_approved_capsule(
    root: &Path,
    tag: &str,
    vendor_id: &str,
    app_id: &str,
    enclave_id_name: &str,
    enclave: &Path,
    trust_store: &mut TrustStore,
) -> (PathBuf, String, LocalSoftwareKeyProvider) {
    let vendor_key = LocalSoftwareKeyProvider::generate(
        format!("v-{tag}"),
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        vendor_id,
    )
    .unwrap();
    let ent_key = LocalSoftwareKeyProvider::generate(
        format!("e-{tag}"),
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        enclave_id_name,
    )
    .unwrap();
    trust_store.add_key(vendor_key.trusted_record()).unwrap();
    trust_store.add_key(ent_key.trusted_record()).unwrap();

    let id = if enclave.join("identity").exists() {
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(enclave).unwrap()
    } else {
        LocalSoftwareEnclaveIdentityProvider::initialize(enclave, enclave_id_name, enclave_id_name)
            .unwrap()
    };
    let pub_id = id.instance_identity().unwrap();

    let src = root.join(format!("src-{tag}"));
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    let cap = root.join(format!("cap-{tag}"));
    let summary = pack_capsule(
        &PackRequest {
            source_dir: src,
            output_dir: cap.clone(),
            application_id: app_id.to_string(),
            vendor_id: vendor_id.to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &vendor_key,
    )
    .unwrap();
    approve_capsule(&cap, trust_store, &ent_key, &pub_id, "ok").unwrap();
    (cap, summary.capsule_digest, ent_key)
}

fn record_via_deploy(
    fx: &MeteringFixture,
    trust_store: &mut TrustStore,
    tag: &str,
    vendor_id: &str,
    app_id: &str,
    units: u64,
) -> UsageEvent {
    let digest = if let Some(rec) = list_imported_capsules(&fx.enclave)
        .unwrap_or_default()
        .into_iter()
        .find(|r| r.vendor_id == vendor_id && r.application_id == app_id)
    {
        rec.capsule_digest
    } else {
        let (cap, _, _) = prepare_approved_capsule(
            &fx.root,
            tag,
            vendor_id,
            app_id,
            "enclave-009",
            &fx.enclave,
            trust_store,
        );
        import_capsule(&cap, &fx.enclave, trust_store, &fx.anti_rb)
            .unwrap()
            .capsule_digest
    };
    let id = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&fx.enclave).unwrap();
    let pub_id = id.instance_identity().unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&pub_id).unwrap();
    let rt = FixedUnitsRt(units);
    deploy_capsule(
        &digest,
        &fx.enclave,
        trust_store,
        &id,
        &att,
        &fx.anti_rb,
        &rt,
    )
    .unwrap()
    .usage_event
}

#[test]
fn rejected_events_and_malformed_jsonl_preserve_committed_ledger_and_anti_rollback() {
    let mut fx = MeteringFixture::new();
    let mut trust_store = fx.trust_store.clone();

    // Commit two valid events first via deploy_capsule (input-rejection checks also run inside nsep-core unit tests).
    let ev1 = record_via_deploy(&fx, &mut trust_store, "guard", "vendor-009", "app-guard", 4);
    let ev2 = record_via_deploy(
        &fx,
        &mut trust_store,
        "guard",
        "vendor-009",
        "app-guard",
        10,
    );
    fx.digest = ev1.capsule_digest.clone();
    let ledger = fx.ledger("vendor-009", "app-guard");
    let baseline_bytes = fs::read(ledger.path()).unwrap();

    // Check raw malformed JSONL records rejected on verify_chain_summary / read_and_verify /
    // export_signed_receipt (M, E, G, H, I, J, K):
    let bad_lines: Vec<String> = vec![
        // Missing required field `simulated_metering`
        format!(
            "{{\"seq\":3,\"capsule_digest\":\"{}\",\"application_id\":\"app-guard\",\"vendor_id\":\"vendor-009\",\"unit_kind\":\"runs\",\"units\":1,\"prev_event_hash\":\"{}\",\"event_hash\":\"{}\",\"hash_version\":2}}",
            fx.digest, ev2.event_hash, sha256_prefixed(b"x")
        ),
        // Extra unknown field
        format!(
            "{{\"seq\":3,\"capsule_digest\":\"{}\",\"application_id\":\"app-guard\",\"vendor_id\":\"vendor-009\",\"unit_kind\":\"runs\",\"units\":1,\"prev_event_hash\":\"{}\",\"event_hash\":\"{}\",\"simulated_metering\":true,\"hash_version\":2,\"covert\":\"x\"}}",
            fx.digest, ev2.event_hash, sha256_prefixed(b"x")
        ),
        // Duplicate JSON key
        format!(
            "{{\"seq\":3,\"capsule_digest\":\"{}\",\"application_id\":\"app-guard\",\"vendor_id\":\"vendor-009\",\"unit_kind\":\"runs\",\"units\":1,\"units\":99,\"prev_event_hash\":\"{}\",\"event_hash\":\"{}\",\"simulated_metering\":true,\"hash_version\":2}}",
            fx.digest, ev2.event_hash, ev2.event_hash
        ),
        // Negative / float / string numeric errors
        format!(
            "{{\"seq\":3,\"capsule_digest\":\"{}\",\"application_id\":\"app-guard\",\"vendor_id\":\"vendor-009\",\"unit_kind\":\"runs\",\"units\":-1,\"prev_event_hash\":\"{}\",\"event_hash\":\"{}\",\"simulated_metering\":true,\"hash_version\":2}}",
            fx.digest, ev2.event_hash, ev2.event_hash
        ),
        format!(
            "{{\"seq\":3,\"capsule_digest\":\"{}\",\"application_id\":\"app-guard\",\"vendor_id\":\"vendor-009\",\"unit_kind\":\"runs\",\"units\":1.5,\"prev_event_hash\":\"{}\",\"event_hash\":\"{}\",\"simulated_metering\":true,\"hash_version\":2}}",
            fx.digest, ev2.event_hash, ev2.event_hash
        ),
        // CRLF or empty line
        String::new(),
        format!("{}\r", serde_json::to_string(&UsageEvent {
            seq: 3,
            prev_event_hash: ev2.event_hash.clone(),
            ..ev1.clone()
        }).unwrap()),
        // Modified prev_event_hash (even with valid recomputed event_hash)
        {
            let mut wrong_prev = UsageEvent {
                seq: 3,
                capsule_digest: fx.digest.clone(),
                application_id: "app-guard".to_string(),
                vendor_id: "vendor-009".to_string(),
                unit_kind: "runs".to_string(),
                units: 2,
                prev_event_hash: sha256_prefixed(b"wrong-prev"),
                event_hash: String::new(),
                simulated_metering: true,
            };
            wrong_prev.event_hash = wrong_prev.try_compute_hash().unwrap();
            serde_json::to_string(&wrong_prev).unwrap()
        },
        // Non-simulated event even with valid recomputed V2 hash
        {
            let mut fake_sim = UsageEvent {
                seq: 3,
                capsule_digest: fx.digest.clone(),
                application_id: "app-guard".to_string(),
                vendor_id: "vendor-009".to_string(),
                unit_kind: "runs".to_string(),
                units: 2,
                prev_event_hash: ev2.event_hash.clone(),
                event_hash: String::new(),
                simulated_metering: false,
            };
            fake_sim.event_hash = fake_sim.compute_hash();
            format!(
                "{{\"seq\":3,\"capsule_digest\":\"{}\",\"application_id\":\"app-guard\",\"vendor_id\":\"vendor-009\",\"unit_kind\":\"runs\",\"units\":2,\"prev_event_hash\":\"{}\",\"event_hash\":\"{}\",\"simulated_metering\":false,\"hash_version\":2}}",
                fx.digest, ev2.event_hash, fake_sim.event_hash
            )
        },
        // Tampered units while retaining ev2.event_hash
        {
            let ev3_valid_hash = {
                let e = UsageEvent {
                    seq: 3,
                    capsule_digest: fx.digest.clone(),
                    application_id: "app-guard".to_string(),
                    vendor_id: "vendor-009".to_string(),
                    unit_kind: "runs".to_string(),
                    units: 2,
                    prev_event_hash: ev2.event_hash.clone(),
                    event_hash: String::new(),
                    simulated_metering: true,
                };
                e.try_compute_hash().unwrap()
            };
            format!(
                "{{\"seq\":3,\"capsule_digest\":\"{}\",\"application_id\":\"app-guard\",\"vendor_id\":\"vendor-009\",\"unit_kind\":\"runs\",\"units\":999,\"prev_event_hash\":\"{}\",\"event_hash\":\"{}\",\"simulated_metering\":true,\"hash_version\":2}}",
                fx.digest, ev2.event_hash, ev3_valid_hash
            )
        },
    ];

    for bad_line in bad_lines {
        let mut combined = baseline_bytes.clone();
        combined.extend_from_slice(bad_line.as_bytes());
        combined.push(b'\n');
        fs::write(ledger.path(), &combined).unwrap();

        assert!(
            ledger.verify_chain_summary().is_err(),
            "bad line `{bad_line}` must fail verify_chain_summary"
        );
        assert!(ledger.read_and_verify().is_err());
        assert!(export_signed_receipt(
            &ledger,
            &fx.anti_rb,
            &fx.metering_key,
            "enclave-009",
            "vendor-009",
            "app-guard",
            &fx.root.join("bad-rcpt.dsse.json"),
        )
        .is_err());
    }

    // Restore clean committed ledger and verify baseline events 1..=2 remain valid.
    fs::write(ledger.path(), &baseline_bytes).unwrap();
    let events = ledger.read_and_verify().unwrap();
    assert_eq!(events, vec![ev1, ev2]);
}

#[test]
fn json_field_reordering_does_not_alter_v2_canonical_hash_verification() {
    let fx = MeteringFixture::new();
    let ledger = fx.ledger("vendor-009", "app-reorder");
    let scope_id = metering_scope_id("vendor-009", "app-reorder").unwrap();

    let mut ev1 = UsageEvent {
        seq: 1,
        capsule_digest: fx.digest.clone(),
        application_id: "app-reorder".to_string(),
        vendor_id: "vendor-009".to_string(),
        unit_kind: "compute_seconds".to_string(),
        units: 42,
        prev_event_hash: "genesis".to_string(),
        event_hash: String::new(),
        simulated_metering: true,
    };
    ev1.event_hash = ev1.try_compute_hash().unwrap();

    // Reorder JSON object keys deliberately with completely reversed order.
    let reordered_line = format!(
        "{{\"hash_version\":2,\"simulated_metering\":true,\"event_hash\":\"{}\",\"prev_event_hash\":\"genesis\",\"units\":42,\"unit_kind\":\"compute_seconds\",\"vendor_id\":\"vendor-009\",\"application_id\":\"app-reorder\",\"capsule_digest\":\"{}\",\"seq\":1}}\n",
        ev1.event_hash, ev1.capsule_digest
    );
    fs::write(ledger.path(), reordered_line.as_bytes()).unwrap();
    fx.anti_rb
        .advance_state(
            &scope_id,
            0,
            AntiRollbackState {
                last_sequence: 1,
                last_exported_sequence: 0,
                min_release_sequence: 0,
                tail_hash: ev1.event_hash.clone(),
                simulated: true,
            },
        )
        .unwrap();

    // Verification, summary, receipt export, and verification all succeed identically!
    let verified = ledger.read_and_verify().unwrap();
    assert_eq!(verified, vec![ev1.clone()]);
    assert_eq!(ledger.verify_chain_summary().unwrap().event_count, 1);

    let rcpt_path = fx.root.join("reordered-rcpt.dsse.json");
    let rcpt = export_signed_receipt(
        &ledger,
        &fx.anti_rb,
        &fx.metering_key,
        "enclave-009",
        "vendor-009",
        "app-reorder",
        &rcpt_path,
    )
    .unwrap();
    assert_eq!(rcpt.ledger_tail_hash, ev1.event_hash);
    assert_eq!(rcpt.total_units, 42);
    verify_signed_receipt(
        &rcpt_path,
        &fx.trust_store,
        &ReceiptVerifyOptions::default(),
    )
    .unwrap();
}

#[test]
fn valid_legacy_v1_ledgers_mixed_v1_v2_upgrade_and_v2_to_v1_downgrade_rejection() {
    let fx = MeteringFixture::new();
    let mut trust_store = fx.trust_store.clone();
    let enclave_leg = fx.root.join("enclave-legacy-v1");
    let anti_rb_leg = FileAntiRollbackStore::new(enclave_leg.join("anti_rollback")).unwrap();
    let (cap_leg, leg_digest, _) = prepare_approved_capsule(
        &fx.root,
        "legacy",
        "vendor-leg",
        "app-legacy",
        "enclave-009",
        &enclave_leg,
        &mut trust_store,
    );
    let legacy_path = enclave_leg.join("metering").join("usage-ledger.jsonl");
    fs::create_dir_all(legacy_path.parent().unwrap()).unwrap();

    // P. Authentic pre-AUDIT-009 unversioned legacy V1 JSONL events (hash_version omitted, V1 delimiter hash).
    let mut ev1_v1 = UsageEvent {
        seq: 1,
        capsule_digest: leg_digest.clone(),
        application_id: "app-legacy".to_string(),
        vendor_id: "vendor-leg".to_string(),
        unit_kind: "synthetic_demo_runs".to_string(),
        units: 5,
        prev_event_hash: "genesis".to_string(),
        event_hash: String::new(),
        simulated_metering: true,
    };
    ev1_v1.event_hash = ev1_v1.try_compute_legacy_v1_hash().unwrap();
    let mut ev2_v1 = UsageEvent {
        seq: 2,
        capsule_digest: leg_digest.clone(),
        application_id: "app-legacy".to_string(),
        vendor_id: "vendor-leg".to_string(),
        unit_kind: "synthetic_demo_runs".to_string(),
        units: 8,
        prev_event_hash: ev1_v1.event_hash.clone(),
        event_hash: String::new(),
        simulated_metering: true,
    };
    ev2_v1.event_hash = ev2_v1.try_compute_legacy_v1_hash().unwrap();

    // Confirm V1 legacy hash differs from canonical CBOR V2 hash.
    assert_ne!(ev1_v1.event_hash, ev1_v1.try_compute_hash().unwrap());

    let line1 = legacy_v1_unversioned_json(&ev1_v1);
    let line2 = legacy_v1_unversioned_json(&ev2_v1);
    fs::write(&legacy_path, format!("{line1}\n{line2}\n")).unwrap();
    anti_rb_leg
        .advance_state(
            "metering__vendor-leg__app-legacy",
            0,
            AntiRollbackState {
                last_sequence: 2,
                last_exported_sequence: 0,
                min_release_sequence: 1,
                tail_hash: ev2_v1.event_hash.clone(),
                simulated: true,
            },
        )
        .unwrap();

    // Migrate legitimate V1 global ledger cleanly into scoped V1-prefixed ledger.
    migrate_legacy_metering_if_present(&enclave_leg, &anti_rb_leg).unwrap();
    let scoped = UsageLedger::open_scoped(&enclave_leg, "vendor-leg", "app-legacy").unwrap();
    assert_eq!(
        scoped.read_and_verify().unwrap(),
        vec![ev1_v1, ev2_v1.clone()]
    );

    // Q1. Deploying onto the migrated enclave writes canonical V2 ("hash_version": 2) chained cleanly after V1 seq 2!
    import_capsule(&cap_leg, &enclave_leg, &trust_store, &anti_rb_leg).unwrap();
    let leg_id = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enclave_leg).unwrap();
    let leg_pub = leg_id.instance_identity().unwrap();
    let leg_att = SimulatedAttestationProvider::for_enclave(&leg_pub).unwrap();
    let ev3_v2 = deploy_capsule(
        &leg_digest,
        &enclave_leg,
        &trust_store,
        &leg_id,
        &leg_att,
        &anti_rb_leg,
        &FixedUnitsRt(12),
    )
    .unwrap()
    .usage_event;
    assert_eq!(ev3_v2.seq, 3);
    assert_eq!(ev3_v2.prev_event_hash, ev2_v1.event_hash);
    assert_eq!(ev3_v2.event_hash, ev3_v2.try_compute_hash().unwrap());
    assert!(ev3_v2
        .validate_for_version(EventHashVersion::CanonicalCborV2)
        .is_ok());

    let mixed_events = scoped.read_and_verify().unwrap();
    assert_eq!(mixed_events.len(), 3);

    // Export signed receipt across mixed [V1, V1, V2] chain cleanly!
    let mixed_rcpt = fx.root.join("mixed-chain-rcpt.dsse.json");
    let rcpt = export_signed_receipt(
        &scoped,
        &anti_rb_leg,
        &fx.metering_key,
        "enclave-009",
        "vendor-leg",
        "app-legacy",
        &mixed_rcpt,
    )
    .unwrap();
    assert_eq!(rcpt.seq_start, 1);
    assert_eq!(rcpt.seq_end, 3);
    assert_eq!(rcpt.total_units, 25);
    assert_eq!(rcpt.ledger_tail_hash, ev3_v2.event_hash);
    verify_signed_receipt(
        &mixed_rcpt,
        &fx.trust_store,
        &ReceiptVerifyOptions::default(),
    )
    .unwrap();

    // Q2. Injecting a legacy/unversioned V1 record AFTER a V2 record MUST fail closed (no downgrade)!
    let saved_scoped = fs::read(scoped.path()).unwrap();
    let mut ev4_downgrade = UsageEvent {
        seq: 4,
        capsule_digest: leg_digest,
        application_id: "app-legacy".to_string(),
        vendor_id: "vendor-leg".to_string(),
        unit_kind: "synthetic_demo_runs".to_string(),
        units: 1,
        prev_event_hash: ev3_v2.event_hash,
        event_hash: String::new(),
        simulated_metering: true,
    };
    ev4_downgrade.event_hash = ev4_downgrade.try_compute_legacy_v1_hash().unwrap();
    let line4_unversioned = legacy_v1_unversioned_json(&ev4_downgrade);
    {
        let mut f = OpenOptions::new().append(true).open(scoped.path()).unwrap();
        writeln!(f, "{line4_unversioned}").unwrap();
        f.sync_all().unwrap();
    }
    let downgrade_err = scoped
        .verify_chain_summary()
        .expect_err("legacy/unversioned event after V2 must fail closed");
    assert!(matches!(downgrade_err, NsepError::MeteringError(_)));
    fs::write(scoped.path(), saved_scoped).unwrap();
}

#[test]
fn recovery_legacy_migration_and_receipt_verification_fail_closed_on_invalid_events() {
    let fx = MeteringFixture::new();

    // N1. Corrupt/ambiguous legacy global ledger containing delimiter in capsule_digest (even if
    // its old delimiter V1 hash matches!) fails non-destructively during migrate_legacy_metering_if_present.
    let enclave_ambig = fx.root.join("enclave-ambig-legacy");
    let anti_rb_ambig = FileAntiRollbackStore::new(enclave_ambig.join("anti_rollback")).unwrap();
    let leg_file = enclave_ambig.join("metering").join("usage-ledger.jsonl");
    fs::create_dir_all(leg_file.parent().unwrap()).unwrap();
    let ambig_ev = UsageEvent {
        seq: 1,
        capsule_digest: "sha256:aaa|app=fake".to_string(),
        application_id: "app-a".to_string(),
        vendor_id: "vendor-a".to_string(),
        unit_kind: "synthetic_demo_runs".to_string(),
        units: 5,
        prev_event_hash: "genesis".to_string(),
        event_hash: String::new(),
        simulated_metering: true,
    };
    let legacy_ambig_hash = sha256_prefixed(
        format!(
            "seq=1|capsule={}|app=app-a|vendor=vendor-a|kind=synthetic_demo_runs|units=5|prev=genesis|sim=true",
            ambig_ev.capsule_digest
        )
        .as_bytes(),
    );
    let raw_ambig = serde_json::to_string(&serde_json::json!({
        "seq": 1,
        "capsule_digest": ambig_ev.capsule_digest,
        "application_id": "app-a",
        "vendor_id": "vendor-a",
        "unit_kind": "synthetic_demo_runs",
        "units": 5,
        "prev_event_hash": "genesis",
        "event_hash": legacy_ambig_hash,
        "simulated_metering": true,
    }))
    .unwrap();
    fs::write(&leg_file, format!("{raw_ambig}\n")).unwrap();
    let mig_err = migrate_legacy_metering_if_present(&enclave_ambig, &anti_rb_ambig)
        .expect_err("ambiguous delimiter-stuffed legacy event must fail migration closed");
    assert!(matches!(mig_err, NsepError::MeteringError(_)));
    assert_eq!(
        fs::read_to_string(&leg_file).unwrap(),
        format!("{raw_ambig}\n")
    );

    // N2. PendingUsageRecord journal containing invalid event (unsupported unit_kind or bad digest)
    // fails recover_scoped_metering closed without modifying ledger or state.
    let mut ts_rec = fx.trust_store.clone();
    let ev1 = record_via_deploy(&fx, &mut ts_rec, "rec-fail", "vendor-rec", "app-rec", 3);
    let rec_digest = ev1.capsule_digest.clone();
    let ledger = fx.ledger("vendor-rec", "app-rec");
    let scope = metering_scope_id("vendor-rec", "app-rec").unwrap();
    let mut bad_pending_ev = UsageEvent {
        seq: 2,
        capsule_digest: format!("sha256:{}", "D".repeat(64)), // uppercase invalid hex!
        application_id: "app-rec".to_string(),
        vendor_id: "vendor-rec".to_string(),
        unit_kind: "runs".to_string(),
        units: 2,
        prev_event_hash: ev1.event_hash.clone(),
        event_hash: String::new(),
        simulated_metering: true,
    };
    bad_pending_ev.event_hash = bad_pending_ev.compute_hash();
    let pending_json = serde_json::json!({
        "format_version": "nsep-pending-usage-record/v1",
        "scope_id": scope,
        "prev_seq": 1,
        "prev_hash": ev1.event_hash,
        "event": bad_pending_ev,
        "next_state": {
            "last_sequence": 2,
            "last_exported_sequence": 0,
            "min_release_sequence": 0,
            "tail_hash": bad_pending_ev.event_hash,
            "simulated": true
        }
    });
    let pending_path = ledger
        .path()
        .with_file_name(format!("{scope}.pending_record.json"));
    fs::write(&pending_path, serde_json::to_vec(&pending_json).unwrap()).unwrap();
    assert!(matches!(
        recover_scoped_metering(&fx.enclave, &fx.anti_rb, "vendor-rec", "app-rec").unwrap_err(),
        NsepError::MeteringError(_)
    ));
    fs::remove_file(&pending_path).unwrap();

    // O. Signed DSSE UsageReceipt containing uppercase digest or unsupported unit_kind fails verify_signed_receipt!
    for (label, bad_digest, bad_tail, bad_unit) in [
        (
            "uppercase_receipt_capsule_digest",
            format!("sha256:{}", "A".repeat(64)),
            ev1.event_hash.clone(),
            "runs",
        ),
        (
            "uppercase_receipt_tail_hash",
            fx.digest.clone(),
            format!("sha256:{}", "B".repeat(64)),
            "runs",
        ),
        (
            "unsupported_receipt_unit_kind",
            fx.digest.clone(),
            ev1.event_hash.clone(),
            "arbitrary_unit",
        ),
    ] {
        let rcpt = UsageReceipt {
            protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
            receipt_id: "rcpt-bad-009".to_string(),
            vendor_id: "vendor-rec".to_string(),
            application_id: "app-rec".to_string(),
            capsule_digest: bad_digest,
            enclave_id: "enclave-009".to_string(),
            seq_start: 1,
            seq_end: 1,
            total_units: 3,
            unit_kind: bad_unit.to_string(),
            ledger_tail_hash: bad_tail,
            simulated_metering: true,
        };
        assert!(rcpt.validate().is_err(), "{label}: validate must fail");
        let (_bytes, env) = sign_cbor_dsse(
            USAGE_RECEIPT_PAYLOAD_TYPE,
            &rcpt,
            &fx.metering_key,
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
        )
        .unwrap();
        let rcpt_path = fx.root.join(format!("{label}.dsse.json"));
        fs::write(&rcpt_path, serde_json::to_vec(&env).unwrap()).unwrap();
        let err = verify_signed_receipt(
            &rcpt_path,
            &fx.trust_store,
            &ReceiptVerifyOptions::default(),
        )
        .expect_err("signed receipt with invalid field must still fail semantic verification");
        assert!(matches!(err, NsepError::MeteringError(_)), "{label}: {err}");
        let _ = Envelope::from_json(&fs::read(&rcpt_path).unwrap()).unwrap();
    }

    // S. Valid end-to-end record -> verify -> export -> verify receipt still works cleanly.
    let valid_rcpt_path = fx.root.join("valid-v2-rcpt.dsse.json");
    let valid_rcpt = export_signed_receipt(
        &ledger,
        &fx.anti_rb,
        &fx.metering_key,
        "enclave-009",
        "vendor-rec",
        "app-rec",
        &valid_rcpt_path,
    )
    .unwrap();
    assert_eq!(valid_rcpt.total_units, 3);
    assert_eq!(valid_rcpt.ledger_tail_hash, ev1.event_hash);
    verify_signed_receipt(
        &valid_rcpt_path,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_vendor_id: Some("vendor-rec".to_string()),
            expected_capsule_digest: Some(rec_digest),
            expected_min_seq_start: Some(1),
        },
    )
    .unwrap();
}
