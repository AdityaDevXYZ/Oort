//! End-to-end Phase 1 lifecycle integration tests for NSEP v0.1 (`nsep-core`).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use dsse::Envelope;
use nsep_core::capsule::{approve_capsule, pack_capsule, verify_capsule, PackRequest};
use nsep_core::cbor::{sha256_hex, to_canonical_cbor};
use nsep_core::control_plane::{deploy_capsule, import_capsule, update_capsule};
use nsep_core::error::NsepError;
use nsep_core::manifest::{
    EnterpriseApproval, ExecutionRequirements, ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2,
};
use nsep_core::metering::{
    export_signed_receipt, metering_scope_id, verify_signed_receipt, ReceiptVerifyOptions,
    UsageLedger,
};
use nsep_core::providers::{
    AntiRollbackStore, EnclaveIdentityProvider, FileAntiRollbackStore, KeyCustodyProvider,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider, SimulatedAttestationProvider,
    SimulatedWorkloadRuntime,
};
use nsep_core::signing::{
    sign_cbor_dsse, CAPSULE_MANIFEST_PAYLOAD_TYPE, ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
    USAGE_RECEIPT_PAYLOAD_TYPE,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::NSEP_PROTOCOL_VERSION;
use tempfile::TempDir;

struct TestFixture {
    _tmp: TempDir,
    root: std::path::PathBuf,
    vendor_key: LocalSoftwareKeyProvider,
    enterprise_approval_key: LocalSoftwareKeyProvider,
    enterprise_metering_key: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl TestFixture {
    fn new() -> Self {
        let tmp = TempDir::new().expect("create temp dir");
        let root = tmp.path().to_path_buf();

        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vendor-rel-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "nectrra-demo-vendor",
        )
        .expect("generate vendor key");

        let enterprise_approval_key = LocalSoftwareKeyProvider::generate(
            "ent-app-1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "enterprise-enclave-alpha",
        )
        .expect("generate enterprise approval key");

        let enterprise_metering_key = LocalSoftwareKeyProvider::generate(
            "ent-meter-1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "enterprise-enclave-alpha",
        )
        .expect("generate enterprise metering key");

        let mut trust_store = TrustStore::new();
        trust_store
            .add_key(vendor_key.trusted_record())
            .expect("register vendor key");
        trust_store
            .add_key(enterprise_approval_key.trusted_record())
            .expect("register enterprise approval key");
        trust_store
            .add_key(enterprise_metering_key.trusted_record())
            .expect("register enterprise metering key");

        Self {
            _tmp: tmp,
            root,
            vendor_key,
            enterprise_approval_key,
            enterprise_metering_key,
            trust_store,
        }
    }

    fn write_demo_source(&self, dir: &Path, version_tag: &str) {
        fs::create_dir_all(dir.join("assets")).expect("create assets dir");
        let script =
            format!("#!/bin/sh\necho \"demo-workload version={version_tag} app=$OORT_APP_ID\"\n");
        fs::write(dir.join("run.sh"), script).expect("write run.sh");
        fs::write(
            dir.join("assets").join("model-config.json"),
            format!("{{\"version\":\"{version_tag}\"}}"),
        )
        .expect("write model-config.json");
    }

    fn pack_demo(
        &self,
        src_dir: &Path,
        out_dir: &Path,
        version: &str,
        sequence: u64,
    ) -> nsep_core::capsule::PackedCapsuleSummary {
        let req = PackRequest {
            source_dir: src_dir.to_path_buf(),
            output_dir: out_dir.to_path_buf(),
            application_id: "demo-ai-app".to_string(),
            vendor_id: "nectrra-demo-vendor".to_string(),
            application_version: version.to_string(),
            release_sequence: sequence,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        };
        pack_capsule(&req, &self.vendor_key).expect("pack capsule")
    }
}

#[test]
fn determinism_equivalent_inputs_produce_identical_manifest_bytes_and_digests() {
    let fx = TestFixture::new();
    let src1 = fx.root.join("src1");
    let src2 = fx.root.join("src2");
    fx.write_demo_source(&src1, "0.1.0");
    fx.write_demo_source(&src2, "0.1.0");

    let cap1 = fx.root.join("cap1");
    let cap2 = fx.root.join("cap2");
    let s1 = fx.pack_demo(&src1, &cap1, "0.1.0", 1);
    let s2 = fx.pack_demo(&src2, &cap2, "0.1.0", 1);

    assert_eq!(s1.capsule_digest, s2.capsule_digest);
    let m1 = fs::read(cap1.join("manifest.cbor")).expect("read manifest 1");
    let m2 = fs::read(cap2.join("manifest.cbor")).expect("read manifest 2");
    assert_eq!(m1, m2, "canonical manifest.cbor bytes must be identical");
}

#[test]
fn full_end_to_end_lifecycle_and_tamper_rejections() {
    let fx = TestFixture::new();
    let src_v1 = fx.root.join("src-v1");
    fx.write_demo_source(&src_v1, "0.1.0");
    let cap_v1 = fx.root.join("capsule-v1");

    // 1-3. Package, deterministic manifest, sign manifest.
    let packed = fx.pack_demo(&src_v1, &cap_v1, "0.1.0", 1);
    assert!(packed.capsule_digest.starts_with("sha256:"));

    // 4. Verify vendor signature offline.
    let verified = verify_capsule(&cap_v1, &fx.trust_store, false).expect("verify v1");
    assert_eq!(verified.manifest.application_version, "0.1.0");

    // 5. Reject a modified payload.
    let tampered_payload_cap = fx.root.join("tampered-payload");
    copy_dir_recursive(&cap_v1, &tampered_payload_cap);
    let blob_rel = &verified.manifest.payloads[0].content_address;
    let blob_path = tampered_payload_cap.join("payload").join(blob_rel);
    let mut blob_bytes = fs::read(&blob_path).expect("read payload blob");
    blob_bytes[0] ^= 0xFF;
    fs::write(&blob_path, blob_bytes).expect("overwrite payload blob");
    let err = verify_capsule(&tampered_payload_cap, &fx.trust_store, false)
        .expect_err("modified payload must be rejected");
    assert!(matches!(err, NsepError::IntegrityFailure(_)));

    // 6. Reject a modified manifest.
    let tampered_manifest_cap = fx.root.join("tampered-manifest");
    copy_dir_recursive(&cap_v1, &tampered_manifest_cap);
    let mut manifest_bytes =
        fs::read(tampered_manifest_cap.join("manifest.cbor")).expect("read manifest");
    let last_idx = manifest_bytes.len() - 1;
    manifest_bytes[last_idx] ^= 0x01;
    fs::write(tampered_manifest_cap.join("manifest.cbor"), manifest_bytes)
        .expect("overwrite manifest");
    assert!(
        verify_capsule(&tampered_manifest_cap, &fx.trust_store, false).is_err(),
        "modified manifest must be rejected"
    );

    // 7. Reject an unknown vendor key.
    let empty_store = TrustStore::new();
    assert!(
        verify_capsule(&cap_v1, &empty_store, false).is_err(),
        "unknown vendor key must be rejected"
    );

    // Initialize local enclave instance identity cleanly for approval & lifecycle tests.
    let enclave_dir = fx.root.join("enclave");
    let enclave_identity = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave_dir,
        "enterprise-enclave-alpha",
        "enterprise-enclave-alpha",
    )
    .expect("initialize enclave identity");
    let target_id = enclave_identity.instance_identity().expect("instance id");

    // 8. Reject enterprise approval signed by unauthorized key (e.g., vendor key or unknown key).
    let bad_approval_cap = fx.root.join("bad-approval-cap");
    copy_dir_recursive(&cap_v1, &bad_approval_cap);
    let wrong_role_approval = EnterpriseApproval {
        schema_version: ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2.to_string(),
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        capsule_digest: verified.capsule_digest.clone(),
        manifest_sha256: verified.manifest_sha256.clone(),
        application_id: verified.manifest.application_id.clone(),
        vendor_id: verified.manifest.vendor_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        release_sequence: verified.manifest.release_sequence,
        enterprise_id: "nectrra-demo-vendor".to_string(),
        approved_by_key_id: fx.vendor_key.key_id().to_string(),
        enclave_id: target_id.enclave_id.clone(),
        enclave_identity_key_id: target_id.identity_key_id.clone(),
        enclave_identity_public_key_sha256: target_id.identity_public_key_sha256.clone(),
        enclave_identity_generation: target_id.identity_generation,
        enclave_identity_assurance: target_id.assurance,
        note: "forged with vendor key".to_string(),
    };
    let wrong_cbor = to_canonical_cbor(&wrong_role_approval).expect("cbor");
    // Manually craft a DSSE envelope signed by the vendor key pretending to be an approval.
    let vendor_dsse_signer =
        dsse::Ed25519Signer::from_bytes(&load_seed_from_provider(&fx, &fx.vendor_key))
            .expect("signer")
            .with_key_id(fx.vendor_key.key_id());
    let forged_env = dsse::sign(
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        &wrong_cbor,
        &vendor_dsse_signer,
    )
    .expect("dsse sign");
    fs::write(
        bad_approval_cap
            .join("approvals")
            .join("enterprise-forged.dsse.json"),
        serde_json::to_vec_pretty(&forged_env).expect("json"),
    )
    .expect("write forged approval");
    assert!(
        verify_capsule(&bad_approval_cap, &fx.trust_store, true).is_err(),
        "approval signed by vendor key must be rejected"
    );

    // Also reject approval signed by an untrusted enterprise key not in TrustStore.
    let rogue_ent = LocalSoftwareKeyProvider::generate(
        "rogue-ent",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "enterprise-enclave-alpha",
    )
    .expect("rogue key");
    let rogue_cap = fx.root.join("rogue-approval-cap");
    copy_dir_recursive(&cap_v1, &rogue_cap);
    let (_bytes, rogue_env) = sign_cbor_dsse(
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        &wrong_role_approval,
        &rogue_ent,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )
    .expect("sign rogue");
    fs::write(
        rogue_cap
            .join("approvals")
            .join("enterprise-rogue.dsse.json"),
        serde_json::to_vec_pretty(&rogue_env).expect("json"),
    )
    .expect("write rogue approval");
    assert!(
        verify_capsule(&rogue_cap, &fx.trust_store, true).is_err(),
        "approval signed by unknown enterprise key must be rejected"
    );

    // 9. Import, approve, and simulate deployment.
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).expect("store");
    let attestation = SimulatedAttestationProvider::for_enclave(&target_id).expect("att");
    let runtime = SimulatedWorkloadRuntime;

    let imported =
        import_capsule(&cap_v1, &enclave_dir, &fx.trust_store, &anti_rb).expect("import v1");
    // Deploy without approval must fail.
    assert!(
        deploy_capsule(
            &imported.capsule_digest,
            &enclave_dir,
            &fx.trust_store,
            &enclave_identity,
            &attestation,
            &anti_rb,
            &runtime,
        )
        .is_err(),
        "deploy without enterprise approval must fail"
    );

    // Approve then deploy.
    approve_capsule(
        &imported.enclave_capsule_dir,
        &fx.trust_store,
        &fx.enterprise_approval_key,
        &target_id,
        "approved v1",
    )
    .expect("approve v1");
    let dep1 = deploy_capsule(
        &imported.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_identity,
        &attestation,
        &anti_rb,
        &runtime,
    )
    .expect("deploy v1");
    assert_eq!(dep1.execution.exit_code, 0);
    assert!(dep1.execution.simulated);
    assert_eq!(dep1.usage_event.seq, 1);

    // 10. Generate and export signed usage receipt.
    let ledger = UsageLedger::open_scoped(&enclave_dir, "nectrra-demo-vendor", "demo-ai-app")
        .expect("open scoped ledger");
    let receipt_path = fx.root.join("transfer").join("receipt-1.dsse.json");
    let receipt = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.enterprise_metering_key,
        "enterprise-enclave-alpha",
        "nectrra-demo-vendor",
        "demo-ai-app",
        &receipt_path,
    )
    .expect("export receipt 1");
    assert_eq!(receipt.seq_start, 1);
    assert_eq!(receipt.seq_end, 1);
    assert!(receipt.simulated_metering);

    // 11. Verify the receipt & reject tampered receipt.
    let verified_rcpt = verify_signed_receipt(
        &receipt_path,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_vendor_id: Some("nectrra-demo-vendor".to_string()),
            expected_capsule_digest: Some(packed.capsule_digest.clone()),
            expected_min_seq_start: Some(1),
        },
    )
    .expect("verify receipt");
    assert_eq!(verified_rcpt.receipt.total_units, receipt.total_units);

    let tampered_rcpt_path = fx.root.join("transfer").join("receipt-tampered.dsse.json");
    let mut env = Envelope::from_json(&fs::read(&receipt_path).expect("read rcpt")).expect("env");
    let mut payload_chars: Vec<char> = env.payload.chars().collect();
    payload_chars[2] = if payload_chars[2] == 'A' { 'B' } else { 'A' };
    env.payload = payload_chars.into_iter().collect();
    fs::write(&tampered_rcpt_path, env.to_json().expect("json")).expect("write tampered");
    assert!(
        verify_signed_receipt(
            &tampered_rcpt_path,
            &fx.trust_store,
            &ReceiptVerifyOptions::default()
        )
        .is_err(),
        "tampered receipt must fail verification"
    );

    // 12. Detect invalid or repeated accounting sequence states.
    // 12a. Re-exporting when no new events exist must fail.
    let dup_err = export_signed_receipt(
        &ledger,
        &anti_rb,
        &fx.enterprise_metering_key,
        "enterprise-enclave-alpha",
        "nectrra-demo-vendor",
        "demo-ai-app",
        &fx.root.join("transfer").join("receipt-dup.dsse.json"),
    )
    .expect_err("re-exporting already exported sequence range must fail");
    assert!(matches!(dup_err, NsepError::AntiRollbackViolation(_)));

    // 12b. Continuity floor check rejects replayed receipt when min_seq_start > seq_start.
    let replay_err = verify_signed_receipt(
        &receipt_path,
        &fx.trust_store,
        &ReceiptVerifyOptions {
            expected_min_seq_start: Some(2),
            ..ReceiptVerifyOptions::default()
        },
    )
    .expect_err("replayed receipt below continuity floor must fail");
    assert!(matches!(replay_err, NsepError::AntiRollbackViolation(_)));

    // 12c. Truncated ledger detected against AntiRollbackStore.
    let ledger_file = ledger.path().to_path_buf();
    let saved_ledger = fs::read_to_string(&ledger_file).expect("save ledger");
    fs::write(&ledger_file, "").expect("truncate ledger");
    let trunc_err = deploy_capsule(
        &packed.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_identity,
        &attestation,
        &anti_rb,
        &runtime,
    )
    .expect_err("truncated ledger must be detected by anti-rollback store");
    assert!(matches!(trunc_err, NsepError::AntiRollbackViolation(_)));
    fs::write(&ledger_file, saved_ledger).expect("restore ledger");

    // 12d. Tampered/duplicate sequence inside ledger file detected.
    let corrupted_ledger_path = fx.root.join("corrupted-ledger.jsonl");
    let ev1_line = fs::read_to_string(&ledger_file).expect("read line");
    fs::write(&corrupted_ledger_path, format!("{ev1_line}{ev1_line}")).expect("write dup seq");
    let bad_ledger =
        UsageLedger::open_standalone_readonly(&corrupted_ledger_path).expect("open bad ledger");
    assert!(matches!(
        bad_ledger.read_and_verify().unwrap_err(),
        NsepError::AntiRollbackViolation(_)
    ));

    // Also verify direct AntiRollbackStore rejects stale/repeated sequence advances.
    let scope = metering_scope_id("nectrra-demo-vendor", "demo-ai-app").expect("scope id");
    let cur_state = anti_rb.load_state(&scope).expect("load").expect("some");
    assert!(matches!(
        anti_rb
            .advance_state(&scope, 0, cur_state.clone())
            .unwrap_err(),
        NsepError::AntiRollbackViolation(_)
    ));

    // 13. Verify signed update (v0.2.0 seq 2) and reject tampered/downgrade updates.
    let src_v2 = fx.root.join("src-v2");
    fx.write_demo_source(&src_v2, "0.2.0");
    let cap_v2 = fx.root.join("capsule-v2");
    fx.pack_demo(&src_v2, &cap_v2, "0.2.0", 2);
    approve_capsule(
        &cap_v2,
        &fx.trust_store,
        &fx.enterprise_approval_key,
        &target_id,
        "approved v2 update",
    )
    .expect("approve v2");

    // Tampered update copy must be rejected.
    let cap_v2_tampered = fx.root.join("capsule-v2-tampered");
    copy_dir_recursive(&cap_v2, &cap_v2_tampered);
    let v2_first_blob = fs::read_dir(cap_v2_tampered.join("payload").join("sha256"))
        .expect("read dir")
        .next()
        .expect("entry")
        .expect("dir entry")
        .path();
    fs::write(&v2_first_blob, b"tampered-update-bytes").expect("tamper v2");
    assert!(
        update_capsule(
            &cap_v2_tampered,
            &enclave_dir,
            &fx.trust_store,
            &enclave_identity,
            &attestation,
            &anti_rb,
            &runtime,
        )
        .is_err(),
        "tampered update must be rejected"
    );

    // Valid v0.2.0 update succeeds.
    let upd = update_capsule(
        &cap_v2,
        &enclave_dir,
        &fx.trust_store,
        &enclave_identity,
        &attestation,
        &anti_rb,
        &runtime,
    )
    .expect("valid v2 update");
    assert_eq!(upd.deployment.application_version, "0.2.0");
    assert_eq!(upd.deployment.release_sequence, 2);
    assert_eq!(upd.usage_event.seq, 2);

    // Downgrade back to v1 (release_sequence 1 <= active 2) must be rejected!
    let downgrade_err = update_capsule(
        &imported.enclave_capsule_dir,
        &enclave_dir,
        &fx.trust_store,
        &enclave_identity,
        &attestation,
        &anti_rb,
        &runtime,
    )
    .expect_err("downgrade to v1 must be rejected");
    assert!(matches!(downgrade_err, NsepError::UpdateRejected(_)));
}

#[test]
fn rejects_dsse_cross_type_substitution_and_unknown_receipt_fields() {
    let fx = TestFixture::new();
    let mut map = BTreeMap::new();
    map.insert("protocol_version".to_string(), "nsep/v0.1".to_string());
    map.insert("extra_covert_field".to_string(), "secret-exfil".to_string());
    let (_, bad_receipt_env) = sign_cbor_dsse(
        USAGE_RECEIPT_PAYLOAD_TYPE,
        &map,
        &fx.enterprise_metering_key,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseMetering,
    )
    .expect("sign map");
    let bad_rcpt_path = fx.root.join("extra-field-receipt.dsse.json");
    fs::write(&bad_rcpt_path, bad_receipt_env.to_json().expect("json")).expect("write");
    assert!(
        matches!(
            verify_signed_receipt(
                &bad_rcpt_path,
                &fx.trust_store,
                &ReceiptVerifyOptions::default()
            )
            .unwrap_err(),
            NsepError::CborDecode(_)
        ),
        "unknown fields in UsageReceipt must be rejected by strict allowlist decoding"
    );

    // Cross-type substitution: package a manifest, copy its vendor DSSE payloadType check.
    let src = fx.root.join("src-x");
    fx.write_demo_source(&src, "0.1.0");
    let cap = fx.root.join("cap-x");
    fx.pack_demo(&src, &cap, "0.1.0", 1);
    let sig_file = cap.join("signatures").join("vendor.dsse.json");
    let mut env = Envelope::from_json(&fs::read(&sig_file).expect("read")).expect("env");
    env.payload_type = USAGE_RECEIPT_PAYLOAD_TYPE.to_string();
    fs::write(&sig_file, env.to_json().expect("json")).expect("write");
    assert!(matches!(
        verify_capsule(&cap, &fx.trust_store, false).unwrap_err(),
        NsepError::UnexpectedPayloadType { .. }
    ));

    // Also verify CAPSULE_MANIFEST_PAYLOAD_TYPE cannot verify as a UsageReceipt.
    assert!(
        verify_signed_receipt(&sig_file, &fx.trust_store, &ReceiptVerifyOptions::default())
            .is_err()
    );
    let _ = CAPSULE_MANIFEST_PAYLOAD_TYPE;
}

#[cfg(unix)]
#[test]
fn pack_rejects_symlinks_without_following() {
    use std::os::unix::fs::symlink;
    let fx = TestFixture::new();
    let src = fx.root.join("src-sym");
    fx.write_demo_source(&src, "0.1.0");
    symlink("/etc/hosts", src.join("evil-link")).expect("create symlink");
    let out = fx.root.join("cap-sym");
    let err = pack_capsule(
        &PackRequest {
            source_dir: src,
            output_dir: out,
            application_id: "demo".to_string(),
            vendor_id: "nectrra-demo-vendor".to_string(),
            application_version: "0.1.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(None),
        },
        &fx.vendor_key,
    )
    .expect_err("symlinks must be rejected");
    assert!(matches!(err, NsepError::UnsafePath(_)));
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("mkdir");
    for entry in fs::read_dir(src).expect("read_dir") {
        let entry = entry.expect("entry");
        let ty = entry.file_type().expect("type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), dst_path).expect("copy");
        }
    }
}

fn load_seed_from_provider(fx: &TestFixture, provider: &LocalSoftwareKeyProvider) -> [u8; 32] {
    let key_path = fx.root.join(format!(
        "{}.tmpkey.json",
        sha256_hex(provider.key_id().as_bytes())
    ));
    provider.save_to_path(&key_path).expect("save temp key");
    let file: nsep_core::providers::LocalKeyFile =
        serde_json::from_slice(&fs::read(&key_path).expect("read")).expect("parse");
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(file.secret_seed_b64)
        .expect("b64");
    raw.try_into().expect("32 bytes")
}
