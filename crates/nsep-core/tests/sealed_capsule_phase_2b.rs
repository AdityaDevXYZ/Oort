//! Integration and adversarial security tests for Phase 2-B Sealed Capsule Distribution (`nsep/v0.2`).

use std::fs;
use std::path::Path;

use tempfile::TempDir;

use nsep_core::capsule::{
    approve_capsule_for_local_enclave_at_trust_store_path, inspect_path_strict, pack_capsule,
    pack_capsule_v2, pack_capsule_v2_with_limits, verify_capsule_with_policy,
    OfflineVerificationPolicy, PackRequest, PackSbomMode, PackV2Request, RecipientAccessState,
    SealingVerificationState,
};
use nsep_core::cbor::sha256_hex;
use nsep_core::control_plane::{
    deploy_for_local_enclave_with_options_at_trust_store_path,
    import_capsule_to_local_enclave_at_trust_store_path,
    import_capsule_to_local_enclave_with_options_at_trust_store_path, recover_imported_capsules,
    update_for_local_enclave_with_options_at_trust_store_path, ControlPlaneOptions,
};
use nsep_core::error::NsepError;
use nsep_core::limits::ResourceLimits;
use nsep_core::manifest::{
    ExecutionRequirements, SimulationPolicy, EXECUTION_REQUIREMENTS_SCHEMA_VERSION,
};
use nsep_core::providers::{
    EnclaveIdentityProvider, KeyCustodyAssurance, LocalSoftwareEnclaveIdentityProvider,
    LocalSoftwareKeyProvider, LocalSoftwareRecipientKeyProvider, RecipientKeyProvider,
    SimulatedWorkloadRuntime,
};
use nsep_core::sealing::{
    RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA, SEALING_CIPHER_SUITE_HPKE_XCHACHA20,
};
use nsep_core::trust::{
    KeyRole, RecipientKeyStatus, TrustDomain, TrustStore, TrustedRecipientKeyRecord,
    TRUST_STORE_FORMAT_VERSION, TRUST_STORE_FORMAT_VERSION_V0_2,
};

fn contains_bytes_recursively(dir: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if contains_bytes_recursively(&p, needle) {
                return true;
            }
        } else if let Ok(data) = fs::read(&p) {
            if data.windows(needle.len()).any(|w| w == needle) {
                return true;
            }
        }
    }
    false
}

fn demo_reqs(entrypoint: &str) -> ExecutionRequirements {
    ExecutionRequirements {
        schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION.to_string(),
        entrypoint: Some(entrypoint.to_string()),
        simulation_policy: SimulationPolicy::RequireSimulated,
        requires_attestation: false,
        min_memory_mb: 0,
        network_isolated: false,
        oci_profile: None,
    }
}

struct TestKeys {
    trust_store_path: std::path::PathBuf,
    vendor_rel: LocalSoftwareKeyProvider,
    ent_a_app: LocalSoftwareKeyProvider,
    ent_a_rcpt_1: LocalSoftwareRecipientKeyProvider,
    ent_a_rcpt_2: LocalSoftwareRecipientKeyProvider,
    ent_b_rcpt: LocalSoftwareRecipientKeyProvider,
}

fn setup_keys(root: &Path) -> TestKeys {
    let ts_path = root.join("trust_store.json");
    let keys_dir = root.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();

    let vendor_rel = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
        "vendor-rel-1",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "acme-ai",
        &keys_dir.join("vendor_rel.json"),
        Some(&ts_path),
    )
    .unwrap();
    let ent_a_app = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
        "ent-a-app-1",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "enterprise-a",
        &keys_dir.join("ent_a_app.json"),
        Some(&ts_path),
    )
    .unwrap();
    let ent_a_rcpt_1 = LocalSoftwareRecipientKeyProvider::generate_to_path_with_trust_store(
        "ent-a-rcpt-1",
        "enterprise-a",
        &keys_dir.join("ent_a_rcpt1.json"),
        Some(&ts_path),
    )
    .unwrap();
    let ent_a_rcpt_2 = LocalSoftwareRecipientKeyProvider::generate_to_path_with_trust_store(
        "ent-a-rcpt-2",
        "enterprise-a",
        &keys_dir.join("ent_a_rcpt2.json"),
        Some(&ts_path),
    )
    .unwrap();
    let ent_b_rcpt = LocalSoftwareRecipientKeyProvider::generate_to_path_with_trust_store(
        "ent-b-rcpt-1",
        "enterprise-b",
        &keys_dir.join("ent_b_rcpt1.json"),
        Some(&ts_path),
    )
    .unwrap();

    TestKeys {
        trust_store_path: ts_path,
        vendor_rel,
        ent_a_app,
        ent_a_rcpt_1,
        ent_a_rcpt_2,
        ent_b_rcpt,
    }
}

#[test]
fn sealed_capsule_multi_recipient_confidentiality_deploy_update_and_rollback_e2e() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let keys = setup_keys(root);

    let enclave_a = root.join("enclave-a");
    let id_prov_a =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_a, "enterprise-a", "edge-01")
            .unwrap();
    let _enclave_identity_a = id_prov_a.instance_identity().unwrap();

    let src1 = root.join("src-v1");
    fs::create_dir_all(src1.join("bin")).unwrap();
    let secret_marker = b"ULTRA-CONFIDENTIAL-WEIGHTS-V1-DO-NOT-LEAK";
    fs::write(src1.join("bin/run.sh"), "#!/bin/sh\necho sealed-v1-ok\n").unwrap();
    fs::write(src1.join("weights.bin"), secret_marker).unwrap();

    let cap1 = root.join("cap-v1");
    let store = TrustStore::load_from_path(&keys.trust_store_path).unwrap();
    assert_eq!(store.format_version, TRUST_STORE_FORMAT_VERSION_V0_2);

    let summary1 = pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src1.clone(),
                output_dir: cap1.clone(),
                application_id: "sealed-llm".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: demo_reqs("bin/run.sh"),
            },
            sealing_enabled: true,
            recipients: vec![
                keys.ent_a_rcpt_1.trusted_record(),
                keys.ent_b_rcpt.trusted_record(),
            ],
            sbom: PackSbomMode::None,
            provenance: None,
        },
        &keys.vendor_rel,
    )
    .unwrap();
    assert_eq!(summary1.payload_count, 2);

    // Exported sealed bundle has no `payload/` directory and contains NO plaintext secret bytes or
    // plaintext SHA-256 hex digest in manifest.cbor.
    assert!(!cap1.join("payload").exists());
    assert!(cap1.join("sealed/sha256").is_dir());
    assert!(!contains_bytes_recursively(&cap1, secret_marker));
    let pt_hash_hex = sha256_hex(secret_marker);
    assert!(!contains_bytes_recursively(&cap1, pt_hash_hex.as_bytes()));

    // Inspect strictly succeeds offline without recipient private keys.
    let insp = inspect_path_strict(&cap1).unwrap();
    assert_eq!(insp["protocol_version"], "nsep/v0.2");
    assert_eq!(insp["sealing_mode"], "sealed");
    assert_eq!(insp["sealed_payload_count"], 2);

    // Import into enclave A verifies ciphertext blobs cleanly and stores NO plaintext in capsules/.
    let imported1 = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &cap1,
        &enclave_a,
        &keys.trust_store_path,
        &ControlPlaneOptions {
            policy: OfflineVerificationPolicy {
                require_sealed: true,
                ..OfflineVerificationPolicy::default()
            },
            recipient_provider: Some(&keys.ent_a_rcpt_1),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap();
    assert!(!imported1.enclave_capsule_dir.join("payload").exists());
    assert!(!contains_bytes_recursively(
        &enclave_a.join("capsules"),
        secret_marker
    ));

    // Approve inside enclave A.
    approve_capsule_for_local_enclave_at_trust_store_path(
        &imported1.enclave_capsule_dir,
        &enclave_a,
        &keys.trust_store_path,
        &keys.ent_a_app,
        "approve sealed v1",
    )
    .unwrap();

    // Deploying WITHOUT recipient key fails closed.
    let rt = SimulatedWorkloadRuntime;
    let no_key_err = deploy_for_local_enclave_with_options_at_trust_store_path(
        &summary1.capsule_digest,
        &enclave_a,
        &keys.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(no_key_err, NsepError::SealingError(_)));

    // Deploying WITH foreign enterprise B recipient key fails closed (`enterprise-b` != `enterprise-a`).
    let wrong_ent_err = deploy_for_local_enclave_with_options_at_trust_store_path(
        &summary1.capsule_digest,
        &enclave_a,
        &keys.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            policy: OfflineVerificationPolicy {
                require_sealed: true,
                ..OfflineVerificationPolicy::default()
            },
            recipient_provider: Some(&keys.ent_b_rcpt),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(wrong_ent_err, NsepError::TrustViolation(_)));

    // Deploying WITH unauthorized/absent recipient key `ent_a_rcpt_2` (not wrapped in cap1) fails closed.
    let missing_rcpt_err = deploy_for_local_enclave_with_options_at_trust_store_path(
        &summary1.capsule_digest,
        &enclave_a,
        &keys.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            policy: OfflineVerificationPolicy {
                require_sealed: true,
                ..OfflineVerificationPolicy::default()
            },
            recipient_provider: Some(&keys.ent_a_rcpt_2),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(missing_rcpt_err, NsepError::SealingError(_)));

    // Deploy WITH authorized enterprise-a key succeeds and leaves no plaintext in capsules/ or staging/.
    let deployed1 = deploy_for_local_enclave_with_options_at_trust_store_path(
        &summary1.capsule_digest,
        &enclave_a,
        &keys.trust_store_path,
        Some("edge-01"),
        &rt,
        &ControlPlaneOptions {
            policy: OfflineVerificationPolicy {
                require_sealed: true,
                ..OfflineVerificationPolicy::default()
            },
            recipient_provider: Some(&keys.ent_a_rcpt_1),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap();
    assert_eq!(deployed1.deployment.release_sequence, 1);
    assert_eq!(deployed1.execution.exit_code, 0);
    assert!(!contains_bytes_recursively(
        &enclave_a.join("capsules"),
        secret_marker
    ));
    assert!(!contains_bytes_recursively(
        &enclave_a.join("staging"),
        secret_marker
    ));

    // Also Enterprise B enclave using `ent_b_rcpt` can deploy the SAME multi-recipient sealed capsule!
    let enclave_b = root.join("enclave-b");
    let ent_b_app = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
        "ent-b-app-1",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "enterprise-b",
        &root.join("keys/ent_b_app.json"),
        Some(&keys.trust_store_path),
    )
    .unwrap();
    LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_b, "enterprise-b", "edge-b").unwrap();
    let imp_b = import_capsule_to_local_enclave_at_trust_store_path(
        &cap1,
        &enclave_b,
        &keys.trust_store_path,
    )
    .unwrap();
    approve_capsule_for_local_enclave_at_trust_store_path(
        &imp_b.enclave_capsule_dir,
        &enclave_b,
        &keys.trust_store_path,
        &ent_b_app,
        "approve B",
    )
    .unwrap();
    let dep_b = deploy_for_local_enclave_with_options_at_trust_store_path(
        &summary1.capsule_digest,
        &enclave_b,
        &keys.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            policy: OfflineVerificationPolicy {
                require_sealed: true,
                ..OfflineVerificationPolicy::default()
            },
            recipient_provider: Some(&keys.ent_b_rcpt),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap();
    assert_eq!(dep_b.deployment.enclave_id, "edge-b");

    // Package sealed update v2 wrapped for rotated key `ent_a_rcpt_2`, approve, update cleanly.
    let src2 = root.join("src-v2");
    fs::create_dir_all(src2.join("bin")).unwrap();
    fs::write(src2.join("bin/run.sh"), "#!/bin/sh\necho sealed-v2-ok\n").unwrap();
    fs::write(src2.join("weights.bin"), b"WEIGHTS-V2").unwrap();
    let cap2 = root.join("cap-v2");
    let summary2 = pack_capsule_v2_with_limits(
        &PackV2Request {
            base: PackRequest {
                source_dir: src2,
                output_dir: cap2.clone(),
                application_id: "sealed-llm".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "2.0.0".to_string(),
                release_sequence: 2,
                execution_requirements: demo_reqs("bin/run.sh"),
            },
            sealing_enabled: true,
            recipients: vec![keys.ent_a_rcpt_2.trusted_record()],
            sbom: PackSbomMode::None,
            provenance: None,
        },
        &keys.vendor_rel,
        // Exercise multi-chunk streaming with small chunks in tests.
        &ResourceLimits {
            stream_chunk_size_bytes: 16,
            ..ResourceLimits::default()
        },
    )
    .unwrap();
    approve_capsule_for_local_enclave_at_trust_store_path(
        &cap2,
        &enclave_a,
        &keys.trust_store_path,
        &keys.ent_a_app,
        "approve sealed v2",
    )
    .unwrap();
    let upd2 = update_for_local_enclave_with_options_at_trust_store_path(
        &cap2,
        &enclave_a,
        &keys.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            policy: OfflineVerificationPolicy {
                require_sealed: true,
                ..OfflineVerificationPolicy::default()
            },
            recipient_provider: Some(&keys.ent_a_rcpt_2),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap();
    assert_eq!(upd2.deployment.release_sequence, 2);
    assert_eq!(upd2.deployment.capsule_digest, summary2.capsule_digest);

    // Anti-rollback: attempting to deploy or update back to sealed v1 fails closed!
    let rb_err = deploy_for_local_enclave_with_options_at_trust_store_path(
        &summary1.capsule_digest,
        &enclave_a,
        &keys.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            policy: OfflineVerificationPolicy {
                require_sealed: true,
                ..OfflineVerificationPolicy::default()
            },
            recipient_provider: Some(&keys.ent_a_rcpt_1),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(rb_err, NsepError::AntiRollbackViolation(_)));
}

#[test]
fn recipient_revocation_and_rotation_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let keys = setup_keys(root);

    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("data.bin"), b"secret payload").unwrap();

    // Sealed only for `ent_a_rcpt_1`.
    let cap_single = root.join("cap-single");
    pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src.clone(),
                output_dir: cap_single.clone(),
                application_id: "rot-app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: demo_reqs("data.bin"),
            },
            sealing_enabled: true,
            recipients: vec![keys.ent_a_rcpt_1.trusted_record()],
            sbom: PackSbomMode::None,
            provenance: None,
        },
        &keys.vendor_rel,
    )
    .unwrap();

    // Sealed for BOTH `[ent_a_rcpt_1, ent_a_rcpt_2]` during transition.
    let cap_dual = root.join("cap-dual");
    pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src.clone(),
                output_dir: cap_dual.clone(),
                application_id: "rot-app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.1".to_string(),
                release_sequence: 2,
                execution_requirements: demo_reqs("data.bin"),
            },
            sealing_enabled: true,
            recipients: vec![
                keys.ent_a_rcpt_1.trusted_record(),
                keys.ent_a_rcpt_2.trusted_record(),
            ],
            sbom: PackSbomMode::None,
            provenance: None,
        },
        &keys.vendor_rel,
    )
    .unwrap();

    // Revoke `ent_a_rcpt_1` in TrustStore.
    let revoked_store = TrustStore::update_at_path(&keys.trust_store_path, |store| {
        let rec = store.revoke_recipient("ent-a-rcpt-1", "key rotation completed")?;
        assert!(matches!(
            rec.status,
            RecipientKeyStatus::Revoked { generation: 1, .. }
        ));
        Ok(())
    })
    .unwrap();

    // Packaging for the revoked key fails closed!
    let mut rev_rec = keys.ent_a_rcpt_1.trusted_record();
    rev_rec.status = RecipientKeyStatus::Revoked {
        reason: "revoked".to_string(),
        generation: 1,
    };
    assert!(pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src,
                output_dir: root.join("cap-bad"),
                application_id: "rot-app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.2".to_string(),
                release_sequence: 3,
                execution_requirements: demo_reqs("data.bin"),
            },
            sealing_enabled: true,
            recipients: vec![rev_rec],
            sbom: PackSbomMode::None,
            provenance: None,
        },
        &keys.vendor_rel,
    )
    .is_err());

    // Verifying `cap_single` with revoked provider `ent_a_rcpt_1` fails closed!
    let unwrap_err = verify_capsule_with_policy(
        &cap_single,
        &revoked_store,
        None,
        Some(&keys.ent_a_rcpt_1),
        &OfflineVerificationPolicy {
            require_sealed: true,
            require_recipient_unwrap: true,
            ..OfflineVerificationPolicy::default()
        },
        &ResourceLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(unwrap_err, NsepError::TrustViolation(_)));

    // Verifying `cap_dual` with NEW active `ent_a_rcpt_2` succeeds cleanly!
    let ok_dual = verify_capsule_with_policy(
        &cap_dual,
        &revoked_store,
        None,
        Some(&keys.ent_a_rcpt_2),
        &OfflineVerificationPolicy {
            require_sealed: true,
            require_recipient_unwrap: true,
            ..OfflineVerificationPolicy::default()
        },
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        ok_dual.verification_report.recipient_access,
        RecipientAccessState::UnwrappedVerified { ref recipient_key_id, .. } if recipient_key_id == "ent-a-rcpt-2"
    ));
}

#[test]
fn policy_require_sealed_rejects_v1_and_unsealed_v2_and_detects_tampering() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let keys = setup_keys(root);
    let store = TrustStore::load_from_path(&keys.trust_store_path).unwrap();

    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("bin.sh"), "#!/bin/sh\necho hi\n").unwrap();

    // 1. `nsep/v0.1` plaintext capsule rejected when `require_sealed = true`.
    let cap_v1 = root.join("cap-v1");
    pack_capsule(
        &PackRequest {
            source_dir: src.clone(),
            output_dir: cap_v1.clone(),
            application_id: "app".to_string(),
            vendor_id: "acme-ai".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: demo_reqs("bin.sh"),
        },
        &keys.vendor_rel,
    )
    .unwrap();
    let err_v1 = verify_capsule_with_policy(
        &cap_v1,
        &store,
        None,
        None,
        &OfflineVerificationPolicy {
            require_sealed: true,
            ..OfflineVerificationPolicy::default()
        },
        &ResourceLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err_v1, NsepError::SealingError(_)));

    // 2. Unsealed `nsep/v0.2` capsule rejected when `require_sealed = true`.
    let cap_v2_pt = root.join("cap-v2-pt");
    pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src.clone(),
                output_dir: cap_v2_pt.clone(),
                application_id: "app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: demo_reqs("bin.sh"),
            },
            sealing_enabled: false,
            recipients: Vec::new(),
            sbom: PackSbomMode::LocalFileInventory,
            provenance: None,
        },
        &keys.vendor_rel,
    )
    .unwrap();
    let err_v2_pt = verify_capsule_with_policy(
        &cap_v2_pt,
        &store,
        None,
        None,
        &OfflineVerificationPolicy {
            require_sealed: true,
            ..OfflineVerificationPolicy::default()
        },
        &ResourceLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err_v2_pt, NsepError::SealingError(_)));

    // 3. Valid sealed capsule tampering cases.
    let cap_sealed = root.join("cap-sealed");
    pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src,
                output_dir: cap_sealed.clone(),
                application_id: "app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: demo_reqs("bin.sh"),
            },
            sealing_enabled: true,
            recipients: vec![keys.ent_a_rcpt_1.trusted_record()],
            sbom: PackSbomMode::None,
            provenance: None,
        },
        &keys.vendor_rel,
    )
    .unwrap();

    let v_ok = verify_capsule_with_policy(
        &cap_sealed,
        &store,
        None,
        None,
        &OfflineVerificationPolicy {
            require_sealed: true,
            ..OfflineVerificationPolicy::default()
        },
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        v_ok.verification_report.sealing,
        SealingVerificationState::SealedCiphertextVerified {
            ref cipher_suite,
            recipient_count: 1,
            ..
        } if cipher_suite == SEALING_CIPHER_SUITE_HPKE_XCHACHA20
    ));

    // Mixing `payload/` alongside `sealed/` must fail closed.
    let cap_mixed = root.join("cap-mixed");
    copy_dir_recursive(&cap_sealed, &cap_mixed);
    fs::create_dir_all(cap_mixed.join("payload/sha256")).unwrap();
    assert!(verify_capsule_with_policy(
        &cap_mixed,
        &store,
        None,
        None,
        &OfflineVerificationPolicy::default(),
        &ResourceLimits::default(),
    )
    .is_err());

    // Tampering ciphertext byte inside `sealed/sha256/*` must fail integrity check BEFORE unwrap.
    let cap_tampered_ct = root.join("cap-tamper-ct");
    copy_dir_recursive(&cap_sealed, &cap_tampered_ct);
    let ct_blob_path = fs::read_dir(cap_tampered_ct.join("sealed/sha256"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let mut ct_bytes = fs::read(&ct_blob_path).unwrap();
    ct_bytes[0] ^= 0x5a;
    fs::write(&ct_blob_path, &ct_bytes).unwrap();
    let err_ct = verify_capsule_with_policy(
        &cap_tampered_ct,
        &store,
        None,
        Some(&keys.ent_a_rcpt_1),
        &OfflineVerificationPolicy::default(),
        &ResourceLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err_ct, NsepError::IntegrityFailure(_)));

    // Tampering `manifest.cbor` must fail DSSE signature verification BEFORE recipient unwrap.
    let cap_tampered_m = root.join("cap-tamper-m");
    copy_dir_recursive(&cap_sealed, &cap_tampered_m);
    let mut m_bytes = fs::read(cap_tampered_m.join("manifest.cbor")).unwrap();
    m_bytes[0] ^= 0xff;
    fs::write(cap_tampered_m.join("manifest.cbor"), &m_bytes).unwrap();
    assert!(verify_capsule_with_policy(
        &cap_tampered_m,
        &store,
        None,
        Some(&keys.ent_a_rcpt_1),
        &OfflineVerificationPolicy::default(),
        &ResourceLimits::default(),
    )
    .is_err());
}

#[test]
fn trust_store_v2_and_recipient_custody_security_invariants() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let prov = LocalSoftwareRecipientKeyProvider::generate("rk-1", "enterprise-1").unwrap();
    assert_eq!(prov.assurance(), KeyCustodyAssurance::SimulatedSoftware);
    assert!(!prov.assurance().is_hardware_backed());
    let dbg_str = format!("{prov:?}");
    assert!(dbg_str.contains("[REDACTED]"));

    let key_path = root.join("rcpt.key.json");
    prov.save_to_path(&key_path).unwrap();
    let loaded = LocalSoftwareRecipientKeyProvider::load_from_path(&key_path).unwrap();
    assert_eq!(loaded.public_key_bytes(), prov.public_key_bytes());

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let perm_path = root.join("perm.key.json");
        prov.save_to_path(&perm_path).unwrap();
        fs::set_permissions(&perm_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            LocalSoftwareRecipientKeyProvider::load_from_path(&perm_path).unwrap_err(),
            NsepError::KeyError(_)
        ));

        let sym_path = root.join("sym.key.json");
        symlink(&key_path, &sym_path).unwrap();
        assert!(matches!(
            LocalSoftwareRecipientKeyProvider::load_from_path(&sym_path).unwrap_err(),
            NsepError::UnsafePath(_)
        ));
    }

    // Legacy v0.1 TrustStore containing `recipients` must fail closed.
    let v1_with_recipients = serde_json::json!({
        "format_version": TRUST_STORE_FORMAT_VERSION,
        "nectrra": { "protocol_version": "nsep/v0.1", "publisher": "NECTRRA" },
        "keys": [],
        "recipients": [prov.trusted_record()],
    });
    assert!(matches!(
        TrustStore::from_json_bytes(&serde_json::to_vec(&v1_with_recipients).unwrap()).unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    // Reject duplicate key_id across keys and recipients, duplicate X25519 key, and non-Enterprise recipient.
    let mut ts = TrustStore::new();
    let signing_k = LocalSoftwareKeyProvider::generate(
        "shared-id",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-1",
    )
    .unwrap();
    ts.add_key(signing_k.trusted_record()).unwrap();
    let dup_id_rcpt = TrustedRecipientKeyRecord {
        key_id: "shared-id".to_string(),
        ..prov.trusted_record()
    };
    assert!(matches!(
        ts.add_recipient(dup_id_rcpt).unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    ts.add_recipient(prov.trusted_record()).unwrap();
    let dup_pk_rcpt = TrustedRecipientKeyRecord {
        key_id: "rk-alias".to_string(),
        entity_id: "enterprise-2".to_string(),
        ..prov.trusted_record()
    };
    assert!(matches!(
        ts.add_recipient(dup_pk_rcpt).unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    let prov2 = LocalSoftwareRecipientKeyProvider::generate("rk-nectrra", "NECTRRA").unwrap();
    let nectrra_rcpt = TrustedRecipientKeyRecord {
        domain: TrustDomain::Nectrra,
        algorithm: RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA.to_string(),
        ..prov2.trusted_record()
    };
    assert!(matches!(
        ts.add_recipient(nectrra_rcpt).unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    // Orphan recovery handles an unreferenced stale `.import-tmp-*` safely after failed/interrupted import.
    let enclave = root.join("enclave");
    LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "enterprise-1", "edge-1").unwrap();
    fs::create_dir_all(enclave.join("capsules/.import-tmp-orphan")).unwrap();
    let rec = recover_imported_capsules(&enclave, &ts).unwrap();
    assert_eq!(rec.removed_temp_dirs, 1);
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target);
        } else {
            fs::copy(&p, &target).unwrap();
        }
    }
}
