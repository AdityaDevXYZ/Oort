//! Adversarial regression tests for AUDIT-002:
//! TrustStore global uniqueness invariants, malformed trust store fail-closed behavior,
//! and cryptographic signer-to-record binding without key_id lookup.

use std::fs;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dsse::Envelope;
use nsep_core::capsule::{approve_capsule, pack_capsule, verify_capsule, PackRequest};
use nsep_core::error::NsepError;
use nsep_core::manifest::{ExecutionRequirements, ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2};
use nsep_core::providers::{
    EnclaveIdentityProvider, KeyCustodyProvider, LocalSoftwareEnclaveIdentityProvider,
    LocalSoftwareKeyProvider,
};
use nsep_core::signing::{verify_dsse_with_candidates, CAPSULE_MANIFEST_PAYLOAD_TYPE};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore, TrustedKeyRecord};
use tempfile::TempDir;

fn gen_key(
    key_id: &str,
    domain: TrustDomain,
    role: KeyRole,
    entity_id: &str,
) -> LocalSoftwareKeyProvider {
    LocalSoftwareKeyProvider::generate(key_id, domain, role, entity_id).expect("generate key")
}

#[test]
fn trust_store_load_rejects_duplicate_key_id_with_different_pubkeys() {
    let tmp = TempDir::new().unwrap();
    let vendor_a = gen_key(
        "shared-kid",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-a",
    );
    let vendor_b = gen_key(
        "shared-kid",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-b",
    );

    let malformed = TrustStore {
        keys: vec![vendor_a.trusted_record(), vendor_b.trusted_record()],
        ..TrustStore::new()
    };
    let path = tmp.path().join("malformed-trust.json");
    // Write raw JSON directly to simulate a hand-crafted / tampered trust-store file on disk.
    fs::write(&path, serde_json::to_vec_pretty(&malformed).unwrap()).unwrap();

    let err = TrustStore::load_from_path(&path)
        .expect_err("load_from_path must reject duplicate key_id across records");
    assert!(matches!(err, NsepError::TrustViolation(_)));

    // Direct serde_json deserialization must also fail closed.
    let bytes = fs::read(&path).unwrap();
    assert!(serde_json::from_slice::<TrustStore>(&bytes).is_err());
}

#[test]
fn trust_store_add_key_rejects_duplicate_key_id_across_domains_and_roles() {
    let vendor_a = gen_key(
        "same-id",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-a",
    );
    let ent_app = gen_key(
        "same-id",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "ent-alpha",
    );

    let mut store = TrustStore::new();
    store.add_key(vendor_a.trusted_record()).unwrap();
    let err = store
        .add_key(ent_app.trusted_record())
        .expect_err("duplicate key_id must fail even across distinct domains/roles");
    assert!(matches!(err, NsepError::TrustViolation(_)));
}

#[test]
fn trust_store_save_refuses_to_persist_invalid_store() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("refused-store.json");

    let vendor_a = gen_key(
        "dup",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-a",
    );
    let vendor_b = gen_key(
        "dup",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-b",
    );
    let invalid = TrustStore {
        keys: vec![vendor_a.trusted_record(), vendor_b.trusted_record()],
        ..TrustStore::new()
    };

    let err = invalid
        .save_to_path(&path)
        .expect_err("save_to_path must refuse invalid TrustStore");
    assert!(matches!(err, NsepError::TrustViolation(_)));
    assert!(
        !path.exists(),
        "invalid TrustStore file must not be created on disk"
    );
}

#[test]
fn rejects_duplicate_public_key_across_identities_roles_or_aliases() {
    let tmp = TempDir::new().unwrap();
    let vendor_key = gen_key(
        "v-orig",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-a",
    );
    let pub_b64 = STANDARD.encode(vendor_key.public_key_bytes());

    // 1. Same public key under another vendor entity via add_key.
    let mut store = TrustStore::new();
    store.add_key(vendor_key.trusted_record()).unwrap();
    let alias_other_vendor = TrustedKeyRecord {
        key_id: "v-alias".to_string(),
        domain: TrustDomain::Vendor,
        role: KeyRole::VendorRelease,
        entity_id: "vendor-b".to_string(),
        public_key_b64: pub_b64.clone(),
        active: true,
    };
    assert!(matches!(
        store.add_key(alias_other_vendor.clone()).unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    // 2. Same public key reused across EnterpriseApproval role.
    let cross_role = TrustedKeyRecord {
        key_id: "ent-reused".to_string(),
        domain: TrustDomain::Enterprise,
        role: KeyRole::EnterpriseApproval,
        entity_id: "ent-alpha".to_string(),
        public_key_b64: pub_b64,
        active: true,
    };
    assert!(matches!(
        store.add_key(cross_role.clone()).unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    // 3. Same public key in a file loaded via load_from_path (even if one record is inactive).
    let mut inactive_orig = vendor_key.trusted_record();
    inactive_orig.active = false;
    let file_store = TrustStore {
        keys: vec![inactive_orig, cross_role],
        ..TrustStore::new()
    };
    let path = tmp.path().join("dup-pubkey.json");
    fs::write(&path, serde_json::to_vec_pretty(&file_store).unwrap()).unwrap();
    assert!(matches!(
        TrustStore::load_from_path(&path).unwrap_err(),
        NsepError::TrustViolation(_)
    ));
}

#[test]
fn rejects_non_canonical_base64_and_invalid_identifiers_in_trust_store() {
    let k = gen_key(
        "v-1",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-a",
    );
    let mut rec = k.trusted_record();
    // Append whitespace/non-canonical trailing character check.
    rec.public_key_b64 = format!(" {} ", rec.public_key_b64);
    assert!(rec.validate().is_err());

    let mut bad_id_rec = k.trusted_record();
    bad_id_rec.key_id = "../escape".to_string();
    assert!(matches!(
        bad_id_rec.validate().unwrap_err(),
        NsepError::TrustViolation(_)
    ));
}

#[test]
fn colliding_key_id_malformed_store_fails_closed_and_never_misattributes_vendor_b_to_vendor_a() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    // Vendor A and Vendor B happen to share colliding key_id "shared-key".
    let vendor_a = gen_key(
        "shared-key",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-a",
    );
    let vendor_b = gen_key(
        "shared-key",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-b",
    );

    // Pack a capsule claiming `vendor_id: "vendor-a"` and sign it with Vendor B's key
    // (or Vendor B signs a capsule claiming vendor-a? Note `pack_capsule` enforces entity match,
    // so an attacker signs vendor-a's manifest.cbor directly using Vendor B's key!).
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("app.txt"), b"hello").unwrap();
    let cap = root.join("cap");
    pack_capsule(
        &PackRequest {
            source_dir: src,
            output_dir: cap.clone(),
            application_id: "demo-app".to_string(),
            vendor_id: "vendor-a".to_string(),
            application_version: "0.1.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(None),
        },
        &vendor_a,
    )
    .unwrap();

    // Replace signatures/vendor.dsse.json with a signature created by Vendor B's private key
    // (carrying colliding keyid "shared-key") over vendor-a's manifest.cbor!
    let manifest_bytes = fs::read(cap.join("manifest.cbor")).unwrap();
    let forged_env = nsep_core::signing::sign_bytes_dsse(
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        &manifest_bytes,
        &vendor_b,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
    )
    .unwrap();
    fs::write(
        cap.join("signatures").join("vendor.dsse.json"),
        serde_json::to_vec_pretty(&forged_env).unwrap(),
    )
    .unwrap();

    // 1. Even if a TrustStore struct was deliberately constructed in memory bypassing add_key,
    //    verify_capsule -> TrustStore::validate() fails closed with TrustViolation.
    let malformed_store = TrustStore {
        keys: vec![vendor_a.trusted_record(), vendor_b.trusted_record()],
        ..TrustStore::new()
    };
    let err = verify_capsule(&cap, &malformed_store, false)
        .expect_err("malformed trust store with colliding key_ids must fail closed");
    assert!(matches!(err, NsepError::TrustViolation(_)));

    // 2. Furthermore, testing verify_dsse_with_candidates directly on the colliding candidate slice
    //    proves cryptographic attribution ALWAYS binds to Vendor B's record (never Vendor A's).
    let rec_a = vendor_a.trusted_record();
    let ver_a = rec_a.validate().unwrap();
    let rec_b = vendor_b.trusted_record();
    let ver_b = rec_b.validate().unwrap();
    let candidates = vec![(rec_a, ver_a), (rec_b, ver_b)];

    let env =
        Envelope::from_json(&fs::read(cap.join("signatures").join("vendor.dsse.json")).unwrap())
            .unwrap();
    let artifact = verify_dsse_with_candidates(
        &env,
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        &candidates,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        None,
    )
    .expect("candidate list should verify against vendor_b");

    assert_eq!(artifact.accepted_records.len(), 1);
    assert_eq!(
        artifact.accepted_records[0].entity_id, "vendor-b",
        "signature verified by vendor-b must NEVER be attributed to vendor-a"
    );

    // And filtering specifically for expected_entity_id = Some("vendor-a") rejects Vendor B's signature!
    let err_a = verify_dsse_with_candidates(
        &env,
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        &candidates,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        Some("vendor-a"),
    )
    .expect_err("vendor-b signature must not verify when vendor-a entity is required");
    assert!(matches!(err_a, NsepError::Dsse(_)));
}

#[test]
fn valid_vendor_signature_and_enterprise_approval_verify_and_reject_mismatched_approval_key_id() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let vendor = gen_key("v-1", TrustDomain::Vendor, KeyRole::VendorRelease, "acme");
    let ent_1 = gen_key(
        "ent-1",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "enclave-one",
    );
    let ent_2 = gen_key(
        "ent-2",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "enclave-one",
    );

    let mut store = TrustStore::new();
    store.add_key(vendor.trusted_record()).unwrap();
    store.add_key(ent_1.trusted_record()).unwrap();
    store.add_key(ent_2.trusted_record()).unwrap();

    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    let cap = root.join("cap");
    pack_capsule(
        &PackRequest {
            source_dir: src,
            output_dir: cap.clone(),
            application_id: "demo".to_string(),
            vendor_id: "acme".to_string(),
            application_version: "0.1.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(Some(
                "run.sh".to_string(),
            )),
        },
        &vendor,
    )
    .unwrap();

    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &root.join("enclave-one"),
        "enclave-one",
        "enclave-one",
    )
    .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();

    // Valid vendor + valid enterprise approval verifies cleanly.
    approve_capsule(&cap, &store, &ent_1, &target_id, "valid approval").unwrap();
    let verified = verify_capsule(&cap, &store, true).expect("valid dual-authority verifies");
    assert_eq!(verified.vendor_signers[0].key_id, "v-1");
    assert_eq!(verified.verified_approvals[0].1[0].key_id, "ent-1");

    // An approval signed by ent_1 falsely claiming `approved_by_key_id: "ent-2"` must be rejected.
    let forged_approval = nsep_core::manifest::EnterpriseApproval {
        schema_version: ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2.to_string(),
        protocol_version: nsep_core::NSEP_PROTOCOL_VERSION.to_string(),
        capsule_digest: verified.capsule_digest,
        manifest_sha256: verified.manifest_sha256,
        application_id: "demo".to_string(),
        vendor_id: "acme".to_string(),
        application_version: "0.1.0".to_string(),
        release_sequence: 1,
        enterprise_id: "enclave-one".to_string(),
        approved_by_key_id: "ent-2".to_string(),
        enclave_id: target_id.enclave_id,
        enclave_identity_key_id: target_id.identity_key_id,
        enclave_identity_public_key_sha256: target_id.identity_public_key_sha256,
        enclave_identity_generation: target_id.identity_generation,
        enclave_identity_assurance: target_id.assurance,
        note: "mismatched key id claim".to_string(),
    };
    let (_cbor, bad_env) = nsep_core::signing::sign_cbor_dsse(
        nsep_core::signing::ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        &forged_approval,
        &ent_1,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )
    .unwrap();
    fs::write(
        cap.join("approvals").join("enterprise-ent-1.dsse.json"),
        serde_json::to_vec_pretty(&bad_env).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        verify_capsule(&cap, &store, true).unwrap_err(),
        NsepError::TrustViolation(_)
    ));
}
