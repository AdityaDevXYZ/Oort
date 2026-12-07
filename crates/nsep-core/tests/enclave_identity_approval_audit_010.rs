//! Adversarial security regression tests for AUDIT-010:
//! Cryptographic OORT enclave instance identity model, persistence, rotation,
//! versioned enclave-bound EnterpriseApproval schema, legacy v1 non-authorizing handling,
//! cross-enclave rejection, and lifecycle/recovery trust-boundary enforcement.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dsse::Envelope;
use nsep_core::capsule::{
    approve_capsule, pack_capsule, verify_capsule, verify_capsule_against_identity_with_limits,
    verify_capsule_for_enclave, PackRequest,
};
use nsep_core::cbor::sha256_prefixed;
use nsep_core::control_plane::{
    active_release_floor, deploy_capsule, import_capsule, load_active_deployment,
    load_active_deployment_for_enclave, load_imported_capsule, recover_active_deployment,
    update_capsule,
};
use nsep_core::error::{NsepError, Result};
use nsep_core::limits::ResourceLimits;
use nsep_core::manifest::{
    EnterpriseApproval, ExecutionRequirements, LegacyEnterpriseApprovalV1,
    ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2,
};
use nsep_core::metering::{metering_scope_id, UsageLedger};
use nsep_core::providers::{
    AntiRollbackStore, EnclaveIdentityAssurance, EnclaveIdentityProvider, EnclaveInstanceIdentity,
    FileAntiRollbackStore, KeyCustodyProvider, LocalSoftwareEnclaveIdentityProvider,
    LocalSoftwareKeyProvider, MemoryEnforcementCapability, NetworkIsolationCapability,
    RuntimeAttestationCapability, RuntimeCapabilities, RuntimeSimulationKind,
    SimulatedAttestationProvider, SimulatedWorkloadRuntime, WorkloadRuntime,
    ENCLAVE_IDENTITY_FORMAT_VERSION,
};
use nsep_core::signing::{
    inspect_dsse_preview_json, sign_cbor_dsse, ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE,
    ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::{NSEP_PROTOCOL_VERSION, SIMULATED_MARKER};
use tempfile::TempDir;

struct Audit010Fixture {
    _tmp: TempDir,
    root: PathBuf,
    vendor_a: LocalSoftwareKeyProvider,
    vendor_b: LocalSoftwareKeyProvider,
    ent_a: LocalSoftwareKeyProvider,
    ent_b: LocalSoftwareKeyProvider,
    ent_metering: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl Audit010Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vendor_a = LocalSoftwareKeyProvider::generate(
            "vendor-a-010",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-alpha",
        )
        .unwrap();
        let vendor_b = LocalSoftwareKeyProvider::generate(
            "vendor-b-010",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-beta",
        )
        .unwrap();
        let ent_a = LocalSoftwareKeyProvider::generate(
            "ent-a-010",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-org-alpha",
        )
        .unwrap();
        let ent_b = LocalSoftwareKeyProvider::generate(
            "ent-b-010",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-org-beta",
        )
        .unwrap();
        let ent_metering = LocalSoftwareKeyProvider::generate(
            "ent-mtr-010",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "ent-org-alpha",
        )
        .unwrap();

        let mut trust_store = TrustStore::new();
        trust_store.add_key(vendor_a.trusted_record()).unwrap();
        trust_store.add_key(vendor_b.trusted_record()).unwrap();
        trust_store.add_key(ent_a.trusted_record()).unwrap();
        trust_store.add_key(ent_b.trusted_record()).unwrap();
        trust_store.add_key(ent_metering.trusted_record()).unwrap();

        Self {
            _tmp: tmp,
            root,
            vendor_a,
            vendor_b,
            ent_a,
            ent_b,
            ent_metering,
            trust_store,
        }
    }

    fn pack_cap(
        &self,
        name: &str,
        vendor: &LocalSoftwareKeyProvider,
        vendor_id: &str,
        app_id: &str,
        version: &str,
        seq: u64,
    ) -> (PathBuf, String) {
        let src = self.root.join(format!("src-{name}"));
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("run.sh"),
            format!("#!/bin/sh\necho \"audit-010-{name}-v{version}\"\n"),
        )
        .unwrap();
        let cap = self.root.join(format!("cap-{name}"));
        let packed = pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: app_id.to_string(),
                vendor_id: vendor_id.to_string(),
                application_version: version.to_string(),
                release_sequence: seq,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "run.sh".to_string(),
                )),
            },
            vendor,
        )
        .unwrap();
        (cap, packed.capsule_digest)
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            fs::copy(entry.path(), &dst_path).unwrap();
        }
    }
}

/// Test-only EnclaveIdentityProvider claiming `HardwareBacked` without real hardware.
struct MockHardwareBackedIdentityProvider {
    pub_record: EnclaveInstanceIdentity,
    signing_key: ed25519_dalek::SigningKey,
}

impl MockHardwareBackedIdentityProvider {
    fn new(enterprise_id: &str, enclave_id: &str) -> Self {
        let seed = [0x42u8; 32];
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pub_bytes = sk.verifying_key().to_bytes();
        let fp = sha256_prefixed(&pub_bytes);
        Self {
            pub_record: EnclaveInstanceIdentity {
                format_version: ENCLAVE_IDENTITY_FORMAT_VERSION.to_string(),
                simulated: false,
                notice: "TEST-ONLY MOCK HARDWARE IDENTITY".to_string(),
                enterprise_id: enterprise_id.to_string(),
                enclave_id: enclave_id.to_string(),
                identity_key_id: "hw-mock-1".to_string(),
                identity_public_key_b64: STANDARD.encode(pub_bytes),
                identity_public_key_sha256: fp,
                identity_generation: 1,
                assurance: EnclaveIdentityAssurance::HardwareBacked,
            },
            signing_key: sk,
        }
    }
}

impl EnclaveIdentityProvider for MockHardwareBackedIdentityProvider {
    fn instance_identity(&self) -> Result<EnclaveInstanceIdentity> {
        Ok(self.pub_record.clone())
    }

    fn assurance_level(&self) -> EnclaveIdentityAssurance {
        EnclaveIdentityAssurance::HardwareBacked
    }

    fn is_simulated(&self) -> bool {
        false
    }

    fn sign_challenge(&self, challenge: &[u8]) -> Result<Vec<u8>> {
        use ed25519_dalek::Signer;
        Ok(self.signing_key.sign(challenge).to_bytes().to_vec())
    }
}

/// Test runtime asserting a specific wrong `expected_enclave_id` to verify override defense.
struct MismatchedExpectedEnclaveRuntime {
    expected_enclave_id: String,
}

impl WorkloadRuntime for MismatchedExpectedEnclaveRuntime {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            runtime_id: "mismatched-expected-runtime".to_string(),
            expected_enclave_id: Some(self.expected_enclave_id.clone()),
            simulation: RuntimeSimulationKind::Simulated,
            attestation: RuntimeAttestationCapability::SimulatedOnly,
            network_isolation: NetworkIsolationCapability::None,
            memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
        }
    }

    fn deploy_and_run(
        &self,
        _spec: &nsep_core::providers::DeploymentSpec,
    ) -> Result<nsep_core::providers::DeploymentExecutionResult> {
        panic!("runtime with mismatched expected_enclave_id must never execute");
    }

    fn is_simulated(&self) -> bool {
        true
    }
}

#[test]
fn enclave_identity_initialization_persistence_permissions_and_conflict_handling() {
    let fx = Audit010Fixture::new();

    // 1. Initial enclave identity creation.
    let enc_a_dir = fx.root.join("enclave-a");
    let prov_a1 =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enc_a_dir, "ent-org-alpha", "enclave-a")
            .unwrap();
    let id_a1 = prov_a1.instance_identity().unwrap();
    assert_eq!(id_a1.format_version, ENCLAVE_IDENTITY_FORMAT_VERSION);
    assert!(id_a1.simulated);
    assert!(id_a1.notice.contains(SIMULATED_MARKER));
    assert_eq!(id_a1.assurance, EnclaveIdentityAssurance::SimulatedSoftware);
    assert_eq!(id_a1.identity_generation, 1);
    assert!(id_a1.identity_public_key_sha256.starts_with("sha256:"));
    assert_eq!(id_a1.identity_public_key_sha256.len(), 7 + 64);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::symlink_metadata(enc_a_dir.join("identity"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode & 0o077, 0);
        let key_mode =
            fs::symlink_metadata(enc_a_dir.join("identity").join("enclave_identity.key.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
        assert_eq!(key_mode, 0o600);
    }

    // 2. Identity persistence across process restarts (reload yields exact same identity & keypair).
    let prov_a_reloaded =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enc_a_dir).unwrap();
    let id_reloaded = prov_a_reloaded.instance_identity().unwrap();
    assert_eq!(id_reloaded, id_a1);
    let challenge = b"audit-010-restart-stability";
    let sig = prov_a_reloaded.sign_challenge(challenge).unwrap();
    id_a1.verify_signature(challenge, &sig).unwrap();

    // 6. Same human-readable enclave_id on two separate instances produces distinct keys & fingerprints!
    let enc_a_clone_name = fx.root.join("enclave-other-same-name");
    let prov_same_name = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enc_a_clone_name,
        "ent-org-alpha",
        "enclave-a",
    )
    .unwrap();
    let id_same_name = prov_same_name.instance_identity().unwrap();
    assert_eq!(id_same_name.enclave_id, id_a1.enclave_id);
    assert_ne!(
        id_same_name.identity_public_key_sha256,
        id_a1.identity_public_key_sha256
    );
    assert_ne!(id_same_name.identity_key_id, id_a1.identity_key_id);

    // 8. Identity initialization conflict handling:
    // Re-initializing an initialized enclave fails closed without altering existing identity.
    assert!(matches!(
        LocalSoftwareEnclaveIdentityProvider::initialize(&enc_a_dir, "ent-org-alpha", "enclave-b")
            .unwrap_err(),
        NsepError::TrustViolation(_)
    ));
    assert_eq!(
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enc_a_dir)
            .unwrap()
            .instance_identity()
            .unwrap(),
        id_a1
    );

    // Pre-existing conflicting pub file blocks initialization fail-closed without overwriting it.
    let enc_conflict = fx.root.join("enclave-conflict-pub");
    fs::create_dir_all(enc_conflict.join("identity")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            enc_conflict.join("identity"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    fs::write(
        enc_conflict
            .join("identity")
            .join("enclave_identity.pub.json"),
        b"conflict-sentinel",
    )
    .unwrap();
    assert!(matches!(
        LocalSoftwareEnclaveIdentityProvider::initialize(
            &enc_conflict,
            "ent-org-alpha",
            "enclave-c"
        )
        .unwrap_err(),
        NsepError::TrustViolation(_)
    ));
    assert_eq!(
        fs::read(
            enc_conflict
                .join("identity")
                .join("enclave_identity.pub.json")
        )
        .unwrap(),
        b"conflict-sentinel"
    );

    // Concurrent race initialization: exactly one thread initializes cleanly; all others fail cleanly!
    let enc_race = Arc::new(fx.root.join("enclave-race"));
    let threads = 6usize;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for _ in 0..threads {
        let dir = Arc::clone(&enc_race);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            LocalSoftwareEnclaveIdentityProvider::initialize(&dir, "ent-org-alpha", "race-enclave")
                .map(|p| p.instance_identity().unwrap())
        }));
    }
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let successes: Vec<_> = results.into_iter().filter_map(|r| r.ok()).collect();
    assert_eq!(
        successes.len(),
        1,
        "at most one concurrent initializer may succeed"
    );
    let loaded_race = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enc_race)
        .unwrap()
        .instance_identity()
        .unwrap();
    assert_eq!(loaded_race, successes[0]);
}

#[test]
fn enclave_identity_corruption_missing_fingerprint_and_assurance_separation() {
    let fx = Audit010Fixture::new();

    // 4. Missing identity fails closed everywhere (never auto-initializes).
    let missing_enclave = fx.root.join("missing-enclave");
    fs::create_dir_all(&missing_enclave).unwrap();
    assert!(matches!(
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&missing_enclave).unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    // Create valid baseline enclave to copy and corrupt per fault scenario.
    let clean_enclave = fx.root.join("clean-base");
    let clean_prov = LocalSoftwareEnclaveIdentityProvider::initialize(
        &clean_enclave,
        "ent-org-alpha",
        "enclave-clean",
    )
    .unwrap();
    let clean_id = clean_prov.instance_identity().unwrap();

    // 3a. Missing pub.json while key.json exists fails closed.
    let miss_pub = fx.root.join("miss-pub");
    copy_dir_recursive(&clean_enclave, &miss_pub);
    fs::remove_file(miss_pub.join("identity").join("enclave_identity.pub.json")).unwrap();
    assert!(LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&miss_pub).is_err());

    // 3b. Missing key.json while pub.json exists fails closed.
    let miss_key = fx.root.join("miss-key");
    copy_dir_recursive(&clean_enclave, &miss_key);
    fs::remove_file(miss_key.join("identity").join("enclave_identity.key.json")).unwrap();
    assert!(LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&miss_key).is_err());

    // 3c. Corrupt JSON in key.json & pub.json fails closed.
    let corrupt_pub = fx.root.join("corrupt-pub");
    copy_dir_recursive(&clean_enclave, &corrupt_pub);
    fs::write(
        corrupt_pub
            .join("identity")
            .join("enclave_identity.pub.json"),
        b"{not valid json",
    )
    .unwrap();
    assert!(LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&corrupt_pub).is_err());

    let corrupt_key = fx.root.join("corrupt-key");
    copy_dir_recursive(&clean_enclave, &corrupt_key);
    fs::write(
        corrupt_key
            .join("identity")
            .join("enclave_identity.key.json"),
        b"{corrupt",
    )
    .unwrap();
    assert!(LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&corrupt_key).is_err());

    // 3d & 5. Tampered public key / fingerprint mismatch & weak small-order Ed25519 key rejected.
    let mut bad_fp = clean_id.clone();
    bad_fp.identity_public_key_sha256 = sha256_prefixed(b"wrong-public-key");
    assert!(bad_fp.validate().is_err());

    let mut weak_id = clean_id.clone();
    let weak_bytes = [0u8; 32]; // Ed25519 identity point (weak small-order)
    weak_id.identity_public_key_b64 = STANDARD.encode(weak_bytes);
    weak_id.identity_public_key_sha256 = sha256_prefixed(&weak_bytes);
    assert!(weak_id.validate().is_err());

    let mismatched_pub = fx.root.join("mismatch-pub");
    copy_dir_recursive(&clean_enclave, &mismatched_pub);
    let mut modified_pub = clean_id.clone();
    modified_pub.enclave_id = "enclave-tampered".to_string();
    fs::write(
        mismatched_pub
            .join("identity")
            .join("enclave_identity.pub.json"),
        serde_json::to_vec(&modified_pub).unwrap(),
    )
    .unwrap();
    assert!(LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&mismatched_pub).is_err());

    // 3e. Symlink & permissive chmod rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let perm_dir = fx.root.join("perm-bad-key");
        copy_dir_recursive(&clean_enclave, &perm_dir);
        fs::set_permissions(perm_dir.join("identity"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            perm_dir.join("identity").join("enclave_identity.key.json"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&perm_dir).is_err());

        let sym_dir = fx.root.join("sym-identity");
        copy_dir_recursive(&clean_enclave, &sym_dir);
        fs::remove_file(sym_dir.join("identity").join("enclave_identity.pub.json")).unwrap();
        symlink(
            clean_enclave
                .join("identity")
                .join("enclave_identity.pub.json"),
            sym_dir.join("identity").join("enclave_identity.pub.json"),
        )
        .unwrap();
        assert!(LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&sym_dir).is_err());
    }

    // 10. Separation of software-backed and hardware-backed assurance claims.
    let mut contra1 = clean_id.clone();
    contra1.assurance = EnclaveIdentityAssurance::HardwareBacked;
    contra1.simulated = true;
    assert!(contra1.validate().is_err());

    let mut contra2 = clean_id.clone();
    contra2.assurance = EnclaveIdentityAssurance::SimulatedSoftware;
    contra2.simulated = false;
    assert!(contra2.validate().is_err());

    // LocalSoftwareEnclaveIdentityProvider refuses identity files claiming HardwareBacked.
    let hw_claimed_dir = fx.root.join("hw-claimed-disk");
    copy_dir_recursive(&clean_enclave, &hw_claimed_dir);
    let mut key_val: serde_json::Value = serde_json::from_slice(
        &fs::read(
            hw_claimed_dir
                .join("identity")
                .join("enclave_identity.key.json"),
        )
        .unwrap(),
    )
    .unwrap();
    key_val["simulated"] = serde_json::json!(false);
    key_val["assurance"] = serde_json::json!("hardware_backed");
    fs::write(
        hw_claimed_dir
            .join("identity")
            .join("enclave_identity.key.json"),
        serde_json::to_vec(&key_val).unwrap(),
    )
    .unwrap();
    assert!(LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&hw_claimed_dir).is_err());

    // A mock HardwareBacked provider fails closed in Phase 1 (hardware custody unsupported).
    let (cap, dig) = fx.pack_cap("hw-claim", &fx.vendor_a, "vendor-alpha", "app-hw", "1.0", 1);
    let mock_hw = MockHardwareBackedIdentityProvider::new("ent-org-alpha", "enclave-clean");
    let hw_pub = mock_hw.instance_identity().unwrap();
    approve_capsule(&cap, &fx.trust_store, &fx.ent_a, &hw_pub, "hw-claim").unwrap();
    let imp_dir = fx.root.join("enclave-hw-test");
    let anti_rb = FileAntiRollbackStore::new(imp_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::new("enclave-clean").unwrap();
    import_capsule(&cap, &imp_dir, &fx.trust_store, &anti_rb).unwrap();
    assert!(matches!(
        deploy_capsule(
            &dig,
            &imp_dir,
            &fx.trust_store,
            &mock_hw,
            &att,
            &anti_rb,
            &SimulatedWorkloadRuntime
        )
        .unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    // Also an approval claiming HardwareBacked fails against SimulatedSoftware enclave!
    let sim_enclave = fx.root.join("sim-rejects-hw-approval");
    let sim_prov = LocalSoftwareEnclaveIdentityProvider::initialize(
        &sim_enclave,
        "ent-org-alpha",
        "enclave-clean",
    )
    .unwrap();
    let sim_rb = FileAntiRollbackStore::new(sim_enclave.join("anti_rollback")).unwrap();
    import_capsule(&cap, &sim_enclave, &fx.trust_store, &sim_rb).unwrap();
    assert!(matches!(
        deploy_capsule(
            &dig,
            &sim_enclave,
            &fx.trust_store,
            &sim_prov,
            &att,
            &sim_rb,
            &SimulatedWorkloadRuntime
        )
        .unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));
}

#[test]
fn enclave_identity_rotation_authentication_and_authorization_invalidation() {
    let fx = Audit010Fixture::new();
    let enclave = fx.root.join("enclave-rot");
    let id1 =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "ent-org-alpha", "enclave-r")
            .unwrap();
    let pub1 = id1.instance_identity().unwrap();

    // 7. Unauthorized / wrong-domain / wrong-role / wrong-enterprise / untrusted rotation rejected!
    assert!(LocalSoftwareEnclaveIdentityProvider::rotate_identity(
        &enclave,
        &fx.trust_store,
        &fx.vendor_a,
        "wrong domain"
    )
    .is_err());
    assert!(LocalSoftwareEnclaveIdentityProvider::rotate_identity(
        &enclave,
        &fx.trust_store,
        &fx.ent_metering,
        "wrong role"
    )
    .is_err());
    assert!(LocalSoftwareEnclaveIdentityProvider::rotate_identity(
        &enclave,
        &fx.trust_store,
        &fx.ent_b,
        "wrong enterprise"
    )
    .is_err());
    let untrusted_ent = LocalSoftwareKeyProvider::generate(
        "untrusted-rot",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "ent-org-alpha",
    )
    .unwrap();
    assert!(LocalSoftwareEnclaveIdentityProvider::rotate_identity(
        &enclave,
        &fx.trust_store,
        &untrusted_ent,
        "untrusted key"
    )
    .is_err());
    // Empty or control-character reason rejected without mutating g1.
    assert!(LocalSoftwareEnclaveIdentityProvider::rotate_identity(
        &enclave,
        &fx.trust_store,
        &fx.ent_a,
        "bad\nreason"
    )
    .is_err());
    assert_eq!(
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enclave)
            .unwrap()
            .instance_identity()
            .unwrap(),
        pub1
    );

    // 18. Issue v2 approval for g1, import capsule, then rotate g1 -> g2 -> old approval fails!
    let (cap, dig) = fx.pack_cap("rot-cap", &fx.vendor_a, "vendor-alpha", "app-rot", "1.0", 1);
    approve_capsule(&cap, &fx.trust_store, &fx.ent_a, &pub1, "approved at g1").unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let imp = import_capsule(&cap, &enclave, &fx.trust_store, &anti_rb).unwrap();

    // Verify accepted at g1.
    verify_capsule_for_enclave(&imp.enclave_capsule_dir, &fx.trust_store, &id1, true).unwrap();

    // Rotate g1 -> g2 with trusted EnterpriseApproval key.
    let id2 = LocalSoftwareEnclaveIdentityProvider::rotate_identity(
        &enclave,
        &fx.trust_store,
        &fx.ent_a,
        "annual rotation",
    )
    .unwrap();
    let pub2 = id2.instance_identity().unwrap();
    assert_eq!(pub2.identity_generation, 2);
    assert_ne!(
        pub2.identity_public_key_sha256,
        pub1.identity_public_key_sha256
    );
    assert_ne!(pub2.identity_key_id, pub1.identity_key_id);
    assert!(enclave
        .join("identity")
        .join("enclave_identity.last_rotation.dsse.json")
        .exists());

    // Old g1 approval MUST fail verification and deployment under g2!
    let att2 = SimulatedAttestationProvider::for_enclave(&pub2).unwrap();
    let rt = SimulatedWorkloadRuntime;
    assert!(matches!(
        verify_capsule_for_enclave(&imp.enclave_capsule_dir, &fx.trust_store, &id2, true)
            .unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));
    assert!(matches!(
        deploy_capsule(&dig, &enclave, &fx.trust_store, &id2, &att2, &anti_rb, &rt).unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));

    // Also passing stale g1 `id1` provider to `deploy_capsule` fails because disk holds g2!
    assert!(matches!(
        deploy_capsule(&dig, &enclave, &fx.trust_store, &id1, &att2, &anti_rb, &rt).unwrap_err(),
        NsepError::TrustViolation(_)
    ));

    // Re-approve specifically for g2 -> succeeds!
    approve_capsule(
        &imp.enclave_capsule_dir,
        &fx.trust_store,
        &fx.ent_a,
        &pub2,
        "reapproved at g2",
    )
    .unwrap();
    let dep = deploy_capsule(&dig, &enclave, &fx.trust_store, &id2, &att2, &anti_rb, &rt).unwrap();
    assert_eq!(dep.deployment.enclave_identity_generation, 2);
    assert_eq!(
        dep.deployment.enclave_identity_public_key_sha256,
        pub2.identity_public_key_sha256
    );

    // Rotate g2 -> g3 persists cleanly across reload.
    let id3 = LocalSoftwareEnclaveIdentityProvider::rotate_identity(
        &enclave,
        &fx.trust_store,
        &fx.ent_a,
        "second rotation",
    )
    .unwrap();
    assert_eq!(id3.instance_identity().unwrap().identity_generation, 3);
    assert_eq!(
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enclave)
            .unwrap()
            .instance_identity()
            .unwrap()
            .identity_generation,
        3
    );
}

#[test]
fn enterprise_approval_v2_enclave_binding_cross_enclave_and_tamper_rejection() {
    let fx = Audit010Fixture::new();

    // Two distinct enclaves owned by the SAME enterprise_id and sharing the SAME TrustStore!
    let enc_a_dir = fx.root.join("enc-a");
    let enc_b_dir = fx.root.join("enc-b");
    let id_a = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enc_a_dir,
        "ent-org-alpha",
        "shared-human-name",
    )
    .unwrap();
    let id_b = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enc_b_dir,
        "ent-org-alpha",
        "shared-human-name",
    )
    .unwrap();
    let pub_a = id_a.instance_identity().unwrap();
    let pub_b = id_b.instance_identity().unwrap();
    assert_ne!(
        pub_a.identity_public_key_sha256,
        pub_b.identity_public_key_sha256
    );

    let (cap, dig) = fx.pack_cap("cross", &fx.vendor_a, "vendor-alpha", "app-cross", "1.0", 1);

    // 11. Approval created for Enclave A verifies on Enclave A.
    let app_file =
        approve_capsule(&cap, &fx.trust_store, &fx.ent_a, &pub_a, "for enclave A").unwrap();
    verify_capsule_for_enclave(&cap, &fx.trust_store, &id_a, true).unwrap();

    // 12 & 13. Copy same capsule + approval to Enclave B (same enterprise_id + TrustStore): rejected!
    verify_capsule_for_enclave(&cap, &fx.trust_store, &id_b, true).unwrap_err();
    let rb_b = FileAntiRollbackStore::new(enc_b_dir.join("anti_rollback")).unwrap();
    let att_b = SimulatedAttestationProvider::for_enclave(&pub_b).unwrap();
    let imp_b = import_capsule(&cap, &enc_b_dir, &fx.trust_store, &rb_b).unwrap();
    assert_eq!(imp_b.capsule_digest, dig);
    assert!(matches!(
        deploy_capsule(
            &dig,
            &enc_b_dir,
            &fx.trust_store,
            &id_b,
            &att_b,
            &rb_b,
            &SimulatedWorkloadRuntime,
        )
        .unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));

    // 14. Mutate enclave identity fields inside approval payload WITHOUT re-signing -> DSSE error!
    let tampered_cap = fx.root.join("tampered-unsigned-payload");
    copy_dir_recursive(&cap, &tampered_cap);
    let mut env = Envelope::from_json(&fs::read(&app_file).unwrap()).unwrap();
    let wrong_binding = EnterpriseApproval {
        schema_version: ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2.to_string(),
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        capsule_digest: dig.clone(),
        manifest_sha256: dig.strip_prefix("sha256:").unwrap().to_string(),
        application_id: "app-cross".to_string(),
        vendor_id: "vendor-alpha".to_string(),
        application_version: "1.0".to_string(),
        release_sequence: 1,
        enterprise_id: "ent-org-alpha".to_string(),
        approved_by_key_id: fx.ent_a.key_id().to_string(),
        enclave_id: pub_b.enclave_id.clone(),
        enclave_identity_key_id: pub_b.identity_key_id.clone(),
        enclave_identity_public_key_sha256: pub_b.identity_public_key_sha256.clone(),
        enclave_identity_generation: pub_b.identity_generation,
        enclave_identity_assurance: pub_b.assurance,
        note: "tampered binding".to_string(),
    };
    let swapped_cbor = nsep_core::cbor::to_canonical_cbor(&wrong_binding).unwrap();
    env.payload = STANDARD.encode(swapped_cbor);
    fs::write(
        tampered_cap
            .join("approvals")
            .join(app_file.file_name().unwrap()),
        serde_json::to_vec(&env).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        verify_capsule_for_enclave(&tampered_cap, &fx.trust_store, &id_b, true).unwrap_err(),
        NsepError::Dsse(_)
    ));

    // 15. Validly SIGNED approval referencing correct enclave_id/key_id but WRONG fingerprint -> rejected!
    let bad_fp_cap = fx.root.join("signed-wrong-fp");
    copy_dir_recursive(&cap, &bad_fp_cap);
    fs::remove_dir_all(bad_fp_cap.join("approvals")).unwrap();
    fs::create_dir_all(bad_fp_cap.join("approvals")).unwrap();
    let wrong_fp_approval = EnterpriseApproval {
        enclave_identity_public_key_sha256: sha256_prefixed(b"completely-different-key"),
        ..EnterpriseApproval {
            schema_version: ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2.to_string(),
            protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
            capsule_digest: dig.clone(),
            manifest_sha256: dig.strip_prefix("sha256:").unwrap().to_string(),
            application_id: "app-cross".to_string(),
            vendor_id: "vendor-alpha".to_string(),
            application_version: "1.0".to_string(),
            release_sequence: 1,
            enterprise_id: "ent-org-alpha".to_string(),
            approved_by_key_id: fx.ent_a.key_id().to_string(),
            enclave_id: pub_a.enclave_id.clone(),
            enclave_identity_key_id: pub_a.identity_key_id.clone(),
            enclave_identity_public_key_sha256: pub_a.identity_public_key_sha256.clone(),
            enclave_identity_generation: pub_a.identity_generation,
            enclave_identity_assurance: pub_a.assurance,
            note: "signed wrong fp".to_string(),
        }
    };
    let (_, bad_fp_env) = sign_cbor_dsse(
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        &wrong_fp_approval,
        &fx.ent_a,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )
    .unwrap();
    fs::write(
        bad_fp_cap.join("approvals").join("bad-fp.dsse.json"),
        serde_json::to_vec(&bad_fp_env).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        verify_capsule_for_enclave(&bad_fp_cap, &fx.trust_store, &id_a, true).unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));

    // 19. Approval signed for Capsule 1 cannot be repurposed onto Capsule 2 (different digest,
    // vendor, app, or release sequence).
    let (cap2, _) = fx.pack_cap("other", &fx.vendor_b, "vendor-beta", "app-other", "2.0", 2);
    let mut repurposed = fs::read_dir(cap2.join("approvals")).unwrap().count();
    assert_eq!(repurposed, 0);
    repurposed += 1;
    let _ = repurposed;
    fs::copy(
        &app_file,
        cap2.join("approvals").join("repurposed.dsse.json"),
    )
    .unwrap();
    assert!(matches!(
        verify_capsule_for_enclave(&cap2, &fx.trust_store, &id_a, true).unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));
}

#[test]
fn legacy_v1_and_unsupported_approval_schemas_rejected_without_fallback() {
    let fx = Audit010Fixture::new();
    let enc_dir = fx.root.join("enc-legacy");
    let id =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enc_dir, "ent-org-alpha", "enclave-leg")
            .unwrap();
    let pub_id = id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enc_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&pub_id).unwrap();

    let (cap, dig) = fx.pack_cap("legacy", &fx.vendor_a, "vendor-alpha", "app-leg", "1.0", 1);
    let sha = dig.strip_prefix("sha256:").unwrap().to_string();

    // 16. Sign an authentic legacy v1 unbound approval under ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE.
    let legacy_approval = LegacyEnterpriseApprovalV1 {
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        capsule_digest: dig.clone(),
        manifest_sha256: sha.clone(),
        application_id: "app-leg".to_string(),
        vendor_id: "vendor-alpha".to_string(),
        application_version: "1.0".to_string(),
        release_sequence: 1,
        enterprise_id: "ent-org-alpha".to_string(),
        approved_by_key_id: fx.ent_a.key_id().to_string(),
        note: "pre-AUDIT-010 unbound legacy approval".to_string(),
    };
    let (_, legacy_env) = sign_cbor_dsse(
        ENTERPRISE_APPROVAL_LEGACY_V1_PAYLOAD_TYPE,
        &legacy_approval,
        &fx.ent_a,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )
    .unwrap();
    let legacy_file = cap.join("approvals").join("legacy-v1.dsse.json");
    fs::write(&legacy_file, serde_json::to_vec(&legacy_env).unwrap()).unwrap();

    // Inspectability & legacy-only verification with require_approval = false still works cleanly,
    // without fabricating identity or promoting into verified_approvals.
    let preview = inspect_dsse_preview_json(&legacy_env);
    assert_eq!(preview["note"], "pre-AUDIT-010 unbound legacy approval");
    let inspected = verify_capsule(&cap, &fx.trust_store, false).unwrap();
    assert!(inspected.verified_approvals.is_empty());
    assert_eq!(inspected.legacy_unbound_approvals.len(), 1);
    assert_eq!(inspected.legacy_unbound_approvals[0].0, legacy_approval);

    // Executing / requiring approval with ONLY legacy v1 approval MUST fail closed!
    assert!(matches!(
        verify_capsule(&cap, &fx.trust_store, true).unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));
    assert!(matches!(
        verify_capsule_for_enclave(&cap, &fx.trust_store, &id, true).unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));
    import_capsule(&cap, &enc_dir, &fx.trust_store, &anti_rb).unwrap();
    assert!(matches!(
        deploy_capsule(
            &dig,
            &enc_dir,
            &fx.trust_store,
            &id,
            &att,
            &anti_rb,
            &SimulatedWorkloadRuntime
        )
        .unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));

    // Re-approving explicitly with v2 enclave-bound approval leaves legacy v1 file untouched on
    // disk while enabling execution on target enclave.
    approve_capsule(
        &enc_dir.join("capsules").join(&sha),
        &fx.trust_store,
        &fx.ent_a,
        &pub_id,
        "reapproved v2",
    )
    .unwrap();
    deploy_capsule(
        &dig,
        &enc_dir,
        &fx.trust_store,
        &id,
        &att,
        &anti_rb,
        &SimulatedWorkloadRuntime,
    )
    .unwrap();

    // Cross-version disguise: signing v1 payload under v2 payloadType fails CBOR decode cleanly!
    let bad_disguise_cap = fx.root.join("disguised-v1");
    copy_dir_recursive(&cap, &bad_disguise_cap);
    fs::remove_file(
        bad_disguise_cap
            .join("approvals")
            .join("legacy-v1.dsse.json"),
    )
    .unwrap();
    let (_, disguised_env) = sign_cbor_dsse(
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        &legacy_approval,
        &fx.ent_a,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )
    .unwrap();
    fs::write(
        bad_disguise_cap
            .join("approvals")
            .join("disguised.dsse.json"),
        serde_json::to_vec(&disguised_env).unwrap(),
    )
    .unwrap();
    assert!(verify_capsule(&bad_disguise_cap, &fx.trust_store, true).is_err());

    // 17. Unsupported schema_version ("nsep-enterprise-approval/v99") and unsupported payloadType fail closed!
    let bad_ver_cap = fx.root.join("unsupported-schema-ver");
    copy_dir_recursive(&cap, &bad_ver_cap);
    fs::remove_file(bad_ver_cap.join("approvals").join("legacy-v1.dsse.json")).unwrap();
    let bad_schema = EnterpriseApproval {
        schema_version: "nsep-enterprise-approval/v99".to_string(),
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        capsule_digest: dig.clone(),
        manifest_sha256: sha.clone(),
        application_id: "app-leg".to_string(),
        vendor_id: "vendor-alpha".to_string(),
        application_version: "1.0".to_string(),
        release_sequence: 1,
        enterprise_id: "ent-org-alpha".to_string(),
        approved_by_key_id: fx.ent_a.key_id().to_string(),
        enclave_id: pub_id.enclave_id.clone(),
        enclave_identity_key_id: pub_id.identity_key_id.clone(),
        enclave_identity_public_key_sha256: pub_id.identity_public_key_sha256.clone(),
        enclave_identity_generation: pub_id.identity_generation,
        enclave_identity_assurance: pub_id.assurance,
        note: "bad schema".to_string(),
    };
    let (_, bad_ver_env) = sign_cbor_dsse(
        ENTERPRISE_APPROVAL_PAYLOAD_TYPE,
        &bad_schema,
        &fx.ent_a,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )
    .unwrap();
    fs::write(
        bad_ver_cap.join("approvals").join("bad-ver.dsse.json"),
        serde_json::to_vec(&bad_ver_env).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        verify_capsule(&bad_ver_cap, &fx.trust_store, true).unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));

    let bad_ptype_cap = fx.root.join("unsupported-ptype");
    copy_dir_recursive(&cap, &bad_ptype_cap);
    fs::remove_file(bad_ptype_cap.join("approvals").join("legacy-v1.dsse.json")).unwrap();
    let (_, bad_pt_env) = sign_cbor_dsse(
        "application/vnd.nectrra.nsep.enterprise-approval.v3+cbor",
        &bad_schema,
        &fx.ent_a,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
    )
    .unwrap();
    fs::write(
        bad_ptype_cap.join("approvals").join("bad-pt.dsse.json"),
        serde_json::to_vec(&bad_pt_env).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        verify_capsule(&bad_ptype_cap, &fx.trust_store, true).unwrap_err(),
        NsepError::UnexpectedPayloadType { .. }
    ));
}

#[test]
fn lifecycle_enclave_binding_foreign_import_floor_ledger_and_idempotency() {
    let fx = Audit010Fixture::new();

    let enc_a = fx.root.join("life-a");
    let enc_b = fx.root.join("life-b");
    let id_a =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enc_a, "ent-org-alpha", "enclave-life-a")
            .unwrap();
    let id_b =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enc_b, "ent-org-alpha", "enclave-life-b")
            .unwrap();
    let pub_a = id_a.instance_identity().unwrap();
    let pub_b = id_b.instance_identity().unwrap();

    let rb_a = FileAntiRollbackStore::new(enc_a.join("anti_rollback")).unwrap();
    let rb_b = FileAntiRollbackStore::new(enc_b.join("anti_rollback")).unwrap();
    let att_a = SimulatedAttestationProvider::for_enclave(&pub_a).unwrap();
    let att_b = SimulatedAttestationProvider::for_enclave(&pub_b).unwrap();
    let rt = SimulatedWorkloadRuntime;

    let (cap_v1, dig_v1) = fx.pack_cap(
        "life-v1",
        &fx.vendor_a,
        "vendor-alpha",
        "app-life",
        "1.0",
        1,
    );
    let (cap_v2, dig_v2) = fx.pack_cap(
        "life-v2",
        &fx.vendor_a,
        "vendor-alpha",
        "app-life",
        "2.0",
        2,
    );

    // 25. Repeated identical approve_capsule & deploy_capsule preserve idempotent behavior.
    let app1 = approve_capsule(&cap_v1, &fx.trust_store, &fx.ent_a, &pub_a, "first").unwrap();
    let app2 = approve_capsule(&cap_v1, &fx.trust_store, &fx.ent_a, &pub_a, "second").unwrap();
    assert_eq!(app1, app2);

    // 20 & 22. Foreign approval on imported capsule on Enclave B does NOT authorize deployment
    // and leaves imported inventory devoid of authorization metadata.
    let imp_b1 = import_capsule(&cap_v1, &enc_b, &fx.trust_store, &rb_b).unwrap();
    let inv_b1 = load_imported_capsule(&enc_b, &imp_b1.capsule_digest)
        .unwrap()
        .unwrap();
    assert_eq!(inv_b1.capsule_digest, dig_v1);
    assert!(matches!(
        deploy_capsule(&dig_v1, &enc_b, &fx.trust_store, &id_b, &att_b, &rb_b, &rt).unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));
    assert_eq!(
        active_release_floor(&enc_b, &rb_b, "vendor-alpha", "app-life").unwrap(),
        0
    );

    // Now approve v1 on Enclave B explicitly (multi-enclave approvals coexist without conflict).
    approve_capsule(
        &imp_b1.enclave_capsule_dir,
        &fx.trust_store,
        &fx.ent_a,
        &pub_b,
        "approved on B",
    )
    .unwrap();
    let b_verified =
        verify_capsule_for_enclave(&imp_b1.enclave_capsule_dir, &fx.trust_store, &id_b, true)
            .unwrap();
    assert_eq!(b_verified.verified_approvals.len(), 1);
    assert_eq!(
        b_verified.verified_approvals[0].0.enclave_id,
        pub_b.enclave_id
    );

    // 21. Verify, approve, import, deploy v1 -> repeat deploy v1 (idempotent) on Enclave B.
    let dep1 = deploy_capsule(&dig_v1, &enc_b, &fx.trust_store, &id_b, &att_b, &rb_b, &rt).unwrap();
    assert_eq!(dep1.deployment.enclave_id, pub_b.enclave_id);
    assert_eq!(
        dep1.deployment.enclave_identity_public_key_sha256,
        pub_b.identity_public_key_sha256
    );
    let dep1_repeat =
        deploy_capsule(&dig_v1, &enc_b, &fx.trust_store, &id_b, &att_b, &rb_b, &rt).unwrap();
    assert_eq!(dep1_repeat.usage_event.seq, 2);
    let loaded_active = load_active_deployment_for_enclave(
        &enc_b,
        &fx.trust_store,
        &id_b,
        "vendor-alpha",
        "app-life",
    )
    .unwrap()
    .unwrap();
    assert_eq!(loaded_active.capsule_digest, dig_v1);

    // 9. Rust override protections: wrong AttestationProvider enclave_id or Runtime expected_enclave_id fail closed!
    let spoof_att = SimulatedAttestationProvider::new("enclave-life-a").unwrap();
    assert!(matches!(
        deploy_capsule(
            &dig_v1,
            &enc_b,
            &fx.trust_store,
            &id_b,
            &spoof_att,
            &rb_b,
            &rt
        )
        .unwrap_err(),
        NsepError::AttestationFailed(_)
    ));
    let mismatch_rt = MismatchedExpectedEnclaveRuntime {
        expected_enclave_id: "enclave-life-a".to_string(),
    };
    assert!(matches!(
        deploy_capsule(
            &dig_v1,
            &enc_b,
            &fx.trust_store,
            &id_b,
            &att_b,
            &rb_b,
            &mismatch_rt,
        )
        .unwrap_err(),
        NsepError::AttestationFailed(_)
    ));

    // 22 & 24. Attempt update_capsule to v2 approved ONLY for Enclave A on Enclave B:
    // MUST fail closed WITHOUT advancing active release floor or mutating usage ledger / active record!
    approve_capsule(&cap_v2, &fx.trust_store, &fx.ent_a, &pub_a, "v2 only for A").unwrap();
    let ledger_b = UsageLedger::open_scoped(&enc_b, "vendor-alpha", "app-life").unwrap();
    let before_summary = ledger_b.verify_chain_summary().unwrap();
    assert!(matches!(
        update_capsule(&cap_v2, &enc_b, &fx.trust_store, &id_b, &att_b, &rb_b, &rt).unwrap_err(),
        NsepError::ApprovalRequired(_)
    ));
    let after_summary = ledger_b.verify_chain_summary().unwrap();
    assert_eq!(before_summary, after_summary);
    assert_eq!(
        active_release_floor(&enc_b, &rb_b, "vendor-alpha", "app-life").unwrap(),
        1
    );
    assert_eq!(
        load_active_deployment(&enc_b, "vendor-alpha", "app-life")
            .unwrap()
            .unwrap()
            .capsule_digest,
        dig_v1
    );
    let m_scope = metering_scope_id("vendor-alpha", "app-life").unwrap();
    assert_eq!(rb_b.load_state(&m_scope).unwrap().unwrap().last_sequence, 2);

    // 21. Valid v2 approval for Enclave B updates cleanly (v1 -> v2, floor -> 2, seq -> 3).
    approve_capsule(&cap_v2, &fx.trust_store, &fx.ent_a, &pub_b, "v2 for B").unwrap();
    let upd_b =
        update_capsule(&cap_v2, &enc_b, &fx.trust_store, &id_b, &att_b, &rb_b, &rt).unwrap();
    assert_eq!(upd_b.deployment.release_sequence, 2);
    assert_eq!(upd_b.deployment.capsule_digest, dig_v2);
    assert_eq!(upd_b.usage_event.seq, 3);
    assert_eq!(
        active_release_floor(&enc_b, &rb_b, "vendor-alpha", "app-life").unwrap(),
        2
    );

    // Clean recovery on Enclave B verifies v2 + identity binding cleanly.
    let rec_b = recover_active_deployment(
        &enc_b,
        &fx.trust_store,
        &id_b,
        &rb_b,
        "vendor-alpha",
        "app-life",
    )
    .unwrap();
    assert_eq!(rec_b.active_release_floor, 2);
    assert_eq!(rec_b.active_deployment.unwrap().capsule_digest, dig_v2);

    // Also exercise public offline identity verification path directly.
    let pub_export_path = fx.root.join("exported-pub-b.json");
    pub_b.save_public_to_path(&pub_export_path).unwrap();
    let loaded_pub_b = EnclaveInstanceIdentity::load_public_from_path(&pub_export_path).unwrap();
    assert_eq!(loaded_pub_b, pub_b);
    verify_capsule_against_identity_with_limits(
        &enc_b
            .join("capsules")
            .join(dig_v2.strip_prefix("sha256:").unwrap()),
        &fx.trust_store,
        &loaded_pub_b,
        true,
        &ResourceLimits::default(),
    )
    .unwrap();

    // Suppress unused helper warning if enc_a is only used to approve/deploy cleanly.
    import_capsule(&cap_v1, &enc_a, &fx.trust_store, &rb_a).unwrap();
    deploy_capsule(&dig_v1, &enc_a, &fx.trust_store, &id_a, &att_a, &rb_a, &rt).unwrap();
}
