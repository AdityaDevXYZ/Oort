//! Deterministic regression tests for AUDIT-003:
//! enclave-managed deployment resolution, race-resistant no-follow staging,
//! destination digest & byte-count verification, entrypoint binding, and cleanup on error.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use nsep_core::capsule::{approve_capsule, pack_capsule, verify_capsule, PackRequest};
use nsep_core::cbor::sha256_hex;
use nsep_core::control_plane::{deploy_capsule, import_capsule, stage_verified_payloads};
use nsep_core::error::NsepError;
use nsep_core::manifest::ExecutionRequirements;
use nsep_core::providers::{
    build_deployment_challenge, validate_deployment_spec_and_runtime, AttestationProvider,
    DeploymentExecutionResult, DeploymentSpec, EnclaveIdentityProvider, FileAntiRollbackStore,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider, MemoryEnforcementCapability,
    NetworkIsolationCapability, RuntimeAttestationCapability, RuntimeCapabilities,
    RuntimeSimulationKind, SimulatedAttestationProvider, SimulatedWorkloadRuntime,
    StagedPayloadExpectation, WorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::SIMULATED_MARKER;
use tempfile::TempDir;

struct StagingFixture {
    _tmp: TempDir,
    root: PathBuf,
    vendor_key: LocalSoftwareKeyProvider,
    ent_key: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl StagingFixture {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path().to_path_buf();

        let vendor_key = LocalSoftwareKeyProvider::generate(
            "v-stage-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-stage",
        )
        .unwrap();
        let ent_key = LocalSoftwareKeyProvider::generate(
            "e-stage-1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "enclave-stage",
        )
        .unwrap();

        let mut trust_store = TrustStore::new();
        trust_store.add_key(vendor_key.trusted_record()).unwrap();
        trust_store.add_key(ent_key.trusted_record()).unwrap();

        Self {
            _tmp: tmp,
            root,
            vendor_key,
            ent_key,
            trust_store,
        }
    }

    fn build_two_file_capsule(
        &self,
        name: &str,
        approve: bool,
    ) -> (PathBuf, PathBuf, LocalSoftwareEnclaveIdentityProvider) {
        let src = self.root.join(format!("src-{name}"));
        fs::create_dir_all(src.join("weights")).unwrap();
        // Harmless non-executable payload + data asset (no arbitrary code executed in security tests).
        fs::write(src.join("entry.txt"), b"harmless-entrypoint-data").unwrap();
        fs::write(src.join("weights").join("a.bin"), b"0123456789abcdef").unwrap();

        let cap = self.root.join(format!("transfer-{name}"));
        pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: "stage-app".to_string(),
                vendor_id: "vendor-stage".to_string(),
                application_version: "0.1.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "entry.txt".to_string(),
                )),
            },
            &self.vendor_key,
        )
        .unwrap();
        let enclave_dir = self.root.join(format!("enclave-{name}"));
        let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
            &enclave_dir,
            "enclave-stage",
            "enclave-stage",
        )
        .unwrap();
        let target_id = enclave_id.instance_identity().unwrap();
        if approve {
            approve_capsule(
                &cap,
                &self.trust_store,
                &self.ent_key,
                &target_id,
                "approved",
            )
            .unwrap();
        }
        (cap, enclave_dir, enclave_id)
    }
}

/// Safe test runtime that inspects staged artifacts without executing any payload code.
struct InspectingRuntime {
    transfer_dir: PathBuf,
    expected_digests: BTreeMap<String, (u64, String)>,
}

impl WorkloadRuntime for InspectingRuntime {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            runtime_id: "inspecting-test-runtime".to_string(),
            expected_enclave_id: None,
            simulation: RuntimeSimulationKind::Simulated,
            attestation: RuntimeAttestationCapability::SimulatedOnly,
            network_isolation: NetworkIsolationCapability::None,
            memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
        }
    }

    fn deploy_and_run(
        &self,
        spec: &DeploymentSpec,
    ) -> nsep_core::error::Result<DeploymentExecutionResult> {
        validate_deployment_spec_and_runtime(spec, &self.capabilities())?;
        // Must never execute from the original transfer directory.
        assert_ne!(spec.staging_dir, self.transfer_dir);
        assert!(!spec.staging_dir.starts_with(&self.transfer_dir));
        assert_eq!(spec.staged_capsule_digest, spec.capsule_digest);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&spec.staging_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode & 0o077, 0, "staging_dir must be owner-only (0o700)");
        }

        assert_eq!(spec.expected_payloads.len(), self.expected_digests.len());
        for (rel, (exp_size, exp_sha)) in &self.expected_digests {
            let staged_file = spec.staging_dir.join(rel);
            let meta = fs::symlink_metadata(&staged_file).unwrap();
            assert!(!meta.file_type().is_symlink() && meta.is_file());
            let bytes = fs::read(&staged_file).unwrap();
            assert_eq!(bytes.len() as u64, *exp_size);
            assert_eq!(sha256_hex(&bytes), *exp_sha);
            assert_eq!(
                spec.expected_payloads.get(rel),
                Some(&StagedPayloadExpectation {
                    size: *exp_size,
                    sha256: exp_sha.clone(),
                })
            );
        }

        Ok(DeploymentExecutionResult {
            simulated: true,
            notice: SIMULATED_MARKER.to_string(),
            entrypoint: spec.execution_requirements.entrypoint.clone(),
            exit_code: 0,
            stdout: "inspected-safe".to_string(),
            synthetic_usage_units: 1,
        })
    }

    fn is_simulated(&self) -> bool {
        true
    }
}

/// Runtime that panics if invoked—proves failed verification/staging never reaches execution.
struct NeverInvokeRuntime;

impl WorkloadRuntime for NeverInvokeRuntime {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            runtime_id: "never-invoke-test-runtime".to_string(),
            expected_enclave_id: None,
            simulation: RuntimeSimulationKind::Simulated,
            attestation: RuntimeAttestationCapability::SimulatedOnly,
            network_isolation: NetworkIsolationCapability::None,
            memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
        }
    }

    fn deploy_and_run(
        &self,
        _spec: &DeploymentSpec,
    ) -> nsep_core::error::Result<DeploymentExecutionResult> {
        panic!("runtime must never be invoked when verification or staging fails");
    }

    fn is_simulated(&self) -> bool {
        true
    }
}

#[test]
fn deployment_from_arbitrary_unimported_transfer_dir_or_unimported_digest_is_rejected() {
    let fx = StagingFixture::new();
    let (transfer_cap, enclave_dir, enclave_id) = fx.build_two_file_capsule("unimported", true);
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::new("enclave-stage").unwrap();

    // 1. Passing transfer directory path directly to deploy_capsule is rejected.
    let err_path = deploy_capsule(
        transfer_cap.to_str().unwrap(),
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &NeverInvokeRuntime,
    )
    .expect_err("transfer directory path must be rejected by deploy");
    assert!(matches!(err_path, NsepError::InvalidManifest(_)));

    // 2. Passing a valid sha256 digest of an unimported capsule is also rejected.
    let verified = verify_capsule(&transfer_cap, &fx.trust_store, true).unwrap();
    let err_missing = deploy_capsule(
        &verified.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &NeverInvokeRuntime,
    )
    .expect_err("unimported capsule digest must be rejected");
    assert!(matches!(err_missing, NsepError::IntegrityFailure(_)));
}

#[test]
fn imported_approved_capsule_deploys_through_enclave_store_and_verifies_staged_digests() {
    let fx = StagingFixture::new();
    let (transfer_cap, enclave_dir, enclave_id) = fx.build_two_file_capsule("valid", true);
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::new("enclave-stage").unwrap();

    let imp = import_capsule(&transfer_cap, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let verified = verify_capsule(&imp.enclave_capsule_dir, &fx.trust_store, true).unwrap();

    let mut expected_digests = BTreeMap::new();
    for p in &verified.manifest.payloads {
        expected_digests.insert(p.logical_path.clone(), (p.size, p.sha256.clone()));
    }

    let rt = InspectingRuntime {
        transfer_dir: transfer_cap.clone(),
        expected_digests,
    };
    let summary = deploy_capsule(
        &imp.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &rt,
    )
    .expect("imported approved capsule must deploy cleanly");

    assert_eq!(
        summary.deployment.imported_capsule_dir,
        imp.enclave_capsule_dir
    );
    assert_ne!(summary.deployment.imported_capsule_dir, transfer_cap);
}

#[test]
fn payload_modified_or_truncated_after_import_before_staging_is_rejected_and_cleaned_up() {
    let fx = StagingFixture::new();
    let (transfer_cap, enclave_dir, enclave_id) =
        fx.build_two_file_capsule("post-import-tamper", true);
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::new("enclave-stage").unwrap();

    let imp = import_capsule(&transfer_cap, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let verified = verify_capsule(&imp.enclave_capsule_dir, &fx.trust_store, true).unwrap();

    // Pre-existing unrelated directory in staging must survive staging failure cleanup.
    let staging_root = enclave_dir.join("staging");
    fs::create_dir_all(staging_root.join("keep-unrelated")).unwrap();

    // Tamper the second payload ("weights/a.bin") after verification (simulating post-verify change),
    // while leaving the first payload ("entry.txt") intact so partial staging starts then fails.
    let second_entry = verified
        .manifest
        .payloads
        .iter()
        .find(|p| p.logical_path == "weights/a.bin")
        .unwrap();
    let second_blob = imp
        .enclave_capsule_dir
        .join("payload")
        .join(&second_entry.content_address);
    let orig_second = fs::read(&second_blob).unwrap();

    // Case A: Modified byte content (same size, wrong SHA-256) rejected by stage_verified_payloads.
    let mut flipped = orig_second.clone();
    flipped[0] ^= 0xFF;
    fs::write(&second_blob, &flipped).unwrap();

    let err_hash = stage_verified_payloads(&imp.enclave_capsule_dir, &enclave_dir, &verified)
        .expect_err("modified payload after verification must fail staging");
    assert!(matches!(err_hash, NsepError::IntegrityFailure(_)));

    // Case B: Incorrect byte count (truncated payload) rejected by stage_verified_payloads and deploy.
    fs::write(&second_blob, &orig_second[..4]).unwrap();
    let err_size = stage_verified_payloads(&imp.enclave_capsule_dir, &enclave_dir, &verified)
        .expect_err("truncated payload must fail staging");
    assert!(matches!(err_size, NsepError::IntegrityFailure(_)));

    let err_deploy = deploy_capsule(
        &imp.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &NeverInvokeRuntime,
    )
    .expect_err("deploy must fail when stored payload is altered");
    assert!(matches!(err_deploy, NsepError::IntegrityFailure(_)));

    // Incomplete staging directories must be cleaned up, leaving unrelated dir intact.
    let remaining: Vec<String> = fs::read_dir(&staging_root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(remaining, vec!["keep-unrelated".to_string()]);
}

#[cfg(unix)]
#[test]
fn payload_replaced_with_symlink_after_verify_is_rejected_without_executing() {
    use std::os::unix::fs::symlink;

    let fx = StagingFixture::new();
    let (transfer_cap, enclave_dir, enclave_id) = fx.build_two_file_capsule("symlink-swap", true);
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
    let att = SimulatedAttestationProvider::new("enclave-stage").unwrap();

    let imp = import_capsule(&transfer_cap, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let verified = verify_capsule(&imp.enclave_capsule_dir, &fx.trust_store, true).unwrap();

    // Replace stored payload blob with symlink after verification.
    let first_blob = imp
        .enclave_capsule_dir
        .join("payload")
        .join(&verified.manifest.payloads[0].content_address);
    fs::remove_file(&first_blob).unwrap();
    symlink("/etc/hosts", &first_blob).unwrap();

    let err_stage = stage_verified_payloads(&imp.enclave_capsule_dir, &enclave_dir, &verified)
        .expect_err("symlinked payload must be rejected");
    assert!(matches!(err_stage, NsepError::UnsafePath(_)));

    let err_deploy = deploy_capsule(
        &imp.capsule_digest,
        &enclave_dir,
        &fx.trust_store,
        &enclave_id,
        &att,
        &anti_rb,
        &NeverInvokeRuntime,
    )
    .expect_err("deploy must reject symlinked stored payload");
    assert!(matches!(err_deploy, NsepError::UnsafePath(_)));
}

#[test]
fn mismatched_manifest_digest_expectation_and_unauthenticated_entrypoint_are_rejected() {
    let fx = StagingFixture::new();
    let (transfer_cap, enclave_dir, _enclave_id) =
        fx.build_two_file_capsule("bad-expectations", true);
    let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();

    let imp = import_capsule(&transfer_cap, &enclave_dir, &fx.trust_store, &anti_rb).unwrap();
    let verified = verify_capsule(&imp.enclave_capsule_dir, &fx.trust_store, true).unwrap();

    // 1. Tamper verified copy's expected payload SHA-256 (simulating copied bytes != manifest digest).
    let mut wrong_digest_verified = verified.clone();
    wrong_digest_verified.manifest.payloads[0].sha256 = "0".repeat(64);
    wrong_digest_verified.manifest.payloads[0].content_address =
        format!("sha256/{}", "0".repeat(64));
    // Note: validate() passes syntax, and opening missing blob fails; test keeping valid content_address
    // by testing runtime verification directly AND validate() mismatch!
    assert!(stage_verified_payloads(
        &imp.enclave_capsule_dir,
        &enclave_dir,
        &wrong_digest_verified
    )
    .is_err());

    // 2. Entrypoint not matching any authenticated payload is rejected by stage_verified_payloads.
    let mut bad_entry_verified = verified.clone();
    bad_entry_verified
        .manifest
        .execution_requirements
        .entrypoint = Some("nonexistent/payload.sh".to_string());
    let err_entry =
        stage_verified_payloads(&imp.enclave_capsule_dir, &enclave_dir, &bad_entry_verified)
            .expect_err("unauthenticated entrypoint must be rejected");
    assert!(matches!(err_entry, NsepError::InvalidManifest(_)));

    // 3. SimulatedWorkloadRuntime directly rejects mismatched staged_capsule_digest,
    //    mismatched staged payload bytes, or missing entrypoint expectation.
    let staged =
        stage_verified_payloads(&imp.enclave_capsule_dir, &enclave_dir, &verified).unwrap();
    let att = SimulatedAttestationProvider::new("enclave-stage").unwrap();
    let challenge = build_deployment_challenge(
        &verified.capsule_digest,
        &SimulatedWorkloadRuntime.capabilities().runtime_id,
    )
    .unwrap();
    let attestation = att.attest(&challenge).unwrap();

    let bad_spec_digest = DeploymentSpec {
        application_id: verified.manifest.application_id.clone(),
        vendor_id: verified.manifest.vendor_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        capsule_digest: verified.capsule_digest.clone(),
        staged_capsule_digest: format!("sha256:{}", "f".repeat(64)),
        staging_dir: staged.path().to_path_buf(),
        expected_payloads: staged.expected_payloads().clone(),
        execution_requirements: verified.manifest.execution_requirements.clone(),
        authenticated_manifest_cbor: verified.manifest_bytes.clone(),
        deployment_challenge: challenge.clone(),
        attestation: Some(attestation),
    };
    assert!(matches!(
        SimulatedWorkloadRuntime
            .deploy_and_run(&bad_spec_digest)
            .unwrap_err(),
        NsepError::IntegrityFailure(_)
    ));

    let mut bad_spec_entry = DeploymentSpec {
        staged_capsule_digest: staged.capsule_digest().to_string(),
        ..bad_spec_digest
    };
    bad_spec_entry.execution_requirements.entrypoint = Some("evil.sh".to_string());
    assert!(matches!(
        SimulatedWorkloadRuntime
            .deploy_and_run(&bad_spec_entry)
            .unwrap_err(),
        NsepError::InvalidManifest(_)
    ));

    // Tamper staged file inside staging_dir before runtime executes -> runtime catches it!
    fs::write(staged.path().join("entry.txt"), b"tampered-after-stage").unwrap();
    let tampered_stage_spec = DeploymentSpec {
        execution_requirements: verified.manifest.execution_requirements.clone(),
        ..bad_spec_entry
    };
    assert!(matches!(
        SimulatedWorkloadRuntime
            .deploy_and_run(&tampered_stage_spec)
            .unwrap_err(),
        NsepError::IntegrityFailure(_)
    ));
}
