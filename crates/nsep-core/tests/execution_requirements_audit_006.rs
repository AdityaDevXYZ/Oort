//! Deterministic integration tests for AUDIT-006:
//! unambiguous ExecutionRequirements schema (`nsep-exec-req/v2`), typed runtime capabilities,
//! double validation at control-plane + runtime boundaries, attestation assurance/challenge binding,
//! network-isolation and memory-capacity enforcement, and fail-closed rejection without execution.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use nsep_core::capsule::{approve_capsule, pack_capsule, verify_capsule, PackRequest};
use nsep_core::cbor::from_canonical_cbor;
use nsep_core::control_plane::{deploy_capsule, import_capsule};
use nsep_core::error::{NsepError, Result};
use nsep_core::manifest::{
    CapsuleManifest, ExecutionRequirements, SimulationPolicy, BYTES_PER_MIB,
    EXECUTION_REQUIREMENTS_SCHEMA_VERSION,
};
use nsep_core::providers::{
    build_deployment_challenge, validate_deployment_spec_and_runtime, AttestationAssurance,
    AttestationEvidence, AttestationProvider, DeploymentExecutionResult, DeploymentSpec,
    EnclaveIdentityProvider, EnclaveInstanceIdentity, FileAntiRollbackStore,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider, MemoryEnforcementCapability,
    NetworkIsolationCapability, RuntimeAttestationCapability, RuntimeCapabilities,
    RuntimeSimulationKind, SimulatedAttestationProvider, SimulatedWorkloadRuntime, WorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::SIMULATED_MARKER;
use tempfile::TempDir;

struct Audit006Fixture {
    _tmp: TempDir,
    root: PathBuf,
    vendor_key: LocalSoftwareKeyProvider,
    ent_approval_key: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl Audit006Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vendor-req-1",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-req",
        )
        .unwrap();
        let ent_approval_key = LocalSoftwareKeyProvider::generate(
            "ent-req-1",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "enterprise-req",
        )
        .unwrap();
        let mut trust_store = TrustStore::new();
        trust_store.add_key(vendor_key.trusted_record()).unwrap();
        trust_store
            .add_key(ent_approval_key.trusted_record())
            .unwrap();
        Self {
            _tmp: tmp,
            root,
            vendor_key,
            ent_approval_key,
            trust_store,
        }
    }

    fn build_and_import_capsule(
        &self,
        name: &str,
        reqs: ExecutionRequirements,
        enclave_dir: &std::path::Path,
        anti_rb: &FileAntiRollbackStore,
        target_id: &EnclaveInstanceIdentity,
        release_seq: u64,
    ) -> (PathBuf, String) {
        let src = self.root.join(format!("src-{name}"));
        fs::create_dir_all(&src).unwrap();
        // Harmless non-executable payload + optional touch-marker check ensures failed gates
        // never launch processes even if run against SimulatedWorkloadRuntime.
        fs::write(src.join("run.sh"), b"#!/bin/sh\necho executed-ok\n").unwrap();
        let cap = self.root.join(format!("cap-{name}"));
        let mut reqs = reqs;
        if reqs.entrypoint.is_none() {
            reqs.entrypoint = Some("run.sh".to_string());
        }
        pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: format!("app-{name}"),
                vendor_id: "vendor-req".to_string(),
                application_version: format!("0.{release_seq}.0"),
                release_sequence: release_seq,
                execution_requirements: reqs,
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
        let imp = import_capsule(&cap, enclave_dir, &self.trust_store, anti_rb).unwrap();
        (imp.enclave_capsule_dir, imp.capsule_digest)
    }
}

/// TEST-ONLY CONTROLLED FIXTURE (NOT REAL HARDWARE ATTESTATION).
///
/// Simulates a hardware-backed attestation verifier strictly inside tests to verify NSEP's
/// typed assurance classification, challenge binding, and failure behavior. Does not interact
/// with TPM/TDX/SEV-SNP hardware.
struct TestOnlyHardwareAttestationFixture {
    enclave_id: String,
    fail_on_attest: bool,
    fail_on_verify: bool,
    spoof_simulated_flag: bool,
    stale_override: Mutex<Option<AttestationEvidence>>,
}

impl TestOnlyHardwareAttestationFixture {
    fn new(enclave_id: impl Into<String>) -> Self {
        Self {
            enclave_id: enclave_id.into(),
            fail_on_attest: false,
            fail_on_verify: false,
            spoof_simulated_flag: false,
            stale_override: Mutex::new(None),
        }
    }
}

impl AttestationProvider for TestOnlyHardwareAttestationFixture {
    fn attest(&self, challenge: &[u8]) -> Result<AttestationEvidence> {
        if self.fail_on_attest {
            return Err(NsepError::AttestationFailed(
                "TEST-ONLY FIXTURE: missing hardware attestation quote".to_string(),
            ));
        }
        if let Some(stale) = self.stale_override.lock().unwrap().clone() {
            return Ok(stale);
        }
        Ok(AttestationEvidence {
            simulated: self.spoof_simulated_flag,
            assurance: AttestationAssurance::HardwareBacked,
            notice: "TEST-ONLY CONTROLLED HARDWARE FIXTURE (NOT PRODUCTION HARDWARE)".to_string(),
            enclave_id: self.enclave_id.clone(),
            challenge_hex: hex::encode(challenge),
            platform_measurement: format!("sha256:{}", "a".repeat(64)),
            signature_b64: "dGVzdC1vbmx5LWhhcmR3YXJlLWZpeHR1cmU=".to_string(),
        })
    }

    fn verify_attestation(
        &self,
        evidence: &AttestationEvidence,
        expected_challenge: &[u8],
    ) -> Result<()> {
        if self.fail_on_verify {
            return Err(NsepError::AttestationFailed(
                "TEST-ONLY FIXTURE: hardware quote signature invalid".to_string(),
            ));
        }
        if evidence.simulated || evidence.assurance != AttestationAssurance::HardwareBacked {
            return Err(NsepError::AttestationFailed(
                "simulated evidence rejected by hardware attestation policy".to_string(),
            ));
        }
        if evidence.challenge_hex != hex::encode(expected_challenge) {
            return Err(NsepError::AttestationFailed(
                "hardware quote challenge mismatch".to_string(),
            ));
        }
        if evidence.enclave_id != self.enclave_id {
            return Err(NsepError::AttestationFailed(
                "hardware quote enclave identity mismatch".to_string(),
            ));
        }
        Ok(())
    }

    fn assurance_level(&self) -> AttestationAssurance {
        AttestationAssurance::HardwareBacked
    }

    fn is_simulated(&self) -> bool {
        false
    }
}

/// Safe test-only configurable runtime enforcing capabilities before recording an invocation
/// count (never executes untrusted processes).
struct ConfigurableProbeRuntime {
    initial_caps: RuntimeCapabilities,
    degraded_caps_after_first_query: Option<RuntimeCapabilities>,
    capability_queries: AtomicUsize,
    invocations: AtomicUsize,
}

impl ConfigurableProbeRuntime {
    fn new(caps: RuntimeCapabilities) -> Self {
        Self {
            initial_caps: caps,
            degraded_caps_after_first_query: None,
            capability_queries: AtomicUsize::new(0),
            invocations: AtomicUsize::new(0),
        }
    }

    fn with_midflight_downgrade(
        initial_caps: RuntimeCapabilities,
        degraded_caps: RuntimeCapabilities,
    ) -> Self {
        Self {
            initial_caps,
            degraded_caps_after_first_query: Some(degraded_caps),
            capability_queries: AtomicUsize::new(0),
            invocations: AtomicUsize::new(0),
        }
    }

    fn invocation_count(&self) -> usize {
        self.invocations.load(Ordering::SeqCst)
    }
}

impl WorkloadRuntime for ConfigurableProbeRuntime {
    fn capabilities(&self) -> RuntimeCapabilities {
        let q = self.capability_queries.fetch_add(1, Ordering::SeqCst);
        if q >= 1 {
            if let Some(degraded) = &self.degraded_caps_after_first_query {
                return degraded.clone();
            }
        }
        self.initial_caps.clone()
    }

    fn deploy_and_run(&self, spec: &DeploymentSpec) -> Result<DeploymentExecutionResult> {
        let live_caps = self.capabilities();
        validate_deployment_spec_and_runtime(spec, &live_caps)?;
        self.invocations.fetch_add(1, Ordering::SeqCst);
        Ok(DeploymentExecutionResult {
            simulated: live_caps.simulation == RuntimeSimulationKind::Simulated,
            notice: "TEST-ONLY CONTROLLED RUNTIME PROBE".to_string(),
            entrypoint: spec.execution_requirements.entrypoint.clone(),
            exit_code: 0,
            stdout: "probe-invoked".to_string(),
            synthetic_usage_units: 10,
        })
    }

    fn is_simulated(&self) -> bool {
        self.initial_caps.simulation == RuntimeSimulationKind::Simulated
    }
}

fn non_sim_enforcing_caps() -> RuntimeCapabilities {
    RuntimeCapabilities {
        runtime_id: "test-enforcing-non-sim-v1".to_string(),
        expected_enclave_id: Some("tee-enclave-1".to_string()),
        simulation: RuntimeSimulationKind::NonSimulated,
        attestation: RuntimeAttestationCapability::HardwareBacked,
        network_isolation: NetworkIsolationCapability::Enforced,
        memory: MemoryEnforcementCapability::Enforceable {
            max_enforceable_mb: 1024,
        },
    }
}

fn sim_non_enforcing_caps() -> RuntimeCapabilities {
    RuntimeCapabilities {
        runtime_id: "test-sim-probe-v1".to_string(),
        expected_enclave_id: None,
        simulation: RuntimeSimulationKind::Simulated,
        attestation: RuntimeAttestationCapability::SimulatedOnly,
        network_isolation: NetworkIsolationCapability::None,
        memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
    }
}

#[test]
fn simulation_policy_matrix_and_legacy_schema_rejection() {
    let fx = Audit006Fixture::new();
    let enclave = fx.root.join("enclave-sim-matrix");
    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave,
        "enterprise-req",
        "tee-enclave-1",
    )
    .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let sim_att = SimulatedAttestationProvider::new("tee-enclave-1").unwrap();
    let hw_att = TestOnlyHardwareAttestationFixture::new("tee-enclave-1");

    let sim_reqs_require = ExecutionRequirements::simulated_demo(None);
    let sim_reqs_allow = ExecutionRequirements {
        simulation_policy: SimulationPolicy::AllowSimulated,
        ..ExecutionRequirements::simulated_demo(None)
    };
    let sim_reqs_prohibit = ExecutionRequirements {
        simulation_policy: SimulationPolicy::ProhibitSimulated,
        ..ExecutionRequirements::simulated_demo(None)
    };

    let (_, dig_req) = fx.build_and_import_capsule(
        "req-sim",
        sim_reqs_require,
        &enclave,
        &anti_rb,
        &target_id,
        1,
    );
    let (_, dig_allow) = fx.build_and_import_capsule(
        "allow-sim",
        sim_reqs_allow,
        &enclave,
        &anti_rb,
        &target_id,
        1,
    );
    let (_, dig_prohibit) = fx.build_and_import_capsule(
        "proh-sim",
        sim_reqs_prohibit,
        &enclave,
        &anti_rb,
        &target_id,
        1,
    );

    // 1. ProhibitSimulated rejects SimulatedWorkloadRuntime and never invokes probe.
    let sim_probe = ConfigurableProbeRuntime::new(sim_non_enforcing_caps());
    assert!(matches!(
        deploy_capsule(
            &dig_prohibit,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &sim_att,
            &anti_rb,
            &SimulatedWorkloadRuntime,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert!(matches!(
        deploy_capsule(
            &dig_prohibit,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &sim_att,
            &anti_rb,
            &sim_probe,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(sim_probe.invocation_count(), 0);

    // 2. RequireSimulated rejects NonSimulated runtime and never invokes probe.
    let non_sim_probe = ConfigurableProbeRuntime::new(non_sim_enforcing_caps());
    assert!(matches!(
        deploy_capsule(
            &dig_req,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &hw_att,
            &anti_rb,
            &non_sim_probe,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(non_sim_probe.invocation_count(), 0);

    // 3. RequireSimulated + Simulated succeeds.
    let d1 = deploy_capsule(
        &dig_req,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &sim_att,
        &anti_rb,
        &sim_probe,
    )
    .unwrap();
    assert!(d1.execution.simulated);
    assert_eq!(sim_probe.invocation_count(), 1);

    // 4. ProhibitSimulated + NonSimulated succeeds.
    let d2 = deploy_capsule(
        &dig_prohibit,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &hw_att,
        &anti_rb,
        &non_sim_probe,
    )
    .unwrap();
    assert!(!d2.execution.simulated);
    assert_eq!(non_sim_probe.invocation_count(), 1);

    // 5. AllowSimulated works on BOTH Simulated and NonSimulated when other requirements pass.
    deploy_capsule(
        &dig_allow,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &sim_att,
        &anti_rb,
        &sim_probe,
    )
    .unwrap();
    assert_eq!(sim_probe.invocation_count(), 2);

    deploy_capsule(
        &dig_allow,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &hw_att,
        &anti_rb,
        &non_sim_probe,
    )
    .unwrap();
    assert_eq!(non_sim_probe.invocation_count(), 2);

    // 6. Legacy NSEP v0.1 boolean-only `simulated_only` CBOR payload fails strict decode cleanly.
    let legacy_req_bytes = nsep_core::cbor::to_canonical_cbor(&serde_json::json!({
        "entrypoint": "run.sh",
        "requires_attestation": true,
        "simulated_only": true,
        "min_memory_mb": 64,
        "network_isolated": true
    }))
    .unwrap();
    assert!(matches!(
        from_canonical_cbor::<ExecutionRequirements>(&legacy_req_bytes).unwrap_err(),
        NsepError::CborDecode(_)
    ));
}

#[test]
fn attestation_rejects_simulated_missing_stale_invalid_and_mismatched_and_accepts_valid_fixture() {
    let fx = Audit006Fixture::new();
    let enclave = fx.root.join("enclave-att");
    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave,
        "enterprise-req",
        "tee-enclave-1",
    )
    .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let sim_att = SimulatedAttestationProvider::new("tee-enclave-1").unwrap();
    let hw_att = TestOnlyHardwareAttestationFixture::new("tee-enclave-1");

    let req_hw = ExecutionRequirements {
        schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION.to_string(),
        entrypoint: Some("run.sh".to_string()),
        simulation_policy: SimulationPolicy::ProhibitSimulated,
        requires_attestation: true,
        network_isolated: false,
        min_memory_mb: 0,
        oci_profile: None,
    };
    let req_allow_sim_with_att = ExecutionRequirements {
        simulation_policy: SimulationPolicy::AllowSimulated,
        ..req_hw.clone()
    };

    let (cap_dir, dig_hw) =
        fx.build_and_import_capsule("hw-att", req_hw, &enclave, &anti_rb, &target_id, 1);
    let (_, dig_allow_att) = fx.build_and_import_capsule(
        "allow-att",
        req_allow_sim_with_att,
        &enclave,
        &anti_rb,
        &target_id,
        1,
    );

    let hw_probe = ConfigurableProbeRuntime::new(non_sim_enforcing_caps());
    let sim_probe = ConfigurableProbeRuntime::new(sim_non_enforcing_caps());

    // 1. requires_attestation = true rejects SimulatedAttestationProvider even on HW runtime!
    let err = deploy_capsule(
        &dig_hw,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &sim_att,
        &anti_rb,
        &hw_probe,
    )
    .expect_err("requires_attestation = true must reject simulated provider");
    assert!(matches!(err, NsepError::AttestationFailed(_)));
    assert_eq!(hw_probe.invocation_count(), 0);

    // 2. requires_attestation = true rejects SimulatedWorkloadRuntime & SimulatedProbeRuntime.
    let err_sim_rt = deploy_capsule(
        &dig_allow_att,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &hw_att,
        &anti_rb,
        &sim_probe,
    )
    .expect_err("requires_attestation = true must reject runtime without hardware attestation");
    assert!(matches!(err_sim_rt, NsepError::AttestationFailed(_)));
    assert_eq!(sim_probe.invocation_count(), 0);

    // 3. Missing attestation from broken provider fails closed before invoking runtime.
    let mut missing_att = TestOnlyHardwareAttestationFixture::new("tee-enclave-1");
    missing_att.fail_on_attest = true;
    assert!(matches!(
        deploy_capsule(
            &dig_hw,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &missing_att,
            &anti_rb,
            &hw_probe,
        )
        .unwrap_err(),
        NsepError::AttestationFailed(_)
    ));
    assert_eq!(hw_probe.invocation_count(), 0);

    // 4. Invalid signature and contradictory spoofed `simulated` flags rejected before invoking runtime.
    let mut bad_sig_att = TestOnlyHardwareAttestationFixture::new("tee-enclave-1");
    bad_sig_att.fail_on_verify = true;
    assert!(matches!(
        deploy_capsule(
            &dig_hw,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &bad_sig_att,
            &anti_rb,
            &hw_probe,
        )
        .unwrap_err(),
        NsepError::AttestationFailed(_)
    ));
    let mut spoofed_flag_att = TestOnlyHardwareAttestationFixture::new("tee-enclave-1");
    spoofed_flag_att.spoof_simulated_flag = true;
    assert!(matches!(
        deploy_capsule(
            &dig_hw,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &spoofed_flag_att,
            &anti_rb,
            &hw_probe,
        )
        .unwrap_err(),
        NsepError::AttestationFailed(_)
    ));
    assert_eq!(hw_probe.invocation_count(), 0);

    // 5. Enclave ID mismatch against expected runtime enclave_id rejected.
    let wrong_enclave_att = TestOnlyHardwareAttestationFixture::new("wrong-tee-enclave");
    assert!(matches!(
        deploy_capsule(
            &dig_hw,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &wrong_enclave_att,
            &anti_rb,
            &hw_probe,
        )
        .unwrap_err(),
        NsepError::AttestationFailed(_)
    ));
    assert_eq!(hw_probe.invocation_count(), 0);

    // 6. Stale evidence captured from an earlier deployment challenge rejected on next deployment!
    let verified = verify_capsule(&cap_dir, &fx.trust_store, true).unwrap();
    let old_challenge =
        build_deployment_challenge(&dig_hw, &hw_probe.capabilities().runtime_id).unwrap();
    let stale_ev = hw_att.attest(&old_challenge).unwrap();
    let stale_att = TestOnlyHardwareAttestationFixture::new("tee-enclave-1");
    *stale_att.stale_override.lock().unwrap() = Some(stale_ev.clone());
    assert!(matches!(
        deploy_capsule(
            &dig_hw,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &stale_att,
            &anti_rb,
            &hw_probe,
        )
        .unwrap_err(),
        NsepError::AttestationFailed(_)
    ));
    assert_eq!(hw_probe.invocation_count(), 0);

    // 7. Direct runtime call tests: missing attestation (None), simulated evidence (Simulated),
    //    capsule mismatch in challenge, and runtime_id mismatch in challenge all rejected!
    let stage_tmp_hw = tempfile::tempdir().unwrap();
    let mut expected_hw = std::collections::BTreeMap::new();
    for entry in &verified.manifest.payloads {
        let dst = stage_tmp_hw.path().join(&entry.logical_path);
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::copy(cap_dir.join("payload").join(&entry.content_address), &dst).unwrap();
        expected_hw.insert(
            entry.logical_path.clone(),
            nsep_core::providers::StagedPayloadExpectation {
                sha256: entry.sha256.clone(),
                size: entry.size,
            },
        );
    }
    let valid_challenge =
        build_deployment_challenge(&dig_hw, &hw_probe.capabilities().runtime_id).unwrap();
    let mut base_spec = DeploymentSpec {
        application_id: verified.manifest.application_id.clone(),
        vendor_id: verified.manifest.vendor_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        capsule_digest: verified.capsule_digest.clone(),
        staged_capsule_digest: verified.capsule_digest.clone(),
        staging_dir: stage_tmp_hw.path().to_path_buf(),
        expected_payloads: expected_hw,
        execution_requirements: verified.manifest.execution_requirements.clone(),
        authenticated_manifest_cbor: verified.manifest_bytes.clone(),
        deployment_challenge: valid_challenge.clone(),
        attestation: None,
    };

    // Missing None
    assert!(matches!(
        hw_probe.deploy_and_run(&base_spec).unwrap_err(),
        NsepError::AttestationFailed(_)
    ));

    // Simulated evidence submitted to HW runtime
    let mut sim_ev_spec = base_spec.clone();
    sim_ev_spec.attestation = Some(sim_att.attest(&valid_challenge).unwrap());
    assert!(matches!(
        hw_probe.deploy_and_run(&sim_ev_spec).unwrap_err(),
        NsepError::AttestationFailed(_)
    ));

    // Capsule digest mismatch inside challenge
    let wrong_cap_challenge = build_deployment_challenge(
        &format!("sha256:{}", "f".repeat(64)),
        &hw_probe.capabilities().runtime_id,
    )
    .unwrap();
    let mut wrong_cap_spec = base_spec.clone();
    wrong_cap_spec.deployment_challenge = wrong_cap_challenge.clone();
    wrong_cap_spec.attestation = Some(hw_att.attest(&wrong_cap_challenge).unwrap());
    assert!(matches!(
        hw_probe.deploy_and_run(&wrong_cap_spec).unwrap_err(),
        NsepError::AttestationFailed(_)
    ));

    // Runtime ID mismatch inside challenge
    let wrong_rt_challenge = build_deployment_challenge(&dig_hw, "other-runtime-id").unwrap();
    let mut wrong_rt_spec = base_spec.clone();
    wrong_rt_spec.deployment_challenge = wrong_rt_challenge.clone();
    wrong_rt_spec.attestation = Some(hw_att.attest(&wrong_rt_challenge).unwrap());
    assert!(matches!(
        hw_probe.deploy_and_run(&wrong_rt_spec).unwrap_err(),
        NsepError::AttestationFailed(_)
    ));

    // Stale evidence on direct runtime call
    base_spec.attestation = Some(stale_ev);
    assert!(matches!(
        hw_probe.deploy_and_run(&base_spec).unwrap_err(),
        NsepError::AttestationFailed(_)
    ));
    assert_eq!(hw_probe.invocation_count(), 0);

    // 8. Valid hardware-backed evidence bound to exact challenge & runtime succeeds!
    let summary = deploy_capsule(
        &dig_hw,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &hw_att,
        &anti_rb,
        &hw_probe,
    )
    .unwrap();
    assert!(!summary.execution.simulated);
    assert_eq!(hw_probe.invocation_count(), 1);
}

#[test]
fn network_isolation_and_memory_enforcement_and_overflow_checks() {
    let fx = Audit006Fixture::new();
    let enclave = fx.root.join("enclave-net-mem");
    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave,
        "enterprise-req",
        "tee-enclave-1",
    )
    .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let hw_att = TestOnlyHardwareAttestationFixture::new("tee-enclave-1");

    // 1. network_isolated = true rejects SimulatedWorkloadRuntime (even with AllowSimulated).
    let req_net_only = ExecutionRequirements {
        simulation_policy: SimulationPolicy::AllowSimulated,
        network_isolated: true,
        requires_attestation: false,
        min_memory_mb: 0,
        ..ExecutionRequirements::simulated_demo(None)
    };
    let (_, dig_net) =
        fx.build_and_import_capsule("net", req_net_only, &enclave, &anti_rb, &target_id, 1);
    let sim_att = SimulatedAttestationProvider::new("tee-enclave-1").unwrap();
    let sim_probe = ConfigurableProbeRuntime::new(sim_non_enforcing_caps());

    assert!(matches!(
        deploy_capsule(
            &dig_net,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &sim_att,
            &anti_rb,
            &SimulatedWorkloadRuntime,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert!(matches!(
        deploy_capsule(
            &dig_net,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &sim_att,
            &anti_rb,
            &sim_probe,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(sim_probe.invocation_count(), 0);

    // Rejects non-simulated runtime when NetworkIsolationCapability::None.
    let non_sim_no_net = ConfigurableProbeRuntime::new(RuntimeCapabilities {
        network_isolation: NetworkIsolationCapability::None,
        ..non_sim_enforcing_caps()
    });
    assert!(matches!(
        deploy_capsule(
            &dig_net,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &hw_att,
            &anti_rb,
            &non_sim_no_net,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(non_sim_no_net.invocation_count(), 0);

    // Accepted ONLY when runtime capability reports NetworkIsolationCapability::Enforced.
    let enforcing = ConfigurableProbeRuntime::new(non_sim_enforcing_caps());
    deploy_capsule(
        &dig_net,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &hw_att,
        &anti_rb,
        &enforcing,
    )
    .unwrap();
    assert_eq!(enforcing.invocation_count(), 1);

    // 2. min_memory_mb enforcement: unknown/unenforceable, insufficient, exact boundary, overflow.
    let req_512_mb = ExecutionRequirements {
        simulation_policy: SimulationPolicy::AllowSimulated,
        requires_attestation: true,
        network_isolated: true,
        min_memory_mb: 512,
        ..ExecutionRequirements::default()
    };
    let (_, dig_512) =
        fx.build_and_import_capsule("mem512", req_512_mb, &enclave, &anti_rb, &target_id, 1);

    // SimulatedWorkloadRuntime reports UnenforceableOrUnknown -> rejected.
    let req_sim_64 = ExecutionRequirements {
        simulation_policy: SimulationPolicy::RequireSimulated,
        requires_attestation: false,
        network_isolated: false,
        min_memory_mb: 64,
        ..ExecutionRequirements::simulated_demo(None)
    };
    let (_, dig_sim_64) =
        fx.build_and_import_capsule("sim64", req_sim_64, &enclave, &anti_rb, &target_id, 1);
    assert!(matches!(
        deploy_capsule(
            &dig_sim_64,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &sim_att,
            &anti_rb,
            &SimulatedWorkloadRuntime,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));

    // Non-sim runtime reporting UnenforceableOrUnknown -> rejected.
    let unknown_mem = ConfigurableProbeRuntime::new(RuntimeCapabilities {
        memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
        ..non_sim_enforcing_caps()
    });
    assert!(matches!(
        deploy_capsule(
            &dig_512,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &hw_att,
            &anti_rb,
            &unknown_mem,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(unknown_mem.invocation_count(), 0);

    // Insufficient enforceable memory (256 < 512) -> rejected.
    let insufficient_mem = ConfigurableProbeRuntime::new(RuntimeCapabilities {
        memory: MemoryEnforcementCapability::Enforceable {
            max_enforceable_mb: 256,
        },
        ..non_sim_enforcing_caps()
    });
    assert!(matches!(
        deploy_capsule(
            &dig_512,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &hw_att,
            &anti_rb,
            &insufficient_mem,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(insufficient_mem.invocation_count(), 0);

    // Runtime reporting overflowing max_enforceable_mb -> rejected safely without wrap-around.
    let overflowing_rt = ConfigurableProbeRuntime::new(RuntimeCapabilities {
        memory: MemoryEnforcementCapability::Enforceable {
            max_enforceable_mb: u64::MAX,
        },
        ..non_sim_enforcing_caps()
    });
    assert!(matches!(
        deploy_capsule(
            &dig_512,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &hw_att,
            &anti_rb,
            &overflowing_rt,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(overflowing_rt.invocation_count(), 0);

    // Exact match (512 == 512) & greater (1024 >= 512) -> accepted!
    let exact_mem = ConfigurableProbeRuntime::new(RuntimeCapabilities {
        memory: MemoryEnforcementCapability::Enforceable {
            max_enforceable_mb: 512,
        },
        ..non_sim_enforcing_caps()
    });
    deploy_capsule(
        &dig_512,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &hw_att,
        &anti_rb,
        &exact_mem,
    )
    .unwrap();
    assert_eq!(exact_mem.invocation_count(), 1);

    let full_mem = ConfigurableProbeRuntime::new(non_sim_enforcing_caps());
    deploy_capsule(
        &dig_512,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &hw_att,
        &anti_rb,
        &full_mem,
    )
    .unwrap();
    assert_eq!(full_mem.invocation_count(), 1);
    assert_eq!(512 * BYTES_PER_MIB, 536_870_912);
}

#[test]
fn midflight_runtime_capability_downgrade_and_caller_spec_tampering_fail_closed() {
    let fx = Audit006Fixture::new();
    let enclave = fx.root.join("enclave-toctou-spec");
    let enclave_id = LocalSoftwareEnclaveIdentityProvider::initialize(
        &enclave,
        "enterprise-req",
        "tee-enclave-1",
    )
    .unwrap();
    let target_id = enclave_id.instance_identity().unwrap();
    let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
    let hw_att = TestOnlyHardwareAttestationFixture::new("tee-enclave-1");

    let strict_reqs = ExecutionRequirements {
        entrypoint: Some("run.sh".to_string()),
        ..ExecutionRequirements::default()
    };
    let (cap_dir, dig_strict) =
        fx.build_and_import_capsule("strict", strict_reqs, &enclave, &anti_rb, &target_id, 1);

    // 1. Mid-flight capability degradation between control-plane pre-check and runtime invocation:
    // Control plane sees `non_sim_enforcing_caps()`, then runtime downgrades to no network isolation
    // or unenforceable memory when `deploy_and_run` executes!
    let degrading_net = ConfigurableProbeRuntime::with_midflight_downgrade(
        non_sim_enforcing_caps(),
        RuntimeCapabilities {
            network_isolation: NetworkIsolationCapability::None,
            ..non_sim_enforcing_caps()
        },
    );
    let err = deploy_capsule(
        &dig_strict,
        &enclave,
        &fx.trust_store,
        &enclave_id,
        &hw_att,
        &anti_rb,
        &degrading_net,
    )
    .expect_err("midflight capability degradation must fail closed at runtime boundary");
    assert!(matches!(err, NsepError::RuntimeError(_)));
    assert_eq!(
        degrading_net.invocation_count(),
        0,
        "workload must never execute after runtime capability loss"
    );

    let degrading_mem = ConfigurableProbeRuntime::with_midflight_downgrade(
        non_sim_enforcing_caps(),
        RuntimeCapabilities {
            memory: MemoryEnforcementCapability::UnenforceableOrUnknown,
            ..non_sim_enforcing_caps()
        },
    );
    assert!(matches!(
        deploy_capsule(
            &dig_strict,
            &enclave,
            &fx.trust_store,
            &enclave_id,
            &hw_att,
            &anti_rb,
            &degrading_mem,
        )
        .unwrap_err(),
        NsepError::RuntimeError(_)
    ));
    assert_eq!(degrading_mem.invocation_count(), 0);

    // 2. Caller-constructed DeploymentSpec cannot weaken authenticated manifest requirements.
    let verified = verify_capsule(&cap_dir, &fx.trust_store, true).unwrap();
    let stage_tmp_strict = tempfile::tempdir().unwrap();
    let mut expected_strict = std::collections::BTreeMap::new();
    for entry in &verified.manifest.payloads {
        let dst = stage_tmp_strict.path().join(&entry.logical_path);
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::copy(cap_dir.join("payload").join(&entry.content_address), &dst).unwrap();
        expected_strict.insert(
            entry.logical_path.clone(),
            nsep_core::providers::StagedPayloadExpectation {
                sha256: entry.sha256.clone(),
                size: entry.size,
            },
        );
    }
    let hw_probe = ConfigurableProbeRuntime::new(non_sim_enforcing_caps());
    let challenge =
        build_deployment_challenge(&dig_strict, &hw_probe.capabilities().runtime_id).unwrap();
    let hw_evidence = hw_att.attest(&challenge).unwrap();

    // Case 2a: Keep authenticated_manifest_cbor + capsule_digest intact, but caller weakens
    // `spec.execution_requirements` to `simulated_demo(...)`.
    let caller_weakened_spec = DeploymentSpec {
        application_id: verified.manifest.application_id.clone(),
        vendor_id: verified.manifest.vendor_id.clone(),
        application_version: verified.manifest.application_version.clone(),
        capsule_digest: verified.capsule_digest.clone(),
        staged_capsule_digest: verified.capsule_digest.clone(),
        staging_dir: stage_tmp_strict.path().to_path_buf(),
        expected_payloads: expected_strict,
        execution_requirements: ExecutionRequirements::simulated_demo(Some("run.sh".to_string())),
        authenticated_manifest_cbor: verified.manifest_bytes.clone(),
        deployment_challenge: challenge.clone(),
        attestation: Some(hw_evidence.clone()),
    };
    assert!(matches!(
        hw_probe.deploy_and_run(&caller_weakened_spec).unwrap_err(),
        NsepError::InvalidManifest(_)
    ));
    assert_eq!(hw_probe.invocation_count(), 0);

    // Even if caller submits the weakened spec directly to SimulatedWorkloadRuntime, rejected!
    let sim_challenge = build_deployment_challenge(
        &dig_strict,
        &SimulatedWorkloadRuntime.capabilities().runtime_id,
    )
    .unwrap();
    let mut caller_weakened_sim_spec = caller_weakened_spec.clone();
    caller_weakened_sim_spec.deployment_challenge = sim_challenge;
    caller_weakened_sim_spec.attestation = None;
    assert!(matches!(
        SimulatedWorkloadRuntime
            .deploy_and_run(&caller_weakened_sim_spec)
            .unwrap_err(),
        NsepError::InvalidManifest(_)
    ));

    // Case 2b: Caller attempts to substitute forged manifest CBOR bytes inside `DeploymentSpec`
    // while preserving the approved `capsule_digest`.
    let mut forged_manifest: CapsuleManifest =
        from_canonical_cbor(&verified.manifest_bytes).unwrap();
    forged_manifest.execution_requirements =
        ExecutionRequirements::simulated_demo(Some("run.sh".to_string()));
    let forged_bytes = nsep_core::cbor::to_canonical_cbor(&forged_manifest).unwrap();
    let substituted_cbor_spec = DeploymentSpec {
        execution_requirements: forged_manifest.execution_requirements,
        authenticated_manifest_cbor: forged_bytes,
        ..caller_weakened_spec
    };
    assert!(matches!(
        hw_probe.deploy_and_run(&substituted_cbor_spec).unwrap_err(),
        NsepError::IntegrityFailure(_)
    ));
    assert_eq!(hw_probe.invocation_count(), 0);
    let _ = SIMULATED_MARKER;
}
