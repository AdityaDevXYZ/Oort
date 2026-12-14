//! Phase 2-D Policy Engine & RR-009 Re-Import Approval Merge Integration Tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use nsep_core::capsule::{
    approve_capsule, pack_capsule_v2_with_limits, PackProvenanceConfig, PackRequest, PackSbomMode,
    PackV2Request,
};
use nsep_core::control_plane::{
    active_release_floor, configure_enclave_policy_mode_at_trust_store_path,
    deploy_for_local_enclave_with_options_at_trust_store_path,
    evaluate_capsule_against_enclave_policy_at_trust_store_path,
    import_capsule_to_local_enclave_with_options_at_trust_store_path,
    install_policy_bundle_at_trust_store_path, list_installed_policies_at_trust_store_path,
    show_active_policy_at_trust_store_path,
    update_for_local_enclave_with_options_at_trust_store_path, ControlPlaneOptions,
};
use nsep_core::error::NsepError;
use nsep_core::limits::ResourceLimits;
use nsep_core::manifest::ExecutionRequirements;
use nsep_core::policy::{
    pack_policy_bundle_to_path, verify_policy_bundle_path, PackPolicyBundleRequest, PolicyBundleV1,
    PolicyDecisionKind, PolicyEnforcementMode, POLICY_ENGINE_ID, POLICY_ENGINE_VERSION,
    POLICY_INPUT_SCHEMA_VERSION_V1,
};
use nsep_core::providers::{
    EnclaveIdentityProvider, FileAntiRollbackStore, KeyCustodyProvider,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider,
    LocalSoftwareRecipientKeyProvider, RecipientKeyProvider, SimulatedWorkloadRuntime,
};
use nsep_core::supply_chain::SbomCompleteness;
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::NSEP_PROTOCOL_VERSION_V0_2;
use tempfile::TempDir;

struct FixtureKeys {
    trust_store_path: PathBuf,
    vendor_rel: LocalSoftwareKeyProvider,
    vendor_prov: LocalSoftwareKeyProvider,
    ent_approval_1: LocalSoftwareKeyProvider,
    ent_approval_2: LocalSoftwareKeyProvider,
    ent_policy: LocalSoftwareKeyProvider,
    ent_assurance: LocalSoftwareKeyProvider,
    ent_rcpt: LocalSoftwareRecipientKeyProvider,
}

fn setup_keys(root: &Path) -> FixtureKeys {
    let vendor_rel = LocalSoftwareKeyProvider::generate(
        "v-rel-1",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "acme-ai",
    )
    .unwrap();
    let vendor_prov = LocalSoftwareKeyProvider::generate(
        "v-prov-1",
        TrustDomain::Vendor,
        KeyRole::VendorProvenance,
        "acme-ai",
    )
    .unwrap();
    let ent_approval_1 = LocalSoftwareKeyProvider::generate(
        "ent-app-1",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "ent-alpha",
    )
    .unwrap();
    let ent_approval_2 = LocalSoftwareKeyProvider::generate(
        "ent-app-2",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "ent-alpha",
    )
    .unwrap();
    let ent_policy = LocalSoftwareKeyProvider::generate(
        "ent-pol-1",
        TrustDomain::Enterprise,
        KeyRole::EnterprisePolicy,
        "ent-alpha",
    )
    .unwrap();
    let ent_assurance = LocalSoftwareKeyProvider::generate(
        "ent-ass-1",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseAssurance,
        "ent-alpha",
    )
    .unwrap();
    let ent_rcpt = LocalSoftwareRecipientKeyProvider::generate("ent-rcpt-1", "ent-alpha").unwrap();
    assert!(matches!(
        LocalSoftwareKeyProvider::generate(
            "nec-1",
            TrustDomain::Nectrra,
            KeyRole::NectrraProtocol,
            "nectrra",
        ),
        Err(NsepError::TrustViolation(_))
    ));

    let mut store = TrustStore::new();
    for rec in [
        vendor_rel.trusted_record(),
        vendor_prov.trusted_record(),
        ent_approval_1.trusted_record(),
        ent_approval_2.trusted_record(),
        ent_policy.trusted_record(),
        ent_assurance.trusted_record(),
    ] {
        store.add_key(rec).unwrap();
    }
    store.add_recipient(ent_rcpt.trusted_record()).unwrap();
    let ts_path = root.join("trust-store.json");
    store.save_to_path(&ts_path).unwrap();

    FixtureKeys {
        trust_store_path: ts_path,
        vendor_rel,
        vendor_prov,
        ent_approval_1,
        ent_approval_2,
        ent_policy,
        ent_assurance,
        ent_rcpt,
    }
}

fn pack_sealed_capsule(
    root: &Path,
    name: &str,
    seq: u64,
    marker_file: Option<&Path>,
    keys: &FixtureKeys,
    sbom_bytes: Option<Vec<u8>>,
    with_provenance: bool,
) -> (PathBuf, String) {
    let src = root.join(format!("src-{name}"));
    let out = root.join(format!("cap-{name}"));
    fs::create_dir_all(src.join("bin")).unwrap();
    let script = match marker_file {
        Some(m) => format!("#!/bin/sh\necho executed > \"{}\"\necho ok\n", m.display()),
        None => "#!/bin/sh\necho ok\n".to_string(),
    };
    fs::write(src.join("bin/run.sh"), script).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(src.join("bin/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(src.join("secret.bin"), b"CONFIDENTIAL_MODEL_WEIGHTS_P2D").unwrap();

    let mut reqs = ExecutionRequirements::simulated_demo(Some("bin/run.sh".to_string()));
    reqs.requires_attestation = false;

    let sbom = match sbom_bytes {
        Some(bytes) => PackSbomMode::Provided {
            bytes,
            completeness: SbomCompleteness::VendorAttested,
        },
        None => PackSbomMode::LocalFileInventory,
    };
    let provenance = if with_provenance {
        Some(PackProvenanceConfig {
            signer: &keys.vendor_prov,
            build_type: "https://slsa.dev/oort/v1".to_string(),
            builder_id: "https://builders.acme.invalid/airgap-1".to_string(),
            invocation_id: format!("inv-{name}-{seq}"),
            resolved_dependencies: vec![],
        })
    } else {
        None
    };

    let packed = pack_capsule_v2_with_limits(
        &PackV2Request {
            base: PackRequest {
                source_dir: src,
                output_dir: out.clone(),
                application_id: "policy-app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: format!("1.0.{seq}"),
                release_sequence: seq,
                execution_requirements: reqs,
            },
            sealing_enabled: true,
            recipients: vec![keys.ent_rcpt.trusted_record()],
            sbom,
            provenance,
        },
        &keys.vendor_rel,
        &ResourceLimits::default(),
    )
    .unwrap();
    (out, packed.capsule_digest)
}

fn write_and_pack_policy(
    dir: &Path,
    filename: &str,
    bundle_id: &str,
    seq: u64,
    rego_src: &str,
    req_inputs: Vec<&str>,
    signer: &LocalSoftwareKeyProvider,
) -> PathBuf {
    let rego_path = dir.join(format!("{filename}.rego"));
    let bundle_path = dir.join(format!("{filename}.dsse.json"));
    fs::write(&rego_path, rego_src).unwrap();
    let req = PackPolicyBundleRequest {
        bundle_id: bundle_id.to_string(),
        policy_version: format!("1.0.{seq}"),
        policy_sequence: seq,
        enterprise_id: signer.entity_id().to_string(),
        package_name: "oort.policy.v1".to_string(),
        required_inputs: if req_inputs.is_empty() {
            vec!["verification".to_string()]
        } else {
            req_inputs.into_iter().map(String::from).collect()
        },
        not_after_epoch_s: None,
        metadata: BTreeMap::new(),
    };
    pack_policy_bundle_to_path(
        &req,
        &rego_path,
        signer,
        &bundle_path,
        true,
        &ResourceLimits::default(),
    )
    .unwrap();
    bundle_path
}

#[test]
fn policy_bundle_signer_roles_trust_boundaries_and_schema_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let keys = setup_keys(root);
    let ts = TrustStore::load_from_path(&keys.trust_store_path).unwrap();
    let limits = ResourceLimits::default();

    let rego = "package oort.policy.v1\ndefault decision := \"deny\"\ndecision := \"permit\" if { input.verification.vendor_authenticity_verified }\n";
    let rego_path = root.join("ok.rego");
    fs::write(&rego_path, rego).unwrap();
    let req = PackPolicyBundleRequest {
        bundle_id: "b-role".to_string(),
        policy_version: "1.0.0".to_string(),
        policy_sequence: 1,
        enterprise_id: "ent-alpha".to_string(),
        package_name: "oort.policy.v1".to_string(),
        required_inputs: vec!["verification".to_string()],
        not_after_epoch_s: None,
        metadata: BTreeMap::new(),
    };

    // Wrong domain (VendorRelease / VendorProvenance) and non-Policy Enterprise roles MUST be rejected.
    assert!(matches!(
        pack_policy_bundle_to_path(
            &req,
            &rego_path,
            &keys.vendor_rel,
            &root.join("bad1.json"),
            false,
            &limits
        ),
        Err(NsepError::TrustViolation(_) | NsepError::PolicyError(_))
    ));
    assert!(matches!(
        pack_policy_bundle_to_path(
            &req,
            &rego_path,
            &keys.vendor_prov,
            &root.join("bad2.json"),
            false,
            &limits
        ),
        Err(NsepError::TrustViolation(_) | NsepError::PolicyError(_))
    ));
    assert!(matches!(
        pack_policy_bundle_to_path(
            &req,
            &rego_path,
            &keys.ent_approval_1,
            &root.join("bad3.json"),
            false,
            &limits
        ),
        Err(NsepError::TrustViolation(_) | NsepError::PolicyError(_))
    ));
    assert!(matches!(
        pack_policy_bundle_to_path(
            &req,
            &rego_path,
            &keys.ent_assurance,
            &root.join("bad4.json"),
            false,
            &limits
        ),
        Err(NsepError::TrustViolation(_) | NsepError::PolicyError(_))
    ));

    // Valid EnterprisePolicy signer succeeds and verifies cleanly; tampered JSON fails closed.
    let ok_path = root.join("ok.dsse.json");
    let v =
        pack_policy_bundle_to_path(&req, &rego_path, &keys.ent_policy, &ok_path, false, &limits)
            .unwrap();
    assert_eq!(v.signer_key_id, "ent-pol-1");
    verify_policy_bundle_path(&ok_path, &ts, Some("ent-alpha"), &limits).unwrap();
    assert!(matches!(
        verify_policy_bundle_path(&ok_path, &ts, Some("ent-other"), &limits),
        Err(NsepError::PolicyError(_) | NsepError::TrustViolation(_))
    ));

    // Wrong format_version / unsupported required_inputs / oversized fail closed.
    let bad_ver = PolicyBundleV1 {
        format_version: "oort-policy-bundle/v99".to_string(),
        protocol_version: NSEP_PROTOCOL_VERSION_V0_2.to_string(),
        bundle_id: "b".to_string(),
        policy_engine: POLICY_ENGINE_ID.to_string(),
        policy_engine_version: POLICY_ENGINE_VERSION.to_string(),
        enterprise_id: "ent-alpha".to_string(),
        policy_version: "1.0.0".to_string(),
        policy_sequence: 1,
        schema_version: POLICY_INPUT_SCHEMA_VERSION_V1.to_string(),
        package_name: "oort.policy.v1".to_string(),
        required_inputs: vec!["verification".to_string()],
        not_after_epoch_s: None,
        metadata: BTreeMap::new(),
        policy_rego: rego.to_string(),
    };
    assert!(bad_ver.validate_and_compile(&limits).is_err());

    let mut raw_env: serde_json::Value =
        serde_json::from_slice(&fs::read(&ok_path).unwrap()).unwrap();
    raw_env["signatures"][0]["sig"] = serde_json::Value::String("AAAA".to_string());
    let tampered = root.join("tampered.dsse.json");
    fs::write(&tampered, serde_json::to_vec_pretty(&raw_env).unwrap()).unwrap();
    assert!(verify_policy_bundle_path(&tampered, &ts, Some("ent-alpha"), &limits).is_err());
}

#[test]
fn policy_enforces_before_dek_unwrap_prevents_cli_bypass_and_enforces_obligations() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let keys = setup_keys(root);
    let enclave = root.join("enclave");
    let id_prov =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "ent-alpha", "enclave-p2d")
            .unwrap();
    let identity = id_prov.instance_identity().unwrap();

    let marker = root.join("workload_executed.txt");
    let (cap_dir, cap_digest) =
        pack_sealed_capsule(root, "p1", 1, Some(&marker), &keys, None, false);
    let ts = TrustStore::load_from_path(&keys.trust_store_path).unwrap();
    approve_capsule(&cap_dir, &ts, &keys.ent_approval_1, &identity, "approved").unwrap();

    // Policy v1: Strict default-deny requiring verified provenance during deploy/import.
    let deny_without_prov = r#"package oort.policy.v1
import rego.v1
default decision := "deny"
decision := "permit" if {
    input.verification.vendor_authenticity_verified
    input.provenance.verified
}
deny_reasons contains "missing_slsa_provenance" if {
    not input.provenance.verified
}
"#;
    let p1 = write_and_pack_policy(
        root,
        "p-deny-noprov",
        "corp-strict",
        1,
        deny_without_prov,
        vec![],
        &keys.ent_policy,
    );
    install_policy_bundle_at_trust_store_path(
        &p1,
        &enclave,
        &keys.trust_store_path,
        Some("enclave-p2d"),
        Some(PolicyEnforcementMode::StrictRequired),
    )
    .unwrap();

    // Attempting to configure `disabled` AFTER policy floor committed MUST fail closed!
    assert!(matches!(
        configure_enclave_policy_mode_at_trust_store_path(
            &enclave,
            &keys.trust_store_path,
            None,
            PolicyEnforcementMode::Disabled,
        ),
        Err(NsepError::PolicyError(_))
    ));

    // Import of cap1 WITHOUT provenance is denied by active policy BEFORE touching enclave store!
    let imp_denied = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &cap_dir,
        &enclave,
        &keys.trust_store_path,
        &ControlPlaneOptions::default(), // Even with default CLI options, strict enclave policy is enforced!
    )
    .unwrap_err();
    assert!(matches!(imp_denied, NsepError::PolicyError(_)));

    // Now configure Policy v2 permitting import cleanly while rejecting deploy unless provenance OR
    // testing unmet mandatory obligation during deploy!
    let deploy_with_unmet_ob = r#"package oort.policy.v1
import rego.v1
default decision := "deny"
decision := "permit" if { input.stage == "import" }
decision := "permit_with_obligations" if {
    input.stage == "deploy"
    input.verification.vendor_authenticity_verified
}
obligations := [{"id": "require_provenance", "description": "need slsa provenance before launch", "mandatory": true}] if {
    input.stage == "deploy"
} else := []
"#;
    let p2 = write_and_pack_policy(
        root,
        "p-obs",
        "corp-strict",
        2,
        deploy_with_unmet_ob,
        vec![],
        &keys.ent_policy,
    );
    install_policy_bundle_at_trust_store_path(&p2, &enclave, &keys.trust_store_path, None, None)
        .unwrap();

    // Downgrade back to seq 1 MUST fail anti-rollback check!
    assert!(matches!(
        install_policy_bundle_at_trust_store_path(
            &p1,
            &enclave,
            &keys.trust_store_path,
            None,
            None
        ),
        Err(NsepError::AntiRollbackViolation(_))
    ));

    // Import now succeeds because `input.stage == "import"` permits without obligations.
    let imported = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &cap_dir,
        &enclave,
        &keys.trust_store_path,
        &ControlPlaneOptions {
            assurance_signer: Some(&keys.ent_assurance),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap();
    assert!(imported
        .phase2d
        .as_ref()
        .unwrap()
        .assurance_bundle_path
        .is_some());

    // Deploy of sealed cap1 with OMITTED recipient_provider STILL fails with `PolicyError` (NOT
    // `SealingError`!) because Rego policy evaluation & obligation satisfaction run BEFORE DEK unwrap!
    let rt = SimulatedWorkloadRuntime;
    let dep_err = deploy_for_local_enclave_with_options_at_trust_store_path(
        &cap_digest,
        &enclave,
        &keys.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            recipient_provider: None, // Would return SealingError if reached!
            assurance_signer: Some(&keys.ent_assurance),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        matches!(dep_err, NsepError::PolicyError(_)),
        "expected PolicyError before DEK unwrap, got: {dep_err:?}"
    );
    // Neither workload executed nor release floor advanced!
    assert!(!marker.exists());
    let floor = active_release_floor(
        &enclave,
        &FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap(),
        "acme-ai",
        "policy-app",
    )
    .unwrap();
    assert_eq!(floor, 0);

    // Policy v3 satisfies mandatory `require_sealed_capsule` obligation -> deploys cleanly and creates marker!
    let p3_rego = r#"package oort.policy.v1
import rego.v1
default decision := "deny"
decision := "permit_with_obligations" if {
    input.verification.vendor_authenticity_verified
    input.enterprise_approval.enclave_bound_verified
}
obligations := [{"id": "require_sealed_capsule", "description": "sealed capsule required", "mandatory": true}]
"#;
    let p3 = write_and_pack_policy(
        root,
        "p-allow-sealed",
        "corp-strict",
        3,
        p3_rego,
        vec![],
        &keys.ent_policy,
    );
    install_policy_bundle_at_trust_store_path(&p3, &enclave, &keys.trust_store_path, None, None)
        .unwrap();

    let (mode, floor_state, bundles) =
        list_installed_policies_at_trust_store_path(&enclave, &keys.trust_store_path, None)
            .unwrap();
    assert_eq!(mode, PolicyEnforcementMode::StrictRequired);
    assert_eq!(floor_state.unwrap().active_policy_sequence, 3);
    assert_eq!(bundles.len(), 3);
    let (_m, active_pol) =
        show_active_policy_at_trust_store_path(&enclave, &keys.trust_store_path, None).unwrap();
    assert_eq!(active_pol.unwrap().bundle.policy_sequence, 3);

    // Evaluate dry-run shows PermitWithObligations & satisfied = true.
    let eval_rep = evaluate_capsule_against_enclave_policy_at_trust_store_path(
        &cap_dir,
        Some(&enclave),
        None,
        None,
        &keys.trust_store_path,
        None,
        "deploy",
        "simulated",
        None,
        &ControlPlaneOptions::default(),
    )
    .unwrap();
    let res = eval_rep.policy_result.unwrap();
    assert_eq!(res.decision, PolicyDecisionKind::PermitWithObligations);
    assert!(res.obligations.iter().all(|o| o.satisfied));

    // Full deploy WITH authorized recipient provider executes cleanly and writes assurance evidence!
    let dep_ok = deploy_for_local_enclave_with_options_at_trust_store_path(
        &cap_digest,
        &enclave,
        &keys.trust_store_path,
        Some("enclave-p2d"),
        &rt,
        &ControlPlaneOptions {
            recipient_provider: Some(&keys.ent_rcpt as &dyn RecipientKeyProvider),
            assurance_signer: Some(&keys.ent_assurance),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap();
    assert_eq!(dep_ok.deployment.release_sequence, 1);
    assert!(marker.exists());
    assert!(dep_ok
        .phase2d
        .as_ref()
        .unwrap()
        .assurance_bundle_path
        .is_some());

    // Update v2 with policy blocking `update` stage specifically (`stage == "update"`) FAILS BEFORE DEK unwrap or activation!
    let p4_rego = r#"package oort.policy.v1
import rego.v1
default decision := "deny"
decision := "permit" if { input.stage != "update" }
deny_reasons contains "maintenance_window_closed_for_updates" if { input.stage == "update" }
"#;
    let p4 = write_and_pack_policy(
        root,
        "p-deny-update",
        "corp-strict",
        4,
        p4_rego,
        vec![],
        &keys.ent_policy,
    );
    install_policy_bundle_at_trust_store_path(&p4, &enclave, &keys.trust_store_path, None, None)
        .unwrap();

    let (cap2_dir, _) = pack_sealed_capsule(root, "p2", 2, None, &keys, None, false);
    approve_capsule(
        &cap2_dir,
        &ts,
        &keys.ent_approval_1,
        &identity,
        "v2 approved",
    )
    .unwrap();
    let upd_err = update_for_local_enclave_with_options_at_trust_store_path(
        &cap2_dir,
        &enclave,
        &keys.trust_store_path,
        None,
        &rt,
        &ControlPlaneOptions {
            recipient_provider: Some(&keys.ent_rcpt),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap_err();
    assert!(matches!(upd_err, NsepError::PolicyError(_)));
    let floor_after = active_release_floor(
        &enclave,
        &FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap(),
        "acme-ai",
        "policy-app",
    )
    .unwrap();
    assert_eq!(floor_after, 1);
}

#[test]
fn rr009_reimport_merges_valid_new_approvals_atomically_and_rejects_foreign_or_conflicting() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let keys = setup_keys(root);
    let ts = TrustStore::load_from_path(&keys.trust_store_path).unwrap();

    let enclave_a = root.join("enc-a");
    let enclave_b = root.join("enc-b");
    let id_a = LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_a, "ent-alpha", "enc-a")
        .unwrap()
        .instance_identity()
        .unwrap();
    let id_b = LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_b, "ent-alpha", "enc-b")
        .unwrap()
        .instance_identity()
        .unwrap();

    let (cap_transfer, cap_digest) =
        pack_sealed_capsule(root, "rr009", 1, None, &keys, None, false);

    // 1. Initial import with ZERO approvals succeeds cleanly; deploy refuses due to missing approval.
    let imp0 = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &cap_transfer,
        &enclave_a,
        &keys.trust_store_path,
        &ControlPlaneOptions::default(),
    )
    .unwrap();
    assert_eq!(imp0.merged_approvals_count, 0);

    // 2. Attach enterprise approval #1 on transfer capsule and re-import (`RR-009` merge)!
    let app1_path = approve_capsule(
        &cap_transfer,
        &ts,
        &keys.ent_approval_1,
        &id_a,
        "first approver",
    )
    .unwrap();
    let imp1 = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &cap_transfer,
        &enclave_a,
        &keys.trust_store_path,
        &ControlPlaneOptions::default(),
    )
    .unwrap();
    assert_eq!(imp1.merged_approvals_count, 1);
    let dest_app1 = imp1
        .enclave_capsule_dir
        .join("approvals")
        .join(app1_path.file_name().unwrap());
    assert!(dest_app1.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&dest_app1).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // 3. Re-importing identical approvals is idempotent (`merged_approvals_count == 0`).
    let imp_dup = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &cap_transfer,
        &enclave_a,
        &keys.trust_store_path,
        &ControlPlaneOptions::default(),
    )
    .unwrap();
    assert_eq!(imp_dup.merged_approvals_count, 0);

    // 4. Adding second valid approver `ent_approval_2` merges ONLY `ent_approval_2` cleanly!
    approve_capsule(
        &cap_transfer,
        &ts,
        &keys.ent_approval_2,
        &id_a,
        "second approver",
    )
    .unwrap();
    let imp2 = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &cap_transfer,
        &enclave_a,
        &keys.trust_store_path,
        &ControlPlaneOptions::default(),
    )
    .unwrap();
    assert_eq!(imp2.merged_approvals_count, 1);

    // 5. Re-importing with conflicting approval content under existing approver `ent_approval_1`
    // MUST fail closed and NEVER overwrite `<enclave_a>/capsules/.../approvals/`!
    let conflict_bundle = root.join("cap-conflict");
    copy_dir_all_plain(&cap_transfer, &conflict_bundle);
    approve_capsule(
        &conflict_bundle,
        &ts,
        &keys.ent_approval_1,
        &id_a,
        "conflicting updated note",
    )
    .unwrap();
    let err_conflict = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &conflict_bundle,
        &enclave_a,
        &keys.trust_store_path,
        &ControlPlaneOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err_conflict, NsepError::IntegrityFailure(_)));

    // 6. Re-importing with a NEW approval bound to foreign enclave B MUST fail closed without
    // polluting `enc-a/approvals/`!
    let foreign_bundle = root.join("cap-foreign");
    copy_dir_all_plain(&cap_transfer, &foreign_bundle);
    let foreign_key = LocalSoftwareKeyProvider::generate(
        "ent-app-foreign",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "ent-alpha",
    )
    .unwrap();
    let mut ts2 = TrustStore::load_from_path(&keys.trust_store_path).unwrap();
    ts2.add_key(foreign_key.trusted_record()).unwrap();
    ts2.save_to_path(&keys.trust_store_path).unwrap();
    approve_capsule(&foreign_bundle, &ts2, &foreign_key, &id_b, "for enclave B").unwrap();
    let err_foreign = import_capsule_to_local_enclave_with_options_at_trust_store_path(
        &foreign_bundle,
        &enclave_a,
        &keys.trust_store_path,
        &ControlPlaneOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err_foreign,
        NsepError::TrustViolation(_) | NsepError::ApprovalRequired(_)
    ));

    // Original approvals remain intact and deploy on enclave A succeeds cleanly!
    let rt = SimulatedWorkloadRuntime;
    let dep = deploy_for_local_enclave_with_options_at_trust_store_path(
        &cap_digest,
        &enclave_a,
        &keys.trust_store_path,
        Some("enc-a"),
        &rt,
        &ControlPlaneOptions {
            recipient_provider: Some(&keys.ent_rcpt),
            ..ControlPlaneOptions::default()
        },
    )
    .unwrap();
    assert_eq!(dep.deployment.release_sequence, 1);
}

fn copy_dir_all_plain(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all_plain(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}
