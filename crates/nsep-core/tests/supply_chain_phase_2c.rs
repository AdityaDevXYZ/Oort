//! Integration and adversarial tests for Phase 2-C Supply-Chain Assurance (`SBOM` & `in-toto/SLSA v1`).

use std::fs;
use std::path::Path;

use tempfile::TempDir;

use nsep_core::capsule::{
    inspect_path_strict, pack_capsule_v2, verify_capsule_with_policy, OfflineVerificationPolicy,
    PackProvenanceConfig, PackRequest, PackSbomMode, PackV2Request, ProvenanceVerificationState,
    SbomVerificationState,
};
use nsep_core::cbor::sha256_hex;
use nsep_core::error::NsepError;
use nsep_core::limits::ResourceLimits;
use nsep_core::manifest::{
    ExecutionRequirements, SimulationPolicy, EXECUTION_REQUIREMENTS_SCHEMA_VERSION,
};
use nsep_core::providers::{LocalSoftwareKeyProvider, LocalSoftwareRecipientKeyProvider};
use nsep_core::supply_chain::{SbomCompleteness, SbomFormat};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};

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

fn vendor_attested_cyclonedx_bytes(spec_version: &str, payload_sha: &str) -> Vec<u8> {
    serde_json::to_vec_pretty(&serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "version": 1,
        "serialNumber": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "metadata": {
            "timestamp": "2026-12-14T00:00:00Z",
            "component": {
                "type": "application",
                "name": "sc-app",
                "version": "1.0.0"
            },
            "tools": {
                "components": [{ "type": "application", "name": "cargo-cyclonedx", "version": "0.5.7" }]
            },
            "properties": [
                { "name": "oort:sbom_completeness", "value": "vendor_attested" }
            ]
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "pkg:cargo/nsep-core@0.1.0",
                "name": "nsep-core",
                "version": "0.1.0",
                "purl": "pkg:cargo/nsep-core@0.1.0",
                "hashes": [{ "alg": "SHA-256", "content": payload_sha }]
            }
        ]
    }))
    .unwrap()
}

fn valid_spdx_bytes(payload_sha: &str) -> Vec<u8> {
    serde_json::to_vec_pretty(&serde_json::json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "sc-app-spdx",
        "documentNamespace": "https://vendor.example/spdx/sc-app-1.0.0",
        "creationInfo": {
            "created": "2026-12-14T00:00:00Z",
            "creators": ["Organization: AcmeAI", "Tool: syft-1.9.0"]
        },
        "packages": [
            {
                "name": "sc-runtime",
                "SPDXID": "SPDXRef-Package-sc-runtime",
                "versionInfo": "1.0.0",
                "downloadLocation": "NOASSERTION",
                "checksums": [{ "algorithm": "SHA256", "checksumValue": payload_sha }]
            }
        ]
    }))
    .unwrap()
}

#[test]
fn supply_chain_cyclonedx_spdx_local_inventory_honesty_and_provenance_policy() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let ts_path = root.join("trust.json");

    let vendor_rel = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
        "v-rel-1",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "acme-ai",
        &root.join("v_rel.json"),
        Some(&ts_path),
    )
    .unwrap();
    let vendor_prov = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
        "v-prov-1",
        TrustDomain::Vendor,
        KeyRole::VendorProvenance,
        "acme-ai",
        &root.join("v_prov.json"),
        Some(&ts_path),
    )
    .unwrap();
    let other_vendor_prov = LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
        "other-prov-1",
        TrustDomain::Vendor,
        KeyRole::VendorProvenance,
        "other-vendor",
        &root.join("other_prov.json"),
        Some(&ts_path),
    )
    .unwrap();
    let ent_rcpt = LocalSoftwareRecipientKeyProvider::generate_to_path_with_trust_store(
        "ent-r-1",
        "enterprise-a",
        &root.join("ent_r.json"),
        Some(&ts_path),
    )
    .unwrap();
    let store = TrustStore::load_from_path(&ts_path).unwrap();

    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    let payload_bytes = b"model-payload-v1";
    fs::write(src.join("worker.bin"), payload_bytes).unwrap();
    let reqs = ExecutionRequirements {
        schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION.to_string(),
        entrypoint: Some("worker.bin".to_string()),
        simulation_policy: SimulationPolicy::RequireSimulated,
        requires_attestation: false,
        min_memory_mb: 0,
        network_isolated: false,
        oci_profile: None,
    };

    // 1. Sealed + VendorAttested CycloneDX 1.5 + VendorProvenance DSSE.
    let cap_cdx = root.join("cap-cdx");
    pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src.clone(),
                output_dir: cap_cdx.clone(),
                application_id: "sc-app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: reqs.clone(),
            },
            sealing_enabled: true,
            recipients: vec![ent_rcpt.trusted_record()],
            sbom: PackSbomMode::Provided {
                bytes: vendor_attested_cyclonedx_bytes("1.5", &sha256_hex(payload_bytes)),
                completeness: SbomCompleteness::VendorAttested,
            },
            provenance: Some(PackProvenanceConfig {
                signer: &vendor_prov,
                build_type: "https://slsa.dev/custom-build/v1".to_string(),
                builder_id: "https://acme.example/builder/1".to_string(),
                invocation_id: "build-001".to_string(),
                resolved_dependencies: Vec::new(),
            }),
        },
        &vendor_rel,
    )
    .unwrap();

    let strict_policy = OfflineVerificationPolicy {
        require_approval: false,
        require_sealed: true,
        require_sbom: true,
        require_vendor_attested_sbom: true,
        require_provenance: true,
        allow_vendor_release_key_for_provenance: false,
        require_recipient_unwrap: true,
    };
    let v_cdx = verify_capsule_with_policy(
        &cap_cdx,
        &store,
        None,
        Some(&ent_rcpt),
        &strict_policy,
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        v_cdx.verification_report.sbom,
        SbomVerificationState::Verified(ref s)
            if s.format == SbomFormat::CycloneDxJson && s.completeness == SbomCompleteness::VendorAttested
    ));
    assert!(matches!(
        v_cdx.verification_report.provenance,
        ProvenanceVerificationState::Verified(ref p)
            if p.signer_role == KeyRole::VendorProvenance && !p.reproducibility_verified
    ));
    let insp = inspect_path_strict(&cap_cdx).unwrap();
    assert_eq!(insp["sbom"]["completeness"], "vendor_attested");

    // 2. Sealed + SPDX 2.3 + VendorRelease provenance signature (rejected unless explicitly allowed).
    let cap_spdx = root.join("cap-spdx");
    pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src.clone(),
                output_dir: cap_spdx.clone(),
                application_id: "sc-app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.1.0".to_string(),
                release_sequence: 2,
                execution_requirements: reqs.clone(),
            },
            sealing_enabled: true,
            recipients: vec![ent_rcpt.trusted_record()],
            sbom: PackSbomMode::Provided {
                bytes: valid_spdx_bytes(&sha256_hex(payload_bytes)),
                completeness: SbomCompleteness::VendorAttested,
            },
            provenance: Some(PackProvenanceConfig {
                signer: &vendor_rel,
                build_type: "https://slsa.dev/custom-build/v1".to_string(),
                builder_id: "https://acme.example/builder/2".to_string(),
                invocation_id: "build-002".to_string(),
                resolved_dependencies: Vec::new(),
            }),
        },
        &vendor_rel,
    )
    .unwrap();
    assert!(matches!(
        verify_capsule_with_policy(
            &cap_spdx,
            &store,
            None,
            Some(&ent_rcpt),
            &strict_policy,
            &ResourceLimits::default(),
        )
        .unwrap_err(),
        NsepError::SupplyChainError(_)
    ));

    let allow_rel_policy = OfflineVerificationPolicy {
        allow_vendor_release_key_for_provenance: true,
        ..strict_policy.clone()
    };
    let v_spdx = verify_capsule_with_policy(
        &cap_spdx,
        &store,
        None,
        Some(&ent_rcpt),
        &allow_rel_policy,
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        v_spdx.verification_report.sbom,
        SbomVerificationState::Verified(ref s) if s.format == SbomFormat::SpdxJson
    ));
    assert!(matches!(
        v_spdx.verification_report.provenance,
        ProvenanceVerificationState::Verified(ref p) if p.signer_role == KeyRole::VendorRelease
    ));

    // 3. Honest LocalFileInventory: accepted when `require_sbom = true`, rejected when `require_vendor_attested_sbom = true`.
    let cap_local = root.join("cap-local-inv");
    pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src.clone(),
                output_dir: cap_local.clone(),
                application_id: "sc-app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.2.0".to_string(),
                release_sequence: 3,
                execution_requirements: reqs.clone(),
            },
            sealing_enabled: false,
            recipients: Vec::new(),
            sbom: PackSbomMode::LocalFileInventory,
            provenance: None,
        },
        &vendor_rel,
    )
    .unwrap();
    let v_local = verify_capsule_with_policy(
        &cap_local,
        &store,
        None,
        None,
        &OfflineVerificationPolicy {
            require_sbom: true,
            ..OfflineVerificationPolicy::default()
        },
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(matches!(
        v_local.verification_report.sbom,
        SbomVerificationState::Verified(ref s) if s.completeness == SbomCompleteness::LocalFileInventory
    ));
    let err_attested = verify_capsule_with_policy(
        &cap_local,
        &store,
        None,
        None,
        &OfflineVerificationPolicy {
            require_vendor_attested_sbom: true,
            ..OfflineVerificationPolicy::default()
        },
        &ResourceLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err_attested, NsepError::SupplyChainError(_)));

    // Refuses attempting to package with cross-vendor provenance key.
    assert!(pack_capsule_v2(
        &PackV2Request {
            base: PackRequest {
                source_dir: src,
                output_dir: root.join("cap-wrong-prov"),
                application_id: "sc-app".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.3.0".to_string(),
                release_sequence: 4,
                execution_requirements: reqs,
            },
            sealing_enabled: false,
            recipients: Vec::new(),
            sbom: PackSbomMode::None,
            provenance: Some(PackProvenanceConfig {
                signer: &other_vendor_prov,
                build_type: "https://slsa.dev/custom-build/v1".to_string(),
                builder_id: "https://other.example/builder/1".to_string(),
                invocation_id: "build-bad".to_string(),
                resolved_dependencies: Vec::new(),
            }),
        },
        &vendor_rel,
    )
    .is_err());

    // Transplanting `provenance.dsse.json` from `cap_spdx` into `cap_cdx` fails closed.
    let cap_transplanted = root.join("cap-transplant");
    copy_dir_recursive(&cap_cdx, &cap_transplanted);
    fs::copy(
        cap_spdx.join("signatures/provenance.dsse.json"),
        cap_transplanted.join("signatures/provenance.dsse.json"),
    )
    .unwrap();
    assert!(verify_capsule_with_policy(
        &cap_transplanted,
        &store,
        None,
        None,
        &allow_rel_policy,
        &ResourceLimits::default(),
    )
    .is_err());

    // Tampering `supply_chain/sbom.json` fails digest validation against manifest & provenance.
    let cap_tamper_sbom = root.join("cap-tamper-sbom");
    copy_dir_recursive(&cap_cdx, &cap_tamper_sbom);
    fs::write(
        cap_tamper_sbom.join("supply_chain/sbom.json"),
        vendor_attested_cyclonedx_bytes("1.6", &sha256_hex(b"other")),
    )
    .unwrap();
    assert!(verify_capsule_with_policy(
        &cap_tamper_sbom,
        &store,
        None,
        None,
        &strict_policy,
        &ResourceLimits::default(),
    )
    .is_err());
}

#[test]
fn supply_chain_enforces_sbom_size_and_nesting_depth_limits() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let vendor_rel = LocalSoftwareKeyProvider::generate(
        "v-rel-lim",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "acme-ai",
    )
    .unwrap();
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.bin"), b"payload").unwrap();

    // Oversized SBOM rejected by tight ResourceLimits.
    let sbom = vendor_attested_cyclonedx_bytes("1.6", &sha256_hex(b"payload"));
    let tight = ResourceLimits {
        max_sbom_bytes: 32,
        ..ResourceLimits::default()
    };
    let reqs = ExecutionRequirements {
        schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION.to_string(),
        entrypoint: Some("a.bin".to_string()),
        simulation_policy: SimulationPolicy::RequireSimulated,
        requires_attestation: false,
        min_memory_mb: 0,
        network_isolated: false,
        oci_profile: None,
    };
    assert!(matches!(
        nsep_core::capsule::pack_capsule_v2_with_limits(
            &PackV2Request {
                base: PackRequest {
                    source_dir: src.clone(),
                    output_dir: root.join("cap-oversized"),
                    application_id: "lim".to_string(),
                    vendor_id: "acme-ai".to_string(),
                    application_version: "1.0.0".to_string(),
                    release_sequence: 1,
                    execution_requirements: reqs.clone(),
                },
                sealing_enabled: false,
                recipients: Vec::new(),
                sbom: PackSbomMode::Provided {
                    bytes: sbom,
                    completeness: SbomCompleteness::VendorAttested,
                },
                provenance: None,
            },
            &vendor_rel,
            &tight,
        )
        .unwrap_err(),
        NsepError::SupplyChainError(_)
    ));

    // Deeply nested JSON SBOM (> 32 depth) rejected before stack recursion issues.
    let nested = format!("{}{}", "[".repeat(48), "]".repeat(48));
    assert!(matches!(
        nsep_core::supply_chain::validate_sbom_json_bytes(
            nested.as_bytes(),
            None,
            &ResourceLimits::default()
        )
        .unwrap_err(),
        NsepError::SupplyChainError(_)
    ));
}
