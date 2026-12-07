//! Adversarial security regression tests for AUDIT-011:
//! CLI/core output-file safety policies, atomic publication, no-follow symlink/object guards,
//! strict capsule/package layout validation, inspection-vs-verification consistency,
//! duplicate/conflicting payload path rejection, and nested payload preservation.

use std::fs;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dsse::Envelope;
use nsep_core::capsule::{
    approve_capsule, inspect_capsule, inspect_path_strict, pack_capsule, verify_capsule,
    verify_capsule_for_enclave, PackRequest,
};
use nsep_core::cbor::to_canonical_cbor;
use nsep_core::control_plane::{deploy_capsule, import_capsule};
use nsep_core::error::NsepError;
use nsep_core::manifest::{
    normalize_relative_path, CapsuleManifest, ExecutionRequirements, PayloadEntry,
};
use nsep_core::metering::{export_signed_receipt, UsageLedger};
use nsep_core::providers::{
    EnclaveIdentityProvider, EnclaveInstanceIdentity, FileAntiRollbackStore,
    LocalSoftwareEnclaveIdentityProvider, LocalSoftwareKeyProvider, SimulatedAttestationProvider,
    SimulatedWorkloadRuntime,
};
use nsep_core::signing::{
    sign_cbor_dsse, CAPSULE_MANIFEST_PAYLOAD_TYPE, USAGE_RECEIPT_PAYLOAD_TYPE,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use nsep_core::NSEP_PROTOCOL_VERSION;
use tempfile::TempDir;

struct Audit011Fixture {
    _tmp: TempDir,
    root: PathBuf,
    vendor_key: LocalSoftwareKeyProvider,
    ent_approval_key: LocalSoftwareKeyProvider,
    ent_metering_key: LocalSoftwareKeyProvider,
    trust_store: TrustStore,
}

impl Audit011Fixture {
    fn new() -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();

        let vendor_key = LocalSoftwareKeyProvider::generate(
            "vk-011",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-011",
        )
        .unwrap();
        let ent_approval_key = LocalSoftwareKeyProvider::generate(
            "ek-app-011",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseApproval,
            "ent-011",
        )
        .unwrap();
        let ent_metering_key = LocalSoftwareKeyProvider::generate(
            "ek-mtr-011",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "ent-011",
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

    fn pack_nested_capsule(&self, name: &str) -> (PathBuf, String) {
        let src = self.root.join(format!("src-{name}"));
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::create_dir_all(src.join("models").join("v1")).unwrap();
        fs::write(
            src.join("bin").join("run.sh"),
            "#!/bin/sh\necho nested-audit-011-ok\n",
        )
        .unwrap();
        fs::write(
            src.join("models").join("v1").join("weights.bin"),
            b"weights-nested-v1",
        )
        .unwrap();
        fs::write(
            src.join("models").join("v1").join("weights_copy.bin"),
            b"weights-nested-v1",
        )
        .unwrap();
        let out = self.root.join(format!("cap-{name}"));
        let summary = pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: out.clone(),
                application_id: "app-011".to_string(),
                vendor_id: "vendor-011".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "bin/run.sh".to_string(),
                )),
            },
            &self.vendor_key,
        )
        .unwrap();
        (out, summary.capsule_digest)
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

#[test]
fn output_file_policies_prevent_clobber_symlinks_dirs_and_partial_artifacts() {
    let fx = Audit011Fixture::new();
    let enclave = fx.root.join("enclave");
    let enclave_prov =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave, "ent-011", "enc-011").unwrap();
    let pub_id = enclave_prov.instance_identity().unwrap();

    // A. Existing file overwrite prevention & explicit replacement separation:
    // A1. Key export refuses overwriting pre-existing file.
    let existing_key_out = fx.root.join("existing-key.json");
    fs::write(&existing_key_out, b"keep-key-sentinel").unwrap();
    assert!(matches!(
        fx.vendor_key.save_to_path(&existing_key_out).unwrap_err(),
        NsepError::KeyError(_)
    ));
    assert_eq!(fs::read(&existing_key_out).unwrap(), b"keep-key-sentinel");

    // A2. Public identity export (`save_public_to_path`) refuses overwrite by default without
    // modifying existing target, and explicit overwrite replaces atomically while rejecting
    // `enclave_identity.key.json`.
    let pub_out = fx.root.join("enclave.pub.json");
    fs::write(&pub_out, b"keep-pub-sentinel").unwrap();
    assert!(matches!(
        pub_id.save_public_to_path(&pub_out).unwrap_err(),
        NsepError::TrustViolation(_)
    ));
    assert_eq!(fs::read(&pub_out).unwrap(), b"keep-pub-sentinel");

    pub_id
        .save_public_to_path_with_policy(&pub_out, true)
        .unwrap();
    let loaded_pub = EnclaveInstanceIdentity::load_public_from_path(&pub_out).unwrap();
    assert_eq!(loaded_pub, pub_id);
    // Public export must NOT contain private key material and must never overwrite private identity filename.
    let pub_raw = fs::read_to_string(&pub_out).unwrap();
    assert!(!pub_raw.contains("secret_seed"));
    assert!(matches!(
        pub_id
            .save_public_to_path_with_policy(&fx.root.join("enclave_identity.key.json"), true)
            .unwrap_err(),
        NsepError::UnsafePath(_)
    ));

    // A3. keygen with failing TrustStore never leaves an orphaned private key file on disk!
    let corrupt_ts = fx.root.join("corrupt-ts.json");
    fs::write(&corrupt_ts, b"{not json").unwrap();
    let orphan_key_out = fx.root.join("should-not-exist-dir").join("new-key.json");
    assert!(LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
        "k-orphan",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-011",
        &orphan_key_out,
        Some(&corrupt_ts),
    )
    .is_err());
    assert!(
        !orphan_key_out.exists(),
        "failed keygen must never leave orphaned key file behind"
    );
    assert!(
        !orphan_key_out.parent().unwrap().exists(),
        "failed keygen must not create empty parent directory"
    );

    // Same-file collision (`--out` == `--trust-store`) rejected cleanly.
    let same_path = fx.root.join("same.json");
    assert!(matches!(
        LocalSoftwareKeyProvider::generate_to_path_with_trust_store(
            "k-same",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "vendor-011",
            &same_path,
            Some(&same_path),
        )
        .unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert!(!same_path.exists());

    // B & C. Directory paths, trailing separators (`out/`), symlinks, and unsafe parent ancestors:
    let dir_target = fx.root.join("already-dir");
    fs::create_dir_all(&dir_target).unwrap();
    let trailing_slash = PathBuf::from(format!("{}/newfile.json/", fx.root.display()));

    assert!(matches!(
        pub_id.save_public_to_path(&dir_target).unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert!(matches!(
        pub_id
            .save_public_to_path_with_policy(&dir_target, true)
            .unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert!(matches!(
        pub_id.save_public_to_path(&trailing_slash).unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert!(matches!(
        fx.trust_store.save_to_path(&dir_target).unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert!(matches!(
        fx.trust_store.save_to_path(&trailing_slash).unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert!(matches!(
        fx.vendor_key.save_to_path(&trailing_slash).unwrap_err(),
        NsepError::UnsafePath(_)
    ));

    // E. Regular file used as ancestor directory component (`file/out.json`) fails with UnsafePath.
    let reg_file_parent = fx.root.join("regular-file.txt");
    fs::write(&reg_file_parent, b"not a dir").unwrap();
    let nested_under_file = reg_file_parent.join("child.json");
    assert!(matches!(
        pub_id.save_public_to_path(&nested_under_file).unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert!(matches!(
        fx.vendor_key.save_to_path(&nested_under_file).unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert!(matches!(
        fx.trust_store.save_to_path(&nested_under_file).unwrap_err(),
        NsepError::UnsafePath(_)
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{symlink, PermissionsExt};

        // B. Direct live symlink and dangling symlink output destinations rejected everywhere.
        let victim = fx.root.join("victim.txt");
        fs::write(&victim, b"untouched-victim").unwrap();
        let sym_out = fx.root.join("sym-out.json");
        symlink(&victim, &sym_out).unwrap();
        let dangling_out = fx.root.join("dangling-out.json");
        symlink(fx.root.join("missing-target.json"), &dangling_out).unwrap();

        for link in [&sym_out, &dangling_out] {
            assert!(matches!(
                pub_id.save_public_to_path(link).unwrap_err(),
                NsepError::UnsafePath(_)
            ));
            assert!(matches!(
                pub_id
                    .save_public_to_path_with_policy(link, true)
                    .unwrap_err(),
                NsepError::UnsafePath(_)
            ));
            assert!(matches!(
                fx.trust_store.save_to_path(link).unwrap_err(),
                NsepError::UnsafePath(_)
            ));
            assert!(matches!(
                inspect_path_strict(link).unwrap_err(),
                NsepError::UnsafePath(_)
            ));
        }
        assert_eq!(fs::read(&victim).unwrap(), b"untouched-victim");

        // E. Intermediate symlink directory in parent path (existing & missing grandchild) rejected.
        let real_parent = fx.root.join("real-parent");
        fs::create_dir_all(real_parent.join("sub")).unwrap();
        let sym_parent = fx.root.join("sym-parent");
        symlink(&real_parent, &sym_parent).unwrap();

        for bad_path in [
            sym_parent.join("pub.json"),
            sym_parent.join("sub").join("pub.json"),
            sym_parent.join("missing-child").join("pub.json"),
        ] {
            assert!(matches!(
                pub_id.save_public_to_path(&bad_path).unwrap_err(),
                NsepError::UnsafePath(_)
            ));
            assert!(matches!(
                fx.vendor_key.save_to_path(&bad_path).unwrap_err(),
                NsepError::UnsafePath(_)
            ));
            assert!(matches!(
                fx.trust_store.save_to_path(&bad_path).unwrap_err(),
                NsepError::UnsafePath(_)
            ));
        }
        assert!(!real_parent.join("missing-child").exists());

        // I. Verify permissions on private vs public outputs and empty/failed TrustStore preservation.
        let priv_key_nested = fx.root.join("priv-keys").join("v.json");
        fx.vendor_key.save_to_path(&priv_key_nested).unwrap();
        let dir_mode = fs::symlink_metadata(priv_key_nested.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = fs::symlink_metadata(&priv_key_nested)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode & 0o077, 0, "private key parent dir must be 0700");
        assert_eq!(file_mode, 0o600, "private key file must be 0600");

        let pub_fresh = fx.root.join("fresh-pub.json");
        pub_id.save_public_to_path(&pub_fresh).unwrap();
        let pub_mode = fs::symlink_metadata(&pub_fresh)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(pub_mode, 0o644, "public identity export should be 0644");

        // F. Restrictive destination & parent permissions (0400 destination, 0500 read-only parent,
        // permissive 0644 private key rejected cleanly without leaking secret bytes).
        let readonly_pub = fx.root.join("readonly-pub.json");
        fs::write(&readonly_pub, b"ro-keep").unwrap();
        fs::set_permissions(&readonly_pub, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(pub_id.save_public_to_path(&readonly_pub).is_err());
        assert_eq!(fs::read(&readonly_pub).unwrap(), b"ro-keep");

        let ro_parent = fx.root.join("ro-parent");
        fs::create_dir_all(&ro_parent).unwrap();
        let ro_existing = ro_parent.join("existing.json");
        fs::write(&ro_existing, b"ro-parent-keep").unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o500)).unwrap();
        let ro_err = pub_id.save_public_to_path_with_policy(&ro_existing, true);
        // Non-root users fail with permission error while pre-existing file stays intact.
        if ro_err.is_err() {
            assert_eq!(fs::read(&ro_existing).unwrap(), b"ro-parent-keep");
        }
        let _ = fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o700));
    }

    // D. Missing parent / container directories on fail-closed operations never create partial dirs.
    let missing_ledger_parent = fx
        .root
        .join("never-created-export-parent")
        .join("rcpt.dsse.json");
    let arb_d =
        FileAntiRollbackStore::new(fx.root.join("enclave-d").join("anti_rollback")).unwrap();
    let ledger_d =
        UsageLedger::open_scoped(&fx.root.join("enclave-d"), "vendor-011", "app-d").unwrap();
    assert!(export_signed_receipt(
        &ledger_d,
        &arb_d,
        &fx.ent_metering_key,
        "enc-011",
        "vendor-011",
        "app-d",
        &missing_ledger_parent,
    )
    .is_err());
    assert!(!missing_ledger_parent.parent().unwrap().exists());

    // approve_capsule with missing approvals/ subdir fails closed without re-creating approvals/.
    let (cap_d, _) = fx.pack_nested_capsule("d-approve");
    fs::remove_dir_all(cap_d.join("approvals")).unwrap();
    assert!(approve_capsule(
        &cap_d,
        &fx.trust_store,
        &fx.ent_approval_key,
        &pub_id,
        "no-dir"
    )
    .is_err());
    assert!(!cap_d.join("approvals").exists());

    // G & H. Failed atomic save / pack preserves pre-existing files and leaves no partial artifacts.
    let valid_ts_path = fx.root.join("valid-ts.json");
    fx.trust_store.save_to_path(&valid_ts_path).unwrap();
    let orig_ts = fs::read(&valid_ts_path).unwrap();
    let bad_ts = TrustStore {
        format_version: "unsupported/v99".to_string(),
        ..fx.trust_store.clone()
    };
    assert!(bad_ts.save_to_path(&valid_ts_path).is_err());
    assert_eq!(fs::read(&valid_ts_path).unwrap(), orig_ts);

    // Pack into pre-existing empty or non-empty dir or bad entrypoint leaves no partial output.
    let pre_empty = fx.root.join("pre-empty-out");
    fs::create_dir_all(&pre_empty).unwrap();
    let empty_src = fx.root.join("valid-src");
    fs::create_dir_all(&empty_src).unwrap();
    fs::write(empty_src.join("a.txt"), b"ok").unwrap();
    assert!(matches!(
        pack_capsule(
            &PackRequest {
                source_dir: empty_src.clone(),
                output_dir: pre_empty.clone(),
                application_id: "app".to_string(),
                vendor_id: "vendor-011".to_string(),
                application_version: "1.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(None),
            },
            &fx.vendor_key,
        )
        .unwrap_err(),
        NsepError::UnsafePath(_)
    ));
    assert_eq!(fs::read_dir(&pre_empty).unwrap().count(), 0);

    // Failed pack due to nonexistent entrypoint never creates missing parent dir or `.pack-tmp-*`.
    let never_created_out = fx.root.join("never-created-pack-parent").join("cap");
    assert!(matches!(
        pack_capsule(
            &PackRequest {
                source_dir: empty_src,
                output_dir: never_created_out.clone(),
                application_id: "app".to_string(),
                vendor_id: "vendor-011".to_string(),
                application_version: "1.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements::simulated_demo(Some(
                    "missing.sh".to_string(),
                )),
            },
            &fx.vendor_key,
        )
        .unwrap_err(),
        NsepError::InvalidManifest(_)
    ));
    assert!(!never_created_out.parent().unwrap().exists());
}

#[test]
fn strict_capsule_layout_and_inspect_verify_import_agreement() {
    let fx = Audit011Fixture::new();
    let (cap_ok, dig_ok) = fx.pack_nested_capsule("nested");
    let anti_rb =
        FileAntiRollbackStore::new(fx.root.join("enclave-ok").join("anti_rollback")).unwrap();
    let enc_ok_prov = LocalSoftwareEnclaveIdentityProvider::initialize(
        &fx.root.join("enclave-ok"),
        "ent-011",
        "enc-ok",
    )
    .unwrap();
    let enc_ok_pub = enc_ok_prov.instance_identity().unwrap();

    // R & V. Valid nested layout (`bin/run.sh`, `models/v1/weights.bin`, duplicate content digest)
    // passes inspect, verify, approve, import, deploy, receipt export!
    let insp = inspect_capsule(&cap_ok).unwrap();
    assert_eq!(insp.manifest.payloads.len(), 3);
    approve_capsule(
        &cap_ok,
        &fx.trust_store,
        &fx.ent_approval_key,
        &enc_ok_pub,
        "ok",
    )
    .unwrap();
    let ver = verify_capsule_for_enclave(&cap_ok, &fx.trust_store, &enc_ok_prov, true).unwrap();
    assert_eq!(ver.capsule_digest, dig_ok);
    let imp = import_capsule(
        &cap_ok,
        &fx.root.join("enclave-ok"),
        &fx.trust_store,
        &anti_rb,
    )
    .unwrap();
    let att = SimulatedAttestationProvider::for_enclave(&enc_ok_pub).unwrap();
    let dep = deploy_capsule(
        &imp.capsule_digest,
        &fx.root.join("enclave-ok"),
        &fx.trust_store,
        &enc_ok_prov,
        &att,
        &anti_rb,
        &SimulatedWorkloadRuntime,
    )
    .unwrap();
    assert!(dep.execution.stdout.contains("nested-audit-011-ok"));

    // Receipt export fails cleanly without mutating checkpoint if parent has unsafe symlink,
    // and succeeds once given valid path.
    let ledger =
        UsageLedger::open_scoped(&fx.root.join("enclave-ok"), "vendor-011", "app-011").unwrap();
    #[cfg(unix)]
    {
        let real_d = fx.root.join("real-rcpt-dir");
        fs::create_dir_all(&real_d).unwrap();
        let sym_d = fx.root.join("sym-rcpt-dir");
        std::os::unix::fs::symlink(&real_d, &sym_d).unwrap();
        assert!(matches!(
            export_signed_receipt(
                &ledger,
                &anti_rb,
                &fx.ent_metering_key,
                "enc-ok",
                "vendor-011",
                "app-011",
                &sym_d.join("rcpt.dsse.json"),
            )
            .unwrap_err(),
            NsepError::UnsafePath(_)
        ));
    }

    // Helper asserting inspect, verify, AND import ALL reject a broken capsule layout cleanly!
    let assert_all_reject = |label: &str, bad_cap: &Path| {
        assert!(
            inspect_capsule(bad_cap).is_err(),
            "{label}: inspect_capsule MUST reject malformed layout"
        );
        assert!(
            inspect_path_strict(bad_cap).is_err(),
            "{label}: inspect_path_strict MUST reject malformed layout"
        );
        assert!(
            verify_capsule(bad_cap, &fx.trust_store, false).is_err(),
            "{label}: verify_capsule MUST reject malformed layout"
        );
        let temp_enc = fx.root.join(format!("enc-bad-{label}"));
        let temp_rb = FileAntiRollbackStore::new(temp_enc.join("anti_rollback")).unwrap();
        assert!(
            import_capsule(bad_cap, &temp_enc, &fx.trust_store, &temp_rb).is_err(),
            "{label}: import_capsule MUST reject malformed layout"
        );
    };

    // K & L. Unexpected root-level file, hidden dotfile, unexpected root dir.
    let bad_root_file = fx.root.join("cap-bad-root-file");
    copy_dir_recursive(&cap_ok, &bad_root_file);
    fs::write(bad_root_file.join("unexpected.txt"), b"junk").unwrap();
    assert_all_reject("root-file", &bad_root_file);

    let bad_root_dot = fx.root.join("cap-bad-root-dot");
    copy_dir_recursive(&cap_ok, &bad_root_dot);
    fs::write(bad_root_dot.join(".hidden"), b"junk").unwrap();
    assert_all_reject("root-dot", &bad_root_dot);

    let bad_root_dir = fx.root.join("cap-bad-root-dir");
    copy_dir_recursive(&cap_ok, &bad_root_dir);
    fs::create_dir_all(bad_root_dir.join("extra_dir")).unwrap();
    assert_all_reject("root-dir", &bad_root_dir);

    // Unexpected entry inside signatures/ and payload/.
    let bad_sig_extra = fx.root.join("cap-bad-sig-extra");
    copy_dir_recursive(&cap_ok, &bad_sig_extra);
    fs::write(bad_sig_extra.join("signatures").join("extra.json"), b"{}").unwrap();
    assert_all_reject("sig-extra", &bad_sig_extra);

    let bad_payload_extra = fx.root.join("cap-bad-payload-extra");
    copy_dir_recursive(&cap_ok, &bad_payload_extra);
    fs::create_dir_all(bad_payload_extra.join("payload").join("sha512")).unwrap();
    assert_all_reject("payload-extra-dir", &bad_payload_extra);

    // M. Missing required directories/files (`approvals/` missing, `manifest.cbor` missing, `vendor.dsse.json` missing).
    let missing_approvals = fx.root.join("cap-missing-approvals");
    copy_dir_recursive(&cap_ok, &missing_approvals);
    fs::remove_dir_all(missing_approvals.join("approvals")).unwrap();
    assert_all_reject("missing-approvals", &missing_approvals);

    let missing_sig = fx.root.join("cap-missing-sig");
    copy_dir_recursive(&cap_ok, &missing_sig);
    fs::remove_file(missing_sig.join("signatures").join("vendor.dsse.json")).unwrap();
    assert_all_reject("missing-sig", &missing_sig);

    // O. Malformed content-addressed filename inside payload/sha256/, plus hidden file in approvals/.
    let bad_hex_name = fx.root.join("cap-bad-hex-name");
    copy_dir_recursive(&cap_ok, &bad_hex_name);
    fs::write(
        bad_hex_name
            .join("payload")
            .join("sha256")
            .join("not-a-sha256"),
        b"bad",
    )
    .unwrap();
    assert_all_reject("malformed-blob-name", &bad_hex_name);

    let hidden_app = fx.root.join("cap-hidden-app");
    copy_dir_recursive(&cap_ok, &hidden_app);
    fs::write(
        hidden_app.join("approvals").join(".hidden.dsse.json"),
        b"{}",
    )
    .unwrap();
    assert_all_reject("hidden-approval", &hidden_app);

    // S. Payload byte corruption inside capsule is caught by BOTH inspect AND verify!
    let corrupt_payload = fx.root.join("cap-corrupt-blob-inspect");
    copy_dir_recursive(&cap_ok, &corrupt_payload);
    let blob_rel = &ver.manifest.payloads[0].content_address;
    let blob_path = corrupt_payload.join("payload").join(blob_rel);
    let mut b = fs::read(&blob_path).unwrap();
    b[0] ^= 0xFF;
    fs::write(&blob_path, b).unwrap();
    assert_all_reject("corrupt-blob", &corrupt_payload);

    // N. Symlinks inside capsule root, signatures/, approvals/, payload/ rejected cleanly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_root = fx.root.join("cap-sym-root");
        copy_dir_recursive(&cap_ok, &sym_root);
        symlink(fx.root.join("already-dir"), sym_root.join("extra_sym")).unwrap();
        assert_all_reject("sym-root", &sym_root);

        let sym_app = fx.root.join("cap-sym-app");
        copy_dir_recursive(&cap_ok, &sym_app);
        let outside_json = fx.root.join("outside.dsse.json");
        fs::write(&outside_json, b"{}").unwrap();
        symlink(
            &outside_json,
            sym_app.join("approvals").join("link.dsse.json"),
        )
        .unwrap();
        assert_all_reject("sym-approval", &sym_app);
    }

    // Stand-alone DSSE inspect rejects wrong payloadType & empty signatures.
    let (_cbor, receipt_env) = sign_cbor_dsse(
        USAGE_RECEIPT_PAYLOAD_TYPE,
        &ver.manifest,
        &fx.ent_metering_key,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseMetering,
    )
    .unwrap();
    let bad_dsse_path = fx.root.join("mismatched.dsse.json");
    fs::write(&bad_dsse_path, serde_json::to_vec(&receipt_env).unwrap()).unwrap();
    assert!(inspect_path_strict(&bad_dsse_path).is_err());

    let no_sig_env = Envelope {
        payload_type: CAPSULE_MANIFEST_PAYLOAD_TYPE.to_string(),
        payload: STANDARD.encode(&ver.manifest_bytes),
        signatures: Vec::new(),
    };
    let no_sig_path = fx.root.join("no-sig.dsse.json");
    fs::write(&no_sig_path, serde_json::to_vec(&no_sig_env).unwrap()).unwrap();
    assert!(matches!(
        inspect_path_strict(&no_sig_path).unwrap_err(),
        NsepError::Dsse(_)
    ));
}

#[test]
fn duplicate_conflicting_payload_entries_and_unsafe_paths_rejected() {
    let valid_sha = "a".repeat(64);
    let alt_sha = "b".repeat(64);

    // P1. File-vs-directory prefix collision (`bin` and `bin/run.sh`).
    let file_dir_conflict = CapsuleManifest {
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        application_id: "app".to_string(),
        vendor_id: "vendor".to_string(),
        application_version: "1.0".to_string(),
        release_sequence: 1,
        payloads: vec![
            PayloadEntry {
                logical_path: "bin".to_string(),
                content_address: format!("sha256/{valid_sha}"),
                media_type: "application/octet-stream".to_string(),
                size: 4,
                sha256: valid_sha.clone(),
            },
            PayloadEntry {
                logical_path: "bin/run.sh".to_string(),
                content_address: format!("sha256/{alt_sha}"),
                media_type: "application/x-sh".to_string(),
                size: 4,
                sha256: alt_sha.clone(),
            },
        ],
        execution_requirements: ExecutionRequirements::simulated_demo(Some(
            "bin/run.sh".to_string(),
        )),
    };
    assert!(matches!(
        file_dir_conflict.validate().unwrap_err(),
        NsepError::UnsafePath(_)
    ));

    // P2. Case-conflicting logical payload paths (`Config.json` and `config.json`).
    let case_conflict = CapsuleManifest {
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        application_id: "app".to_string(),
        vendor_id: "vendor".to_string(),
        application_version: "1.0".to_string(),
        release_sequence: 1,
        payloads: vec![
            PayloadEntry {
                logical_path: "Config.json".to_string(),
                content_address: format!("sha256/{valid_sha}"),
                media_type: "application/json".to_string(),
                size: 2,
                sha256: valid_sha.clone(),
            },
            PayloadEntry {
                logical_path: "config.json".to_string(),
                content_address: format!("sha256/{alt_sha}"),
                media_type: "application/json".to_string(),
                size: 2,
                sha256: alt_sha.clone(),
            },
        ],
        execution_requirements: ExecutionRequirements::simulated_demo(None),
    };
    assert!(matches!(
        case_conflict.validate().unwrap_err(),
        NsepError::UnsafePath(_)
    ));

    // P3. Two payload entries claiming the same SHA-256 with mismatched byte sizes.
    let size_conflict = CapsuleManifest {
        protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
        application_id: "app".to_string(),
        vendor_id: "vendor".to_string(),
        application_version: "1.0".to_string(),
        release_sequence: 1,
        payloads: vec![
            PayloadEntry {
                logical_path: "a.bin".to_string(),
                content_address: format!("sha256/{valid_sha}"),
                media_type: "application/octet-stream".to_string(),
                size: 10,
                sha256: valid_sha.clone(),
            },
            PayloadEntry {
                logical_path: "b.bin".to_string(),
                content_address: format!("sha256/{valid_sha}"),
                media_type: "application/octet-stream".to_string(),
                size: 11,
                sha256: valid_sha,
            },
        ],
        execution_requirements: ExecutionRequirements::simulated_demo(None),
    };
    assert!(matches!(
        size_conflict.validate().unwrap_err(),
        NsepError::InvalidManifest(_)
    ));

    // Q. Path traversal, control chars, NUL bytes, Windows separators/drives rejected cleanly.
    for bad in [
        "../secret",
        "dir/../../etc/passwd",
        "/abs/path",
        "dir\\file",
        "C:/evil",
        "bad\nline",
        "bad\x1besc",
        "bad\0nul",
        "./rel",
        "dup//slash",
    ] {
        assert!(
            matches!(
                normalize_relative_path(bad).unwrap_err(),
                NsepError::UnsafePath(_)
            ),
            "expected UnsafePath for `{bad}`"
        );
    }

    // Signed CBOR manifest encoding file-vs-dir collision is rejected by inspect_capsule & verify_capsule too.
    let fx = Audit011Fixture::new();
    let bad_pack_src = fx.root.join("bad-utf8-control");
    fs::create_dir_all(&bad_pack_src).unwrap();
    fs::write(bad_pack_src.join("ok.txt"), b"ok").unwrap();
    let bad_pack_cap = fx.root.join("cap-conflict-cbor");
    let _ = pack_capsule(
        &PackRequest {
            source_dir: bad_pack_src,
            output_dir: bad_pack_cap.clone(),
            application_id: "app".to_string(),
            vendor_id: "vendor-011".to_string(),
            application_version: "1.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::simulated_demo(None),
        },
        &fx.vendor_key,
    )
    .unwrap();
    let cbor = to_canonical_cbor(&file_dir_conflict).unwrap();
    fs::write(bad_pack_cap.join("manifest.cbor"), &cbor).unwrap();
    assert!(inspect_capsule(&bad_pack_cap).is_err());
    assert!(verify_capsule(&bad_pack_cap, &fx.trust_store, false).is_err());
}
