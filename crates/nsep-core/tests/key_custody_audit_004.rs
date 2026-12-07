//! Regression tests for AUDIT-004:
//! restrictive key file creation (0o600 on Unix), overwrite/symlink refusal,
//! no-follow loading with permission checks, RAII zeroization wrappers, and secret redaction.

use std::fs;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use nsep_core::error::NsepError;
use nsep_core::providers::{KeyCustodyProvider, LocalKeyFile, LocalSoftwareKeyProvider};
use nsep_core::signing::{sign_bytes_dsse, verify_dsse_envelope, CAPSULE_MANIFEST_PAYLOAD_TYPE};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use tempfile::TempDir;

#[test]
fn newly_created_key_file_has_owner_only_permissions_and_loads_with_matching_pubkey() {
    let tmp = TempDir::new().unwrap();
    let key_path = tmp.path().join("keys").join("vendor.json");

    let key = LocalSoftwareKeyProvider::generate(
        "v-004",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-004",
    )
    .unwrap();
    key.save_to_path(&key_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&key_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o600,
            "private key file must be created with mode 0600"
        );
    }

    let loaded = LocalSoftwareKeyProvider::load_from_path(&key_path)
        .expect("0600 private key file must load cleanly");
    assert_eq!(loaded.public_key_bytes(), key.public_key_bytes());
    assert_eq!(loaded.key_id(), "v-004");

    // Verify loaded key signs and verifies properly.
    let mut store = TrustStore::new();
    store.add_key(loaded.trusted_record()).unwrap();
    let env = sign_bytes_dsse(
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        b"payload-bytes",
        &loaded,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
    )
    .unwrap();
    let verified = verify_dsse_envelope(
        &env,
        CAPSULE_MANIFEST_PAYLOAD_TYPE,
        &store,
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        Some("vendor-004"),
    )
    .unwrap();
    assert_eq!(verified.payload_bytes, b"payload-bytes");
}

#[test]
fn save_to_path_refuses_to_overwrite_existing_file() {
    let tmp = TempDir::new().unwrap();
    let key_path = tmp.path().join("existing.json");
    let sentinel = b"do-not-overwrite-this-sentinel";
    fs::write(&key_path, sentinel).unwrap();

    let key = LocalSoftwareKeyProvider::generate(
        "v-dup",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-004",
    )
    .unwrap();

    let err = key
        .save_to_path(&key_path)
        .expect_err("must refuse overwriting existing file");
    assert!(matches!(err, NsepError::KeyError(_)));
    assert_eq!(
        fs::read(&key_path).unwrap(),
        sentinel,
        "existing file contents must remain completely unmodified"
    );
}

#[cfg(unix)]
#[test]
fn save_and_load_refuse_symlinks_without_following_or_modifying_target() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let target = tmp.path().join("target.txt");
    let sentinel = b"untouched-symlink-target";
    fs::write(&target, sentinel).unwrap();

    let link_save = tmp.path().join("link-save.json");
    symlink(&target, &link_save).unwrap();

    let key = LocalSoftwareKeyProvider::generate(
        "v-sym",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-004",
    )
    .unwrap();
    let err_save = key
        .save_to_path(&link_save)
        .expect_err("save_to_path must refuse symlink path");
    assert!(matches!(err_save, NsepError::UnsafePath(_)));
    assert_eq!(fs::read(&target).unwrap(), sentinel);

    // Also create a real 0600 key and symlink to it; load_from_path must reject the symlink.
    let real_key = tmp.path().join("real-key.json");
    key.save_to_path(&real_key).unwrap();
    let link_load = tmp.path().join("link-load.json");
    symlink(&real_key, &link_load).unwrap();

    let err_load = LocalSoftwareKeyProvider::load_from_path(&link_load)
        .expect_err("load_from_path must reject symlink");
    assert!(matches!(err_load, NsepError::UnsafePath(_)));
}

#[test]
fn load_from_path_rejects_directory_or_non_regular_file() {
    let tmp = TempDir::new().unwrap();
    let dir_path = tmp.path().join("not-a-file");
    fs::create_dir_all(&dir_path).unwrap();

    let err = LocalSoftwareKeyProvider::load_from_path(&dir_path)
        .expect_err("loading directory as key file must fail");
    assert!(matches!(err, NsepError::UnsafePath(_)));
}

#[cfg(unix)]
#[test]
fn load_from_path_rejects_overly_permissive_key_file_without_leaking_secret() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let key_path = tmp.path().join("permissive.json");
    let key = LocalSoftwareKeyProvider::generate(
        "v-perm",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-004",
    )
    .unwrap();
    key.save_to_path(&key_path).unwrap();

    let raw_json = fs::read_to_string(&key_path).unwrap();
    let parsed: LocalKeyFile = serde_json::from_str(&raw_json).unwrap();
    let secret_b64 = parsed.secret_seed_b64.clone();

    for bad_mode in [0o644, 0o640, 0o604, 0o660] {
        fs::set_permissions(&key_path, fs::Permissions::from_mode(bad_mode)).unwrap();
        let err = LocalSoftwareKeyProvider::load_from_path(&key_path)
            .expect_err("overly permissive key file must be rejected");
        let msg = err.to_string();
        assert!(matches!(err, NsepError::KeyError(_)));
        assert!(
            msg.contains("chmod 600"),
            "error should provide actionable remediation: {msg}"
        );
        assert!(
            !msg.contains(&secret_b64),
            "error message must never expose private seed material"
        );
    }

    // Restoring 0o600 allows loading again.
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let reloaded = LocalSoftwareKeyProvider::load_from_path(&key_path).unwrap();
    assert_eq!(reloaded.public_key_bytes(), key.public_key_bytes());
}

#[test]
fn debug_and_error_outputs_never_expose_private_seed_material() {
    let tmp = TempDir::new().unwrap();
    let key_path = tmp.path().join("secret.json");
    let key = LocalSoftwareKeyProvider::generate(
        "v-dbg",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-004",
    )
    .unwrap();
    key.save_to_path(&key_path).unwrap();

    let raw_json = fs::read_to_string(&key_path).unwrap();
    let parsed: LocalKeyFile = serde_json::from_str(&raw_json).unwrap();
    let secret_b64 = parsed.secret_seed_b64.clone();

    let provider_dbg = format!("{key:?}");
    let file_dbg = format!("{parsed:?}");
    assert!(!provider_dbg.contains(&secret_b64));
    assert!(provider_dbg.contains("REDACTED"));
    assert!(!file_dbg.contains(&secret_b64));
    assert!(file_dbg.contains("REDACTED"));

    // Corrupt base64 / JSON errors must not leak secret bytes.
    let bad_seed_path = tmp.path().join("bad-seed.json");
    let bad_seed_val = format!("SECRET_MARKER_{}", STANDARD.encode([9u8; 32]));
    let bad_json = raw_json.replace(&secret_b64, &bad_seed_val);
    fs::write(&bad_seed_path, bad_json).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bad_seed_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let err = LocalSoftwareKeyProvider::load_from_path(&bad_seed_path).unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains(&bad_seed_val));
    assert!(!msg.contains("SECRET_MARKER_"));
}
