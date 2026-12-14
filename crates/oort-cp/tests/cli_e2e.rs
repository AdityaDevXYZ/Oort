//! End-to-end CLI integration test exercising `oort-pkg` and `oort-cp` binaries locally.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use tempfile::TempDir;

fn oort_cp_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_oort-cp"))
}

fn oort_pkg_bin() -> PathBuf {
    static PKG_BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    PKG_BIN
        .get_or_init(|| {
            let status = Command::new("cargo")
                .args(["build", "-p", "oort-pkg", "--bin", "oort-pkg", "--offline"])
                .status()
                .expect("build oort-pkg");
            assert!(
                status.success(),
                "cargo build -p oort-pkg --bin oort-pkg --offline must succeed"
            );
            let cp = oort_cp_bin();
            let dir = cp.parent().expect("bin parent dir");
            let pkg = dir.join(format!("oort-pkg{}", std::env::consts::EXE_SUFFIX));
            if pkg.exists() {
                return pkg;
            }
            // Fallback if CARGO_TARGET_DIR layout places deps separately.
            PathBuf::from("oort-pkg")
        })
        .clone()
}

fn run_ok(bin: &Path, args: &[&str]) -> Output {
    let out = Command::new(bin)
        .args(args)
        .output()
        .expect("execute CLI binary");
    assert!(
        out.status.success(),
        "command `{}` {:?} failed (code={:?}):\nstdout: {}\nstderr: {}",
        bin.display(),
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out
}

#[test]
fn cli_full_mvp_lifecycle_and_tamper_exit_codes() {
    let pkg = oort_pkg_bin();
    let cp = oort_cp_bin();

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let trust_store = root.join("trust-store.json");
    let vendor_key = root.join("keys").join("vendor.json");
    let ent_app_key = root.join("keys").join("ent-approval.json");
    let ent_meter_key = root.join("keys").join("ent-metering.json");
    let enclave_dir = root.join("enclave");

    // Generate keys + populate offline TrustStore.
    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-key-1",
            "--vendor-id",
            "acme-ai",
            "--out",
            vendor_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-app-1",
            "--enterprise-id",
            "ent-alpha",
            "--role",
            "approval",
            "--out",
            ent_app_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-meter-1",
            "--enterprise-id",
            "ent-alpha",
            "--role",
            "metering",
            "--out",
            ent_meter_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );

    // Prepare demo source v1.
    let src_v1 = root.join("src-v1");
    fs::create_dir_all(&src_v1).unwrap();
    fs::write(src_v1.join("run.sh"), "#!/bin/sh\necho cli-demo-v1\n").unwrap();
    fs::write(src_v1.join("config.json"), "{\"v\":\"0.1.0\"}").unwrap();

    let cap_v1 = root.join("transfer").join("capsule-v1");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_v1.to_str().unwrap(),
            "--out",
            cap_v1.to_str().unwrap(),
            "--app-id",
            "demo-workload",
            "--vendor-id",
            "acme-ai",
            "--version",
            "0.1.0",
            "--sequence",
            "1",
            "--entrypoint",
            "run.sh",
            "--key",
            vendor_key.to_str().unwrap(),
        ],
    );

    // Inspect & Verify offline via both CLIs.
    let inspect_out = run_ok(&pkg, &["inspect", cap_v1.to_str().unwrap()]);
    let inspect_json: serde_json::Value =
        serde_json::from_slice(&inspect_out.stdout).expect("json");
    let capsule_digest = inspect_json["manifest_digest"]
        .as_str()
        .expect("manifest_digest")
        .to_string();

    run_ok(
        &cp,
        &[
            "verify",
            cap_v1.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );

    // Import, initialize enclave identity, approve, deploy.
    run_ok(
        &cp,
        &[
            "identity",
            "init",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--enterprise-id",
            "ent-alpha",
            "--enclave-id",
            "ent-alpha",
        ],
    );
    let pub_id_path = root.join("transfer").join("enclave-alpha.pub.json");
    let show_out = run_ok(
        &cp,
        &[
            "identity",
            "show",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--out",
            pub_id_path.to_str().unwrap(),
        ],
    );
    let show_json: serde_json::Value = serde_json::from_slice(&show_out.stdout).expect("json");
    assert_eq!(show_json["identity"]["identity_generation"], 1);
    assert!(show_json["identity"]["secret_seed_b64"].is_null());

    let imp_out = run_ok(
        &cp,
        &[
            "import",
            cap_v1.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    let imp_json: serde_json::Value = serde_json::from_slice(&imp_out.stdout).expect("json");
    let imported_dir = imp_json["enclave_capsule_dir"].as_str().unwrap();

    run_ok(
        &cp,
        &[
            "approve",
            imported_dir,
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_app_key.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--note",
            "CLI E2E approval",
        ],
    );

    // Passing conflicting --enclave-id override on deploy must fail with exit code 2.
    let override_deploy = Command::new(&cp)
        .args([
            "deploy",
            &capsule_digest,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "spoofed-enclave",
        ])
        .output()
        .expect("run overridden deploy");
    assert_eq!(override_deploy.status.code(), Some(2));

    // Deploying directly from an unimported transfer path must fail with exit code 2.
    let unimported_deploy = Command::new(&cp)
        .args([
            "deploy",
            cap_v1.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "ent-alpha",
        ])
        .output()
        .expect("run unimported deploy");
    assert_eq!(unimported_deploy.status.code(), Some(2));

    let dep_out = run_ok(
        &cp,
        &[
            "deploy",
            &capsule_digest,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "ent-alpha",
        ],
    );
    let dep_stdout = String::from_utf8_lossy(&dep_out.stdout);
    assert!(dep_stdout.contains("SIMULATED - NOT FOR PRODUCTION"));
    assert!(dep_stdout.contains("cli-demo-v1"));

    // Usage recover (clean no-op) + usage export + receipt verify via both CLIs.
    let rec_out = run_ok(
        &cp,
        &[
            "usage",
            "recover",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--vendor-id",
            "acme-ai",
            "--app-id",
            "demo-workload",
        ],
    );
    let rec_json: serde_json::Value = serde_json::from_slice(&rec_out.stdout).expect("json");
    assert_eq!(rec_json["recovery"]["committed_sequence"], 1);
    assert_eq!(rec_json["recovery"]["exported_sequence"], 0);

    let receipt_path = root.join("transfer").join("receipt-1.dsse.json");
    run_ok(
        &cp,
        &[
            "usage",
            "export",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--vendor-id",
            "acme-ai",
            "--app-id",
            "demo-workload",
            "--enclave-id",
            "ent-alpha",
            "--key",
            ent_meter_key.to_str().unwrap(),
            "--out",
            receipt_path.to_str().unwrap(),
        ],
    );

    run_ok(
        &pkg,
        &[
            "receipt",
            "verify",
            receipt_path.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--vendor-id",
            "acme-ai",
            "--capsule-digest",
            &capsule_digest,
            "--min-seq-start",
            "1",
        ],
    );

    // Prepare, approve, and apply v2 update.
    let src_v2 = root.join("src-v2");
    fs::create_dir_all(&src_v2).unwrap();
    fs::write(src_v2.join("run.sh"), "#!/bin/sh\necho cli-demo-v2\n").unwrap();
    fs::write(src_v2.join("config.json"), "{\"v\":\"0.2.0\"}").unwrap();
    let cap_v2 = root.join("transfer").join("capsule-v2");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_v2.to_str().unwrap(),
            "--out",
            cap_v2.to_str().unwrap(),
            "--app-id",
            "demo-workload",
            "--vendor-id",
            "acme-ai",
            "--version",
            "0.2.0",
            "--sequence",
            "2",
            "--entrypoint",
            "run.sh",
            "--key",
            vendor_key.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "approve",
            cap_v2.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_app_key.to_str().unwrap(),
            "--target-identity",
            pub_id_path.to_str().unwrap(),
        ],
    );
    let upd_out = run_ok(
        &cp,
        &[
            "update",
            cap_v2.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "ent-alpha",
        ],
    );
    let upd_stdout = String::from_utf8_lossy(&upd_out.stdout);
    assert!(upd_stdout.contains("cli-demo-v2"));

    // Negative CLI check: packing a capsule requiring hardware attestation / network isolation /
    // memory enforcement / prohibit-simulated fails closed when deploying to Phase 1 SimulatedWorkloadRuntime.
    let cap_strict = root.join("transfer").join("capsule-strict");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_v2.to_str().unwrap(),
            "--out",
            cap_strict.to_str().unwrap(),
            "--app-id",
            "strict-workload",
            "--vendor-id",
            "acme-ai",
            "--version",
            "0.1.0",
            "--sequence",
            "1",
            "--entrypoint",
            "run.sh",
            "--simulation-policy",
            "prohibit-simulated",
            "--requires-attestation",
            "--network-isolated",
            "--min-memory-mb",
            "64",
            "--key",
            vendor_key.to_str().unwrap(),
        ],
    );
    let strict_inspect = run_ok(&pkg, &["inspect", cap_strict.to_str().unwrap()]);
    let strict_json: serde_json::Value =
        serde_json::from_slice(&strict_inspect.stdout).expect("json");
    let strict_digest = strict_json["manifest_digest"]
        .as_str()
        .expect("strict manifest_digest")
        .to_string();

    run_ok(
        &cp,
        &[
            "approve",
            cap_strict.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_app_key.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "import",
            cap_strict.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    let strict_deploy = Command::new(&cp)
        .args([
            "deploy",
            &strict_digest,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "ent-alpha",
        ])
        .output()
        .expect("run strict deploy");
    assert!(!strict_deploy.status.success());

    // Verify downgrade back to v1 fails with exit code 2.
    let downgrade_out = Command::new(&cp)
        .args([
            "update",
            imported_dir,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "ent-alpha",
        ])
        .output()
        .expect("run downgrade");
    assert_eq!(downgrade_out.status.code(), Some(2));
}

#[test]
fn cli_enclave_identity_binding_rotation_and_cross_enclave_rejection() {
    let pkg = oort_pkg_bin();
    let cp = oort_cp_bin();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let trust_store = root.join("trust-store.json");
    let vendor_key = root.join("keys").join("vendor.json");
    let ent_app_key = root.join("keys").join("ent-approval.json");

    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "vk-10",
            "--vendor-id",
            "acme-10",
            "--out",
            vendor_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "ek-10",
            "--enterprise-id",
            "ent-10",
            "--role",
            "approval",
            "--out",
            ent_app_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );

    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("run.sh"), "#!/bin/sh\necho audit-010-cli\n").unwrap();
    let cap_a = root.join("transfer").join("cap-a");
    let pack_out = run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src.to_str().unwrap(),
            "--out",
            cap_a.to_str().unwrap(),
            "--app-id",
            "app-10",
            "--vendor-id",
            "acme-10",
            "--version",
            "1.0.0",
            "--sequence",
            "1",
            "--entrypoint",
            "run.sh",
            "--key",
            vendor_key.to_str().unwrap(),
        ],
    );
    let pack_json: serde_json::Value = serde_json::from_slice(&pack_out.stdout).unwrap();
    let capsule_digest = pack_json["capsule_digest"].as_str().unwrap().to_string();

    let enclave_uninit = root.join("enclave-uninit");
    let enclave_a = root.join("enclave-a");
    let enclave_b = root.join("enclave-b");

    // 1. Deploy on uninitialized enclave must fail with exit code 2 (never auto-initializes).
    run_ok(
        &cp,
        &[
            "import",
            cap_a.to_str().unwrap(),
            "--enclave-dir",
            enclave_uninit.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    let missing_id_deploy = Command::new(&cp)
        .args([
            "deploy",
            &capsule_digest,
            "--enclave-dir",
            enclave_uninit.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(missing_id_deploy.status.code(), Some(2));
    assert!(!enclave_uninit.join("identity").exists());

    // 2. Initialize Enclave A and Enclave B (even using the SAME human-readable enclave_id!).
    run_ok(
        &cp,
        &[
            "identity",
            "init",
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
            "--enterprise-id",
            "ent-10",
            "--enclave-id",
            "shared-enclave-name",
        ],
    );
    // Repeated init must fail closed!
    let reinit = Command::new(&cp)
        .args([
            "identity",
            "init",
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
            "--enterprise-id",
            "ent-10",
            "--enclave-id",
            "shared-enclave-name",
        ])
        .output()
        .unwrap();
    assert_eq!(reinit.status.code(), Some(2));

    run_ok(
        &cp,
        &[
            "identity",
            "init",
            "--enclave-dir",
            enclave_b.to_str().unwrap(),
            "--enterprise-id",
            "ent-10",
            "--enclave-id",
            "shared-enclave-name",
        ],
    );

    let pub_a = root.join("enclave-a.pub.json");
    run_ok(
        &cp,
        &[
            "identity",
            "show",
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
            "--out",
            pub_a.to_str().unwrap(),
        ],
    );

    // 3. Approve capsule specifically for Enclave A via exported public identity.
    run_ok(
        &cp,
        &[
            "approve",
            cap_a.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_app_key.to_str().unwrap(),
            "--target-identity",
            pub_a.to_str().unwrap(),
        ],
    );

    // Import into BOTH Enclave A and Enclave B.
    run_ok(
        &cp,
        &[
            "import",
            cap_a.to_str().unwrap(),
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "import",
            cap_a.to_str().unwrap(),
            "--enclave-dir",
            enclave_b.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );

    // Enclave A verifies with `--require-approval --enclave-dir`, Enclave B rejects!
    run_ok(
        &cp,
        &[
            "verify",
            cap_a.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-approval",
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
        ],
    );
    let foreign_verify = Command::new(&cp)
        .args([
            "verify",
            cap_a.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-approval",
            "--enclave-dir",
            enclave_b.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(foreign_verify.status.code(), Some(2));

    // Deploying Enclave A's approved capsule on Enclave B fails with exit code 2!
    let foreign_deploy = Command::new(&cp)
        .args([
            "deploy",
            &capsule_digest,
            "--enclave-dir",
            enclave_b.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(foreign_deploy.status.code(), Some(2));

    // Deploying on Enclave A without CLI override succeeds!
    run_ok(
        &cp,
        &[
            "deploy",
            &capsule_digest,
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );

    // 4. Rotate Enclave A identity: g1 approval fails until re-approved for g2!
    let rot_out = run_ok(
        &cp,
        &[
            "identity",
            "rotate",
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_app_key.to_str().unwrap(),
            "--reason",
            "CLI rotation check",
        ],
    );
    let rot_json: serde_json::Value = serde_json::from_slice(&rot_out.stdout).unwrap();
    assert_eq!(rot_json["identity"]["identity_generation"], 2);

    let stale_deploy = Command::new(&cp)
        .args([
            "deploy",
            &capsule_digest,
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(stale_deploy.status.code(), Some(2));

    let imp_a_cap = enclave_a
        .join("capsules")
        .join(capsule_digest.strip_prefix("sha256:").unwrap());
    run_ok(
        &cp,
        &[
            "approve",
            imp_a_cap.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_app_key.to_str().unwrap(),
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "deploy",
            &capsule_digest,
            "--enclave-dir",
            enclave_a.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
}

#[test]
fn cli_output_file_safety_strict_layout_and_umask_isolation() {
    let pkg = oort_pkg_bin();
    let cp = oort_cp_bin();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let trust_store = root.join("trust-store.json");
    let vendor_key = root.join("umask-keys").join("vendor.json");
    let ent_app_key = root.join("umask-keys").join("ent-app.json");
    let ent_mtr_key = root.join("umask-keys").join("ent-mtr.json");
    let enclave_dir = root.join("enclave-011");

    // 1. Even under permissive umask 000, private keygen & identity init enforce owner-only perms
    // (0700 dirs, 0600 files), never emit secret seeds to stdout/stderr, and return exit code 2
    // on KeyError / corrupt TrustStore without leaving orphaned keys.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let run_umask0 = |bin: &Path, args: &[&str]| -> Output {
            let out = Command::new("sh")
                .arg("-c")
                .arg("umask 000 && exec \"$@\"")
                .arg("--")
                .arg(bin)
                .args(args)
                .output()
                .expect("execute command with umask 000");
            assert!(
                out.status.success(),
                "umask-000 cmd {:?} {:?} failed: {}",
                bin,
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            out
        };

        let vk_out = run_umask0(
            &pkg,
            &[
                "keygen",
                "--key-id",
                "vk-011-cli",
                "--vendor-id",
                "acme-011",
                "--out",
                vendor_key.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
            ],
        );
        let ek_out = run_umask0(
            &cp,
            &[
                "keygen",
                "--key-id",
                "ek-011-cli",
                "--enterprise-id",
                "ent-011",
                "--role",
                "approval",
                "--out",
                ent_app_key.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
            ],
        );
        run_umask0(
            &cp,
            &[
                "keygen",
                "--key-id",
                "em-011-cli",
                "--enterprise-id",
                "ent-011",
                "--role",
                "metering",
                "--out",
                ent_mtr_key.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
            ],
        );
        run_umask0(
            &cp,
            &[
                "identity",
                "init",
                "--enclave-dir",
                enclave_dir.to_str().unwrap(),
                "--enterprise-id",
                "ent-011",
                "--enclave-id",
                "enc-011",
            ],
        );

        assert_eq!(
            fs::symlink_metadata(vendor_key.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(&vendor_key)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(
                enclave_dir
                    .join("identity")
                    .join("enclave_identity.key.json")
            )
            .unwrap()
            .permissions()
            .mode()
                & 0o777,
            0o600
        );

        let vk_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&vendor_key).unwrap()).unwrap();
        let secret_seed = vk_json["secret_seed_b64"].as_str().unwrap();
        assert!(!String::from_utf8_lossy(&vk_out.stdout).contains(secret_seed));
        assert!(!String::from_utf8_lossy(&vk_out.stderr).contains(secret_seed));
        assert!(!String::from_utf8_lossy(&ek_out.stdout).contains(secret_seed));

        // Corrupt key permission (0644) -> pack / approve / load returns controlled exit code 2
        // without leaking secret seed material.
        fs::set_permissions(&vendor_key, fs::Permissions::from_mode(0o644)).unwrap();
        let tmp_src = root.join("src-perm");
        fs::create_dir_all(&tmp_src).unwrap();
        fs::write(tmp_src.join("a.txt"), b"x").unwrap();
        let bad_perm_pack = Command::new(&pkg)
            .args([
                "pack",
                "--source",
                tmp_src.to_str().unwrap(),
                "--out",
                root.join("cap-perm-fail").to_str().unwrap(),
                "--app-id",
                "app-011",
                "--vendor-id",
                "acme-011",
                "--version",
                "1.0.0",
                "--sequence",
                "1",
                "--key",
                vendor_key.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(bad_perm_pack.status.code(), Some(2));
        assert!(!String::from_utf8_lossy(&bad_perm_pack.stderr).contains(secret_seed));
        fs::set_permissions(&vendor_key, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[cfg(not(unix))]
    {
        run_ok(
            &pkg,
            &[
                "keygen",
                "--key-id",
                "vk-011-cli",
                "--vendor-id",
                "acme-011",
                "--out",
                vendor_key.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
            ],
        );
        run_ok(
            &cp,
            &[
                "keygen",
                "--key-id",
                "ek-011-cli",
                "--enterprise-id",
                "ent-011",
                "--role",
                "approval",
                "--out",
                ent_app_key.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
            ],
        );
        run_ok(
            &cp,
            &[
                "keygen",
                "--key-id",
                "em-011-cli",
                "--enterprise-id",
                "ent-011",
                "--role",
                "metering",
                "--out",
                ent_mtr_key.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
            ],
        );
        run_ok(
            &cp,
            &[
                "identity",
                "init",
                "--enclave-dir",
                enclave_dir.to_str().unwrap(),
                "--enterprise-id",
                "ent-011",
                "--enclave-id",
                "enc-011",
            ],
        );
    }

    // 2. keygen with failing --trust-store fails with exit code 2 without creating --out key.
    let bad_ts = root.join("bad-ts.json");
    fs::write(&bad_ts, b"{corrupt").unwrap();
    let orphan_out = root.join("orphan-keys").join("never-created.json");
    let bad_keygen = Command::new(&cp)
        .args([
            "keygen",
            "--key-id",
            "ek-bad",
            "--enterprise-id",
            "ent-011",
            "--role",
            "approval",
            "--out",
            orphan_out.to_str().unwrap(),
            "--trust-store",
            bad_ts.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_keygen.status.code(), Some(2));
    assert!(!orphan_out.exists());

    // 3. `identity show --out` defaults to no-clobber (exit code 2) and supports `--overwrite`.
    let pub_out = root.join("pub-export.json");
    fs::write(&pub_out, b"do-not-clobber").unwrap();
    let clobber_show = Command::new(&cp)
        .args([
            "identity",
            "show",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--out",
            pub_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(clobber_show.status.code(), Some(2));
    assert_eq!(fs::read(&pub_out).unwrap(), b"do-not-clobber");

    let show_ok = run_ok(
        &cp,
        &[
            "identity",
            "show",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--out",
            pub_out.to_str().unwrap(),
            "--overwrite",
        ],
    );
    let show_stdout = String::from_utf8_lossy(&show_ok.stdout);
    let priv_raw: serde_json::Value = serde_json::from_slice(
        &fs::read(
            enclave_dir
                .join("identity")
                .join("enclave_identity.key.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!show_stdout.contains(priv_raw["secret_seed_b64"].as_str().unwrap()));
    assert!(!fs::read_to_string(&pub_out)
        .unwrap()
        .contains("secret_seed_b64"));

    // 4. `usage recover` on missing enclave_dir or bad vendor_id fails without creating dirs.
    let missing_enclave = root.join("missing-enclave");
    let rec_missing = Command::new(&cp)
        .args([
            "usage",
            "recover",
            "--enclave-dir",
            missing_enclave.to_str().unwrap(),
            "--vendor-id",
            "acme-011",
            "--app-id",
            "app-011",
        ])
        .output()
        .unwrap();
    assert!(!rec_missing.status.success());
    assert!(!missing_enclave.exists());

    let rec_bad_id = Command::new(&cp)
        .args([
            "usage",
            "recover",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--vendor-id",
            "bad/vendor",
            "--app-id",
            "app-011",
        ])
        .output()
        .unwrap();
    assert_eq!(rec_bad_id.status.code(), Some(2));

    // 5. Pack valid capsule, then verify inspect & verify both reject extra root entry,
    // malformed DSSE, symlinked inspect path, and non-regular FIFOs without leaving partial import dirs.
    let src_dir = root.join("src-011");
    fs::create_dir_all(src_dir.join("bin")).unwrap();
    fs::write(src_dir.join("bin").join("run.sh"), "#!/bin/sh\necho ok\n").unwrap();
    let cap_dir = root.join("cap-011");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_dir.to_str().unwrap(),
            "--out",
            cap_dir.to_str().unwrap(),
            "--app-id",
            "app-011",
            "--vendor-id",
            "acme-011",
            "--version",
            "1.0.0",
            "--sequence",
            "1",
            "--entrypoint",
            "bin/run.sh",
            "--key",
            vendor_key.to_str().unwrap(),
        ],
    );

    let bad_cap = root.join("cap-011-extra-root");
    let cp_rc = Command::new("cp")
        .args(["-r", cap_dir.to_str().unwrap(), bad_cap.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(cp_rc.success());
    fs::write(bad_cap.join("unexpected-root.txt"), b"evil").unwrap();

    for cli_bin in [&pkg, &cp] {
        let insp_fail = Command::new(cli_bin)
            .args(["inspect", bad_cap.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(insp_fail.status.code(), Some(2));

        let ver_fail = Command::new(cli_bin)
            .args([
                "verify",
                bad_cap.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(ver_fail.status.code(), Some(2));
    }

    // Importing malformed capsule into a fresh enclave dir must not leave anti_rollback/ behind.
    let fresh_enclave = root.join("fresh-enclave-no-dir");
    let imp_fail = Command::new(&cp)
        .args([
            "import",
            bad_cap.to_str().unwrap(),
            "--enclave-dir",
            fresh_enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(imp_fail.status.code(), Some(2));
    assert!(!fresh_enclave.exists());

    // Unix FIFO & symlink inspect tests (ensuring no blocking and controlled exit code 2).
    #[cfg(unix)]
    {
        let fifo_path = root.join("fifo-node");
        let mk = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
        assert!(mk.success());
        for cli_bin in [&pkg, &cp] {
            let fifo_insp = Command::new(cli_bin)
                .args(["inspect", fifo_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert_eq!(fifo_insp.status.code(), Some(2));
        }

        let sym_cap = root.join("sym-cap-dir");
        std::os::unix::fs::symlink(&cap_dir, &sym_cap).unwrap();
        let sym_insp = Command::new(&pkg)
            .args(["inspect", sym_cap.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(sym_insp.status.code(), Some(2));
    }
}

#[test]
fn cli_multiprocess_locks_prevent_races_and_interleaving() {
    let pkg = oort_pkg_bin();
    let cp = oort_cp_bin();

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let trust_store = root.join("trust-store.json");
    let keys_dir = root.join("keys");
    let enclave_dir = root.join("enclave");

    // 1. Concurrent TrustStore RMW across oort-pkg + oort-cp keygen processes.
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(6));
    let mut handles = Vec::new();
    for i in 0..3 {
        let b = std::sync::Arc::clone(&barrier);
        let bin = pkg.clone();
        let out_k = keys_dir.join(format!("pkg-{i}.json"));
        let ts = trust_store.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            Command::new(bin)
                .args([
                    "keygen",
                    "--key-id",
                    &format!("pkg-k-{i}"),
                    "--vendor-id",
                    "acme-cli-012",
                    "--out",
                    out_k.to_str().unwrap(),
                    "--trust-store",
                    ts.to_str().unwrap(),
                ])
                .output()
                .expect("spawn pkg keygen")
        }));
    }
    for i in 0..3 {
        let b = std::sync::Arc::clone(&barrier);
        let bin = cp.clone();
        let out_k = keys_dir.join(format!("cp-{i}.json"));
        let ts = trust_store.clone();
        handles.push(std::thread::spawn(move || {
            b.wait();
            Command::new(bin)
                .args([
                    "keygen",
                    "--key-id",
                    &format!("cp-k-{i}"),
                    "--enterprise-id",
                    "ent-cli-012",
                    "--role",
                    "approval",
                    "--out",
                    out_k.to_str().unwrap(),
                    "--trust-store",
                    ts.to_str().unwrap(),
                ])
                .output()
                .expect("spawn cp keygen")
        }));
    }
    for h in handles {
        let out = h.join().expect("join keygen");
        assert!(
            out.status.success(),
            "concurrent keygen failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let ts_raw = fs::read_to_string(&trust_store).expect("read ts");
    let ts_json: serde_json::Value = serde_json::from_str(&ts_raw).expect("parse ts json");
    assert_eq!(ts_json["keys"].as_array().expect("keys array").len(), 6);

    // Add primary signing keys used for the remaining workflow.
    let vendor_key = keys_dir.join("vendor.json");
    let ent_app_key = keys_dir.join("ent-app.json");
    let ent_meter_key = keys_dir.join("ent-meter.json");
    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-main",
            "--vendor-id",
            "acme-cli-012",
            "--out",
            vendor_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-app-main",
            "--enterprise-id",
            "ent-cli-012",
            "--role",
            "approval",
            "--out",
            ent_app_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-meter-main",
            "--enterprise-id",
            "ent-cli-012",
            "--role",
            "metering",
            "--out",
            ent_meter_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );

    // 2. Concurrent `identity init`: exactly 1 succeeds, 3 fail cleanly with exit code 2.
    let init_barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let mut init_handles = Vec::new();
    for _ in 0..4 {
        let b = std::sync::Arc::clone(&init_barrier);
        let bin = cp.clone();
        let enc = enclave_dir.clone();
        init_handles.push(std::thread::spawn(move || {
            b.wait();
            Command::new(bin)
                .args([
                    "identity",
                    "init",
                    "--enclave-dir",
                    enc.to_str().unwrap(),
                    "--enterprise-id",
                    "ent-cli-012",
                    "--enclave-id",
                    "enc-cli-012",
                ])
                .output()
                .expect("spawn identity init")
        }));
    }
    let mut init_ok = 0usize;
    let mut init_err = 0usize;
    for h in init_handles {
        let out = h.join().expect("join init");
        if out.status.success() {
            init_ok += 1;
        } else {
            assert_eq!(out.status.code(), Some(2));
            init_err += 1;
        }
    }
    assert_eq!(init_ok, 1);
    assert_eq!(init_err, 3);

    // 3. Concurrent `identity rotate` + `identity show`.
    let rot_barrier = std::sync::Arc::new(std::sync::Barrier::new(6));
    let mut rot_handles = Vec::new();
    for i in 0..3 {
        let b = std::sync::Arc::clone(&rot_barrier);
        let bin = cp.clone();
        let enc = enclave_dir.clone();
        let ts = trust_store.clone();
        let k = ent_app_key.clone();
        rot_handles.push(std::thread::spawn(move || {
            b.wait();
            (
                true,
                Command::new(bin)
                    .args([
                        "identity",
                        "rotate",
                        "--enclave-dir",
                        enc.to_str().unwrap(),
                        "--trust-store",
                        ts.to_str().unwrap(),
                        "--key",
                        k.to_str().unwrap(),
                        "--reason",
                        &format!("cli-rot-{i}"),
                    ])
                    .output()
                    .expect("spawn rotate"),
            )
        }));
    }
    for _ in 0..3 {
        let b = std::sync::Arc::clone(&rot_barrier);
        let bin = cp.clone();
        let enc = enclave_dir.clone();
        rot_handles.push(std::thread::spawn(move || {
            b.wait();
            (
                false,
                Command::new(bin)
                    .args(["identity", "show", "--enclave-dir", enc.to_str().unwrap()])
                    .output()
                    .expect("spawn show"),
            )
        }));
    }
    for h in rot_handles {
        let (is_rot, out) = h.join().expect("join rotate/show");
        assert!(
            out.status.success(),
            "rotate/show ({is_rot}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json");
        let gen_num = parsed["identity"]["identity_generation"]
            .as_u64()
            .expect("gen u64");
        assert!((1..=4).contains(&gen_num));
    }
    let show_final = run_ok(
        &cp,
        &[
            "identity",
            "show",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
        ],
    );
    let show_final_json: serde_json::Value = serde_json::from_slice(&show_final.stdout).unwrap();
    assert_eq!(show_final_json["identity"]["identity_generation"], 4);

    // Prepare v1 (seq=1) and v2 (seq=2) approved capsules bound to gen=4 enclave identity.
    let src_v1 = root.join("src-cli-v1");
    fs::create_dir_all(&src_v1).unwrap();
    fs::write(src_v1.join("run.sh"), "#!/bin/sh\necho cli-mp-v1\n").unwrap();
    let cap_v1 = root.join("transfer").join("cap-v1");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_v1.to_str().unwrap(),
            "--out",
            cap_v1.to_str().unwrap(),
            "--app-id",
            "app-cli-012",
            "--vendor-id",
            "acme-cli-012",
            "--version",
            "1.0.0",
            "--sequence",
            "1",
            "--entrypoint",
            "run.sh",
            "--key",
            vendor_key.to_str().unwrap(),
        ],
    );
    let dig_v1: String = serde_json::from_slice::<serde_json::Value>(
        &run_ok(&pkg, &["inspect", cap_v1.to_str().unwrap()]).stdout,
    )
    .unwrap()["manifest_digest"]
        .as_str()
        .unwrap()
        .to_string();
    run_ok(
        &cp,
        &[
            "approve",
            cap_v1.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_app_key.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
        ],
    );

    let src_v2 = root.join("src-cli-v2");
    fs::create_dir_all(&src_v2).unwrap();
    fs::write(src_v2.join("run.sh"), "#!/bin/sh\necho cli-mp-v2\n").unwrap();
    let cap_v2 = root.join("transfer").join("cap-v2");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_v2.to_str().unwrap(),
            "--out",
            cap_v2.to_str().unwrap(),
            "--app-id",
            "app-cli-012",
            "--vendor-id",
            "acme-cli-012",
            "--version",
            "2.0.0",
            "--sequence",
            "2",
            "--entrypoint",
            "run.sh",
            "--key",
            vendor_key.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "approve",
            cap_v2.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_app_key.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
        ],
    );

    // 4. Concurrent `oort-cp import` processes for v1 & v2.
    let imp_barrier = std::sync::Arc::new(std::sync::Barrier::new(5));
    let mut imp_handles = Vec::new();
    for i in 0..5 {
        let b = std::sync::Arc::clone(&imp_barrier);
        let bin = cp.clone();
        let cap = if i < 3 {
            cap_v1.clone()
        } else {
            cap_v2.clone()
        };
        let enc = enclave_dir.clone();
        let ts = trust_store.clone();
        imp_handles.push(std::thread::spawn(move || {
            b.wait();
            Command::new(bin)
                .args([
                    "import",
                    cap.to_str().unwrap(),
                    "--enclave-dir",
                    enc.to_str().unwrap(),
                    "--trust-store",
                    ts.to_str().unwrap(),
                ])
                .output()
                .expect("spawn import")
        }));
    }
    for h in imp_handles {
        let out = h.join().expect("join import");
        assert!(
            out.status.success(),
            "concurrent import failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 5. Concurrent `oort-cp deploy` processes serialize cleanly and advance metered ledger to seq=4.
    let dep_barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let mut dep_handles = Vec::new();
    for _ in 0..4 {
        let b = std::sync::Arc::clone(&dep_barrier);
        let bin = cp.clone();
        let dig = dig_v1.clone();
        let enc = enclave_dir.clone();
        let ts = trust_store.clone();
        dep_handles.push(std::thread::spawn(move || {
            b.wait();
            Command::new(bin)
                .args([
                    "deploy",
                    &dig,
                    "--enclave-dir",
                    enc.to_str().unwrap(),
                    "--trust-store",
                    ts.to_str().unwrap(),
                    "--enclave-id",
                    "enc-cli-012",
                ])
                .output()
                .expect("spawn deploy")
        }));
    }
    for h in dep_handles {
        let out = h.join().expect("join deploy");
        assert!(
            out.status.success(),
            "concurrent deploy failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 6. Concurrent `usage export` + `usage recover`: exactly one exporter wins seqs 1..=4, others fail cleanly.
    let exp_barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let mut exp_handles = Vec::new();
    for i in 0..3 {
        let b = std::sync::Arc::clone(&exp_barrier);
        let bin = cp.clone();
        let enc = enclave_dir.clone();
        let k = ent_meter_key.clone();
        let out_p = root
            .join("transfer")
            .join(format!("receipt-race-{i}.dsse.json"));
        exp_handles.push(std::thread::spawn(move || {
            b.wait();
            (
                true,
                Command::new(bin)
                    .args([
                        "usage",
                        "export",
                        "--enclave-dir",
                        enc.to_str().unwrap(),
                        "--vendor-id",
                        "acme-cli-012",
                        "--app-id",
                        "app-cli-012",
                        "--enclave-id",
                        "enc-cli-012",
                        "--key",
                        k.to_str().unwrap(),
                        "--out",
                        out_p.to_str().unwrap(),
                    ])
                    .output()
                    .expect("spawn export"),
            )
        }));
    }
    {
        let b = std::sync::Arc::clone(&exp_barrier);
        let bin = cp.clone();
        let enc = enclave_dir.clone();
        exp_handles.push(std::thread::spawn(move || {
            b.wait();
            (
                false,
                Command::new(bin)
                    .args([
                        "usage",
                        "recover",
                        "--enclave-dir",
                        enc.to_str().unwrap(),
                        "--vendor-id",
                        "acme-cli-012",
                        "--app-id",
                        "app-cli-012",
                    ])
                    .output()
                    .expect("spawn recover"),
            )
        }));
    }
    let mut exp_wins = 0usize;
    for h in exp_handles {
        let (is_export, out) = h.join().expect("join export/recover");
        if is_export {
            if out.status.success() {
                exp_wins += 1;
            } else {
                assert_eq!(out.status.code(), Some(2));
            }
        } else {
            assert!(
                out.status.success(),
                "concurrent usage recover failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    assert_eq!(exp_wins, 1);

    let post_rec = run_ok(
        &cp,
        &[
            "usage",
            "recover",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--vendor-id",
            "acme-cli-012",
            "--app-id",
            "app-cli-012",
        ],
    );
    let post_rec_json: serde_json::Value = serde_json::from_slice(&post_rec.stdout).unwrap();
    assert_eq!(post_rec_json["recovery"]["committed_sequence"], 4);
    assert_eq!(post_rec_json["recovery"]["exported_sequence"], 4);

    // 7. Concurrent `update` (v2) processes + post-update downgrade rejection + deterministic `OORT_LOCK_TIMEOUT_MS` exit code 1.
    let upd_barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let mut upd_handles = Vec::new();
    for _ in 0..2 {
        let b = std::sync::Arc::clone(&upd_barrier);
        let bin = cp.clone();
        let c = cap_v2.clone();
        let enc = enclave_dir.clone();
        let ts = trust_store.clone();
        upd_handles.push(std::thread::spawn(move || {
            b.wait();
            Command::new(bin)
                .args([
                    "update",
                    c.to_str().unwrap(),
                    "--enclave-dir",
                    enc.to_str().unwrap(),
                    "--trust-store",
                    ts.to_str().unwrap(),
                    "--enclave-id",
                    "enc-cli-012",
                ])
                .output()
                .expect("spawn update")
        }));
    }
    let mut upd_ok = 0usize;
    let mut upd_err = 0usize;
    for h in upd_handles {
        let out = h.join().expect("join update");
        if out.status.success() {
            upd_ok += 1;
        } else {
            assert_eq!(out.status.code(), Some(2));
            let err_s = String::from_utf8_lossy(&out.stderr);
            assert!(
                err_s.contains("downgrade or replay rejected"),
                "unexpected concurrent update stderr: {err_s}"
            );
            upd_err += 1;
        }
    }
    assert_eq!(upd_ok, 1);
    assert_eq!(upd_err, 1);
    let downgrade_deploy = Command::new(&cp)
        .args([
            "deploy",
            &dig_v1,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "enc-cli-012",
        ])
        .output()
        .expect("spawn downgrade deploy");
    assert_eq!(downgrade_deploy.status.code(), Some(2));

    let dig_v2: String = serde_json::from_slice::<serde_json::Value>(
        &run_ok(&pkg, &["inspect", cap_v2.to_str().unwrap()]).stdout,
    )
    .unwrap()["manifest_digest"]
        .as_str()
        .unwrap()
        .to_string();

    // Hold enclave lock in-process while spawning `oort-cp deploy` with short timeout -> exit code 1.
    let held_guard = nsep_core::lock::acquire_enclave_lock(
        &enclave_dir,
        nsep_core::lock::LockMode::Exclusive,
        nsep_core::lock::LockWait::NonBlocking,
    )
    .expect("acquire enclave lock in test");
    let blocked_deploy = Command::new(&cp)
        .env(nsep_core::lock::ENV_LOCK_TIMEOUT_MS, "50")
        .args([
            "deploy",
            &dig_v2,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "enc-cli-012",
        ])
        .output()
        .expect("spawn blocked deploy");
    assert_eq!(blocked_deploy.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&blocked_deploy.stderr).contains("lock error"),
        "expected lock error stderr, got: {}",
        String::from_utf8_lossy(&blocked_deploy.stderr)
    );
    drop(held_guard);

    // After releasing the lock, deploying v2 succeeds cleanly.
    run_ok(
        &cp,
        &[
            "deploy",
            &dig_v2,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "enc-cli-012",
        ],
    );

    // RR-004: `oort-pkg verify --require-approval` WITHOUT `--target-identity` MUST FAIL CLOSED
    // (must never accept legacy unbound v1 approvals or skip target enclave binding), while
    // passing `--target-identity` verifies enclave-bound v2 approvals cleanly!
    let pub_id_v2_path = root.join("enc-cli-012-pub.json");
    run_ok(
        &cp,
        &[
            "identity",
            "show",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--out",
            pub_id_v2_path.to_str().unwrap(),
        ],
    );
    let pkg_no_target = Command::new(&pkg)
        .args([
            "verify",
            cap_v2.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-approval",
        ])
        .output()
        .expect("spawn oort-pkg verify --require-approval without target");
    assert_eq!(pkg_no_target.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&pkg_no_target.stderr).contains("target-identity"),
        "expected target-identity error, got: {}",
        String::from_utf8_lossy(&pkg_no_target.stderr)
    );
    run_ok(
        &pkg,
        &[
            "verify",
            cap_v2.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-approval",
            "--target-identity",
            pub_id_v2_path.to_str().unwrap(),
        ],
    );

    // RR-006: `oort-pkg inspect` and `LocalSoftwareKeyProvider::load_from_path` reject ancestor
    // directory symlinks!
    #[cfg(unix)]
    {
        let sym_parent = root.join("sym-ancestor-dir");
        std::os::unix::fs::symlink(cap_v2.parent().unwrap(), &sym_parent).unwrap();
        let sym_cap = sym_parent.join(cap_v2.file_name().unwrap());
        let pkg_sym_inspect = Command::new(&pkg)
            .args(["inspect", sym_cap.to_str().unwrap()])
            .output()
            .expect("spawn oort-pkg inspect symlink ancestor");
        assert_eq!(pkg_sym_inspect.status.code(), Some(2));

        let keys_real = root.join("real-key-dir");
        fs::create_dir_all(&keys_real).unwrap();
        let key_out = keys_real.join("vendor-rr006.key.json");
        run_ok(
            &pkg,
            &[
                "keygen",
                "--key-id",
                "v-rr006",
                "--vendor-id",
                "vendor-rr006",
                "--out",
                key_out.to_str().unwrap(),
            ],
        );
        let sym_keys_parent = root.join("sym-keys-dir");
        std::os::unix::fs::symlink(&keys_real, &sym_keys_parent).unwrap();
        let sym_key = sym_keys_parent.join("vendor-rr006.key.json");
        assert!(matches!(
            nsep_core::providers::LocalSoftwareKeyProvider::load_from_path(&sym_key).unwrap_err(),
            nsep_core::error::NsepError::UnsafePath(_)
        ));
    }

    // RR-003 CLI: `oort-cp identity recover` runs cleanly against a TrustStore-verified identity.
    let rec_out = run_ok(
        &cp,
        &[
            "identity",
            "recover",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    let rec_json: serde_json::Value = serde_json::from_slice(&rec_out.stdout).unwrap();
    assert_eq!(rec_json["recovery"]["identity"]["identity_generation"], 4);
}

#[test]
fn cli_runtime_check_reports_honestly_and_fails_closed_on_invalid_inputs() {
    let cp = oort_cp_bin();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // 1. Human-readable `oort-cp runtime check` executes cleanly without panicking and never claims OCI qualification.
    let human_out = run_ok(&cp, &["runtime", "check"]);
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(human_stdout.contains("Execution Qualification Pending: true"));
    assert!(human_stdout.contains("Host Prerequisites Satisfied: false"));

    // 2. Structured `--json` output matches host expectation and exposes `execution_qualification_pending: true`.
    let json_out = run_ok(&cp, &["runtime", "check", "--json"]);
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).expect("valid JSON");
    assert_eq!(parsed["report"]["schema_version"], "oort-oci-host-probe/v1");
    assert_eq!(parsed["report"]["execution_qualification_pending"], true);
    assert_eq!(parsed["host_prerequisites_satisfied"], false);

    // 3. Passing `--runtime-sha256` without `--runtime-bin` fails at CLI argument validation.
    let bad_args = Command::new(&cp)
        .args(["runtime", "check", "--runtime-sha256", &"0".repeat(64)])
        .output()
        .expect("spawn bad args");
    assert!(!bad_args.status.success());

    // 4. Relative `--runtime-bin crun` ($PATH discovery attempt) fails nonzero cleanly.
    let rel_out = Command::new(&cp)
        .args(["runtime", "check", "--runtime-bin", "crun", "--json"])
        .output()
        .expect("spawn relative runtime-bin");
    assert!(!rel_out.status.success());
    let rel_json: serde_json::Value = serde_json::from_slice(&rel_out.stdout).unwrap();
    assert_eq!(
        rel_json["report"]["runtime_binary"]["status"],
        "unavailable"
    );

    // 5. Unpinned `--runtime-bin` stays `configured_unverified`, NEVER executes the script, and passes only non-strict mode.
    let sh = [
        "/bin/sh",
        "/usr/bin/sh",
        "/data/data/com.termux/files/usr/bin/sh",
        "/system/bin/sh",
    ]
    .into_iter()
    .find(|p| Path::new(p).exists())
    .unwrap_or("/bin/sh");

    let bin_dir = root.join("trusted-bin");
    let state_dir = root.join("state");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

    let marker_file = root.join("unpinned-executed-marker");
    let fake_crun = bin_dir.join("crun");
    let script = format!(
        "#!{sh}\ntouch '{}'\necho 'crun version 1.14.4'\n",
        marker_file.display()
    );
    fs::write(&fake_crun, script.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_crun, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let unpinned_out = run_ok(
        &cp,
        &[
            "runtime",
            "check",
            "--runtime-bin",
            fake_crun.to_str().unwrap(),
            "--json",
        ],
    );
    let unpinned_json: serde_json::Value = serde_json::from_slice(&unpinned_out.stdout).unwrap();
    assert_eq!(
        unpinned_json["report"]["runtime_binary"]["status"],
        "configured_unverified"
    );
    assert!(
        !marker_file.exists(),
        "CLI must never execute unpinned binary"
    );

    // `--strict` MUST fail nonzero when unpinned or host unsupported/incomplete.
    let strict_fail = Command::new(&cp)
        .args([
            "runtime",
            "check",
            "--runtime-bin",
            fake_crun.to_str().unwrap(),
            "--strict",
        ])
        .output()
        .expect("spawn strict check");
    assert!(!strict_fail.status.success());

    // 6. Pinned `--runtime-bin` + valid `0700` `--state-dir` verifies both without claiming full OCI qualification.
    let prefixed = nsep_core::cbor::sha256_prefixed(script.as_bytes());
    let pin = prefixed.strip_prefix("sha256:").unwrap().to_string();
    let pinned_out = run_ok(
        &cp,
        &[
            "runtime",
            "check",
            "--runtime-bin",
            fake_crun.to_str().unwrap(),
            "--runtime-sha256",
            &pin,
            "--runtime-kind",
            "crun",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--json",
        ],
    );
    let pinned_json: serde_json::Value = serde_json::from_slice(&pinned_out.stdout).unwrap();
    assert_eq!(
        pinned_json["report"]["runtime_binary"]["status"],
        "verified"
    );
    assert_eq!(
        pinned_json["report"]["runtime_binary"]["detected_kind"],
        "crun"
    );
    assert_eq!(
        pinned_json["report"]["runtime_state_dir"]["status"],
        "verified"
    );

    // 7. Mismatched SHA-256 fails nonzero cleanly.
    let bad_pin = Command::new(&cp)
        .args([
            "runtime",
            "check",
            "--runtime-bin",
            fake_crun.to_str().unwrap(),
            "--runtime-sha256",
            &"f".repeat(64),
            "--json",
        ])
        .output()
        .expect("spawn mismatched pin");
    assert!(!bad_pin.status.success());
    let bad_pin_json: serde_json::Value = serde_json::from_slice(&bad_pin.stdout).unwrap();
    assert_eq!(
        bad_pin_json["report"]["runtime_binary"]["status"],
        "unavailable"
    );

    // 8. Permissive `0755` `--state-dir` fails nonzero cleanly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let bad_state = Command::new(&cp)
            .args([
                "runtime",
                "check",
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("spawn permissive state-dir");
        assert!(!bad_state.status.success());
        let bad_state_json: serde_json::Value = serde_json::from_slice(&bad_state.stdout).unwrap();
        assert_eq!(
            bad_state_json["report"]["runtime_state_dir"]["status"],
            "unavailable"
        );
    }
}

#[test]
fn cli_oci_fail_closed_and_runtime_cleanup() {
    let cp = oort_cp_bin();
    let pkg = oort_pkg_bin();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let trust_store = root.join("trust-store.json");
    let vendor_key = root.join("keys/vendor.json");
    let ent_key = root.join("keys/ent.json");
    let enclave_dir = root.join("enclave");

    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-cli-oci",
            "--vendor-id",
            "acme-oci",
            "--out",
            vendor_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-cli-oci",
            "--enterprise-id",
            "ent-oci",
            "--role",
            "approval",
            "--out",
            ent_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    let init_out = run_ok(
        &cp,
        &[
            "identity",
            "init",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--enterprise-id",
            "ent-oci",
            "--enclave-id",
            "enc-cli-oci",
        ],
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    let pub_id: nsep_core::providers::EnclaveInstanceIdentity =
        serde_json::from_value(init_json["identity"].clone()).unwrap();

    // Create a valid fake pinned binary.
    let bin_dir = root.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let fake_crun = bin_dir.join("crun");
    let sh = if Path::new("/bin/sh").exists() {
        "/bin/sh"
    } else if Path::new("/data/data/com.termux/files/usr/bin/sh").exists() {
        "/data/data/com.termux/files/usr/bin/sh"
    } else {
        "/bin/sh"
    };
    let script = format!("#!{sh}\nif [ \"$1\" = \"--version\" ]; then echo 'crun version 1.14.4'; exit 0; fi\necho 'container does not exist' >&2\nexit 1\n");
    fs::write(&fake_crun, script.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_crun, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let pin = nsep_core::cbor::sha256_prefixed(script.as_bytes())
        .strip_prefix("sha256:")
        .unwrap()
        .to_string();

    // Pack a v3 OCI capsule via nsep-core API and approve/import via CLI.
    let vendor_prov =
        nsep_core::providers::LocalSoftwareKeyProvider::load_from_path(&vendor_key).unwrap();
    let src = root.join("src-v3");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("worker.bin"), b"elf-or-bin").unwrap();
    let cap_v3 = root.join("cap-v3");
    let pack = nsep_core::capsule::pack_capsule(
        &nsep_core::capsule::PackRequest {
            source_dir: src,
            output_dir: cap_v3.clone(),
            application_id: "oci-worker".to_string(),
            vendor_id: "acme-oci".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: nsep_core::manifest::ExecutionRequirements {
                schema_version: nsep_core::manifest::EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3
                    .to_string(),
                entrypoint: Some("worker.bin".to_string()),
                simulation_policy: nsep_core::manifest::SimulationPolicy::ProhibitSimulated,
                requires_attestation: false,
                min_memory_mb: 128,
                network_isolated: true,
                oci_profile: Some(nsep_core::manifest::OciExecutionProfile::baseline_default()),
            },
        },
        &vendor_prov,
    )
    .unwrap();
    run_ok(
        &cp,
        &[
            "approve",
            cap_v3.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            ent_key.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--note",
            "cli oci test",
        ],
    );
    run_ok(
        &cp,
        &[
            "import",
            cap_v3.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );

    // 1. `deploy --runtime oci` without `--runtime-bin` fails closed (zero simulation fallback).
    let no_bin = Command::new(&cp)
        .args([
            "deploy",
            &pack.capsule_digest,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--runtime",
            "oci",
        ])
        .output()
        .unwrap();
    assert!(!no_bin.status.success());
    assert!(String::from_utf8_lossy(&no_bin.stderr).contains("--runtime-bin"));

    // 2. `deploy --runtime oci --runtime-bin ...` without `--runtime-sha256` fails closed.
    let no_pin = Command::new(&cp)
        .args([
            "deploy",
            &pack.capsule_digest,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--runtime",
            "oci",
            "--runtime-bin",
            fake_crun.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_pin.status.success());
    assert!(String::from_utf8_lossy(&no_pin.stderr).contains("--runtime-sha256"));

    // 3. `deploy --runtime simulated` MUST reject `nsep-exec-req/v3` capsule!
    let sim_v3 = Command::new(&cp)
        .args([
            "deploy",
            &pack.capsule_digest,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--runtime",
            "simulated",
        ])
        .output()
        .unwrap();
    assert!(!sim_v3.status.success());

    // 4. `deploy --runtime oci --runtime-bin <fake_crun> --runtime-sha256 <pin>` fails closed on non-qualified host
    //    WITHOUT falling back to `SimulatedWorkloadRuntime` (stdout empty, nonzero exit).
    let oci_unqualified = Command::new(&cp)
        .args([
            "deploy",
            &pack.capsule_digest,
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--runtime",
            "oci",
            "--runtime-bin",
            fake_crun.to_str().unwrap(),
            "--runtime-sha256",
            &pin,
            "--runtime-kind",
            "crun",
        ])
        .output()
        .unwrap();
    assert!(!oci_unqualified.status.success());
    assert!(
        oci_unqualified.stdout.is_empty(),
        "must fail closed before emitting simulated deployment summary"
    );

    // 5. `update --runtime oci ...` also fails closed cleanly without falling back to simulation.
    let upd_unqualified = Command::new(&cp)
        .args([
            "update",
            cap_v3.to_str().unwrap(),
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--runtime",
            "oci",
            "--runtime-bin",
            fake_crun.to_str().unwrap(),
            "--runtime-sha256",
            &pin,
        ])
        .output()
        .unwrap();
    assert!(!upd_unqualified.status.success());
    assert!(upd_unqualified.stdout.is_empty());

    // 6. Seed an orphaned staging dir + `CompletionUnknown` journal and exercise `oort-cp runtime cleanup` with and without `--reconcile`.
    let mk_private_dir = |p: &Path| {
        fs::create_dir_all(p).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(p, fs::Permissions::from_mode(0o700)).unwrap();
        }
    };
    let abandoned_oci = enclave_dir.join("staging/oci-orphaned-cli");
    mk_private_dir(&enclave_dir.join("staging"));
    mk_private_dir(&abandoned_oci);

    let scope = nsep_core::control_plane::release_scope_id("acme-oci", "oci-worker").unwrap();
    let deployments = enclave_dir.join("deployments");
    mk_private_dir(&deployments);
    let journal_bundle = enclave_dir.join("staging/oci-exec-cli-1");
    mk_private_dir(&journal_bundle);
    let oci_state = enclave_dir.join("oci-state");
    mk_private_dir(&oci_state);

    let tx = nsep_core::oci_runtime::PendingExecutionTx {
        format_version: nsep_core::oci_runtime::PENDING_EXECUTION_FORMAT_VERSION.to_string(),
        execution_id: "exec-cli-1".to_string(),
        container_id: "oort-cli-orphan-1".to_string(),
        scope_id: scope.clone(),
        vendor_id: "acme-oci".to_string(),
        application_id: "oci-worker".to_string(),
        capsule_digest: pack.capsule_digest.clone(),
        release_sequence: 1,
        enclave_id: pub_id.enclave_id.clone(),
        enclave_identity_key_id: pub_id.identity_key_id.clone(),
        enclave_identity_public_key_sha256: pub_id.identity_public_key_sha256.clone(),
        enclave_identity_generation: pub_id.identity_generation,
        runtime_kind: nsep_core::oci_runtime::OciRuntimeKind::Crun,
        runtime_binary_path: fake_crun.clone(),
        runtime_binary_sha256: pin.clone(),
        oci_state_root: oci_state,
        bundle_dir: journal_bundle.clone(),
        phase: nsep_core::oci_runtime::ExecutionTxPhase::CompletionUnknown,
        container_pid: None,
        container_start_time_ticks: None,
        exit_code: None,
        delivery_note: "cli orphan test".to_string(),
    };
    fs::write(
        deployments.join(format!("{scope}.exec_tx.json")),
        serde_json::to_vec_pretty(&tx).unwrap(),
    )
    .unwrap();

    let cleanup_keep = run_ok(
        &cp,
        &[
            "runtime",
            "cleanup",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--json",
        ],
    );
    let keep_json: serde_json::Value = serde_json::from_slice(&cleanup_keep.stdout).unwrap();
    assert_eq!(keep_json["reconcile_required"], true);
    assert_eq!(keep_json["report"]["cleaned_staging_dirs"], 1);
    assert!(!abandoned_oci.exists());
    assert!(!journal_bundle.exists());
    assert!(
        nsep_core::oci_runtime::load_pending_execution_tx(&enclave_dir, &scope)
            .unwrap()
            .is_some(),
        "CompletionUnknown barrier must persist until --reconcile"
    );

    let cleanup_reconcile = run_ok(
        &cp,
        &[
            "runtime",
            "cleanup",
            "--enclave-dir",
            enclave_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--reconcile",
            "--json",
        ],
    );
    let clear_json: serde_json::Value = serde_json::from_slice(&cleanup_reconcile.stdout).unwrap();
    assert_eq!(clear_json["reconcile_required"], false);
    assert!(
        nsep_core::oci_runtime::load_pending_execution_tx(&enclave_dir, &scope)
            .unwrap()
            .is_none(),
        "--reconcile must clear acknowledged CompletionUnknown barrier"
    );
}

#[test]
fn cli_phase2b_phase2c_sealed_supply_chain_recipient_and_revoke_e2e() {
    let pkg = oort_pkg_bin();
    let cp = oort_cp_bin();

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let trust_store = root.join("trust.json");
    let keys_dir = root.join("keys");
    fs::create_dir_all(&keys_dir).unwrap();

    let v_rel = keys_dir.join("v_rel.json");
    let v_prov = keys_dir.join("v_prov.json");
    let e_app = keys_dir.join("e_app.json");
    let e_meter = keys_dir.join("e_meter.json");
    let e_rcpt1 = keys_dir.join("e_rcpt1.json");
    let e_rcpt2 = keys_dir.join("e_rcpt2.json");

    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-rel-1",
            "--vendor-id",
            "acme-ai",
            "--role",
            "release",
            "--out",
            v_rel.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-prov-1",
            "--vendor-id",
            "acme-ai",
            "--role",
            "provenance",
            "--out",
            v_prov.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-app-1",
            "--enterprise-id",
            "ent-alpha",
            "--role",
            "approval",
            "--out",
            e_app.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-meter-1",
            "--enterprise-id",
            "ent-alpha",
            "--role",
            "metering",
            "--out",
            e_meter.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-rcpt-1",
            "--enterprise-id",
            "ent-alpha",
            "--role",
            "recipient",
            "--out",
            e_rcpt1.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-rcpt-2",
            "--enterprise-id",
            "ent-alpha",
            "--role",
            "recipient",
            "--out",
            e_rcpt2.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );

    let enclave = root.join("enclave");
    run_ok(
        &cp,
        &[
            "identity",
            "init",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--enterprise-id",
            "ent-alpha",
            "--enclave-id",
            "edge-alpha-1",
        ],
    );

    // Prepare source & VendorAttested CycloneDX SBOM.
    let src1 = root.join("src1");
    fs::create_dir_all(&src1).unwrap();
    fs::write(src1.join("run.sh"), "#!/bin/sh\necho sealed-cli-v1\n").unwrap();
    let weights_secret = b"SECRET-MODEL-PARAMS-ALPHA-999";
    fs::write(src1.join("weights.bin"), weights_secret).unwrap();

    let sbom_path = root.join("vendor_sbom.json");
    fs::write(
        &sbom_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "component": { "type": "application", "name": "sealed-cli-app", "version": "1.0.0" },
                "properties": [{ "name": "oort:sbom_completeness", "value": "vendor_attested" }]
            },
            "components": [
                { "type": "machine-learning-model", "bom-ref": "model-1", "name": "weights.bin", "version": "1.0.0" }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let cap1 = root.join("cap1");
    let pack1_out = run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src1.to_str().unwrap(),
            "--out",
            cap1.to_str().unwrap(),
            "--app-id",
            "sealed-cli-app",
            "--vendor-id",
            "acme-ai",
            "--version",
            "1.0.0",
            "--sequence",
            "1",
            "--entrypoint",
            "run.sh",
            "--key",
            v_rel.to_str().unwrap(),
            "--seal",
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--recipient-key-id",
            "e-rcpt-1",
            "--sbom",
            sbom_path.to_str().unwrap(),
            "--sbom-completeness",
            "vendor-attested",
            "--provenance-key",
            v_prov.to_str().unwrap(),
        ],
    );
    let pack1_json: serde_json::Value = serde_json::from_slice(&pack1_out.stdout).unwrap();
    let digest1 = pack1_json["capsule_digest"].as_str().unwrap().to_string();
    assert!(!cap1.join("payload").exists());
    assert!(cap1.join("sealed/sha256").is_dir());

    let verify_ok = run_ok(
        &cp,
        &[
            "verify",
            cap1.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-sealed",
            "--require-sbom",
            "--require-vendor-attested-sbom",
            "--require-provenance",
            "--recipient-key",
            e_rcpt1.to_str().unwrap(),
        ],
    );
    let verify_json: serde_json::Value = serde_json::from_slice(&verify_ok.stdout).unwrap();
    assert_eq!(verify_json["verified"], true);
    assert_eq!(verify_json["protocol_version"], "nsep/v0.2");
    assert_eq!(verify_json["sealing_mode"], "sealed");
    assert_eq!(
        verify_json["verification_report"]["recipient_access"]["status"],
        "unwrapped_verified"
    );

    run_ok(
        &cp,
        &[
            "approve",
            cap1.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            e_app.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "import",
            cap1.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-sealed",
            "--require-sbom",
            "--require-provenance",
        ],
    );

    // Deploy without `--recipient-key` must fail closed.
    let no_rcpt_deploy = Command::new(&cp)
        .args([
            "deploy",
            &digest1,
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!no_rcpt_deploy.status.success());

    let dep1_out = run_ok(
        &cp,
        &[
            "deploy",
            &digest1,
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-sealed",
            "--require-sbom",
            "--require-vendor-attested-sbom",
            "--require-provenance",
            "--recipient-key",
            e_rcpt1.to_str().unwrap(),
        ],
    );
    let dep1_json: serde_json::Value = serde_json::from_slice(&dep1_out.stdout).unwrap();
    assert_eq!(dep1_json["deployment"]["release_sequence"], 1);
    assert_eq!(dep1_json["execution"]["exit_code"], 0);

    // Export usage receipt and verify via `oort-pkg receipt verify`.
    let receipt_path = root.join("sealed-usage.dsse.json");
    run_ok(
        &cp,
        &[
            "usage",
            "export",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            e_meter.to_str().unwrap(),
            "--vendor-id",
            "acme-ai",
            "--app-id",
            "sealed-cli-app",
            "--out",
            receipt_path.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "receipt",
            "verify",
            receipt_path.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--vendor-id",
            "acme-ai",
            "--capsule-digest",
            &digest1,
        ],
    );

    // Revoke `e-rcpt-1` and pack v2 update with `--local-file-inventory` + `e-rcpt-2`.
    run_ok(
        &cp,
        &[
            "recipient",
            "revoke",
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key-id",
            "e-rcpt-1",
            "--reason",
            "rotated after release 1",
        ],
    );
    let list_out = run_ok(
        &cp,
        &[
            "recipient",
            "list",
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    let list_json: serde_json::Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json["recipient_count"], 2);

    // Redeploying release 1 with revoked `e-rcpt-1` fails closed.
    let revoked_deploy = Command::new(&cp)
        .args([
            "deploy",
            &digest1,
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--recipient-key",
            e_rcpt1.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!revoked_deploy.status.success());

    let src2 = root.join("src2");
    fs::create_dir_all(&src2).unwrap();
    fs::write(src2.join("run.sh"), "#!/bin/sh\necho sealed-cli-v2\n").unwrap();
    let cap2 = root.join("cap2");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src2.to_str().unwrap(),
            "--out",
            cap2.to_str().unwrap(),
            "--app-id",
            "sealed-cli-app",
            "--vendor-id",
            "acme-ai",
            "--version",
            "2.0.0",
            "--sequence",
            "2",
            "--entrypoint",
            "run.sh",
            "--key",
            v_rel.to_str().unwrap(),
            "--seal",
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--recipient-key-id",
            "e-rcpt-2",
            "--local-file-inventory",
            "--provenance-key",
            v_prov.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "approve",
            cap2.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            e_app.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
        ],
    );

    // Update claiming `--require-vendor-attested-sbom` on `--local-file-inventory` cap2 must FAIL CLOSED!
    let bad_upd = Command::new(&cp)
        .args([
            "update",
            cap2.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-sealed",
            "--require-vendor-attested-sbom",
            "--recipient-key",
            e_rcpt2.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_upd.status.success());

    // Update permitting `local_file_inventory` under `--require-sbom` succeeds!
    let upd_ok = run_ok(
        &cp,
        &[
            "update",
            cap2.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--require-sealed",
            "--require-sbom",
            "--require-provenance",
            "--recipient-key",
            e_rcpt2.to_str().unwrap(),
        ],
    );
    let upd_json: serde_json::Value = serde_json::from_slice(&upd_ok.stdout).unwrap();
    assert_eq!(upd_json["deployment"]["release_sequence"], 2);
}

#[test]
fn cli_phase_2d_policy_vulnerability_assurance_and_rr009_reimport_e2e() {
    let pkg = oort_pkg_bin();
    let cp = oort_cp_bin();
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let trust_store = root.join("trust-store.json");
    let enclave = root.join("enclave");
    let keys = root.join("keys");
    let v_rel = keys.join("vendor-rel.json");
    let v_prov = keys.join("vendor-prov.json");
    let e_app1 = keys.join("ent-app-1.json");
    let e_app2 = keys.join("ent-app-2.json");
    let e_rcpt = keys.join("ent-rcpt.json");
    let e_pol = keys.join("ent-policy.json");
    let e_vuln = keys.join("ent-vuln.json");
    let e_ass = keys.join("ent-assurance.json");

    // 1. Keygen across vendor + enterprise Phase 2-D roles + enclave identity init.
    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-rel-cli",
            "--vendor-id",
            "acme-ai",
            "--role",
            "release",
            "--out",
            v_rel.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-prov-cli",
            "--vendor-id",
            "acme-ai",
            "--role",
            "provenance",
            "--out",
            v_prov.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    for (id, role, out) in [
        ("e-app-1", "approval", &e_app1),
        ("e-app-2", "approval", &e_app2),
        ("e-rcpt-1", "recipient", &e_rcpt),
        ("e-pol-1", "policy", &e_pol),
        ("e-vuln-1", "vuln-feed", &e_vuln),
        ("e-ass-1", "assurance", &e_ass),
    ] {
        run_ok(
            &cp,
            &[
                "keygen",
                "--key-id",
                id,
                "--enterprise-id",
                "ent-cli",
                "--role",
                role,
                "--out",
                out.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
            ],
        );
    }
    run_ok(
        &cp,
        &[
            "identity",
            "init",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--enterprise-id",
            "ent-cli",
            "--enclave-id",
            "edge-p2d-cli",
        ],
    );

    // 2. Pack & import offline OSV vulnerability feed via `oort-cp vulnerability pack|validate|inspect|import|show-active|list`.
    let osv_records = root.join("osv-records.json");
    fs::write(
        &osv_records,
        serde_json::to_vec_pretty(&serde_json::json!([
            {
                "id": "RUSTSEC-2026-0650",
                "modified": "2026-12-01T00:00:00Z",
                "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" }],
                "affected": [{
                    "package": { "ecosystem": "crates.io", "name": "serde_json" },
                    "ranges": [{ "type": "SEMVER", "events": [{ "introduced": "0" }, { "fixed": "1.0.157" }] }]
                }]
            }
        ]))
        .unwrap(),
    )
    .unwrap();
    let feed_bundle = root.join("feed-v1.dsse.json");
    run_ok(
        &cp,
        &[
            "vulnerability",
            "pack",
            "--records-json",
            osv_records.to_str().unwrap(),
            "--feed-id",
            "corp-osv",
            "--sequence",
            "1",
            "--enterprise-id",
            "ent-cli",
            "--source-origin",
            "offline-mirror://osv/corp",
            "--created-epoch-s",
            "1796800000",
            "--key",
            e_vuln.to_str().unwrap(),
            "--out",
            feed_bundle.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "vulnerability",
            "validate",
            feed_bundle.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enterprise-id",
            "ent-cli",
        ],
    );
    let feed_insp = run_ok(
        &cp,
        &["vulnerability", "inspect", feed_bundle.to_str().unwrap()],
    );
    let feed_insp_json: serde_json::Value = serde_json::from_slice(&feed_insp.stdout).unwrap();
    assert_eq!(feed_insp_json["upstream_source_verified"], false);
    run_ok(
        &cp,
        &[
            "vulnerability",
            "import",
            feed_bundle.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "edge-p2d-cli",
        ],
    );
    let vuln_list = run_ok(
        &cp,
        &[
            "vulnerability",
            "list",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    let vuln_list_json: serde_json::Value = serde_json::from_slice(&vuln_list.stdout).unwrap();
    assert_eq!(vuln_list_json["archived_count"], 1);
    assert_eq!(vuln_list_json["active_feed"]["feed_sequence"], 1);

    // 3. Pack, verify, inspect, and install strict Enterprise Rego policy via `oort-cp policy`.
    let rego_file = root.join("corp.rego");
    fs::write(
        &rego_file,
        r#"package oort.policy.v1
import rego.v1
default decision := "deny"
decision := "permit" if {
    input.verification.vendor_authenticity_verified
    input.vulnerabilities.assessed
    input.vulnerabilities.affected_count == 0
    input.vulnerabilities.unknown_count == 0
    input.time.freshness_verified
}
deny_reasons contains "vuln_detected" if {
    input.vulnerabilities.affected_count > 0
}
"#,
    )
    .unwrap();
    let policy_bundle = root.join("policy-v1.dsse.json");
    run_ok(
        &cp,
        &[
            "policy",
            "pack",
            "--policy",
            rego_file.to_str().unwrap(),
            "--bundle-id",
            "corp-gate",
            "--policy-version",
            "1.0.0",
            "--sequence",
            "1",
            "--enterprise-id",
            "ent-cli",
            "--package",
            "oort.policy.v1",
            "--required-input",
            "sbom",
            "--required-input",
            "vulnerabilities",
            "--required-input",
            "time",
            "--max-feed-age-s",
            "86400",
            "--key",
            e_pol.to_str().unwrap(),
            "--out",
            policy_bundle.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "policy",
            "validate",
            policy_bundle.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enterprise-id",
            "ent-cli",
        ],
    );
    let pol_insp = run_ok(&cp, &["policy", "inspect", policy_bundle.to_str().unwrap()]);
    let pol_insp_json: serde_json::Value = serde_json::from_slice(&pol_insp.stdout).unwrap();
    assert_eq!(pol_insp_json["bundle"]["bundle_id"], "corp-gate");
    run_ok(
        &cp,
        &[
            "policy",
            "install",
            policy_bundle.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "edge-p2d-cli",
            "--mode",
            "strict-required",
        ],
    );

    // 4. Pack vulnerable capsule vs clean capsule, verify scan/evaluate behavior & non-bypassable policy!
    let src_dir = root.join("workload-src");
    fs::create_dir_all(src_dir.join("bin")).unwrap();
    fs::write(src_dir.join("bin/run.sh"), "#!/bin/sh\necho p2d-cli-ok\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            src_dir.join("bin/run.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }

    let sbom_vuln = root.join("sbom-vuln.json");
    fs::write(
        &sbom_vuln,
        serde_json::to_vec_pretty(&serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "tools": { "components": [{ "type": "application", "name": "vendor-sbom", "version": "1.0" }] },
                "properties": [{ "name": "oort:sbom_completeness", "value": "vendor_attested" }]
            },
            "components": [{
                "type": "library",
                "name": "serde_json",
                "version": "1.0.154",
                "purl": "pkg:cargo/serde_json@1.0.154"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let cap_vuln = root.join("cap-vuln");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_dir.to_str().unwrap(),
            "--out",
            cap_vuln.to_str().unwrap(),
            "--app-id",
            "cli-p2d",
            "--vendor-id",
            "acme-ai",
            "--version",
            "1.0.0",
            "--sequence",
            "1",
            "--entrypoint",
            "bin/run.sh",
            "--key",
            v_rel.to_str().unwrap(),
            "--v2",
            "--seal",
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--recipient-key-id",
            "e-rcpt-1",
            "--sbom",
            sbom_vuln.to_str().unwrap(),
            "--provenance-key",
            v_prov.to_str().unwrap(),
        ],
    );

    let scan_vuln = run_ok(
        &cp,
        &[
            "vulnerability",
            "scan",
            cap_vuln.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--trusted-epoch-s",
            "1796810000",
        ],
    );
    let scan_vuln_json: serde_json::Value = serde_json::from_slice(&scan_vuln.stdout).unwrap();
    assert_eq!(scan_vuln_json["affected_count"], 1);

    // Import of vulnerable capsule MUST fail with exit code 2 (PolicyError)!
    let bad_imp = Command::new(&cp)
        .args([
            "import",
            cap_vuln.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--trusted-epoch-s",
            "1796810000",
            "--assurance-key",
            e_ass.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_imp.status.code(), Some(2));

    // Clean fixed capsule (`serde_json@1.0.157`): import WITHOUT approvals first, then re-import with
    // approval #1 and approval #2 (`RR-009`), then deploy with `--assurance-key`!
    let sbom_ok = root.join("sbom-ok.json");
    fs::write(
        &sbom_ok,
        serde_json::to_vec_pretty(&serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {
                "tools": { "components": [{ "type": "application", "name": "vendor-sbom", "version": "1.0" }] },
                "properties": [{ "name": "oort:sbom_completeness", "value": "vendor_attested" }]
            },
            "components": [{
                "type": "library",
                "name": "serde_json",
                "version": "1.0.157",
                "purl": "pkg:cargo/serde_json@1.0.157"
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let cap_ok = root.join("cap-ok");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_dir.to_str().unwrap(),
            "--out",
            cap_ok.to_str().unwrap(),
            "--app-id",
            "cli-p2d",
            "--vendor-id",
            "acme-ai",
            "--version",
            "1.0.1",
            "--sequence",
            "1",
            "--entrypoint",
            "bin/run.sh",
            "--key",
            v_rel.to_str().unwrap(),
            "--v2",
            "--seal",
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--recipient-key-id",
            "e-rcpt-1",
            "--sbom",
            sbom_ok.to_str().unwrap(),
            "--provenance-key",
            v_prov.to_str().unwrap(),
        ],
    );

    let eval_ok = run_ok(
        &cp,
        &[
            "policy",
            "evaluate",
            cap_ok.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--stage",
            "import",
            "--trusted-epoch-s",
            "1796810000",
        ],
    );
    let eval_ok_json: serde_json::Value = serde_json::from_slice(&eval_ok.stdout).unwrap();
    assert_eq!(eval_ok_json["policy_result"]["decision"], "permit");

    let imp1 = run_ok(
        &cp,
        &[
            "import",
            cap_ok.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--trusted-epoch-s",
            "1796810000",
        ],
    );
    let imp1_json: serde_json::Value = serde_json::from_slice(&imp1.stdout).unwrap();
    let digest = imp1_json["capsule_digest"].as_str().unwrap().to_string();
    assert_eq!(imp1_json["merged_approvals_count"], 0);

    // Approve externally on transfer bundle (`e-app-1` & `e-app-2`) and re-import (`RR-009` CLI merge)!
    for key in [&e_app1, &e_app2] {
        run_ok(
            &cp,
            &[
                "approve",
                cap_ok.to_str().unwrap(),
                "--trust-store",
                trust_store.to_str().unwrap(),
                "--key",
                key.to_str().unwrap(),
                "--enclave-dir",
                enclave.to_str().unwrap(),
                "--note",
                "CLI RR-009 merged approval",
            ],
        );
    }
    let reimp = run_ok(
        &cp,
        &[
            "import",
            cap_ok.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--trusted-epoch-s",
            "1796810000",
        ],
    );
    let reimp_json: serde_json::Value = serde_json::from_slice(&reimp.stdout).unwrap();
    assert_eq!(reimp_json["merged_approvals_count"], 2);

    // Deploy fixed capsule with `--assurance-key` + `--trusted-epoch-s`!
    let dep = run_ok(
        &cp,
        &[
            "deploy",
            &digest,
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "edge-p2d-cli",
            "--recipient-key",
            e_rcpt.to_str().unwrap(),
            "--trusted-epoch-s",
            "1796810000",
            "--assurance-key",
            e_ass.to_str().unwrap(),
            "--evidence-id-prefix",
            "cli-dep",
        ],
    );
    let dep_json: serde_json::Value = serde_json::from_slice(&dep.stdout).unwrap();
    let ev_bundle_path = dep_json["phase2d"]["assurance_bundle_path"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(dep_json["phase2d"]["policy_result"]["decision"], "permit");

    // `oort-cp assurance verify`, `inspect`, `list`, `export` (with no-clobber/overwrite check)!
    run_ok(
        &cp,
        &[
            "assurance",
            "verify",
            &ev_bundle_path,
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enterprise-id",
            "ent-cli",
            "--capsule-digest",
            &digest,
        ],
    );
    let ass_list = run_ok(
        &cp,
        &[
            "assurance",
            "list",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    let ass_list_json: serde_json::Value = serde_json::from_slice(&ass_list.stdout).unwrap();
    assert_eq!(ass_list_json["evidence_count"], 2); // 1 denial during bad_imp + 1 permit during dep!

    let exp_out = root.join("exported-evidence.dsse.json");
    run_ok(
        &cp,
        &[
            "assurance",
            "export",
            &ev_bundle_path,
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--out",
            exp_out.to_str().unwrap(),
        ],
    );
    let exp_clobber = Command::new(&cp)
        .args([
            "assurance",
            "export",
            &ev_bundle_path,
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--out",
            exp_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!exp_clobber.status.success());
    run_ok(
        &cp,
        &[
            "assurance",
            "export",
            &ev_bundle_path,
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--out",
            exp_out.to_str().unwrap(),
            "--overwrite",
        ],
    );
}

#[test]
fn cli_e2e_phase3a_tuf_repository_ceremony_rotation_and_nsep_import() {
    let pkg = oort_pkg_bin();
    let cp = oort_cp_bin();
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let trust_store = root.join("trust-store.json");
    let enclave = root.join("enclave");
    fs::create_dir_all(&enclave).unwrap();

    // Initialize NSEP trust keys & enclave identity + sealed v0.2 capsule.
    let v_rel_key = root.join("nsep-keys/v-rel.json");
    let v_prov_key = root.join("nsep-keys/v-prov.json");
    let e_app_key = root.join("nsep-keys/e-app.json");
    let e_rcpt_key = root.join("nsep-keys/e-rcpt.json");
    let e_ass_key = root.join("nsep-keys/e-ass.json");
    let e_pol_key = root.join("nsep-keys/e-pol.json");
    let e_meter_key = root.join("nsep-keys/e-meter.json");

    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-rel-tuf",
            "--vendor-id",
            "acme-ai",
            "--role",
            "release",
            "--out",
            v_rel_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "keygen",
            "--key-id",
            "v-prov-tuf",
            "--vendor-id",
            "acme-ai",
            "--role",
            "provenance",
            "--out",
            v_prov_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-app-tuf",
            "--enterprise-id",
            "ent-tuf",
            "--role",
            "approval",
            "--out",
            e_app_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-rcpt-tuf",
            "--enterprise-id",
            "ent-tuf",
            "--role",
            "recipient",
            "--out",
            e_rcpt_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-ass-tuf",
            "--enterprise-id",
            "ent-tuf",
            "--role",
            "assurance",
            "--out",
            e_ass_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-pol-tuf",
            "--enterprise-id",
            "ent-tuf",
            "--role",
            "policy",
            "--out",
            e_pol_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "keygen",
            "--key-id",
            "e-meter-tuf",
            "--enterprise-id",
            "ent-tuf",
            "--role",
            "metering",
            "--out",
            e_meter_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "identity",
            "init",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--enterprise-id",
            "ent-tuf",
            "--enclave-id",
            "enclave-tuf-cli",
        ],
    );

    let src_cap = root.join("src_payload");
    fs::create_dir_all(src_cap.join("bin")).unwrap();
    let marker = root.join("deployed.marker");
    fs::write(
        src_cap.join("bin/run.sh"),
        format!(
            "#!/bin/sh\necho ok > \"{}\"\necho launched\n",
            marker.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            src_cap.join("bin/run.sh"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    let sbom_file = root.join("sbom.json");
    fs::write(
        &sbom_file,
        serde_json::to_vec_pretty(&serde_json::json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "serialNumber": "urn:uuid:22222222-3333-4444-5555-666666666666",
            "metadata": {
                "timestamp": "2026-12-14T00:00:00Z",
                "component": { "type": "application", "name": "cli-tuf", "version": "1.0.0" },
                "tools": { "components": [{ "type": "application", "name": "cargo-cyclonedx", "version": "0.5.7" }] },
                "properties": [{ "name": "oort:sbom_completeness", "value": "vendor_attested" }]
            },
            "components": [{ "type": "library", "bom-ref": "pkg:cargo/cli-tuf@1.0.0", "name": "cli-tuf", "version": "1.0.0", "purl": "pkg:cargo/cli-tuf@1.0.0" }]
        }))
        .unwrap(),
    )
    .unwrap();
    let packed_cap = root.join("cap_v1");
    run_ok(
        &pkg,
        &[
            "pack",
            "--source",
            src_cap.to_str().unwrap(),
            "--out",
            packed_cap.to_str().unwrap(),
            "--app-id",
            "tuf-cli-app",
            "--vendor-id",
            "acme-ai",
            "--version",
            "1.0.0",
            "--sequence",
            "1",
            "--entrypoint",
            "bin/run.sh",
            "--key",
            v_rel_key.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--v2",
            "--seal",
            "--recipient-key-id",
            "e-rcpt-tuf",
            "--sbom",
            sbom_file.to_str().unwrap(),
            "--sbom-completeness",
            "vendor-attested",
            "--provenance-key",
            v_prov_key.to_str().unwrap(),
        ],
    );

    // Generate TUF role keys (two Root keys for rotation, two Targets keys for 2-of-2 threshold).
    let tuf_keys_dir = root.join("tuf-keys");
    let make_tuf_key = |name: &str, role: &str| -> (PathBuf, PathBuf) {
        let priv_p = tuf_keys_dir.join(format!("{name}.priv.json"));
        let pub_p = tuf_keys_dir.join(format!("{name}.pub.json"));
        let out = run_ok(
            &pkg,
            &[
                "repository",
                "keygen",
                "--entity-id",
                "acme-ai",
                "--role",
                role,
                "--out",
                priv_p.to_str().unwrap(),
                "--public-out",
                pub_p.to_str().unwrap(),
            ],
        );
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout_str.contains("private_key_pkcs8_b64"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&priv_p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        (priv_p, pub_p)
    };
    let (r1_priv, r1_pub) = make_tuf_key("root1", "root");
    let (r2_priv, r2_pub) = make_tuf_key("root2", "root");
    let (t1_priv, t1_pub) = make_tuf_key("tgt1", "targets");
    let (t2_priv, t2_pub) = make_tuf_key("tgt2", "targets");
    let (s_priv, s_pub) = make_tuf_key("snap", "snapshot");
    let (ts_priv, ts_pub) = make_tuf_key("ts", "timestamp");

    // Initialize & populate vendor TUF repository.
    let vendor_repo = root.join("vendor-repo");
    run_ok(
        &pkg,
        &[
            "repository",
            "init",
            vendor_repo.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
            "--vendor-id",
            "acme-ai",
            "--expires",
            "2035-01-01T00:00:00Z",
            "--root-key",
            r1_pub.to_str().unwrap(),
            "--targets-key",
            t1_pub.to_str().unwrap(),
            "--targets-key",
            t2_pub.to_str().unwrap(),
            "--targets-threshold",
            "2",
            "--snapshot-key",
            s_pub.to_str().unwrap(),
            "--timestamp-key",
            ts_pub.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "targets",
            "add",
            vendor_repo.to_str().unwrap(),
            "--capsule-dir",
            packed_cap.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--target-path",
            "releases/app-v1.oortcap",
        ],
    );
    let doc_file = root.join("README-release.txt");
    fs::write(&doc_file, b"release-notes-tuf-cli").unwrap();
    run_ok(
        &pkg,
        &[
            "repository",
            "targets",
            "add",
            vendor_repo.to_str().unwrap(),
            "--file",
            doc_file.to_str().unwrap(),
            "--target-path",
            "docs/notes.txt",
        ],
    );

    // Detached 2-of-2 Targets ceremony via CLI.
    let ceremony = root.join("ceremony");
    fs::create_dir_all(&ceremony).unwrap();
    let tgt_prep = ceremony.join("targets.prep.json");
    let tgt_req = ceremony.join("targets.req.json");
    let tgt_f1 = ceremony.join("targets.f1.json");
    let tgt_f2 = ceremony.join("targets.f2.json");
    let tgt_signed = ceremony.join("targets.signed.json");

    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "prepare",
            vendor_repo.to_str().unwrap(),
            "--role",
            "targets",
            "--out",
            tgt_prep.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "sign-request",
            "--role-file",
            tgt_prep.to_str().unwrap(),
            "--repo-dir",
            vendor_repo.to_str().unwrap(),
            "--out",
            tgt_req.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "sign",
            "--request",
            tgt_req.to_str().unwrap(),
            "--key",
            t1_priv.to_str().unwrap(),
            "--require-role-match",
            "--out",
            tgt_f1.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "sign",
            "--request",
            tgt_req.to_str().unwrap(),
            "--key",
            t2_priv.to_str().unwrap(),
            "--require-role-match",
            "--out",
            tgt_f2.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "collect-signatures",
            "--role-file",
            tgt_prep.to_str().unwrap(),
            "--repo-dir",
            vendor_repo.to_str().unwrap(),
            "--sig-fragment",
            tgt_f1.to_str().unwrap(),
            "--sig-fragment",
            tgt_f2.to_str().unwrap(),
            "--out",
            tgt_signed.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "verify",
            "--file",
            tgt_signed.to_str().unwrap(),
            "--repo-dir",
            vendor_repo.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "publish",
            vendor_repo.to_str().unwrap(),
            "--root-key",
            r1_priv.to_str().unwrap(),
            "--targets-signed",
            tgt_signed.to_str().unwrap(),
            "--snapshot-key",
            s_priv.to_str().unwrap(),
            "--timestamp-key",
            ts_priv.to_str().unwrap(),
        ],
    );

    // Negative outcomes on `oort-pkg repository verify`: indeterminate vs expired vs valid!
    let indet_out = Command::new(&pkg)
        .args(["repository", "verify", vendor_repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(indet_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&indet_out.stderr).contains("\"outcome\":\"indeterminate\""));

    let exp_out = Command::new(&pkg)
        .args([
            "repository",
            "verify",
            vendor_repo.to_str().unwrap(),
            "--trusted-epoch-s",
            "2200000000",
        ])
        .output()
        .unwrap();
    assert_eq!(exp_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&exp_out.stderr).contains("\"outcome\":\"expired\""));

    let ver_ok = run_ok(
        &pkg,
        &[
            "repository",
            "verify",
            vendor_repo.to_str().unwrap(),
            "--trusted-epoch-s",
            "1800000000",
        ],
    );
    let ver_json: serde_json::Value = serde_json::from_slice(&ver_ok.stdout).unwrap();
    assert_eq!(ver_json["outcome"], "verified");

    // Save out-of-band bootstrap 1.root.json & perform Root rotation v1 -> v2 via ceremony!
    let bootstrap_root_copy = root.join("oob-1.root.json");
    let root1_path = vendor_repo.join("metadata/1.root.json");
    fs::copy(&root1_path, &bootstrap_root_copy).unwrap();

    let r2_prep = ceremony.join("root2.prep.json");
    let r2_req = ceremony.join("root2.req.json");
    let r2_f_old = ceremony.join("root2.f_old.json");
    let r2_f_new = ceremony.join("root2.f_new.json");
    let r2_signed = ceremony.join("root2.signed.json");

    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "prepare",
            vendor_repo.to_str().unwrap(),
            "--role",
            "root",
            "--bump-version",
            "--root-key",
            r2_pub.to_str().unwrap(),
            "--out",
            r2_prep.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "sign-request",
            "--role-file",
            r2_prep.to_str().unwrap(),
            "--prior-root",
            bootstrap_root_copy.to_str().unwrap(),
            "--out",
            r2_req.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "sign",
            "--request",
            r2_req.to_str().unwrap(),
            "--key",
            r1_priv.to_str().unwrap(),
            "--out",
            r2_f_old.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "sign",
            "--request",
            r2_req.to_str().unwrap(),
            "--key",
            r2_priv.to_str().unwrap(),
            "--out",
            r2_f_new.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "metadata",
            "collect-signatures",
            "--role-file",
            r2_prep.to_str().unwrap(),
            "--prior-root",
            bootstrap_root_copy.to_str().unwrap(),
            "--sig-fragment",
            r2_f_old.to_str().unwrap(),
            "--sig-fragment",
            r2_f_new.to_str().unwrap(),
            "--out",
            r2_signed.to_str().unwrap(),
        ],
    );
    run_ok(
        &pkg,
        &[
            "repository",
            "publish",
            vendor_repo.to_str().unwrap(),
            "--bump-versions",
            "--root-signed",
            r2_signed.to_str().unwrap(),
            "--targets-key",
            t1_priv.to_str().unwrap(),
            "--targets-key",
            t2_priv.to_str().unwrap(),
            "--snapshot-key",
            s_priv.to_str().unwrap(),
            "--timestamp-key",
            ts_priv.to_str().unwrap(),
        ],
    );

    // Enterprise `oort-cp repository` workflow: inspect, trust, verify, update, list-targets, export-target, import, approve, deploy!
    let unv_insp = run_ok(
        &cp,
        &["repository", "inspect", vendor_repo.to_str().unwrap()],
    );
    let unv_json: serde_json::Value = serde_json::from_slice(&unv_insp.stdout).unwrap();
    assert_eq!(unv_json["outcome"], "indeterminate");

    let trust_out = run_ok(
        &cp,
        &[
            "repository",
            "trust",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
            "--root",
            bootstrap_root_copy.to_str().unwrap(),
        ],
    );
    let trust_json: serde_json::Value = serde_json::from_slice(&trust_out.stdout).unwrap();
    assert_eq!(trust_json["root_version"], 1);

    let dry_ver = run_ok(
        &cp,
        &[
            "repository",
            "verify",
            "--source-repo",
            vendor_repo.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
            "--trusted-epoch-s",
            "1800000000",
        ],
    );
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_ver.stdout).unwrap();
    assert_eq!(dry_json["root_version"], 2);

    let upd_out = run_ok(
        &cp,
        &[
            "repository",
            "update",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
            "--source-repo",
            vendor_repo.to_str().unwrap(),
            "--trusted-epoch-s",
            "1800000000",
        ],
    );
    let upd_json: serde_json::Value = serde_json::from_slice(&upd_out.stdout).unwrap();
    assert_eq!(upd_json["outcome"], "verified");
    assert_eq!(upd_json["state"]["root_version"], 2);
    assert_eq!(upd_json["state"]["targets_version"], 2);

    let list_missing_time = Command::new(&cp)
        .args([
            "repository",
            "list-targets",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
        ])
        .output()
        .unwrap();
    assert_eq!(list_missing_time.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&list_missing_time.stderr)
        .contains("\"outcome\":\"indeterminate\""));

    let list_ok = run_ok(
        &cp,
        &[
            "repository",
            "list-targets",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
            "--trusted-epoch-s",
            "1800000000",
        ],
    );
    let list_json: serde_json::Value = serde_json::from_slice(&list_ok.stdout).unwrap();
    assert_eq!(list_json["target_count"], 2);

    let exported_notes = root.join("notes-out.txt");
    run_ok(
        &cp,
        &[
            "repository",
            "export-target",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
            "--source-repo",
            vendor_repo.to_str().unwrap(),
            "--target",
            "docs/notes.txt",
            "--out",
            exported_notes.to_str().unwrap(),
            "--trusted-epoch-s",
            "1800000000",
        ],
    );
    assert_eq!(fs::read(&exported_notes).unwrap(), b"release-notes-tuf-cli");
    assert!(!Command::new(&cp)
        .args([
            "repository",
            "export-target",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
            "--source-repo",
            vendor_repo.to_str().unwrap(),
            "--target",
            "docs/notes.txt",
            "--out",
            exported_notes.to_str().unwrap(),
            "--trusted-epoch-s",
            "1800000000",
        ])
        .output()
        .unwrap()
        .status
        .success());

    // Install a strict Phase 2-D Rego policy requiring verified vendor signature & SLSA provenance.
    let rego_file = root.join("tuf-strict.rego");
    fs::write(
        &rego_file,
        "package oort.policy.v1\nimport rego.v1\ndefault decision := \"deny\"\ndecision := \"permit\" if {\n    input.verification.vendor_authenticity_verified\n    input.provenance.verified\n}\n",
    )
    .unwrap();
    let pol_bundle = root.join("tuf-strict.dsse.json");
    run_ok(
        &cp,
        &[
            "policy",
            "pack",
            "--policy",
            rego_file.to_str().unwrap(),
            "--bundle-id",
            "tuf-gate",
            "--policy-version",
            "1.0.0",
            "--sequence",
            "1",
            "--enterprise-id",
            "ent-tuf",
            "--package",
            "oort.policy.v1",
            "--required-input",
            "verification",
            "--required-input",
            "provenance",
            "--key",
            e_pol_key.to_str().unwrap(),
            "--out",
            pol_bundle.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "policy",
            "install",
            pol_bundle.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--enclave-id",
            "enclave-tuf-cli",
            "--mode",
            "strict-required",
        ],
    );

    // Import sealed capsule via TUF -> NSEP + assurance evidence generation!
    let imp_out = run_ok(
        &cp,
        &[
            "repository",
            "import",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
            "--source-repo",
            vendor_repo.to_str().unwrap(),
            "--target",
            "releases/app-v1.oortcap",
            "--require-sealed",
            "--require-sbom",
            "--require-vendor-attested-sbom",
            "--require-provenance",
            "--trusted-epoch-s",
            "1800000000",
            "--assurance-key",
            e_ass_key.to_str().unwrap(),
        ],
    );
    let imp_json: serde_json::Value = serde_json::from_slice(&imp_out.stdout).unwrap();
    let cap_digest = imp_json["nsep_import"]["capsule_digest"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!marker.exists(), "import must not run workload");

    // Deploy must still require EnterpriseApproval before launching!
    assert!(!Command::new(&cp)
        .args([
            "deploy",
            &cap_digest,
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--recipient-key",
            e_rcpt_key.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());

    let imported_cap_dir = PathBuf::from(
        imp_json["nsep_import"]["enclave_capsule_dir"]
            .as_str()
            .unwrap(),
    );
    run_ok(
        &cp,
        &[
            "approve",
            imported_cap_dir.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--key",
            e_app_key.to_str().unwrap(),
            "--enclave-dir",
            enclave.to_str().unwrap(),
        ],
    );
    run_ok(
        &cp,
        &[
            "deploy",
            &cap_digest,
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--trust-store",
            trust_store.to_str().unwrap(),
            "--recipient-key",
            e_rcpt_key.to_str().unwrap(),
            "--trusted-epoch-s",
            "1800000000",
        ],
    );
    assert!(marker.exists());

    let show_st = run_ok(
        &cp,
        &[
            "repository",
            "show-state",
            "--enclave-dir",
            enclave.to_str().unwrap(),
            "--repo-id",
            "acme-cli-repo",
        ],
    );
    let st_json: serde_json::Value = serde_json::from_slice(&show_st.stdout).unwrap();
    assert_eq!(st_json["state"]["root_version"], 2);
}
