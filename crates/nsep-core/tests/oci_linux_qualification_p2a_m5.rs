//! Phase 2-A (`P2A-M5`) OCI Bundle Security & Real Linux Kernel Enforcement Qualification Suite.
//!
//! Structure:
//! - Tier 2 public API & contract validation invariants run during ordinary `cargo test`.
//! - Tier 3 behavioral kernel enforcement tests (`T-OCI-01`..`T-OCI-16`) require a genuine
//!   rootless Linux host with cgroup v2 (`cpu`/`memory`/`pids` delegated), user namespaces,
//!   seccomp, and pinned `crun` (`OORT_OCI_QUAL_CRUN_BIN`, `OORT_OCI_QUAL_CRUN_SHA256`) and
//!   optionally `runc` (`OORT_OCI_QUAL_RUNC_BIN`, `OORT_OCI_QUAL_RUNC_SHA256`).
//!   Run Tier 3 explicitly via:
//!   `cargo test -p nsep-core --test oci_linux_qualification_p2a_m5 -- --ignored --nocapture`
//!   Notice Tier 3 tests NEVER silently pass when host prerequisites are missing; they fail closed.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

use nsep_core::capsule::{approve_capsule, pack_capsule, verify_capsule, PackRequest};
use nsep_core::control_plane::{
    active_release_floor, deploy_for_local_enclave, import_capsule,
    recover_local_enclave_runtime_and_orphans, release_scope_id, update_for_local_enclave,
};
use nsep_core::manifest::{
    ExecutionRequirements, OciExecutionProfile, SeccompProfile, SimulationPolicy,
    EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3,
};
use nsep_core::metering::UsageLedger;
use nsep_core::oci_runtime::bundle::{
    ApprovedReadOnlyMount, OciCapabilities, OciConfig, OciCpuResources, OciIdMapping,
    OciLinuxResources, OciLinuxSpec, OciMemoryResources, OciMount, OciNamespace, OciPidsResources,
    OciProcess, OciProcessUser, OciRlimit, OciRoot, OciSeccompConfig, OciSeccompSyscall,
    OciValidationContext, ANN_APPLICATION_ID, ANN_CAPSULE_DIGEST, ANN_ENCLAVE_GENERATION,
    ANN_EXECUTION_ID, ANN_RUNTIME_ID, ANN_SCOPE_ID, ANN_VENDOR_ID, OCI_SPEC_VERSION,
};
use nsep_core::oci_runtime::driver::OciCgroupManager;
use nsep_core::oci_runtime::{
    load_pending_execution_tx, ExecutionTxPhase, HostCapabilityProbe, OciRuntimeAdapter,
    OciRuntimeAdapterConfig, OciRuntimeKind, OrphanRecoveryDisposition, PendingExecutionTx,
    ProbeConfig, RuntimeBinaryConfig, DEFAULT_V2_OCI_MAX_MEMORY_MIB,
    PENDING_EXECUTION_FORMAT_VERSION,
};
use nsep_core::providers::{
    EnclaveIdentityProvider, FileAntiRollbackStore, LocalSoftwareEnclaveIdentityProvider,
    LocalSoftwareKeyProvider, SimulatedWorkloadRuntime, WorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Tier 2 Host-Agnostic Public Contract Invariants (Always Executed)
// ---------------------------------------------------------------------------

#[test]
fn t_oci_public_contract_v3_fail_closed_host_adapter_and_strict_spec_guards() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    let vendor = LocalSoftwareKeyProvider::generate(
        "v-p2am5",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-m5",
    )
    .unwrap();
    let ent = LocalSoftwareKeyProvider::generate(
        "e-p2am5",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "ent-m5",
    )
    .unwrap();
    let mut store = TrustStore::new();
    store.add_key(vendor.trusted_record()).unwrap();
    store.add_key(ent.trusted_record()).unwrap();

    let enclave_dir = root.join("enclave");
    let id =
        LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-m5", "enc-m5").unwrap();
    let pub_id = id.instance_identity().unwrap();
    let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();

    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("bin"), b"ELF-placeholder").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(src.join("bin"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    let cap = root.join("cap");
    let profile = OciExecutionProfile::baseline_default();
    let reqs = ExecutionRequirements {
        schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3.to_string(),
        entrypoint: Some("bin".to_string()),
        simulation_policy: SimulationPolicy::ProhibitSimulated,
        requires_attestation: false,
        min_memory_mb: 64,
        network_isolated: true,
        oci_profile: Some(profile.clone()),
    };
    let sum = pack_capsule(
        &PackRequest {
            source_dir: src,
            output_dir: cap.clone(),
            application_id: "m5-app".to_string(),
            vendor_id: "vendor-m5".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: reqs,
        },
        &vendor,
    )
    .unwrap();
    approve_capsule(&cap, &store, &ent, &pub_id, "m5").unwrap();
    let imp = import_capsule(&cap, &enclave_dir, &store, &arb).unwrap();
    let verified = verify_capsule(&imp.enclave_capsule_dir, &store, false).unwrap();
    assert_eq!(verified.capsule_digest, sum.capsule_digest);

    // 1. SimulatedWorkloadRuntime MUST reject v3 OCI capsule.
    assert!(deploy_for_local_enclave(
        &sum.capsule_digest,
        &enclave_dir,
        &store,
        Some("enc-m5"),
        &SimulatedWorkloadRuntime,
    )
    .is_err());

    // 2. OciRuntimeAdapter requires explicit pinned binary SHA-256 and never runs unpinned binaries.
    let fake_bin = root.join("bin_unpinned");
    fs::write(&fake_bin, b"dummy").unwrap();
    let unpinned_cfg = OciRuntimeAdapterConfig::new(
        enclave_dir.clone(),
        RuntimeBinaryConfig {
            path: fake_bin.clone(),
            expected_sha256: None,
            expected_kind: Some(OciRuntimeKind::Crun),
            version_timeout_ms: 2_000,
        },
    );
    assert!(OciRuntimeAdapter::new(unpinned_cfg).is_err());

    // 3. Direct HostCapabilityProbe must never report full kernel/binary verification without real host prereqs + pin.
    let probe = HostCapabilityProbe::probe(&ProbeConfig::default()).unwrap();
    assert!(probe.execution_qualification_pending);
    if !probe.host_prerequisites_satisfied() {
        let pinned_cfg = OciRuntimeAdapterConfig::new(
            enclave_dir,
            RuntimeBinaryConfig {
                path: fake_bin,
                expected_sha256: Some("0".repeat(64)),
                expected_kind: Some(OciRuntimeKind::Crun),
                version_timeout_ms: 2_000,
            },
        );
        let adapter = OciRuntimeAdapter::new(pinned_cfg).unwrap();
        assert!(adapter.ensure_admission_ready().is_err());
        assert!(!adapter.is_simulated());
    }

    // 4. ApprovedReadOnlyMount validation rejects relative destinations, `/proc`/`/tmp`, and symlinks.
    assert!(ApprovedReadOnlyMount {
        host_source: PathBuf::from("relative/path"),
        container_destination: "/opt/data".to_string(),
    }
    .validate()
    .is_err());
    assert!(ApprovedReadOnlyMount {
        host_source: root.to_path_buf(),
        container_destination: "/tmp/escape".to_string(),
    }
    .validate()
    .is_err());

    // 5. Public `OciConfig::validate_strict` enforces read-only rootfs, zero caps, memory==swap,
    //    default-deny netns, empty seccomp blocklist, and bound NSEP annotations.
    let mem_bytes = profile.max_memory_bytes().unwrap() as i64;
    let mut annotations = BTreeMap::new();
    annotations.insert(ANN_CAPSULE_DIGEST.to_string(), sum.capsule_digest.clone());
    annotations.insert(ANN_VENDOR_ID.to_string(), "vendor-m5".to_string());
    annotations.insert(ANN_APPLICATION_ID.to_string(), "m5-app".to_string());
    annotations.insert(ANN_SCOPE_ID.to_string(), "rel-m5".to_string());
    annotations.insert(ANN_EXECUTION_ID.to_string(), "exec-1".to_string());
    annotations.insert(ANN_ENCLAVE_GENERATION.to_string(), "1".to_string());
    annotations.insert(ANN_RUNTIME_ID.to_string(), "oort-oci-crun-v1".to_string());

    let valid_cfg = OciConfig {
        oci_version: OCI_SPEC_VERSION.to_string(),
        process: OciProcess {
            terminal: false,
            user: OciProcessUser {
                uid: 0,
                gid: 0,
                additional_gids: Vec::new(),
            },
            args: vec!["/bin".to_string()],
            env: vec!["PATH=/usr/bin:/bin".to_string()],
            cwd: "/".to_string(),
            no_new_privileges: true,
            capabilities: OciCapabilities::default(),
            rlimits: vec![OciRlimit {
                rlimit_type: "RLIMIT_NOFILE".to_string(),
                hard: 1024,
                soft: 1024,
            }],
        },
        root: OciRoot {
            path: "rootfs".to_string(),
            readonly: true,
        },
        hostname: "oort-sandbox".to_string(),
        mounts: vec![
            OciMount {
                destination: "/proc".to_string(),
                mount_type: "proc".to_string(),
                source: "proc".to_string(),
                options: vec!["nosuid".into(), "nodev".into(), "noexec".into()],
            },
            OciMount {
                destination: "/tmp".to_string(),
                mount_type: "tmpfs".to_string(),
                source: "tmpfs".to_string(),
                options: vec![
                    "nosuid".into(),
                    "nodev".into(),
                    "noexec".into(),
                    format!("size={}m", profile.writable_tmpfs_mb),
                ],
            },
        ],
        linux: OciLinuxSpec {
            namespaces: vec![
                OciNamespace {
                    ns_type: "pid".to_string(),
                },
                OciNamespace {
                    ns_type: "ipc".to_string(),
                },
                OciNamespace {
                    ns_type: "uts".to_string(),
                },
                OciNamespace {
                    ns_type: "mount".to_string(),
                },
                OciNamespace {
                    ns_type: "user".to_string(),
                },
                OciNamespace {
                    ns_type: "cgroup".to_string(),
                },
                OciNamespace {
                    ns_type: "network".to_string(),
                },
            ],
            uid_mappings: vec![OciIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 1,
            }],
            gid_mappings: vec![OciIdMapping {
                container_id: 0,
                host_id: 1000,
                size: 1,
            }],
            resources: OciLinuxResources {
                memory: OciMemoryResources {
                    limit: mem_bytes,
                    swap: mem_bytes,
                },
                cpu: OciCpuResources {
                    quota: profile.cpu_quota_us as i64,
                    period: profile.cpu_period_us,
                },
                pids: OciPidsResources {
                    limit: profile.max_pids as i64,
                },
            },
            seccomp: OciSeccompConfig {
                default_action: "SCMP_ACT_ERRNO".to_string(),
                default_errno_ret: 1,
                architectures: vec!["SCMP_ARCH_X86_64".to_string()],
                syscalls: vec![OciSeccompSyscall {
                    names: vec!["read".into(), "write".into(), "exit_group".into()],
                    action: "SCMP_ACT_ALLOW".to_string(),
                }],
            },
            masked_paths: Vec::new(),
            readonly_paths: Vec::new(),
        },
        annotations,
    };

    let ctx = OciValidationContext {
        expected_capsule_digest: &sum.capsule_digest,
        expected_scope_id: "rel-m5",
        expected_execution_id: "exec-1",
        expected_enclave_generation: 1,
        expected_runtime_id: "oort-oci-crun-v1",
        expected_profile: &profile,
        approved_ro_mounts: &[],
    };
    valid_cfg.validate_strict(&ctx).unwrap();

    let mut bad_swap = valid_cfg.clone();
    bad_swap.linux.resources.memory.swap += 1;
    assert!(bad_swap.validate_strict(&ctx).is_err());

    let mut bad_cap = valid_cfg.clone();
    bad_cap
        .process
        .capabilities
        .effective
        .push("CAP_SYS_ADMIN".to_string());
    assert!(bad_cap.validate_strict(&ctx).is_err());

    let mut bad_net = valid_cfg.clone();
    bad_net.linux.namespaces.retain(|n| n.ns_type != "network");
    assert!(bad_net.validate_strict(&ctx).is_err());

    let mut bad_ptrace = valid_cfg;
    bad_ptrace.linux.seccomp.syscalls[0]
        .names
        .push("ptrace".to_string());
    assert!(bad_ptrace.validate_strict(&ctx).is_err());

    assert_eq!(DEFAULT_V2_OCI_MAX_MEMORY_MIB, 512);
    let _ = SeccompProfile::StrictAllowlist;
}

fn parse_optional_runc_env_pair(
    bin: Option<String>,
    sha: Option<String>,
) -> Result<Option<(String, String)>, String> {
    let bin = bin.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let sha = sha.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    match (bin, sha) {
        (None, None) => Ok(None),
        (Some(b), Some(s)) => Ok(Some((b, s))),
        (Some(_), None) => Err(
            "OORT_OCI_QUAL_RUNC_BIN set without non-empty OORT_OCI_QUAL_RUNC_SHA256".to_string(),
        ),
        (None, Some(_)) => Err(
            "OORT_OCI_QUAL_RUNC_SHA256 set without non-empty OORT_OCI_QUAL_RUNC_BIN".to_string(),
        ),
    }
}

#[cfg(unix)]
#[test]
fn t_oci_qualification_workflow_and_input_validation_hardening() {
    let r = parse_optional_runc_env_pair(Some(String::new()), Some(String::new())).unwrap();
    assert!(r.is_none());
    assert!(parse_optional_runc_env_pair(Some("/usr/bin/runc".into()), None).is_err());
    assert!(parse_optional_runc_env_pair(None, Some("a".repeat(64))).is_err());
    assert!(
        parse_optional_runc_env_pair(Some("/usr/bin/runc".into()), Some("a".repeat(64)))
            .unwrap()
            .is_some()
    );

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let qual_wf_path = repo_root.join(".github/workflows/oci-linux-qualification.yml");
    let sec_ci_path = repo_root.join(".github/workflows/security-ci.yml");

    let qual_wf = fs::read_to_string(&qual_wf_path).unwrap();
    let sec_ci = fs::read_to_string(&sec_ci_path).unwrap();

    // Ensure security-ci.yml keeps static-only banner and zero inputs interpolation.
    assert!(sec_ci.contains("STATIC CI PASSED — OCI TIER 3 QUALIFICATION NOT YET ESTABLISHED"));
    assert!(!sec_ci.contains("${{ inputs."));

    // Strict structural security properties for oci-linux-qualification.yml:
    assert!(qual_wf.contains("workflow_dispatch:"));
    assert!(!qual_wf.contains("\n  push:"));
    assert!(!qual_wf.contains("\n  pull_request:"));
    assert!(!qual_wf.contains("\n  pull_request_target:"));
    assert!(!qual_wf.contains("\n  schedule:"));
    assert!(qual_wf.contains("if: github.ref == 'refs/heads/main'"));
    assert!(qual_wf.contains("runs-on: [self-hosted, linux, x64, oort-oci-rootless]"));
    assert!(qual_wf.contains("contents: read"));
    assert!(qual_wf.contains("persist-credentials: false"));
    assert!(!qual_wf.contains("${{ secrets."));
    assert!(!qual_wf.contains("secrets.GITHUB_TOKEN"));
    assert!(
        !qual_wf.contains('\t'),
        "YAML workflow must not contain tab characters"
    );
    assert!(qual_wf.contains("NOT CONFIGURED (OPTIONAL — runc compatibility remains UNQUALIFIED)"));

    // Verify EVERY `${{ inputs.* }}` expression appears ONLY as an `env:` key mapping value,
    // and ZERO `${{ inputs.* }}` appear inside any `run:` block or non-env expression.
    let mut in_run_block = false;
    let mut run_indent = 0usize;
    let mut first_run_script = String::new();
    let mut capturing_first_run = false;
    for (idx, line) in qual_wf.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if in_run_block {
            if !trimmed.is_empty() && indent <= run_indent {
                in_run_block = false;
                capturing_first_run = false;
            } else {
                assert!(
                    !line.contains("${{ inputs."),
                    "line {line_no}: unsafe direct `${{{{ inputs.* }}}}` interpolation inside `run:` block: {line}"
                );
                if capturing_first_run {
                    let strip_len = (run_indent + 2).min(line.len());
                    let sliced = if line.len() >= strip_len
                        && line.as_bytes()[..strip_len].iter().all(|&b| b == b' ')
                    {
                        &line[strip_len..]
                    } else {
                        trimmed
                    };
                    first_run_script.push_str(sliced);
                    first_run_script.push('\n');
                }
                continue;
            }
        } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
            assert_eq!(
                indent % 2,
                0,
                "line {line_no}: YAML indentation outside block scalar must be 2-space aligned: {line}"
            );
            if line.contains("${{ inputs.") {
                assert!(
                    trimmed.starts_with("CRUN_PATH: ${{ inputs.crun_path }}")
                        || trimmed.starts_with("CRUN_SHA256: ${{ inputs.crun_sha256 }}")
                        || trimmed.starts_with("RUNC_PATH: ${{ inputs.runc_path }}")
                        || trimmed.starts_with("RUNC_SHA256: ${{ inputs.runc_sha256 }}")
                        || trimmed.starts_with("CGROUP_MANAGER: ${{ inputs.cgroup_manager }}"),
                    "line {line_no}: `${{{{ inputs.* }}}}` permitted ONLY in explicit step env bindings: {line}"
                );
            }
        }
        if trimmed == "run: |" {
            in_run_block = true;
            run_indent = indent;
            if first_run_script.is_empty() {
                capturing_first_run = true;
            }
        } else if trimmed.starts_with("run:") {
            assert!(
                !line.contains("${{ inputs."),
                "line {line_no}: unsafe single-line `run:` interpolation: {line}"
            );
        }
    }
    assert!(
        first_run_script.contains("validate_runtime_path")
            && first_run_script.contains("CRUN_PATH")
            && first_run_script.contains("RUNC_SHA256")
            && first_run_script.contains("CGROUP_MANAGER"),
        "failed to extract workflow input validation script"
    );

    let run_validator = |crun_p: &str, crun_s: &str, runc_p: &str, runc_s: &str, mgr: &str| {
        Command::new("bash")
            .arg("-e")
            .arg("-c")
            .arg(&first_run_script)
            .env("CRUN_PATH", crun_p)
            .env("CRUN_SHA256", crun_s)
            .env("RUNC_PATH", runc_p)
            .env("RUNC_SHA256", runc_s)
            .env("CGROUP_MANAGER", mgr)
            .output()
            .expect("bash must run workflow input validator")
    };

    let good_sha = "a".repeat(64);
    let good_runc_sha = "b".repeat(64);

    // Valid mandatory crun only (optional runc empty) with both cgroup choices.
    for mgr in ["systemd", "auto"] {
        let ok = run_validator("/usr/bin/crun", &good_sha, "", "", mgr);
        assert!(
            ok.status.success(),
            "expected valid crun-only inputs to pass for {mgr}: stderr={}",
            String::from_utf8_lossy(&ok.stderr)
        );
    }

    // Valid crun + runc pair.
    let ok_both = run_validator(
        "/usr/bin/crun",
        &good_sha,
        "/usr/bin/runc",
        &good_runc_sha,
        "systemd",
    );
    assert!(ok_both.status.success());

    // Adversarial rejections:
    let bad_cases: &[(&str, &str, &str, &str, &str, &str)] = &[
        ("relative_path", "bin/crun", &good_sha, "", "", "systemd"),
        ("empty_path", "", &good_sha, "", "", "systemd"),
        ("root_slash", "/", &good_sha, "", "", "systemd"),
        (
            "traversal_dotdot",
            "/usr/bin/../sbin/crun",
            &good_sha,
            "",
            "",
            "systemd",
        ),
        (
            "newline_injection",
            "/usr/bin/crun\necho pwned",
            &good_sha,
            "",
            "",
            "systemd",
        ),
        (
            "cr_injection",
            "/usr/bin/crun\r/usr/bin/evil",
            &good_sha,
            "",
            "",
            "systemd",
        ),
        (
            "cmd_subst_metachar",
            "/usr/bin/$(whoami)",
            &good_sha,
            "",
            "",
            "systemd",
        ),
        (
            "space_in_path",
            "/tmp/crun evil",
            &good_sha,
            "",
            "",
            "systemd",
        ),
        (
            "upper_sha",
            "/usr/bin/crun",
            &"A".repeat(64),
            "",
            "",
            "systemd",
        ),
        ("short_sha", "/usr/bin/crun", "deadbeef", "", "", "systemd"),
        (
            "newline_sha",
            "/usr/bin/crun",
            &format!("{good_sha}\nextra"),
            "",
            "",
            "systemd",
        ),
        (
            "runc_path_only",
            "/usr/bin/crun",
            &good_sha,
            "/usr/bin/runc",
            "",
            "systemd",
        ),
        (
            "runc_sha_only",
            "/usr/bin/crun",
            &good_sha,
            "",
            &good_runc_sha,
            "systemd",
        ),
        (
            "runc_bad_path",
            "/usr/bin/crun",
            &good_sha,
            "runc",
            &good_runc_sha,
            "systemd",
        ),
        (
            "bad_cgroup_choice",
            "/usr/bin/crun",
            &good_sha,
            "",
            "",
            "cgroupfs",
        ),
        (
            "bad_cgroup_inject",
            "/usr/bin/crun",
            &good_sha,
            "",
            "",
            "systemd;id",
        ),
        (
            "bad_cgroup_nl",
            "/usr/bin/crun",
            &good_sha,
            "",
            "",
            "systemd\nauto",
        ),
    ];
    for (name, cp, cs, rp, rs, mgr) in bad_cases {
        let res = run_validator(cp, cs, rp, rs, mgr);
        assert!(
            !res.status.success(),
            "adversarial input case `{name}` unexpectedly succeeded!"
        );
    }
}

#[cfg(unix)]
#[test]
fn t_oci_vm_prep_script_subid_allocator_and_guards() {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let script_path = repo_root.join("scripts/prepare-rootless-linux-qual-vm.sh");
    let script = fs::read_to_string(&script_path).unwrap();

    // Parse-only syntax check (never executes provisioning script on host).
    let syntax = Command::new("bash")
        .arg("-n")
        .arg(&script_path)
        .output()
        .expect("bash -n should execute");
    assert!(
        syntax.status.success(),
        "bash -n failed: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    // Static safety requirements inside VM provisioning script (checking non-comment lines too).
    for non_comment in script.lines().filter(|l| !l.trim_start().starts_with('#')) {
        assert!(!non_comment.contains("apparmor_restrict_unprivileged_userns=0"));
        assert!(!non_comment.contains("apparmor_restrict_unprivileged_userns = 0"));
        assert!(!non_comment.contains("sudo crun"));
    }
    assert!(script.contains("manual operator assertion"));
    assert!(script.contains("hosted-compute-agent.service"));
    assert!(script.contains("oort-delegate.conf"));

    // Extract ONLY the pure awk helper function for offline fixture testing against TempDir.
    let begin_marker = "# BEGIN OORT_SUBID_VALIDATOR";
    let end_marker = "# END OORT_SUBID_VALIDATOR";
    let start_idx = script
        .find(begin_marker)
        .expect("missing BEGIN OORT_SUBID_VALIDATOR marker");
    let end_idx = script
        .find(end_marker)
        .expect("missing END OORT_SUBID_VALIDATOR marker");
    let subid_fn = &script[start_idx..end_idx];

    let tmp = TempDir::new().unwrap();
    let subuid_p = tmp.path().join("subuid");
    let subgid_p = tmp.path().join("subgid");

    let run_plan = |user: &str, uid: &str, subuid_txt: &str, subgid_txt: &str| {
        fs::write(&subuid_p, subuid_txt).unwrap();
        fs::write(&subgid_p, subgid_txt).unwrap();
        let cmd = format!("{subid_fn}\nplan_subid_allocation \"$1\" \"$2\" \"$3\" \"$4\"");
        Command::new("bash")
            .arg("-euo")
            .arg("pipefail")
            .arg("-c")
            .arg(cmd)
            .arg("subid-test")
            .arg(user)
            .arg(uid)
            .arg(&subuid_p)
            .arg(&subgid_p)
            .output()
            .expect("bash should execute pure subid planner helper")
    };

    // 1. Empty tables allocate 100000..165535.
    let r1 = run_plan("oort-qual", "1001", "", "");
    assert!(r1.status.success());
    assert_eq!(
        String::from_utf8_lossy(&r1.stdout).trim(),
        "ALLOCATE 100000 165535 100000 165535"
    );

    // 2. Existing ubuntu user gets skipped cleanly without overlap.
    let r2 = run_plan(
        "oort-qual",
        "1001",
        "ubuntu:100000:65536\n",
        "ubuntu:100000:65536\n",
    );
    assert!(r2.status.success());
    assert_eq!(
        String::from_utf8_lossy(&r2.stdout).trim(),
        "ALLOCATE 165536 231071 165536 231071"
    );

    // 3. Unsorted gap cleanly picks 165536..231071.
    let r3 = run_plan(
        "oort-qual",
        "1001",
        "bob:231072:65536\nalice:100000:65536\n",
        "bob:231072:65536\nalice:100000:65536\n",
    );
    assert!(r3.status.success());
    assert_eq!(
        String::from_utf8_lossy(&r3.stdout).trim(),
        "ALLOCATE 165536 231071 165536 231071"
    );

    // 4. Existing clean allocation for oort-qual is preserved.
    let r4 = run_plan(
        "oort-qual",
        "1001",
        "ubuntu:100000:65536\noort-qual:165536:65536\n",
        "ubuntu:100000:65536\noort-qual:165536:65536\n",
    );
    assert!(r4.status.success());
    assert_eq!(
        String::from_utf8_lossy(&r4.stdout).trim(),
        "PRESERVE 165536 231071 165536 231071"
    );

    // 5. Overlapping existing ranges, undersized ranges, asymmetric entries, duplicate entries, numeric UID collision, malformed entries -> ALL REFUSED.
    let bad_subid_cases = [
        (
            "overlapping_target",
            "ubuntu:100000:65536\noort-qual:150000:65536\n",
            "ubuntu:100000:65536\noort-qual:200000:65536\n",
        ),
        (
            "overlapping_existing_others",
            "ubuntu:100000:65536\nbob:120000:65536\n",
            "ubuntu:100000:65536\nbob:200000:65536\n",
        ),
        (
            "undersized",
            "oort-qual:200000:1024\n",
            "oort-qual:200000:65536\n",
        ),
        (
            "asymmetric_subuid_only",
            "oort-qual:200000:65536\n",
            "ubuntu:100000:65536\n",
        ),
        (
            "duplicate_user_lines",
            "oort-qual:200000:65536\noort-qual:300000:65536\n",
            "oort-qual:200000:65536\n",
        ),
        (
            "numeric_uid_collision",
            "1001:100000:65536\n",
            "oort-qual:200000:65536\n",
        ),
        (
            "reserved_low_range",
            "oort-qual:1000:65536\n",
            "oort-qual:1000:65536\n",
        ),
        ("malformed_line", "badline_without_colons\n", ""),
        ("zero_count", "ubuntu:100000:0\n", ""),
        ("overflow_end", "ubuntu:4294967200:1000\n", ""),
    ];
    for (name, u_txt, g_txt) in bad_subid_cases {
        let res = run_plan("oort-qual", "1001", u_txt, g_txt);
        assert!(
            !res.status.success(),
            "unsafe subid case `{name}` unexpectedly succeeded: stdout={}",
            String::from_utf8_lossy(&res.stdout)
        );
    }

    // 6. Verify large u32 ranges above 2^31-1 print cleanly without signed 32-bit overflow.
    let r_u32 = run_plan(
        "oort-qual",
        "1001",
        "ubuntu:100000:2147400000\n",
        "ubuntu:100000:2147400000\n",
    );
    assert!(r_u32.status.success());
    assert_eq!(
        String::from_utf8_lossy(&r_u32.stdout).trim(),
        "ALLOCATE 2147500000 2147565535 2147500000 2147565535"
    );
}

// ---------------------------------------------------------------------------
// Tier 3 Real Linux Kernel Behavioral Qualification (`T-OCI-01`..`T-OCI-16`)
// ---------------------------------------------------------------------------

const STATIC_PROBE_C: &str = r##"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int check_status_kv(const char *key, const char *expected) {
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 0;
    char line[512];
    int found = 0;
    size_t klen = strlen(key);
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, key, klen) == 0) {
            const char *val = line + klen;
            while (*val == ' ' || *val == '\t') val++;
            if (strncmp(val, expected, strlen(expected)) == 0) {
                found = 1;
            }
            break;
        }
    }
    fclose(f);
    return found;
}

static uint64_t clock_ms(clockid_t clk) {
    struct timespec ts;
    if (clock_gettime(clk, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : getenv("OORT_PROBE_MODE");
    if (!mode) mode = "rofs";

    if (strcmp(mode, "rofs") == 0) {
        int fd = open("/ro-probe-write", O_WRONLY | O_CREAT, 0600);
        if (fd >= 0) { close(fd); fprintf(stderr, "rofs write unexpectedly succeeded\n"); return 10; }
        if (errno != EROFS) { perror("expected EROFS"); return 11; }
        printf("EROFS_OK\n");
        return 0;
    }

    if (strcmp(mode, "tmpfs-bounds") == 0) {
        const char *canary_path = argc > 2 ? argv[2] : "/tmp/oort-host-canary-absent";
        if (access(canary_path, F_OK) == 0) {
            fprintf(stderr, "host canary `%s` leaked into container\n", canary_path);
            return 19;
        }
        if (access("/etc/passwd", F_OK) == 0) {
            fprintf(stderr, "host /etc/passwd unexpectedly visible\n");
            return 24;
        }

        int fd = open("/tmp/ok.dat", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0) { perror("open /tmp/ok.dat"); return 20; }
        if (write(fd, "ok", 2) != 2) { close(fd); return 21; }
        close(fd);

        // Verify /tmp enforces noexec (`noexec` mount flag).
        int ex = open("/tmp/try_exec", O_WRONLY | O_CREAT | O_TRUNC, 0700);
        if (ex >= 0) {
            const char *sh = "#!/bin/sh\n";
            (void)write(ex, sh, strlen(sh));
            close(ex);
            char *eargv[] = { "/tmp/try_exec", NULL };
            execve("/tmp/try_exec", eargv, NULL);
            if (errno != EACCES && errno != ENOENT) {
                perror("unexpected exec error on noexec /tmp");
                return 26;
            }
            unlink("/tmp/try_exec");
        }

        int big = open("/tmp/big.dat", O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (big < 0) { perror("open /tmp/big.dat"); return 22; }
        char buf[65536];
        memset(buf, 'Z', sizeof(buf));
        int hit_enospc = 0;
        for (int i = 0; i < 200; i++) {
            ssize_t w = write(big, buf, sizeof(buf));
            if (w < 0 && errno == ENOSPC) { hit_enospc = 1; break; }
            if (w <= 0) { hit_enospc = 1; break; }
        }
        close(big);
        unlink("/tmp/big.dat");
        if (!hit_enospc) { fprintf(stderr, "tmpfs exceeded bound without ENOSPC\n"); return 23; }

        if (symlink("/etc/passwd", "/tmp/host_link") == 0) {
            int lfd = open("/tmp/host_link", O_RDONLY);
            if (lfd >= 0) { close(lfd); return 25; }
        }
        printf("HOST_ISO_AND_TMPFS_OK\n");
        return 0;
    }

    if (strcmp(mode, "identity-caps") == 0) {
        if (!check_status_kv("NoNewPrivs:", "1")) { fprintf(stderr, "NoNewPrivs != 1\n"); return 30; }
        if (!check_status_kv("CapEff:", "0000000000000000")) { fprintf(stderr, "CapEff != 0\n"); return 31; }
        if (!check_status_kv("Seccomp:", "2")) { fprintf(stderr, "Seccomp != 2\n"); return 32; }
        printf("CAPS_OK\n");
        return 0;
    }

    if (strcmp(mode, "net-iso") == 0) {
        int loopback_port = argc > 2 ? atoi(argv[2]) : 80;
        FILE *nd = fopen("/proc/self/net/dev", "r");
        if (!nd) { perror("net/dev"); return 40; }
        char line[512];
        int bad_iface = 0;
        while (fgets(line, sizeof(line), nd)) {
            char *colon = strchr(line, ':');
            if (!colon) continue;
            *colon = '\0';
            char *p = line;
            while (*p == ' ') p++;
            if (strcmp(p, "lo") != 0) { bad_iface = 1; fprintf(stderr, "unexpected iface: %s\n", p); }
        }
        fclose(nd);
        if (bad_iface) return 41;

        // Test outbound external connect.
        int s1 = socket(AF_INET, SOCK_STREAM, 0);
        if (s1 >= 0) {
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons(80);
            inet_pton(AF_INET, "1.1.1.1", &addr.sin_addr);
            if (connect(s1, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                close(s1);
                fprintf(stderr, "outbound external connect unexpectedly succeeded\n");
                return 42;
            }
            close(s1);
        }

        // Test host-loopback canary listener connect (must be isolated in private netns).
        int s2 = socket(AF_INET, SOCK_STREAM, 0);
        if (s2 >= 0) {
            struct sockaddr_in laddr;
            memset(&laddr, 0, sizeof(laddr));
            laddr.sin_family = AF_INET;
            laddr.sin_port = htons((uint16_t)loopback_port);
            inet_pton(AF_INET, "127.0.0.1", &laddr.sin_addr);
            if (connect(s2, (struct sockaddr *)&laddr, sizeof(laddr)) == 0) {
                close(s2);
                fprintf(stderr, "host loopback canary connect unexpectedly succeeded!\n");
                return 43;
            }
            close(s2);
        }
        printf("NET_OK\n");
        return 0;
    }

    if (strcmp(mode, "oom") == 0) {
        size_t chunk = 4 * 1024 * 1024;
        for (int i = 0; i < 128; i++) {
            volatile char *p = (volatile char *)malloc(chunk);
            if (!p) return 50;
            for (size_t off = 0; off < chunk; off += 4096) p[off] = (char)(i & 0xff);
        }
        fprintf(stderr, "allocated 512 MiB without OOM kill\n");
        return 51;
    }

    if (strcmp(mode, "cpu-burn") == 0) {
        uint64_t wall0 = clock_ms(CLOCK_MONOTONIC);
        uint64_t cpu0 = clock_ms(CLOCK_PROCESS_CPUTIME_ID);
        volatile uint64_t acc = 0;
        while ((clock_ms(CLOCK_PROCESS_CPUTIME_ID) - cpu0) < 150ULL) {
            for (uint64_t i = 0; i < 1000000ULL; i++) acc += (i ^ (acc >> 3));
        }
        uint64_t wall_ms = clock_ms(CLOCK_MONOTONIC) - wall0;
        uint64_t cpu_ms = clock_ms(CLOCK_PROCESS_CPUTIME_ID) - cpu0;
        printf("CPU_OK:wall_ms=%llu:cpu_ms=%llu:acc=%llu\n",
               (unsigned long long)wall_ms, (unsigned long long)cpu_ms, (unsigned long long)acc);
        return 0;
    }

    if (strcmp(mode, "fork-bomb") == 0) {
        int alive = 0;
        int saw_eagain = 0;
        pid_t hold[64];
        for (int i = 0; i < 64; i++) {
            pid_t pid = fork();
            if (pid == 0) { pause(); _exit(0); }
            if (pid < 0) { saw_eagain = 1; break; }
            hold[alive++] = pid;
        }
        for (int i = 0; i < alive; i++) kill(hold[i], SIGKILL);
        for (int i = 0; i < alive; i++) waitpid(hold[i], NULL, 0);
        if (!saw_eagain) { fprintf(stderr, "fork loop never hit pids.max limit\n"); return 60; }
        printf("PIDS_OK:alive=%d\n", alive);
        return 0;
    }

    if (strcmp(mode, "seccomp") == 0) {
        if (!check_status_kv("Seccomp:", "2")) { fprintf(stderr, "Seccomp != 2\n"); return 70; }
        errno = 0;
        long r1 = syscall(SYS_ptrace, PTRACE_TRACEME, 0, 0, 0);
        if (r1 == 0 || (errno != EPERM && errno != ENOSYS && errno != EACCES)) {
            fprintf(stderr, "ptrace not blocked by seccomp: r=%ld errno=%d\n", r1, errno);
            return 71;
        }
        errno = 0;
        long r2 = syscall(SYS_bpf, 0, 0, 0);
        if (r2 == 0 || (errno != EPERM && errno != ENOSYS && errno != EACCES)) {
            fprintf(stderr, "bpf not blocked by seccomp: r=%ld errno=%d\n", r2, errno);
            return 72;
        }
        errno = 0;
        long r3 = syscall(SYS_keyctl, 0, 0, 0, 0, 0);
        if (r3 == 0 || (errno != EPERM && errno != ENOSYS && errno != EACCES)) {
            fprintf(stderr, "keyctl not blocked by seccomp: r=%ld errno=%d\n", r3, errno);
            return 73;
        }
        printf("SECCOMP_OK\n");
        return 0;
    }

    if (strcmp(mode, "fd-hygiene") == 0) {
        DIR *d = opendir("/proc/self/fd");
        if (!d) { perror("opendir /proc/self/fd"); return 80; }
        int dir_fd = dirfd(d);
        int extra_fds = 0;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            int fdnum = atoi(de->d_name);
            if (fdnum > 2 && fdnum != dir_fd) {
                fprintf(stderr, "leaked unexpected host FD %d into container!\n", fdnum);
                extra_fds++;
            }
        }
        closedir(d);
        if (extra_fds > 0) return 81;
        printf("FD_HYGIENE_OK\n");
        return 0;
    }

    if (strcmp(mode, "flood") == 0) {
        char buf[65536];
        memset(buf, 'A', sizeof(buf) - 1);
        buf[sizeof(buf) - 1] = '\n';
        for (int i = 0; i < 320; i++) {
            if (write(STDOUT_FILENO, buf, sizeof(buf)) < 0) break;
        }
        for (int i = 0; i < 32; i++) {
            if (write(STDERR_FILENO, buf, sizeof(buf)) < 0) break;
        }
        return 0;
    }

    if (strcmp(mode, "sleep") == 0) {
        printf("READY\n");
        fflush(stdout);
        sleep(30);
        return 0;
    }

    return 99;
}
"##;

fn compile_static_probe_once() -> PathBuf {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let dir = std::env::temp_dir().join("oort-p2am5-probe-build");
        fs::create_dir_all(&dir).expect("create probe build dir");
        let c_path = dir.join("probe.c");
        let bin_path = dir.join("oort_probe");
        fs::write(&c_path, STATIC_PROBE_C).expect("write probe.c");

        let compiler = if Command::new("gcc").arg("--version").output().is_ok() {
            "gcc"
        } else {
            "cc"
        };
        let out = Command::new(compiler)
            .args([
                "-static",
                "-O2",
                c_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .output()
            .expect("invoke static C compiler");
        assert!(
            out.status.success(),
            "failed to compile static Linux probe with `{compiler} -static` (install libc6-dev/static libc): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        bin_path
    })
    .clone()
}

fn require_pinned_qual_binary(
    var_bin: &str,
    var_sha: &str,
    expected_kind: OciRuntimeKind,
) -> RuntimeBinaryConfig {
    let bin = std::env::var(var_bin).unwrap_or_else(|_| {
        panic!("LINUX_ROOTLESS_QUALIFICATION_BLOCKED: env `{var_bin}` not configured");
    });
    let sha = std::env::var(var_sha).unwrap_or_else(|_| {
        panic!("LINUX_ROOTLESS_QUALIFICATION_BLOCKED: env `{var_sha}` not configured");
    });
    RuntimeBinaryConfig {
        path: PathBuf::from(bin),
        expected_sha256: Some(sha),
        expected_kind: Some(expected_kind),
        version_timeout_ms: 2_000,
    }
}

fn parse_cgroup_manager_env() -> OciCgroupManager {
    match std::env::var("OORT_OCI_QUAL_CGROUP_MANAGER")
        .unwrap_or_else(|_| "auto".to_string())
        .to_ascii_lowercase()
        .as_str()
    {
        "systemd" => OciCgroupManager::Systemd,
        "cgroupfs" => OciCgroupManager::Cgroupfs,
        _ => OciCgroupManager::Auto,
    }
}

#[test]
#[ignore = "Requires real Linux rootless OCI host (set OORT_OCI_QUAL_CRUN_BIN and OORT_OCI_QUAL_CRUN_SHA256)"]
fn real_linux_oci_behavioral_qualification_t_oci_01_to_16() {
    let probe_bin = compile_static_probe_once();
    let crun_cfg = require_pinned_qual_binary(
        "OORT_OCI_QUAL_CRUN_BIN",
        "OORT_OCI_QUAL_CRUN_SHA256",
        OciRuntimeKind::Crun,
    );
    let cgroup_manager = parse_cgroup_manager_env();

    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let enclave_dir = root.join("enclave");
    let vendor = LocalSoftwareKeyProvider::generate(
        "v-qual",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "vendor-qual",
    )
    .unwrap();
    let ent = LocalSoftwareKeyProvider::generate(
        "e-qual",
        TrustDomain::Enterprise,
        KeyRole::EnterpriseApproval,
        "ent-qual",
    )
    .unwrap();
    let mut store = TrustStore::new();
    store.add_key(vendor.trusted_record()).unwrap();
    store.add_key(ent.trusted_record()).unwrap();
    let id = LocalSoftwareEnclaveIdentityProvider::initialize(&enclave_dir, "ent-qual", "enc-qual")
        .unwrap();
    let pub_id = id.instance_identity().unwrap();
    let arb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();

    let mut adapter_cfg = OciRuntimeAdapterConfig::new(enclave_dir.clone(), crun_cfg.clone());
    adapter_cfg.cgroup_manager = cgroup_manager;
    adapter_cfg.allow_active_cgroup_probe = true;
    let base_report = HostCapabilityProbe::probe(&ProbeConfig {
        runtime_binary: Some(crun_cfg.clone()),
        state_dir: Some(enclave_dir.join("oci-state")),
        allow_active_cgroup_probe: true,
    })
    .unwrap();
    let base_adapter = OciRuntimeAdapter::new(adapter_cfg).unwrap();
    if let Err(err) = base_adapter.ensure_admission_ready() {
        panic!("LINUX_ROOTLESS_QUALIFICATION_BLOCKED: {err}; report={base_report:?}");
    }

    let mut next_seq = 1u64;
    let mut run_probe = |args: &[&str],
                         mut profile: OciExecutionProfile,
                         max_out: usize|
     -> Result<
        nsep_core::control_plane::DeploymentSummary,
        nsep_core::error::NsepError,
    > {
        let seq = next_seq;
        next_seq += 1;
        let mode = args[0];
        let tag = format!("p{seq}-{mode}");
        let src = root.join(format!("src-{tag}"));
        fs::create_dir_all(&src).unwrap();
        let entry = src.join("probe");
        fs::copy(&probe_bin, &entry).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&entry, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let cap = root.join(format!("cap-{tag}"));
        profile.readonly_rootfs = true;
        let reqs = ExecutionRequirements {
            schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3.to_string(),
            entrypoint: Some("probe".to_string()),
            simulation_policy: SimulationPolicy::ProhibitSimulated,
            requires_attestation: false,
            min_memory_mb: profile.max_memory_mb.min(8),
            network_isolated: true,
            oci_profile: Some(profile),
        };
        let sum = pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap.clone(),
                application_id: format!("qual-{mode}"),
                vendor_id: "vendor-qual".to_string(),
                application_version: format!("1.0.{seq}"),
                release_sequence: 1,
                execution_requirements: reqs,
            },
            &vendor,
        )
        .unwrap();
        approve_capsule(&cap, &store, &ent, &pub_id, &tag).unwrap();
        import_capsule(&cap, &enclave_dir, &store, &arb).unwrap();

        let mut run_cfg = OciRuntimeAdapterConfig::new(enclave_dir.clone(), crun_cfg.clone());
        run_cfg.cgroup_manager = cgroup_manager;
        run_cfg.max_output_bytes = max_out;
        run_cfg.workload_args = args.iter().map(|s| (*s).to_string()).collect();
        let adapter = OciRuntimeAdapter::new(run_cfg).unwrap();
        deploy_for_local_enclave(
            &sum.capsule_digest,
            &enclave_dir,
            &store,
            Some("enc-qual"),
            &adapter,
        )
    };

    // T-OCI-01 + T-OCI-03 + T-OCI-12: RO rootfs (`EROFS`), PreStartVerifier evidence, `"runs"` metering.
    let mut p_ro = OciExecutionProfile::baseline_default();
    p_ro.max_memory_mb = 32;
    p_ro.writable_tmpfs_mb = 4;
    let dep_ro = run_probe(&["rofs"], p_ro.clone(), 65_536).expect("T-OCI-01/03 rofs");
    assert!(dep_ro.execution.stdout.contains("EROFS_OK"));
    assert_eq!(dep_ro.usage_event.unit_kind, "runs");
    let pre = dep_ro.oci_outcome.unwrap().prestart_evidence;
    assert!(pre.rootfs_readonly_verified);
    assert!(pre.uid_map_verified && pre.gid_map_verified);
    assert!(pre.isolated_namespaces.contains(&"net".to_string()));

    // T-OCI-02: Host filesystem isolation with real host canary + `/tmp` bounded `noexec` tmpfs (`ENOSPC`).
    let host_canary = std::env::temp_dir().join("oort-p2am5-host-canary.txt");
    fs::write(&host_canary, b"TOP_SECRET_HOST_CANARY").unwrap();
    let dep_tmp = run_probe(
        &["tmpfs-bounds", host_canary.to_str().unwrap()],
        p_ro.clone(),
        65_536,
    )
    .expect("T-OCI-02/03 host isolation + tmpfs");
    let _ = fs::remove_file(&host_canary);
    assert!(dep_tmp.execution.stdout.contains("HOST_ISO_AND_TMPFS_OK"));

    // T-OCI-04: Traversal / symlink injection inside source dir rejected before bundle/container spawn.
    #[cfg(unix)]
    {
        let sym_src = root.join("src-sym");
        fs::create_dir_all(&sym_src).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", sym_src.join("leak")).unwrap();
        assert!(pack_capsule(
            &PackRequest {
                source_dir: sym_src,
                output_dir: root.join("cap-sym"),
                application_id: "qual-sym".to_string(),
                vendor_id: "vendor-qual".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements {
                    schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3.to_string(),
                    entrypoint: Some("leak".to_string()),
                    simulation_policy: SimulationPolicy::ProhibitSimulated,
                    requires_attestation: false,
                    min_memory_mb: 8,
                    network_isolated: true,
                    oci_profile: Some(p_ro.clone()),
                },
            },
            &vendor,
        )
        .is_err());
    }

    // T-OCI-05: Netns denies external IP AND real host-loopback canary listener (`127.0.0.1:<port>`).
    let host_listener = TcpListener::bind("127.0.0.1:0").expect("bind host loopback canary");
    let canary_port = host_listener.local_addr().unwrap().port().to_string();
    let dep_net =
        run_probe(&["net-iso", &canary_port], p_ro.clone(), 65_536).expect("T-OCI-05 net-iso");
    drop(host_listener);
    assert!(dep_net.execution.stdout.contains("NET_OK"));

    // T-OCI-06: Cgroup v2 memory.max (16 MiB) + memory.swap.max = 0 -> kernel OOM kill!
    let mut p_oom = p_ro.clone();
    p_oom.max_memory_mb = 16;
    p_oom.writable_tmpfs_mb = 2;
    let oom_res = run_probe(&["oom"], p_oom, 65_536);
    assert!(
        oom_res.is_err(),
        "T-OCI-06 container exceeding 16 MiB must OOM-fail"
    );

    // T-OCI-07: Real CFS CPU throttling (`cpu_quota = 20_000 / 100_000` => wall_ms >= cpu_ms * 3).
    let mut p_cpu = p_ro.clone();
    p_cpu.cpu_quota_us = 20_000;
    p_cpu.cpu_period_us = 100_000;
    let dep_cpu = run_probe(&["cpu-burn"], p_cpu, 65_536).expect("T-OCI-07 cpu-burn");
    let cpu_line = dep_cpu.execution.stdout.trim();
    assert!(
        cpu_line.starts_with("CPU_OK:"),
        "unexpected cpu output: {cpu_line}"
    );
    let wall_ms: u64 = cpu_line
        .split(':')
        .find_map(|p| p.strip_prefix("wall_ms="))
        .unwrap()
        .parse()
        .unwrap();
    let cpu_ms: u64 = cpu_line
        .split(':')
        .find_map(|p| p.strip_prefix("cpu_ms="))
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        wall_ms >= cpu_ms.saturating_mul(3),
        "T-OCI-07 CPU throttling expected wall_ms ({wall_ms}) >= 3x cpu_ms ({cpu_ms})"
    );

    // T-OCI-08: Cgroup v2 pids.max = 8 blocks fork bomb via EAGAIN.
    let mut p_pids = p_ro.clone();
    p_pids.max_pids = 8;
    let dep_pids = run_probe(&["fork-bomb"], p_pids, 65_536).expect("T-OCI-08 pids.max");
    assert!(dep_pids.execution.stdout.contains("PIDS_OK"));

    // T-OCI-09: NoNewPrivs: 1, CapEff: 0, Seccomp: 2 + seccomp blocks ptrace / bpf / keyctl.
    let dep_caps =
        run_probe(&["identity-caps"], p_ro.clone(), 65_536).expect("T-OCI-09 identity-caps");
    assert!(dep_caps.execution.stdout.contains("CAPS_OK"));
    let dep_sec = run_probe(&["seccomp"], p_ro.clone(), 65_536).expect("T-OCI-09 seccomp");
    assert!(dep_sec.execution.stdout.contains("SECCOMP_OK"));

    // T-OCI-10: File descriptor hygiene inside running container (`/proc/self/fd` holds only 0/1/2).
    let dep_fd = run_probe(&["fd-hygiene"], p_ro.clone(), 65_536).expect("T-OCI-10 fd-hygiene");
    assert!(dep_fd.execution.stdout.contains("FD_HYGIENE_OK"));

    // T-OCI-11: Bounded stdout/stderr drainer caps 20 MiB flood to <= 65536 without deadlock/OOM.
    let dep_flood = run_probe(&["flood"], p_ro.clone(), 65_536).expect("T-OCI-11 bounded I/O");
    let out_flood = dep_flood.oci_outcome.unwrap();
    assert!(out_flood.stdout_truncated && out_flood.stderr_truncated);
    assert_eq!(out_flood.stdout.len(), 65_536);

    // T-OCI-12 + T-OCI-15: Bad/tampered runtime binary SHA-256 fails BEFORE container spawn.
    let mut bad_sha_cfg = crun_cfg.clone();
    bad_sha_cfg.expected_sha256 = Some("0".repeat(64));
    let mut bad_adapter_cfg = OciRuntimeAdapterConfig::new(enclave_dir.clone(), bad_sha_cfg);
    bad_adapter_cfg.cgroup_manager = cgroup_manager;
    let bad_adapter = OciRuntimeAdapter::new(bad_adapter_cfg).unwrap();
    assert!(bad_adapter.ensure_admission_ready().is_err());

    // Timeout enforcement under real OCI execution.
    let mut p_slp = p_ro.clone();
    p_slp.max_execution_seconds = 1;
    let slp_err = run_probe(&["sleep"], p_slp, 65_536).unwrap_err();
    assert!(slp_err.to_string().contains("max_execution_seconds"));

    // Real OCI update_for_local_enclave across two releases (`T-OCI-16`).
    let src_u2 = root.join("src-upd-2");
    fs::create_dir_all(&src_u2).unwrap();
    fs::copy(&probe_bin, src_u2.join("probe")).unwrap();
    let cap_u2 = root.join("cap-upd-2");
    pack_capsule(
        &PackRequest {
            source_dir: src_u2,
            output_dir: cap_u2.clone(),
            application_id: "qual-rofs".to_string(),
            vendor_id: "vendor-qual".to_string(),
            application_version: "2.0.0".to_string(),
            release_sequence: 2,
            execution_requirements: ExecutionRequirements {
                schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3.to_string(),
                entrypoint: Some("probe".to_string()),
                simulation_policy: SimulationPolicy::ProhibitSimulated,
                requires_attestation: false,
                min_memory_mb: 8,
                network_isolated: true,
                oci_profile: Some(p_ro.clone()),
            },
        },
        &vendor,
    )
    .unwrap();
    approve_capsule(&cap_u2, &store, &ent, &pub_id, "qual-upd").unwrap();
    let mut upd_cfg = OciRuntimeAdapterConfig::new(enclave_dir.clone(), crun_cfg.clone());
    upd_cfg.cgroup_manager = cgroup_manager;
    upd_cfg.workload_args = vec!["identity-caps".to_string()];
    let upd_adapter = OciRuntimeAdapter::new(upd_cfg).unwrap();
    let upd_sum = update_for_local_enclave(
        &cap_u2,
        &enclave_dir,
        &store,
        Some("enc-qual"),
        &upd_adapter,
    )
    .expect("real OCI update_for_local_enclave");
    assert_eq!(upd_sum.deployment.release_sequence, 2);
    assert_eq!(
        active_release_floor(&enclave_dir, &arb, "vendor-qual", "qual-rofs").unwrap(),
        2
    );
    let ledger = UsageLedger::open_scoped(&enclave_dir, "vendor-qual", "qual-rofs").unwrap();
    assert_eq!(ledger.read_and_verify().unwrap().len(), 2);

    // T-OCI-13 + T-OCI-14 + T-OCI-16: Real orphan cleanup + interruption at Creating/Running + identity rotation.
    let scope = release_scope_id("vendor-qual", "qual-rofs").unwrap();
    let orphan_bundle_creating = enclave_dir.join("staging/oci-real-creating");
    fs::create_dir_all(&orphan_bundle_creating).unwrap();
    let bin_sha = crun_cfg.expected_sha256.unwrap();
    let creating_tx = PendingExecutionTx {
        format_version: PENDING_EXECUTION_FORMAT_VERSION.to_string(),
        execution_id: "real-creating-1".to_string(),
        container_id: "oort-real-creating-1".to_string(),
        scope_id: scope.clone(),
        vendor_id: "vendor-qual".to_string(),
        application_id: "qual-rofs".to_string(),
        capsule_digest: upd_sum.deployment.capsule_digest.clone(),
        release_sequence: 2,
        enclave_id: pub_id.enclave_id.clone(),
        enclave_identity_key_id: pub_id.identity_key_id.clone(),
        enclave_identity_public_key_sha256: pub_id.identity_public_key_sha256.clone(),
        enclave_identity_generation: pub_id.identity_generation,
        runtime_kind: OciRuntimeKind::Crun,
        runtime_binary_path: crun_cfg.path.clone(),
        runtime_binary_sha256: bin_sha.clone(),
        oci_state_root: enclave_dir.join("oci-state"),
        bundle_dir: orphan_bundle_creating.clone(),
        phase: ExecutionTxPhase::Creating,
        container_pid: None,
        container_start_time_ticks: None,
        exit_code: None,
        delivery_note: "qual creating interrupt".to_string(),
    };
    fs::write(
        enclave_dir.join(format!("deployments/{scope}.exec_tx.json")),
        serde_json::to_vec_pretty(&creating_tx).unwrap(),
    )
    .unwrap();
    let rec_cr = recover_local_enclave_runtime_and_orphans(
        &enclave_dir,
        &store,
        None,
        None,
        cgroup_manager,
        false,
    )
    .unwrap();
    assert_eq!(
        rec_cr.execution_recoveries[0].disposition,
        OrphanRecoveryDisposition::AbortedCleanBeforeStart
    );
    assert!(!orphan_bundle_creating.exists());

    // Now test Running orphan + identity rotation g1 -> g2 (T-OCI-13 / T-OCI-16).
    let mut child = Command::new("sleep").arg("30").spawn().unwrap();
    let orphan_bundle = enclave_dir.join("staging/oci-real-orphan");
    fs::create_dir_all(&orphan_bundle).unwrap();
    let orphan_tx = PendingExecutionTx {
        format_version: PENDING_EXECUTION_FORMAT_VERSION.to_string(),
        execution_id: "real-orphan-1".to_string(),
        container_id: "oort-real-orphan-1".to_string(),
        scope_id: scope.clone(),
        vendor_id: "vendor-qual".to_string(),
        application_id: "qual-rofs".to_string(),
        capsule_digest: upd_sum.deployment.capsule_digest,
        release_sequence: 2,
        enclave_id: pub_id.enclave_id,
        enclave_identity_key_id: pub_id.identity_key_id,
        enclave_identity_public_key_sha256: pub_id.identity_public_key_sha256,
        enclave_identity_generation: pub_id.identity_generation,
        runtime_kind: OciRuntimeKind::Crun,
        runtime_binary_path: crun_cfg.path,
        runtime_binary_sha256: bin_sha,
        oci_state_root: enclave_dir.join("oci-state"),
        bundle_dir: orphan_bundle.clone(),
        phase: ExecutionTxPhase::Running,
        container_pid: Some(child.id()),
        container_start_time_ticks: None,
        exit_code: None,
        delivery_note: "qual orphan".to_string(),
    };
    fs::write(
        enclave_dir.join(format!("deployments/{scope}.exec_tx.json")),
        serde_json::to_vec_pretty(&orphan_tx).unwrap(),
    )
    .unwrap();
    let _ = child.kill();
    let _ = child.wait();

    LocalSoftwareEnclaveIdentityProvider::rotate_identity(&enclave_dir, &store, &ent, "qual-rot")
        .unwrap();
    let rec = recover_local_enclave_runtime_and_orphans(
        &enclave_dir,
        &store,
        None,
        None,
        cgroup_manager,
        false,
    )
    .unwrap();
    assert!(rec.execution_recoveries[0].identity_generation_mismatch);
    assert!(!orphan_bundle.exists());
    let rec2 = recover_local_enclave_runtime_and_orphans(
        &enclave_dir,
        &store,
        None,
        None,
        cgroup_manager,
        true,
    )
    .unwrap();
    assert_eq!(
        rec2.execution_recoveries[0].disposition,
        OrphanRecoveryDisposition::AmbiguousExecutionAcknowledgedAndCleared
    );
    assert!(load_pending_execution_tx(&enclave_dir, &scope)
        .unwrap()
        .is_none());

    // T-OCI-15 / Part 5: Also exercise pinned `runc` compatibility pass if explicitly configured.
    if let Some((runc_bin, runc_sha)) = parse_optional_runc_env_pair(
        std::env::var("OORT_OCI_QUAL_RUNC_BIN").ok(),
        std::env::var("OORT_OCI_QUAL_RUNC_SHA256").ok(),
    )
    .expect("half-configured OORT_OCI_QUAL_RUNC_BIN / OORT_OCI_QUAL_RUNC_SHA256")
    {
        let mut runc_cfg = OciRuntimeAdapterConfig::new(
            enclave_dir.clone(),
            RuntimeBinaryConfig {
                path: PathBuf::from(runc_bin),
                expected_sha256: Some(runc_sha),
                expected_kind: Some(OciRuntimeKind::Runc),
                version_timeout_ms: 2_000,
            },
        );
        runc_cfg.cgroup_manager = cgroup_manager;
        runc_cfg.workload_args = vec!["seccomp".to_string()];
        let runc_adapter = OciRuntimeAdapter::new(runc_cfg).unwrap();
        runc_adapter
            .ensure_admission_ready()
            .expect("T-OCI-15 runc host prerequisites");
        let cap_runc = root.join("src-runc");
        fs::create_dir_all(&cap_runc).unwrap();
        fs::copy(&probe_bin, cap_runc.join("probe")).unwrap();
        let pkg_runc = root.join("cap-runc");
        let sum_runc = pack_capsule(
            &PackRequest {
                source_dir: cap_runc,
                output_dir: pkg_runc.clone(),
                application_id: "qual-runc".to_string(),
                vendor_id: "vendor-qual".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: ExecutionRequirements {
                    schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3.to_string(),
                    entrypoint: Some("probe".to_string()),
                    simulation_policy: SimulationPolicy::ProhibitSimulated,
                    requires_attestation: false,
                    min_memory_mb: 8,
                    network_isolated: true,
                    oci_profile: Some(p_ro),
                },
            },
            &vendor,
        )
        .unwrap();
        let id2 = LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir(&enclave_dir)
            .unwrap()
            .instance_identity()
            .unwrap();
        approve_capsule(&pkg_runc, &store, &ent, &id2, "qual-runc").unwrap();
        import_capsule(&pkg_runc, &enclave_dir, &store, &arb).unwrap();
        let dep_runc = deploy_for_local_enclave(
            &sum_runc.capsule_digest,
            &enclave_dir,
            &store,
            Some("enc-qual"),
            &runc_adapter,
        )
        .expect("T-OCI-15 runc compatibility run");
        assert!(dep_runc.execution.stdout.contains("SECCOMP_OK"));
        eprintln!("T-OCI-15 optional runc compatibility pass: QUALIFIED");
    } else {
        eprintln!("T-OCI-15 optional runc compatibility pass: SKIPPED (optional — runc compatibility remains UNQUALIFIED)");
    }
}
