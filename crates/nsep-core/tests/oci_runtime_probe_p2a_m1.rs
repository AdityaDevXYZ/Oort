//! P2A-M1 integration & adversarial tests:
//! - Host capability probing with injectable Linux & unsupported environments
//! - Pin-first OCI runtime binary verification (path safety, no `$PATH`, timeout/output bounds,
//!   zero execution without matching SHA-256 pin)
//! - Additive `nsep-exec-req/v3` (`OciExecutionProfile`) + backward-compatible `v2` manifests
//! - Refusal of `SimulatedWorkloadRuntime` to run `v3` OCI manifests

use std::fs;
use std::path::{Path, PathBuf};

use nsep_core::capsule::{pack_capsule, verify_capsule, PackRequest};
use nsep_core::error::NsepError;
use nsep_core::manifest::{
    ExecutionRequirements, OciExecutionProfile, SeccompProfile, SimulationPolicy,
    EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3,
};
use nsep_core::oci_runtime::{
    HostCapabilityProbe, HostCapabilityStatus, HostProbeEnvironment, OciRuntimeKind, ProbeConfig,
    RuntimeBinaryConfig, RuntimeBinaryVerifier, HOST_PROBE_SCHEMA_VERSION,
};
use nsep_core::providers::{
    validate_runtime_capabilities_for_requirements, LocalSoftwareKeyProvider,
    MemoryEnforcementCapability, NetworkIsolationCapability, RuntimeAttestationCapability,
    RuntimeCapabilities, RuntimeSimulationKind, SimulatedWorkloadRuntime, WorkloadRuntime,
};
use nsep_core::trust::{KeyRole, TrustDomain, TrustStore};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

fn detect_posix_shell() -> &'static str {
    for candidate in [
        "/bin/sh",
        "/usr/bin/sh",
        "/data/data/com.termux/files/usr/bin/sh",
        "/system/bin/sh",
    ] {
        if Path::new(candidate).exists() {
            return candidate;
        }
    }
    "/bin/sh"
}

fn current_uid() -> u32 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid) = rest.split_ascii_whitespace().nth(1) {
                    if let Ok(uid) = euid.parse::<u32>() {
                        return uid;
                    }
                }
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        tempfile::NamedTempFile::new()
            .unwrap()
            .as_file()
            .metadata()
            .unwrap()
            .uid()
    }
    #[cfg(not(unix))]
    {
        1000
    }
}

struct MockLinuxFixture {
    _tmp: TempDir,
    root: PathBuf,
    env: HostProbeEnvironment,
    state_dir: PathBuf,
    crun_bin: PathBuf,
    crun_sha256: String,
    runc_bin: PathBuf,
    runc_sha256: String,
}

impl MockLinuxFixture {
    fn new(arch: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().to_path_buf();
        let proc_root = root.join("proc");
        let cgroup_root = root.join("sys/fs/cgroup");
        let own_cgroup = cgroup_root.join("user.slice/user-1000.slice");
        let helpers = root.join("helpers");
        let bin_dir = root.join("trusted-bin");
        let state_dir = root.join("state");

        fs::create_dir_all(proc_root.join("sys/user")).unwrap();
        fs::create_dir_all(proc_root.join("sys/kernel/seccomp")).unwrap();
        fs::create_dir_all(proc_root.join("self/ns")).unwrap();
        fs::create_dir_all(&own_cgroup).unwrap();
        fs::create_dir_all(&helpers).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
            fs::set_permissions(&helpers, fs::Permissions::from_mode(0o755)).unwrap();
        }

        fs::write(proc_root.join("sys/kernel/osrelease"), "6.8.0-45-generic\n").unwrap();
        fs::write(proc_root.join("sys/user/max_user_namespaces"), "65535\n").unwrap();
        fs::write(
            proc_root.join("sys/kernel/unprivileged_userns_clone"),
            "1\n",
        )
        .unwrap();
        fs::write(
            proc_root.join("sys/kernel/apparmor_restrict_unprivileged_userns"),
            "1\n",
        )
        .unwrap();
        fs::write(proc_root.join("sys/user/max_net_namespaces"), "65535\n").unwrap();
        fs::write(proc_root.join("self/ns/net"), "net:[4026531992]").unwrap();
        fs::write(
            proc_root.join("self/status"),
            "Name:\toort-cp\nSeccomp:\t0\nSeccomp_filters:\t0\n",
        )
        .unwrap();
        fs::write(
            proc_root.join("sys/kernel/seccomp/actions_avail"),
            "kill_process kill_thread trap errno user_notif trace log allow\n",
        )
        .unwrap();
        fs::write(
            proc_root.join("self/mounts"),
            format!(
                "/dev/sda1 / ext4 rw,relatime 0 0\ncgroup2 {} cgroup2 rw,nosuid,nodev,noexec 0 0\n",
                cgroup_root.display()
            ),
        )
        .unwrap();
        fs::write(
            cgroup_root.join("cgroup.controllers"),
            "cpuset cpu io memory hugetlb pids\n",
        )
        .unwrap();
        fs::write(
            proc_root.join("self/cgroup"),
            "0::/user.slice/user-1000.slice\n",
        )
        .unwrap();
        fs::write(own_cgroup.join("cgroup.controllers"), "cpu memory pids\n").unwrap();

        let uid = current_uid();
        let sh = detect_posix_shell();
        let subuid_path = root.join("subuid");
        let subgid_path = root.join("subgid");
        fs::write(&subuid_path, format!("{uid}:100000:65536\n")).unwrap();
        fs::write(&subgid_path, format!("{uid}:100000:65536\n")).unwrap();

        for h in ["newuidmap", "newgidmap"] {
            let hp = helpers.join(h);
            fs::write(&hp, format!("#!{sh}\nexit 0\n")).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&hp, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }

        let crun_bin = bin_dir.join("crun");
        let crun_bytes = format!("#!{sh}\necho 'crun version 1.14.4'\necho 'spec: 1.2.0'\n");
        fs::write(&crun_bin, crun_bytes.as_bytes()).unwrap();
        let runc_bin = bin_dir.join("runc");
        let runc_bytes = format!("#!{sh}\necho 'runc version 1.1.12'\necho 'spec: 1.0.2-dev'\n");
        fs::write(&runc_bin, runc_bytes.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&crun_bin, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&runc_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let env = HostProbeEnvironment {
            os: "linux".to_string(),
            arch: arch.to_string(),
            is_android_or_termux: false,
            proc_root,
            sysfs_cgroup_root: cgroup_root,
            subuid_path,
            subgid_path,
            helper_search_dirs: vec![helpers],
            helper_trusted_uids: [0, uid].into_iter().collect(),
            effective_uid: uid,
            effective_username: None,
            systemd_user_session_present: true,
        };

        Self {
            _tmp: tmp,
            root,
            env,
            state_dir,
            crun_bin,
            crun_sha256: hex::encode(Sha256::digest(crun_bytes.as_bytes())),
            runc_bin,
            runc_sha256: hex::encode(Sha256::digest(runc_bytes.as_bytes())),
        }
    }
}

#[test]
fn host_probe_matrix_covers_linux_arches_unsupported_and_missing_prerequisites() {
    for (idx, arch) in ["x86_64", "aarch64"].iter().enumerate() {
        let fx = MockLinuxFixture::new(arch);
        let (bin, sha, expected_kind) = if idx == 0 {
            (
                fx.crun_bin.clone(),
                fx.crun_sha256.clone(),
                OciRuntimeKind::Crun,
            )
        } else {
            (
                fx.runc_bin.clone(),
                fx.runc_sha256.clone(),
                OciRuntimeKind::Runc,
            )
        };
        let cfg = ProbeConfig {
            runtime_binary: Some(RuntimeBinaryConfig {
                path: bin,
                expected_sha256: Some(sha),
                expected_kind: Some(expected_kind),
                version_timeout_ms: 2_000,
            }),
            state_dir: Some(fx.state_dir.clone()),
            allow_active_cgroup_probe: false,
        };
        let report = HostCapabilityProbe::probe_with_env(&cfg, &fx.env).unwrap();
        assert_eq!(report.schema_version, HOST_PROBE_SCHEMA_VERSION);
        assert!(report.host_kernel_prerequisites_met());
        assert!(report.host_prerequisites_satisfied());
        assert!(report.execution_qualification_pending);
        assert_eq!(
            report.cgroups_v2.status,
            HostCapabilityStatus::ConfiguredUnverified
        );
        assert_eq!(
            report.user_namespaces.status,
            HostCapabilityStatus::ConfiguredUnverified
        );
        assert!(report
            .user_namespaces
            .evidence
            .iter()
            .any(|e| e == "kernel.apparmor_restrict_unprivileged_userns=1"));
        assert_eq!(
            report.network_namespaces.status,
            HostCapabilityStatus::ConfiguredUnverified
        );
        assert_eq!(
            report.seccomp.status,
            HostCapabilityStatus::ConfiguredUnverified
        );
        assert_eq!(report.runtime_binary.status, HostCapabilityStatus::Verified);
        assert_eq!(report.runtime_binary.detected_kind, Some(expected_kind));
    }

    // Non-supported architectures (`riscv64`), non-Linux (`windows`), and old kernels fail closed.
    let mut fx_arch = MockLinuxFixture::new("riscv64");
    let rep_arch =
        HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &fx_arch.env).unwrap();
    assert_eq!(rep_arch.platform.status, HostCapabilityStatus::Unsupported);
    assert!(!rep_arch.host_prerequisites_satisfied());

    fx_arch.env.arch = "x86_64".to_string();
    fx_arch.env.os = "windows".to_string();
    let rep_os =
        HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &fx_arch.env).unwrap();
    assert_eq!(rep_os.platform.status, HostCapabilityStatus::Unsupported);

    let fx_old_kernel = MockLinuxFixture::new("x86_64");
    fs::write(
        fx_old_kernel.env.proc_root.join("sys/kernel/osrelease"),
        "4.19.128-lts\n",
    )
    .unwrap();
    let rep_old =
        HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &fx_old_kernel.env).unwrap();
    assert_eq!(rep_old.platform.status, HostCapabilityStatus::Unavailable);

    // Missing `cgroup2` mount -> Unavailable.
    let fx_nocg2 = MockLinuxFixture::new("x86_64");
    fs::write(
        fx_nocg2.env.proc_root.join("self/mounts"),
        "/dev/sda1 / ext4 rw 0 0\ncgroup /sys/fs/cgroup/memory cgroup rw,memory 0 0\n",
    )
    .unwrap();
    let rep_nocg2 =
        HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &fx_nocg2.env).unwrap();
    assert_eq!(
        rep_nocg2.cgroups_v2.status,
        HostCapabilityStatus::Unavailable
    );

    // Missing `/proc/self/ns/net` -> Unavailable.
    let fx_nonetns = MockLinuxFixture::new("x86_64");
    fs::remove_file(fx_nonetns.env.proc_root.join("self/ns/net")).unwrap();
    let rep_nonetns =
        HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &fx_nonetns.env).unwrap();
    assert_eq!(
        rep_nonetns.network_namespaces.status,
        HostCapabilityStatus::Unavailable
    );

    // Missing `subgid` range -> Unavailable.
    let fx_nosub = MockLinuxFixture::new("x86_64");
    fs::write(&fx_nosub.env.subgid_path, "otheruser:100000:65536\n").unwrap();
    let rep_nosub =
        HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &fx_nosub.env).unwrap();
    assert_eq!(
        rep_nosub.user_namespaces.status,
        HostCapabilityStatus::Unavailable
    );

    // Non-writable own cgroup with active probe leaves no stale files and reports Unavailable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fx_ro = MockLinuxFixture::new("x86_64");
        let own_cg = fx_ro
            .env
            .sysfs_cgroup_root
            .join("user.slice/user-1000.slice");
        fs::set_permissions(&own_cg, fs::Permissions::from_mode(0o555)).unwrap();
        let rep_ro = HostCapabilityProbe::probe_with_env(
            &ProbeConfig {
                allow_active_cgroup_probe: true,
                ..ProbeConfig::default()
            },
            &fx_ro.env,
        )
        .unwrap();
        // Note: root UID 0 bypasses DAC 0555; only assert when running non-root.
        if current_uid() != 0 {
            assert_eq!(rep_ro.cgroups_v2.status, HostCapabilityStatus::Unavailable);
        }
        fs::set_permissions(&own_cg, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn runtime_binary_verifier_rejects_kind_mismatch_timeouts_oversize_and_bad_banners() {
    let fx = MockLinuxFixture::new("x86_64");
    let sh = detect_posix_shell();

    // Kind mismatch (`runc` binary with `expected_kind = Some(Crun)`).
    let wrong_kind = RuntimeBinaryVerifier::verify(&RuntimeBinaryConfig {
        path: fx.runc_bin.clone(),
        expected_sha256: Some(fx.runc_sha256.clone()),
        expected_kind: Some(OciRuntimeKind::Crun),
        version_timeout_ms: 2_000,
    });
    assert_eq!(wrong_kind.status, HostCapabilityStatus::Unavailable);
    assert!(wrong_kind.reason.contains("expected OCI runtime kind"));

    // Timeout enforcement on hanging `--version`.
    let hang_bin = fx.root.join("trusted-bin/hang-crun");
    let hang_bytes = format!("#!{sh}\nsleep 5\n");
    fs::write(&hang_bin, hang_bytes.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hang_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let hang_res = RuntimeBinaryVerifier::verify(&RuntimeBinaryConfig {
        path: hang_bin,
        expected_sha256: Some(hex::encode(Sha256::digest(hang_bytes.as_bytes()))),
        expected_kind: None,
        version_timeout_ms: 150,
    });
    assert_eq!(hang_res.status, HostCapabilityStatus::Unavailable);
    assert!(hang_res.reason.contains("timed out"));

    // Oversized `--version` output (> 16 KiB) rejected cleanly without unbounded buffering.
    let huge_bin = fx.root.join("trusted-bin/huge-crun");
    let chunk = "A".repeat(1024);
    let mut script = format!("#!{sh}\n");
    for _ in 0..20 {
        script.push_str(&format!("echo '{chunk}'\n"));
    }
    fs::write(&huge_bin, script.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&huge_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let huge_res = RuntimeBinaryVerifier::verify(&RuntimeBinaryConfig::new(
        huge_bin,
        Some(hex::encode(Sha256::digest(script.as_bytes()))),
    ));
    assert_eq!(huge_res.status, HostCapabilityStatus::Unavailable);
    assert!(huge_res.reason.contains("exceeded"));

    // Non-crun/runc banner rejected.
    let fake_bin = fx.root.join("trusted-bin/not-oci");
    let fake_bytes = format!("#!{sh}\necho 'docker version 25.0.0'\n");
    fs::write(&fake_bin, fake_bytes.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let fake_res = RuntimeBinaryVerifier::verify(&RuntimeBinaryConfig::new(
        fake_bin,
        Some(hex::encode(Sha256::digest(fake_bytes.as_bytes()))),
    ));
    assert_eq!(fake_res.status, HostCapabilityStatus::Unavailable);
    assert!(fake_res.reason.contains("unsupported OCI runtime identity"));

    // Non-executable mode (0o644) rejected cleanly without running.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let noexec = fx.root.join("trusted-bin/noexec-crun");
        fs::write(&noexec, b"#!/bin/sh\necho 'crun version 1.14.4'\n").unwrap();
        fs::set_permissions(&noexec, fs::Permissions::from_mode(0o644)).unwrap();
        let noexec_res = RuntimeBinaryVerifier::verify(&RuntimeBinaryConfig::new(noexec, None));
        assert_eq!(noexec_res.status, HostCapabilityStatus::Unavailable);
        assert!(noexec_res.reason.contains("execute permissions"));

        // World-writable parent directory (0o777) rejected cleanly.
        let unsafe_dir = fx.root.join("unsafe-dir");
        fs::create_dir_all(&unsafe_dir).unwrap();
        let unsafe_bin = unsafe_dir.join("crun");
        fs::write(&unsafe_bin, b"#!/bin/sh\necho 'crun version 1.14.4'\n").unwrap();
        fs::set_permissions(&unsafe_bin, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let unsafe_parent_res =
            RuntimeBinaryVerifier::verify(&RuntimeBinaryConfig::new(unsafe_bin, None));
        assert_eq!(unsafe_parent_res.status, HostCapabilityStatus::Unavailable);
        assert!(unsafe_parent_res.reason.contains("group/world-writable"));
    }
}

#[test]
fn v3_oci_capsule_pack_and_verify_succeeds_while_simulated_runtime_rejects_v3() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    let src = root.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("worker"), b"#!/bin/sh\necho ok\n").unwrap();

    let vkey = LocalSoftwareKeyProvider::generate(
        "v-p2a",
        TrustDomain::Vendor,
        KeyRole::VendorRelease,
        "acme-ai",
    )
    .unwrap();
    let mut store = TrustStore::new();
    store.add_key(vkey.trusted_record()).unwrap();

    let cap_v3 = root.join("cap-v3");
    let v3_reqs = ExecutionRequirements::oci_v3(
        Some("worker".to_string()),
        false,
        128,
        OciExecutionProfile {
            max_memory_mb: 256,
            cpu_quota_us: 50_000,
            cpu_period_us: 100_000,
            max_pids: 32,
            readonly_rootfs: true,
            writable_tmpfs_mb: 32,
            max_execution_seconds: 60,
            seccomp_profile: SeccompProfile::StrictAllowlist,
        },
    );
    assert_eq!(
        v3_reqs.schema_version,
        EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3
    );

    pack_capsule(
        &PackRequest {
            source_dir: src.clone(),
            output_dir: cap_v3.clone(),
            application_id: "oci-worker".to_string(),
            vendor_id: "acme-ai".to_string(),
            application_version: "2.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: v3_reqs.clone(),
        },
        &vkey,
    )
    .unwrap();

    let verified = verify_capsule(&cap_v3, &store, false).unwrap();
    assert_eq!(
        verified.manifest.execution_requirements.schema_version,
        EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3
    );
    assert!(verified
        .manifest
        .execution_requirements
        .oci_profile
        .is_some());

    // SimulatedWorkloadRuntime MUST reject v3 manifests even if manually modified to AllowSimulated!
    let sim = SimulatedWorkloadRuntime;
    let sim_caps = sim.capabilities();
    assert!(matches!(
        validate_runtime_capabilities_for_requirements(&v3_reqs, &sim_caps, None).unwrap_err(),
        NsepError::RuntimeError(_)
    ));

    let mut downgraded_v3 = v3_reqs.clone();
    downgraded_v3.simulation_policy = SimulationPolicy::AllowSimulated;
    downgraded_v3.network_isolated = false;
    downgraded_v3.min_memory_mb = 0;
    assert!(matches!(
        validate_runtime_capabilities_for_requirements(&downgraded_v3, &sim_caps, None)
            .unwrap_err(),
        NsepError::RuntimeError(_)
    ));

    // A future non-simulated enforcing runtime satisfying capabilities passes validation cleanly.
    let enforcing_caps = RuntimeCapabilities {
        runtime_id: "oci-crun-rootless".to_string(),
        expected_enclave_id: None,
        simulation: RuntimeSimulationKind::NonSimulated,
        attestation: RuntimeAttestationCapability::SimulatedOnly,
        network_isolation: NetworkIsolationCapability::Enforced,
        memory: MemoryEnforcementCapability::Enforceable {
            max_enforceable_mb: 1024,
        },
    };
    validate_runtime_capabilities_for_requirements(&v3_reqs, &enforcing_caps, None).unwrap();
}
