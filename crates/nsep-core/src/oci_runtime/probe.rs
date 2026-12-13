//! Host capability probing and pinned OCI runtime binary verification (`P2A-M1`).

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, hash_opened_file_chunked, open_regular_file_path_nofollow,
    read_bounded_from_reader, BoundedReadKind,
};
use crate::limits::STREAM_CHUNK_SIZE_BYTES;

/// Schema version identifier emitted in [`HostCapabilityReport`].
pub const HOST_PROBE_SCHEMA_VERSION: &str = "oort-oci-host-probe/v1";

/// Maximum bytes read from virtual sysfs/procfs status files during host probing.
const MAX_PROBE_SYSCTL_BYTES: usize = 32 * 1024;

/// Maximum bytes read from mount/subuid/subgid tables during host probing.
const MAX_PROBE_TABLE_BYTES: usize = 1024 * 1024;

/// Maximum combined bytes accepted from `runtime --version` stdout or stderr.
const MAX_VERSION_OUTPUT_BYTES: usize = 16 * 1024;

/// Minimum supported Linux kernel `(major, minor)` for Phase 2-A rootless OCI features.
const MIN_LINUX_KERNEL: (u64, u64) = (5, 13);

/// Minimum supported `crun` semver `(major, minor, patch)`.
const MIN_CRUN_VERSION: (u64, u64, u64) = (1, 8, 0);

/// Minimum supported `runc` semver `(major, minor, patch)`.
const MIN_RUNC_VERSION: (u64, u64, u64) = (1, 1, 0);

/// Explicit standard system search paths for UID/GID mapping helpers (`newuidmap` / `newgidmap`).
/// Ambient `$PATH` is never consulted.
const EXPLICIT_UIDMAP_HELPER_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/local/bin"];

/// Known remote/network or unsupported filesystems rejected for private runtime state directories.
const UNSUPPORTED_STATE_DIR_FS_TYPES: &[&str] = &[
    "nfs",
    "nfs4",
    "cifs",
    "smb",
    "smbfs",
    "smb3",
    "fuse.sshfs",
    "sshfs",
    "9p",
    "ceph",
    "glusterfs",
    "afs",
];

/// Four-level prerequisite classification for Phase 2-A host probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostCapabilityStatus {
    /// Target OS, architecture, or runtime environment is unsupported (for example, Android/Termux).
    Unsupported,
    /// Host supports the target platform, but a required prerequisite is missing, disabled, or failed.
    Unavailable,
    /// Configuration or kernel support indicators exist, but active runtime enforcement is unverified.
    ConfiguredUnverified,
    /// Prerequisite itself was directly verified cleanly (does NOT imply full OCI workload isolation).
    Verified,
}

impl HostCapabilityStatus {
    /// Returns `true` only if this status does not block host readiness (`Verified` or `ConfiguredUnverified`).
    pub fn is_non_blocking(self) -> bool {
        matches!(self, Self::Verified | Self::ConfiguredUnverified)
    }
}

/// Supported Phase 2-A OCI runtime binaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OciRuntimeKind {
    /// `crun` OCI runtime engine.
    Crun,
    /// `runc` OCI runtime engine.
    Runc,
}

impl OciRuntimeKind {
    /// Canonical lowercase executable stem (`"crun"` or `"runc"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Crun => "crun",
            Self::Runc => "runc",
        }
    }
}

/// Individual host prerequisite check result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapability {
    /// Stable capability identifier.
    pub name: String,
    /// Prerequisite classification.
    pub status: HostCapabilityStatus,
    /// Non-sensitive diagnostic evidence strings observed on the host.
    pub evidence: Vec<String>,
    /// Human-readable status explanation or failure cause.
    pub reason: String,
}

/// Non-privileged host platform metadata captured during probing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformEvidence {
    /// Operating system identifier (`"linux"`, `"android"`, etc.).
    pub os: String,
    /// Architecture identifier (`"x86_64"`, `"aarch64"`, etc.).
    pub arch: String,
    /// `true` when Android or Termux markers are observed.
    pub is_android_or_termux: bool,
    /// Kernel release string from `/proc/sys/kernel/osrelease` when available.
    pub kernel_release: Option<String>,
}

/// Pin-first configuration for [`RuntimeBinaryVerifier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeBinaryConfig {
    /// Explicit absolute filesystem path to `crun` or `runc`. Relative paths are rejected;
    /// ambient `$PATH` is never queried.
    pub path: PathBuf,
    /// Enterprise-supplied or operator-pinned lowercase SHA-256 hex digest (64 chars).
    /// When `None`, the binary is never executed and reports `ConfiguredUnverified`.
    pub expected_sha256: Option<String>,
    /// Optional expected runtime kind (`crun` or `runc`).
    pub expected_kind: Option<OciRuntimeKind>,
    /// Finite timeout in milliseconds for bounded `--version` execution after digest verification.
    pub version_timeout_ms: u64,
}

impl RuntimeBinaryConfig {
    /// Builds a config for an explicit absolute executable path and optional pinned SHA-256 digest.
    pub fn new(path: PathBuf, expected_sha256: Option<String>) -> Self {
        Self {
            path,
            expected_sha256,
            expected_kind: None,
            version_timeout_ms: 2_000,
        }
    }
}

/// Verification report emitted by [`RuntimeBinaryVerifier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeBinaryReport {
    /// Configured executable path if supplied.
    pub configured_path: Option<PathBuf>,
    /// Expected pinned lowercase SHA-256 digest if supplied.
    pub expected_sha256: Option<String>,
    /// Observed lowercase SHA-256 digest of the opened executable if hashed safely.
    pub observed_sha256: Option<String>,
    /// Parsed OCI runtime kind when version interrogation executed and matched `crun` or `runc`.
    pub detected_kind: Option<OciRuntimeKind>,
    /// Trimmed single-line version banner returned by `--version` when executed.
    pub version_output: Option<String>,
    /// Overall verification classification.
    pub status: HostCapabilityStatus,
    /// Path, permission, ownership, digest, and version diagnostic evidence.
    pub evidence: Vec<String>,
    /// Explanation of verification result or failure.
    pub reason: String,
    /// Explicit statement of TOCTOU limits in P2A-M1 binary verification.
    pub toctou_note: String,
}

impl RuntimeBinaryReport {
    fn toctou_disclaimer() -> String {
        "Pre-flight path and SHA-256 verification does not prevent filesystem replacement before \
         subsequent execution; the P2A-M2 OCI driver must revalidate binary trust immediately prior \
         to each container launch and rely on root/trusted system installation ownership."
            .to_string()
    }
}

/// Options controlling a [`HostCapabilityProbe`] execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeConfig {
    /// Optional explicit OCI runtime binary configuration to verify (`--runtime-bin`).
    pub runtime_binary: Option<RuntimeBinaryConfig>,
    /// Optional enclave OCI runtime state directory path to inspect (`--state-dir`).
    pub state_dir: Option<PathBuf>,
    /// When `true` and process cgroup placement looks delegated, attempts to create and
    /// immediately remove a temporary child cgroup directory to actively test write delegation.
    /// Never modifies root or system-wide cgroup files.
    pub allow_active_cgroup_probe: bool,
}

/// Consolidated host prerequisite assessment (`P2A-M1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapabilityReport {
    /// Schema identifier for serialized JSON reports.
    pub schema_version: String,
    /// Platform OS/architecture/kernel details.
    pub platform_evidence: PlatformEvidence,
    /// Host OS/arch/kernel capability check.
    pub platform: HostCapability,
    /// User namespace prerequisite check.
    pub user_namespaces: HostCapability,
    /// Unified cgroup v2 prerequisite check.
    pub cgroups_v2: HostCapability,
    /// Network namespace prerequisite check.
    pub network_namespaces: HostCapability,
    /// Kernel seccomp filter availability check.
    pub seccomp: HostCapability,
    /// Runtime state directory safety check (when `--state-dir` is supplied).
    pub runtime_state_dir: Option<HostCapability>,
    /// Pinned OCI runtime binary verification report.
    pub runtime_binary: RuntimeBinaryReport,
    /// Explicit high-level summary distinguishing host prerequisites from full OCI qualification.
    pub summary_status: String,
    /// Always `true` in `P2A-M1` because actual workload isolation is qualified in later milestones.
    pub execution_qualification_pending: bool,
}

impl HostCapabilityReport {
    /// Returns `true` only when the Linux kernel/OS host prerequisites are non-blocking:
    /// `platform` is `Verified`, and `user_namespaces`, `cgroups_v2`, `network_namespaces`,
    /// and `seccomp` are all `Verified` or `ConfiguredUnverified`.
    ///
    /// Does NOT imply OCI workload isolation is verified or enforced.
    pub fn host_kernel_prerequisites_met(&self) -> bool {
        self.platform.status == HostCapabilityStatus::Verified
            && self.user_namespaces.status.is_non_blocking()
            && self.cgroups_v2.status.is_non_blocking()
            && self.network_namespaces.status.is_non_blocking()
            && self.seccomp.status.is_non_blocking()
    }

    /// Returns `true` ONLY when:
    /// 1. [`Self::host_kernel_prerequisites_met`] is `true`,
    /// 2. `runtime_binary.status` is [`HostCapabilityStatus::Verified`] (explicitly pinned & verified), and
    /// 3. `runtime_state_dir` was inspected and has status [`HostCapabilityStatus::Verified`].
    ///
    /// Note: Returning `true` establishes only that host prerequisites and binary/state setup
    /// checks passed — NOT that an OCI workload container has been launched or qualified.
    pub fn host_prerequisites_satisfied(&self) -> bool {
        self.host_kernel_prerequisites_met()
            && self.runtime_binary.status == HostCapabilityStatus::Verified
            && self
                .runtime_state_dir
                .as_ref()
                .is_some_and(|cap| cap.status == HostCapabilityStatus::Verified)
    }
}

/// Injectable environment paths and platform metadata enabling deterministic unit and adversarial
/// testing across Linux and non-Linux hosts without altering real host state.
#[derive(Debug, Clone)]
pub struct HostProbeEnvironment {
    /// Target OS string (`"linux"`, `"android"`, etc.).
    pub os: String,
    /// Target CPU architecture (`"x86_64"`, `"aarch64"`, etc.).
    pub arch: String,
    /// Explicit Android/Termux marker override (`true` if Termux/Android environment detected).
    pub is_android_or_termux: bool,
    /// Procfs root path (defaults to `/proc`).
    pub proc_root: PathBuf,
    /// Unified cgroup v2 root path (defaults to `/sys/fs/cgroup`).
    pub sysfs_cgroup_root: PathBuf,
    /// Subordinate UID table path (defaults to `/etc/subuid`).
    pub subuid_path: PathBuf,
    /// Subordinate GID table path (defaults to `/etc/subgid`).
    pub subgid_path: PathBuf,
    /// Explicit helper search directories for `newuidmap`/`newgidmap` (no `$PATH` resolution).
    pub helper_search_dirs: Vec<PathBuf>,
    /// UIDs accepted as owning trusted UID/GID mapping helpers (`[0]` in `system_default()`).
    pub helper_trusted_uids: BTreeSet<u32>,
    /// Current effective UID (`0` for root, non-zero for rootless user).
    pub effective_uid: u32,
    /// Current username used when matching `/etc/subuid` and `/etc/subgid` entries.
    pub effective_username: Option<String>,
    /// Whether systemd user-session manager socket/indicator (`XDG_RUNTIME_DIR/systemd/private`) exists.
    pub systemd_user_session_present: bool,
}

impl HostProbeEnvironment {
    /// Constructs a [`HostProbeEnvironment`] bound to the live operating system paths without
    /// reading `$PATH` for security-critical executables.
    pub fn system_default() -> Self {
        let is_android_or_termux = cfg!(target_os = "android")
            || std::env::consts::OS == "android"
            || std::env::var_os("TERMUX_VERSION").is_some()
            || std::env::var_os("ANDROID_ROOT").is_some()
            || std::env::var_os("ANDROID_DATA").is_some()
            || Path::new("/system/build.prop").exists()
            || Path::new("/data/data/com.termux").exists();

        let effective_uid = detect_effective_uid().unwrap_or(u32::MAX);

        let effective_username =
            resolve_username_safe(Path::new("/proc/self/loginuid"), effective_uid);

        let systemd_user_session_present = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .is_some_and(|dir| {
                dir.join("systemd").join("private").exists()
                    && (std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
                        || dir.join("bus").exists())
            });

        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            is_android_or_termux,
            proc_root: PathBuf::from("/proc"),
            sysfs_cgroup_root: PathBuf::from("/sys/fs/cgroup"),
            subuid_path: PathBuf::from("/etc/subuid"),
            subgid_path: PathBuf::from("/etc/subgid"),
            helper_search_dirs: EXPLICIT_UIDMAP_HELPER_DIRS
                .iter()
                .map(PathBuf::from)
                .collect(),
            helper_trusted_uids: [0].into_iter().collect(),
            effective_uid,
            effective_username,
            systemd_user_session_present,
        }
    }
}

/// Fail-closed host prerequisite prober (`P2A-M1`).
#[derive(Debug, Default, Clone, Copy)]
pub struct HostCapabilityProbe;

impl HostCapabilityProbe {
    /// Probes the current host using real system paths and `config`.
    pub fn probe(config: &ProbeConfig) -> Result<HostCapabilityReport> {
        let env = HostProbeEnvironment::system_default();
        Self::probe_with_env(config, &env)
    }

    /// Probes using an explicit [`HostProbeEnvironment`] (for deterministic testing).
    pub fn probe_with_env(
        config: &ProbeConfig,
        env: &HostProbeEnvironment,
    ) -> Result<HostCapabilityReport> {
        let (platform_evidence, platform) = probe_platform(env);

        let (user_namespaces, cgroups_v2, network_namespaces, seccomp) =
            if platform.status == HostCapabilityStatus::Verified {
                let userns = probe_user_namespaces(env);
                let cgroups = probe_cgroups_v2(env, config.allow_active_cgroup_probe);
                let netns = probe_network_namespaces(env, userns.status);
                let seccomp = probe_seccomp(env);
                (userns, cgroups, netns, seccomp)
            } else {
                let unsupported_reason =
                    format!("Linux kernel capability probe skipped: {}", platform.reason);
                (
                    HostCapability {
                        name: "user_namespaces".to_string(),
                        status: HostCapabilityStatus::Unsupported,
                        evidence: Vec::new(),
                        reason: unsupported_reason.clone(),
                    },
                    HostCapability {
                        name: "cgroups_v2".to_string(),
                        status: HostCapabilityStatus::Unsupported,
                        evidence: Vec::new(),
                        reason: unsupported_reason.clone(),
                    },
                    HostCapability {
                        name: "network_namespaces".to_string(),
                        status: HostCapabilityStatus::Unsupported,
                        evidence: Vec::new(),
                        reason: unsupported_reason.clone(),
                    },
                    HostCapability {
                        name: "seccomp".to_string(),
                        status: HostCapabilityStatus::Unsupported,
                        evidence: Vec::new(),
                        reason: unsupported_reason,
                    },
                )
            };

        let runtime_state_dir = config
            .state_dir
            .as_deref()
            .map(|dir| probe_runtime_state_dir(dir, env));

        let runtime_binary = match &config.runtime_binary {
            Some(bin_cfg) => RuntimeBinaryVerifier::verify_with_uid(bin_cfg, env.effective_uid),
            None => RuntimeBinaryReport {
                configured_path: None,
                expected_sha256: None,
                observed_sha256: None,
                detected_kind: None,
                version_output: None,
                status: HostCapabilityStatus::ConfiguredUnverified,
                evidence: Vec::new(),
                reason: "no --runtime-bin specified; OCI binary remains unconfigured/unverified"
                    .to_string(),
                toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
            },
        };

        let mut report = HostCapabilityReport {
            schema_version: HOST_PROBE_SCHEMA_VERSION.to_string(),
            platform_evidence,
            platform,
            user_namespaces,
            cgroups_v2,
            network_namespaces,
            seccomp,
            runtime_state_dir,
            runtime_binary,
            summary_status: String::new(),
            execution_qualification_pending: true,
        };

        report.summary_status = compute_summary_status(&report);
        Ok(report)
    }
}

fn compute_summary_status(report: &HostCapabilityReport) -> String {
    if report.platform.status == HostCapabilityStatus::Unsupported {
        return "UNSUPPORTED — NON-LINUX OR ANDROID/TERMUX TARGET CANNOT RUN LINUX OCI RUNTIME"
            .to_string();
    }
    if report.host_prerequisites_satisfied() {
        return "HOST PREREQUISITES PRESENT — OCI EXECUTION QUALIFICATION PENDING".to_string();
    }
    if !report.host_kernel_prerequisites_met()
        || report.runtime_binary.status == HostCapabilityStatus::Unavailable
        || report
            .runtime_state_dir
            .as_ref()
            .is_some_and(|s| s.status == HostCapabilityStatus::Unavailable)
    {
        return "UNAVAILABLE — REQUIRED HOST PREREQUISITES OR RUNTIME CHECKS FAILED".to_string();
    }
    "HOST KERNEL INDICATORS PRESENT — RUNTIME BINARY OR STATE DIR UNVERIFIED — OCI EXECUTION QUALIFICATION PENDING"
        .to_string()
}

/// Pin-first OCI runtime executable verifier (`crun` or `runc`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RuntimeBinaryVerifier;

impl RuntimeBinaryVerifier {
    /// Verifies an explicitly configured OCI runtime binary using the live process effective UID.
    pub fn verify(config: &RuntimeBinaryConfig) -> RuntimeBinaryReport {
        let euid = detect_effective_uid().unwrap_or(u32::MAX);
        Self::verify_with_uid(config, euid)
    }

    /// Verifies an explicitly configured OCI runtime binary against `expected_euid`.
    pub fn verify_with_uid(
        config: &RuntimeBinaryConfig,
        expected_euid: u32,
    ) -> RuntimeBinaryReport {
        verify_runtime_binary_inner(config, expected_euid)
    }
}

fn verify_runtime_binary_inner(
    config: &RuntimeBinaryConfig,
    expected_euid: u32,
) -> RuntimeBinaryReport {
    let mut evidence = Vec::new();
    let base_failure = |reason: String, evidence: Vec<String>| RuntimeBinaryReport {
        configured_path: Some(config.path.clone()),
        expected_sha256: config.expected_sha256.clone(),
        observed_sha256: None,
        detected_kind: None,
        version_output: None,
        status: HostCapabilityStatus::Unavailable,
        evidence,
        reason,
        toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
    };

    if !config.path.is_absolute() {
        return base_failure(
            format!(
                "runtime binary path `{}` must be an explicit absolute path (ambient $PATH discovery is forbidden)",
                config.path.display()
            ),
            evidence,
        );
    }

    if let Err(err) = validate_clean_abs_path(&config.path) {
        return base_failure(err.to_string(), evidence);
    }

    let Some(parent) = config.path.parent() else {
        return base_failure(
            format!(
                "runtime binary `{}` has no parent directory",
                config.path.display()
            ),
            evidence,
        );
    };

    if let Err(err) = check_no_intermediate_user_symlinks(parent) {
        return base_failure(
            format!(
                "ancestor symlink check failed for runtime binary `{}`: {err}",
                config.path.display()
            ),
            evidence,
        );
    }

    let parent_meta = match fs::symlink_metadata(parent) {
        Ok(m) => m,
        Err(e) => {
            return base_failure(
                format!(
                    "failed inspecting runtime parent directory `{}`: {e}",
                    parent.display()
                ),
                evidence,
            );
        }
    };
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return base_failure(
            format!(
                "runtime parent directory `{}` must be a real non-symlink directory",
                parent.display()
            ),
            evidence,
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let p_uid = parent_meta.uid();
        let p_mode = parent_meta.mode() & 0o7777;
        evidence.push(format!("parent_dir={}", parent.display()));
        evidence.push(format!("parent_uid={p_uid}"));
        evidence.push(format!("parent_mode={p_mode:04o}"));

        if p_uid != 0 && p_uid != expected_euid {
            return base_failure(
                format!(
                    "runtime parent directory `{}` owned by untrusted UID {p_uid} (expected 0 or {expected_euid})",
                    parent.display()
                ),
                evidence,
            );
        }
        if (p_mode & 0o022) != 0 {
            return base_failure(
                format!(
                    "runtime parent directory `{}` has group/world-writable mode {p_mode:04o}",
                    parent.display()
                ),
                evidence,
            );
        }
    }

    let mut file = match open_regular_file_path_nofollow(&config.path) {
        Ok(f) => f,
        Err(err) => {
            return base_failure(
                format!(
                    "cannot safely open runtime binary `{}` without following symlinks: {err}",
                    config.path.display()
                ),
                evidence,
            );
        }
    };

    let file_meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => {
            return base_failure(
                format!(
                    "failed inspecting runtime file descriptor `{}`: {e}",
                    config.path.display()
                ),
                evidence,
            );
        }
    };
    if !file_meta.is_file() {
        return base_failure(
            format!(
                "runtime binary `{}` is not a regular file",
                config.path.display()
            ),
            evidence,
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = file_meta.uid();
        let mode = file_meta.mode() & 0o7777;
        evidence.push(format!("binary_uid={uid}"));
        evidence.push(format!("binary_mode={mode:04o}"));

        if uid != 0 && uid != expected_euid {
            return base_failure(
                format!(
                    "runtime binary `{}` owned by untrusted UID {uid} (expected 0 or {expected_euid})",
                    config.path.display()
                ),
                evidence,
            );
        }
        if (mode & 0o022) != 0 {
            return base_failure(
                format!(
                    "runtime binary `{}` must not be group or world writable (mode {mode:04o})",
                    config.path.display()
                ),
                evidence,
            );
        }
        if (mode & 0o111) == 0 {
            return base_failure(
                format!(
                    "runtime binary `{}` is missing execute permissions (mode {mode:04o})",
                    config.path.display()
                ),
                evidence,
            );
        }
    }

    let (byte_len, observed_sha256, _) =
        match hash_opened_file_chunked(&mut file, STREAM_CHUNK_SIZE_BYTES) {
            Ok(v) => v,
            Err(err) => {
                return base_failure(
                    format!(
                        "failed hashing runtime binary `{}`: {err}",
                        config.path.display()
                    ),
                    evidence,
                );
            }
        };
    evidence.push(format!("binary_bytes={byte_len}"));
    evidence.push(format!("observed_sha256={observed_sha256}"));

    if byte_len == 0 {
        return RuntimeBinaryReport {
            configured_path: Some(config.path.clone()),
            expected_sha256: config.expected_sha256.clone(),
            observed_sha256: Some(observed_sha256),
            detected_kind: None,
            version_output: None,
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "runtime binary `{}` is empty (0 bytes)",
                config.path.display()
            ),
            toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
        };
    }

    let expected_sha256 = match &config.expected_sha256 {
        None => {
            return RuntimeBinaryReport {
                configured_path: Some(config.path.clone()),
                expected_sha256: None,
                observed_sha256: Some(observed_sha256),
                detected_kind: None,
                version_output: None,
                status: HostCapabilityStatus::ConfiguredUnverified,
                evidence,
                reason: "no trusted SHA-256 digest pin supplied; binary was NOT executed and remains unverified".to_string(),
                toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
            };
        }
        Some(pin) => {
            if !is_valid_sha256_hex(pin) {
                return RuntimeBinaryReport {
                    configured_path: Some(config.path.clone()),
                    expected_sha256: Some(pin.clone()),
                    observed_sha256: Some(observed_sha256),
                    detected_kind: None,
                    version_output: None,
                    status: HostCapabilityStatus::Unavailable,
                    evidence,
                    reason: format!(
                        "configured runtime SHA-256 pin `{pin}` is invalid (expected 64 lowercase hex characters)"
                    ),
                    toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
                };
            }
            pin
        }
    };

    if &observed_sha256 != expected_sha256 {
        return RuntimeBinaryReport {
            configured_path: Some(config.path.clone()),
            expected_sha256: Some(expected_sha256.clone()),
            observed_sha256: Some(observed_sha256.clone()),
            detected_kind: None,
            version_output: None,
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "runtime binary SHA-256 mismatch: expected {expected_sha256}, observed {observed_sha256}; refusing execution"
            ),
            toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
        };
    }

    // Digest matched the enterprise/operator pin. Interrogate version strictly under cleared env,
    // null stdin, bounded pipes, and finite timeout.
    let timeout = Duration::from_millis(config.version_timeout_ms.clamp(100, 10_000));
    let raw_version = match run_bounded_version_probe(&config.path, timeout) {
        Ok(text) => text,
        Err(err) => {
            return RuntimeBinaryReport {
                configured_path: Some(config.path.clone()),
                expected_sha256: Some(expected_sha256.clone()),
                observed_sha256: Some(observed_sha256),
                detected_kind: None,
                version_output: None,
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!("runtime version check failed: {err}"),
                toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
            };
        }
    };

    let (kind, semver, first_line) = match parse_oci_runtime_version(&raw_version) {
        Ok(parsed) => parsed,
        Err(err) => {
            return RuntimeBinaryReport {
                configured_path: Some(config.path.clone()),
                expected_sha256: Some(expected_sha256.clone()),
                observed_sha256: Some(observed_sha256),
                detected_kind: None,
                version_output: Some(truncate_single_line(&raw_version, 256)),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: err.to_string(),
                toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
            };
        }
    };

    evidence.push(format!("detected_kind={}", kind.as_str()));
    evidence.push(format!(
        "detected_version={}.{}.{}",
        semver.0, semver.1, semver.2
    ));

    if let Some(expected_kind) = config.expected_kind {
        if kind != expected_kind {
            return RuntimeBinaryReport {
                configured_path: Some(config.path.clone()),
                expected_sha256: Some(expected_sha256.clone()),
                observed_sha256: Some(observed_sha256),
                detected_kind: Some(kind),
                version_output: Some(first_line),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!(
                    "expected OCI runtime kind `{}`, found `{}`",
                    expected_kind.as_str(),
                    kind.as_str()
                ),
                toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
            };
        }
    }

    let min_ver = match kind {
        OciRuntimeKind::Crun => MIN_CRUN_VERSION,
        OciRuntimeKind::Runc => MIN_RUNC_VERSION,
    };
    if semver < min_ver {
        return RuntimeBinaryReport {
            configured_path: Some(config.path.clone()),
            expected_sha256: Some(expected_sha256.clone()),
            observed_sha256: Some(observed_sha256),
            detected_kind: Some(kind),
            version_output: Some(first_line),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "{} version {}.{}.{} is below minimum supported {}.{}.{}",
                kind.as_str(),
                semver.0,
                semver.1,
                semver.2,
                min_ver.0,
                min_ver.1,
                min_ver.2
            ),
            toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
        };
    }

    RuntimeBinaryReport {
        configured_path: Some(config.path.clone()),
        expected_sha256: Some(expected_sha256.clone()),
        observed_sha256: Some(observed_sha256),
        detected_kind: Some(kind),
        version_output: Some(first_line),
        status: HostCapabilityStatus::Verified,
        evidence,
        reason: format!(
            "pinned {} {}.{}.{} binary verified cleanly against trusted SHA-256 and installation safety checks",
            kind.as_str(),
            semver.0,
            semver.1,
            semver.2
        ),
        toctou_note: RuntimeBinaryReport::toctou_disclaimer(),
    }
}

fn probe_platform(env: &HostProbeEnvironment) -> (PlatformEvidence, HostCapability) {
    let osrelease_path = env.proc_root.join("sys/kernel/osrelease");
    let kernel_release = read_probe_text_optional(&osrelease_path, MAX_PROBE_SYSCTL_BYTES)
        .ok()
        .flatten()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut evidence = vec![
        format!("os={}", env.os),
        format!("arch={}", env.arch),
        format!("is_android_or_termux={}", env.is_android_or_termux),
    ];
    if let Some(rel) = &kernel_release {
        evidence.push(format!("kernel_release={rel}"));
    }

    let plat_ev = PlatformEvidence {
        os: env.os.clone(),
        arch: env.arch.clone(),
        is_android_or_termux: env.is_android_or_termux,
        kernel_release: kernel_release.clone(),
    };

    if env.is_android_or_termux || env.os == "android" {
        return (
            plat_ev,
            HostCapability {
                name: "platform".to_string(),
                status: HostCapabilityStatus::Unsupported,
                evidence,
                reason: "Android/Termux lacks upstream Linux rootless cgroup v2, userns, and OCI runtime support".to_string(),
            },
        );
    }

    if env.os != "linux" {
        return (
            plat_ev,
            HostCapability {
                name: "platform".to_string(),
                status: HostCapabilityStatus::Unsupported,
                evidence,
                reason: format!(
                    "unsupported operating system `{}` (requires `linux`)",
                    env.os
                ),
            },
        );
    }

    if env.arch != "x86_64" && env.arch != "aarch64" {
        return (
            plat_ev,
            HostCapability {
                name: "platform".to_string(),
                status: HostCapabilityStatus::Unsupported,
                evidence,
                reason: format!(
                    "unsupported architecture `{}` (Phase 2-A supports `x86_64` and `aarch64`)",
                    env.arch
                ),
            },
        );
    }

    match kernel_release.as_deref().and_then(parse_kernel_major_minor) {
        Some(ver) if ver >= MIN_LINUX_KERNEL => (
            plat_ev,
            HostCapability {
                name: "platform".to_string(),
                status: HostCapabilityStatus::Verified,
                evidence,
                reason: format!(
                    "supported Linux {} target verified (kernel {}.{})",
                    env.arch, ver.0, ver.1
                ),
            },
        ),
        Some(ver) => (
            plat_ev,
            HostCapability {
                name: "platform".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!(
                    "Linux kernel {}.{} is below minimum Phase 2-A baseline {}.{}",
                    ver.0, ver.1, MIN_LINUX_KERNEL.0, MIN_LINUX_KERNEL.1
                ),
            },
        ),
        None => (
            plat_ev,
            HostCapability {
                name: "platform".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!(
                    "unable to read or parse kernel release from `{}`",
                    osrelease_path.display()
                ),
            },
        ),
    }
}

fn probe_user_namespaces(env: &HostProbeEnvironment) -> HostCapability {
    let mut evidence = Vec::new();
    let max_userns_path = env.proc_root.join("sys/user/max_user_namespaces");
    let max_userns = match read_probe_u64_required(&max_userns_path) {
        Ok(v) => v,
        Err(msg) => {
            return HostCapability {
                name: "user_namespaces".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    };
    evidence.push(format!("user.max_user_namespaces={max_userns}"));
    if max_userns == 0 {
        return HostCapability {
            name: "user_namespaces".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: "user.max_user_namespaces is 0 (user namespaces disabled)".to_string(),
        };
    }

    let unpriv_clone_path = env.proc_root.join("sys/kernel/unprivileged_userns_clone");
    match read_probe_u64_optional(&unpriv_clone_path) {
        Ok(Some(v)) => {
            evidence.push(format!("kernel.unprivileged_userns_clone={v}"));
            if v == 0 {
                return HostCapability {
                    name: "user_namespaces".to_string(),
                    status: HostCapabilityStatus::Unavailable,
                    evidence,
                    reason: "kernel.unprivileged_userns_clone is 0 (unprivileged user namespaces disabled)".to_string(),
                };
            }
        }
        Ok(None) => {}
        Err(msg) => {
            return HostCapability {
                name: "user_namespaces".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    }

    let apparmor_restrict_path = env
        .proc_root
        .join("sys/kernel/apparmor_restrict_unprivileged_userns");
    if let Ok(Some(v)) = read_probe_u64_optional(&apparmor_restrict_path) {
        evidence.push(format!("kernel.apparmor_restrict_unprivileged_userns={v}"));
    }

    // Rootless non-root hosts require newuidmap/newgidmap and subordinate IDs for multi-UID mapping.
    if env.effective_uid != 0 {
        for helper in ["newuidmap", "newgidmap"] {
            match find_explicit_safe_helper(
                &env.helper_search_dirs,
                helper,
                &env.helper_trusted_uids,
            ) {
                Ok(found) => evidence.push(format!("{helper}={}", found.display())),
                Err(reason) => {
                    return HostCapability {
                        name: "user_namespaces".to_string(),
                        status: HostCapabilityStatus::Unavailable,
                        evidence,
                        reason,
                    };
                }
            }
        }

        for (label, table_path) in [("subuid", &env.subuid_path), ("subgid", &env.subgid_path)] {
            match check_subid_mapping_exists(
                table_path,
                env.effective_uid,
                env.effective_username.as_deref(),
            ) {
                Ok(count) => evidence.push(format!("{label}_range_count={count}")),
                Err(reason) => {
                    return HostCapability {
                        name: "user_namespaces".to_string(),
                        status: HostCapabilityStatus::Unavailable,
                        evidence,
                        reason,
                    };
                }
            }
        }
    } else {
        evidence.push("effective_uid=0".to_string());
    }

    HostCapability {
        name: "user_namespaces".to_string(),
        status: HostCapabilityStatus::ConfiguredUnverified,
        evidence,
        reason: "user namespace kernel indicators and mapping prerequisites present; active clone(CLONE_NEWUSER) execution is unverified in P2A-M1".to_string(),
    }
}

fn probe_cgroups_v2(env: &HostProbeEnvironment, allow_active_cgroup_probe: bool) -> HostCapability {
    let mut evidence = Vec::new();
    let root = &env.sysfs_cgroup_root;

    let root_meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) => {
            return HostCapability {
                name: "cgroups_v2".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!("cannot inspect `{}`: {e}", root.display()),
            };
        }
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return HostCapability {
            name: "cgroups_v2".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "cgroup root `{}` is not a real non-symlink directory",
                root.display()
            ),
        };
    }

    let mounts_path = env.proc_root.join("self/mounts");
    let mounts_text = match read_probe_text_required(&mounts_path, MAX_PROBE_TABLE_BYTES) {
        Ok(s) => s,
        Err(msg) => {
            return HostCapability {
                name: "cgroups_v2".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    };

    if !mounts_has_cgroup2_at_or_any(&mounts_text, root) {
        return HostCapability {
            name: "cgroups_v2".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "unified cgroup2 filesystem mount not found in `{}`",
                mounts_path.display()
            ),
        };
    }
    evidence.push("cgroup2_mount=present".to_string());

    let root_controllers_path = root.join("cgroup.controllers");
    let root_controllers = match read_controller_set(&root_controllers_path) {
        Ok(set) => set,
        Err(msg) => {
            return HostCapability {
                name: "cgroups_v2".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    };
    let mut sorted_root: Vec<&str> = root_controllers.iter().map(String::as_str).collect();
    sorted_root.sort_unstable();
    evidence.push(format!("root_controllers={}", sorted_root.join(" ")));

    for req in ["cpu", "memory", "pids"] {
        if !root_controllers.contains(req) {
            return HostCapability {
                name: "cgroups_v2".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!(
                    "unified cgroup v2 root `{}` is missing required `{req}` controller",
                    root_controllers_path.display()
                ),
            };
        }
    }

    let proc_cgroup_path = env.proc_root.join("self/cgroup");
    let proc_cgroup_text = match read_probe_text_required(&proc_cgroup_path, MAX_PROBE_SYSCTL_BYTES)
    {
        Ok(s) => s,
        Err(msg) => {
            return HostCapability {
                name: "cgroups_v2".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    };

    let rel_cgroup = match parse_unified_cgroup_rel_path(&proc_cgroup_text) {
        Ok(p) => p,
        Err(msg) => {
            return HostCapability {
                name: "cgroups_v2".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    };
    evidence.push(format!("process_cgroup={rel_cgroup}"));
    evidence.push(format!(
        "systemd_user_session={}",
        env.systemd_user_session_present
    ));

    let own_cgroup_dir = if rel_cgroup == "/" {
        root.clone()
    } else {
        root.join(rel_cgroup.trim_start_matches('/'))
    };

    if !own_cgroup_dir.is_dir() {
        return HostCapability {
            name: "cgroups_v2".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "process cgroup directory `{}` does not exist under cgroup v2 root",
                own_cgroup_dir.display()
            ),
        };
    }

    let own_controllers_path = own_cgroup_dir.join("cgroup.controllers");
    match read_controller_set(&own_controllers_path) {
        Ok(own_set) => {
            let mut sorted: Vec<&str> = own_set.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            evidence.push(format!("process_cgroup_controllers={}", sorted.join(" ")));
            for req in ["cpu", "memory", "pids"] {
                if !own_set.contains(req) {
                    return HostCapability {
                        name: "cgroups_v2".to_string(),
                        status: HostCapabilityStatus::Unavailable,
                        evidence,
                        reason: format!(
                            "process cgroup `{}` lacks delegated `{req}` controller (check systemd Delegate=yes or user slice delegation)",
                            own_cgroup_dir.display()
                        ),
                    };
                }
            }
        }
        Err(msg) => {
            return HostCapability {
                name: "cgroups_v2".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    }

    if allow_active_cgroup_probe && rel_cgroup != "/" {
        match test_transient_child_cgroup(&own_cgroup_dir) {
            Ok(child_name) => {
                evidence.push(format!("active_child_cgroup_probe=cleaned:{child_name}"));
                return HostCapability {
                    name: "cgroups_v2".to_string(),
                    status: HostCapabilityStatus::Verified,
                    evidence,
                    reason: "unified cgroup v2 verified with required cpu/memory/pids controllers and writable delegated child-cgroup probe".to_string(),
                };
            }
            Err(msg) => {
                return HostCapability {
                    name: "cgroups_v2".to_string(),
                    status: HostCapabilityStatus::Unavailable,
                    evidence,
                    reason: msg,
                };
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = fs::symlink_metadata(&own_cgroup_dir) {
            let owner = meta.uid();
            evidence.push(format!("process_cgroup_uid={owner}"));
            if owner != env.effective_uid && env.effective_uid != 0 {
                return HostCapability {
                    name: "cgroups_v2".to_string(),
                    status: HostCapabilityStatus::Unavailable,
                    evidence,
                    reason: format!(
                        "process cgroup `{}` is owned by UID {owner} rather than effective UID {} (user delegation unavailable)",
                        own_cgroup_dir.display(),
                        env.effective_uid
                    ),
                };
            }
        }
    }

    HostCapability {
        name: "cgroups_v2".to_string(),
        status: HostCapabilityStatus::ConfiguredUnverified,
        evidence,
        reason: "unified cgroup v2 and cpu/memory/pids controllers observed in process cgroup; active workload cgroup enforcement remains unverified in P2A-M1".to_string(),
    }
}

fn test_transient_child_cgroup(own_cgroup_dir: &Path) -> std::result::Result<String, String> {
    if let Ok(m) = fs::symlink_metadata(own_cgroup_dir) {
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(format!(
                "process cgroup `{}` is symlink or non-directory",
                own_cgroup_dir.display()
            ));
        }
    }
    let mut entropy = [0u8; 6];
    getrandom::fill(&mut entropy).map_err(|e| format!("getrandom failed for cgroup probe: {e}"))?;
    let child_name = format!("oort-cgroup-probe-{}", hex::encode(entropy));
    let child_path = own_cgroup_dir.join(&child_name);

    fs::create_dir(&child_path).map_err(|e| {
        format!(
            "cannot create writable delegated child cgroup `{}`: {e}",
            child_path.display()
        )
    })?;

    struct CgroupChildGuard(PathBuf);
    impl Drop for CgroupChildGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir(&self.0);
        }
    }
    let _guard = CgroupChildGuard(child_path.clone());

    let child_meta = fs::symlink_metadata(&child_path)
        .map_err(|e| format!("cannot stat child cgroup `{}`: {e}", child_path.display()))?;
    if child_meta.file_type().is_symlink() || !child_meta.is_dir() {
        return Err(format!(
            "created child cgroup `{}` is not a regular directory",
            child_path.display()
        ));
    }

    Ok(child_name)
}

fn probe_network_namespaces(
    env: &HostProbeEnvironment,
    userns_status: HostCapabilityStatus,
) -> HostCapability {
    let mut evidence = Vec::new();
    let netns_path = env.proc_root.join("self/ns/net");

    // `/proc/self/ns/net` is normally a kernel procfs magic symlink (`net:[inode]`).
    if fs::symlink_metadata(&netns_path).is_err() {
        return HostCapability {
            name: "network_namespaces".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "network namespace procfs entry `{}` is missing",
                netns_path.display()
            ),
        };
    }
    evidence.push(format!("proc_net_ns={}", netns_path.display()));

    let max_netns_path = env.proc_root.join("sys/user/max_net_namespaces");
    match read_probe_u64_optional(&max_netns_path) {
        Ok(Some(v)) => {
            evidence.push(format!("user.max_net_namespaces={v}"));
            if v == 0 {
                return HostCapability {
                    name: "network_namespaces".to_string(),
                    status: HostCapabilityStatus::Unavailable,
                    evidence,
                    reason: "user.max_net_namespaces is 0 (network namespaces disabled)"
                        .to_string(),
                };
            }
        }
        Ok(None) => {}
        Err(msg) => {
            return HostCapability {
                name: "network_namespaces".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    }

    if env.effective_uid != 0 && userns_status == HostCapabilityStatus::Unavailable {
        return HostCapability {
            name: "network_namespaces".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: "rootless isolated network namespaces require available user namespaces"
                .to_string(),
        };
    }

    HostCapability {
        name: "network_namespaces".to_string(),
        status: HostCapabilityStatus::ConfiguredUnverified,
        evidence,
        reason: "network namespace procfs indicator exists, but active CLONE_NEWNET isolation enforcement is unverified in P2A-M1".to_string(),
    }
}

fn probe_seccomp(env: &HostProbeEnvironment) -> HostCapability {
    let mut evidence = Vec::new();
    let status_path = env.proc_root.join("self/status");
    let status_text = match read_probe_text_required(&status_path, MAX_PROBE_SYSCTL_BYTES) {
        Ok(s) => s,
        Err(msg) => {
            return HostCapability {
                name: "seccomp".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: msg,
            };
        }
    };

    let mut seccomp_mode: Option<String> = None;
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Seccomp:") {
            seccomp_mode = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("Seccomp_filters:") {
            evidence.push(format!("proc_seccomp_filters={}", rest.trim()));
        }
    }

    let Some(mode) = seccomp_mode else {
        return HostCapability {
            name: "seccomp".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "`Seccomp:` field absent from `{}` (kernel CONFIG_SECCOMP unsupported)",
                status_path.display()
            ),
        };
    };
    evidence.push(format!("proc_seccomp_mode={mode}"));

    let actions_path = env.proc_root.join("sys/kernel/seccomp/actions_avail");
    let actions = match read_probe_text_required(&actions_path, MAX_PROBE_SYSCTL_BYTES) {
        Ok(s) => s,
        Err(msg) => {
            return HostCapability {
                name: "seccomp".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!("CONFIG_SECCOMP_FILTER indicator unreadable: {msg}"),
            };
        }
    };

    let action_tokens: BTreeSet<&str> = actions.split_ascii_whitespace().collect();
    let mut sorted_actions: Vec<&str> = action_tokens.iter().copied().collect();
    sorted_actions.sort_unstable();
    evidence.push(format!(
        "seccomp_actions_avail={}",
        sorted_actions.join(" ")
    ));

    if !action_tokens.contains("errno")
        || (!action_tokens.contains("kill_process") && !action_tokens.contains("kill"))
    {
        return HostCapability {
            name: "seccomp".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "`{}` missing required `errno` and `kill_process`/`kill` seccomp filter actions",
                actions_path.display()
            ),
        };
    }

    HostCapability {
        name: "seccomp".to_string(),
        status: HostCapabilityStatus::ConfiguredUnverified,
        evidence,
        reason: "kernel CONFIG_SECCOMP and filter actions observed; does not establish active OCI container seccomp enforcement".to_string(),
    }
}

fn probe_runtime_state_dir(dir: &Path, env: &HostProbeEnvironment) -> HostCapability {
    let mut evidence = vec![format!("state_dir={}", dir.display())];

    if let Err(err) = validate_clean_state_dir_path(dir) {
        return HostCapability {
            name: "runtime_state_dir".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: err.to_string(),
        };
    }

    if let Err(err) = check_no_intermediate_user_symlinks(dir) {
        return HostCapability {
            name: "runtime_state_dir".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!("ancestor symlink check failed for state directory: {err}"),
        };
    }

    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return HostCapability {
                name: "runtime_state_dir".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!(
                    "runtime state directory `{}` does not exist (probe is read-only)",
                    dir.display()
                ),
            };
        }
        Err(e) => {
            return HostCapability {
                name: "runtime_state_dir".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!("failed inspecting state directory `{}`: {e}", dir.display()),
            };
        }
    };

    if meta.file_type().is_symlink() || !meta.is_dir() {
        return HostCapability {
            name: "runtime_state_dir".to_string(),
            status: HostCapabilityStatus::Unavailable,
            evidence,
            reason: format!(
                "runtime state path `{}` must be a regular non-symlink directory",
                dir.display()
            ),
        };
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = meta.uid();
        let mode = meta.mode() & 0o7777;
        evidence.push(format!("uid={uid}"));
        evidence.push(format!("mode={mode:04o}"));

        if uid != env.effective_uid {
            return HostCapability {
                name: "runtime_state_dir".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!(
                    "runtime state directory `{}` owned by UID {uid} (expected effective UID {})",
                    dir.display(),
                    env.effective_uid
                ),
            };
        }
        if mode != 0o700 {
            return HostCapability {
                name: "runtime_state_dir".to_string(),
                status: HostCapabilityStatus::Unavailable,
                evidence,
                reason: format!(
                    "runtime state directory `{}` must have strict 0700 permissions (found {mode:04o})",
                    dir.display()
                ),
            };
        }
    }

    let mounts_path = env.proc_root.join("self/mounts");
    if let Ok(Some(mounts_text)) = read_probe_text_optional(&mounts_path, MAX_PROBE_TABLE_BYTES) {
        if let Some(fs_type) = longest_matching_mount_fstype(&mounts_text, dir) {
            evidence.push(format!("mount_fstype={fs_type}"));
            if UNSUPPORTED_STATE_DIR_FS_TYPES.contains(&fs_type.as_str()) {
                return HostCapability {
                    name: "runtime_state_dir".to_string(),
                    status: HostCapabilityStatus::Unavailable,
                    evidence,
                    reason: format!(
                        "runtime state directory `{}` resides on unsupported network/remote filesystem `{fs_type}`",
                        dir.display()
                    ),
                };
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = env;
        HostCapability {
            name: "runtime_state_dir".to_string(),
            status: HostCapabilityStatus::Unsupported,
            evidence,
            reason: "POSIX private state directory mode/ownership verification requires Unix"
                .to_string(),
        }
    }

    #[cfg(unix)]
    HostCapability {
        name: "runtime_state_dir".to_string(),
        status: HostCapabilityStatus::Verified,
        evidence,
        reason: "private runtime state directory verified (non-symlink, owner-only 0700, local filesystem checks passed)".to_string(),
    }
}

fn find_explicit_safe_helper(
    search_dirs: &[PathBuf],
    helper_name: &str,
    trusted_uids: &BTreeSet<u32>,
) -> std::result::Result<PathBuf, String> {
    for dir in search_dirs {
        let candidate = dir.join(helper_name);
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        if check_no_intermediate_user_symlinks(dir).is_err() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let uid = meta.uid();
            let mode = meta.mode() & 0o7777;
            if !trusted_uids.contains(&uid) || (mode & 0o022) != 0 || (mode & 0o111) == 0 {
                continue;
            }
        }
        #[cfg(not(unix))]
        let _ = trusted_uids;
        if open_regular_file_path_nofollow(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "required rootless mapping helper `{helper_name}` not found in verified explicit system paths"
    ))
}

fn detect_effective_uid() -> Option<u32> {
    if let Ok(Some(status)) =
        read_probe_text_optional(Path::new("/proc/self/status"), MAX_PROBE_SYSCTL_BYTES)
    {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid_str) = rest.split_ascii_whitespace().nth(1) {
                    if let Ok(uid) = euid_str.parse::<u32>() {
                        return Some(uid);
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(tmp) = tempfile::NamedTempFile::new() {
            if let Ok(meta) = tmp.as_file().metadata() {
                return Some(meta.uid());
            }
        }
    }

    None
}

fn check_subid_mapping_exists(
    path: &Path,
    effective_uid: u32,
    effective_username: Option<&str>,
) -> std::result::Result<u64, String> {
    let text = read_regular_table_nofollow(path, MAX_PROBE_TABLE_BYTES)
        .map_err(|e| format!("failed reading `{}`: {e}", path.display()))?;
    let uid_str = effective_uid.to_string();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split(':');
        let Some(owner) = parts.next() else {
            continue;
        };
        let Some(start_str) = parts.next() else {
            continue;
        };
        let Some(count_str) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        let matches_owner =
            owner == uid_str || effective_username.is_some_and(|name| owner == name);
        if !matches_owner {
            continue;
        }
        let Ok(_start) = start_str.parse::<u64>() else {
            continue;
        };
        let Ok(count) = count_str.parse::<u64>() else {
            continue;
        };
        if count > 0 {
            return Ok(count);
        }
    }

    Err(format!(
        "no non-empty subordinate ID range found for UID {effective_uid}{} in `{}`",
        effective_username
            .map(|u| format!(" / user `{u}`"))
            .unwrap_or_default(),
        path.display()
    ))
}

fn resolve_username_safe(loginuid_path: &Path, effective_uid: u32) -> Option<String> {
    // Only use standard environment hints when matching our own already-obtained effective UID.
    // Never elevate privilege from this name; `check_subid_mapping_exists` also checks numeric UID.
    let _ = (loginuid_path, effective_uid);
    std::env::var("USER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains([':', '\n', '\r', '\0']))
}

fn read_regular_table_nofollow(
    path: &Path,
    max_bytes: usize,
) -> std::result::Result<String, String> {
    let file = open_regular_file_path_nofollow(path).map_err(|e| e.to_string())?;
    let bytes = read_bounded_from_reader(
        file,
        &path.display().to_string(),
        max_bytes,
        None,
        BoundedReadKind::DsseEnvelope,
    )
    .map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| format!("non-UTF-8 content in `{}`: {e}", path.display()))
}

fn read_probe_text_optional(
    path: &Path,
    max_bytes: usize,
) -> std::result::Result<Option<String>, String> {
    match fs::File::open(path) {
        Ok(file) => {
            let bytes = read_bounded_from_reader(
                file,
                &path.display().to_string(),
                max_bytes,
                None,
                BoundedReadKind::ActiveDeployment,
            )
            .map_err(|e| e.to_string())?;
            let text = String::from_utf8(bytes)
                .map_err(|e| format!("non-UTF-8 content in `{}`: {e}", path.display()))?;
            Ok(Some(text))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed reading `{}`: {e}", path.display())),
    }
}

fn read_probe_text_required(path: &Path, max_bytes: usize) -> std::result::Result<String, String> {
    match read_probe_text_optional(path, max_bytes)? {
        Some(text) => Ok(text),
        None => Err(format!(
            "required host file `{}` does not exist",
            path.display()
        )),
    }
}

fn read_probe_u64_required(path: &Path) -> std::result::Result<u64, String> {
    let text = read_probe_text_required(path, MAX_PROBE_SYSCTL_BYTES)?;
    text.trim()
        .parse::<u64>()
        .map_err(|e| format!("invalid integer value in `{}`: {e}", path.display()))
}

fn read_probe_u64_optional(path: &Path) -> std::result::Result<Option<u64>, String> {
    match read_probe_text_optional(path, MAX_PROBE_SYSCTL_BYTES)? {
        Some(text) => text
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|e| format!("invalid integer value in `{}`: {e}", path.display())),
        None => Ok(None),
    }
}

fn read_controller_set(path: &Path) -> std::result::Result<BTreeSet<String>, String> {
    let text = read_probe_text_required(path, MAX_PROBE_SYSCTL_BYTES)?;
    Ok(text.split_ascii_whitespace().map(str::to_string).collect())
}

fn parse_unified_cgroup_rel_path(text: &str) -> std::result::Result<String, String> {
    for line in text.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(id) = parts.next() else { continue };
        let Some(subsystems) = parts.next() else {
            continue;
        };
        let Some(path) = parts.next() else { continue };
        if id == "0" && subsystems.is_empty() {
            let trimmed = path.trim();
            if trimmed.is_empty()
                || !trimmed.starts_with('/')
                || trimmed.contains('\0')
                || trimmed.split('/').any(|seg| seg == "..")
            {
                return Err(format!("unsafe or malformed cgroup v2 path `{trimmed}`"));
            }
            return Ok(trimmed.to_string());
        }
    }
    Err("process is not placed inside a unified `0::` cgroup v2 hierarchy".to_string())
}

fn mounts_has_cgroup2_at_or_any(mounts_text: &str, expected_root: &Path) -> bool {
    let expected = expected_root.to_string_lossy();
    for line in mounts_text.lines() {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() >= 3 && fields[2] == "cgroup2" {
            let mp = decode_mount_escapes(fields[1]);
            if mp == expected || mp == "/sys/fs/cgroup" {
                return true;
            }
        }
    }
    false
}

fn longest_matching_mount_fstype(mounts_text: &str, target: &Path) -> Option<String> {
    let canonical = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let target_str = canonical.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_fstype: Option<String> = None;

    for line in mounts_text.lines() {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() < 3 {
            continue;
        }
        let mp = decode_mount_escapes(fields[1]);
        let matches = mp == "/"
            || target_str == mp
            || target_str
                .strip_prefix(&mp)
                .is_some_and(|rest| rest.starts_with('/'));
        if matches && mp.len() >= best_len {
            best_len = mp.len();
            best_fstype = Some(fields[2].to_string());
        }
    }
    best_fstype
}

fn decode_mount_escapes(s: &str) -> String {
    s.replace("\\040", " ").replace("\\011", "\t")
}

fn parse_kernel_major_minor(rel: &str) -> Option<(u64, u64)> {
    let mut parts = rel.trim().split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor_raw = parts.next()?;
    let minor_digits: String = minor_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if minor_digits.is_empty() {
        return None;
    }
    let minor = minor_digits.parse::<u64>().ok()?;
    Some((major, minor))
}

fn validate_clean_abs_path(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(NsepError::UnsafePath(
            "runtime path cannot be empty or contain NUL".to_string(),
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir | Component::CurDir => {
                return Err(NsepError::UnsafePath(format!(
                    "runtime path `{}` must not contain `.` or `..` components",
                    path.display()
                )));
            }
            Component::RootDir | Component::Prefix(_) | Component::Normal(_) => {}
        }
    }
    Ok(())
}

fn validate_clean_state_dir_path(path: &Path) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') {
        return Err(NsepError::UnsafePath(
            "state directory path cannot be empty or contain NUL".to_string(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(NsepError::UnsafePath(format!(
                "state directory path `{}` must not contain `..` traversal components",
                path.display()
            )));
        }
    }
    Ok(())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn run_bounded_version_probe(path: &Path, timeout: Duration) -> Result<String> {
    let mut child = Command::new(path)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            NsepError::RuntimeError(format!("failed spawning `{}`: {e}", path.display()))
        })?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| NsepError::RuntimeError("runtime stdout pipe missing".to_string()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| NsepError::RuntimeError("runtime stderr pipe missing".to_string()))?;

    let out_handle =
        thread::spawn(move || read_pipe_bounded(stdout_pipe, MAX_VERSION_OUTPUT_BYTES));
    let err_handle =
        thread::spawn(move || read_pipe_bounded(stderr_pipe, MAX_VERSION_OUTPUT_BYTES));

    let start = Instant::now();
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|e| NsepError::RuntimeError(format!("waiting on runtime failed: {e}")))?
        {
            break status;
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            // Do not join reader threads on timeout: a descendant process may still hold the
            // write end of inherited pipes open after the direct child receives SIGKILL.
            drop(out_handle);
            drop(err_handle);
            return Err(NsepError::RuntimeError(format!(
                "runtime `--version` timed out after {} ms",
                timeout.as_millis()
            )));
        }
        thread::sleep(Duration::from_millis(10));
    };

    let stdout_bytes = out_handle
        .join()
        .map_err(|_| NsepError::RuntimeError("stdout reader thread panicked".to_string()))??;
    let stderr_bytes = err_handle
        .join()
        .map_err(|_| NsepError::RuntimeError("stderr reader thread panicked".to_string()))??;

    if !status.success() {
        let err_snippet = String::from_utf8_lossy(&stderr_bytes);
        return Err(NsepError::RuntimeError(format!(
            "runtime `--version` exited with status {:?}: {}",
            status.code(),
            truncate_single_line(&err_snippet, 200)
        )));
    }

    let text = if stdout_bytes.is_empty() {
        String::from_utf8(stderr_bytes)
    } else {
        String::from_utf8(stdout_bytes)
    }
    .map_err(|e| NsepError::RuntimeError(format!("runtime version output is not UTF-8: {e}")))?;

    Ok(text)
}

fn read_pipe_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512);
    (&mut reader)
        .take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(NsepError::RuntimeError(format!(
            "runtime `--version` output exceeded {max_bytes} byte limit"
        )));
    }
    Ok(buf)
}

fn parse_oci_runtime_version(raw: &str) -> Result<(OciRuntimeKind, (u64, u64, u64), String)> {
    let first_line = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| {
            NsepError::RuntimeError("runtime `--version` emitted empty output".to_string())
        })?;

    let mut tokens = first_line.split_ascii_whitespace();
    let kind_tok = tokens.next().ok_or_else(|| {
        NsepError::RuntimeError("missing runtime binary name in version output".to_string())
    })?;
    let ver_kw = tokens.next().ok_or_else(|| {
        NsepError::RuntimeError("missing `version` keyword in version output".to_string())
    })?;
    let ver_tok = tokens.next().ok_or_else(|| {
        NsepError::RuntimeError("missing semver token in version output".to_string())
    })?;

    if ver_kw != "version" {
        return Err(NsepError::RuntimeError(format!(
            "unexpected version banner `{}`",
            truncate_single_line(first_line, 128)
        )));
    }

    let kind = match kind_tok {
        "crun" => OciRuntimeKind::Crun,
        "runc" => OciRuntimeKind::Runc,
        other => {
            return Err(NsepError::RuntimeError(format!(
                "unsupported OCI runtime identity `{other}` (expected `crun` or `runc`)"
            )));
        }
    };

    let semver = parse_semver_triple(ver_tok).ok_or_else(|| {
        NsepError::RuntimeError(format!(
            "unrecognized semantic version `{ver_tok}` in runtime output"
        ))
    })?;

    Ok((kind, semver, truncate_single_line(first_line, 256)))
}

fn parse_semver_triple(token: &str) -> Option<(u64, u64, u64)> {
    let core = token
        .trim()
        .trim_start_matches('v')
        .split(['-', '+', '~'])
        .next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = match parts.next() {
        Some(p) => p.parse::<u64>().ok()?,
        None => 0,
    };
    Some((major, minor, patch))
}

fn truncate_single_line(s: &str, max_chars: usize) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    let mut out = String::new();
    for (idx, ch) in line.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    struct MockLinuxHost {
        _tmp: TempDir,
        root: PathBuf,
        env: HostProbeEnvironment,
        state_dir: PathBuf,
        bin_path: PathBuf,
        bin_sha256: String,
    }

    fn find_posix_shell() -> String {
        for candidate in [
            "/bin/sh",
            "/usr/bin/sh",
            "/data/data/com.termux/files/usr/bin/sh",
            "/system/bin/sh",
        ] {
            if Path::new(candidate).exists() {
                return candidate.to_string();
            }
        }
        "/bin/sh".to_string()
    }

    impl MockLinuxHost {
        fn healthy_rootless(arch: &str) -> Self {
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
            fs::write(proc_root.join("sys/user/max_net_namespaces"), "65535\n").unwrap();
            fs::write(proc_root.join("self/ns/net"), "net:[4026531992]").unwrap();
            fs::write(
                proc_root.join("self/status"),
                "Name:\toort-test\nSeccomp:\t0\nSeccomp_filters:\t0\n",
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
                "cpuset cpu io memory hugetlb pids rdma misc\n",
            )
            .unwrap();
            fs::write(
                proc_root.join("self/cgroup"),
                "0::/user.slice/user-1000.slice\n",
            )
            .unwrap();
            fs::write(own_cgroup.join("cgroup.controllers"), "cpu memory pids\n").unwrap();

            let euid = detect_effective_uid().unwrap_or(1000);
            let sh = find_posix_shell();

            let subuid_path = root.join("subuid");
            let subgid_path = root.join("subgid");
            fs::write(&subuid_path, format!("{euid}:100000:65536\n")).unwrap();
            fs::write(&subgid_path, format!("{euid}:100000:65536\n")).unwrap();

            for helper in ["newuidmap", "newgidmap"] {
                let hp = helpers.join(helper);
                fs::write(&hp, format!("#!{sh}\nexit 0\n")).unwrap();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&hp, fs::Permissions::from_mode(0o755)).unwrap();
                }
            }

            let bin_path = bin_dir.join("crun");
            let script = format!("#!{sh}\necho 'crun version 1.14.4'\n");
            fs::write(&bin_path, script.as_bytes()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let bin_sha256 = hex::encode(Sha256::digest(script.as_bytes()));

            let env = HostProbeEnvironment {
                os: "linux".to_string(),
                arch: arch.to_string(),
                is_android_or_termux: false,
                proc_root,
                sysfs_cgroup_root: cgroup_root,
                subuid_path,
                subgid_path,
                helper_search_dirs: vec![helpers],
                helper_trusted_uids: [0, euid].into_iter().collect(),
                effective_uid: euid,
                effective_username: None,
                systemd_user_session_present: true,
            };

            Self {
                _tmp: tmp,
                root,
                env,
                state_dir,
                bin_path,
                bin_sha256,
            }
        }
    }

    #[test]
    fn android_and_unsupported_platforms_return_unsupported_without_panic() {
        let mut host = MockLinuxHost::healthy_rootless("aarch64");
        host.env.os = "android".to_string();
        host.env.is_android_or_termux = true;

        let report = HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &host.env)
            .expect("probe should not fail on android");
        assert_eq!(report.platform.status, HostCapabilityStatus::Unsupported);
        assert_eq!(
            report.user_namespaces.status,
            HostCapabilityStatus::Unsupported
        );
        assert_eq!(report.cgroups_v2.status, HostCapabilityStatus::Unsupported);
        assert_eq!(
            report.network_namespaces.status,
            HostCapabilityStatus::Unsupported
        );
        assert_eq!(report.seccomp.status, HostCapabilityStatus::Unsupported);
        assert!(!report.host_kernel_prerequisites_met());
        assert!(!report.host_prerequisites_satisfied());
        assert!(report.execution_qualification_pending);
    }

    #[test]
    fn healthy_linux_host_with_pinned_binary_and_state_dir_satisfies_prerequisites_without_claiming_isolation(
    ) {
        let host = MockLinuxHost::healthy_rootless("x86_64");
        let cfg = ProbeConfig {
            runtime_binary: Some(RuntimeBinaryConfig::new(
                host.bin_path.clone(),
                Some(host.bin_sha256.clone()),
            )),
            state_dir: Some(host.state_dir.clone()),
            allow_active_cgroup_probe: true,
        };
        let report = HostCapabilityProbe::probe_with_env(&cfg, &host.env).unwrap();

        assert_eq!(report.platform.status, HostCapabilityStatus::Verified);
        assert_eq!(
            report.user_namespaces.status,
            HostCapabilityStatus::ConfiguredUnverified
        );
        assert_eq!(report.cgroups_v2.status, HostCapabilityStatus::Verified);
        assert_eq!(
            report.network_namespaces.status,
            HostCapabilityStatus::ConfiguredUnverified
        );
        assert_eq!(
            report.seccomp.status,
            HostCapabilityStatus::ConfiguredUnverified
        );
        assert_eq!(
            report.runtime_state_dir.as_ref().unwrap().status,
            HostCapabilityStatus::Verified
        );
        assert_eq!(report.runtime_binary.status, HostCapabilityStatus::Verified);
        assert_eq!(
            report.runtime_binary.detected_kind,
            Some(OciRuntimeKind::Crun)
        );
        assert!(report.host_kernel_prerequisites_met());
        assert!(report.host_prerequisites_satisfied());
        assert!(report.execution_qualification_pending);
        assert!(report
            .summary_status
            .contains("HOST PREREQUISITES PRESENT — OCI EXECUTION QUALIFICATION PENDING"));
        // Active cgroup probe must leave zero leftover directories.
        let own_cgroup = host
            .env
            .sysfs_cgroup_root
            .join("user.slice/user-1000.slice");
        for entry in fs::read_dir(&own_cgroup).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.starts_with("oort-cgroup-probe-"));
        }
    }

    #[test]
    fn host_probe_fails_closed_when_controllers_or_userns_or_seccomp_unavailable() {
        // Missing `pids` controller in cgroup v2.
        let host = MockLinuxHost::healthy_rootless("x86_64");
        fs::write(
            host.env.sysfs_cgroup_root.join("cgroup.controllers"),
            "cpu memory\n",
        )
        .unwrap();
        let r = HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &host.env).unwrap();
        assert_eq!(r.cgroups_v2.status, HostCapabilityStatus::Unavailable);
        assert!(!r.host_kernel_prerequisites_met());

        // Userns disabled (`max_user_namespaces = 0`).
        let host = MockLinuxHost::healthy_rootless("x86_64");
        fs::write(
            host.env.proc_root.join("sys/user/max_user_namespaces"),
            "0\n",
        )
        .unwrap();
        let r = HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &host.env).unwrap();
        assert_eq!(r.user_namespaces.status, HostCapabilityStatus::Unavailable);
        assert!(!r.host_kernel_prerequisites_met());

        // Unprivileged userns clone = 0.
        let host = MockLinuxHost::healthy_rootless("x86_64");
        fs::write(
            host.env
                .proc_root
                .join("sys/kernel/unprivileged_userns_clone"),
            "0\n",
        )
        .unwrap();
        let r = HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &host.env).unwrap();
        assert_eq!(r.user_namespaces.status, HostCapabilityStatus::Unavailable);

        // Seccomp absent.
        let host = MockLinuxHost::healthy_rootless("x86_64");
        fs::write(host.env.proc_root.join("self/status"), "Name:\ttest\n").unwrap();
        let r = HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &host.env).unwrap();
        assert_eq!(r.seccomp.status, HostCapabilityStatus::Unavailable);
        assert!(!r.host_kernel_prerequisites_met());

        // Non-delegated process cgroup missing `cpu` controller.
        let host = MockLinuxHost::healthy_rootless("x86_64");
        fs::write(
            host.env
                .sysfs_cgroup_root
                .join("user.slice/user-1000.slice/cgroup.controllers"),
            "memory pids\n",
        )
        .unwrap();
        let r = HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &host.env).unwrap();
        assert_eq!(r.cgroups_v2.status, HostCapabilityStatus::Unavailable);
        assert!(r.cgroups_v2.reason.contains("Delegate=yes"));
    }

    #[test]
    fn runtime_binary_verifier_enforces_pin_first_never_executes_unpinned_and_rejects_tamper() {
        let host = MockLinuxHost::healthy_rootless("x86_64");

        let euid = host.env.effective_uid;
        let sh = find_posix_shell();

        // System default environment MUST trust ONLY UID-0 helpers (reject non-root mock helpers).
        let sys_default = HostProbeEnvironment::system_default();
        assert_eq!(sys_default.helper_trusted_uids, [0].into_iter().collect());
        if euid != 0 {
            let mut strict_env = host.env.clone();
            strict_env.helper_trusted_uids = [0].into_iter().collect();
            let strict_rep =
                HostCapabilityProbe::probe_with_env(&ProbeConfig::default(), &strict_env).unwrap();
            assert_eq!(
                strict_rep.user_namespaces.status,
                HostCapabilityStatus::Unavailable
            );
        }

        // Relative path rejected (never searches $PATH).
        let rel = RuntimeBinaryVerifier::verify_with_uid(
            &RuntimeBinaryConfig::new(PathBuf::from("crun"), Some(host.bin_sha256.clone())),
            euid,
        );
        assert_eq!(rel.status, HostCapabilityStatus::Unavailable);

        // Unpinned binary MUST NOT be executed (`version_output == None`) and stays ConfiguredUnverified.
        let marker_bin = host.root.join("trusted-bin/side-effect-crun");
        let marker_file = host.root.join("executed-marker");
        let marker_script = format!(
            "#!{sh}\ntouch '{}'\necho 'crun version 1.14.4'\n",
            marker_file.display()
        );
        fs::write(&marker_bin, &marker_script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&marker_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let unpinned = RuntimeBinaryVerifier::verify_with_uid(
            &RuntimeBinaryConfig::new(marker_bin.clone(), None),
            euid,
        );
        assert_eq!(unpinned.status, HostCapabilityStatus::ConfiguredUnverified);
        assert!(unpinned.version_output.is_none());
        assert!(!marker_file.exists(), "unpinned binary must NEVER execute");

        // Digest mismatch MUST fail before executing!
        let mismatch = RuntimeBinaryVerifier::verify_with_uid(
            &RuntimeBinaryConfig::new(marker_bin.clone(), Some("0".repeat(64))),
            euid,
        );
        assert_eq!(mismatch.status, HostCapabilityStatus::Unavailable);
        assert!(
            !marker_file.exists(),
            "mismatched binary must NEVER execute"
        );

        // Untrusted owner UID MUST fail!
        let wrong_uid = RuntimeBinaryVerifier::verify_with_uid(
            &RuntimeBinaryConfig::new(host.bin_path.clone(), Some(host.bin_sha256.clone())),
            euid.saturating_add(1).max(1),
        );
        assert_eq!(wrong_uid.status, HostCapabilityStatus::Unavailable);

        // Group/world writable binary MUST fail!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&host.bin_path, fs::Permissions::from_mode(0o777)).unwrap();
            let ww = RuntimeBinaryVerifier::verify_with_uid(
                &RuntimeBinaryConfig::new(host.bin_path.clone(), Some(host.bin_sha256.clone())),
                euid,
            );
            assert_eq!(ww.status, HostCapabilityStatus::Unavailable);
            fs::set_permissions(&host.bin_path, fs::Permissions::from_mode(0o755)).unwrap();

            // Symlink binary MUST fail!
            let symlink_bin = host.root.join("trusted-bin/crun-link");
            std::os::unix::fs::symlink(&host.bin_path, &symlink_bin).unwrap();
            let sym = RuntimeBinaryVerifier::verify_with_uid(
                &RuntimeBinaryConfig::new(symlink_bin, Some(host.bin_sha256.clone())),
                euid,
            );
            assert_eq!(sym.status, HostCapabilityStatus::Unavailable);

            // Symlinked ancestor directory MUST fail!
            let sym_parent = host.root.join("sym-bin");
            std::os::unix::fs::symlink(host.root.join("trusted-bin"), &sym_parent).unwrap();
            let sym_anc = RuntimeBinaryVerifier::verify_with_uid(
                &RuntimeBinaryConfig::new(sym_parent.join("crun"), Some(host.bin_sha256.clone())),
                euid,
            );
            assert_eq!(sym_anc.status, HostCapabilityStatus::Unavailable);
        }

        // Unsupported/old version (`crun 1.4.0`) or unknown runtime (`fake-runtime`) must fail!
        let old_crun = host.root.join("trusted-bin/old-crun");
        let old_bytes = format!("#!{sh}\necho 'crun version 1.4.0'\n");
        fs::write(&old_crun, old_bytes.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&old_crun, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let old_res = RuntimeBinaryVerifier::verify_with_uid(
            &RuntimeBinaryConfig::new(
                old_crun,
                Some(hex::encode(Sha256::digest(old_bytes.as_bytes()))),
            ),
            euid,
        );
        assert_eq!(old_res.status, HostCapabilityStatus::Unavailable);
        assert!(old_res.reason.contains("below minimum supported"));
    }

    #[test]
    fn runtime_state_dir_rejects_symlinks_permissive_modes_and_remote_filesystems() {
        let host = MockLinuxHost::healthy_rootless("x86_64");

        // Non-0700 state dir fails.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&host.state_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let cfg = ProbeConfig {
                state_dir: Some(host.state_dir.clone()),
                ..ProbeConfig::default()
            };
            let r = HostCapabilityProbe::probe_with_env(&cfg, &host.env).unwrap();
            assert_eq!(
                r.runtime_state_dir.unwrap().status,
                HostCapabilityStatus::Unavailable
            );
            fs::set_permissions(&host.state_dir, fs::Permissions::from_mode(0o700)).unwrap();

            // Symlink state dir fails.
            let link_state = host.root.join("state-link");
            std::os::unix::fs::symlink(&host.state_dir, &link_state).unwrap();
            let cfg = ProbeConfig {
                state_dir: Some(link_state),
                ..ProbeConfig::default()
            };
            let r = HostCapabilityProbe::probe_with_env(&cfg, &host.env).unwrap();
            assert_eq!(
                r.runtime_state_dir.unwrap().status,
                HostCapabilityStatus::Unavailable
            );
        }

        // Network filesystem mount (`nfs4`) under state_dir fails.
        fs::write(
            host.env.proc_root.join("self/mounts"),
            format!(
                "cgroup2 {} cgroup2 rw 0 0\nserver:/export {} nfs4 rw 0 0\n",
                host.env.sysfs_cgroup_root.display(),
                host.state_dir.display()
            ),
        )
        .unwrap();
        let cfg = ProbeConfig {
            state_dir: Some(host.state_dir.clone()),
            ..ProbeConfig::default()
        };
        let r = HostCapabilityProbe::probe_with_env(&cfg, &host.env).unwrap();
        assert_eq!(
            r.runtime_state_dir.unwrap().status,
            HostCapabilityStatus::Unavailable
        );
    }
}
