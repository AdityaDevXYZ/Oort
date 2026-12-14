//! OCI Bundle Builder and Rootfs Assembler (`P2A-M2`).
//!
//! Assembles immutable read-only `rootfs/` trees strictly from already-authenticated NSEP
//! capsule payload objects inside enclave-private (`0o700`) staging directories and generates
//! deterministic, fail-closed OCI Runtime Specification `config.json` bundles without host
//! secret leakage or unrestricted host mounts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::capsule::VerifiedCapsule;
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, create_private_temp_dir_nofollow,
    create_staged_file_nofollow, ensure_dir_nofollow, hash_opened_file, open_dir_nofollow,
    open_regular_file_nofollow, read_bounded_regular_file_nofollow, remove_dir_tree_nofollow,
    set_staged_file_permissions, stream_copy_and_verify_with_hook, sync_dir_nofollow,
    verify_private_staging_dir, write_atomic_private_replace_nofollow, BoundedReadKind,
    PrivateTempDir, WriteCorruptionHook,
};
use crate::limits::{
    checked_accumulate_payload_bytes, validate_single_payload_size, ResourceLimits,
    MAX_ACTIVE_DEPLOYMENT_BYTES,
};
use crate::lock::EnclaveLockProof;
use crate::manifest::{
    normalize_relative_path, validate_non_empty_identifier, validate_sha256_hex,
    OciExecutionProfile, SealingMode, SeccompProfile, EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V2,
    EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3,
};
use crate::sealing::{stream_decrypt_sealed_payload_to_file, OwnedUnsealedCapsule};

/// OCI Runtime Specification version emitted by [`OciBundleBuilder`] (`"1.0.2"` for wide
/// `crun` and `runc` rootless compatibility).
pub const OCI_SPEC_VERSION: &str = "1.0.2";

/// Default upper memory cap in MiB applied fail-closed when deploying an `nsep-exec-req/v2`
/// capsule on an OCI runtime without an explicit v3 `OciExecutionProfile`.
pub const DEFAULT_V2_OCI_MAX_MEMORY_MIB: u64 = 512;

/// Maximum serialized `config.json` size accepted during re-validation (`256 KiB`).
const MAX_OCI_CONFIG_JSON_BYTES: usize = 256 * 1024;

/// Reserved top-level directory segments inside `rootfs` reserved for container virtual mounts.
const RESERVED_ROOTFS_TOP_DIRS: &[&str] = &["proc", "dev", "sys"];

/// NSEP OCI bundle annotation key for the authenticated `"sha256:<hex>"` capsule digest.
pub const ANN_CAPSULE_DIGEST: &str = "org.nectrra.oort.capsule_digest";
/// NSEP OCI bundle annotation key for the vendor identifier.
pub const ANN_VENDOR_ID: &str = "org.nectrra.oort.vendor_id";
/// NSEP OCI bundle annotation key for the application identifier.
pub const ANN_APPLICATION_ID: &str = "org.nectrra.oort.application_id";
/// NSEP OCI bundle annotation key for the release anti-rollback scope identifier.
pub const ANN_SCOPE_ID: &str = "org.nectrra.oort.scope_id";
/// NSEP OCI bundle annotation key for the unique execution transaction identifier.
pub const ANN_EXECUTION_ID: &str = "org.nectrra.oort.execution_id";
/// NSEP OCI bundle annotation key for the enclave identity generation.
pub const ANN_ENCLAVE_GENERATION: &str = "org.nectrra.oort.enclave_generation";
/// NSEP OCI bundle annotation key for the verified runtime engine identifier.
pub const ANN_RUNTIME_ID: &str = "org.nectrra.oort.runtime_id";

/// Operator/enterprise-authorized read-only host path mounted cleanly inside the container.
///
/// Must never be constructed from vendor-controlled capsule metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedReadOnlyMount {
    /// Absolute host directory or regular file path checked with no user ancestor symlinks.
    pub host_source: PathBuf,
    /// Absolute POSIX destination path inside the container (e.g., `"/opt/runtime-lib"`).
    pub container_destination: String,
}

impl ApprovedReadOnlyMount {
    /// Validates both host source path safety (`O_NOFOLLOW`, no intermediate user symlinks) and
    /// canonical non-conflicting container destination path.
    pub fn validate(&self) -> Result<()> {
        if !self.host_source.is_absolute() {
            return Err(NsepError::UnsafePath(format!(
                "approved mount host_source `{}` must be absolute",
                self.host_source.display()
            )));
        }
        let raw = self.host_source.to_string_lossy();
        if raw.contains('\0')
            || self
                .host_source
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(NsepError::UnsafePath(format!(
                "approved mount host_source `{}` contains unsafe components",
                self.host_source.display()
            )));
        }
        check_no_intermediate_user_symlinks(&self.host_source)?;
        let meta = fs::symlink_metadata(&self.host_source).map_err(|e| {
            NsepError::UnsafePath(format!(
                "approved mount host_source `{}` cannot be inspected: {e}",
                self.host_source.display()
            ))
        })?;
        if meta.file_type().is_symlink() || !(meta.is_dir() || meta.is_file()) {
            return Err(NsepError::UnsafePath(format!(
                "approved mount host_source `{}` must be a regular non-symlink file or directory",
                self.host_source.display()
            )));
        }

        if !self.container_destination.starts_with('/') {
            return Err(NsepError::UnsafePath(format!(
                "approved mount destination `{}` must start with `/`",
                self.container_destination
            )));
        }
        let norm_dest =
            normalize_relative_path(self.container_destination.trim_start_matches('/'))?;
        let top = norm_dest.split('/').next().unwrap_or("");
        if RESERVED_ROOTFS_TOP_DIRS.contains(&top) || top == "tmp" {
            return Err(NsepError::UnsafePath(format!(
                "approved mount destination `{}` conflicts with reserved container directory `/{top}`",
                self.container_destination
            )));
        }
        Ok(())
    }
}

/// Authenticated payload file record placed inside `rootfs/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootfsFileRecord {
    /// Canonical relative POSIX path inside `rootfs/` (`"bin/app"`).
    pub logical_path: String,
    /// Lowercase SHA-256 hex digest from the authenticated capsule manifest.
    pub sha256: String,
    /// Exact payload byte size.
    pub size: u64,
    /// Whether host execute bit (`0o700` vs `0o600`) was applied strictly.
    pub executable: bool,
}

/// Complete manifest of files and virtual mountpoint directories inside an assembled `rootfs/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootfsManifest {
    /// Authenticated `"sha256:<hex>"` capsule digest.
    pub capsule_digest: String,
    /// Number of payload files staged into `rootfs/`.
    pub file_count: usize,
    /// Exact sum of staged payload file bytes.
    pub total_bytes: u64,
    /// Sorted list of staged payload files inside `rootfs/`.
    pub files: Vec<RootfsFileRecord>,
    /// Empty top-level mountpoint directories (`proc`, `dev`, `tmp`) created for OCI mounts.
    pub mountpoint_dirs: Vec<String>,
}

/// OCI `config.json` `root` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciRoot {
    /// Relative path to rootfs (`"rootfs"`).
    pub path: String,
    /// Read-only enforcement (`true`).
    pub readonly: bool,
}

/// OCI `config.json` `process.user` object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciProcessUser {
    /// Container UID (`0` inside single-UID rootless userns mapping to host unprivileged EUID).
    pub uid: u32,
    /// Container GID (`0` inside single-GID rootless userns mapping to host unprivileged EGID).
    pub gid: u32,
    /// Explicit additional GIDs (empty `[]`).
    #[serde(rename = "additionalGids", default)]
    pub additional_gids: Vec<u32>,
}

/// OCI `config.json` `process.capabilities` object (every set kept empty `[]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciCapabilities {
    /// Bounding set (`[]`).
    #[serde(default)]
    pub bounding: Vec<String>,
    /// Effective set (`[]`).
    #[serde(default)]
    pub effective: Vec<String>,
    /// Inheritable set (`[]`).
    #[serde(default)]
    pub inheritable: Vec<String>,
    /// Permitted set (`[]`).
    #[serde(default)]
    pub permitted: Vec<String>,
    /// Ambient set (`[]`).
    #[serde(default)]
    pub ambient: Vec<String>,
}

/// OCI `config.json` `process.rlimits` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciRlimit {
    /// Linux rlimit name (`"RLIMIT_NOFILE"`, etc.).
    #[serde(rename = "type")]
    pub rlimit_type: String,
    /// Hard limit.
    pub hard: u64,
    /// Soft limit.
    pub soft: u64,
}

/// OCI `config.json` `process` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciProcess {
    /// Disable interactive TTY (`false`).
    pub terminal: bool,
    /// Container user identity.
    pub user: OciProcessUser,
    /// Explicit container command arguments starting with `"/<entrypoint>"`.
    pub args: Vec<String>,
    /// Explicit minimal environment (`KEY=VALUE`), zero host environment inheritance.
    pub env: Vec<String>,
    /// Container working directory (`"/"`).
    pub cwd: String,
    /// Dropped capability sets.
    pub capabilities: OciCapabilities,
    /// Prevent privilege gain via setuid/filecaps (`true`).
    #[serde(rename = "noNewPrivileges")]
    pub no_new_privileges: bool,
    /// Explicit rlimits (`RLIMIT_NOFILE`).
    pub rlimits: Vec<OciRlimit>,
}

/// OCI `config.json` `mounts` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciMount {
    /// Container mount destination.
    pub destination: String,
    /// Filesystem type (`"proc"`, `"tmpfs"`, `"devpts"`, `"bind"`).
    #[serde(rename = "type")]
    pub mount_type: String,
    /// Source device, filesystem label, or validated read-only host path.
    pub source: String,
    /// Mount options (`"ro"`, `"nosuid"`, `"nodev"`, `"noexec"`, etc.).
    pub options: Vec<String>,
}

/// OCI `config.json` `linux.uidMappings` / `gidMappings` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciIdMapping {
    /// Starting ID inside container user namespace.
    #[serde(rename = "containerID")]
    pub container_id: u32,
    /// Starting ID in host namespace (current unprivileged EUID/EGID).
    #[serde(rename = "hostID")]
    pub host_id: u32,
    /// Range size (`1`).
    pub size: u32,
}

/// OCI `config.json` `linux.namespaces` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciNamespace {
    /// Namespace kind (`"pid"`, `"network"`, `"ipc"`, `"uts"`, `"mount"`, `"user"`, `"cgroup"`).
    #[serde(rename = "type")]
    pub ns_type: String,
}

/// OCI `config.json` `linux.resources.memory` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciMemoryResources {
    /// Hard memory limit in bytes (`memory.max`).
    pub limit: i64,
    /// Combined memory+swap limit (`memory + swap`); set equal to `limit` so `memory.swap.max == 0`.
    pub swap: i64,
}

/// OCI `config.json` `linux.resources.cpu` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciCpuResources {
    /// CFS quota in microseconds.
    pub quota: i64,
    /// CFS period in microseconds.
    pub period: u64,
}

/// OCI `config.json` `linux.resources.pids` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciPidsResources {
    /// Maximum concurrent process/thread limit (`pids.max`).
    pub limit: i64,
}

/// OCI `config.json` `linux.resources` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciLinuxResources {
    /// Memory limits.
    pub memory: OciMemoryResources,
    /// CPU limits.
    pub cpu: OciCpuResources,
    /// Process/thread limits.
    pub pids: OciPidsResources,
}

/// OCI `config.json` `linux.seccomp.syscalls` rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciSeccompSyscall {
    /// Explicit syscall names permitted by this rule.
    pub names: Vec<String>,
    /// Rule action (`"SCMP_ACT_ALLOW"`).
    pub action: String,
}

/// OCI `config.json` `linux.seccomp` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciSeccompConfig {
    /// Default fail-closed action (`"SCMP_ACT_ERRNO"`).
    #[serde(rename = "defaultAction")]
    pub default_action: String,
    /// Explicit errno value returned when blocked (`1` = `EPERM`).
    #[serde(rename = "defaultErrnoRet")]
    pub default_errno_ret: u32,
    /// Exact target OCI seccomp architectures (`["SCMP_ARCH_X86_64"]` or `["SCMP_ARCH_AARCH64"]`).
    pub architectures: Vec<String>,
    /// Allowlisted syscalls.
    pub syscalls: Vec<OciSeccompSyscall>,
}

/// OCI `config.json` `linux` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciLinuxSpec {
    /// Rootless UID mapping.
    #[serde(rename = "uidMappings")]
    pub uid_mappings: Vec<OciIdMapping>,
    /// Rootless GID mapping.
    #[serde(rename = "gidMappings")]
    pub gid_mappings: Vec<OciIdMapping>,
    /// Isolated Linux namespaces.
    pub namespaces: Vec<OciNamespace>,
    /// Cgroup v2 resource constraints.
    pub resources: OciLinuxResources,
    /// Explicit syscall allowlist profile.
    pub seccomp: OciSeccompConfig,
    /// Masked host/kernel proc paths.
    #[serde(rename = "maskedPaths")]
    pub masked_paths: Vec<String>,
    /// Read-only proc/sys kernel paths.
    #[serde(rename = "readonlyPaths")]
    pub readonly_paths: Vec<String>,
}

/// Strict typed OCI Runtime Specification `config.json` model (`v1.0.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciConfig {
    /// OCI Runtime Specification version (`"1.0.2"`).
    #[serde(rename = "ociVersion")]
    pub oci_version: String,
    /// Process configuration.
    pub process: OciProcess,
    /// Root filesystem configuration.
    pub root: OciRoot,
    /// Container hostname.
    pub hostname: String,
    /// Explicit container mounts.
    pub mounts: Vec<OciMount>,
    /// Linux-specific isolation and resource enforcement spec.
    pub linux: OciLinuxSpec,
    /// Authenticated NSEP binding annotations.
    pub annotations: BTreeMap<String, String>,
}

/// Expected invariant bindings passed to [`OciConfig::validate_strict`].
#[derive(Debug, Clone)]
pub struct OciValidationContext<'a> {
    /// Expected authenticated capsule digest (`sha256:...`).
    pub expected_capsule_digest: &'a str,
    /// Expected scoped vendor/application release identifier.
    pub expected_scope_id: &'a str,
    /// Expected execution transaction ID.
    pub expected_execution_id: &'a str,
    /// Expected local enclave identity generation.
    pub expected_enclave_generation: u64,
    /// Expected pinned runtime identifier (`"crun"` or `"runc"`).
    pub expected_runtime_id: &'a str,
    /// Expected effective Phase 2-A resource/isolation profile.
    pub expected_profile: &'a OciExecutionProfile,
    /// Explicitly approved read-only host mounts allowed in `mounts`.
    pub approved_ro_mounts: &'a [ApprovedReadOnlyMount],
}

impl OciConfig {
    /// Re-validates all Phase 2-A security invariants over this OCI configuration, ensuring
    /// read-only rootfs, zero capabilities, `noNewPrivileges`, default-deny networking, strict
    /// seccomp allowlisting, bounded resources, clean annotations, and zero forbidden mounts.
    pub fn validate_strict(&self, ctx: &OciValidationContext<'_>) -> Result<()> {
        if self.oci_version != OCI_SPEC_VERSION {
            return Err(NsepError::RuntimeError(format!(
                "invalid ociVersion `{}` (expected `{OCI_SPEC_VERSION}`)",
                self.oci_version
            )));
        }
        if self.root.path != "rootfs" || !self.root.readonly {
            return Err(NsepError::RuntimeError(
                "OCI root must be `path = \"rootfs\"` and `readonly = true`".to_string(),
            ));
        }
        if self.process.terminal || !self.process.no_new_privileges {
            return Err(NsepError::RuntimeError(
                "OCI process must set `terminal = false` and `noNewPrivileges = true`".to_string(),
            ));
        }
        if self.process.args.is_empty() || self.process.args[0].is_empty() {
            return Err(NsepError::RuntimeError(
                "OCI process.args must contain a non-empty entrypoint".to_string(),
            ));
        }
        if !self.process.capabilities.bounding.is_empty()
            || !self.process.capabilities.effective.is_empty()
            || !self.process.capabilities.inheritable.is_empty()
            || !self.process.capabilities.permitted.is_empty()
            || !self.process.capabilities.ambient.is_empty()
        {
            return Err(NsepError::RuntimeError(
                "OCI process.capabilities must keep all capability sets empty".to_string(),
            ));
        }
        if self.linux.uid_mappings.is_empty() || self.linux.gid_mappings.is_empty() {
            return Err(NsepError::RuntimeError(
                "OCI linux rootless UID/GID mappings must not be empty".to_string(),
            ));
        }
        let uid_mapped = self.linux.uid_mappings.iter().any(|m| {
            m.size >= 1
                && self.process.user.uid >= m.container_id
                && self.process.user.uid < m.container_id.saturating_add(m.size)
        });
        let gid_mapped = self.linux.gid_mappings.iter().any(|m| {
            m.size >= 1
                && self.process.user.gid >= m.container_id
                && self.process.user.gid < m.container_id.saturating_add(m.size)
        });
        if !uid_mapped || !gid_mapped {
            return Err(NsepError::RuntimeError(
                "OCI process UID/GID is not covered by linux uidMappings/gidMappings".to_string(),
            ));
        }

        let ns_types: BTreeSet<&str> = self
            .linux
            .namespaces
            .iter()
            .map(|n| n.ns_type.as_str())
            .collect();
        for required_ns in ["pid", "ipc", "uts", "mount", "user", "cgroup", "network"] {
            if !ns_types.contains(required_ns) {
                return Err(NsepError::RuntimeError(format!(
                    "OCI spec missing mandatory isolated namespace `{required_ns}`"
                )));
            }
        }

        let expected_mem =
            i64::try_from(ctx.expected_profile.max_memory_bytes()?).map_err(|_| {
                NsepError::InvalidManifest("max_memory_bytes overflows i64".to_string())
            })?;
        if self.linux.resources.memory.limit != expected_mem
            || self.linux.resources.memory.swap != expected_mem
        {
            return Err(NsepError::RuntimeError(
                "OCI memory limit or zero-swap constraint does not match profile".to_string(),
            ));
        }
        if self.linux.resources.cpu.quota != ctx.expected_profile.cpu_quota_us as i64
            || self.linux.resources.cpu.period != ctx.expected_profile.cpu_period_us
            || self.linux.resources.pids.limit != ctx.expected_profile.max_pids as i64
        {
            return Err(NsepError::RuntimeError(
                "OCI cpu or pids limit does not match profile".to_string(),
            ));
        }

        if self.linux.seccomp.default_action != "SCMP_ACT_ERRNO"
            || self.linux.seccomp.architectures.is_empty()
            || self.linux.seccomp.syscalls.is_empty()
        {
            return Err(NsepError::RuntimeError(
                "OCI seccomp configuration is missing fail-closed default or allowlist".to_string(),
            ));
        }
        for rule in &self.linux.seccomp.syscalls {
            if rule.action != "SCMP_ACT_ALLOW" {
                return Err(NsepError::RuntimeError(format!(
                    "unexpected OCI seccomp rule action `{}`",
                    rule.action
                )));
            }
            for sc in &rule.names {
                if FORBIDDEN_SECCOMP_SYSCALLS.contains(&sc.as_str()) {
                    return Err(NsepError::RuntimeError(format!(
                        "forbidden dangerous syscall `{sc}` present in OCI seccomp allowlist"
                    )));
                }
            }
        }

        // Validate mounts: only standard container virtual mounts, optional bounded `/tmp`, and
        // explicitly approved read-only mounts. Reject unrestricted host bind mounts.
        let allowed_approved: BTreeMap<&str, &Path> = ctx
            .approved_ro_mounts
            .iter()
            .map(|m| (m.container_destination.as_str(), m.host_source.as_path()))
            .collect();
        for mount in &self.mounts {
            match mount.destination.as_str() {
                "/proc" => {
                    if mount.mount_type != "proc" {
                        return Err(NsepError::UnsafePath(
                            "/proc mount must have type `proc`".to_string(),
                        ));
                    }
                }
                "/dev" | "/dev/shm" => {
                    if mount.mount_type != "tmpfs" {
                        return Err(NsepError::UnsafePath(format!(
                            "`{}` mount must have type `tmpfs`",
                            mount.destination
                        )));
                    }
                }
                "/dev/pts" => {
                    if mount.mount_type != "devpts"
                        || mount.options.iter().any(|o| o.starts_with("gid="))
                    {
                        return Err(NsepError::UnsafePath(
                            "/dev/pts mount invalid for rootless execution".to_string(),
                        ));
                    }
                }
                "/tmp" => {
                    if ctx.expected_profile.writable_tmpfs_mb == 0 || mount.mount_type != "tmpfs" {
                        return Err(NsepError::UnsafePath(
                            "unexpected `/tmp` mount when `writable_tmpfs_mb == 0`".to_string(),
                        ));
                    }
                    if !mount.options.iter().any(|o| o == "noexec")
                        || !mount.options.iter().any(|o| o == "nosuid")
                        || !mount.options.iter().any(|o| o == "nodev")
                    {
                        return Err(NsepError::UnsafePath(
                            "`/tmp` tmpfs mount missing required `nosuid,nodev,noexec` options"
                                .to_string(),
                        ));
                    }
                }
                dest => {
                    let Some(expected_host_src) = allowed_approved.get(dest) else {
                        return Err(NsepError::UnsafePath(format!(
                            "unapproved host or arbitrary mount destination `{dest}` rejected"
                        )));
                    };
                    if mount.mount_type != "bind"
                        || Path::new(&mount.source) != *expected_host_src
                        || !mount.options.iter().any(|o| o == "ro")
                        || !mount.options.iter().any(|o| o == "nosuid")
                        || !mount.options.iter().any(|o| o == "nodev")
                    {
                        return Err(NsepError::UnsafePath(format!(
                            "approved mount `{dest}` failed read-only bind option verification"
                        )));
                    }
                }
            }
        }

        let expected_gen_str = ctx.expected_enclave_generation.to_string();
        let expected_anns = [
            (ANN_CAPSULE_DIGEST, ctx.expected_capsule_digest),
            (ANN_SCOPE_ID, ctx.expected_scope_id),
            (ANN_EXECUTION_ID, ctx.expected_execution_id),
            (ANN_ENCLAVE_GENERATION, expected_gen_str.as_str()),
            (ANN_RUNTIME_ID, ctx.expected_runtime_id),
        ];
        for (k, v) in expected_anns {
            if self.annotations.get(k).map(String::as_str) != Some(v) {
                return Err(NsepError::IntegrityFailure(format!(
                    "OCI config.json annotation `{k}` mismatch"
                )));
            }
        }
        Ok(())
    }
}

/// Dangerous syscalls that must never appear in the Phase 2-A allowlist.
const FORBIDDEN_SECCOMP_SYSCALLS: &[&str] = &[
    "ptrace",
    "bpf",
    "keyctl",
    "add_key",
    "request_key",
    "kexec_load",
    "kexec_file_load",
    "mount",
    "umount",
    "umount2",
    "pivot_root",
    "chroot",
    "setns",
    "unshare",
    "init_module",
    "finit_module",
    "delete_module",
    "reboot",
    "swapon",
    "swapoff",
    "perf_event_open",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "process_vm_readv",
    "process_vm_writev",
    "userfaultfd",
    "open_by_handle_at",
    "name_to_handle_at",
    "quotactl",
    "syslog",
    "ioperm",
    "iopl",
    "modify_ldt",
];

/// Owns a staging directory containing `rootfs/` created by [`RootfsAssembler`] prior to bundle
/// finalization. Drops cleanly if assembly or bundle creation fails.
#[derive(Debug)]
pub struct AssembledRootfs {
    bundle_dir_guard: Option<PrivateTempDir>,
    bundle_dir: PathBuf,
    rootfs_dir: PathBuf,
    manifest: RootfsManifest,
}

impl AssembledRootfs {
    /// Path to the parent OCI bundle directory (`staging/oci-*`).
    pub fn bundle_dir(&self) -> &Path {
        &self.bundle_dir
    }

    /// Path to `<bundle_dir>/rootfs`.
    pub fn rootfs_dir(&self) -> &Path {
        &self.rootfs_dir
    }

    /// Authenticated inventory of files staged inside `rootfs/`.
    pub fn manifest(&self) -> &RootfsManifest {
        &self.manifest
    }
}

/// Assembles read-only OCI `rootfs/` trees strictly from verified NSEP enclave capsules.
#[derive(Debug, Default, Clone, Copy)]
pub struct RootfsAssembler;

impl RootfsAssembler {
    /// Streams all manifest-authorized payloads from `capsule_dir` into a fresh `0o700` bundle
    /// directory `<staging_root>/oci-<execution_id>-<rand>/rootfs/`, validating paths, conflicts,
    /// sizes, digests, and permissions without following symlinks.
    #[cfg(test)]
    pub(crate) fn assemble(
        enclave_lock: &EnclaveLockProof<'_>,
        capsule_dir: &Path,
        staging_root: &Path,
        verified: &VerifiedCapsule,
        execution_id: &str,
        limits: &ResourceLimits,
    ) -> Result<AssembledRootfs> {
        Self::assemble_with_hook_and_unsealed(
            enclave_lock,
            capsule_dir,
            staging_root,
            verified,
            execution_id,
            limits,
            None,
            None,
        )
    }

    pub(crate) fn assemble_with_unsealed(
        enclave_lock: &EnclaveLockProof<'_>,
        capsule_dir: &Path,
        staging_root: &Path,
        verified: &VerifiedCapsule,
        execution_id: &str,
        limits: &ResourceLimits,
        unsealed: Option<&OwnedUnsealedCapsule>,
    ) -> Result<AssembledRootfs> {
        Self::assemble_with_hook_and_unsealed(
            enclave_lock,
            capsule_dir,
            staging_root,
            verified,
            execution_id,
            limits,
            None,
            unsealed,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn assemble_with_hook_and_unsealed(
        enclave_lock: &EnclaveLockProof<'_>,
        capsule_dir: &Path,
        staging_root: &Path,
        verified: &VerifiedCapsule,
        execution_id: &str,
        limits: &ResourceLimits,
        write_hook: Option<WriteCorruptionHook<'_>>,
        unsealed: Option<&OwnedUnsealedCapsule>,
    ) -> Result<AssembledRootfs> {
        if !enclave_lock.is_exclusive() {
            return Err(NsepError::LockError(
                "internal error: RootfsAssembler requires exclusive enclave lock".to_string(),
            ));
        }
        validate_non_empty_identifier("execution_id", execution_id)?;
        limits.validate()?;
        verified.validate_with_limits(limits)?;

        let _ = open_dir_nofollow(capsule_dir)?;
        verify_private_staging_dir(staging_root)?;

        let prefix = format!("oci-{execution_id}-");
        let bundle_temp = create_private_temp_dir_nofollow(staging_root, &prefix)?;
        verify_private_staging_dir(bundle_temp.path())?;
        let bundle_dir = bundle_temp.path().to_path_buf();

        let rootfs_dir = bundle_dir.join("rootfs");
        create_dir_no_follow_with_mode(&bundle_dir, "rootfs", 0o755)?;
        for virt_dir in ["proc", "dev", "tmp"] {
            create_dir_no_follow_with_mode(&rootfs_dir, virt_dir, 0o755)?;
        }

        let mut seen_files = BTreeSet::new();
        let mut seen_prefixes = BTreeSet::new();
        let mut staged_total_bytes = 0u64;
        let records = if verified.sealing_mode == SealingMode::Sealed {
            let v2 = verified.manifest_v2.as_ref().ok_or_else(|| {
                NsepError::SealingError("sealed capsule missing manifest_v2".to_string())
            })?;
            let material = unsealed.ok_or_else(|| {
                NsepError::SealingError(
                    "sealed capsule cannot assemble rootfs without authorized recipient unwrapping"
                        .to_string(),
                )
            })?;
            if v2.sealed_payloads.len() > limits.max_capsule_payload_count {
                return Err(NsepError::InvalidManifest(format!(
                    "sealed capsule payload count {} exceeds maximum ({})",
                    v2.sealed_payloads.len(),
                    limits.max_capsule_payload_count
                )));
            }
            let mut recs = Vec::with_capacity(v2.sealed_payloads.len());
            for desc in &v2.sealed_payloads {
                let norm_path = validate_rootfs_entry_path(
                    &desc.logical_path,
                    &mut seen_files,
                    &mut seen_prefixes,
                )?;
                let pt_entry = material.digests.get(&norm_path).ok_or_else(|| {
                    NsepError::SealingError(format!(
                        "decrypted digest table missing sealed payload `{norm_path}`"
                    ))
                })?;
                validate_single_payload_size(
                    pt_entry.plaintext_size,
                    limits.max_capsule_payload_file_bytes,
                    &norm_path,
                )?;
                staged_total_bytes = checked_accumulate_payload_bytes(
                    staged_total_bytes,
                    pt_entry.plaintext_size,
                    limits.max_capsule_total_bytes,
                    &norm_path,
                )?;

                let src_rel = format!("sealed/{}", desc.content_address);
                let mut src_file = open_regular_file_nofollow(capsule_dir, &src_rel)?;
                let mut dst_file = create_staged_file_nofollow(&rootfs_dir, &norm_path)?;
                stream_decrypt_sealed_payload_to_file(
                    &mut src_file,
                    &mut dst_file,
                    desc,
                    pt_entry,
                    &material.dek,
                    &material.hkdf_salt,
                    &material.seal_context_sha256,
                    limits,
                )?;
                set_staged_file_permissions(&dst_file, desc.executable)?;
                recs.push(RootfsFileRecord {
                    logical_path: norm_path,
                    sha256: pt_entry.plaintext_sha256.clone(),
                    size: pt_entry.plaintext_size,
                    executable: desc.executable,
                });
            }
            recs
        } else {
            if verified.manifest.payloads.len() > limits.max_capsule_payload_count {
                return Err(NsepError::InvalidManifest(format!(
                    "capsule payload count {} exceeds maximum ({})",
                    verified.manifest.payloads.len(),
                    limits.max_capsule_payload_count
                )));
            }
            let mut recs = Vec::with_capacity(verified.manifest.payloads.len());
            for entry in &verified.manifest.payloads {
                validate_single_payload_size(
                    entry.size,
                    limits.max_capsule_payload_file_bytes,
                    &entry.logical_path,
                )?;
                staged_total_bytes = checked_accumulate_payload_bytes(
                    staged_total_bytes,
                    entry.size,
                    limits.max_capsule_total_bytes,
                    &entry.logical_path,
                )?;

                let norm_path = validate_rootfs_entry_path(
                    &entry.logical_path,
                    &mut seen_files,
                    &mut seen_prefixes,
                )?;

                validate_sha256_hex(&entry.sha256)?;
                let expected_addr = format!("sha256/{}", entry.sha256);
                if entry.content_address != expected_addr {
                    return Err(NsepError::InvalidManifest(format!(
                        "payload `{norm_path}` content_address mismatch"
                    )));
                }

                let src_rel = format!("payload/{}", entry.content_address);
                let mut src_file = open_regular_file_nofollow(capsule_dir, &src_rel)?;
                let mut dst_file = create_staged_file_nofollow(&rootfs_dir, &norm_path)?;
                stream_copy_and_verify_with_hook(
                    &mut src_file,
                    &mut dst_file,
                    entry.size,
                    &entry.sha256,
                    &norm_path,
                    write_hook,
                )?;

                let is_executable = Some(&norm_path)
                    == verified.manifest.execution_requirements.entrypoint.as_ref()
                    || entry.media_type == "application/x-sh"
                    || entry.media_type == "application/x-executable"
                    || entry.media_type == "application/vnd.nsep.executable";
                set_staged_file_permissions(&dst_file, is_executable)?;

                recs.push(RootfsFileRecord {
                    logical_path: norm_path,
                    sha256: entry.sha256.clone(),
                    size: entry.size,
                    executable: is_executable,
                });
            }
            recs
        };
        let mut records = records;

        records.sort_by(|a, b| a.logical_path.cmp(&b.logical_path));
        sync_dir_nofollow(&rootfs_dir)?;
        sync_dir_nofollow(&bundle_dir)?;

        Ok(AssembledRootfs {
            bundle_dir_guard: Some(bundle_temp),
            bundle_dir,
            rootfs_dir,
            manifest: RootfsManifest {
                capsule_digest: verified.capsule_digest.clone(),
                file_count: records.len(),
                total_bytes: staged_total_bytes,
                files: records,
                mountpoint_dirs: vec!["proc".to_string(), "dev".to_string(), "tmp".to_string()],
            },
        })
    }
}

fn validate_rootfs_entry_path(
    logical_path: &str,
    seen_files: &mut BTreeSet<String>,
    seen_prefixes: &mut BTreeSet<String>,
) -> Result<String> {
    let norm_path = normalize_relative_path(logical_path)?;
    if norm_path != logical_path {
        return Err(NsepError::UnsafePath(format!(
            "non-canonical rootfs payload path `{logical_path}`"
        )));
    }
    let top_seg = norm_path.split('/').next().unwrap_or("");
    if RESERVED_ROOTFS_TOP_DIRS.contains(&top_seg) || norm_path == "tmp" {
        return Err(NsepError::UnsafePath(format!(
            "payload path `{norm_path}` conflicts with reserved container mountpoint `/{top_seg}`"
        )));
    }
    if !seen_files.insert(norm_path.clone()) || seen_prefixes.contains(&norm_path) {
        return Err(NsepError::UnsafePath(format!(
            "conflicting or duplicate logical path `{norm_path}`"
        )));
    }
    let parts: Vec<&str> = norm_path.split('/').collect();
    let mut acc = String::new();
    for dir_part in &parts[..parts.len().saturating_sub(1)] {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(dir_part);
        if seen_files.contains(&acc) {
            return Err(NsepError::UnsafePath(format!(
                "payload path `{norm_path}` conflicts with existing file at `{acc}`"
            )));
        }
        seen_prefixes.insert(acc.clone());
    }
    Ok(norm_path)
}

/// Verified OCI bundle ready for `oci create` supervision.
#[derive(Debug)]
pub struct AssembledBundle {
    bundle_dir_guard: Option<PrivateTempDir>,
    bundle_dir: PathBuf,
    rootfs_dir: PathBuf,
    config_path: PathBuf,
    rootfs_manifest: RootfsManifest,
    oci_config: OciConfig,
    effective_profile: OciExecutionProfile,
    approved_ro_mounts: Vec<ApprovedReadOnlyMount>,
}

impl AssembledBundle {
    /// Path to `<staging>/oci-<exec_id>-...`.
    pub fn bundle_dir(&self) -> &Path {
        &self.bundle_dir
    }

    /// Path to `<bundle_dir>/rootfs`.
    pub fn rootfs_dir(&self) -> &Path {
        &self.rootfs_dir
    }

    /// Path to `<bundle_dir>/config.json`.
    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Rootfs inventory.
    pub fn rootfs_manifest(&self) -> &RootfsManifest {
        &self.rootfs_manifest
    }

    /// Validated typed OCI configuration.
    pub fn oci_config(&self) -> &OciConfig {
        &self.oci_config
    }

    /// Effective OCI execution resource/isolation profile.
    pub fn effective_profile(&self) -> &OciExecutionProfile {
        &self.effective_profile
    }

    /// Disarms automatic drop cleanup after [`PendingExecutionTx`] durably records ownership
    /// of `bundle_dir` so crash recovery / orphan reaper handles deterministic cleanup.
    pub fn disarm_drop_cleanup_for_journal(&mut self) {
        if let Some(guard) = self.bundle_dir_guard.take() {
            let _kept = guard.keep();
        }
    }

    /// Safely deletes this bundle directory tree using `remove_dir_tree_nofollow` when not
    /// already deleted.
    pub fn cleanup(mut self) -> Result<()> {
        if let Some(guard) = self.bundle_dir_guard.take() {
            drop(guard);
            return Ok(());
        }
        cleanup_bundle_dir_path(&self.bundle_dir)
    }

    /// Re-validates the entire assembled bundle (`rootfs/` tree, exact digests/sizes, no symlinks
    /// or unexpected files, and `config.json` re-parse + strict validation) immediately before `oci create`.
    pub fn verify_before_create(&self, verified: &VerifiedCapsule) -> Result<()> {
        if self.rootfs_manifest.capsule_digest != verified.capsule_digest {
            return Err(NsepError::IntegrityFailure(
                "assembled rootfs capsule digest does not match verified capsule".to_string(),
            ));
        }
        verify_private_staging_dir(&self.bundle_dir)?;

        // Ensure bundle_dir contains strictly `rootfs` and `config.json` (no rogue files/symlinks).
        let mut bundle_entries = Vec::new();
        for res in fs::read_dir(&self.bundle_dir)? {
            let e = res?;
            let name = e.file_name().to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(e.path())?;
            if meta.file_type().is_symlink() {
                return Err(NsepError::UnsafePath(format!(
                    "unexpected symlink `{}` inside OCI bundle directory",
                    e.path().display()
                )));
            }
            bundle_entries.push((name, meta));
        }
        bundle_entries.sort_by(|a, b| a.0.cmp(&b.0));
        if bundle_entries.len() != 2
            || bundle_entries[0].0 != "config.json"
            || !bundle_entries[0].1.is_file()
            || bundle_entries[1].0 != "rootfs"
            || !bundle_entries[1].1.is_dir()
        {
            return Err(NsepError::UnsafePath(format!(
                "unexpected OCI bundle directory structure at `{}`",
                self.bundle_dir.display()
            )));
        }

        // Walk rootfs safely without following symlinks and match exact expected file set.
        let mut observed_files = BTreeSet::new();
        collect_regular_files_strict(&self.rootfs_dir, "", &mut observed_files, 32)?;
        let expected_set: BTreeSet<String> = self
            .rootfs_manifest
            .files
            .iter()
            .map(|f| f.logical_path.clone())
            .collect();
        if observed_files != expected_set {
            return Err(NsepError::IntegrityFailure(
                "assembled rootfs file set diverged from authenticated manifest before oci create"
                    .to_string(),
            ));
        }
        for rec in &self.rootfs_manifest.files {
            let mut f = open_regular_file_nofollow(&self.rootfs_dir, &rec.logical_path)?;
            let (actual_len, actual_sha) = hash_opened_file(&mut f)?;
            if actual_len != rec.size || actual_sha != rec.sha256 {
                return Err(NsepError::IntegrityFailure(format!(
                    "staged rootfs payload `{}` failed digest/size re-verification before oci create",
                    rec.logical_path
                )));
            }
        }

        let raw_cfg = read_bounded_regular_file_nofollow(
            &self.config_path,
            MAX_OCI_CONFIG_JSON_BYTES,
            BoundedReadKind::ActiveDeployment,
        )?;
        let disk_cfg: OciConfig = serde_json::from_slice(&raw_cfg)?;
        if disk_cfg != self.oci_config {
            return Err(NsepError::IntegrityFailure(
                "on-disk config.json differs from validated in-memory OciConfig".to_string(),
            ));
        }
        let ctx = OciValidationContext {
            expected_capsule_digest: self
                .oci_config
                .annotations
                .get(ANN_CAPSULE_DIGEST)
                .map(String::as_str)
                .unwrap_or(""),
            expected_scope_id: self
                .oci_config
                .annotations
                .get(ANN_SCOPE_ID)
                .map(String::as_str)
                .unwrap_or(""),
            expected_execution_id: self
                .oci_config
                .annotations
                .get(ANN_EXECUTION_ID)
                .map(String::as_str)
                .unwrap_or(""),
            expected_enclave_generation: self
                .oci_config
                .annotations
                .get(ANN_ENCLAVE_GENERATION)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0),
            expected_runtime_id: self
                .oci_config
                .annotations
                .get(ANN_RUNTIME_ID)
                .map(String::as_str)
                .unwrap_or(""),
            expected_profile: &self.effective_profile,
            approved_ro_mounts: &self.approved_ro_mounts,
        };
        disk_cfg.validate_strict(&ctx)?;

        Ok(())
    }
}

/// Safely removes `<enclave_dir>/staging/oci-*` bundle directories using `remove_dir_tree_nofollow`.
pub(crate) fn cleanup_bundle_dir_path(bundle_dir: &Path) -> Result<()> {
    let Some(parent) = bundle_dir.parent() else {
        return Err(NsepError::UnsafePath(
            "bundle directory has no parent".to_string(),
        ));
    };
    let Some(name_os) = bundle_dir.file_name() else {
        return Err(NsepError::UnsafePath(
            "bundle directory has no entry name".to_string(),
        ));
    };
    let name = name_os.to_string_lossy();
    if !name.starts_with("oci-") {
        return Err(NsepError::UnsafePath(format!(
            "refusing cleanup of non-OCI bundle directory `{}`",
            bundle_dir.display()
        )));
    }
    remove_dir_tree_nofollow(parent, &name, 64)
}

/// Request inputs for [`OciBundleBuilder::build`].
#[derive(Debug, Clone)]
pub struct OciBundleBuildParams<'a> {
    /// Target architecture (`"x86_64"` or `"aarch64"`).
    pub target_arch: &'a str,
    /// Host unprivileged EUID mapped to container UID `0` (`size: 1`).
    pub host_euid: u32,
    /// Host unprivileged EGID mapped to container GID `0` (`size: 1`).
    pub host_egid: u32,
    /// Canonical release anti-rollback scope ID (`rel-<hex>`).
    pub scope_id: &'a str,
    /// Unique per-attempt execution ID.
    pub execution_id: &'a str,
    /// Current verified enclave identity generation.
    pub enclave_generation: u64,
    /// Runtime identifier bound into annotations.
    pub runtime_id: &'a str,
    /// Optional explicit workload CLI arguments appended after `/<entrypoint>`.
    pub workload_args: &'a [String],
    /// Optional enterprise-approved read-only host mounts (never vendor-derived).
    pub approved_ro_mounts: &'a [ApprovedReadOnlyMount],
}

/// Builds strict deterministic OCI bundles around an [`AssembledRootfs`].
#[derive(Debug, Default, Clone, Copy)]
pub struct OciBundleBuilder;

impl OciBundleBuilder {
    /// Derives the effective [`OciExecutionProfile`] for either `nsep-exec-req/v3` (using its
    /// authenticated `oci_profile`) or `nsep-exec-req/v2` (applying strict fail-closed enclave
    /// floor policies without redefining `min_memory_mb`).
    pub fn resolve_effective_profile(verified: &VerifiedCapsule) -> Result<OciExecutionProfile> {
        verified.validate_with_limits(&ResourceLimits::default())?;
        let reqs = &verified.manifest.execution_requirements;
        match reqs.schema_version.as_str() {
            EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3 => {
                let profile = reqs.oci_profile.clone().ok_or_else(|| {
                    NsepError::InvalidManifest(
                        "nsep-exec-req/v3 missing required `oci_profile`".to_string(),
                    )
                })?;
                profile.validate(reqs.min_memory_mb)?;
                Ok(profile)
            }
            EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V2 => {
                let cap_mb = reqs.min_memory_mb.max(DEFAULT_V2_OCI_MAX_MEMORY_MIB);
                let mut profile = OciExecutionProfile::baseline_default();
                profile.max_memory_mb = cap_mb;
                profile.writable_tmpfs_mb = profile.writable_tmpfs_mb.min(cap_mb);
                profile.validate(reqs.min_memory_mb)?;
                Ok(profile)
            }
            other => Err(NsepError::InvalidManifest(format!(
                "unsupported execution_requirements schema_version `{other}`"
            ))),
        }
    }

    /// Generates and validates `<bundle_dir>/config.json` from `assembled_rootfs` and `verified`.
    pub fn build(
        mut assembled_rootfs: AssembledRootfs,
        verified: &VerifiedCapsule,
        params: &OciBundleBuildParams<'_>,
    ) -> Result<AssembledBundle> {
        let profile = Self::resolve_effective_profile(verified)?;
        let entrypoint = verified
            .manifest
            .execution_requirements
            .entrypoint
            .as_ref()
            .ok_or_else(|| {
                NsepError::InvalidManifest(
                    "OCI capsule requires a declared `entrypoint` inside manifest.execution_requirements"
                        .to_string(),
                )
            })?;
        let norm_entry = normalize_relative_path(entrypoint)?;
        if &norm_entry != entrypoint
            || !assembled_rootfs
                .manifest
                .files
                .iter()
                .any(|f| &f.logical_path == entrypoint)
        {
            return Err(NsepError::InvalidManifest(format!(
                "OCI entrypoint `{entrypoint}` is absent from assembled rootfs"
            )));
        }

        for arg in params.workload_args {
            if arg.contains('\0') {
                return Err(NsepError::UnsafePath(
                    "OCI workload argument contains NUL byte".to_string(),
                ));
            }
        }
        for mount in params.approved_ro_mounts {
            mount.validate()?;
        }

        let seccomp = build_strict_seccomp_profile(params.target_arch, profile.seccomp_profile)?;
        let max_mem_bytes = profile.max_memory_bytes()? as i64;

        let mut args = Vec::with_capacity(1 + params.workload_args.len());
        args.push(format!("/{norm_entry}"));
        args.extend(params.workload_args.iter().cloned());

        let has_lib_dir =
            assembled_rootfs.manifest.files.iter().any(|f| {
                f.logical_path.starts_with("lib/") || f.logical_path.starts_with("usr/lib/")
            });
        let mut env = vec![
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            format!("OORT_APP_ID={}", verified.manifest.application_id),
            format!("OORT_VENDOR_ID={}", verified.manifest.vendor_id),
            format!("OORT_APP_VERSION={}", verified.manifest.application_version),
            format!("OORT_CAPSULE_DIGEST={}", verified.capsule_digest),
            "OORT_OCI_RUNTIME=1".to_string(),
        ];
        if has_lib_dir {
            env.push("LD_LIBRARY_PATH=/lib:/usr/lib".to_string());
        }

        let mut mounts = vec![
            OciMount {
                destination: "/proc".to_string(),
                mount_type: "proc".to_string(),
                source: "proc".to_string(),
                options: vec![
                    "nosuid".to_string(),
                    "noexec".to_string(),
                    "nodev".to_string(),
                ],
            },
            OciMount {
                destination: "/dev".to_string(),
                mount_type: "tmpfs".to_string(),
                source: "tmpfs".to_string(),
                options: vec![
                    "nosuid".to_string(),
                    "strictatime".to_string(),
                    "mode=755".to_string(),
                    "size=65536k".to_string(),
                ],
            },
            OciMount {
                destination: "/dev/pts".to_string(),
                mount_type: "devpts".to_string(),
                source: "devpts".to_string(),
                options: vec![
                    "nosuid".to_string(),
                    "noexec".to_string(),
                    "newinstance".to_string(),
                    "ptmxmode=0666".to_string(),
                    "mode=0620".to_string(),
                ],
            },
            OciMount {
                destination: "/dev/shm".to_string(),
                mount_type: "tmpfs".to_string(),
                source: "shm".to_string(),
                options: vec![
                    "nosuid".to_string(),
                    "noexec".to_string(),
                    "nodev".to_string(),
                    "mode=1777".to_string(),
                    "size=16384k".to_string(),
                ],
            },
        ];

        if profile.writable_tmpfs_mb > 0 {
            let tmp_bytes = profile.writable_tmpfs_mb * 1024 * 1024;
            mounts.push(OciMount {
                destination: "/tmp".to_string(),
                mount_type: "tmpfs".to_string(),
                source: "tmpfs".to_string(),
                options: vec![
                    "nosuid".to_string(),
                    "nodev".to_string(),
                    "noexec".to_string(),
                    "mode=1777".to_string(),
                    format!("size={tmp_bytes}"),
                ],
            });
        }

        for extra in params.approved_ro_mounts {
            mounts.push(OciMount {
                destination: extra.container_destination.clone(),
                mount_type: "bind".to_string(),
                source: extra.host_source.display().to_string(),
                options: vec![
                    "bind".to_string(),
                    "ro".to_string(),
                    "nosuid".to_string(),
                    "nodev".to_string(),
                ],
            });
        }

        let mut annotations = BTreeMap::new();
        annotations.insert(
            ANN_CAPSULE_DIGEST.to_string(),
            verified.capsule_digest.clone(),
        );
        annotations.insert(
            ANN_VENDOR_ID.to_string(),
            verified.manifest.vendor_id.clone(),
        );
        annotations.insert(
            ANN_APPLICATION_ID.to_string(),
            verified.manifest.application_id.clone(),
        );
        annotations.insert(ANN_SCOPE_ID.to_string(), params.scope_id.to_string());
        annotations.insert(
            ANN_EXECUTION_ID.to_string(),
            params.execution_id.to_string(),
        );
        annotations.insert(
            ANN_ENCLAVE_GENERATION.to_string(),
            params.enclave_generation.to_string(),
        );
        annotations.insert(ANN_RUNTIME_ID.to_string(), params.runtime_id.to_string());

        let config = OciConfig {
            oci_version: OCI_SPEC_VERSION.to_string(),
            process: OciProcess {
                terminal: false,
                user: OciProcessUser {
                    uid: 0,
                    gid: 0,
                    additional_gids: Vec::new(),
                },
                args,
                env,
                cwd: "/".to_string(),
                capabilities: OciCapabilities::default(),
                no_new_privileges: true,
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
            hostname: "oort-enclave".to_string(),
            mounts,
            linux: OciLinuxSpec {
                uid_mappings: vec![OciIdMapping {
                    container_id: 0,
                    host_id: params.host_euid,
                    size: 1,
                }],
                gid_mappings: vec![OciIdMapping {
                    container_id: 0,
                    host_id: params.host_egid,
                    size: 1,
                }],
                namespaces: vec![
                    OciNamespace {
                        ns_type: "pid".to_string(),
                    },
                    OciNamespace {
                        ns_type: "network".to_string(),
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
                ],
                resources: OciLinuxResources {
                    memory: OciMemoryResources {
                        limit: max_mem_bytes,
                        swap: max_mem_bytes,
                    },
                    cpu: OciCpuResources {
                        quota: profile.cpu_quota_us as i64,
                        period: profile.cpu_period_us,
                    },
                    pids: OciPidsResources {
                        limit: profile.max_pids as i64,
                    },
                },
                seccomp,
                masked_paths: vec![
                    "/proc/acpi".to_string(),
                    "/proc/asound".to_string(),
                    "/proc/kcore".to_string(),
                    "/proc/keys".to_string(),
                    "/proc/latency_stats".to_string(),
                    "/proc/timer_list".to_string(),
                    "/proc/timer_stats".to_string(),
                    "/proc/sched_debug".to_string(),
                    "/proc/scsi".to_string(),
                ],
                readonly_paths: vec![
                    "/proc/bus".to_string(),
                    "/proc/fs".to_string(),
                    "/proc/irq".to_string(),
                    "/proc/sys".to_string(),
                    "/proc/sysrq-trigger".to_string(),
                ],
            },
            annotations,
        };

        config.validate_strict(&OciValidationContext {
            expected_capsule_digest: &verified.capsule_digest,
            expected_scope_id: params.scope_id,
            expected_execution_id: params.execution_id,
            expected_enclave_generation: params.enclave_generation,
            expected_runtime_id: params.runtime_id,
            expected_profile: &profile,
            approved_ro_mounts: params.approved_ro_mounts,
        })?;

        let json_bytes = serde_json::to_vec_pretty(&config)?;
        if json_bytes.len() > MAX_ACTIVE_DEPLOYMENT_BYTES * 8
            && json_bytes.len() > MAX_OCI_CONFIG_JSON_BYTES
        {
            return Err(NsepError::RuntimeError(
                "generated OCI config.json exceeds size ceiling".to_string(),
            ));
        }

        let config_path = assembled_rootfs.bundle_dir.join("config.json");
        write_atomic_private_replace_nofollow(&config_path, &json_bytes)?;
        sync_dir_nofollow(&assembled_rootfs.bundle_dir)?;

        let guard = assembled_rootfs.bundle_dir_guard.take();
        Ok(AssembledBundle {
            bundle_dir_guard: guard,
            bundle_dir: assembled_rootfs.bundle_dir.clone(),
            rootfs_dir: assembled_rootfs.rootfs_dir.clone(),
            config_path,
            rootfs_manifest: assembled_rootfs.manifest.clone(),
            oci_config: config,
            effective_profile: profile,
            approved_ro_mounts: params.approved_ro_mounts.to_vec(),
        })
    }
}

fn build_strict_seccomp_profile(
    target_arch: &str,
    policy: SeccompProfile,
) -> Result<OciSeccompConfig> {
    match policy {
        SeccompProfile::StrictAllowlist => {}
    }

    let seccomp_arch = match target_arch {
        "x86_64" => "SCMP_ARCH_X86_64",
        "aarch64" => "SCMP_ARCH_AARCH64",
        other => {
            return Err(NsepError::RuntimeError(format!(
                "unsupported architecture `{other}` for seccomp allowlist generation"
            )));
        }
    };

    let mut allowed: Vec<String> = [
        "brk",
        "chdir",
        "clock_getres",
        "clock_gettime",
        "clock_nanosleep",
        "clone",
        "clone3",
        "close",
        "close_range",
        "connect",
        "dup",
        "dup3",
        "epoll_create1",
        "epoll_ctl",
        "epoll_pwait",
        "eventfd2",
        "execve",
        "execveat",
        "exit",
        "exit_group",
        "faccessat",
        "faccessat2",
        "fchdir",
        "fchmod",
        "fchmodat",
        "fcntl",
        "fdatasync",
        "fstat",
        "fstatfs",
        "fsync",
        "ftruncate",
        "futex",
        "getcwd",
        "getdents64",
        "getegid",
        "geteuid",
        "getgid",
        "getgroups",
        "getpeername",
        "getpgid",
        "getpgrp",
        "getpid",
        "getppid",
        "getrandom",
        "getrlimit",
        "getrusage",
        "getsid",
        "getsockname",
        "getsockopt",
        "gettid",
        "gettimeofday",
        "getuid",
        "get_robust_list",
        "ioctl",
        "kill",
        "listen",
        "lseek",
        "madvise",
        "mkdirat",
        "mmap",
        "mprotect",
        "mremap",
        "munmap",
        "nanosleep",
        "newfstatat",
        "openat",
        "openat2",
        "pipe2",
        "ppoll",
        "prctl",
        "pread64",
        "prlimit64",
        "pselect6",
        "pwrite64",
        "read",
        "readlinkat",
        "readv",
        "recvfrom",
        "recvmsg",
        "renameat2",
        "rseq",
        "rt_sigaction",
        "rt_sigpending",
        "rt_sigprocmask",
        "rt_sigreturn",
        "rt_sigsuspend",
        "sched_getaffinity",
        "sched_yield",
        "sendfile",
        "sendmsg",
        "sendto",
        "set_robust_list",
        "set_tid_address",
        "setpgid",
        "setsid",
        "setsockopt",
        "shutdown",
        "sigaltstack",
        "socket",
        "socketpair",
        "splice",
        "statfs",
        "statx",
        "sysinfo",
        "tgkill",
        "times",
        "tkill",
        "umask",
        "uname",
        "unlinkat",
        "wait4",
        "waitid",
        "write",
        "writev",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();

    if target_arch == "x86_64" {
        for legacy in [
            "access",
            "alarm",
            "arch_prctl",
            "chmod",
            "dup2",
            "epoll_create",
            "epoll_wait",
            "fork",
            "getdents",
            "lstat",
            "mkdir",
            "open",
            "pause",
            "pipe",
            "poll",
            "readlink",
            "rename",
            "rmdir",
            "select",
            "stat",
            "time",
            "unlink",
            "vfork",
        ] {
            allowed.push(legacy.to_string());
        }
    }
    allowed.sort();
    allowed.dedup();

    Ok(OciSeccompConfig {
        default_action: "SCMP_ACT_ERRNO".to_string(),
        default_errno_ret: 1, // EPERM
        architectures: vec![seccomp_arch.to_string()],
        syscalls: vec![OciSeccompSyscall {
            names: allowed,
            action: "SCMP_ACT_ALLOW".to_string(),
        }],
    })
}

fn create_dir_no_follow_with_mode(parent: &Path, name: &str, mode_bits: u32) -> Result<()> {
    ensure_dir_nofollow(parent)?;
    let target = parent.join(name);
    #[cfg(unix)]
    {
        use rustix::fs::{mkdirat, Mode};
        let parent_fd = open_dir_nofollow(parent)?;
        let mode = Mode::from_bits_truncate(mode_bits);
        mkdirat(&parent_fd, name, mode).map_err(|e| NsepError::Io(e.into()))?;
        let child_fd = open_dir_nofollow(&target)?;
        rustix::fs::fchmod(&child_fd, mode).map_err(|e| NsepError::Io(e.into()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode_bits;
        fs::create_dir(&target)?;
    }
    Ok(())
}

fn collect_regular_files_strict(
    dir: &Path,
    prefix: &str,
    out: &mut BTreeSet<String>,
    depth_left: usize,
) -> Result<()> {
    if depth_left == 0 {
        return Err(NsepError::UnsafePath(format!(
            "rootfs directory depth exceeded at `{}`",
            dir.display()
        )));
    }
    let _ = open_dir_nofollow(dir)?;
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        let rel = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let child_path = entry.path();
        let meta = fs::symlink_metadata(&child_path)?;
        if meta.file_type().is_symlink() {
            return Err(NsepError::UnsafePath(format!(
                "symlink `{rel}` forbidden inside assembled rootfs"
            )));
        }
        if meta.is_dir() {
            collect_regular_files_strict(&child_path, &rel, out, depth_left - 1)?;
        } else if meta.is_file() {
            out.insert(rel);
        } else {
            return Err(NsepError::UnsafePath(format!(
                "non-regular filesystem object `{rel}` forbidden inside assembled rootfs"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsule::{pack_capsule, verify_capsule, PackRequest};
    use crate::fs_safe::ensure_private_dir_nofollow;
    use crate::lock::{acquire_enclave_lock, default_lock_wait, LockMode};
    use crate::manifest::{ExecutionRequirements, OciExecutionProfile};
    use crate::providers::{KeyCustodyProvider, LocalSoftwareKeyProvider};
    use crate::trust::{KeyRole, TrustDomain, TrustStore};
    use tempfile::TempDir;

    fn make_verified_v3_capsule(
        root: &Path,
        files: &[(&str, &[u8], &str)],
        entry: &str,
    ) -> (PathBuf, VerifiedCapsule) {
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        for (rel, data, _) in files {
            let p = src.join(rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par).unwrap();
            }
            fs::write(p, data).unwrap();
        }
        let vkey = LocalSoftwareKeyProvider::generate(
            "v-m2",
            TrustDomain::Vendor,
            KeyRole::VendorRelease,
            "acme-ai",
        )
        .unwrap();
        let mut store = TrustStore::new();
        store.add_key(vkey.trusted_record()).unwrap();
        let cap_dir = root.join("cap");
        let req = ExecutionRequirements::oci_v3(
            Some(entry.to_string()),
            false,
            64,
            OciExecutionProfile::baseline_default(),
        );
        pack_capsule(
            &PackRequest {
                source_dir: src,
                output_dir: cap_dir.clone(),
                application_id: "inference".to_string(),
                vendor_id: "acme-ai".to_string(),
                application_version: "1.0.0".to_string(),
                release_sequence: 1,
                execution_requirements: req,
            },
            &vkey,
        )
        .unwrap();
        let verified = verify_capsule(&cap_dir, &store, false).unwrap();
        let _ = KeyCustodyProvider::key_id(&vkey);
        (cap_dir, verified)
    }

    #[test]
    fn rootfs_assembler_and_bundle_builder_enforce_security_and_cleanup() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let enclave_dir = root.join("enclave");
        ensure_private_dir_nofollow(&enclave_dir).unwrap();
        let staging_root = enclave_dir.join("staging");
        ensure_private_dir_nofollow(&staging_root).unwrap();

        let (cap_dir, verified) = make_verified_v3_capsule(
            root,
            &[
                ("bin/app", b"#!/bin/sh\necho hi\n", "application/x-sh"),
                (
                    "lib/libhelper.so",
                    b"\x7fELFhelper",
                    "application/octet-stream",
                ),
                ("weights/w.bin", b"1234", "application/octet-stream"),
            ],
            "bin/app",
        );

        let lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait()).unwrap();
        let proof = lock.proof();
        let assembled_rootfs = RootfsAssembler::assemble(
            &proof,
            &cap_dir,
            &staging_root,
            &verified,
            "exec1234",
            &ResourceLimits::default(),
        )
        .unwrap();

        let params = OciBundleBuildParams {
            target_arch: "x86_64",
            host_euid: 1000,
            host_egid: 1000,
            scope_id: "rel-abcd",
            execution_id: "exec1234",
            enclave_generation: 2,
            runtime_id: "crun-pinned",
            workload_args: &[],
            approved_ro_mounts: &[],
        };
        let bundle = OciBundleBuilder::build(assembled_rootfs, &verified, &params).unwrap();
        let bdir = bundle.bundle_dir().to_path_buf();
        assert!(bundle.config_path().exists());
        bundle.verify_before_create(&verified).unwrap();

        let cfg = bundle.oci_config();
        assert_eq!(cfg.oci_version, "1.0.2");
        assert!(cfg.root.readonly);
        assert!(cfg.process.no_new_privileges);
        assert!(cfg.process.capabilities.bounding.is_empty());
        assert!(cfg.process.capabilities.effective.is_empty());
        assert!(cfg
            .process
            .env
            .iter()
            .any(|e| e == "LD_LIBRARY_PATH=/lib:/usr/lib"));
        assert!(!cfg
            .process
            .env
            .iter()
            .any(|e| e.contains("SECRET") || e.contains("KEY")));
        assert_eq!(cfg.linux.resources.memory.limit, 512 * 1024 * 1024);
        assert_eq!(cfg.linux.resources.memory.swap, 512 * 1024 * 1024);
        assert_eq!(cfg.linux.resources.pids.limit, 64);

        // Non-executable weights file must remain non-executable (`0o600`), entrypoint `0o700`.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let w_mode = fs::metadata(bundle.rootfs_dir().join("weights/w.bin"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            let app_mode = fs::metadata(bundle.rootfs_dir().join("bin/app"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(w_mode & 0o111, 0);
            assert_eq!(app_mode & 0o777, 0o700);

            // Injecting a symlink into rootfs must fail `verify_before_create` immediately.
            std::os::unix::fs::symlink(
                "/etc/passwd",
                bundle.rootfs_dir().join("weights/evil-link"),
            )
            .unwrap();
            assert!(matches!(
                bundle.verify_before_create(&verified).unwrap_err(),
                NsepError::UnsafePath(_)
            ));
            fs::remove_file(bundle.rootfs_dir().join("weights/evil-link")).unwrap();

            // Modifying rootfs file bytes must fail digest re-verification.
            let target_w = bundle.rootfs_dir().join("weights/w.bin");
            fs::write(&target_w, b"9999").unwrap();
            assert!(matches!(
                bundle.verify_before_create(&verified).unwrap_err(),
                NsepError::IntegrityFailure(_)
            ));
        }

        // Cleanup removes temporary bundle completely without touching staging_root.
        bundle.cleanup().unwrap();
        assert!(!bdir.exists());
        assert!(staging_root.exists());

        // Deterministic `config.json` serialization for identical build parameters.
        let rootfs_a = RootfsAssembler::assemble(
            &proof,
            &cap_dir,
            &staging_root,
            &verified,
            "execdet",
            &ResourceLimits::default(),
        )
        .unwrap();
        let bundle_a = OciBundleBuilder::build(rootfs_a, &verified, &params).unwrap();
        let bytes_a = fs::read(bundle_a.config_path()).unwrap();
        bundle_a.cleanup().unwrap();

        let rootfs_b = RootfsAssembler::assemble(
            &proof,
            &cap_dir,
            &staging_root,
            &verified,
            "execdet",
            &ResourceLimits::default(),
        )
        .unwrap();
        let bundle_b = OciBundleBuilder::build(rootfs_b, &verified, &params).unwrap();
        let bytes_b = fs::read(bundle_b.config_path()).unwrap();
        assert_eq!(
            bytes_a, bytes_b,
            "OCI config.json output must be deterministic"
        );
        bundle_b.cleanup().unwrap();
    }

    #[test]
    fn bundle_validation_rejects_traversal_tamper_unapproved_mounts_and_forbids_bad_seccomp() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let enclave_dir = root.join("enclave");
        ensure_private_dir_nofollow(&enclave_dir).unwrap();
        let staging_root = enclave_dir.join("staging");
        ensure_private_dir_nofollow(&staging_root).unwrap();

        let (cap_dir, mut verified) = make_verified_v3_capsule(
            root,
            &[("bin/app", b"ok", "application/octet-stream")],
            "bin/app",
        );

        let lock =
            acquire_enclave_lock(&enclave_dir, LockMode::Exclusive, default_lock_wait()).unwrap();
        let proof = lock.proof();

        // Tampered source blob hash rejected by RootfsAssembler.
        let bad_blob = cap_dir
            .join("payload")
            .join(&verified.manifest.payloads[0].content_address);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bad_blob, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&bad_blob, b"NO").unwrap();
        assert!(matches!(
            RootfsAssembler::assemble(
                &proof,
                &cap_dir,
                &staging_root,
                &verified,
                "execbad",
                &ResourceLimits::default(),
            )
            .unwrap_err(),
            NsepError::IntegrityFailure(_)
        ));
        // Staging root must have zero leftover oci-* directories after failed assembly!
        assert_eq!(fs::read_dir(&staging_root).unwrap().count(), 0);

        // Traversal path inside payload rejected cleanly.
        verified.manifest.payloads[0].logical_path = "../escape".to_string();
        assert!(RootfsAssembler::assemble(
            &proof,
            &cap_dir,
            &staging_root,
            &verified,
            "exectrav",
            &ResourceLimits::default(),
        )
        .is_err());

        // Host symlink rejected in ApprovedReadOnlyMount.
        #[cfg(unix)]
        {
            let real_host = root.join("real-host-dir");
            let sym_host = root.join("sym-host-dir");
            fs::create_dir_all(&real_host).unwrap();
            std::os::unix::fs::symlink(&real_host, &sym_host).unwrap();
            let bad_mount = ApprovedReadOnlyMount {
                host_source: sym_host,
                container_destination: "/opt/libs".to_string(),
            };
            assert!(matches!(
                bad_mount.validate().unwrap_err(),
                NsepError::UnsafePath(_)
            ));
        }

        // OciConfig strict validator rejects non-readonly rootfs, host bind mounts, and ptrace syscall.
        let tmp2 = TempDir::new().unwrap();
        let (cap2, ver2) = make_verified_v3_capsule(
            tmp2.path(),
            &[("bin/app", b"ok", "application/octet-stream")],
            "bin/app",
        );
        let rootfs2 = RootfsAssembler::assemble(
            &proof,
            &cap2,
            &staging_root,
            &ver2,
            "execgood",
            &ResourceLimits::default(),
        )
        .unwrap();
        let bundle2 = OciBundleBuilder::build(
            rootfs2,
            &ver2,
            &OciBundleBuildParams {
                target_arch: "x86_64",
                host_euid: 1000,
                host_egid: 1000,
                scope_id: "rel-1",
                execution_id: "execgood",
                enclave_generation: 1,
                runtime_id: "crun",
                workload_args: &[],
                approved_ro_mounts: &[],
            },
        )
        .unwrap();
        let mut mutated = bundle2.oci_config().clone();
        mutated.root.readonly = false;
        let ctx = OciValidationContext {
            expected_capsule_digest: &ver2.capsule_digest,
            expected_scope_id: "rel-1",
            expected_execution_id: "execgood",
            expected_enclave_generation: 1,
            expected_runtime_id: "crun",
            expected_profile: bundle2.effective_profile(),
            approved_ro_mounts: &[],
        };
        assert!(mutated.validate_strict(&ctx).is_err());

        let mut bind_hack = bundle2.oci_config().clone();
        bind_hack.mounts.push(OciMount {
            destination: "/host-etc".to_string(),
            mount_type: "bind".to_string(),
            source: "/etc".to_string(),
            options: vec!["rbind".to_string(), "rw".to_string()],
        });
        assert!(bind_hack.validate_strict(&ctx).is_err());

        let mut ptrace_hack = bundle2.oci_config().clone();
        ptrace_hack.linux.seccomp.syscalls[0]
            .names
            .push("ptrace".to_string());
        assert!(ptrace_hack.validate_strict(&ctx).is_err());
    }
}
