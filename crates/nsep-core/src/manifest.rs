//! NSEP v0.1 Capsule Manifest, Enterprise Approval, and deterministic path validation.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::cbor::{from_canonical_cbor, sha256_prefixed, to_canonical_cbor};
use crate::error::{NsepError, Result};
use crate::limits::{
    checked_accumulate_payload_bytes, validate_single_payload_size, ResourceLimits,
};
use crate::providers::{EnclaveIdentityAssurance, EnclaveInstanceIdentity};
use crate::sealing::{
    SealContext, SealSupplyChainBinding, SealedPayloadDescriptor, SealingHeader,
    SEALING_CIPHER_SUITE_HPKE_XCHACHA20,
};
use crate::supply_chain::SupplyChainMetadata;
use crate::{NSEP_PROTOCOL_VERSION, NSEP_PROTOCOL_VERSION_V0_2};

/// Metadata describing one content-addressed payload artifact inside a Sealed Capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PayloadEntry {
    /// Normalized relative POSIX path inside the staged workload (e.g., `"bin/demo-workload"`).
    pub logical_path: String,
    /// Relative content-addressed path under `payload/` (e.g., `"sha256/<hex>"`).
    pub content_address: String,
    /// IANA or vendor media type string.
    pub media_type: String,
    /// Exact file size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 digest of the raw file bytes.
    pub sha256: String,
}

/// Schema version identifier for [`ExecutionRequirements`] v2 (`"nsep-exec-req/v2"`).
pub const EXECUTION_REQUIREMENTS_SCHEMA_VERSION: &str = "nsep-exec-req/v2";

/// Explicit alias for the Phase 1 v2 execution-requirements schema version.
pub const EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V2: &str = EXECUTION_REQUIREMENTS_SCHEMA_VERSION;

/// Schema version identifier for v3 OCI-enabled execution requirements (`"nsep-exec-req/v3"`).
pub const EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3: &str = "nsep-exec-req/v3";

/// Number of bytes per MiB (`2^20`) used by [`ExecutionRequirements::min_memory_mb`].
pub const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Maximum permitted OCI memory limit in MiB (1 TiB, fitting safely within signed 64-bit cgroup limits).
pub const MAX_OCI_MEMORY_MIB: u64 = 1_048_576;

/// Minimum CFS CPU period in microseconds (`cpu.cfs_period_us`: 1 ms).
pub const MIN_OCI_CPU_PERIOD_US: u64 = 1_000;

/// Maximum CFS CPU period in microseconds (`cpu.cfs_period_us`: 1 s).
pub const MAX_OCI_CPU_PERIOD_US: u64 = 1_000_000;

/// Minimum CFS CPU quota in microseconds (`cpu.cfs_quota_us`: 1 ms).
pub const MIN_OCI_CPU_QUOTA_US: u64 = 1_000;

/// Maximum CFS CPU quota in microseconds (up to 64 full CPU cores per 1 s period).
pub const MAX_OCI_CPU_QUOTA_US: u64 = 64_000_000;

/// Maximum permitted concurrent process/thread limit (`pids.max`) for Phase 2-A OCI containers.
pub const MAX_OCI_PIDS: u64 = 65_536;

/// Maximum permitted writable `tmpfs` `/tmp` size in MiB for Phase 2-A OCI containers.
pub const MAX_OCI_TMPFS_MIB: u64 = 65_536;

/// Maximum permitted wall-clock workload timeout in seconds (24 hours).
pub const MAX_OCI_EXECUTION_SECONDS: u64 = 86_400;

/// Closed seccomp syscall policy selection for `"nsep-exec-req/v3"` OCI manifests.
///
/// Unconfined/disabled seccomp modes are intentionally absent and rejected at deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeccompProfile {
    /// Strict Phase 2-A syscall allowlist (`"strict_allowlist"`).
    StrictAllowlist,
}

/// OCI container isolation and bounded resource requirements for `"nsep-exec-req/v3"` manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciExecutionProfile {
    /// Hard memory ceiling in MiB (`1..=MAX_OCI_MEMORY_MIB`, and `>= min_memory_mb`).
    pub max_memory_mb: u64,
    /// CFS CPU quota in microseconds per `cpu_period_us` (`MIN_OCI_CPU_QUOTA_US..=MAX_OCI_CPU_QUOTA_US`).
    pub cpu_quota_us: u64,
    /// CFS CPU period in microseconds (`MIN_OCI_CPU_PERIOD_US..=MAX_OCI_CPU_PERIOD_US`).
    pub cpu_period_us: u64,
    /// Hard maximum process/thread count (`1..=MAX_OCI_PIDS`).
    pub max_pids: u64,
    /// Read-only container root filesystem requirement (must be `true` in Phase 2-A).
    pub readonly_rootfs: bool,
    /// Bounded writable `tmpfs` `/tmp` allocation in MiB (`0..=min(MAX_OCI_TMPFS_MIB, max_memory_mb)`).
    pub writable_tmpfs_mb: u64,
    /// Maximum workload execution duration in seconds (`1..=MAX_OCI_EXECUTION_SECONDS`).
    pub max_execution_seconds: u64,
    /// Required closed seccomp syscall policy.
    pub seccomp_profile: SeccompProfile,
}

impl OciExecutionProfile {
    /// Returns conservative Phase 2-A baseline OCI profile parameters (`512 MiB`, 1 vCPU,
    /// `64` PIDs, read-only rootfs, `64 MiB` `/tmp`, `300s` timeout, `strict_allowlist` seccomp).
    pub fn baseline_default() -> Self {
        Self {
            max_memory_mb: 512,
            cpu_quota_us: 100_000,
            cpu_period_us: 100_000,
            max_pids: 64,
            readonly_rootfs: true,
            writable_tmpfs_mb: 64,
            max_execution_seconds: 300,
            seccomp_profile: SeccompProfile::StrictAllowlist,
        }
    }

    /// Computes `max_memory_mb * BYTES_PER_MIB`, verifying it fits within both `u64` and `i64`
    /// byte limits required by OCI and Linux cgroup interfaces.
    pub fn max_memory_bytes(&self) -> Result<u64> {
        let bytes = self
            .max_memory_mb
            .checked_mul(BYTES_PER_MIB)
            .ok_or_else(|| {
                NsepError::InvalidManifest(format!(
                    "oci_profile.max_memory_mb {} overflows u64 byte representation",
                    self.max_memory_mb
                ))
            })?;
        if i64::try_from(bytes).is_err() {
            return Err(NsepError::InvalidManifest(format!(
                "oci_profile.max_memory_mb {} exceeds i64 byte ceiling",
                self.max_memory_mb
            )));
        }
        Ok(bytes)
    }

    /// Strictly validates all Phase 2-A OCI resource bounds and mandatory isolation flags.
    pub fn validate(&self, min_memory_mb: u64) -> Result<()> {
        if self.max_memory_mb == 0 || self.max_memory_mb > MAX_OCI_MEMORY_MIB {
            return Err(NsepError::InvalidManifest(format!(
                "oci_profile.max_memory_mb {} must be in 1..={MAX_OCI_MEMORY_MIB}",
                self.max_memory_mb
            )));
        }
        if self.max_memory_mb < min_memory_mb {
            return Err(NsepError::InvalidManifest(format!(
                "oci_profile.max_memory_mb ({}) must be >= min_memory_mb ({min_memory_mb})",
                self.max_memory_mb
            )));
        }
        let _ = self.max_memory_bytes()?;

        if !(MIN_OCI_CPU_PERIOD_US..=MAX_OCI_CPU_PERIOD_US).contains(&self.cpu_period_us) {
            return Err(NsepError::InvalidManifest(format!(
                "oci_profile.cpu_period_us {} must be in {MIN_OCI_CPU_PERIOD_US}..={MAX_OCI_CPU_PERIOD_US}",
                self.cpu_period_us
            )));
        }
        if !(MIN_OCI_CPU_QUOTA_US..=MAX_OCI_CPU_QUOTA_US).contains(&self.cpu_quota_us) {
            return Err(NsepError::InvalidManifest(format!(
                "oci_profile.cpu_quota_us {} must be in {MIN_OCI_CPU_QUOTA_US}..={MAX_OCI_CPU_QUOTA_US}",
                self.cpu_quota_us
            )));
        }
        if self.max_pids == 0 || self.max_pids > MAX_OCI_PIDS {
            return Err(NsepError::InvalidManifest(format!(
                "oci_profile.max_pids {} must be in 1..={MAX_OCI_PIDS}",
                self.max_pids
            )));
        }
        if !self.readonly_rootfs {
            return Err(NsepError::InvalidManifest(
                "oci_profile.readonly_rootfs must be true for Phase 2-A OCI execution".to_string(),
            ));
        }
        if self.writable_tmpfs_mb > MAX_OCI_TMPFS_MIB || self.writable_tmpfs_mb > self.max_memory_mb
        {
            return Err(NsepError::InvalidManifest(format!(
                "oci_profile.writable_tmpfs_mb {} exceeds permitted tmpfs ceiling (max={}, memory={})",
                self.writable_tmpfs_mb, MAX_OCI_TMPFS_MIB, self.max_memory_mb
            )));
        }
        if self.max_execution_seconds == 0 || self.max_execution_seconds > MAX_OCI_EXECUTION_SECONDS
        {
            return Err(NsepError::InvalidManifest(format!(
                "oci_profile.max_execution_seconds {} must be in 1..={MAX_OCI_EXECUTION_SECONDS}",
                self.max_execution_seconds
            )));
        }
        match self.seccomp_profile {
            SeccompProfile::StrictAllowlist => {}
        }
        Ok(())
    }
}

/// Explicit runtime simulation policy declared in [`CapsuleManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SimulationPolicy {
    /// Prohibits simulated runtimes; requires a non-simulated production or hardware runtime.
    ProhibitSimulated,
    /// Requires a simulated runtime; non-simulated production runtimes must reject so dev/demo
    /// capsules are never executed as production workloads.
    RequireSimulated,
    /// Permits either a simulated or non-simulated runtime, provided every other requirement
    /// (attestation, network isolation, memory bounds) is strictly satisfied.
    AllowSimulated,
}

/// Execution requirements authenticated inside [`CapsuleManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExecutionRequirements {
    /// Explicit execution-requirements schema version (`"nsep-exec-req/v2"` or `"nsep-exec-req/v3"`).
    pub schema_version: String,
    /// Optional normalized logical path of the workload entrypoint executable inside `payloads`.
    pub entrypoint: Option<String>,
    /// Unambiguous runtime simulation policy replacing the ambiguous `simulated_only` boolean.
    pub simulation_policy: SimulationPolicy,
    /// When `true`, requires hardware-backed attestation (`HardwareBacked`) bound to the exact
    /// capsule digest, deployment challenge, and intended runtime. Simulated software quotes
    /// never satisfy `requires_attestation = true`.
    pub requires_attestation: bool,
    /// Declared minimum enforceable memory capacity/limit in MiB (`1 MiB = 1_048_576 bytes`;
    /// `0` indicates no enforceable memory guarantee is required).
    pub min_memory_mb: u64,
    /// When `true`, requires a runtime that actively enforces workload network isolation.
    pub network_isolated: bool,
    /// Optional OCI workload isolation and resource profile (strictly forbidden on `nsep-exec-req/v2`,
    /// mandatory on `nsep-exec-req/v3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_profile: Option<OciExecutionProfile>,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum ExecReqField {
    SchemaVersion,
    Entrypoint,
    SimulationPolicy,
    RequiresAttestation,
    MinMemoryMb,
    NetworkIsolated,
    OciProfile,
}

const EXEC_REQ_V2_FIELDS: &[&str] = &[
    "schema_version",
    "entrypoint",
    "simulation_policy",
    "requires_attestation",
    "min_memory_mb",
    "network_isolated",
];

impl<'de> Deserialize<'de> for ExecutionRequirements {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ExecReqVisitor;

        impl<'de> Visitor<'de> for ExecReqVisitor {
            type Value = ExecutionRequirements;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a map representing ExecutionRequirements (v2 or v3)")
            }

            fn visit_map<V>(
                self,
                mut map: V,
            ) -> std::result::Result<ExecutionRequirements, V::Error>
            where
                V: MapAccess<'de>,
            {
                let mut schema_version: Option<String> = None;
                let mut entrypoint: Option<Option<String>> = None;
                let mut simulation_policy: Option<SimulationPolicy> = None;
                let mut requires_attestation: Option<bool> = None;
                let mut min_memory_mb: Option<u64> = None;
                let mut network_isolated: Option<bool> = None;
                let mut oci_profile: Option<OciExecutionProfile> = None;
                let mut saw_oci_profile = false;

                while let Some(key) = map.next_key::<ExecReqField>()? {
                    match key {
                        ExecReqField::SchemaVersion => {
                            if schema_version.is_some() {
                                return Err(de::Error::duplicate_field("schema_version"));
                            }
                            schema_version = Some(map.next_value()?);
                        }
                        ExecReqField::Entrypoint => {
                            if entrypoint.is_some() {
                                return Err(de::Error::duplicate_field("entrypoint"));
                            }
                            entrypoint = Some(map.next_value()?);
                        }
                        ExecReqField::SimulationPolicy => {
                            if simulation_policy.is_some() {
                                return Err(de::Error::duplicate_field("simulation_policy"));
                            }
                            simulation_policy = Some(map.next_value()?);
                        }
                        ExecReqField::RequiresAttestation => {
                            if requires_attestation.is_some() {
                                return Err(de::Error::duplicate_field("requires_attestation"));
                            }
                            requires_attestation = Some(map.next_value()?);
                        }
                        ExecReqField::MinMemoryMb => {
                            if min_memory_mb.is_some() {
                                return Err(de::Error::duplicate_field("min_memory_mb"));
                            }
                            min_memory_mb = Some(map.next_value()?);
                        }
                        ExecReqField::NetworkIsolated => {
                            if network_isolated.is_some() {
                                return Err(de::Error::duplicate_field("network_isolated"));
                            }
                            network_isolated = Some(map.next_value()?);
                        }
                        ExecReqField::OciProfile => {
                            if saw_oci_profile {
                                return Err(de::Error::duplicate_field("oci_profile"));
                            }
                            saw_oci_profile = true;
                            oci_profile = map.next_value()?;
                        }
                    }
                }

                let schema_version =
                    schema_version.ok_or_else(|| de::Error::missing_field("schema_version"))?;
                let entrypoint =
                    entrypoint.ok_or_else(|| de::Error::missing_field("entrypoint"))?;
                let simulation_policy = simulation_policy
                    .ok_or_else(|| de::Error::missing_field("simulation_policy"))?;
                let requires_attestation = requires_attestation
                    .ok_or_else(|| de::Error::missing_field("requires_attestation"))?;
                let min_memory_mb =
                    min_memory_mb.ok_or_else(|| de::Error::missing_field("min_memory_mb"))?;
                let network_isolated =
                    network_isolated.ok_or_else(|| de::Error::missing_field("network_isolated"))?;

                if schema_version == EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V2 && saw_oci_profile {
                    return Err(de::Error::unknown_field("oci_profile", EXEC_REQ_V2_FIELDS));
                }
                if schema_version == EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3
                    && (!saw_oci_profile || oci_profile.is_none())
                {
                    return Err(de::Error::missing_field("oci_profile"));
                }

                Ok(ExecutionRequirements {
                    schema_version,
                    entrypoint,
                    simulation_policy,
                    requires_attestation,
                    min_memory_mb,
                    network_isolated,
                    oci_profile,
                })
            }
        }

        deserializer.deserialize_map(ExecReqVisitor)
    }
}

impl Default for ExecutionRequirements {
    /// Fail-closed strict defaults suitable for production-grade deployment requirements.
    ///
    /// For Phase 1 local demonstration capsules targeting [`crate::providers::SimulatedWorkloadRuntime`],
    /// construct explicit requirements via [`Self::simulated_demo`].
    fn default() -> Self {
        Self {
            schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION.to_string(),
            entrypoint: None,
            simulation_policy: SimulationPolicy::ProhibitSimulated,
            requires_attestation: true,
            min_memory_mb: 64,
            network_isolated: true,
            oci_profile: None,
        }
    }
}

impl ExecutionRequirements {
    /// Returns explicit Phase 1 simulated-demo requirements aligned with the actual guarantees of
    /// [`crate::providers::SimulatedWorkloadRuntime`] (no false claims of hardware attestation,
    /// network isolation, or enforceable memory limits).
    pub fn simulated_demo(entrypoint: Option<String>) -> Self {
        Self {
            schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION.to_string(),
            entrypoint,
            simulation_policy: SimulationPolicy::RequireSimulated,
            requires_attestation: false,
            min_memory_mb: 0,
            network_isolated: false,
            oci_profile: None,
        }
    }

    /// Constructs strict `"nsep-exec-req/v3"` requirements carrying an explicit
    /// [`OciExecutionProfile`], prohibiting simulated runtimes and requiring network isolation.
    pub fn oci_v3(
        entrypoint: Option<String>,
        requires_attestation: bool,
        min_memory_mb: u64,
        oci_profile: OciExecutionProfile,
    ) -> Self {
        Self {
            schema_version: EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3.to_string(),
            entrypoint,
            simulation_policy: SimulationPolicy::ProhibitSimulated,
            requires_attestation,
            min_memory_mb,
            network_isolated: true,
            oci_profile: Some(oci_profile),
        }
    }

    /// Computes the required minimum memory in bytes (`min_memory_mb * 1_048_576`), rejecting
    /// integer overflow.
    pub fn min_memory_bytes(&self) -> Result<u64> {
        self.min_memory_mb
            .checked_mul(BYTES_PER_MIB)
            .ok_or_else(|| {
                NsepError::InvalidManifest(format!(
                    "min_memory_mb {} overflows u64 byte representation",
                    self.min_memory_mb
                ))
            })
    }

    /// Validates schema version (`v2` vs `v3`), OCI profile bounds (when `v3`), arithmetic
    /// bounds, canonical entrypoint path, and optional payload membership.
    pub fn validate(&self, known_payload_paths: Option<&BTreeSet<String>>) -> Result<()> {
        match self.schema_version.as_str() {
            EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V2 => {
                if self.oci_profile.is_some() {
                    return Err(NsepError::InvalidManifest(
                        "nsep-exec-req/v2 must not include `oci_profile` (use nsep-exec-req/v3)"
                            .to_string(),
                    ));
                }
            }
            EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3 => {
                if self.simulation_policy == SimulationPolicy::RequireSimulated {
                    return Err(NsepError::InvalidManifest(
                        "nsep-exec-req/v3 forbids `simulation_policy = require_simulated`"
                            .to_string(),
                    ));
                }
                let profile = self.oci_profile.as_ref().ok_or_else(|| {
                    NsepError::InvalidManifest(
                        "nsep-exec-req/v3 requires `oci_profile`".to_string(),
                    )
                })?;
                profile.validate(self.min_memory_mb)?;
            }
            other => {
                return Err(NsepError::InvalidManifest(format!(
                    "unsupported execution_requirements schema_version `{other}` (expected `{EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V2}` or `{EXECUTION_REQUIREMENTS_SCHEMA_VERSION_V3}`)"
                )));
            }
        }
        let _ = self.min_memory_bytes()?;
        if let Some(entrypoint) = &self.entrypoint {
            let norm_entry = normalize_relative_path(entrypoint)?;
            if &norm_entry != entrypoint {
                return Err(NsepError::InvalidManifest(format!(
                    "non-canonical entrypoint `{entrypoint}` (expected `{norm_entry}`)"
                )));
            }
            if let Some(paths) = known_payload_paths {
                if !paths.contains(&norm_entry) {
                    return Err(NsepError::InvalidManifest(format!(
                        "declared entrypoint `{entrypoint}` is not present in payloads"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Deterministic NSEP v0.1 Sealed Capsule manifest (`manifest.cbor`).
///
/// Contains only deterministic fields (no floating-point types or ambient timestamps).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleManifest {
    /// Protocol identifier (`"nsep/v0.1"`).
    pub protocol_version: String,
    /// Application identifier (e.g., `"demo-workload"`).
    pub application_id: String,
    /// Vendor identifier (must match the signing `VendorRelease` key's `entity_id`).
    pub vendor_id: String,
    /// Human-readable application version (e.g., `"0.1.0"`).
    pub application_version: String,
    /// Monotonically increasing release sequence number for offline anti-rollback updates.
    pub release_sequence: u64,
    /// Sorted list of content-addressed payload entries.
    pub payloads: Vec<PayloadEntry>,
    /// Declared workload execution requirements.
    pub execution_requirements: ExecutionRequirements,
}

impl CapsuleManifest {
    /// Computes the canonical CBOR bytes and the `"sha256:<hex>"` capsule digest.
    pub fn canonical_bytes_and_digest(&self) -> Result<(Vec<u8>, String)> {
        self.validate()?;
        let bytes = to_canonical_cbor(self)?;
        let digest = sha256_prefixed(&bytes);
        Ok((bytes, digest))
    }

    /// Validates all structural, path-safety, ordering, and digest invariants of the manifest.
    pub fn validate(&self) -> Result<()> {
        if self.protocol_version != NSEP_PROTOCOL_VERSION {
            return Err(NsepError::InvalidManifest(format!(
                "unsupported protocol_version `{}` (expected `{}`)",
                self.protocol_version, NSEP_PROTOCOL_VERSION
            )));
        }
        validate_non_empty_identifier("application_id", &self.application_id)?;
        validate_non_empty_identifier("vendor_id", &self.vendor_id)?;
        if self.application_version.trim().is_empty()
            || self.application_version.chars().any(|c| c.is_control())
        {
            return Err(NsepError::InvalidManifest(
                "application_version must be non-empty without control characters".to_string(),
            ));
        }
        if self.release_sequence == 0 {
            return Err(NsepError::InvalidManifest(
                "release_sequence must be >= 1".to_string(),
            ));
        }
        let seen_paths = validate_canonical_logical_paths(
            self.payloads.iter().map(|e| e.logical_path.as_str()),
            "capsule manifest must declare at least one payload entry",
        )?;

        let mut content_sizes: std::collections::BTreeMap<&str, u64> =
            std::collections::BTreeMap::new();
        for entry in &self.payloads {
            validate_sha256_hex(&entry.sha256)?;
            let expected_addr = format!("sha256/{}", entry.sha256);
            if entry.content_address != expected_addr {
                return Err(NsepError::InvalidManifest(format!(
                    "payload `{}` has content_address `{}` (expected `{expected_addr}`)",
                    entry.logical_path, entry.content_address
                )));
            }
            if let Some(prev_size) = content_sizes.insert(entry.sha256.as_str(), entry.size) {
                if prev_size != entry.size {
                    return Err(NsepError::InvalidManifest(format!(
                        "conflicting payload sizes for content digest `{}`: {prev_size} vs {}",
                        entry.sha256, entry.size
                    )));
                }
            }
            if entry.media_type.trim().is_empty() {
                return Err(NsepError::InvalidManifest(format!(
                    "payload `{}` has empty media_type",
                    entry.logical_path
                )));
            }
        }

        self.execution_requirements.validate(Some(&seen_paths))?;

        Ok(())
    }
}

/// Sealing posture declared explicitly inside `nsep/v0.2` capsule manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealingMode {
    /// Payloads are stored unencrypted in content-addressed `payload/sha256/<hex>`.
    Plaintext,
    /// Payloads are HPKE + `StreamBE32<XChaCha20Poly1305>` encrypted in `sealed/sha256/<ct_hex>`.
    Sealed,
}

/// NSEP Phase 2-B/2-C Capsule Manifest (`"nsep/v0.2"`), extending `nsep/v0.1` without altering legacy
/// `v0.1` canonical CBOR encoding or digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapsuleManifestV2 {
    /// Protocol identifier (must be `"nsep/v0.2"`).
    pub protocol_version: String,
    /// Application identifier.
    pub application_id: String,
    /// Vendor identifier (must match signing `VendorRelease` key `entity_id`).
    pub vendor_id: String,
    /// Human-readable application version string.
    pub application_version: String,
    /// Monotonically increasing release sequence (`>= 1`).
    pub release_sequence: u64,
    /// Explicit confidentiality sealing mode (`plaintext` or `sealed`).
    pub sealing_mode: SealingMode,
    /// Sorted plaintext payload entries (present iff `sealing_mode == Plaintext`).
    pub payloads: Vec<PayloadEntry>,
    /// Sorted encrypted payload descriptors (present iff `sealing_mode == Sealed`).
    pub sealed_payloads: Vec<SealedPayloadDescriptor>,
    /// Cryptographic DEK recipient envelopes & encrypted digest table (present iff `sealing_mode == Sealed`).
    pub sealing: Option<SealingHeader>,
    /// Optional Phase 2-C SBOM & provenance metadata commitment.
    pub supply_chain: Option<SupplyChainMetadata>,
    /// Declared workload execution & OCI isolation requirements.
    pub execution_requirements: ExecutionRequirements,
}

impl CapsuleManifestV2 {
    /// Reconstructs the deterministic [`SealContext`] bound into HPKE DEK wrapping and AEAD AADs
    /// when `sealing_mode == SealingMode::Sealed`.
    pub fn seal_context(&self) -> Result<Option<SealContext>> {
        let Some(header) = &self.sealing else {
            return Ok(None);
        };
        let sc_binding = self
            .supply_chain
            .as_ref()
            .and_then(|sc| sc.sbom.as_ref())
            .map(|sbom| SealSupplyChainBinding {
                sbom_format: sbom.format.as_str().to_string(),
                sbom_spec_version: sbom.spec_version.clone(),
                sbom_completeness: sbom.completeness.as_str().to_string(),
                sbom_sha256: sbom.sbom_sha256.clone(),
            });
        Ok(Some(SealContext {
            protocol_version: self.protocol_version.clone(),
            vendor_id: self.vendor_id.clone(),
            application_id: self.application_id.clone(),
            application_version: self.application_version.clone(),
            release_sequence: self.release_sequence,
            execution_requirements: self.execution_requirements.clone(),
            cipher_suite: header.cipher_suite.clone(),
            hkdf_salt_b64: header.hkdf_salt_b64.clone(),
            supply_chain_binding: sc_binding,
        }))
    }

    /// Computes canonical CBOR bytes and `"sha256:<hex>"` digest for this `v0.2` manifest.
    pub fn canonical_bytes_and_digest(&self) -> Result<(Vec<u8>, String)> {
        self.validate()?;
        let bytes = to_canonical_cbor(self)?;
        let digest = sha256_prefixed(&bytes);
        Ok((bytes, digest))
    }

    /// Validates all structural, sealing, supply-chain, and execution-requirement invariants using
    /// default [`ResourceLimits`].
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limits(&ResourceLimits::default())
    }

    /// Validates all `nsep/v0.2` manifest invariants under explicit [`ResourceLimits`].
    pub fn validate_with_limits(&self, limits: &ResourceLimits) -> Result<()> {
        limits.validate()?;
        if self.protocol_version != NSEP_PROTOCOL_VERSION_V0_2 {
            return Err(NsepError::InvalidManifest(format!(
                "unsupported v2 protocol_version `{}` (expected `{NSEP_PROTOCOL_VERSION_V0_2}`)",
                self.protocol_version
            )));
        }
        validate_non_empty_identifier("application_id", &self.application_id)?;
        validate_non_empty_identifier("vendor_id", &self.vendor_id)?;
        if self.application_version.trim().is_empty()
            || self.application_version.chars().any(|c| c.is_control())
        {
            return Err(NsepError::InvalidManifest(
                "application_version must be non-empty without control characters".to_string(),
            ));
        }
        if self.release_sequence == 0 {
            return Err(NsepError::InvalidManifest(
                "release_sequence must be >= 1".to_string(),
            ));
        }

        if let Some(sc) = &self.supply_chain {
            sc.validate(limits)?;
        }

        let known_paths = match self.sealing_mode {
            SealingMode::Plaintext => {
                if !self.sealed_payloads.is_empty() || self.sealing.is_some() {
                    return Err(NsepError::SealingError(
                        "plaintext v0.2 manifest must not declare `sealed_payloads` or `sealing`"
                            .to_string(),
                    ));
                }
                if self.payloads.len() > limits.max_capsule_payload_count {
                    return Err(NsepError::InvalidManifest(format!(
                        "manifest payload count {} exceeds limit ({})",
                        self.payloads.len(),
                        limits.max_capsule_payload_count
                    )));
                }
                let paths = validate_canonical_logical_paths(
                    self.payloads.iter().map(|e| e.logical_path.as_str()),
                    "plaintext v0.2 manifest must declare at least one payload entry",
                )?;
                let mut total = 0u64;
                let mut content_sizes: std::collections::BTreeMap<&str, u64> =
                    std::collections::BTreeMap::new();
                for entry in &self.payloads {
                    validate_single_payload_size(
                        entry.size,
                        limits.max_capsule_payload_file_bytes,
                        &entry.logical_path,
                    )?;
                    total = checked_accumulate_payload_bytes(
                        total,
                        entry.size,
                        limits.max_capsule_total_bytes,
                        &entry.logical_path,
                    )?;
                    validate_sha256_hex(&entry.sha256)?;
                    let expected_addr = format!("sha256/{}", entry.sha256);
                    if entry.content_address != expected_addr {
                        return Err(NsepError::InvalidManifest(format!(
                            "payload `{}` content_address mismatch",
                            entry.logical_path
                        )));
                    }
                    if let Some(prev_size) = content_sizes.insert(entry.sha256.as_str(), entry.size)
                    {
                        if prev_size != entry.size {
                            return Err(NsepError::InvalidManifest(format!(
                                "conflicting payload sizes for content digest `{}`",
                                entry.sha256
                            )));
                        }
                    }
                    if entry.media_type.trim().is_empty() {
                        return Err(NsepError::InvalidManifest(format!(
                            "payload `{}` has empty media_type",
                            entry.logical_path
                        )));
                    }
                }
                paths
            }
            SealingMode::Sealed => {
                if !self.payloads.is_empty() {
                    return Err(NsepError::SealingError(
                        "sealed v0.2 manifest must not declare unencrypted `payloads`".to_string(),
                    ));
                }
                let header = self.sealing.as_ref().ok_or_else(|| {
                    NsepError::SealingError(
                        "sealed v0.2 manifest missing required `sealing` header".to_string(),
                    )
                })?;
                if header.cipher_suite != SEALING_CIPHER_SUITE_HPKE_XCHACHA20 {
                    return Err(NsepError::SealingError(format!(
                        "unsupported cipher_suite `{}`",
                        header.cipher_suite
                    )));
                }
                let seal_ctx = self.seal_context()?.ok_or_else(|| {
                    NsepError::SealingError("missing SealContext for sealed manifest".to_string())
                })?;
                header.validate(&seal_ctx, limits)?;

                if self.sealed_payloads.len() > limits.max_capsule_payload_count {
                    return Err(NsepError::InvalidManifest(format!(
                        "sealed_payloads count {} exceeds limit ({})",
                        self.sealed_payloads.len(),
                        limits.max_capsule_payload_count
                    )));
                }
                let paths = validate_canonical_logical_paths(
                    self.sealed_payloads.iter().map(|e| e.logical_path.as_str()),
                    "sealed v0.2 manifest must declare at least one sealed payload",
                )?;
                let mut total_pt = 0u64;
                for desc in &self.sealed_payloads {
                    desc.validate(limits)?;
                    let min_ct = desc.chunk_count * crate::sealing::AEAD_TAG_BYTES;
                    let implied_pt = desc.ciphertext_size - min_ct;
                    total_pt = checked_accumulate_payload_bytes(
                        total_pt,
                        implied_pt,
                        limits.max_capsule_total_bytes,
                        &desc.logical_path,
                    )?;
                }
                paths
            }
        };

        self.execution_requirements.validate(Some(&known_paths))?;
        Ok(())
    }

    /// Projects release identity, requirements, and plaintext payloads (empty when sealed) into a
    /// read-only [`CapsuleManifest`] summary for non-cryptographic UI/API inspection callers.
    pub fn to_metadata_projection(&self) -> CapsuleManifest {
        CapsuleManifest {
            protocol_version: self.protocol_version.clone(),
            application_id: self.application_id.clone(),
            vendor_id: self.vendor_id.clone(),
            application_version: self.application_version.clone(),
            release_sequence: self.release_sequence,
            payloads: self.payloads.clone(),
            execution_requirements: self.execution_requirements.clone(),
        }
    }
}

/// Version-agnostic wrapper over canonical CBOR `nsep/v0.1` and `nsep/v0.2` capsule manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsuleManifestDocument {
    /// Legacy/Phase 1 `nsep/v0.1` plaintext capsule manifest.
    V1(Box<CapsuleManifest>),
    /// Phase 2-B/2-C `nsep/v0.2` capsule manifest (plaintext or sealed, optional supply chain).
    V2(Box<CapsuleManifestV2>),
}

impl CapsuleManifestDocument {
    /// Strictly decodes canonical CBOR bytes as either `nsep/v0.1` or `nsep/v0.2`, failing closed on
    /// unknown fields, invalid protocol versions, or limit violations.
    pub fn from_canonical_cbor_with_limits(bytes: &[u8], limits: &ResourceLimits) -> Result<Self> {
        limits.validate()?;
        if let Ok(m1) = from_canonical_cbor::<CapsuleManifest>(bytes) {
            m1.validate()?;
            if m1.payloads.len() > limits.max_capsule_payload_count {
                return Err(NsepError::InvalidManifest(format!(
                    "manifest payload count {} exceeds maximum permitted ({})",
                    m1.payloads.len(),
                    limits.max_capsule_payload_count
                )));
            }
            return Ok(Self::V1(Box::new(m1)));
        }

        let m2 = from_canonical_cbor::<CapsuleManifestV2>(bytes)?;
        m2.validate_with_limits(limits)?;
        Ok(Self::V2(Box::new(m2)))
    }

    /// Returns the sealing posture (`Plaintext` for `v0.1`, declared mode for `v0.2`).
    pub fn sealing_mode(&self) -> SealingMode {
        match self {
            Self::V1(_) => SealingMode::Plaintext,
            Self::V2(v2) => v2.sealing_mode,
        }
    }

    /// Returns the projected `CapsuleManifest` view (used by compatibility accessors).
    pub fn projection(&self) -> CapsuleManifest {
        match self {
            Self::V1(v1) => v1.as_ref().clone(),
            Self::V2(v2) => v2.to_metadata_projection(),
        }
    }
}

fn validate_canonical_logical_paths<'a>(
    paths: impl Iterator<Item = &'a str>,
    empty_msg: &str,
) -> Result<BTreeSet<String>> {
    let mut seen_paths = BTreeSet::new();
    let mut seen_lower_paths = BTreeSet::new();
    let mut dir_prefixes = BTreeSet::new();
    let mut dir_prefixes_lower = BTreeSet::new();
    let mut prev_path: Option<String> = None;

    for raw_path in paths {
        let normalized = normalize_relative_path(raw_path)?;
        if normalized != raw_path {
            return Err(NsepError::InvalidManifest(format!(
                "non-canonical logical_path `{raw_path}` (expected `{normalized}`)"
            )));
        }
        if !seen_paths.insert(normalized.clone()) {
            return Err(NsepError::UnsafePath(format!(
                "duplicate normalized logical_path `{normalized}`"
            )));
        }
        let lower = normalized.to_ascii_lowercase();
        if !seen_lower_paths.insert(lower.clone()) {
            return Err(NsepError::UnsafePath(format!(
                "case-conflicting logical_path `{normalized}`"
            )));
        }
        if dir_prefixes.contains(&normalized) || dir_prefixes_lower.contains(&lower) {
            return Err(NsepError::UnsafePath(format!(
                "conflicting payload entry: `{normalized}` collides with a directory prefix of another payload"
            )));
        }

        let segments: Vec<&str> = normalized.split('/').collect();
        let mut prefix = String::new();
        for dir_seg in &segments[..segments.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(dir_seg);
            let prefix_lower = prefix.to_ascii_lowercase();
            if seen_paths.contains(&prefix) || seen_lower_paths.contains(&prefix_lower) {
                return Err(NsepError::UnsafePath(format!(
                    "conflicting payload entry: directory prefix `{prefix}` for `{normalized}` collides with an existing file payload"
                )));
            }
            dir_prefixes.insert(prefix.clone());
            dir_prefixes_lower.insert(prefix_lower);
        }

        if let Some(prev) = &prev_path {
            if prev.as_str() >= raw_path {
                return Err(NsepError::InvalidManifest(format!(
                    "payload entries are not strictly sorted by logical_path (`{prev}` before `{raw_path}`)"
                )));
            }
        }
        prev_path = Some(raw_path.to_string());
    }

    if seen_paths.is_empty() {
        return Err(NsepError::InvalidManifest(empty_msg.to_string()));
    }
    Ok(seen_paths)
}

/// Explicit schema version identifier for enclave-bound v2 [`EnterpriseApproval`] artifacts.
pub const ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2: &str = "nsep-enterprise-approval/v2";

/// Legacy unbound v1 Enterprise authorization artifact (`application/vnd.nectrra.nsep.enterprise-approval.v1+cbor`).
///
/// Retained solely for read-only inspection and original v1 signature verification; legacy v1
/// approvals contain no enclave-instance identity bindings and **never** authorize deployment or
/// updates under the AUDIT-010 enclave-binding policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyEnterpriseApprovalV1 {
    /// Protocol identifier (`"nsep/v0.1"`).
    pub protocol_version: String,
    /// `"sha256:<hex>"` digest of the approved `manifest.cbor`.
    pub capsule_digest: String,
    /// Lowercase hex SHA-256 of the approved `manifest.cbor`.
    pub manifest_sha256: String,
    /// Application identifier bound by this approval.
    pub application_id: String,
    /// Vendor identifier bound by this approval.
    pub vendor_id: String,
    /// Application version bound by this approval.
    pub application_version: String,
    /// Release sequence bound by this approval.
    pub release_sequence: u64,
    /// Enterprise identifier issuing the approval (must match signing key `entity_id`).
    pub enterprise_id: String,
    /// Key ID of the Enterprise approver.
    pub approved_by_key_id: String,
    /// Short operator note for auditability.
    pub note: String,
}

impl LegacyEnterpriseApprovalV1 {
    /// Validates original v1 manifest/digest and identifier invariants.
    pub fn validate_against(
        &self,
        manifest: &CapsuleManifest,
        manifest_sha256_hex: &str,
    ) -> Result<()> {
        if self.protocol_version != NSEP_PROTOCOL_VERSION {
            return Err(NsepError::ApprovalRequired(format!(
                "unsupported legacy v1 approval protocol_version `{}`",
                self.protocol_version
            )));
        }
        let expected_digest = format!("sha256:{manifest_sha256_hex}");
        if self.manifest_sha256 != manifest_sha256_hex || self.capsule_digest != expected_digest {
            return Err(NsepError::ApprovalRequired(format!(
                "legacy v1 approval digest `{}` does not match manifest `{expected_digest}`",
                self.capsule_digest
            )));
        }
        if self.application_id != manifest.application_id
            || self.vendor_id != manifest.vendor_id
            || self.application_version != manifest.application_version
            || self.release_sequence != manifest.release_sequence
        {
            return Err(NsepError::ApprovalRequired(
                "legacy v1 approval identity/version metadata does not match manifest".to_string(),
            ));
        }
        validate_non_empty_identifier("enterprise_id", &self.enterprise_id)?;
        validate_non_empty_identifier("approved_by_key_id", &self.approved_by_key_id)?;
        Ok(())
    }
}

/// Separate enclave-bound Enterprise authorization artifact stored under `approvals/`.
///
/// Signed with DSSE payload type `application/vnd.nectrra.nsep.enterprise-approval.v2+cbor`
/// using an `EnterpriseApproval` key in the `Enterprise` trust domain, cryptographically binding
/// both the exact capsule manifest release and the authorized target OORT enclave instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnterpriseApproval {
    /// Explicit approval schema version (`"nsep-enterprise-approval/v2"`).
    pub schema_version: String,
    /// Protocol identifier (`"nsep/v0.1"`).
    pub protocol_version: String,
    /// `"sha256:<hex>"` digest of the approved `manifest.cbor`.
    pub capsule_digest: String,
    /// Lowercase hex SHA-256 of the approved `manifest.cbor`.
    pub manifest_sha256: String,
    /// Application identifier bound by this approval.
    pub application_id: String,
    /// Vendor identifier bound by this approval.
    pub vendor_id: String,
    /// Application version bound by this approval.
    pub application_version: String,
    /// Release sequence bound by this approval.
    pub release_sequence: u64,
    /// Enterprise identifier issuing the approval (must match signing key `entity_id` and target enclave).
    pub enterprise_id: String,
    /// Key ID of the Enterprise approver (must match verified signer `key_id`).
    pub approved_by_key_id: String,
    /// Human-readable enclave identifier authorized to deploy this capsule.
    pub enclave_id: String,
    /// Target enclave instance identity key identifier.
    pub enclave_identity_key_id: String,
    /// Target enclave instance public-key SHA-256 fingerprint (`"sha256:<64-hex>"`).
    pub enclave_identity_public_key_sha256: String,
    /// Target enclave identity generation/epoch (`>= 1`).
    pub enclave_identity_generation: u64,
    /// Expected identity assurance classification of the target enclave.
    pub enclave_identity_assurance: EnclaveIdentityAssurance,
    /// Short operator note for auditability.
    pub note: String,
}

impl EnterpriseApproval {
    /// Validates v2 schema metadata, manifest digest/identity bindings, signer fields, and
    /// syntactic enclave identity binding fields (`enclave_id`, key ID, SHA-256 fingerprint, generation).
    pub fn validate_against(
        &self,
        manifest: &CapsuleManifest,
        manifest_sha256_hex: &str,
    ) -> Result<()> {
        if self.schema_version != ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2 {
            return Err(NsepError::ApprovalRequired(format!(
                "unsupported approval schema_version `{}` (expected `{ENTERPRISE_APPROVAL_SCHEMA_VERSION_V2}`)",
                self.schema_version
            )));
        }
        if self.protocol_version != manifest.protocol_version
            || (self.protocol_version != NSEP_PROTOCOL_VERSION
                && self.protocol_version != NSEP_PROTOCOL_VERSION_V0_2)
        {
            return Err(NsepError::ApprovalRequired(format!(
                "unsupported approval protocol_version `{}` (manifest expects `{}`)",
                self.protocol_version, manifest.protocol_version
            )));
        }
        let expected_digest = format!("sha256:{manifest_sha256_hex}");
        if self.manifest_sha256 != manifest_sha256_hex || self.capsule_digest != expected_digest {
            return Err(NsepError::ApprovalRequired(format!(
                "approval digest `{}` does not match manifest `{expected_digest}`",
                self.capsule_digest
            )));
        }
        if self.application_id != manifest.application_id
            || self.vendor_id != manifest.vendor_id
            || self.application_version != manifest.application_version
            || self.release_sequence != manifest.release_sequence
        {
            return Err(NsepError::ApprovalRequired(
                "approval identity/version metadata does not match manifest".to_string(),
            ));
        }
        validate_non_empty_identifier("enterprise_id", &self.enterprise_id).map_err(|e| {
            NsepError::ApprovalRequired(format!("invalid approval enterprise_id: {e}"))
        })?;
        validate_non_empty_identifier("approved_by_key_id", &self.approved_by_key_id).map_err(
            |e| NsepError::ApprovalRequired(format!("invalid approval approved_by_key_id: {e}")),
        )?;
        validate_non_empty_identifier("enclave_id", &self.enclave_id).map_err(|e| {
            NsepError::ApprovalRequired(format!("invalid approval enclave_id: {e}"))
        })?;
        validate_non_empty_identifier("enclave_identity_key_id", &self.enclave_identity_key_id)
            .map_err(|e| {
                NsepError::ApprovalRequired(format!(
                    "invalid approval enclave_identity_key_id: {e}"
                ))
            })?;
        let fp_hex = self
            .enclave_identity_public_key_sha256
            .strip_prefix("sha256:")
            .ok_or_else(|| {
                NsepError::ApprovalRequired(format!(
                    "invalid approval enclave_identity_public_key_sha256 `{}` (expected `sha256:<64-hex>`)",
                    self.enclave_identity_public_key_sha256
                ))
            })?;
        validate_sha256_hex(fp_hex).map_err(|e| {
            NsepError::ApprovalRequired(format!(
                "invalid approval enclave_identity_public_key_sha256 `{}`: {e}",
                self.enclave_identity_public_key_sha256
            ))
        })?;
        if self.enclave_identity_generation == 0 {
            return Err(NsepError::ApprovalRequired(
                "approval enclave_identity_generation must be >= 1".to_string(),
            ));
        }
        Ok(())
    }

    /// Validates that this approval's authenticated enclave identity binding matches `target`.
    pub fn validate_enclave_binding(&self, target: &EnclaveInstanceIdentity) -> Result<()> {
        target.validate()?;
        if self.enterprise_id != target.enterprise_id {
            return Err(NsepError::ApprovalRequired(format!(
                "approval enterprise_id `{}` does not match enclave enterprise_id `{}`",
                self.enterprise_id, target.enterprise_id
            )));
        }
        if self.enclave_id != target.enclave_id {
            return Err(NsepError::ApprovalRequired(format!(
                "approval is bound to enclave_id `{}` instead of local enclave `{}`",
                self.enclave_id, target.enclave_id
            )));
        }
        if self.enclave_identity_key_id != target.identity_key_id {
            return Err(NsepError::ApprovalRequired(format!(
                "approval is bound to enclave identity_key_id `{}` instead of local `{}`",
                self.enclave_identity_key_id, target.identity_key_id
            )));
        }
        if self.enclave_identity_public_key_sha256 != target.identity_public_key_sha256 {
            return Err(NsepError::ApprovalRequired(format!(
                "approval enclave public key fingerprint `{}` does not match local enclave fingerprint `{}`",
                self.enclave_identity_public_key_sha256, target.identity_public_key_sha256
            )));
        }
        if self.enclave_identity_generation != target.identity_generation {
            return Err(NsepError::ApprovalRequired(format!(
                "approval is bound to enclave identity generation {} instead of current generation {}",
                self.enclave_identity_generation, target.identity_generation
            )));
        }
        if self.enclave_identity_assurance != target.assurance {
            return Err(NsepError::ApprovalRequired(format!(
                "approval enclave assurance {:?} does not match local enclave assurance {:?}",
                self.enclave_identity_assurance, target.assurance
            )));
        }
        Ok(())
    }

    /// Centrally validates both manifest binding (`validate_against`) and enclave instance
    /// identity binding (`validate_enclave_binding`).
    pub fn validate_for_enclave(
        &self,
        manifest: &CapsuleManifest,
        manifest_sha256_hex: &str,
        target: &EnclaveInstanceIdentity,
    ) -> Result<()> {
        self.validate_against(manifest, manifest_sha256_hex)?;
        self.validate_enclave_binding(target)
    }
}

/// Validates and normalizes a relative POSIX path, rejecting traversal, absolute paths,
/// backslashes, null bytes, Windows drive letters, and empty segments.
pub fn normalize_relative_path(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(NsepError::UnsafePath("path must not be empty".to_string()));
    }
    if raw.contains('\0') || raw.chars().any(|c| c.is_control()) {
        return Err(NsepError::UnsafePath(
            "path must not contain NUL bytes or control characters".to_string(),
        ));
    }
    if raw.contains('\\') {
        return Err(NsepError::UnsafePath(format!(
            "backslashes are not permitted in capsule path `{raw}`"
        )));
    }
    if raw.starts_with('/') {
        return Err(NsepError::UnsafePath(format!(
            "absolute path `{raw}` is not permitted"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return Err(NsepError::UnsafePath(format!(
            "drive-prefixed path `{raw}` is not permitted"
        )));
    }

    let mut parts = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            return Err(NsepError::UnsafePath(format!(
                "non-canonical or empty segment in path `{raw}`"
            )));
        }
        if segment == ".." {
            return Err(NsepError::UnsafePath(format!(
                "path traversal `..` is not permitted in `{raw}`"
            )));
        }
        parts.push(segment);
    }

    Ok(parts.join("/"))
}

/// Validates an identifier used in filenames, capsule IDs, or trust records.
pub fn validate_non_empty_identifier(label: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > 128 {
        return Err(NsepError::InvalidManifest(format!(
            "{label} must be 1..=128 characters"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(NsepError::InvalidManifest(format!(
            "{label} `{value}` contains unsupported characters (allowed: A-Z, a-z, 0-9, '-', '_', '.')"
        )));
    }
    if value == "." || value == ".." {
        return Err(NsepError::UnsafePath(format!(
            "{label} cannot be `.` or `..`"
        )));
    }
    Ok(())
}

/// Validates a 64-character lowercase hexadecimal SHA-256 string.
pub fn validate_sha256_hex(hex_str: &str) -> Result<()> {
    if hex_str.len() != 64
        || !hex_str
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(NsepError::InvalidManifest(format!(
            "invalid lowercase SHA-256 hex digest `{hex_str}`"
        )));
    }
    Ok(())
}

/// Infers a deterministic media type from a normalized relative path extension.
pub fn infer_media_type(logical_path: &str) -> &'static str {
    if logical_path.ends_with(".json") {
        "application/json"
    } else if logical_path.ends_with(".toml") {
        "application/toml"
    } else if logical_path.ends_with(".txt") || logical_path.ends_with(".md") {
        "text/plain"
    } else if logical_path.ends_with(".sh") {
        "application/x-sh"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_paths() {
        for bad in [
            "",
            "/etc/passwd",
            "../secret",
            "a/../../b",
            "a\\b",
            "./a",
            "a//b",
            "a/",
            "C:/windows",
            "bad\0file",
        ] {
            assert!(
                normalize_relative_path(bad).is_err(),
                "expected `{bad}` to be rejected"
            );
        }
    }

    #[test]
    fn accepts_clean_relative_paths() {
        assert_eq!(
            normalize_relative_path("bin/demo-workload").unwrap(),
            "bin/demo-workload"
        );
        assert_eq!(
            normalize_relative_path("weights.bin").unwrap(),
            "weights.bin"
        );
    }

    #[test]
    fn validates_execution_requirements_schema_and_memory_overflow() {
        let mut paths = BTreeSet::new();
        paths.insert("run.sh".to_string());

        let demo = ExecutionRequirements::simulated_demo(Some("run.sh".to_string()));
        demo.validate(Some(&paths)).unwrap();
        assert_eq!(demo.min_memory_bytes().unwrap(), 0);

        let prod = ExecutionRequirements::default();
        assert_eq!(prod.simulation_policy, SimulationPolicy::ProhibitSimulated);
        assert!(prod.requires_attestation);
        assert!(prod.network_isolated);
        assert_eq!(prod.min_memory_mb, 64);
        assert_eq!(prod.min_memory_bytes().unwrap(), 64 * BYTES_PER_MIB);

        let mut bad_schema = demo.clone();
        bad_schema.schema_version = "nsep-exec-req/v1".to_string();
        assert!(matches!(
            bad_schema.validate(Some(&paths)).unwrap_err(),
            NsepError::InvalidManifest(_)
        ));

        let mut overflow = demo;
        overflow.min_memory_mb = u64::MAX;
        assert!(matches!(
            overflow.validate(Some(&paths)).unwrap_err(),
            NsepError::InvalidManifest(_)
        ));
    }

    #[test]
    fn v2_canonical_cbor_and_digest_remain_byte_for_byte_identical() {
        use crate::cbor::{from_canonical_cbor, to_canonical_cbor};

        let expected_demo_hex = "a66a656e747279706f696e746672756e2e73686d6d696e5f6d656d6f72795f6d62006e736368656d615f76657273696f6e706e7365702d657865632d7265712f7632706e6574776f726b5f69736f6c61746564f47173696d756c6174696f6e5f706f6c69637971726571756972655f73696d756c617465647472657175697265735f6174746573746174696f6ef4";
        let expected_prod_hex = "a66a656e747279706f696e74f66d6d696e5f6d656d6f72795f6d6218406e736368656d615f76657273696f6e706e7365702d657865632d7265712f7632706e6574776f726b5f69736f6c61746564f57173696d756c6174696f6e5f706f6c6963797270726f68696269745f73696d756c617465647472657175697265735f6174746573746174696f6ef5";
        let expected_manifest_hex = "a7687061796c6f61647381a56473697a6500667368613235367840653362306334343239386663316331343961666266346338393936666239323432376165343165343634396239333463613439353939316237383532623835356a6d656469615f7479706578186170706c69636174696f6e2f6f637465742d73747265616d6c6c6f676963616c5f706174686672756e2e73686f636f6e74656e745f6164647265737378477368613235362f653362306334343239386663316331343961666266346338393936666239323432376165343165343634396239333463613439353939316237383532623835356976656e646f725f69646761636d652d61696e6170706c69636174696f6e5f69646864656d6f2d6170707070726f746f636f6c5f76657273696f6e696e7365702f76302e317072656c656173655f73657175656e636501736170706c69636174696f6e5f76657273696f6e65312e302e3076657865637574696f6e5f726571756972656d656e7473a66a656e747279706f696e746672756e2e73686d6d696e5f6d656d6f72795f6d62006e736368656d615f76657273696f6e706e7365702d657865632d7265712f7632706e6574776f726b5f69736f6c61746564f47173696d756c6174696f6e5f706f6c69637971726571756972655f73696d756c617465647472657175697265735f6174746573746174696f6ef4";

        let demo = ExecutionRequirements::simulated_demo(Some("run.sh".to_string()));
        assert_eq!(
            hex::encode(to_canonical_cbor(&demo).unwrap()),
            expected_demo_hex
        );
        let decoded_demo: ExecutionRequirements =
            from_canonical_cbor(&hex::decode(expected_demo_hex).unwrap()).unwrap();
        assert_eq!(decoded_demo, demo);

        let prod = ExecutionRequirements::default();
        assert_eq!(
            hex::encode(to_canonical_cbor(&prod).unwrap()),
            expected_prod_hex
        );
        let decoded_prod: ExecutionRequirements =
            from_canonical_cbor(&hex::decode(expected_prod_hex).unwrap()).unwrap();
        assert_eq!(decoded_prod, prod);

        let empty_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let manifest = CapsuleManifest {
            protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
            application_id: "demo-app".to_string(),
            vendor_id: "acme-ai".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            payloads: vec![PayloadEntry {
                logical_path: "run.sh".to_string(),
                content_address: format!("sha256/{empty_sha}"),
                media_type: "application/octet-stream".to_string(),
                size: 0,
                sha256: empty_sha.to_string(),
            }],
            execution_requirements: demo,
        };
        let (bytes, digest) = manifest.canonical_bytes_and_digest().unwrap();
        assert_eq!(hex::encode(&bytes), expected_manifest_hex);
        assert_eq!(
            digest,
            "sha256:2d0c5e2d28506c509c0e28cb3911bb5e229debd3cf3dcdf711a0507b7dbeaebf"
        );
    }

    #[test]
    fn validates_oci_execution_profile_and_strict_v2_v3_boundaries() {
        use crate::cbor::{from_canonical_cbor, to_canonical_cbor};

        let mut paths = BTreeSet::new();
        paths.insert("bin/app".to_string());

        let v3 = ExecutionRequirements::oci_v3(
            Some("bin/app".to_string()),
            false,
            128,
            OciExecutionProfile::baseline_default(),
        );
        v3.validate(Some(&paths)).unwrap();
        let cbor = to_canonical_cbor(&v3).unwrap();
        let roundtrip: ExecutionRequirements = from_canonical_cbor(&cbor).unwrap();
        assert_eq!(roundtrip, v3);

        // v2 must reject non-None oci_profile on validate AND reject `"oci_profile": null` on wire.
        let v2_with_profile = ExecutionRequirements {
            oci_profile: Some(OciExecutionProfile::baseline_default()),
            ..Default::default()
        };
        assert!(matches!(
            v2_with_profile.validate(None).unwrap_err(),
            NsepError::InvalidManifest(_)
        ));
        let v2_null_profile_json = r#"{
            "schema_version":"nsep-exec-req/v2",
            "entrypoint":null,
            "simulation_policy":"prohibit_simulated",
            "requires_attestation":true,
            "min_memory_mb":64,
            "network_isolated":true,
            "oci_profile":null
        }"#;
        assert!(serde_json::from_str::<ExecutionRequirements>(v2_null_profile_json).is_err());

        // v3 must reject missing or null oci_profile, unknown fields, and RequireSimulated.
        let v3_missing_profile_json = r#"{
            "schema_version":"nsep-exec-req/v3",
            "entrypoint":"bin/app",
            "simulation_policy":"prohibit_simulated",
            "requires_attestation":false,
            "min_memory_mb":64,
            "network_isolated":true
        }"#;
        assert!(serde_json::from_str::<ExecutionRequirements>(v3_missing_profile_json).is_err());

        let v3_null_profile_json = r#"{
            "schema_version":"nsep-exec-req/v3",
            "entrypoint":"bin/app",
            "simulation_policy":"prohibit_simulated",
            "requires_attestation":false,
            "min_memory_mb":64,
            "network_isolated":true,
            "oci_profile":null
        }"#;
        assert!(serde_json::from_str::<ExecutionRequirements>(v3_null_profile_json).is_err());

        let mut v3_require_sim = v3.clone();
        v3_require_sim.simulation_policy = SimulationPolicy::RequireSimulated;
        assert!(matches!(
            v3_require_sim.validate(Some(&paths)).unwrap_err(),
            NsepError::InvalidManifest(_)
        ));

        // Seccomp must reject unconfined/unknown profiles.
        let unconfined_json = v3_missing_profile_json.replace(
            "\"network_isolated\":true",
            "\"network_isolated\":true,\"oci_profile\":{\"max_memory_mb\":512,\"cpu_quota_us\":100000,\"cpu_period_us\":100000,\"max_pids\":64,\"readonly_rootfs\":true,\"writable_tmpfs_mb\":64,\"max_execution_seconds\":300,\"seccomp_profile\":\"unconfined\"}",
        );
        assert!(serde_json::from_str::<ExecutionRequirements>(&unconfined_json).is_err());

        // Every OciExecutionProfile constraint must fail closed when violated.
        let mut bad = v3.clone();
        bad.oci_profile.as_mut().unwrap().readonly_rootfs = false;
        assert!(bad.validate(Some(&paths)).is_err());

        let mut bad = v3.clone();
        bad.oci_profile.as_mut().unwrap().max_memory_mb = 0;
        assert!(bad.validate(Some(&paths)).is_err());

        let mut bad = v3.clone();
        bad.oci_profile.as_mut().unwrap().max_memory_mb = 64; // < min_memory_mb (128)
        assert!(bad.validate(Some(&paths)).is_err());

        let mut bad = v3.clone();
        bad.oci_profile.as_mut().unwrap().cpu_period_us = 100; // < 1000
        assert!(bad.validate(Some(&paths)).is_err());

        let mut bad = v3.clone();
        bad.oci_profile.as_mut().unwrap().cpu_quota_us = 0;
        assert!(bad.validate(Some(&paths)).is_err());

        let mut bad = v3.clone();
        bad.oci_profile.as_mut().unwrap().max_pids = 0;
        assert!(bad.validate(Some(&paths)).is_err());

        let mut bad = v3.clone();
        bad.oci_profile.as_mut().unwrap().writable_tmpfs_mb = 1024; // > max_memory_mb (512)
        assert!(bad.validate(Some(&paths)).is_err());

        let mut bad = v3.clone();
        bad.oci_profile.as_mut().unwrap().max_execution_seconds = 0;
        assert!(bad.validate(Some(&paths)).is_err());
    }
}
