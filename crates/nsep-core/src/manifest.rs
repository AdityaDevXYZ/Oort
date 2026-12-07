//! NSEP v0.1 Capsule Manifest, Enterprise Approval, and deterministic path validation.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::cbor::{sha256_prefixed, to_canonical_cbor};
use crate::error::{NsepError, Result};
use crate::providers::{EnclaveIdentityAssurance, EnclaveInstanceIdentity};
use crate::NSEP_PROTOCOL_VERSION;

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

/// Schema version identifier for [`ExecutionRequirements`].
pub const EXECUTION_REQUIREMENTS_SCHEMA_VERSION: &str = "nsep-exec-req/v2";

/// Number of bytes per MiB (`2^20`) used by [`ExecutionRequirements::min_memory_mb`].
pub const BYTES_PER_MIB: u64 = 1024 * 1024;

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequirements {
    /// Explicit execution-requirements schema version (`"nsep-exec-req/v2"`).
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

    /// Validates schema version, arithmetic bounds, canonical entrypoint path, and optional
    /// payload membership.
    pub fn validate(&self, known_payload_paths: Option<&BTreeSet<String>>) -> Result<()> {
        if self.schema_version != EXECUTION_REQUIREMENTS_SCHEMA_VERSION {
            return Err(NsepError::InvalidManifest(format!(
                "unsupported execution_requirements schema_version `{}` (expected `{}`)",
                self.schema_version, EXECUTION_REQUIREMENTS_SCHEMA_VERSION
            )));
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
        if self.payloads.is_empty() {
            return Err(NsepError::InvalidManifest(
                "capsule manifest must declare at least one payload entry".to_string(),
            ));
        }

        let mut seen_paths = BTreeSet::new();
        let mut seen_lower_paths = BTreeSet::new();
        let mut dir_prefixes = BTreeSet::new();
        let mut dir_prefixes_lower = BTreeSet::new();
        let mut content_sizes: std::collections::BTreeMap<&str, u64> =
            std::collections::BTreeMap::new();
        let mut prev_path: Option<&str> = None;

        for entry in &self.payloads {
            let normalized = normalize_relative_path(&entry.logical_path)?;
            if normalized != entry.logical_path {
                return Err(NsepError::InvalidManifest(format!(
                    "non-canonical logical_path `{}` (expected `{normalized}`)",
                    entry.logical_path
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

            // Record every ancestor directory prefix and ensure none collide with any file path.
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

            if let Some(prev) = prev_path {
                if prev >= entry.logical_path.as_str() {
                    return Err(NsepError::InvalidManifest(format!(
                        "payload entries are not strictly sorted by logical_path (`{prev}` before `{}`)",
                        entry.logical_path
                    )));
                }
            }
            prev_path = Some(&entry.logical_path);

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
        if self.protocol_version != NSEP_PROTOCOL_VERSION {
            return Err(NsepError::ApprovalRequired(format!(
                "unsupported approval protocol_version `{}`",
                self.protocol_version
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
}
