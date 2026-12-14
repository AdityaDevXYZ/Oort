//! Centralized protocol and implementation size limits for bounded-memory processing.
//!
//! Every untrusted metadata read enforces its typed byte ceiling *before* decoding JSON or CBOR,
//! and large payload files stream through fixed-size chunks with checked aggregate arithmetic.

use crate::error::{NsepError, Result};

/// Fixed streaming buffer size (`64 KiB`) used when hashing, packaging, copying, and staging
/// payload files so large model weights never need to reside completely in RAM.
pub const STREAM_CHUNK_SIZE_BYTES: usize = 64 * 1024;

/// Maximum canonical CBOR `manifest.cbor` size (`4 MiB`).
pub const MAX_MANIFEST_CBOR_BYTES: usize = 4 * 1024 * 1024;

/// Maximum serialized DSSE JSON envelope size (`8 MiB`), covering canonical manifest CBOR plus
/// base64 expansion (`4/3`) and signature metadata.
pub const MAX_DSSE_ENVELOPE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum offline `TrustStore` JSON size (`2 MiB`).
pub const MAX_TRUST_STORE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum individual enterprise approval DSSE JSON file size (`64 KiB`).
pub const MAX_ENTERPRISE_APPROVAL_BYTES: usize = 64 * 1024;

/// Maximum number of enterprise approval artifacts permitted inside a single capsule `approvals/`.
pub const MAX_APPROVAL_FILES_PER_CAPSULE: usize = 64;

/// Maximum strictly allowlisted signed `UsageReceipt` DSSE JSON file size (`64 KiB`).
pub const MAX_USAGE_RECEIPT_BYTES: usize = 64 * 1024;

/// Maximum single append-only usage ledger JSONL event line size (`16 KiB`).
pub const MAX_LEDGER_EVENT_LINE_BYTES: usize = 16 * 1024;

/// Maximum scoped ledger metadata JSON file size (`16 KiB`).
pub const MAX_LEDGER_META_BYTES: usize = 16 * 1024;

/// Maximum pending usage record or pending export transaction journal JSON file size (`32 KiB`).
pub const MAX_PENDING_TX_JOURNAL_BYTES: usize = 32 * 1024;

/// Maximum simulated `FileAntiRollbackStore` JSON state file size (`16 KiB`).
pub const MAX_ANTI_ROLLBACK_STATE_BYTES: usize = 16 * 1024;

/// Maximum persisted `ActiveDeploymentRecord` JSON file size (`32 KiB`).
pub const MAX_ACTIVE_DEPLOYMENT_BYTES: usize = 32 * 1024;

/// Maximum serialized local software key file size (`64 KiB`).
pub const MAX_LOCAL_KEY_FILE_BYTES: usize = 64 * 1024;

/// Maximum serialized enclave instance identity metadata, key, or rotation journal file (`32 KiB`).
pub const MAX_ENCLAVE_IDENTITY_BYTES: usize = 32 * 1024;

/// Maximum number of payload entries allowed in a single capsule manifest.
pub const MAX_CAPSULE_PAYLOAD_COUNT: usize = 4_096;

/// Maximum permitted size of an individual payload file (`64 GiB`).
pub const MAX_CAPSULE_PAYLOAD_FILE_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Maximum aggregate size across all payloads in a single capsule (`256 GiB`).
pub const MAX_CAPSULE_TOTAL_BYTES: u64 = 256 * 1024 * 1024 * 1024;

/// Maximum serialized SBOM JSON file size (`4 MiB`).
pub const MAX_SBOM_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of components/packages permitted inside one capsule SBOM.
pub const MAX_SBOM_COMPONENTS: usize = 4_096;

/// Maximum number of enterprise recipient DEK envelopes allowed in one sealed capsule.
pub const MAX_SEALED_RECIPIENTS: usize = 128;

/// Maximum serialized local software recipient key file size (`64 KiB`).
pub const MAX_RECIPIENT_KEY_FILE_BYTES: usize = 64 * 1024;

/// Maximum serialized signed enterprise policy bundle DSSE JSON file size (`2 MiB`).
pub const MAX_POLICY_BUNDLE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum Rego policy module source byte length inside a single policy bundle (`512 KiB`).
pub const MAX_POLICY_SOURCE_BYTES: usize = 512 * 1024;

/// Maximum deterministic Rego evaluation work-unit tick budget per policy evaluation.
pub const MAX_POLICY_EXECUTION_WORK_UNITS: u64 = 10_000;

/// Maximum canonical JSON input size passed into policy evaluation (`4 MiB`).
pub const MAX_POLICY_EVAL_INPUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum serialized offline OSV vulnerability feed DSSE JSON file size (`8 MiB`).
pub const MAX_VULN_FEED_BYTES: usize = 8 * 1024 * 1024;

/// Maximum OSV vulnerability records allowed per feed bundle (`16_384`).
pub const MAX_VULN_FEED_RECORDS: usize = 16_384;

/// Maximum serialized Enterprise Assurance Evidence Bundle DSSE JSON file size (`4 MiB`).
pub const MAX_ASSURANCE_BUNDLE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum single serialized TUF Root metadata JSON file size (`512 KiB`).
pub const MAX_TUF_ROOT_BYTES: usize = 512 * 1024;

/// Maximum single serialized TUF Timestamp/Snapshot/Targets/delegated metadata or ceremony JSON file size (`2 MiB`).
pub const MAX_TUF_METADATA_BYTES: usize = 2 * 1024 * 1024;

/// Maximum serialized TUF software key or detached ceremony file size (`64 KiB`).
pub const MAX_TUF_KEY_FILE_BYTES: usize = 64 * 1024;

/// Maximum sequential TUF Root rotations verified in a single repository update (`1024`, per TUF §5.3.3).
pub const MAX_TUF_ROOT_UPDATES: u32 = 1_024;

/// Maximum delegated TUF target roles traversed during a single DFS search (`64`, per TUF §5.6.7.2).
pub const MAX_TUF_DELEGATION_VISITS: usize = 64;

/// Maximum target entries permitted across a single TUF Targets role file (`4096`).
pub const MAX_TUF_TARGET_COUNT: usize = 4_096;

/// Maximum permitted byte size of a single streamed TUF target file (`256 GiB`).
pub const MAX_TUF_TARGET_BYTES: u64 = 256 * 1024 * 1024 * 1024;

/// Configurable protocol resource limits initialized with OORT Phase 1 defaults.
///
/// Production and default APIs use [`ResourceLimits::default`]; explicit callers and tests can
/// pass tighter bounds via `*_with_limits` entry points without generating multi-gigabyte fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Fixed chunk size in bytes used for streaming I/O and SHA-256 verification.
    pub stream_chunk_size_bytes: usize,
    /// Maximum canonical `manifest.cbor` byte length.
    pub max_manifest_cbor_bytes: usize,
    /// Maximum DSSE envelope JSON byte length.
    pub max_dsse_envelope_bytes: usize,
    /// Maximum `TrustStore` JSON byte length.
    pub max_trust_store_bytes: usize,
    /// Maximum individual enterprise approval `.dsse.json` byte length.
    pub max_enterprise_approval_bytes: usize,
    /// Maximum enterprise approval files permitted in `approvals/`.
    pub max_approval_files_per_capsule: usize,
    /// Maximum signed `UsageReceipt` `.dsse.json` byte length.
    pub max_usage_receipt_bytes: usize,
    /// Maximum single event line byte length inside an append-only JSONL usage ledger.
    pub max_ledger_event_line_bytes: usize,
    /// Maximum scoped ledger `.meta.json` byte length.
    pub max_ledger_meta_bytes: usize,
    /// Maximum pending record/export transaction journal JSON byte length.
    pub max_pending_tx_journal_bytes: usize,
    /// Maximum anti-rollback `.state.json` byte length.
    pub max_anti_rollback_state_bytes: usize,
    /// Maximum active deployment record JSON byte length.
    pub max_active_deployment_bytes: usize,
    /// Maximum local software key JSON byte length.
    pub max_local_key_file_bytes: usize,
    /// Maximum enclave instance identity metadata/key JSON byte length.
    pub max_enclave_identity_bytes: usize,
    /// Maximum number of payload entries in one capsule.
    pub max_capsule_payload_count: usize,
    /// Maximum single payload file size in bytes.
    pub max_capsule_payload_file_bytes: u64,
    /// Maximum aggregate payload size across all files in one capsule.
    pub max_capsule_total_bytes: u64,
    /// Maximum serialized SBOM JSON byte length.
    pub max_sbom_bytes: usize,
    /// Maximum number of components/packages allowed in a capsule SBOM.
    pub max_sbom_components: usize,
    /// Maximum number of wrapped recipient DEK envelopes in a sealed capsule.
    pub max_sealed_recipients: usize,
    /// Maximum signed enterprise policy bundle DSSE JSON byte length.
    pub max_policy_bundle_bytes: usize,
    /// Maximum Rego policy source length in bytes.
    pub max_policy_source_bytes: usize,
    /// Deterministic work-unit tick budget for policy evaluation.
    pub max_policy_execution_work_units: u64,
    /// Maximum canonical policy input JSON byte length.
    pub max_policy_eval_input_bytes: usize,
    /// Maximum offline vulnerability feed DSSE JSON byte length.
    pub max_vuln_feed_bytes: usize,
    /// Maximum OSV vulnerability record count per feed bundle.
    pub max_vuln_feed_records: usize,
    /// Maximum Enterprise Assurance Evidence Bundle DSSE JSON byte length.
    pub max_assurance_bundle_bytes: usize,
    /// Maximum single serialized TUF Root metadata JSON byte length.
    pub max_tuf_root_bytes: usize,
    /// Maximum serialized TUF Timestamp/Snapshot/Targets/delegated metadata or ceremony byte length.
    pub max_tuf_metadata_bytes: usize,
    /// Maximum serialized TUF software key JSON byte length.
    pub max_tuf_key_file_bytes: usize,
    /// Maximum sequential TUF Root versions stepped during one update transaction.
    pub max_tuf_root_updates: u32,
    /// Maximum delegated target roles visited during DFS target resolution.
    pub max_tuf_delegation_visits: usize,
    /// Maximum target entries permitted in a single TUF Targets metadata file.
    pub max_tuf_target_count: usize,
    /// Maximum single TUF target file byte length streamed and hash-verified.
    pub max_tuf_target_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            stream_chunk_size_bytes: STREAM_CHUNK_SIZE_BYTES,
            max_manifest_cbor_bytes: MAX_MANIFEST_CBOR_BYTES,
            max_dsse_envelope_bytes: MAX_DSSE_ENVELOPE_BYTES,
            max_trust_store_bytes: MAX_TRUST_STORE_BYTES,
            max_enterprise_approval_bytes: MAX_ENTERPRISE_APPROVAL_BYTES,
            max_approval_files_per_capsule: MAX_APPROVAL_FILES_PER_CAPSULE,
            max_usage_receipt_bytes: MAX_USAGE_RECEIPT_BYTES,
            max_ledger_event_line_bytes: MAX_LEDGER_EVENT_LINE_BYTES,
            max_ledger_meta_bytes: MAX_LEDGER_META_BYTES,
            max_pending_tx_journal_bytes: MAX_PENDING_TX_JOURNAL_BYTES,
            max_anti_rollback_state_bytes: MAX_ANTI_ROLLBACK_STATE_BYTES,
            max_active_deployment_bytes: MAX_ACTIVE_DEPLOYMENT_BYTES,
            max_local_key_file_bytes: MAX_LOCAL_KEY_FILE_BYTES,
            max_enclave_identity_bytes: MAX_ENCLAVE_IDENTITY_BYTES,
            max_capsule_payload_count: MAX_CAPSULE_PAYLOAD_COUNT,
            max_capsule_payload_file_bytes: MAX_CAPSULE_PAYLOAD_FILE_BYTES,
            max_capsule_total_bytes: MAX_CAPSULE_TOTAL_BYTES,
            max_sbom_bytes: MAX_SBOM_BYTES,
            max_sbom_components: MAX_SBOM_COMPONENTS,
            max_sealed_recipients: MAX_SEALED_RECIPIENTS,
            max_policy_bundle_bytes: MAX_POLICY_BUNDLE_BYTES,
            max_policy_source_bytes: MAX_POLICY_SOURCE_BYTES,
            max_policy_execution_work_units: MAX_POLICY_EXECUTION_WORK_UNITS,
            max_policy_eval_input_bytes: MAX_POLICY_EVAL_INPUT_BYTES,
            max_vuln_feed_bytes: MAX_VULN_FEED_BYTES,
            max_vuln_feed_records: MAX_VULN_FEED_RECORDS,
            max_assurance_bundle_bytes: MAX_ASSURANCE_BUNDLE_BYTES,
            max_tuf_root_bytes: MAX_TUF_ROOT_BYTES,
            max_tuf_metadata_bytes: MAX_TUF_METADATA_BYTES,
            max_tuf_key_file_bytes: MAX_TUF_KEY_FILE_BYTES,
            max_tuf_root_updates: MAX_TUF_ROOT_UPDATES,
            max_tuf_delegation_visits: MAX_TUF_DELEGATION_VISITS,
            max_tuf_target_count: MAX_TUF_TARGET_COUNT,
            max_tuf_target_bytes: MAX_TUF_TARGET_BYTES,
        }
    }
}

impl ResourceLimits {
    /// Validates internal limit configuration consistency.
    pub fn validate(&self) -> Result<()> {
        if self.stream_chunk_size_bytes == 0 || self.stream_chunk_size_bytes > 1024 * 1024 {
            return Err(NsepError::InvalidManifest(format!(
                "stream_chunk_size_bytes {} must be within 1..=1048576",
                self.stream_chunk_size_bytes
            )));
        }
        if self.max_capsule_total_bytes < self.max_capsule_payload_file_bytes {
            return Err(NsepError::InvalidManifest(
                "max_capsule_total_bytes cannot be smaller than max_capsule_payload_file_bytes"
                    .to_string(),
            ));
        }
        if self.max_sbom_bytes == 0 || self.max_sbom_components == 0 {
            return Err(NsepError::InvalidManifest(
                "max_sbom_bytes and max_sbom_components must be >= 1".to_string(),
            ));
        }
        if self.max_sealed_recipients == 0 {
            return Err(NsepError::InvalidManifest(
                "max_sealed_recipients must be >= 1".to_string(),
            ));
        }
        if self.max_policy_bundle_bytes == 0
            || self.max_policy_source_bytes == 0
            || self.max_policy_execution_work_units == 0
            || self.max_policy_eval_input_bytes == 0
            || self.max_vuln_feed_bytes == 0
            || self.max_vuln_feed_records == 0
            || self.max_assurance_bundle_bytes == 0
            || self.max_tuf_root_bytes == 0
            || self.max_tuf_metadata_bytes == 0
            || self.max_tuf_key_file_bytes == 0
            || self.max_tuf_root_updates == 0
            || self.max_tuf_delegation_visits == 0
            || self.max_tuf_target_count == 0
            || self.max_tuf_target_bytes == 0
        {
            return Err(NsepError::InvalidManifest(
                "Phase 2-D / Phase 3-A resource limits must all be >= 1".to_string(),
            ));
        }
        Ok(())
    }
}

/// Computes `current_total + add_bytes` using checked `u64` arithmetic and rejects aggregates
/// exceeding `max_total`.
pub fn checked_accumulate_payload_bytes(
    current_total: u64,
    add_bytes: u64,
    max_total: u64,
    context: &str,
) -> Result<u64> {
    let next = current_total.checked_add(add_bytes).ok_or_else(|| {
        NsepError::InvalidManifest(format!(
            "aggregate payload size overflow while accounting `{context}` ({current_total} + {add_bytes})"
        ))
    })?;
    if next > max_total {
        return Err(NsepError::InvalidManifest(format!(
            "aggregate capsule payload size {next} bytes after `{context}` exceeds limit ({max_total} bytes)"
        )));
    }
    Ok(next)
}

/// Validates that `entry_size` does not exceed `max_file_bytes`.
pub fn validate_single_payload_size(
    entry_size: u64,
    max_file_bytes: u64,
    context: &str,
) -> Result<()> {
    if entry_size > max_file_bytes {
        return Err(NsepError::InvalidManifest(format!(
            "payload `{context}` size {entry_size} bytes exceeds single-payload limit ({max_file_bytes} bytes)"
        )));
    }
    Ok(())
}
