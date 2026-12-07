//! Offline append-only usage ledger and strictly allowlisted signed usage receipts.
//!
//! Uses application-scoped ledgers derived collision-resistantly from validated
//! `(vendor_id, application_id)` pairs, paired with per-application `AntiRollbackStore`
//! state. Uses synthetic demonstration usage events in Phase 1; does not claim to measure
//! actual GPU or token consumption and does not enforce wall-clock-based licensing.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use dsse::{Ed25519Verifier, Envelope, Verifier};
use serde::{Deserialize, Serialize};

use crate::cbor::{from_canonical_cbor, sha256_hex, sha256_prefixed, to_canonical_cbor};
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    check_no_intermediate_user_symlinks, ensure_dir_nofollow, ensure_dir_tree_nofollow,
    ensure_private_dir_nofollow, open_or_create_append_file_nofollow,
    open_regular_file_path_nofollow, open_regular_file_rw_nofollow, path_parent_or_dot,
    read_bounded_regular_file_nofollow, read_optional_bounded_regular_file_nofollow,
    stream_copy_regular_to_atomic_replace_nofollow, sync_dir_nofollow,
    validate_new_dir_output_path_syntax, validate_output_target_and_ancestors_nofollow,
    validate_regular_file_path_syntax, write_atomic_noclobber_nofollow,
    write_atomic_replace_nofollow, write_public_export_nofollow, BoundedReadKind,
};
use crate::limits::ResourceLimits;
use crate::lock::{
    acquire_enclave_lock, acquire_metering_lock_under_enclave, acquire_scoped_metering_locks,
    acquire_standalone_ledger_lock, default_lock_wait, EnclaveLockGuard, EnclaveLockProof,
    LockMode, MeteringLockProof, ScopedMeteringLockGuard,
};
use crate::manifest::{validate_non_empty_identifier, validate_sha256_hex};
use crate::providers::{
    AntiRollbackState, AntiRollbackStore, EnclaveIdentityProvider, KeyCustodyProvider,
    LocalSoftwareEnclaveIdentityProvider,
};
use crate::signing::{sign_cbor_dsse, verify_and_decode_cbor_dsse, USAGE_RECEIPT_PAYLOAD_TYPE};
use crate::trust::{KeyRole, TrustDomain, TrustStore, TrustedKeyRecord};
use crate::NSEP_PROTOCOL_VERSION;

/// Scope identifier prefix used inside [`AntiRollbackStore`] for metering sequence checks.
pub const METERING_SCOPE_PREFIX: &str = "metering";

/// Domain separation label authenticated inside V2 canonical CBOR [`UsageEvent`] preimages.
pub const USAGE_EVENT_HASH_DOMAIN: &str = "nsep.usage_event.hash";

/// Legacy delimiter-based event hash version (`seq=...|...`) preserved strictly for historical verification.
pub const USAGE_EVENT_HASH_VERSION_LEGACY_V1: u8 = 1;

/// Current canonical deterministic CBOR event hash version written for all new ledger records.
pub const USAGE_EVENT_HASH_VERSION_V2: u8 = 2;

/// Explicit protocol allowlist of exact metering `unit_kind` categories permitted in Phase 1.
pub const SUPPORTED_METERING_UNITS: &[&str] = &[
    "synthetic_demo_runs",
    "runs",
    "tokens",
    "inference_tokens",
    "compute_seconds",
    "inference_token_batch",
];
const INFERENCE_TOKEN_BATCH_PREFIX: &str = "inference_token_batch_";

/// Legacy global ledger filename from pre-Phase-1.2-A enclaves.
const LEGACY_GLOBAL_LEDGER_FILENAME: &str = "usage-ledger.jsonl";

/// Durable journal format version for pending `UsageLedger::record_event` transactions.
const PENDING_RECORD_FORMAT_VERSION: &str = "nsep-pending-usage-record/v1";

/// Durable journal format version for pending receipt-export transactions.
const PENDING_EXPORT_FORMAT_VERSION: &str = "nsep-pending-export-tx/v1";

/// Scoped ledger metadata file written alongside each `(vendor_id, application_id)` ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedLedgerMeta {
    /// Metadata schema version.
    pub format_version: String,
    /// Collision-resistant scope identifier derived via canonical CBOR + SHA-256.
    pub scope_id: String,
    /// Bound vendor identifier.
    pub vendor_id: String,
    /// Bound application identifier.
    pub application_id: String,
}

/// Explicit hash-encoding version for [`UsageEvent`] verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventHashVersion {
    /// Pre-AUDIT-009 unversioned JSONL record using legacy delimiter preimage under strict validation.
    LegacyUnversionedV1,
    /// Explicitly tagged V1 legacy delimiter preimage under strict validation.
    ExplicitLegacyV1,
    /// Domain-separated canonical deterministic CBOR preimage (`USAGE_EVENT_HASH_VERSION_V2`).
    CanonicalCborV2,
}

impl EventHashVersion {
    fn is_legacy(self) -> bool {
        matches!(self, Self::LegacyUnversionedV1 | Self::ExplicitLegacyV1)
    }
}

/// Validates a `"sha256:<64-lowercase-hex>"` field digest strictly without normalizing case or trimming.
pub fn validate_sha256_prefixed(label: &str, value: &str) -> Result<()> {
    let hex_part = value.strip_prefix("sha256:").ok_or_else(|| {
        NsepError::MeteringError(format!(
            "invalid {label} `{value}`: expected `sha256:<64-lowercase-hex>`"
        ))
    })?;
    validate_sha256_hex(hex_part).map_err(|_| {
        NsepError::MeteringError(format!(
            "invalid {label} `{value}`: digest must be 64 lowercase hexadecimal ASCII characters"
        ))
    })?;
    Ok(())
}

/// Validates that `unit_kind` is a well-formed identifier permitted by the Phase 1 metering unit policy.
pub fn validate_metering_unit_kind(unit_kind: &str) -> Result<()> {
    validate_non_empty_identifier("unit_kind", unit_kind)?;
    if SUPPORTED_METERING_UNITS.contains(&unit_kind) {
        return Ok(());
    }
    if let Some(suffix) = unit_kind.strip_prefix(INFERENCE_TOKEN_BATCH_PREFIX) {
        if !suffix.is_empty()
            && suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        {
            return Ok(());
        }
    }
    Err(NsepError::MeteringError(format!(
        "unsupported metering unit_kind `{unit_kind}`"
    )))
}

#[derive(Debug, Serialize)]
struct CanonicalUsageEventPreimageV2<'a> {
    domain: &'static str,
    encoding_version: u64,
    protocol_version: &'static str,
    seq: u64,
    capsule_digest: &'a str,
    application_id: &'a str,
    vendor_id: &'a str,
    unit_kind: &'a str,
    units: u64,
    prev_event_kind: u8,
    prev_event_hash: Option<&'a str>,
    simulated_metering: bool,
}

#[derive(Serialize)]
struct SerializedUsageEventRef<'a> {
    seq: u64,
    capsule_digest: &'a str,
    application_id: &'a str,
    vendor_id: &'a str,
    unit_kind: &'a str,
    units: u64,
    prev_event_hash: &'a str,
    event_hash: &'a str,
    simulated_metering: bool,
    hash_version: u8,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireUsageEvent {
    seq: u64,
    capsule_digest: String,
    application_id: String,
    vendor_id: String,
    unit_kind: String,
    units: u64,
    prev_event_hash: String,
    event_hash: String,
    simulated_metering: bool,
    #[serde(default)]
    hash_version: Option<u8>,
}

impl WireUsageEvent {
    fn resolved_hash_version(&self) -> Result<EventHashVersion> {
        match self.hash_version {
            None => Ok(EventHashVersion::LegacyUnversionedV1),
            Some(USAGE_EVENT_HASH_VERSION_LEGACY_V1) => Ok(EventHashVersion::ExplicitLegacyV1),
            Some(USAGE_EVENT_HASH_VERSION_V2) => Ok(EventHashVersion::CanonicalCborV2),
            Some(other) => Err(NsepError::MeteringError(format!(
                "unsupported usage event hash_version {other}"
            ))),
        }
    }

    fn into_usage_event(self) -> UsageEvent {
        UsageEvent {
            seq: self.seq,
            capsule_digest: self.capsule_digest,
            application_id: self.application_id,
            vendor_id: self.vendor_id,
            unit_kind: self.unit_kind,
            units: self.units,
            prev_event_hash: self.prev_event_hash,
            event_hash: self.event_hash,
            simulated_metering: self.simulated_metering,
        }
    }
}

/// Single hash-chained usage event stored in an append-only [`UsageLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageEvent {
    /// Strictly monotonic 1-based sequence number within the scoped ledger.
    pub seq: u64,
    /// `"sha256:<hex>"` digest of the executed capsule.
    pub capsule_digest: String,
    /// Application identifier.
    pub application_id: String,
    /// Vendor identifier.
    pub vendor_id: String,
    /// Allowlisted synthetic unit category (e.g., `"synthetic_demo_runs"`).
    pub unit_kind: String,
    /// Non-zero synthetic usage units attributed to this event.
    pub units: u64,
    /// Previous event hash (`"genesis"` for `seq == 1`, `"sha256:<hex>"` for `seq >= 2`).
    pub prev_event_hash: String,
    /// Canonical SHA-256 hash binding this event to `prev_event_hash`.
    pub event_hash: String,
    /// Explicit Phase 1 indicator that usage is synthetic demonstration metering.
    pub simulated_metering: bool,
}

impl Serialize for UsageEvent {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        SerializedUsageEventRef {
            seq: self.seq,
            capsule_digest: &self.capsule_digest,
            application_id: &self.application_id,
            vendor_id: &self.vendor_id,
            unit_kind: &self.unit_kind,
            units: self.units,
            prev_event_hash: &self.prev_event_hash,
            event_hash: &self.event_hash,
            simulated_metering: self.simulated_metering,
            hash_version: USAGE_EVENT_HASH_VERSION_V2,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for UsageEvent {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let wire = WireUsageEvent::deserialize(deserializer)?;
        let _ = wire
            .resolved_hash_version()
            .map_err(serde::de::Error::custom)?;
        Ok(wire.into_usage_event())
    }
}

impl UsageEvent {
    /// Validates all authenticated content fields (excluding `event_hash`).
    pub fn validate_content(&self) -> Result<()> {
        if self.seq == 0 {
            return Err(NsepError::MeteringError(
                "usage event seq must be >= 1".to_string(),
            ));
        }
        validate_sha256_prefixed("capsule_digest", &self.capsule_digest)?;
        validate_non_empty_identifier("vendor_id", &self.vendor_id)?;
        validate_non_empty_identifier("application_id", &self.application_id)?;
        validate_metering_unit_kind(&self.unit_kind)?;
        if self.units == 0 {
            return Err(NsepError::MeteringError(
                "usage event units must be > 0".to_string(),
            ));
        }
        if self.seq == 1 {
            if self.prev_event_hash != "genesis" {
                return Err(NsepError::MeteringError(format!(
                    "usage event at seq 1 must have prev_event_hash = `genesis`, found `{}`",
                    self.prev_event_hash
                )));
            }
        } else {
            validate_sha256_prefixed("prev_event_hash", &self.prev_event_hash)?;
        }
        if !self.simulated_metering {
            return Err(NsepError::MeteringError(
                "Phase 1 usage events must explicitly declare simulated_metering = true"
                    .to_string(),
            ));
        }
        for (label, val) in [
            ("capsule_digest", self.capsule_digest.as_str()),
            ("application_id", self.application_id.as_str()),
            ("vendor_id", self.vendor_id.as_str()),
            ("unit_kind", self.unit_kind.as_str()),
            ("prev_event_hash", self.prev_event_hash.as_str()),
        ] {
            if val
                .bytes()
                .any(|b| b == b'|' || b == b'=' || b.is_ascii_control() || !b.is_ascii())
            {
                return Err(NsepError::MeteringError(format!(
                    "usage event `{label}` contains forbidden delimiter, non-ASCII, or control character"
                )));
            }
        }
        Ok(())
    }

    /// Validates all event fields plus `event_hash` syntax and cryptographic preimage match for
    /// the current V2 canonical CBOR encoding.
    pub fn validate(&self) -> Result<()> {
        self.validate_for_version(EventHashVersion::CanonicalCborV2)
    }

    /// Validates all event fields and verifies `event_hash` strictly against `version` without
    /// format fallback.
    pub fn validate_for_version(&self, version: EventHashVersion) -> Result<()> {
        self.validate_content()?;
        validate_sha256_prefixed("event_hash", &self.event_hash)?;
        let expected = match version {
            EventHashVersion::CanonicalCborV2 => self.try_compute_hash()?,
            EventHashVersion::LegacyUnversionedV1 | EventHashVersion::ExplicitLegacyV1 => {
                self.try_compute_legacy_v1_hash()?
            }
        };
        if self.event_hash != expected {
            return Err(NsepError::MeteringError(format!(
                "ledger event hash mismatch at seq {} (version={version:?})",
                self.seq
            )));
        }
        Ok(())
    }

    /// Computes the canonical deterministic CBOR preimage bytes for V2 event hashing.
    pub fn canonical_preimage_bytes_v2(&self) -> Result<Vec<u8>> {
        self.validate_content()?;
        self.encode_raw_preimage_v2_bytes()
    }

    fn encode_raw_preimage_v2_bytes(&self) -> Result<Vec<u8>> {
        let (prev_kind, prev_opt) = if self.prev_event_hash == "genesis" {
            (0u8, None)
        } else {
            (1u8, Some(self.prev_event_hash.as_str()))
        };
        let preimage = CanonicalUsageEventPreimageV2 {
            domain: USAGE_EVENT_HASH_DOMAIN,
            encoding_version: u64::from(USAGE_EVENT_HASH_VERSION_V2),
            protocol_version: NSEP_PROTOCOL_VERSION,
            seq: self.seq,
            capsule_digest: &self.capsule_digest,
            application_id: &self.application_id,
            vendor_id: &self.vendor_id,
            unit_kind: &self.unit_kind,
            units: self.units,
            prev_event_kind: prev_kind,
            prev_event_hash: prev_opt,
            simulated_metering: self.simulated_metering,
        };
        to_canonical_cbor(&preimage)
    }

    /// Validates all fields and computes the domain-separated canonical CBOR SHA-256 event hash.
    pub fn try_compute_hash(&self) -> Result<String> {
        let bytes = self.canonical_preimage_bytes_v2()?;
        Ok(sha256_prefixed(&bytes))
    }

    /// Computes the legacy delimiter-formatted SHA-256 event hash after strict field validation.
    pub fn try_compute_legacy_v1_hash(&self) -> Result<String> {
        self.validate_content()?;
        Ok(self.raw_legacy_v1_hash())
    }

    fn raw_legacy_v1_hash(&self) -> String {
        let canonical = format!(
            "seq={}|capsule={}|app={}|vendor={}|kind={}|units={}|prev={}|sim={}",
            self.seq,
            self.capsule_digest,
            self.application_id,
            self.vendor_id,
            self.unit_kind,
            self.units,
            self.prev_event_hash,
            self.simulated_metering
        );
        sha256_prefixed(canonical.as_bytes())
    }

    /// Computes the deterministic SHA-256 hash of all event fields excluding `event_hash`
    /// using the domain-separated canonical CBOR representation (V2).
    ///
    /// Prefer [`Self::try_compute_hash`] when invalid input must return a [`Result`].
    pub fn compute_hash(&self) -> String {
        let bytes = self
            .encode_raw_preimage_v2_bytes()
            .expect("canonical CBOR encoding of strings and integers is infallible");
        sha256_prefixed(&bytes)
    }
}

/// Strictly allowlisted signed usage receipt (`UsageReceipt`) encoded as canonical CBOR
/// inside a DSSE envelope.
///
/// `#[serde(deny_unknown_fields)]` rejects any unlisted/arbitrary field to mitigate
/// covert exfiltration across air-gap boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageReceipt {
    /// Protocol identifier (`"nsep/v0.1"`).
    pub protocol_version: String,
    /// Deterministic receipt identifier.
    pub receipt_id: String,
    /// Vendor identifier receiving the receipt.
    pub vendor_id: String,
    /// Application identifier metered.
    pub application_id: String,
    /// `"sha256:<hex>"` capsule digest metered.
    pub capsule_digest: String,
    /// Enclave identifier emitting the receipt.
    pub enclave_id: String,
    /// First event sequence covered by this receipt (`>= 1`).
    pub seq_start: u64,
    /// Last event sequence covered by this receipt (`>= seq_start`).
    pub seq_end: u64,
    /// Aggregated synthetic usage units across `[seq_start..=seq_end]`.
    pub total_units: u64,
    /// Synthetic unit category.
    pub unit_kind: String,
    /// Event hash at `seq_end` tying the receipt to the append-only ledger chain.
    pub ledger_tail_hash: String,
    /// Explicit Phase 1 synthetic metering indicator (must be `true`).
    pub simulated_metering: bool,
}

impl UsageReceipt {
    /// Validates receipt invariants (allowlisted field constraints, non-zero ranges).
    pub fn validate(&self) -> Result<()> {
        if self.protocol_version != NSEP_PROTOCOL_VERSION {
            return Err(NsepError::MeteringError(format!(
                "unsupported receipt protocol_version `{}`",
                self.protocol_version
            )));
        }
        validate_non_empty_identifier("receipt_id", &self.receipt_id)?;
        validate_non_empty_identifier("vendor_id", &self.vendor_id)?;
        validate_non_empty_identifier("application_id", &self.application_id)?;
        validate_non_empty_identifier("enclave_id", &self.enclave_id)?;
        validate_metering_unit_kind(&self.unit_kind)?;
        validate_sha256_prefixed("receipt capsule_digest", &self.capsule_digest)?;
        if self.seq_start == 0 || self.seq_end < self.seq_start {
            return Err(NsepError::MeteringError(format!(
                "invalid receipt sequence range {}..={}",
                self.seq_start, self.seq_end
            )));
        }
        if self.total_units == 0 {
            return Err(NsepError::MeteringError(
                "receipt total_units must be > 0".to_string(),
            ));
        }
        validate_sha256_prefixed("ledger_tail_hash", &self.ledger_tail_hash)?;
        if !self.simulated_metering {
            return Err(NsepError::MeteringError(
                "Phase 1 receipts must explicitly declare simulated_metering = true".to_string(),
            ));
        }
        Ok(())
    }
}

/// Optional constraints enforced during receipt verification.
#[derive(Debug, Clone, Default)]
pub struct ReceiptVerifyOptions {
    /// Expected vendor ID.
    pub expected_vendor_id: Option<String>,
    /// Expected `"sha256:<hex>"` capsule digest.
    pub expected_capsule_digest: Option<String>,
    /// Expected minimum `seq_start` (e.g., `prev_seq_end + 1` for continuity checks).
    pub expected_min_seq_start: Option<u64>,
}

/// Result returned when verifying a signed [`UsageReceipt`].
#[derive(Debug, Clone)]
pub struct VerifiedReceipt {
    /// Verified and schema-checked receipt.
    pub receipt: UsageReceipt,
    /// Trusted `EnterpriseMetering` key record(s) that signed the receipt.
    pub signers: Vec<TrustedKeyRecord>,
}

/// Append-only hash-chained ledger of synthetic usage events stored in a local JSONL file.
///
/// Cross-process and intra-process coordination uses `(L1 Shared -> L2 Exclusive/Shared)` OS
/// advisory locking via `rustix::fs::flock` (`<enclave_dir>/.locks/` for scoped ledgers, or
/// `<parent>/.locks/ledger-<sha256>.lock` for standalone ledgers), preserving crash-recovery and
/// hash-chain invariants across concurrent processes while allowing unrelated scopes and enclaves
/// to run concurrently.
/// Platform limitation: parent directory metadata sync uses Unix `fsync`; non-Unix targets fail
/// closed because cross-process OS advisory locking is required.
#[derive(Debug)]
pub struct UsageLedger {
    path: PathBuf,
    expected_scope: Option<(String, String)>,
    meta_path: Option<PathBuf>,
    enclave_root: Option<PathBuf>,
    read_only: bool,
}

/// Summary of crash recovery actions performed for an application-scoped metering store.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RecoveryReport {
    /// Metering scope identifier (`metering-<sha256>`).
    pub scope_id: String,
    /// True if an uncommitted partial trailing line matching `pending_record` was truncated.
    pub truncated_partial_write: bool,
    /// True if `AntiRollbackStore` was rolled forward to match a committed ledger event.
    pub rolled_forward_usage_state: bool,
    /// True if an already-reconciled `pending_record` journal was cleaned up.
    pub finalized_pending_record: bool,
    /// True if an already-completed `pending_export` journal was cleaned up.
    pub finalized_pending_export: bool,
    /// True if an interrupted receipt export remains validated in the outbox awaiting retry.
    pub pending_export_awaiting_retry: bool,
    /// Verified committed event sequence after recovery (`0` if ledger is empty).
    pub committed_sequence: u64,
    /// Verified exported event checkpoint after recovery (`0` if none exported yet).
    pub exported_sequence: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingUsageRecord {
    format_version: String,
    scope_id: String,
    prev_seq: u64,
    prev_hash: String,
    event: UsageEvent,
    next_state: AntiRollbackState,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingUsageRecordWire {
    format_version: String,
    scope_id: String,
    prev_seq: u64,
    prev_hash: String,
    event: WireUsageEvent,
    next_state: AntiRollbackState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum ExportTxStage {
    PersistedInOutbox,
    CheckpointAdvanced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingExportTx {
    format_version: String,
    scope_id: String,
    vendor_id: String,
    application_id: String,
    enclave_id: String,
    receipt_id: String,
    seq_start: u64,
    seq_end: u64,
    capsule_digest: String,
    unit_kind: String,
    total_units: u64,
    ledger_tail_hash: String,
    expected_prev_exported_seq: u64,
    outbox_receipt_sha256: String,
    stage: ExportTxStage,
}

#[cfg(test)]
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordFaultPoint {
    BeforePendingRecordWrite,
    AfterPendingRecordBeforeAppend,
    PauseAfterPendingBeforeAppend,
    PartialLedgerAppendNoNewline,
    AfterLedgerAppendBeforeAdvanceState,
    PauseAfterLedgerAppendBeforeAdvanceState,
    AfterAdvanceStateBeforeDeletePendingRecord,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExportFaultPoint {
    OutboxPersistedBeforePendingTxWrite,
    PendingTxPersistedBeforeOutputDeliver,
    OutputDeliveredBeforeAdvanceState,
    CheckpointUpdatedBeforeStageWrite,
    StageUpdatedBeforeDeletePendingTx,
}

/// Summary returned by bounded O(1)-memory streaming verification of a [`UsageLedger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerChainSummary {
    /// Total verified newline-terminated usage events committed in the ledger.
    pub event_count: u64,
    /// First committed `(vendor_id, application_id)` pair if `event_count >= 1`.
    pub first_identity: Option<(String, String)>,
    /// Event hash immediately preceding [`Self::last_event`] (if `event_count >= 2`).
    pub second_to_last_event_hash: Option<String>,
    /// Latest committed usage event (if `event_count >= 1`).
    pub last_event: Option<UsageEvent>,
    /// Exact byte offset covering all verified newline-terminated ledger lines.
    pub complete_prefix_len: u64,
    /// Unterminated trailing fragment if present (bounded by `max_ledger_event_line_bytes`).
    pub trailing_incomplete: Option<Vec<u8>>,
    /// Number of bytes processed per bounded streaming pass (`<= stream_chunk_size_bytes`).
    pub stream_buffer_capacity: usize,
}

struct RecoveredTxContext {
    report: RecoveryReport,
    chain: LedgerChainSummary,
    stored_state: Option<AntiRollbackState>,
    pending_export: Option<PendingExportTx>,
}

struct RecordEventInput<'a> {
    capsule_digest: &'a str,
    application_id: &'a str,
    vendor_id: &'a str,
    unit_kind: &'a str,
    units: u64,
}

fn reject_enclave_storage_path(path: &Path) -> Result<()> {
    for comp in path.components() {
        if let std::path::Component::Normal(os) = comp {
            if let Some(s) = os.to_str() {
                if matches!(
                    s,
                    "metering"
                        | "anti_rollback"
                        | "identity"
                        | "deployments"
                        | "capsules"
                        | "staging"
                        | ".locks"
                ) {
                    return Err(NsepError::UnsafePath(format!(
                        "standalone read-only ledger path `{}` must not reside inside enclave component `{s}`",
                        path.display()
                    )));
                }
            }
        }
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() {
            break;
        }
        if dir.join(".locks").join("enclave.lock").exists()
            || (dir.join("metering").is_dir() && dir.join("anti_rollback").is_dir())
            || (dir.join("identity").is_dir() && dir.join("anti_rollback").is_dir())
            || dir.join("metering").join("ledgers").is_dir()
        {
            return Err(NsepError::UnsafePath(format!(
                "standalone read-only ledger path `{}` must not target files inside enclave workspace `{}`",
                path.display(),
                dir.display()
            )));
        }
        cur = dir.parent();
    }
    Ok(())
}

impl UsageLedger {
    /// Internal constructor for legacy migration inspection of unscoped ledger paths.
    pub(crate) fn open_unscoped_internal(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        validate_regular_file_path_syntax(&path)?;
        Ok(Self {
            path,
            expected_scope: None,
            meta_path: None,
            enclave_root: None,
            read_only: false,
        })
    }

    /// Opens an existing standalone (non-enclave) ledger file strictly for read-only verification.
    ///
    /// Refuses paths targeting any enclave storage tree or directory and refuses mutation
    /// operations (`record_event`, `export_signed_receipt`).
    pub fn open_standalone_readonly(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        validate_regular_file_path_syntax(&path)?;
        check_no_intermediate_user_symlinks(path_parent_or_dot(&path))?;
        reject_enclave_storage_path(&path)?;
        let _file = open_regular_file_path_nofollow(&path)?;
        Ok(Self {
            path,
            expected_scope: None,
            meta_path: None,
            enclave_root: None,
            read_only: true,
        })
    }

    /// Opens or creates an application-scoped ledger under `<enclave_dir>/metering/ledgers/`.
    ///
    /// Rejects opening if an unmigrated legacy global ledger (`usage-ledger.jsonl`) exists
    /// inside `<enclave_dir>/metering/`. Call [`migrate_legacy_metering_if_present`] first when
    /// running against an enclave directory that may hold legacy state.
    pub fn open_scoped(enclave_dir: &Path, vendor_id: &str, application_id: &str) -> Result<Self> {
        let _scope_id = metering_scope_id(vendor_id, application_id)?;
        match fs::symlink_metadata(enclave_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "enclave_dir `{}` must be a regular directory (not a symlink)",
                        enclave_dir.display()
                    )));
                }
                ensure_dir_nofollow(enclave_dir)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let clean = validate_new_dir_output_path_syntax(enclave_dir)?;
                ensure_private_dir_nofollow(&clean)?;
            }
            Err(e) => return Err(NsepError::Io(e)),
        }
        let lock = acquire_enclave_lock(enclave_dir, LockMode::Shared, default_lock_wait())?;
        Self::open_scoped_locked(&lock.proof(), enclave_dir, vendor_id, application_id)
    }

    pub(crate) fn open_scoped_locked(
        _enclave_lock: &EnclaveLockProof<'_>,
        enclave_dir: &Path,
        vendor_id: &str,
        application_id: &str,
    ) -> Result<Self> {
        let scope_id = metering_scope_id(vendor_id, application_id)?;
        let legacy_path = enclave_dir
            .join("metering")
            .join(LEGACY_GLOBAL_LEDGER_FILENAME);
        match fs::symlink_metadata(&legacy_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(NsepError::Io(e)),
            Ok(_) => {
                return Err(NsepError::MeteringError(format!(
                    "unmigrated legacy global ledger `{}` detected; run verified migration or reconcile before opening scoped ledger `{scope_id}`",
                    legacy_path.display()
                )));
            }
        }

        let ledger_dir = enclave_dir.join("metering").join("ledgers");
        ensure_dir_tree_nofollow(&ledger_dir, true)?;
        ensure_dir_nofollow(&ledger_dir)?;
        let path = ledger_dir.join(format!("{scope_id}.jsonl"));
        let meta_path = ledger_dir.join(format!("{scope_id}.meta.json"));

        let ledger = Self {
            path,
            expected_scope: Some((vendor_id.to_string(), application_id.to_string())),
            meta_path: Some(meta_path),
            enclave_root: Some(enclave_dir.to_path_buf()),
            read_only: false,
        };
        ledger.validate_meta_if_present(&ResourceLimits::default())?;
        Ok(ledger)
    }

    fn acquire_ledger_lock(&self, mode: LockMode) -> Result<ScopedMeteringLockGuard> {
        let wait = default_lock_wait();
        match (&self.enclave_root, &self.expected_scope) {
            (Some(enclave_dir), Some((vendor_id, application_id))) => {
                let scope_id = metering_scope_id(vendor_id, application_id)?;
                acquire_scoped_metering_locks(enclave_dir, &scope_id, mode, wait)
            }
            _ => acquire_standalone_ledger_lock(&self.path, mode, wait),
        }
    }

    /// Returns the filesystem path of this ledger file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the deterministic path where a scoped ledger for `(vendor_id, application_id)`
    /// is stored inside `enclave_dir`.
    pub fn scoped_ledger_path(
        enclave_dir: &Path,
        vendor_id: &str,
        application_id: &str,
    ) -> Result<PathBuf> {
        let scope_id = metering_scope_id(vendor_id, application_id)?;
        Ok(enclave_dir
            .join("metering")
            .join("ledgers")
            .join(format!("{scope_id}.jsonl")))
    }

    fn ledger_parent_dir(&self) -> &Path {
        match self.path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        }
    }

    fn pending_record_path(&self, scope_id: &str) -> Result<PathBuf> {
        validate_non_empty_identifier("metering_scope_id", scope_id)?;
        Ok(self
            .ledger_parent_dir()
            .join(format!("{scope_id}.pending_record.json")))
    }

    fn pending_export_path(&self, scope_id: &str) -> Result<PathBuf> {
        validate_non_empty_identifier("metering_scope_id", scope_id)?;
        Ok(self
            .ledger_parent_dir()
            .join(format!("{scope_id}.pending_export.json")))
    }

    fn outbox_dir_for_scope(&self, scope_id: &str) -> Result<PathBuf> {
        validate_non_empty_identifier("metering_scope_id", scope_id)?;
        Ok(match &self.enclave_root {
            Some(root) => root.join("metering").join("outbox").join(scope_id),
            None => self.ledger_parent_dir().join("outbox").join(scope_id),
        })
    }

    fn outbox_receipt_path(&self, scope_id: &str, seq_start: u64, seq_end: u64) -> Result<PathBuf> {
        Ok(self
            .outbox_dir_for_scope(scope_id)?
            .join(format!("rcpt-{seq_start}-{seq_end}.dsse.json")))
    }

    fn validate_meta_if_present(&self, limits: &ResourceLimits) -> Result<()> {
        let (Some((vendor_id, application_id)), Some(meta_path)) =
            (&self.expected_scope, &self.meta_path)
        else {
            return Ok(());
        };
        let Some(bytes) = read_optional_bounded_regular_file_nofollow(
            meta_path,
            limits.max_ledger_meta_bytes,
            BoundedReadKind::LedgerMetadata,
        )?
        else {
            return Ok(());
        };
        let meta: ScopedLedgerMeta = serde_json::from_slice(&bytes)?;
        let expected_scope_id = metering_scope_id(vendor_id, application_id)?;
        if meta.format_version != "nsep-scoped-ledger/v1"
            || meta.scope_id != expected_scope_id
            || meta.vendor_id != *vendor_id
            || meta.application_id != *application_id
        {
            return Err(NsepError::MeteringError(format!(
                "scoped ledger metadata mismatch at `{}`: expected {vendor_id}/{application_id} ({expected_scope_id}), found {}/{} ({})",
                meta_path.display(),
                meta.vendor_id,
                meta.application_id,
                meta.scope_id
            )));
        }
        Ok(())
    }

    fn ensure_meta_written(&self, limits: &ResourceLimits) -> Result<()> {
        let (Some((vendor_id, application_id)), Some(meta_path)) =
            (&self.expected_scope, &self.meta_path)
        else {
            return Ok(());
        };
        match fs::symlink_metadata(meta_path) {
            Ok(_) => return self.validate_meta_if_present(limits),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(NsepError::Io(e)),
        }
        let scope_id = metering_scope_id(vendor_id, application_id)?;
        let meta = ScopedLedgerMeta {
            format_version: "nsep-scoped-ledger/v1".to_string(),
            scope_id,
            vendor_id: vendor_id.clone(),
            application_id: application_id.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&meta)?;
        if bytes.len() > limits.max_ledger_meta_bytes {
            return Err(NsepError::MeteringError(format!(
                "scoped ledger metadata exceeds maximum allowed size ({} bytes)",
                limits.max_ledger_meta_bytes
            )));
        }
        write_atomic_replace_nofollow(meta_path, &bytes)?;
        Ok(())
    }

    /// Performs a bounded-memory O(1)-working-space streaming verification of the ledger hash
    /// chain using [`ResourceLimits::default`].
    pub fn verify_chain_summary(&self) -> Result<LedgerChainSummary> {
        self.verify_chain_summary_with_limits(&ResourceLimits::default())
    }

    /// Performs a bounded-memory O(1)-working-space streaming verification of the ledger hash
    /// chain under a shared advisory lock using explicit `limits`.
    pub fn verify_chain_summary_with_limits(
        &self,
        limits: &ResourceLimits,
    ) -> Result<LedgerChainSummary> {
        limits.validate()?;
        let _lock = self.acquire_ledger_lock(LockMode::Shared)?;
        self.verify_chain_summary_inner(limits)
    }

    fn verify_chain_summary_inner(&self, limits: &ResourceLimits) -> Result<LedgerChainSummary> {
        limits.validate()?;
        self.validate_meta_if_present(limits)?;
        let summary =
            stream_ledger_file_summary(&self.path, self.expected_scope.as_ref(), limits, |_| {
                Ok(())
            })?;
        if let Some(trailing) = summary.trailing_incomplete {
            return Err(NsepError::MeteringError(format!(
                "incomplete or unterminated trailing ledger record ({} bytes) in `{}`",
                trailing.len(),
                self.path.display()
            )));
        }
        Ok(summary)
    }

    /// Reads and cryptographically verifies the entire hash chain from `seq == 1` onward using a
    /// bounded line-streaming reader (`MAX_LEDGER_EVENT_LINE_BYTES` per record).
    ///
    /// Rejects partial/unterminated trailing lines and verifies that every event matches the
    /// bound `(vendor_id, application_id)` identity and metadata file when opened as a scoped ledger.
    pub fn read_and_verify(&self) -> Result<Vec<UsageEvent>> {
        self.read_and_verify_with_limits(&ResourceLimits::default())
    }

    /// Streaming line-bounded implementation of [`Self::read_and_verify`] under a shared advisory
    /// lock with explicit `limits`.
    pub fn read_and_verify_with_limits(&self, limits: &ResourceLimits) -> Result<Vec<UsageEvent>> {
        limits.validate()?;
        let _lock = self.acquire_ledger_lock(LockMode::Shared)?;
        self.validate_meta_if_present(limits)?;
        let mut events = Vec::new();
        let summary =
            stream_ledger_file_summary(&self.path, self.expected_scope.as_ref(), limits, |ev| {
                events.push(ev.clone());
                Ok(())
            })?;
        if let Some(trailing) = summary.trailing_incomplete {
            return Err(NsepError::MeteringError(format!(
                "incomplete or unterminated trailing ledger record ({} bytes) in `{}`",
                trailing.len(),
                self.path.display()
            )));
        }
        Ok(events)
    }

    fn load_and_validate_pending_record(
        &self,
        scope_id: &str,
        vendor_id: &str,
        application_id: &str,
        limits: &ResourceLimits,
    ) -> Result<(PathBuf, Option<PendingUsageRecord>)> {
        let pending_path = self.pending_record_path(scope_id)?;
        let Some(bytes) = read_optional_bounded_regular_file_nofollow(
            &pending_path,
            limits.max_pending_tx_journal_bytes,
            BoundedReadKind::PendingRecord,
        )?
        else {
            return Ok((pending_path, None));
        };
        let pending_wire: PendingUsageRecordWire = serde_json::from_slice(&bytes).map_err(|e| {
            NsepError::MeteringError(format!(
                "corrupt pending usage record `{}`: {e}",
                pending_path.display()
            ))
        })?;
        let pending = validate_pending_record(pending_wire, scope_id, vendor_id, application_id)?;
        Ok((pending_path, Some(pending)))
    }

    fn reconcile_usage_and_anti_rollback(
        &self,
        anti_rollback: &dyn AntiRollbackStore,
        scope_id: &str,
        vendor_id: &str,
        application_id: &str,
        limits: &ResourceLimits,
        report: &mut RecoveryReport,
    ) -> Result<(LedgerChainSummary, Option<AntiRollbackState>)> {
        let (pending_path, pending_record) =
            self.load_and_validate_pending_record(scope_id, vendor_id, application_id, limits)?;

        let expected_pair = (vendor_id.to_string(), application_id.to_string());
        let mut chain =
            stream_ledger_file_summary(&self.path, Some(&expected_pair), limits, |_| Ok(()))?;
        let mut stored_state = anti_rollback.load_state(scope_id)?;
        reject_orphaned_legacy_state(anti_rollback, &stored_state, vendor_id, application_id)?;

        // Phase A1: Recover a partial non-newline-terminated trailing write ONLY when it strictly
        // matches a durable pending_record intent and the committed prefix matches stored state.
        if let Some(fragment) = chain.trailing_incomplete.take() {
            let pending = pending_record.as_ref().ok_or_else(|| {
                NsepError::MeteringError(format!(
                    "unterminated trailing bytes in `{}` without matching pending usage record; refusing destructive truncation",
                    self.path.display()
                ))
            })?;
            let state_seq = stored_state.as_ref().map_or(0, |s| s.last_sequence);
            let (prefix_seq, prefix_hash) = chain
                .last_event
                .as_ref()
                .map_or((0, "genesis"), |e| (e.seq, e.event_hash.as_str()));
            if prefix_seq != pending.prev_seq
                || prefix_hash != pending.prev_hash
                || state_seq != pending.prev_seq
            {
                return Err(NsepError::AntiRollbackViolation(format!(
                    "ambiguous state around trailing partial ledger write for `{scope_id}` (ledger prefix seq={prefix_seq}, state seq={state_seq}, pending prev_seq={})",
                    pending.prev_seq
                )));
            }
            if let Some(st) = &stored_state {
                if st.last_sequence > 0 && st.tail_hash != prefix_hash {
                    return Err(NsepError::AntiRollbackViolation(format!(
                        "anti-rollback tail_hash mismatch before partial write recovery for `{scope_id}`"
                    )));
                }
            }

            let expected_line = serde_json::to_string(&pending.event)?;
            if !expected_line.as_bytes().starts_with(&fragment) {
                return Err(NsepError::MeteringError(format!(
                    "trailing incomplete ledger bytes in `{}` do not match pending usage record; refusing truncation",
                    self.path.display()
                )));
            }

            let rw = open_regular_file_rw_nofollow(&self.path)?;
            rw.set_len(chain.complete_prefix_len)?;
            rw.sync_all()?;
            sync_dir_nofollow(self.ledger_parent_dir())?;
            report.truncated_partial_write = true;

            chain =
                stream_ledger_file_summary(&self.path, Some(&expected_pair), limits, |_| Ok(()))?;
            if chain.trailing_incomplete.is_some() {
                return Err(NsepError::MeteringError(
                    "ledger still has trailing incomplete bytes after truncation".to_string(),
                ));
            }
        }

        let ledger_seq = chain.last_event.as_ref().map_or(0, |e| e.seq);
        let state_seq = stored_state.as_ref().map_or(0, |s| s.last_sequence);

        // Phase A2: Reconcile ledger sequence vs AntiRollbackStore sequence.
        if state_seq > ledger_seq {
            return Err(NsepError::AntiRollbackViolation(format!(
                "ledger was truncated/reverted for `{scope_id}`: anti-rollback seq {state_seq} > ledger seq {ledger_seq}"
            )));
        }

        if ledger_seq == state_seq {
            match (&chain.last_event, &stored_state) {
                (Some(last), Some(st)) => {
                    if st.tail_hash != last.event_hash {
                        return Err(NsepError::AntiRollbackViolation(format!(
                            "anti-rollback tail_hash mismatch against ledger seq {} for `{scope_id}`",
                            last.seq
                        )));
                    }
                    if st.last_exported_sequence > st.last_sequence {
                        return Err(NsepError::AntiRollbackViolation(format!(
                            "corrupt anti-rollback state: last_exported_sequence {} > last_sequence {}",
                            st.last_exported_sequence, st.last_sequence
                        )));
                    }
                }
                (None, Some(st)) if st.last_exported_sequence > 0 => {
                    return Err(NsepError::AntiRollbackViolation(
                        "empty ledger cannot have non-zero last_exported_sequence".to_string(),
                    ));
                }
                _ => {}
            }

            if let Some(pending) = &pending_record {
                if pending.prev_seq == ledger_seq {
                    // Interrupted before committing append to ledger; discard uncommitted intent.
                    let expected_prefix = chain
                        .last_event
                        .as_ref()
                        .map_or("genesis", |e| e.event_hash.as_str());
                    if pending.prev_hash != expected_prefix {
                        return Err(NsepError::MeteringError(format!(
                            "pending usage record prev_hash mismatch for `{scope_id}`"
                        )));
                    }
                    remove_journal_file_safe(&pending_path)?;
                    report.finalized_pending_record = true;
                } else if pending.event.seq == ledger_seq {
                    // Both ledger and AntiRollbackStore already committed this event before crash.
                    let last = chain.last_event.as_ref().ok_or_else(|| {
                        NsepError::MeteringError(
                            "missing committed event during recovery".to_string(),
                        )
                    })?;
                    if *last != pending.event {
                        return Err(NsepError::MeteringError(format!(
                            "pending usage record disagrees with committed ledger seq {ledger_seq} for `{scope_id}`"
                        )));
                    }
                    remove_journal_file_safe(&pending_path)?;
                    report.finalized_pending_record = true;
                } else {
                    return Err(NsepError::AntiRollbackViolation(format!(
                        "pending usage record seq range ({}->{}) incompatible with committed seq {ledger_seq}",
                        pending.prev_seq, pending.event.seq
                    )));
                }
            }
        } else if ledger_seq == state_seq + 1 {
            // Committed durable ledger append succeeded right before AntiRollbackStore updated.
            let last_event = chain.last_event.as_ref().ok_or_else(|| {
                NsepError::MeteringError("expected committed event at ledger_seq".to_string())
            })?;
            let expected_prev_hash = chain
                .second_to_last_event_hash
                .as_deref()
                .unwrap_or("genesis");
            if let Some(st) = &stored_state {
                if st.last_sequence > 0 && st.tail_hash != expected_prev_hash {
                    return Err(NsepError::AntiRollbackViolation(format!(
                        "anti-rollback tail_hash mismatch at prev seq {state_seq} for `{scope_id}`"
                    )));
                }
            } else if self.has_any_outbox_receipt(scope_id)? {
                return Err(NsepError::AntiRollbackViolation(format!(
                    "anti-rollback state missing for `{scope_id}` despite existing outbox receipts"
                )));
            }

            let roll_forward_state = if let Some(pending) = &pending_record {
                if pending.prev_seq != state_seq
                    || pending.prev_hash != expected_prev_hash
                    || pending.event != *last_event
                {
                    return Err(NsepError::MeteringError(format!(
                        "pending usage record does not match committed ledger event seq {} for `{scope_id}`",
                        last_event.seq
                    )));
                }
                AntiRollbackState {
                    last_sequence: pending.next_state.last_sequence,
                    last_exported_sequence: stored_state
                        .as_ref()
                        .map_or(pending.next_state.last_exported_sequence, |s| {
                            s.last_exported_sequence
                        }),
                    min_release_sequence: stored_state
                        .as_ref()
                        .map_or(pending.next_state.min_release_sequence, |s| {
                            s.min_release_sequence
                        }),
                    tail_hash: last_event.event_hash.clone(),
                    simulated: anti_rollback.is_simulated(),
                }
            } else {
                AntiRollbackState {
                    last_sequence: last_event.seq,
                    last_exported_sequence: stored_state
                        .as_ref()
                        .map_or(0, |s| s.last_exported_sequence),
                    min_release_sequence: stored_state
                        .as_ref()
                        .map_or(0, |s| s.min_release_sequence),
                    tail_hash: last_event.event_hash.clone(),
                    simulated: anti_rollback.is_simulated(),
                }
            };

            anti_rollback.advance_state(scope_id, state_seq, roll_forward_state)?;
            stored_state = anti_rollback.load_state(scope_id)?;
            report.rolled_forward_usage_state = true;
            if pending_record.is_some() {
                remove_journal_file_safe(&pending_path)?;
                report.finalized_pending_record = true;
            }
        } else {
            return Err(NsepError::AntiRollbackViolation(format!(
                "unrecoverable divergence for `{scope_id}`: ledger seq {ledger_seq} is more than 1 event ahead of anti-rollback seq {state_seq}"
            )));
        }

        Ok((chain, stored_state))
    }

    fn has_any_outbox_receipt(&self, scope_id: &str) -> Result<bool> {
        let dir = self.outbox_dir_for_scope(scope_id)?;
        match fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(NsepError::Io(e)),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(NsepError::UnsafePath(format!(
                        "outbox path `{}` must be a regular directory",
                        dir.display()
                    )));
                }
            }
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with("rcpt-") && name_str.ends_with(".dsse.json") {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn reconcile_pending_export(
        &self,
        (scope_id, vendor_id, application_id): (&str, &str, &str),
        chain: &LedgerChainSummary,
        stored_state: &Option<AntiRollbackState>,
        limits: &ResourceLimits,
        report: &mut RecoveryReport,
    ) -> Result<Option<PendingExportTx>> {
        let pending_path = self.pending_export_path(scope_id)?;
        let Some(bytes) = read_optional_bounded_regular_file_nofollow(
            &pending_path,
            limits.max_pending_tx_journal_bytes,
            BoundedReadKind::PendingExport,
        )?
        else {
            return Ok(None);
        };
        let tx: PendingExportTx = serde_json::from_slice(&bytes).map_err(|e| {
            NsepError::MeteringError(format!(
                "corrupt pending export transaction `{}`: {e}",
                pending_path.display()
            ))
        })?;
        validate_pending_export_against_ledger_stream(
            &self.path,
            &tx,
            scope_id,
            vendor_id,
            application_id,
            chain.event_count,
            limits,
        )?;

        let outbox_path = self.outbox_receipt_path(scope_id, tx.seq_start, tx.seq_end)?;
        let outbox_bytes = read_bounded_regular_file_nofollow(
            &outbox_path,
            limits.max_usage_receipt_bytes,
            BoundedReadKind::UsageReceipt,
        )
        .map_err(|e| {
            NsepError::MeteringError(format!(
                "pending export transaction `{}` cannot access outbox receipt `{}`: {e}",
                pending_path.display(),
                outbox_path.display()
            ))
        })?;
        verify_outbox_envelope_for_tx(&outbox_bytes, &tx)?;

        let cur_exported = stored_state
            .as_ref()
            .map_or(0, |s| s.last_exported_sequence);
        match tx.stage {
            ExportTxStage::PersistedInOutbox => {
                if cur_exported == tx.seq_end {
                    remove_journal_file_safe(&pending_path)?;
                    report.finalized_pending_export = true;
                    Ok(None)
                } else if cur_exported == tx.expected_prev_exported_seq {
                    report.pending_export_awaiting_retry = true;
                    Ok(Some(tx))
                } else {
                    Err(NsepError::AntiRollbackViolation(format!(
                        "pending export seq range {}..={} conflicts with stored last_exported_sequence {cur_exported}",
                        tx.seq_start, tx.seq_end
                    )))
                }
            }
            ExportTxStage::CheckpointAdvanced => {
                if cur_exported == tx.seq_end {
                    remove_journal_file_safe(&pending_path)?;
                    report.finalized_pending_export = true;
                    Ok(None)
                } else {
                    Err(NsepError::AntiRollbackViolation(format!(
                        "pending export marked CheckpointAdvanced for seq {} but stored last_exported_sequence is {cur_exported}",
                        tx.seq_end
                    )))
                }
            }
        }
    }

    fn recover_transactions_locked(
        &self,
        _lock: &MeteringLockProof<'_>,
        anti_rollback: &dyn AntiRollbackStore,
        vendor_id: &str,
        application_id: &str,
        limits: &ResourceLimits,
    ) -> Result<RecoveredTxContext> {
        limits.validate()?;
        validate_non_empty_identifier("vendor_id", vendor_id)?;
        validate_non_empty_identifier("application_id", application_id)?;
        if let Some((exp_vendor, exp_app)) = &self.expected_scope {
            if exp_vendor != vendor_id || exp_app != application_id {
                return Err(NsepError::MeteringError(format!(
                    "scope mismatch: ledger bound to {exp_vendor}/{exp_app}, requested {vendor_id}/{application_id}"
                )));
            }
        }
        self.validate_meta_if_present(limits)?;
        let scope_id = metering_scope_id(vendor_id, application_id)?;
        let mut report = RecoveryReport {
            scope_id: scope_id.clone(),
            ..RecoveryReport::default()
        };

        let (chain, stored_state) = self.reconcile_usage_and_anti_rollback(
            anti_rollback,
            &scope_id,
            vendor_id,
            application_id,
            limits,
            &mut report,
        )?;
        let pending_export = self.reconcile_pending_export(
            (&scope_id, vendor_id, application_id),
            &chain,
            &stored_state,
            limits,
            &mut report,
        )?;

        report.committed_sequence = chain.last_event.as_ref().map_or(0, |e| e.seq);
        report.exported_sequence = stored_state
            .as_ref()
            .map_or(0, |s| s.last_exported_sequence);

        Ok(RecoveredTxContext {
            report,
            chain,
            stored_state,
            pending_export,
        })
    }

    /// Appends a new synthetic usage event using [`ResourceLimits::default`].
    #[cfg(test)]
    pub(crate) fn record_event(
        &self,
        anti_rollback: &dyn AntiRollbackStore,
        capsule_digest: &str,
        application_id: &str,
        vendor_id: &str,
        unit_kind: &str,
        units: u64,
    ) -> Result<UsageEvent> {
        self.record_event_with_limits(
            anti_rollback,
            capsule_digest,
            application_id,
            vendor_id,
            unit_kind,
            units,
            &ResourceLimits::default(),
        )
    }

    /// Appends a new synthetic usage event under explicit `limits` and advances `anti_rollback`
    /// state using a crash-consistent write-ahead journal.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_event_with_limits(
        &self,
        anti_rollback: &dyn AntiRollbackStore,
        capsule_digest: &str,
        application_id: &str,
        vendor_id: &str,
        unit_kind: &str,
        units: u64,
        limits: &ResourceLimits,
    ) -> Result<UsageEvent> {
        self.record_event_with_fault(
            anti_rollback,
            RecordEventInput {
                capsule_digest,
                application_id,
                vendor_id,
                unit_kind,
                units,
            },
            limits,
            None,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_event_internal(
        &self,
        anti_rollback: &dyn AntiRollbackStore,
        capsule_digest: &str,
        application_id: &str,
        vendor_id: &str,
        unit_kind: &str,
        units: u64,
        fault: Option<RecordFaultPoint>,
    ) -> Result<UsageEvent> {
        self.record_event_with_fault(
            anti_rollback,
            RecordEventInput {
                capsule_digest,
                application_id,
                vendor_id,
                unit_kind,
                units,
            },
            &ResourceLimits::default(),
            fault,
        )
    }

    fn validate_writable_scoped_ledger(&self) -> Result<()> {
        if self.read_only {
            return Err(NsepError::MeteringError(
                "usage ledger was opened standalone read-only and cannot be mutated".to_string(),
            ));
        }
        if self.enclave_root.is_none() || self.expected_scope.is_none() {
            return Err(NsepError::MeteringError(
                "usage ledger mutations require a scoped enclave ledger (`UsageLedger::open_scoped`)"
                    .to_string(),
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    fn record_event_with_fault(
        &self,
        anti_rollback: &dyn AntiRollbackStore,
        input: RecordEventInput<'_>,
        limits: &ResourceLimits,
        fault: Option<RecordFaultPoint>,
    ) -> Result<UsageEvent> {
        self.validate_writable_scoped_ledger()?;
        Self::validate_record_inputs(&input, limits)?;
        let lock = self.acquire_ledger_lock(LockMode::Exclusive)?;
        self.record_event_locked(&lock.proof(), anti_rollback, input, limits, fault)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_event_under_enclave_lock(
        &self,
        enclave_lock: &EnclaveLockGuard,
        anti_rollback: &dyn AntiRollbackStore,
        capsule_digest: &str,
        application_id: &str,
        vendor_id: &str,
        unit_kind: &str,
        units: u64,
    ) -> Result<UsageEvent> {
        self.validate_writable_scoped_ledger()?;
        let limits = ResourceLimits::default();
        let input = RecordEventInput {
            capsule_digest,
            application_id,
            vendor_id,
            unit_kind,
            units,
        };
        Self::validate_record_inputs(&input, &limits)?;
        if let Some(ref enclave_dir) = self.enclave_root {
            let scope_id = metering_scope_id(vendor_id, application_id)?;
            let scope_lock = acquire_metering_lock_under_enclave(
                enclave_lock,
                enclave_dir,
                &scope_id,
                LockMode::Exclusive,
                default_lock_wait(),
            )?;
            self.record_event_locked(
                &scope_lock.proof(),
                anti_rollback,
                input,
                &limits,
                #[cfg(test)]
                None,
            )
        } else {
            let lock = self.acquire_ledger_lock(LockMode::Exclusive)?;
            self.record_event_locked(
                &lock.proof(),
                anti_rollback,
                input,
                &limits,
                #[cfg(test)]
                None,
            )
        }
    }

    fn validate_record_inputs(input: &RecordEventInput<'_>, limits: &ResourceLimits) -> Result<()> {
        limits.validate()?;
        validate_non_empty_identifier("vendor_id", input.vendor_id)?;
        validate_non_empty_identifier("application_id", input.application_id)?;
        validate_metering_unit_kind(input.unit_kind)?;
        validate_sha256_prefixed("capsule_digest", input.capsule_digest)?;
        if input.units == 0 {
            return Err(NsepError::MeteringError(
                "usage event units must be > 0".to_string(),
            ));
        }
        Ok(())
    }

    fn record_event_locked(
        &self,
        lock: &MeteringLockProof<'_>,
        anti_rollback: &dyn AntiRollbackStore,
        input: RecordEventInput<'_>,
        limits: &ResourceLimits,
        #[cfg(test)] fault: Option<RecordFaultPoint>,
    ) -> Result<UsageEvent> {
        Self::validate_record_inputs(&input, limits)?;
        let RecordEventInput {
            capsule_digest,
            application_id,
            vendor_id,
            unit_kind,
            units,
        } = input;

        let RecoveredTxContext {
            chain,
            stored_state,
            ..
        } = self.recover_transactions_locked(
            lock,
            anti_rollback,
            vendor_id,
            application_id,
            limits,
        )?;
        let scope_id = metering_scope_id(vendor_id, application_id)?;

        let (prev_seq, prev_hash, last_exported, min_rel) =
            match (chain.last_event.as_ref(), &stored_state) {
                (Some(last), Some(st)) => (
                    last.seq,
                    last.event_hash.clone(),
                    st.last_exported_sequence,
                    st.min_release_sequence,
                ),
                (None, Some(st)) => (
                    0,
                    "genesis".to_string(),
                    st.last_exported_sequence,
                    st.min_release_sequence,
                ),
                (None, None) => (0, "genesis".to_string(), 0, 0),
                (Some(_), None) => {
                    return Err(NsepError::AntiRollbackViolation(
                        "ledger has events but anti-rollback state is missing after recovery"
                            .to_string(),
                    ));
                }
            };

        let next_seq = prev_seq.checked_add(1).ok_or_else(|| {
            NsepError::MeteringError("usage sequence counter overflow".to_string())
        })?;
        let mut event = UsageEvent {
            seq: next_seq,
            capsule_digest: capsule_digest.to_string(),
            application_id: application_id.to_string(),
            vendor_id: vendor_id.to_string(),
            unit_kind: unit_kind.to_string(),
            units,
            prev_event_hash: prev_hash.clone(),
            event_hash: String::new(),
            simulated_metering: true,
        };
        event.event_hash = event.try_compute_hash()?;
        event.validate()?;

        let line = serde_json::to_string(&event)?;
        let encoded_line_len = line
            .len()
            .checked_add(1)
            .ok_or_else(|| NsepError::MeteringError("ledger line size overflow".to_string()))?;
        if encoded_line_len > limits.max_ledger_event_line_bytes {
            return Err(NsepError::MeteringError(format!(
                "encoded usage event line size {encoded_line_len} exceeds limit ({} bytes)",
                limits.max_ledger_event_line_bytes
            )));
        }

        self.ensure_meta_written(limits)?;

        let next_state = AntiRollbackState {
            last_sequence: next_seq,
            last_exported_sequence: last_exported,
            min_release_sequence: min_rel,
            tail_hash: event.event_hash.clone(),
            simulated: anti_rollback.is_simulated(),
        };
        let pending = PendingUsageRecord {
            format_version: PENDING_RECORD_FORMAT_VERSION.to_string(),
            scope_id: scope_id.clone(),
            prev_seq,
            prev_hash,
            event: event.clone(),
            next_state: next_state.clone(),
        };
        let pending_path = self.pending_record_path(&scope_id)?;
        let pending_bytes = serde_json::to_vec_pretty(&pending)?;
        if pending_bytes.len() > limits.max_pending_tx_journal_bytes {
            return Err(NsepError::MeteringError(format!(
                "pending usage record size {} exceeds limit ({} bytes)",
                pending_bytes.len(),
                limits.max_pending_tx_journal_bytes
            )));
        }

        #[cfg(test)]
        if matches!(fault, Some(RecordFaultPoint::BeforePendingRecordWrite)) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault before pending_record write",
            )));
        }

        write_atomic_replace_nofollow(&pending_path, &pending_bytes)?;

        #[cfg(test)]
        if matches!(
            fault,
            Some(RecordFaultPoint::AfterPendingRecordBeforeAppend)
        ) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault after pending_record write before append",
            )));
        }
        #[cfg(test)]
        if matches!(fault, Some(RecordFaultPoint::PauseAfterPendingBeforeAppend)) {
            println!("OORT_METERING_SIGKILL_READY");
            let _ = std::io::stdout().flush();
            let mut wait_line = String::new();
            let _ = std::io::stdin().read_line(&mut wait_line);
            return Err(NsepError::Io(std::io::Error::other(
                "pause released unexpectedly before SIGKILL",
            )));
        }

        {
            let mut file = open_or_create_append_file_nofollow(&self.path)?;

            #[cfg(test)]
            if matches!(fault, Some(RecordFaultPoint::PartialLedgerAppendNoNewline)) {
                let target_prefix = (line.len() / 2).max(1);
                let mut split = target_prefix.min(line.len());
                while split > 1 && !line.is_char_boundary(split) {
                    split -= 1;
                }
                file.write_all(&line.as_bytes()[..split])?;
                file.flush()?;
                return Err(NsepError::Io(std::io::Error::other(
                    "injected fault during partial ledger append (no newline)",
                )));
            }

            writeln!(file, "{line}")?;
            file.flush()?;
            file.sync_all()?;
        }
        sync_dir_nofollow(self.ledger_parent_dir())?;

        #[cfg(test)]
        if matches!(
            fault,
            Some(RecordFaultPoint::AfterLedgerAppendBeforeAdvanceState)
        ) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault after ledger append before anti-rollback advance",
            )));
        }
        #[cfg(test)]
        if matches!(
            fault,
            Some(RecordFaultPoint::PauseAfterLedgerAppendBeforeAdvanceState)
        ) {
            println!("OORT_METERING_SIGKILL_READY");
            let _ = std::io::stdout().flush();
            let mut wait_line = String::new();
            let _ = std::io::stdin().read_line(&mut wait_line);
            return Err(NsepError::Io(std::io::Error::other(
                "pause released unexpectedly before SIGKILL",
            )));
        }

        anti_rollback.advance_state(&scope_id, prev_seq, next_state)?;

        #[cfg(test)]
        if matches!(
            fault,
            Some(RecordFaultPoint::AfterAdvanceStateBeforeDeletePendingRecord)
        ) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault after advance_state before deleting pending_record",
            )));
        }

        remove_journal_file_safe(&pending_path)?;
        Ok(event)
    }
}

/// Inspects and deterministically recovers interrupted usage recording or receipt export
/// transactions for `(vendor_id, application_id)` under `enclave_dir`.
///
/// Safe to invoke repeatedly when state is consistent; fails closed on any ambiguous divergence,
/// unrecognized partial ledger writes, missing/corrupt outbox artifacts, or anti-rollback state
/// ahead of or more than one event behind the committed ledger.
pub fn recover_scoped_metering(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    vendor_id: &str,
    application_id: &str,
) -> Result<RecoveryReport> {
    recover_scoped_metering_with_limits(
        enclave_dir,
        anti_rollback,
        vendor_id,
        application_id,
        &ResourceLimits::default(),
    )
}

fn acquire_enclave_lock_for_metering_op(enclave_dir: &Path) -> Result<EnclaveLockGuard> {
    match fs::symlink_metadata(enclave_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "enclave_dir `{}` must be a regular directory (not a symlink)",
                    enclave_dir.display()
                )));
            }
            ensure_dir_nofollow(enclave_dir)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let clean = validate_new_dir_output_path_syntax(enclave_dir)?;
            ensure_private_dir_nofollow(&clean)?;
        }
        Err(e) => return Err(NsepError::Io(e)),
    }
    let legacy_path = enclave_dir
        .join("metering")
        .join(LEGACY_GLOBAL_LEDGER_FILENAME);
    let pending_rot_path = LocalSoftwareEnclaveIdentityProvider::pending_rotation_path(enclave_dir);
    let initial_exclusive = fs::symlink_metadata(&legacy_path).is_ok()
        || fs::symlink_metadata(&pending_rot_path).is_ok();
    let first_mode = if initial_exclusive {
        LockMode::Exclusive
    } else {
        LockMode::Shared
    };
    let guard = acquire_enclave_lock(enclave_dir, first_mode, default_lock_wait())?;
    if !guard.proof().is_exclusive() {
        let upgrade_needed = !matches!(
            fs::symlink_metadata(&legacy_path),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        ) || !matches!(
            fs::symlink_metadata(&pending_rot_path),
            Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
        );
        if upgrade_needed {
            drop(guard);
            return acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait());
        }
    }
    Ok(guard)
}

/// Bounded-memory recovery inspection under locks with explicit [`ResourceLimits`].
pub fn recover_scoped_metering_with_limits(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    vendor_id: &str,
    application_id: &str,
    limits: &ResourceLimits,
) -> Result<RecoveryReport> {
    limits.validate()?;
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    let enclave_lock = acquire_enclave_lock_for_metering_op(enclave_dir)?;
    let ledger = UsageLedger::open_scoped_locked(
        &enclave_lock.proof(),
        enclave_dir,
        vendor_id,
        application_id,
    )?;
    let scope_id = metering_scope_id(vendor_id, application_id)?;
    let scope_lock = acquire_metering_lock_under_enclave(
        &enclave_lock,
        enclave_dir,
        &scope_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;
    let ctx = ledger.recover_transactions_locked(
        &scope_lock.proof(),
        anti_rollback,
        vendor_id,
        application_id,
        limits,
    )?;
    Ok(ctx.report)
}

/// Runs legacy metering migration (if needed) followed by deterministic scoped crash recovery
/// under a single continuous Level-1 -> Level-2 cross-process lock hierarchy.
pub fn recover_enclave_metering(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    vendor_id: &str,
    application_id: &str,
) -> Result<RecoveryReport> {
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    ensure_dir_nofollow(enclave_dir)?;
    let limits = ResourceLimits::default();
    let enclave_lock = acquire_enclave_lock_for_metering_op(enclave_dir)?;
    if enclave_lock.proof().is_exclusive() {
        migrate_legacy_metering_if_present_locked(
            &enclave_lock.proof(),
            enclave_dir,
            anti_rollback,
        )?;
    }
    let ledger = UsageLedger::open_scoped_locked(
        &enclave_lock.proof(),
        enclave_dir,
        vendor_id,
        application_id,
    )?;
    let scope_id = metering_scope_id(vendor_id, application_id)?;
    let scope_lock = acquire_metering_lock_under_enclave(
        &enclave_lock,
        enclave_dir,
        &scope_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;
    let ctx = ledger.recover_transactions_locked(
        &scope_lock.proof(),
        anti_rollback,
        vendor_id,
        application_id,
        &limits,
    )?;
    Ok(ctx.report)
}

/// Runs legacy metering migration (if needed) and scoped crash recovery backed by the enclave's
/// local [`crate::providers::FileAntiRollbackStore`] under cross-process advisory locks.
pub fn recover_local_enclave_metering(
    enclave_dir: &Path,
    vendor_id: &str,
    application_id: &str,
) -> Result<RecoveryReport> {
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    ensure_dir_nofollow(enclave_dir)?;
    let anti_rb = crate::providers::FileAntiRollbackStore::new(enclave_dir.join("anti_rollback"))?;
    recover_enclave_metering(enclave_dir, &anti_rb, vendor_id, application_id)
}

/// Exports the earliest contiguous unexported event group for `(vendor_id, application_id)`
/// into a strictly allowlisted, DSSE-signed [`UsageReceipt`] using [`ResourceLimits::default`].
pub fn export_signed_receipt(
    ledger: &UsageLedger,
    anti_rollback: &dyn AntiRollbackStore,
    metering_signer: &dyn KeyCustodyProvider,
    enclave_id: &str,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
) -> Result<UsageReceipt> {
    export_signed_receipt_internal(
        ledger,
        anti_rollback,
        metering_signer,
        enclave_id,
        vendor_id,
        application_id,
        output_path,
        &ResourceLimits::default(),
        #[cfg(test)]
        None,
    )
}

/// Bounded-memory implementation of [`export_signed_receipt`] using explicit [`ResourceLimits`].
#[allow(clippy::too_many_arguments)]
pub fn export_signed_receipt_with_limits(
    ledger: &UsageLedger,
    anti_rollback: &dyn AntiRollbackStore,
    metering_signer: &dyn KeyCustodyProvider,
    enclave_id: &str,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
    limits: &ResourceLimits,
) -> Result<UsageReceipt> {
    export_signed_receipt_internal(
        ledger,
        anti_rollback,
        metering_signer,
        enclave_id,
        vendor_id,
        application_id,
        output_path,
        limits,
        #[cfg(test)]
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn export_signed_receipt_internal(
    ledger: &UsageLedger,
    anti_rollback: &dyn AntiRollbackStore,
    metering_signer: &dyn KeyCustodyProvider,
    enclave_id: &str,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<ExportFaultPoint>,
) -> Result<UsageReceipt> {
    ledger.validate_writable_scoped_ledger()?;
    validate_export_preconditions(
        metering_signer,
        enclave_id,
        vendor_id,
        application_id,
        output_path,
        limits,
    )?;
    let enclave_dir = ledger.enclave_root.as_deref().ok_or_else(|| {
        NsepError::MeteringError(
            "receipt export requires an enclave-scoped UsageLedger".to_string(),
        )
    })?;
    let enclave_lock = acquire_enclave_lock_for_metering_op(enclave_dir)?;
    let identity_dir = LocalSoftwareEnclaveIdentityProvider::identity_dir(enclave_dir);
    let has_identity = !matches!(
        fs::symlink_metadata(&identity_dir),
        Err(ref e) if e.kind() == std::io::ErrorKind::NotFound
    );
    if has_identity {
        let (identity_provider, _) =
            LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_optional_trust_store_locked(
                &enclave_lock.proof(),
                enclave_dir,
                None,
            )?;
        let identity = identity_provider.instance_identity()?;
        if identity.enclave_id != enclave_id {
            return Err(NsepError::TrustViolation(format!(
                "supplied enclave_id `{enclave_id}` cannot override persisted enclave identity `{}`",
                identity.enclave_id
            )));
        }
    }
    let scope_id = metering_scope_id(vendor_id, application_id)?;
    let scope_lock = acquire_metering_lock_under_enclave(
        &enclave_lock,
        enclave_dir,
        &scope_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;
    export_signed_receipt_locked(
        &scope_lock.proof(),
        ledger,
        anti_rollback,
        metering_signer,
        enclave_id,
        vendor_id,
        application_id,
        output_path,
        limits,
        #[cfg(test)]
        fault,
    )
}

/// Validates enclave identity consistency, handles any pending legacy migration, and exports
/// the next unexported [`UsageReceipt`] under a single continuous Level-1 -> Level-2 lock hierarchy.
#[allow(clippy::too_many_arguments)]
pub fn export_enclave_signed_receipt(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    metering_signer: &dyn KeyCustodyProvider,
    expected_enclave_id: Option<&str>,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
) -> Result<UsageReceipt> {
    export_enclave_signed_receipt_with_optional_trust_store(
        enclave_dir,
        anti_rollback,
        metering_signer,
        expected_enclave_id,
        vendor_id,
        application_id,
        output_path,
        None,
    )
}

/// Variant of [`export_enclave_signed_receipt`] that also accepts a live `trust_store` so any
/// interrupted enclave identity rotation can be authenticated and reconciled in the same lock hold.
#[allow(clippy::too_many_arguments)]
pub fn export_enclave_signed_receipt_with_trust_store(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    metering_signer: &dyn KeyCustodyProvider,
    expected_enclave_id: Option<&str>,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
    trust_store: &TrustStore,
) -> Result<UsageReceipt> {
    export_enclave_signed_receipt_with_optional_trust_store(
        enclave_dir,
        anti_rollback,
        metering_signer,
        expected_enclave_id,
        vendor_id,
        application_id,
        output_path,
        Some(trust_store),
    )
}

#[allow(clippy::too_many_arguments)]
fn export_enclave_signed_receipt_with_optional_trust_store(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
    metering_signer: &dyn KeyCustodyProvider,
    expected_enclave_id: Option<&str>,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
    trust_store: Option<&TrustStore>,
) -> Result<UsageReceipt> {
    let limits = ResourceLimits::default();
    if let Some(cli_id) = expected_enclave_id {
        validate_non_empty_identifier("enclave_id", cli_id)?;
    }
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    validate_output_target_and_ancestors_nofollow(output_path)?;
    if metering_signer.domain() != TrustDomain::Enterprise
        || metering_signer.role() != KeyRole::EnterpriseMetering
    {
        return Err(NsepError::TrustViolation(format!(
            "usage receipt export requires an Enterprise/EnterpriseMetering key, got {:?}/{:?}",
            metering_signer.domain(),
            metering_signer.role()
        )));
    }

    let enclave_lock = acquire_enclave_lock_for_metering_op(enclave_dir)?;
    if enclave_lock.proof().is_exclusive() {
        migrate_legacy_metering_if_present_locked(
            &enclave_lock.proof(),
            enclave_dir,
            anti_rollback,
        )?;
    }
    let (identity_provider, _) =
        LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_with_optional_trust_store_locked(
            &enclave_lock.proof(),
            enclave_dir,
            trust_store,
        )?;
    let identity = identity_provider.instance_identity()?;
    if let Some(cli_enclave_id) = expected_enclave_id {
        if cli_enclave_id != identity.enclave_id {
            return Err(NsepError::TrustViolation(format!(
                "CLI --enclave-id `{cli_enclave_id}` cannot override persisted enclave identity `{}`",
                identity.enclave_id
            )));
        }
    }

    let ledger = UsageLedger::open_scoped_locked(
        &enclave_lock.proof(),
        enclave_dir,
        vendor_id,
        application_id,
    )?;
    let scope_id = metering_scope_id(vendor_id, application_id)?;
    let scope_lock = acquire_metering_lock_under_enclave(
        &enclave_lock,
        enclave_dir,
        &scope_id,
        LockMode::Exclusive,
        default_lock_wait(),
    )?;
    export_signed_receipt_locked(
        &scope_lock.proof(),
        &ledger,
        anti_rollback,
        metering_signer,
        &identity.enclave_id,
        vendor_id,
        application_id,
        output_path,
        &limits,
        #[cfg(test)]
        None,
    )
}

/// Validates enclave identity consistency, handles any legacy migration, and exports the next
/// signed [`UsageReceipt`] against `<enclave_dir>/anti_rollback` under coordinated Level-1 ->
/// Level-2 advisory locks without releasing the enclave lock between checks.
pub fn export_local_enclave_signed_receipt(
    enclave_dir: &Path,
    metering_signer: &dyn KeyCustodyProvider,
    expected_enclave_id: Option<&str>,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
) -> Result<UsageReceipt> {
    export_local_enclave_signed_receipt_at_trust_store_path(
        enclave_dir,
        None,
        metering_signer,
        expected_enclave_id,
        vendor_id,
        application_id,
        output_path,
    )
}

/// Variant of [`export_local_enclave_signed_receipt`] that optionally holds a Level-0 shared lock
/// on `trust_store_path` across the entire Level-1 -> Level-2 -> Level-3 export sequence.
pub fn export_local_enclave_signed_receipt_at_trust_store_path(
    enclave_dir: &Path,
    trust_store_path: Option<&Path>,
    metering_signer: &dyn KeyCustodyProvider,
    expected_enclave_id: Option<&str>,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
) -> Result<UsageReceipt> {
    let locked_ts = trust_store_path.map(TrustStore::open_locked).transpose()?;
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(NsepError::TrustViolation(format!(
                "enclave directory `{}` does not exist; initialize enclave identity first",
                enclave_dir.display()
            )));
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(_) => {
            ensure_dir_nofollow(enclave_dir)?;
        }
    }
    let anti_rb = crate::providers::FileAntiRollbackStore::new(enclave_dir.join("anti_rollback"))?;
    export_enclave_signed_receipt_with_optional_trust_store(
        enclave_dir,
        &anti_rb,
        metering_signer,
        expected_enclave_id,
        vendor_id,
        application_id,
        output_path,
        locked_ts.as_ref().map(|t| t.store()),
    )
}

fn validate_export_preconditions(
    metering_signer: &dyn KeyCustodyProvider,
    enclave_id: &str,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
    limits: &ResourceLimits,
) -> Result<()> {
    limits.validate()?;
    if metering_signer.domain() != TrustDomain::Enterprise
        || metering_signer.role() != KeyRole::EnterpriseMetering
    {
        return Err(NsepError::TrustViolation(format!(
            "usage receipt export requires an Enterprise/EnterpriseMetering key, got {:?}/{:?}",
            metering_signer.domain(),
            metering_signer.role()
        )));
    }
    validate_non_empty_identifier("enclave_id", enclave_id)?;
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    validate_output_target_and_ancestors_nofollow(output_path)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn export_signed_receipt_locked(
    lock: &MeteringLockProof<'_>,
    ledger: &UsageLedger,
    anti_rollback: &dyn AntiRollbackStore,
    metering_signer: &dyn KeyCustodyProvider,
    enclave_id: &str,
    vendor_id: &str,
    application_id: &str,
    output_path: &Path,
    limits: &ResourceLimits,
    #[cfg(test)] fault: Option<ExportFaultPoint>,
) -> Result<UsageReceipt> {
    validate_export_preconditions(
        metering_signer,
        enclave_id,
        vendor_id,
        application_id,
        output_path,
        limits,
    )?;

    let RecoveredTxContext {
        chain,
        stored_state,
        pending_export,
        ..
    } = ledger.recover_transactions_locked(
        lock,
        anti_rollback,
        vendor_id,
        application_id,
        limits,
    )?;
    let scope_id = metering_scope_id(vendor_id, application_id)?;
    let state = stored_state.ok_or_else(|| {
        NsepError::MeteringError(format!("no usage state recorded for `{scope_id}`"))
    })?;
    let last_event = chain.last_event.as_ref().ok_or_else(|| {
        NsepError::MeteringError("cannot export receipt from empty usage ledger".to_string())
    })?;
    if state.last_sequence != last_event.seq || state.tail_hash != last_event.event_hash {
        return Err(NsepError::AntiRollbackViolation(format!(
            "ledger tail (seq={}) disagrees with anti-rollback store (seq={})",
            last_event.seq, state.last_sequence
        )));
    }

    let pending_path = ledger.pending_export_path(&scope_id)?;
    let outbox_dir = ledger.outbox_dir_for_scope(&scope_id)?;
    ensure_dir_tree_nofollow(&outbox_dir, true)?;
    ensure_dir_nofollow(&outbox_dir)?;

    let (mut tx, envelope_bytes, receipt) = if let Some(existing_tx) = pending_export {
        if existing_tx.enclave_id != enclave_id {
            return Err(NsepError::MeteringError(format!(
                "pending receipt export `{}` belongs to enclave_id `{}` instead of `{enclave_id}`",
                existing_tx.receipt_id, existing_tx.enclave_id
            )));
        }
        let outbox_path =
            ledger.outbox_receipt_path(&scope_id, existing_tx.seq_start, existing_tx.seq_end)?;
        let outbox_bytes = read_bounded_regular_file_nofollow(
            &outbox_path,
            limits.max_usage_receipt_bytes,
            BoundedReadKind::UsageReceipt,
        )?;
        let receipt = verify_outbox_envelope_for_tx(&outbox_bytes, &existing_tx)?;
        (existing_tx, outbox_bytes, receipt)
    } else {
        // Fresh export transaction: fail closed before mutating state if output_path is a symlink
        // or already occupied by an unrelated regular file.
        match fs::symlink_metadata(output_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(NsepError::UnsafePath(format!(
                        "refusing export to symlink or non-regular path `{}`",
                        output_path.display()
                    )));
                }
                return Err(NsepError::MeteringError(format!(
                    "refusing to overwrite existing output receipt file `{}`",
                    output_path.display()
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(NsepError::Io(e)),
        }

        let group = find_next_export_group_stream(
            &ledger.path,
            vendor_id,
            application_id,
            state.last_exported_sequence,
            limits,
        )?
        .ok_or_else(|| {
            NsepError::AntiRollbackViolation(format!(
                "all usage events up to seq {} have already been exported; refusing duplicate receipt",
                state.last_exported_sequence
            ))
        })?;

        let scope_tag = &scope_id[..21.min(scope_id.len())];
        let receipt_id = format!("rcpt-{scope_tag}-{}-{}", group.seq_start, group.seq_end);
        let receipt = UsageReceipt {
            protocol_version: NSEP_PROTOCOL_VERSION.to_string(),
            receipt_id,
            vendor_id: vendor_id.to_string(),
            application_id: application_id.to_string(),
            capsule_digest: group.capsule_digest,
            enclave_id: enclave_id.to_string(),
            seq_start: group.seq_start,
            seq_end: group.seq_end,
            total_units: group.total_units,
            unit_kind: group.unit_kind,
            ledger_tail_hash: group.tail_hash,
            simulated_metering: true,
        };
        receipt.validate()?;

        let outbox_path =
            ledger.outbox_receipt_path(&scope_id, receipt.seq_start, receipt.seq_end)?;
        let outbox_bytes = match fs::symlink_metadata(&outbox_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(NsepError::UnsafePath(format!(
                        "outbox receipt `{}` must be a regular non-symlink file",
                        outbox_path.display()
                    )));
                }
                let existing_bytes = read_bounded_regular_file_nofollow(
                    &outbox_path,
                    limits.max_usage_receipt_bytes,
                    BoundedReadKind::UsageReceipt,
                )?;
                verify_existing_outbox_receipt(&existing_bytes, &receipt, metering_signer)?;
                existing_bytes
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let (_cbor, envelope) = sign_cbor_dsse(
                    USAGE_RECEIPT_PAYLOAD_TYPE,
                    &receipt,
                    metering_signer,
                    TrustDomain::Enterprise,
                    KeyRole::EnterpriseMetering,
                )?;
                let serialized = serde_json::to_vec_pretty(&envelope)?;
                if serialized.len() > limits.max_usage_receipt_bytes {
                    return Err(NsepError::MeteringError(format!(
                        "encoded usage receipt size {} exceeds maximum allowed ({} bytes)",
                        serialized.len(),
                        limits.max_usage_receipt_bytes
                    )));
                }
                write_atomic_noclobber_nofollow(&outbox_path, &serialized, false)?;
                serialized
            }
            Err(e) => return Err(NsepError::Io(e)),
        };

        #[cfg(test)]
        if matches!(
            fault,
            Some(ExportFaultPoint::OutboxPersistedBeforePendingTxWrite)
        ) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault after outbox persist before pending_export write",
            )));
        }

        let outbox_sha = sha256_prefixed(&outbox_bytes);
        let new_tx = PendingExportTx {
            format_version: PENDING_EXPORT_FORMAT_VERSION.to_string(),
            scope_id: scope_id.clone(),
            vendor_id: vendor_id.to_string(),
            application_id: application_id.to_string(),
            enclave_id: enclave_id.to_string(),
            receipt_id: receipt.receipt_id.clone(),
            seq_start: receipt.seq_start,
            seq_end: receipt.seq_end,
            capsule_digest: receipt.capsule_digest.clone(),
            unit_kind: receipt.unit_kind.clone(),
            total_units: receipt.total_units,
            ledger_tail_hash: receipt.ledger_tail_hash.clone(),
            expected_prev_exported_seq: state.last_exported_sequence,
            outbox_receipt_sha256: outbox_sha,
            stage: ExportTxStage::PersistedInOutbox,
        };
        let tx_bytes = serde_json::to_vec_pretty(&new_tx)?;
        if tx_bytes.len() > limits.max_pending_tx_journal_bytes {
            return Err(NsepError::MeteringError(format!(
                "pending export journal size {} exceeds limit ({} bytes)",
                tx_bytes.len(),
                limits.max_pending_tx_journal_bytes
            )));
        }
        write_atomic_replace_nofollow(&pending_path, &tx_bytes)?;

        #[cfg(test)]
        if matches!(
            fault,
            Some(ExportFaultPoint::PendingTxPersistedBeforeOutputDeliver)
        ) {
            return Err(NsepError::Io(std::io::Error::other(
                "injected fault after pending_export persisted before output delivery",
            )));
        }

        (new_tx, outbox_bytes, receipt)
    };

    deliver_receipt_idempotently(
        output_path,
        &envelope_bytes,
        &tx.outbox_receipt_sha256,
        limits.max_usage_receipt_bytes,
    )?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(ExportFaultPoint::OutputDeliveredBeforeAdvanceState)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after output delivery before advancing export checkpoint",
        )));
    }

    let updated_state = AntiRollbackState {
        last_sequence: state.last_sequence,
        last_exported_sequence: tx.seq_end,
        min_release_sequence: state.min_release_sequence,
        tail_hash: state.tail_hash,
        simulated: anti_rollback.is_simulated(),
    };
    anti_rollback.advance_state(&scope_id, state.last_sequence, updated_state)?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(ExportFaultPoint::CheckpointUpdatedBeforeStageWrite)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after advance_state before updating pending_export stage",
        )));
    }

    tx.stage = ExportTxStage::CheckpointAdvanced;
    write_atomic_replace_nofollow(&pending_path, &serde_json::to_vec_pretty(&tx)?)?;

    #[cfg(test)]
    if matches!(
        fault,
        Some(ExportFaultPoint::StageUpdatedBeforeDeletePendingTx)
    ) {
        return Err(NsepError::Io(std::io::Error::other(
            "injected fault after updating pending_export stage before cleanup",
        )));
    }

    remove_journal_file_safe(&pending_path)?;
    Ok(receipt)
}

/// Verifies a DSSE-signed usage receipt file offline against `trust_store` and `options`.
pub fn verify_signed_receipt(
    receipt_path: &Path,
    trust_store: &TrustStore,
    options: &ReceiptVerifyOptions,
) -> Result<VerifiedReceipt> {
    verify_signed_receipt_with_limits(
        receipt_path,
        trust_store,
        options,
        &ResourceLimits::default(),
    )
}

/// Verifies a DSSE-signed usage receipt file offline using explicit [`ResourceLimits`].
pub fn verify_signed_receipt_with_limits(
    receipt_path: &Path,
    trust_store: &TrustStore,
    options: &ReceiptVerifyOptions,
    limits: &ResourceLimits,
) -> Result<VerifiedReceipt> {
    limits.validate()?;
    if let Some(expected_vendor) = &options.expected_vendor_id {
        validate_non_empty_identifier("vendor_id", expected_vendor)?;
    }
    if let Some(expected_digest) = &options.expected_capsule_digest {
        let hex_part = expected_digest.strip_prefix("sha256:").ok_or_else(|| {
            NsepError::InvalidManifest(format!(
                "invalid expected capsule_digest `{expected_digest}` (expected `sha256:<64-hex>`)"
            ))
        })?;
        validate_sha256_hex(hex_part)?;
    }
    let bytes = read_bounded_regular_file_nofollow(
        receipt_path,
        limits.max_usage_receipt_bytes,
        BoundedReadKind::UsageReceipt,
    )?;
    let envelope = Envelope::from_json(&bytes).map_err(|e| NsepError::Dsse(e.to_string()))?;
    let (receipt, verified) = verify_and_decode_cbor_dsse::<UsageReceipt>(
        &envelope,
        USAGE_RECEIPT_PAYLOAD_TYPE,
        trust_store,
        TrustDomain::Enterprise,
        KeyRole::EnterpriseMetering,
        None,
    )?;
    receipt.validate()?;

    if let Some(expected_vendor) = &options.expected_vendor_id {
        if &receipt.vendor_id != expected_vendor {
            return Err(NsepError::MeteringError(format!(
                "receipt vendor_id `{}` does not match expected `{expected_vendor}`",
                receipt.vendor_id
            )));
        }
    }
    if let Some(expected_digest) = &options.expected_capsule_digest {
        if &receipt.capsule_digest != expected_digest {
            return Err(NsepError::MeteringError(format!(
                "receipt capsule_digest `{}` does not match expected `{expected_digest}`",
                receipt.capsule_digest
            )));
        }
    }
    if let Some(min_start) = options.expected_min_seq_start {
        if receipt.seq_start < min_start {
            return Err(NsepError::AntiRollbackViolation(format!(
                "receipt seq_start {} is below expected continuity floor {min_start}",
                receipt.seq_start
            )));
        }
    }

    Ok(VerifiedReceipt {
        receipt,
        signers: verified.accepted_records,
    })
}

/// Derives an unambiguous, collision-resistant `AntiRollbackStore` and scoped-ledger
/// identifier from validated `(vendor_id, application_id)` pairs using canonical CBOR + SHA-256.
pub fn metering_scope_id(vendor_id: &str, application_id: &str) -> Result<String> {
    validate_non_empty_identifier("vendor_id", vendor_id)?;
    validate_non_empty_identifier("application_id", application_id)?;
    let canonical = to_canonical_cbor(&("nsep-metering-scope-v1", vendor_id, application_id))?;
    Ok(format!(
        "{METERING_SCOPE_PREFIX}-{}",
        sha256_hex(&canonical)
    ))
}

/// Inspects an enclave directory for the legacy global `metering/usage-ledger.jsonl` format.
///
/// - If a verified single-application legacy ledger matches its legacy `AntiRollbackStore` state
///   (`metering__<vendor>__<app>`), performs a verified non-destructive migration to the scoped
///   ledger layout and archives the legacy file as `usage-ledger.jsonl.migrated`.
/// - If the legacy ledger is corrupted, mixed-application, inconsistent with anti-rollback state,
///   or collides with existing scoped state, returns a clear non-destructive error without
///   modifying or discarding any records.
pub fn migrate_legacy_metering_if_present(
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
) -> Result<()> {
    match fs::symlink_metadata(enclave_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(NsepError::UnsafePath(format!(
                    "enclave directory `{}` must be a regular directory (not a symlink)",
                    enclave_dir.display()
                )));
            }
        }
    }
    let enclave_lock = acquire_enclave_lock(enclave_dir, LockMode::Exclusive, default_lock_wait())?;
    migrate_legacy_metering_if_present_locked(&enclave_lock.proof(), enclave_dir, anti_rollback)
}

pub(crate) fn migrate_legacy_metering_if_present_locked(
    lock: &EnclaveLockProof<'_>,
    enclave_dir: &Path,
    anti_rollback: &dyn AntiRollbackStore,
) -> Result<()> {
    if !lock.is_exclusive() {
        return Err(NsepError::LockError(
            "internal error: legacy metering migration requires exclusive enclave lock".to_string(),
        ));
    }
    let legacy_dir = enclave_dir.join("metering");
    let legacy_path = legacy_dir.join(LEGACY_GLOBAL_LEDGER_FILENAME);
    match fs::symlink_metadata(&legacy_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "legacy ledger `{}` must be a regular file",
                    legacy_path.display()
                )));
            }
        }
    }

    ensure_dir_nofollow(&legacy_dir)?;
    let limits = ResourceLimits::default();
    let legacy_ledger = UsageLedger::open_unscoped_internal(&legacy_path)?;
    let summary = legacy_ledger
        .verify_chain_summary_inner(&limits)
        .map_err(|e| {
            NsepError::MeteringError(format!(
            "legacy global ledger `{}` failed integrity check; refusing to discard or migrate: {e}",
            legacy_path.display()
        ))
        })?;

    let Some(last) = summary.last_event.as_ref() else {
        let backup = legacy_dir.join(format!("{LEGACY_GLOBAL_LEDGER_FILENAME}.legacy-empty"));
        if fs::symlink_metadata(&backup).is_ok() {
            return Err(NsepError::MeteringError(format!(
                "cannot archive empty legacy ledger: `{}` already exists",
                backup.display()
            )));
        }
        fs::rename(&legacy_path, &backup)?;
        sync_dir_nofollow(&legacy_dir)?;
        return Ok(());
    };

    let (vendor_id, application_id) = summary.first_identity.as_ref().ok_or_else(|| {
        NsepError::MeteringError("legacy ledger missing verified identity".to_string())
    })?;
    let legacy_scope = format!("{METERING_SCOPE_PREFIX}__{vendor_id}__{application_id}");
    let legacy_state = anti_rollback.load_state(&legacy_scope)?.ok_or_else(|| {
        NsepError::AntiRollbackViolation(format!(
            "legacy ledger `{}` has events for {vendor_id}/{application_id} but legacy anti-rollback state `{legacy_scope}` is missing; existing file preserved",
            legacy_path.display()
        ))
    })?;
    if legacy_state.last_sequence != last.seq || legacy_state.tail_hash != last.event_hash {
        return Err(NsepError::AntiRollbackViolation(format!(
            "legacy ledger `{}` disagrees with legacy anti-rollback state `{legacy_scope}`; existing files preserved",
            legacy_path.display()
        )));
    }

    let new_scope = metering_scope_id(vendor_id, application_id)?;
    let new_ledger_path = UsageLedger::scoped_ledger_path(enclave_dir, vendor_id, application_id)?;
    if new_ledger_path.exists() || anti_rollback.load_state(&new_scope)?.is_some() {
        return Err(NsepError::MeteringError(format!(
            "cannot migrate legacy ledger `{}`: scoped ledger or anti-rollback state for `{new_scope}` already exists",
            legacy_path.display()
        )));
    }

    let backup = legacy_dir.join(format!("{LEGACY_GLOBAL_LEDGER_FILENAME}.migrated"));
    if fs::symlink_metadata(&backup).is_ok() {
        return Err(NsepError::MeteringError(format!(
            "cannot migrate legacy ledger: backup path `{}` already exists",
            backup.display()
        )));
    }

    let (copied_bytes, _) = stream_copy_regular_to_atomic_replace_nofollow(
        &legacy_path,
        &new_ledger_path,
        Some(summary.complete_prefix_len),
        limits.stream_chunk_size_bytes,
    )?;
    if copied_bytes != summary.complete_prefix_len {
        return Err(NsepError::MeteringError(format!(
            "legacy ledger `{}` changed size during migration copy",
            legacy_path.display()
        )));
    }

    let meta_path = new_ledger_path.with_extension("meta.json");
    let scoped_meta = ScopedLedgerMeta {
        format_version: "nsep-scoped-ledger/v1".to_string(),
        scope_id: new_scope.clone(),
        vendor_id: vendor_id.clone(),
        application_id: application_id.clone(),
    };
    let meta_bytes = serde_json::to_vec_pretty(&scoped_meta)?;
    if meta_bytes.len() > limits.max_ledger_meta_bytes {
        return Err(NsepError::MeteringError(format!(
            "migrated scoped ledger metadata exceeds limit ({} bytes)",
            limits.max_ledger_meta_bytes
        )));
    }
    write_atomic_replace_nofollow(&meta_path, &meta_bytes)?;

    anti_rollback.advance_state(&new_scope, 0, legacy_state)?;
    fs::rename(&legacy_path, &backup)?;
    sync_dir_nofollow(&legacy_dir)?;
    Ok(())
}

fn reject_orphaned_legacy_state(
    anti_rollback: &dyn AntiRollbackStore,
    scoped_state: &Option<AntiRollbackState>,
    vendor_id: &str,
    application_id: &str,
) -> Result<()> {
    if scoped_state.is_some() {
        return Ok(());
    }
    let legacy_scope = format!("{METERING_SCOPE_PREFIX}__{vendor_id}__{application_id}");
    if let Some(legacy) = anti_rollback.load_state(&legacy_scope)? {
        if legacy.last_sequence > 0 {
            return Err(NsepError::AntiRollbackViolation(format!(
                "incompatible legacy anti-rollback state `{legacy_scope}` (seq={}) exists without matching scoped ledger; refusing to reset accounting sequence",
                legacy.last_sequence
            )));
        }
    }
    Ok(())
}

fn remove_journal_file_safe(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing removal of symlink or non-regular journal `{}`",
                    path.display()
                )));
            }
        }
    }
    fs::remove_file(path)?;
    if let Some(parent) = path.parent() {
        sync_dir_nofollow(parent)?;
    }
    Ok(())
}

fn read_next_line_bounded<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_line_bytes: usize,
) -> Result<bool> {
    out.clear();
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(!out.is_empty());
        }
        if let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            let take_len = pos + 1;
            let new_len = out.len().checked_add(take_len).ok_or_else(|| {
                NsepError::MeteringError("ledger event line byte length overflow".to_string())
            })?;
            if new_len > max_line_bytes {
                return Err(NsepError::MeteringError(format!(
                    "usage ledger event line exceeds maximum allowed size ({max_line_bytes} bytes)"
                )));
            }
            out.extend_from_slice(&chunk[..take_len]);
            reader.consume(take_len);
            return Ok(true);
        } else {
            let new_len = out.len().checked_add(chunk.len()).ok_or_else(|| {
                NsepError::MeteringError("ledger event line byte length overflow".to_string())
            })?;
            if new_len > max_line_bytes {
                return Err(NsepError::MeteringError(format!(
                    "usage ledger event line exceeds maximum allowed size ({max_line_bytes} bytes)"
                )));
            }
            out.extend_from_slice(chunk);
            let consumed = chunk.len();
            reader.consume(consumed);
        }
    }
}

fn stream_ledger_file_summary(
    path: &Path,
    expected_scope: Option<&(String, String)>,
    limits: &ResourceLimits,
    mut on_event: impl FnMut(&UsageEvent) -> Result<()>,
) -> Result<LedgerChainSummary> {
    limits.validate()?;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LedgerChainSummary {
                event_count: 0,
                first_identity: None,
                second_to_last_event_hash: None,
                last_event: None,
                complete_prefix_len: 0,
                trailing_incomplete: None,
                stream_buffer_capacity: limits.stream_chunk_size_bytes,
            });
        }
        Err(e) => return Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "usage ledger `{}` must be a regular non-symlink file",
                    path.display()
                )));
            }
        }
    }

    let file = open_regular_file_path_nofollow(path)?;
    let initial_len = file.metadata()?.len();
    let buf_cap = limits.stream_chunk_size_bytes;
    let mut reader = BufReader::with_capacity(buf_cap, &file);
    let mut line_buf = Vec::new();

    let mut event_count = 0u64;
    let mut complete_prefix_len = 0u64;
    let mut total_bytes_read = 0u64;
    let mut expected_seq = 1u64;
    let mut expected_prev = "genesis".to_string();
    let mut first_identity: Option<(String, String)> = None;
    let mut second_to_last_event_hash: Option<String> = None;
    let mut last_event: Option<UsageEvent> = None;
    let mut line_idx = 0u64;
    let mut trailing_incomplete = None;
    let mut seen_v2 = false;

    while read_next_line_bounded(
        &mut reader,
        &mut line_buf,
        limits.max_ledger_event_line_bytes,
    )? {
        line_idx = line_idx
            .checked_add(1)
            .ok_or_else(|| NsepError::MeteringError("ledger line counter overflow".to_string()))?;
        let chunk_len = line_buf.len() as u64;
        total_bytes_read = total_bytes_read
            .checked_add(chunk_len)
            .ok_or_else(|| NsepError::MeteringError("ledger total size overflow".to_string()))?;

        if !line_buf.ends_with(b"\n") {
            trailing_incomplete = Some(line_buf.clone());
            break;
        }

        let line_bytes = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
        let line_str = std::str::from_utf8(line_bytes).map_err(|e| {
            NsepError::MeteringError(format!("non-UTF-8 bytes in ledger line {line_idx}: {e}"))
        })?;
        if line_str.is_empty()
            || line_str.contains('\r')
            || line_str.trim() != line_str
            || !line_str.starts_with('{')
            || !line_str.ends_with('}')
        {
            return Err(NsepError::MeteringError(format!(
                "malformed or non-canonical formatting in ledger line {line_idx}"
            )));
        }
        let wire: WireUsageEvent = serde_json::from_str(line_str).map_err(|e| {
            NsepError::MeteringError(format!("malformed ledger line {line_idx}: {e}"))
        })?;
        let hash_version = wire.resolved_hash_version()?;
        if seen_v2 && hash_version.is_legacy() {
            return Err(NsepError::MeteringError(format!(
                "legacy or unversioned usage event at line {line_idx} not permitted after hash_version 2"
            )));
        }
        if hash_version == EventHashVersion::CanonicalCborV2 {
            seen_v2 = true;
        }
        let event = wire.into_usage_event();
        event.validate_for_version(hash_version)?;

        if let Some((exp_vendor, exp_app)) = expected_scope {
            if &event.vendor_id != exp_vendor || &event.application_id != exp_app {
                return Err(NsepError::MeteringError(format!(
                    "mismatched ledger identity at seq {}: expected {exp_vendor}/{exp_app}, found {}/{}",
                    event.seq, event.vendor_id, event.application_id
                )));
            }
        }
        if let Some((ref v, ref a)) = first_identity {
            if &event.vendor_id != v || &event.application_id != a {
                return Err(NsepError::MeteringError(format!(
                    "mixed vendor/application identities in ledger at seq {}: expected {v}/{a}, found {}/{}",
                    event.seq, event.vendor_id, event.application_id
                )));
            }
        } else {
            first_identity = Some((event.vendor_id.clone(), event.application_id.clone()));
        }

        if event.seq != expected_seq {
            return Err(NsepError::AntiRollbackViolation(format!(
                "ledger sequence break at line {line_idx}: expected seq {expected_seq}, found {}",
                event.seq
            )));
        }
        if event.prev_event_hash != expected_prev {
            return Err(NsepError::MeteringError(format!(
                "ledger prev_event_hash mismatch at seq {}",
                event.seq
            )));
        }

        on_event(&event)?;

        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| NsepError::MeteringError("ledger sequence overflow".to_string()))?;
        expected_prev = event.event_hash.clone();
        complete_prefix_len = complete_prefix_len
            .checked_add(chunk_len)
            .ok_or_else(|| NsepError::MeteringError("ledger offset overflow".to_string()))?;
        event_count = event_count
            .checked_add(1)
            .ok_or_else(|| NsepError::MeteringError("ledger event count overflow".to_string()))?;
        second_to_last_event_hash = last_event.as_ref().map(|e| e.event_hash.clone());
        last_event = Some(event);
    }

    let final_len = file.metadata()?.len();
    if final_len != initial_len || final_len != total_bytes_read {
        return Err(NsepError::MeteringError(format!(
            "usage ledger `{}` changed size concurrently while streaming verification",
            path.display()
        )));
    }

    Ok(LedgerChainSummary {
        event_count,
        first_identity,
        second_to_last_event_hash,
        last_event,
        complete_prefix_len,
        trailing_incomplete,
        stream_buffer_capacity: buf_cap,
    })
}

struct ExportGroupSelection {
    seq_start: u64,
    seq_end: u64,
    capsule_digest: String,
    unit_kind: String,
    total_units: u64,
    tail_hash: String,
}

fn find_next_export_group_stream(
    ledger_path: &Path,
    vendor_id: &str,
    application_id: &str,
    last_exported_seq: u64,
    limits: &ResourceLimits,
) -> Result<Option<ExportGroupSelection>> {
    let expected_pair = (vendor_id.to_string(), application_id.to_string());
    let mut selection: Option<ExportGroupSelection> = None;
    let mut group_closed = false;

    let summary = stream_ledger_file_summary(ledger_path, Some(&expected_pair), limits, |ev| {
        if ev.seq <= last_exported_seq || group_closed {
            return Ok(());
        }
        if ev.vendor_id != vendor_id || ev.application_id != application_id {
            return Err(NsepError::MeteringError(format!(
                "ledger event seq {} belongs to {}/{} instead of {vendor_id}/{application_id}",
                ev.seq, ev.vendor_id, ev.application_id
            )));
        }
        match &mut selection {
            None => {
                selection = Some(ExportGroupSelection {
                    seq_start: ev.seq,
                    seq_end: ev.seq,
                    capsule_digest: ev.capsule_digest.clone(),
                    unit_kind: ev.unit_kind.clone(),
                    total_units: ev.units,
                    tail_hash: ev.event_hash.clone(),
                });
            }
            Some(sel) => {
                if ev.capsule_digest != sel.capsule_digest || ev.unit_kind != sel.unit_kind {
                    group_closed = true;
                } else {
                    sel.total_units = sel.total_units.checked_add(ev.units).ok_or_else(|| {
                        NsepError::MeteringError("usage unit sum overflow".to_string())
                    })?;
                    sel.seq_end = ev.seq;
                    sel.tail_hash = ev.event_hash.clone();
                }
            }
        }
        Ok(())
    })?;

    if summary.trailing_incomplete.is_some() {
        return Err(NsepError::MeteringError(
            "ledger has incomplete trailing bytes during export group selection".to_string(),
        ));
    }
    Ok(selection)
}

fn validate_pending_record(
    pending: PendingUsageRecordWire,
    expected_scope_id: &str,
    vendor_id: &str,
    application_id: &str,
) -> Result<PendingUsageRecord> {
    if pending.format_version != PENDING_RECORD_FORMAT_VERSION {
        return Err(NsepError::MeteringError(format!(
            "unsupported pending usage record format `{}`",
            pending.format_version
        )));
    }
    if pending.scope_id != expected_scope_id {
        return Err(NsepError::MeteringError(format!(
            "pending usage record scope mismatch: expected `{expected_scope_id}`, found `{}`",
            pending.scope_id
        )));
    }
    if pending.prev_seq == 0 {
        if pending.prev_hash != "genesis" {
            return Err(NsepError::MeteringError(
                "pending usage record at prev_seq 0 must have prev_hash = `genesis`".to_string(),
            ));
        }
    } else {
        validate_sha256_prefixed("pending prev_hash", &pending.prev_hash)?;
    }
    let version = pending.event.resolved_hash_version()?;
    let event = pending.event.into_usage_event();
    if event.vendor_id != vendor_id || event.application_id != application_id {
        return Err(NsepError::MeteringError(format!(
            "pending usage record identity mismatch: expected {vendor_id}/{application_id}, found {}/{}",
            event.vendor_id, event.application_id
        )));
    }
    event.validate_for_version(version)?;
    let expected_event_seq = pending
        .prev_seq
        .checked_add(1)
        .ok_or_else(|| NsepError::MeteringError("pending usage sequence overflow".to_string()))?;
    if event.seq != expected_event_seq || event.prev_event_hash != pending.prev_hash {
        return Err(NsepError::MeteringError(
            "pending usage record failed event integrity validation".to_string(),
        ));
    }
    if pending.next_state.last_sequence != event.seq
        || pending.next_state.tail_hash != event.event_hash
        || pending.next_state.last_exported_sequence > pending.prev_seq
    {
        return Err(NsepError::AntiRollbackViolation(
            "pending usage record next_state failed sequence validation".to_string(),
        ));
    }
    Ok(PendingUsageRecord {
        format_version: pending.format_version,
        scope_id: pending.scope_id,
        prev_seq: pending.prev_seq,
        prev_hash: pending.prev_hash,
        event,
        next_state: pending.next_state,
    })
}

fn validate_pending_export_against_ledger_stream(
    ledger_path: &Path,
    tx: &PendingExportTx,
    expected_scope_id: &str,
    vendor_id: &str,
    application_id: &str,
    ledger_event_count: u64,
    limits: &ResourceLimits,
) -> Result<()> {
    if tx.format_version != PENDING_EXPORT_FORMAT_VERSION {
        return Err(NsepError::MeteringError(format!(
            "unsupported pending export format `{}`",
            tx.format_version
        )));
    }
    if tx.scope_id != expected_scope_id
        || tx.vendor_id != vendor_id
        || tx.application_id != application_id
    {
        return Err(NsepError::MeteringError(format!(
            "pending export identity/scope mismatch for `{expected_scope_id}`"
        )));
    }
    validate_non_empty_identifier("enclave_id", &tx.enclave_id)?;
    validate_non_empty_identifier("receipt_id", &tx.receipt_id)?;
    validate_metering_unit_kind(&tx.unit_kind)?;
    validate_sha256_prefixed("pending export capsule_digest", &tx.capsule_digest)?;
    validate_sha256_prefixed("pending export ledger_tail_hash", &tx.ledger_tail_hash)?;
    if tx.seq_start == 0
        || tx.seq_end < tx.seq_start
        || tx.seq_start != tx.expected_prev_exported_seq + 1
    {
        return Err(NsepError::AntiRollbackViolation(format!(
            "invalid pending export sequence range {}..={} (expected_prev_exported_seq={})",
            tx.seq_start, tx.seq_end, tx.expected_prev_exported_seq
        )));
    }
    validate_sha256_prefixed("outbox_receipt_sha256", &tx.outbox_receipt_sha256)?;
    if ledger_event_count < tx.seq_end {
        return Err(NsepError::AntiRollbackViolation(format!(
            "pending export references seq {} beyond committed ledger len {ledger_event_count}",
            tx.seq_end
        )));
    }

    let expected_pair = (vendor_id.to_string(), application_id.to_string());
    let mut sum = 0u64;
    let mut seen_count = 0u64;
    let mut slice_tail_hash = String::new();
    stream_ledger_file_summary(ledger_path, Some(&expected_pair), limits, |ev| {
        if ev.seq < tx.seq_start || ev.seq > tx.seq_end {
            return Ok(());
        }
        if ev.vendor_id != tx.vendor_id
            || ev.application_id != tx.application_id
            || ev.capsule_digest != tx.capsule_digest
            || ev.unit_kind != tx.unit_kind
        {
            return Err(NsepError::MeteringError(format!(
                "pending export `{}` event slice mismatch at seq {}",
                tx.receipt_id, ev.seq
            )));
        }
        sum = sum
            .checked_add(ev.units)
            .ok_or_else(|| NsepError::MeteringError("usage unit sum overflow".to_string()))?;
        seen_count = seen_count
            .checked_add(1)
            .ok_or_else(|| NsepError::MeteringError("slice count overflow".to_string()))?;
        if ev.seq == tx.seq_end {
            slice_tail_hash = ev.event_hash.clone();
        }
        Ok(())
    })?;

    let expected_slice_len = tx.seq_end - tx.seq_start + 1;
    if seen_count != expected_slice_len
        || sum != tx.total_units
        || slice_tail_hash != tx.ledger_tail_hash
    {
        return Err(NsepError::MeteringError(format!(
            "pending export `{}` totals or tail hash disagree with committed ledger",
            tx.receipt_id
        )));
    }
    Ok(())
}

fn decode_receipt_envelope_structure(bytes: &[u8]) -> Result<(Envelope, UsageReceipt)> {
    let envelope = Envelope::from_json(bytes).map_err(|e| NsepError::Dsse(e.to_string()))?;
    if envelope.payload_type != USAGE_RECEIPT_PAYLOAD_TYPE {
        return Err(NsepError::UnexpectedPayloadType {
            expected: USAGE_RECEIPT_PAYLOAD_TYPE,
            found: envelope.payload_type.clone(),
        });
    }
    if envelope.signatures.is_empty() {
        return Err(NsepError::Dsse(
            "outbox DSSE envelope contains no signatures".to_string(),
        ));
    }
    let payload_bytes = STANDARD
        .decode(&envelope.payload)
        .or_else(|_| URL_SAFE.decode(&envelope.payload))
        .map_err(|e| NsepError::Dsse(format!("invalid DSSE base64 payload: {e}")))?;
    let receipt: UsageReceipt = from_canonical_cbor(&payload_bytes)?;
    receipt.validate()?;
    Ok((envelope, receipt))
}

fn verify_outbox_envelope_for_tx(bytes: &[u8], tx: &PendingExportTx) -> Result<UsageReceipt> {
    let actual_sha = sha256_prefixed(bytes);
    if actual_sha != tx.outbox_receipt_sha256 {
        return Err(NsepError::IntegrityFailure(format!(
            "outbox receipt digest mismatch for `{}`: expected {}, actual {}",
            tx.receipt_id, tx.outbox_receipt_sha256, actual_sha
        )));
    }
    let (_envelope, receipt) = decode_receipt_envelope_structure(bytes)?;
    if receipt.receipt_id != tx.receipt_id
        || receipt.vendor_id != tx.vendor_id
        || receipt.application_id != tx.application_id
        || receipt.enclave_id != tx.enclave_id
        || receipt.capsule_digest != tx.capsule_digest
        || receipt.seq_start != tx.seq_start
        || receipt.seq_end != tx.seq_end
        || receipt.total_units != tx.total_units
        || receipt.unit_kind != tx.unit_kind
        || receipt.ledger_tail_hash != tx.ledger_tail_hash
        || !receipt.simulated_metering
    {
        return Err(NsepError::MeteringError(format!(
            "outbox receipt payload fields disagree with pending export `{}`",
            tx.receipt_id
        )));
    }
    Ok(receipt)
}

fn verify_existing_outbox_receipt(
    bytes: &[u8],
    expected: &UsageReceipt,
    signer: &dyn KeyCustodyProvider,
) -> Result<()> {
    let envelope = Envelope::from_json(bytes).map_err(|e| NsepError::Dsse(e.to_string()))?;
    if envelope.payload_type != USAGE_RECEIPT_PAYLOAD_TYPE {
        return Err(NsepError::UnexpectedPayloadType {
            expected: USAGE_RECEIPT_PAYLOAD_TYPE,
            found: envelope.payload_type.clone(),
        });
    }
    let verifier = Ed25519Verifier::from_bytes(&signer.public_key_bytes())
        .map_err(|e| NsepError::KeyError(format!("invalid signer public key: {e}")))?;
    let verified = dsse::verify(&envelope, &[&verifier as &dyn Verifier], 1)
        .map_err(|e| NsepError::Dsse(e.to_string()))?;
    if verified.payload_type != USAGE_RECEIPT_PAYLOAD_TYPE {
        return Err(NsepError::UnexpectedPayloadType {
            expected: USAGE_RECEIPT_PAYLOAD_TYPE,
            found: verified.payload_type,
        });
    }
    let receipt: UsageReceipt = from_canonical_cbor(&verified.payload)?;
    receipt.validate()?;
    if receipt != *expected {
        return Err(NsepError::MeteringError(format!(
            "existing outbox receipt `{}` disagrees with computed receipt `{}`",
            receipt.receipt_id, expected.receipt_id
        )));
    }
    Ok(())
}

fn deliver_receipt_idempotently(
    output_path: &Path,
    envelope_bytes: &[u8],
    expected_sha256: &str,
    max_receipt_bytes: usize,
) -> Result<()> {
    match fs::symlink_metadata(output_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_public_export_nofollow(output_path, envelope_bytes, false)
        }
        Err(e) => Err(NsepError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing export to symlink or non-regular path `{}`",
                    output_path.display()
                )));
            }
            let existing = read_bounded_regular_file_nofollow(
                output_path,
                max_receipt_bytes,
                BoundedReadKind::UsageReceipt,
            )
            .map_err(|_| {
                NsepError::MeteringError(format!(
                    "refusing to overwrite oversized or unreadable file at output receipt path `{}`",
                    output_path.display()
                ))
            })?;
            let existing_sha = sha256_prefixed(&existing);
            if existing_sha == expected_sha256 {
                Ok(())
            } else {
                Err(NsepError::MeteringError(format!(
                    "refusing to overwrite unrelated file at output receipt path `{}`",
                    output_path.display()
                )))
            }
        }
    }
}

#[cfg(test)]
mod audit_005_tx_tests {
    use std::cell::Cell;

    use super::*;
    use crate::cbor::sha256_prefixed;
    use crate::providers::{FileAntiRollbackStore, LocalSoftwareKeyProvider, StateFaultPoint};
    use crate::trust::{TrustDomain, TrustStore};
    use tempfile::TempDir;

    struct TxHarness {
        _tmp: TempDir,
        enclave_dir: PathBuf,
        root: PathBuf,
        anti_rb: FileAntiRollbackStore,
        metering_key: LocalSoftwareKeyProvider,
        trust_store: TrustStore,
        vendor_id: &'static str,
        app_id: &'static str,
        digest_v1: String,
        digest_v2: String,
    }

    impl TxHarness {
        fn new() -> Self {
            let tmp = TempDir::new().unwrap();
            let root = tmp.path().to_path_buf();
            let enclave_dir = root.join("enclave");
            let anti_rb = FileAntiRollbackStore::new(enclave_dir.join("anti_rollback")).unwrap();
            let metering_key = LocalSoftwareKeyProvider::generate(
                "ent-meter-1",
                TrustDomain::Enterprise,
                KeyRole::EnterpriseMetering,
                "enclave-alpha",
            )
            .unwrap();
            let mut trust_store = TrustStore::new();
            trust_store.add_key(metering_key.trusted_record()).unwrap();
            Self {
                _tmp: tmp,
                enclave_dir,
                root,
                anti_rb,
                metering_key,
                trust_store,
                vendor_id: "vendor-tx",
                app_id: "app-tx",
                digest_v1: format!("sha256:{}", "1".repeat(64)),
                digest_v2: format!("sha256:{}", "2".repeat(64)),
            }
        }

        fn ledger(&self) -> UsageLedger {
            UsageLedger::open_scoped(&self.enclave_dir, self.vendor_id, self.app_id).unwrap()
        }

        fn scope_id(&self) -> String {
            metering_scope_id(self.vendor_id, self.app_id).unwrap()
        }
    }

    struct FaultyAntiRollbackStore<'a> {
        inner: &'a FileAntiRollbackStore,
        fault: StateFaultPoint,
        armed: Cell<bool>,
    }

    impl<'a> FaultyAntiRollbackStore<'a> {
        fn new(inner: &'a FileAntiRollbackStore, fault: StateFaultPoint) -> Self {
            Self {
                inner,
                fault,
                armed: Cell::new(true),
            }
        }
    }

    impl AntiRollbackStore for FaultyAntiRollbackStore<'_> {
        fn load_state(&self, scope_id: &str) -> Result<Option<AntiRollbackState>> {
            self.inner.load_state(scope_id)
        }

        fn advance_state(
            &self,
            scope_id: &str,
            expected_prev_seq: u64,
            next_state: AntiRollbackState,
        ) -> Result<()> {
            let inject = if self.armed.replace(false) {
                Some(self.fault)
            } else {
                None
            };
            self.inner
                .advance_state_internal(scope_id, expected_prev_seq, next_state, inject)
        }

        fn is_simulated(&self) -> bool {
            self.inner.is_simulated()
        }
    }

    #[test]
    fn fault_1_before_pending_record_write_leaves_clean_state() {
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();

        let ev1 = ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();
        assert_eq!(ev1.seq, 1);

        let err = ledger
            .record_event_internal(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                5,
                Some(RecordFaultPoint::BeforePendingRecordWrite),
            )
            .expect_err("fault 1 must fail");
        assert!(matches!(err, NsepError::Io(_)));
        assert!(!ledger.pending_record_path(&scope).unwrap().exists());

        let rep =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert_eq!(rep.committed_sequence, 1);
        assert!(!rep.finalized_pending_record);

        let ev2 = ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                5,
            )
            .unwrap();
        assert_eq!(ev2.seq, 2);
        assert_eq!(ledger.read_and_verify().unwrap().len(), 2);
    }

    #[test]
    fn fault_2_after_pending_record_before_append_cleans_intent_and_retries() {
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();

        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();

        let err = ledger
            .record_event_internal(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                5,
                Some(RecordFaultPoint::AfterPendingRecordBeforeAppend),
            )
            .expect_err("fault 2 must fail");
        assert!(matches!(err, NsepError::Io(_)));
        assert!(ledger.pending_record_path(&scope).unwrap().exists());

        let rep =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(rep.finalized_pending_record);
        assert!(!rep.rolled_forward_usage_state);
        assert_eq!(rep.committed_sequence, 1);
        assert!(!ledger.pending_record_path(&scope).unwrap().exists());

        let ev2 = ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                5,
            )
            .unwrap();
        assert_eq!(ev2.seq, 2);
        assert_eq!(ledger.read_and_verify().unwrap().len(), 2);
    }

    #[test]
    fn fault_3_partial_ledger_append_no_newline_recovers_and_auto_retries() {
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();

        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();

        let err = ledger
            .record_event_internal(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                6,
                Some(RecordFaultPoint::PartialLedgerAppendNoNewline),
            )
            .expect_err("fault 3 must fail");
        assert!(matches!(err, NsepError::Io(_)));

        // Direct read_and_verify rejects incomplete trailing line.
        assert!(matches!(
            ledger.read_and_verify().unwrap_err(),
            NsepError::MeteringError(_)
        ));

        // Explicit recovery truncates uncommitted partial tail matching pending_record.
        let rep =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(rep.truncated_partial_write);
        assert!(rep.finalized_pending_record);
        assert_eq!(rep.committed_sequence, 1);
        assert!(!ledger.pending_record_path(&scope).unwrap().exists());
        assert_eq!(ledger.read_and_verify().unwrap().len(), 1);

        // Idempotent second call is a clean no-op.
        let rep2 =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(!rep2.truncated_partial_write);
        assert!(!rep2.finalized_pending_record);

        // Also test direct retry of record_event without manual recovery in between.
        let _ = ledger
            .record_event_internal(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                6,
                Some(RecordFaultPoint::PartialLedgerAppendNoNewline),
            )
            .unwrap_err();
        let ev2 = ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                7,
            )
            .unwrap();
        assert_eq!(ev2.seq, 2);
        assert_eq!(ev2.units, 7);
        assert_eq!(ledger.read_and_verify().unwrap().len(), 2);
    }

    #[test]
    fn fault_4_after_ledger_append_before_advance_state_rolls_forward() {
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();

        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();

        let err = ledger
            .record_event_internal(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                5,
                Some(RecordFaultPoint::AfterLedgerAppendBeforeAdvanceState),
            )
            .expect_err("fault 4 must fail");
        assert!(matches!(err, NsepError::Io(_)));

        // Ledger has committed seq 2, anti-rollback still stuck at seq 1.
        assert_eq!(ledger.read_and_verify().unwrap().len(), 2);
        assert_eq!(
            h.anti_rb.load_state(&scope).unwrap().unwrap().last_sequence,
            1
        );

        let rep =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(rep.rolled_forward_usage_state);
        assert!(rep.finalized_pending_record);
        assert_eq!(rep.committed_sequence, 2);
        assert_eq!(
            h.anti_rb.load_state(&scope).unwrap().unwrap().last_sequence,
            2
        );
        assert!(!ledger.pending_record_path(&scope).unwrap().exists());

        // Subsequent event must get seq 3 without duplicating seq 2.
        let ev3 = ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                9,
            )
            .unwrap();
        assert_eq!(ev3.seq, 3);
        let events = ledger.read_and_verify().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[1].units, 5);
        assert_eq!(events[2].units, 9);
    }

    #[test]
    fn fault_5_anti_rollback_partial_temp_and_pre_dir_sync_recover_cleanly() {
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();

        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();

        // 5a: Partial write inside FileAntiRollbackStore temp file before sync/rename leaves
        // leftover `.state-tmp-*` while keeping old `.state.json` intact at seq 1.
        let faulty_partial = FaultyAntiRollbackStore::new(
            &h.anti_rb,
            StateFaultPoint::AfterPartialTempWriteBeforeSyncAndPersist,
        );
        let err = ledger
            .record_event(
                &faulty_partial,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                4,
            )
            .expect_err("fault 5a must fail");
        assert!(matches!(err, NsepError::Io(_)));

        let tmp_count = fs::read_dir(h.enclave_dir.join("anti_rollback"))
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".state-tmp-"))
            .count();
        assert!(tmp_count >= 1, "expected orphaned .state-tmp-* file");
        assert_eq!(
            h.anti_rb.load_state(&scope).unwrap().unwrap().last_sequence,
            1
        );

        // Recovery ignores leftover `.state-tmp-*` and rolls forward cleanly to seq 2.
        let rep =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(rep.rolled_forward_usage_state);
        assert!(rep.finalized_pending_record);
        assert_eq!(rep.committed_sequence, 2);
        assert_eq!(
            h.anti_rb.load_state(&scope).unwrap().unwrap().last_sequence,
            2
        );

        // 5b: Failure after atomic rename inside FileAntiRollbackStore before directory fsync.
        let faulty_dir_sync =
            FaultyAntiRollbackStore::new(&h.anti_rb, StateFaultPoint::AfterPersistBeforeDirSync);
        let err2 = ledger
            .record_event(
                &faulty_dir_sync,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                3,
            )
            .expect_err("fault 5b must fail");
        assert!(matches!(err2, NsepError::Io(_)));
        assert_eq!(
            h.anti_rb.load_state(&scope).unwrap().unwrap().last_sequence,
            3
        );

        let rep2 =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(!rep2.rolled_forward_usage_state);
        assert!(rep2.finalized_pending_record);
        assert_eq!(rep2.committed_sequence, 3);
    }

    #[test]
    fn fault_6_after_advance_state_before_delete_pending_record() {
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();

        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();

        let err = ledger
            .record_event_internal(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                8,
                Some(RecordFaultPoint::AfterAdvanceStateBeforeDeletePendingRecord),
            )
            .expect_err("fault 6 must fail");
        assert!(matches!(err, NsepError::Io(_)));
        assert!(ledger.pending_record_path(&scope).unwrap().exists());
        assert_eq!(
            h.anti_rb.load_state(&scope).unwrap().unwrap().last_sequence,
            2
        );

        let rep =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(rep.finalized_pending_record);
        assert!(!rep.rolled_forward_usage_state);
        assert_eq!(rep.committed_sequence, 2);
        assert!(!ledger.pending_record_path(&scope).unwrap().exists());

        let rep_again =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(!rep_again.finalized_pending_record);
        assert_eq!(rep_again.committed_sequence, 2);
    }

    #[test]
    fn fault_7_after_outbox_persist_before_pending_tx_write_reuses_outbox() {
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();

        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();
        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                15,
            )
            .unwrap();

        let out_path = h.root.join("rcpt-f7.dsse.json");
        let err = export_signed_receipt_internal(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out_path,
            &ResourceLimits::default(),
            Some(ExportFaultPoint::OutboxPersistedBeforePendingTxWrite),
        )
        .expect_err("fault 7 must fail");
        assert!(matches!(err, NsepError::Io(_)));

        let outbox_path = ledger.outbox_receipt_path(&scope, 1, 2).unwrap();
        assert!(outbox_path.exists());
        assert!(!ledger.pending_export_path(&scope).unwrap().exists());
        assert!(!out_path.exists());
        let expected_outbox_bytes = fs::read(&outbox_path).unwrap();

        let rcpt = export_signed_receipt(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out_path,
        )
        .unwrap();
        assert_eq!(rcpt.seq_start, 1);
        assert_eq!(rcpt.seq_end, 2);
        assert_eq!(rcpt.total_units, 25);
        assert_eq!(fs::read(&out_path).unwrap(), expected_outbox_bytes);
        assert_eq!(
            h.anti_rb
                .load_state(&scope)
                .unwrap()
                .unwrap()
                .last_exported_sequence,
            2
        );
        verify_signed_receipt(&out_path, &h.trust_store, &ReceiptVerifyOptions::default()).unwrap();
    }

    #[test]
    fn fault_8_after_pending_tx_persisted_before_delivery_resumes_idempotently() {
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();

        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();
        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                20,
            )
            .unwrap();

        let out1 = h.root.join("rcpt-f8.dsse.json");
        let err = export_signed_receipt_internal(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out1,
            &ResourceLimits::default(),
            Some(ExportFaultPoint::PendingTxPersistedBeforeOutputDeliver),
        )
        .expect_err("fault 8 must fail");
        assert!(matches!(err, NsepError::Io(_)));
        assert!(!out1.exists());
        assert!(ledger.pending_export_path(&scope).unwrap().exists());

        let rep =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(rep.pending_export_awaiting_retry);
        assert_eq!(rep.exported_sequence, 0);

        // Even if a new usage event arrives while pending export 1..=2 awaits retry,
        // retrying export delivers the exact staged 1..=2 outbox receipt first!
        let ev3 = ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                7,
            )
            .unwrap();
        assert_eq!(ev3.seq, 3);

        // Retrying with mismatched enclave_id fails closed without clearing pending_export.
        let wrong_enclave = export_signed_receipt(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "wrong-enclave",
            h.vendor_id,
            h.app_id,
            &out1,
        )
        .expect_err("wrong enclave_id on retry must fail");
        assert!(matches!(wrong_enclave, NsepError::MeteringError(_)));

        // Valid retry completes 1..=2 export.
        let outbox_bytes = fs::read(ledger.outbox_receipt_path(&scope, 1, 2).unwrap()).unwrap();
        let r1 = export_signed_receipt(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out1,
        )
        .unwrap();
        assert_eq!(r1.seq_start, 1);
        assert_eq!(r1.seq_end, 2);
        assert_eq!(r1.total_units, 30);
        assert_eq!(fs::read(&out1).unwrap(), outbox_bytes);
        assert!(!ledger.pending_export_path(&scope).unwrap().exists());

        // Subsequent export covers only seq 3.
        let out2 = h.root.join("rcpt-f8-seq3.dsse.json");
        let r2 = export_signed_receipt(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out2,
        )
        .unwrap();
        assert_eq!(r2.seq_start, 3);
        assert_eq!(r2.seq_end, 3);
        assert_eq!(r2.total_units, 7);
    }

    #[test]
    fn fault_9_after_output_deliver_before_advance_state_is_idempotent_and_safe() {
        // 9a: Retry to same output_path succeeds idempotently.
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();
        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                12,
            )
            .unwrap();

        let out1 = h.root.join("rcpt-f9.dsse.json");
        let err = export_signed_receipt_internal(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out1,
            &ResourceLimits::default(),
            Some(ExportFaultPoint::OutputDeliveredBeforeAdvanceState),
        )
        .expect_err("fault 9 must fail");
        assert!(matches!(err, NsepError::Io(_)));
        assert!(out1.exists());
        assert_eq!(
            h.anti_rb
                .load_state(&scope)
                .unwrap()
                .unwrap()
                .last_exported_sequence,
            0
        );

        let before_retry_sha = sha256_prefixed(&fs::read(&out1).unwrap());
        let rcpt = export_signed_receipt(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out1,
        )
        .unwrap();
        assert_eq!(rcpt.seq_end, 1);
        assert_eq!(sha256_prefixed(&fs::read(&out1).unwrap()), before_retry_sha);
        assert_eq!(
            h.anti_rb
                .load_state(&scope)
                .unwrap()
                .unwrap()
                .last_exported_sequence,
            1
        );

        // 9b: Refusing unrelated pre-existing file at alternate retry path, then succeeding to fresh path.
        let h2 = TxHarness::new();
        let ledger2 = h2.ledger();
        ledger2
            .record_event(
                &h2.anti_rb,
                &h2.digest_v1,
                h2.app_id,
                h2.vendor_id,
                "synthetic_demo_runs",
                11,
            )
            .unwrap();
        let out_first = h2.root.join("first.dsse.json");
        export_signed_receipt_internal(
            &ledger2,
            &h2.anti_rb,
            &h2.metering_key,
            "enclave-alpha",
            h2.vendor_id,
            h2.app_id,
            &out_first,
            &ResourceLimits::default(),
            Some(ExportFaultPoint::OutputDeliveredBeforeAdvanceState),
        )
        .unwrap_err();

        let conflicting = h2.root.join("conflict.dsse.json");
        fs::write(&conflicting, b"unrelated existing data").unwrap();
        let conflict_err = export_signed_receipt(
            &ledger2,
            &h2.anti_rb,
            &h2.metering_key,
            "enclave-alpha",
            h2.vendor_id,
            h2.app_id,
            &conflicting,
        )
        .expect_err("must not overwrite unrelated existing file on retry");
        assert!(matches!(conflict_err, NsepError::MeteringError(_)));
        assert_eq!(fs::read(&conflicting).unwrap(), b"unrelated existing data");

        let out_second = h2.root.join("second.dsse.json");
        let r2 = export_signed_receipt(
            &ledger2,
            &h2.anti_rb,
            &h2.metering_key,
            "enclave-alpha",
            h2.vendor_id,
            h2.app_id,
            &out_second,
        )
        .unwrap();
        assert_eq!(r2.total_units, 11);
        assert_eq!(
            fs::read(&out_first).unwrap(),
            fs::read(&out_second).unwrap()
        );
    }

    #[test]
    fn fault_10_after_advance_state_before_export_cleanup_finalizes_cleanly() {
        // 10a: Crash right after advance_state before updating stage to CheckpointAdvanced.
        let h = TxHarness::new();
        let ledger = h.ledger();
        let scope = h.scope_id();
        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v1,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                10,
            )
            .unwrap();

        let out1 = h.root.join("rcpt-f10a.dsse.json");
        export_signed_receipt_internal(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out1,
            &ResourceLimits::default(),
            Some(ExportFaultPoint::CheckpointUpdatedBeforeStageWrite),
        )
        .unwrap_err();

        assert!(ledger.pending_export_path(&scope).unwrap().exists());
        let rep =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(rep.finalized_pending_export);
        assert!(!rep.pending_export_awaiting_retry);
        assert_eq!(rep.exported_sequence, 1);
        assert!(!ledger.pending_export_path(&scope).unwrap().exists());

        // No duplicate export permitted once seq 1 was exported.
        let dup = export_signed_receipt(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &h.root.join("dup.dsse.json"),
        )
        .expect_err("duplicate export must fail after finalization");
        assert!(matches!(dup, NsepError::AntiRollbackViolation(_)));

        // 10b: Crash after updating stage to CheckpointAdvanced before deleting journal.
        ledger
            .record_event(
                &h.anti_rb,
                &h.digest_v2,
                h.app_id,
                h.vendor_id,
                "synthetic_demo_runs",
                25,
            )
            .unwrap();
        let out2 = h.root.join("rcpt-f10b.dsse.json");
        export_signed_receipt_internal(
            &ledger,
            &h.anti_rb,
            &h.metering_key,
            "enclave-alpha",
            h.vendor_id,
            h.app_id,
            &out2,
            &ResourceLimits::default(),
            Some(ExportFaultPoint::StageUpdatedBeforeDeletePendingTx),
        )
        .unwrap_err();
        assert!(ledger.pending_export_path(&scope).unwrap().exists());

        let rep2 =
            recover_scoped_metering(&h.enclave_dir, &h.anti_rb, h.vendor_id, h.app_id).unwrap();
        assert!(rep2.finalized_pending_export);
        assert_eq!(rep2.exported_sequence, 2);
        assert!(!ledger.pending_export_path(&scope).unwrap().exists());
    }
}

#[cfg(test)]
mod audit_009_tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::providers::{FileAntiRollbackStore, LocalSoftwareKeyProvider};

    #[test]
    fn legacy_delimiter_collision_distinguished_by_canonical_cbor_and_rejected_by_validation() {
        let ev_left = UsageEvent {
            seq: 1,
            capsule_digest: "d|app=a".to_string(),
            application_id: "b".to_string(),
            vendor_id: "vendor-x".to_string(),
            unit_kind: "synthetic_demo_runs".to_string(),
            units: 10,
            prev_event_hash: "genesis".to_string(),
            event_hash: String::new(),
            simulated_metering: true,
        };
        let ev_right = UsageEvent {
            seq: 1,
            capsule_digest: "d".to_string(),
            application_id: "a|app=b".to_string(),
            vendor_id: "vendor-x".to_string(),
            unit_kind: "synthetic_demo_runs".to_string(),
            units: 10,
            prev_event_hash: "genesis".to_string(),
            event_hash: String::new(),
            simulated_metering: true,
        };

        // Old delimiter formatting collides identically across both structures.
        assert_eq!(
            ev_left.raw_legacy_v1_hash(),
            ev_right.raw_legacy_v1_hash(),
            "old delimiter format produces colliding hashes"
        );

        // New length-prefixed canonical CBOR separates them unconditionally.
        assert_ne!(
            ev_left.encode_raw_preimage_v2_bytes().unwrap(),
            ev_right.encode_raw_preimage_v2_bytes().unwrap()
        );
        assert_ne!(ev_left.compute_hash(), ev_right.compute_hash());

        // Strict validation rejects both ambiguous delimiter inputs under both V1 and V2.
        assert!(ev_left.validate_content().is_err());
        assert!(ev_left.try_compute_hash().is_err());
        assert!(ev_left.try_compute_legacy_v1_hash().is_err());
        assert!(ev_right.validate_content().is_err());
        assert!(ev_right.try_compute_hash().is_err());
        assert!(ev_right.try_compute_legacy_v1_hash().is_err());
    }

    #[test]
    fn canonical_cbor_preimage_v2_contains_domain_version_types_and_excludes_event_hash() {
        let valid_digest = format!("sha256:{}", "a".repeat(64));
        let mut ev1 = UsageEvent {
            seq: 1,
            capsule_digest: valid_digest.clone(),
            application_id: "app-cbor".to_string(),
            vendor_id: "vendor-cbor".to_string(),
            unit_kind: "runs".to_string(),
            units: 7,
            prev_event_hash: "genesis".to_string(),
            event_hash: format!("sha256:{}", "0".repeat(64)),
            simulated_metering: true,
        };
        let bytes_before = ev1.canonical_preimage_bytes_v2().unwrap();
        let hash_before = ev1.try_compute_hash().unwrap();

        // Changing event_hash itself never alters the preimage bytes or hash output.
        ev1.event_hash = format!("sha256:{}", "f".repeat(64));
        let bytes_after = ev1.canonical_preimage_bytes_v2().unwrap();
        assert_eq!(bytes_before, bytes_after);
        assert_eq!(ev1.try_compute_hash().unwrap(), hash_before);

        // Verify CBOR map includes explicit domain/version, null prev_event_hash for genesis, and no event_hash.
        let decoded: BTreeMap<String, serde_json::Value> =
            from_canonical_cbor(&bytes_before).expect("decode canonical CBOR map");
        assert_eq!(
            decoded["domain"],
            serde_json::json!(USAGE_EVENT_HASH_DOMAIN)
        );
        assert_eq!(decoded["encoding_version"], serde_json::json!(2));
        assert_eq!(
            decoded["protocol_version"],
            serde_json::json!(NSEP_PROTOCOL_VERSION)
        );
        assert_eq!(decoded["prev_event_kind"], serde_json::json!(0));
        assert_eq!(decoded["prev_event_hash"], serde_json::Value::Null);
        assert_eq!(decoded["simulated_metering"], serde_json::json!(true));
        assert!(!decoded.contains_key("event_hash"));

        // Linked event encodes prev_event_kind = 1 and Some("<sha256:...>").
        let ev2 = UsageEvent {
            seq: 2,
            capsule_digest: valid_digest,
            application_id: "app-cbor".to_string(),
            vendor_id: "vendor-cbor".to_string(),
            unit_kind: "runs".to_string(),
            units: 3,
            prev_event_hash: hash_before.clone(),
            event_hash: String::new(),
            simulated_metering: true,
        };
        let bytes2 = ev2.canonical_preimage_bytes_v2().unwrap();
        let decoded2: BTreeMap<String, serde_json::Value> = from_canonical_cbor(&bytes2).unwrap();
        assert_eq!(decoded2["prev_event_kind"], serde_json::json!(1));
        assert_eq!(decoded2["prev_event_hash"], serde_json::json!(hash_before));
    }

    #[test]
    fn wire_usage_event_enforces_explicit_versions_and_no_fallback_inference() {
        let valid_digest = format!("sha256:{}", "b".repeat(64));
        let mut ev = UsageEvent {
            seq: 1,
            capsule_digest: valid_digest.clone(),
            application_id: "app-wire".to_string(),
            vendor_id: "vendor-wire".to_string(),
            unit_kind: "runs".to_string(),
            units: 4,
            prev_event_hash: "genesis".to_string(),
            event_hash: String::new(),
            simulated_metering: true,
        };
        let v2_hash = ev.try_compute_hash().unwrap();
        let v1_hash = ev.try_compute_legacy_v1_hash().unwrap();
        assert_ne!(v1_hash, v2_hash);

        // V2 hash tagged hash_version=1 or omitted (unversioned legacy) MUST fail without falling back to V2.
        for (version_field, hash_val) in [
            (Some(1u8), v2_hash.as_str()),
            (None, v2_hash.as_str()),
            (Some(2u8), v1_hash.as_str()),
        ] {
            let mut obj = serde_json::json!({
                "seq": 1,
                "capsule_digest": valid_digest,
                "application_id": "app-wire",
                "vendor_id": "vendor-wire",
                "unit_kind": "runs",
                "units": 4,
                "prev_event_hash": "genesis",
                "event_hash": hash_val,
                "simulated_metering": true,
            });
            if let Some(v) = version_field {
                obj["hash_version"] = serde_json::json!(v);
            }
            let raw = serde_json::to_string(&obj).unwrap();
            let wire: WireUsageEvent = serde_json::from_str(&raw).unwrap();
            let ver = wire.resolved_hash_version().unwrap();
            ev.event_hash = hash_val.to_string();
            assert!(
                ev.validate_for_version(ver).is_err(),
                "mismatched hash_version={version_field:?} must never fall back"
            );
        }

        // Unsupported hash versions rejected on wire deserialize.
        for bad_ver in [0u64, 3, 99] {
            let bad_json = serde_json::json!({
                "seq": 1,
                "capsule_digest": valid_digest,
                "application_id": "app-wire",
                "vendor_id": "vendor-wire",
                "unit_kind": "runs",
                "units": 4,
                "prev_event_hash": "genesis",
                "event_hash": v2_hash,
                "simulated_metering": true,
                "hash_version": bad_ver,
            });
            assert!(serde_json::from_str::<UsageEvent>(&bad_json.to_string()).is_err());
        }
    }

    #[test]
    fn export_checked_arithmetic_rejects_u64_unit_sum_overflow() {
        let tmp = tempfile::tempdir().unwrap();
        let enclave = tmp.path().join("enclave-overflow");
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let key = LocalSoftwareKeyProvider::generate(
            "mtr-overflow",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "enclave-ovf",
        )
        .unwrap();
        let digest = format!("sha256:{}", "c".repeat(64));
        let ledger = UsageLedger::open_scoped(&enclave, "vendor-ovf", "app-ovf").unwrap();

        ledger
            .record_event(&anti_rb, &digest, "app-ovf", "vendor-ovf", "runs", u64::MAX)
            .unwrap();
        ledger
            .record_event(&anti_rb, &digest, "app-ovf", "vendor-ovf", "runs", 1)
            .unwrap();

        let err = export_signed_receipt(
            &ledger,
            &anti_rb,
            &key,
            "enclave-ovf",
            "vendor-ovf",
            "app-ovf",
            &tmp.path().join("overflow-rcpt.dsse.json"),
        )
        .expect_err("unit sum > u64::MAX must fail closed without wrapping");
        assert!(matches!(err, NsepError::MeteringError(_)));
        assert!(err.to_string().contains("overflow"));
    }

    #[test]
    fn standalone_readonly_and_internal_record_validation_and_large_streaming() {
        use crate::limits::STREAM_CHUNK_SIZE_BYTES;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let enclave = root.join("enclave-internal");
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let key = LocalSoftwareKeyProvider::generate(
            "mtr-int",
            TrustDomain::Enterprise,
            KeyRole::EnterpriseMetering,
            "ent-int",
        )
        .unwrap();
        let digest = sha256_prefixed(b"internal-metering-tests");

        // 1. Cross-app recording rejected on scoped ledger.
        let ledger_a = UsageLedger::open_scoped(&enclave, "vendor-int", "app-alpha").unwrap();
        let err = ledger_a
            .record_event(&anti_rb, &digest, "app-beta", "vendor-int", "runs", 5)
            .expect_err("cross-app record_event must fail");
        assert!(matches!(err, NsepError::MeteringError(_)));

        // 2. Rejected record_event inputs preserve ledger and anti-rollback state cleanly.
        let scope_id = metering_scope_id("vendor-int", "app-alpha").unwrap();
        let ev1 = ledger_a
            .record_event(&anti_rb, &digest, "app-alpha", "vendor-int", "runs", 3)
            .unwrap();
        let baseline = fs::read(ledger_a.path()).unwrap();
        let baseline_state = anti_rb.load_state(&scope_id).unwrap().unwrap();
        for (dig, app, vend, unit, qty) in [
            ("sha256:UPPER", "app-alpha", "vendor-int", "runs", 1),
            ("sha256:bad|app=x", "app-alpha", "vendor-int", "runs", 1),
            (&digest, "app-alpha", "vendor-int", "bogus_unit", 1),
            (&digest, "app-alpha", "vendor-int", "runs", 0),
            (&digest, "../evil", "vendor-int", "runs", 1),
            (&digest, "app-alpha", "vendor\n", "runs", 1),
            (&digest, "app-alpha", "vendor\u{00e9}", "runs", 1),
        ] {
            assert!(ledger_a
                .record_event(&anti_rb, dig, app, vend, unit, qty)
                .is_err());
            assert_eq!(fs::read(ledger_a.path()).unwrap(), baseline);
            assert_eq!(
                anti_rb.load_state(&scope_id).unwrap().unwrap(),
                baseline_state
            );
        }

        // 3. RR-001: standalone readonly refuses enclave paths and refuses write/export mutations.
        assert!(matches!(
            UsageLedger::open_standalone_readonly(ledger_a.path()).unwrap_err(),
            NsepError::UnsafePath(_)
        ));
        let standalone_copy = root.join("standalone-copy.jsonl");
        fs::copy(ledger_a.path(), &standalone_copy).unwrap();
        let ro = UsageLedger::open_standalone_readonly(&standalone_copy).unwrap();
        assert_eq!(ro.read_and_verify().unwrap(), vec![ev1]);
        assert!(matches!(
            ro.record_event(&anti_rb, &digest, "app-alpha", "vendor-int", "runs", 1)
                .unwrap_err(),
            NsepError::MeteringError(_)
        ));
        assert!(matches!(
            export_signed_receipt(
                &ro,
                &anti_rb,
                &key,
                "enclave-int",
                "vendor-int",
                "app-alpha",
                &root.join("ro-rcpt.dsse.json"),
            )
            .unwrap_err(),
            NsepError::MeteringError(_)
        ));

        // 4. 350-event >64 KiB ledger exercises default & 4 KiB multi-chunk streaming via record_event_with_limits.
        let big_ledger = UsageLedger::open_scoped(&enclave, "vendor-int", "app-big").unwrap();
        let big_unit = format!("inference_token_batch_{}", "x".repeat(90));
        let limits = ResourceLimits::default();
        for _ in 0..350 {
            big_ledger
                .record_event_with_limits(
                    &anti_rb,
                    &digest,
                    "app-big",
                    "vendor-int",
                    &big_unit,
                    2,
                    &limits,
                )
                .unwrap();
        }
        let ledger_size = fs::metadata(big_ledger.path()).unwrap().len();
        assert!(ledger_size > STREAM_CHUNK_SIZE_BYTES as u64);
        let default_summary = big_ledger.verify_chain_summary().unwrap();
        assert_eq!(
            default_summary.stream_buffer_capacity,
            STREAM_CHUNK_SIZE_BYTES
        );
        assert_eq!(default_summary.event_count, 350);
    }

    #[cfg(unix)]
    #[test]
    fn sigkill_mid_record_event_recovers_cleanly() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        if let Ok(mode) = std::env::var("OORT_SIGKILL_METERING_MODE") {
            let enclave = PathBuf::from(std::env::var("OORT_SM_ENCLAVE").unwrap());
            let digest = std::env::var("OORT_SM_DIGEST").unwrap();
            let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
            let ledger = UsageLedger::open_scoped(&enclave, "vendor-sk", "app-sk").unwrap();
            let fault = match mode.as_str() {
                "before_append" => RecordFaultPoint::PauseAfterPendingBeforeAppend,
                "after_append" => RecordFaultPoint::PauseAfterLedgerAppendBeforeAdvanceState,
                other => panic!("unknown worker mode `{other}`"),
            };
            let _ = ledger.record_event_internal(
                &anti_rb,
                &digest,
                "app-sk",
                "vendor-sk",
                "runs",
                4,
                Some(fault),
            );
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let enclave = root.join("enclave-sigkill-mtr");
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let digest = sha256_prefixed(b"sigkill-metering");
        let ledger = UsageLedger::open_scoped(&enclave, "vendor-sk", "app-sk").unwrap();
        let scope_id = metering_scope_id("vendor-sk", "app-sk").unwrap();

        ledger
            .record_event(&anti_rb, &digest, "app-sk", "vendor-sk", "runs", 2)
            .unwrap();

        let exe = std::env::current_exe().unwrap();
        let spawn_and_kill = |mode: &str| {
            let mut child = Command::new(&exe)
                .args([
                    "--exact",
                    "metering::audit_009_tests::sigkill_mid_record_event_recovers_cleanly",
                    "--nocapture",
                ])
                .env("OORT_SIGKILL_METERING_MODE", mode)
                .env("OORT_SM_ENCLAVE", &enclave)
                .env("OORT_SM_DIGEST", &digest)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).unwrap();
                assert!(n > 0, "worker died before ready marker in mode `{mode}`");
                if line.trim() == "OORT_METERING_SIGKILL_READY" {
                    break;
                }
            }
            let pid = child.id().to_string();
            assert!(Command::new("kill")
                .args(["-9", &pid])
                .status()
                .unwrap()
                .success());
            let status = child.wait().unwrap();
            assert!(status.code().is_none(), "expected SIGKILL exit in `{mode}`");
        };

        // 1) SIGKILL after writing pending_record.json before append -> aborted cleanly at seq 1.
        spawn_and_kill("before_append");
        let rep1 = recover_enclave_metering(&enclave, &anti_rb, "vendor-sk", "app-sk").unwrap();
        assert!(rep1.finalized_pending_record);
        assert_eq!(rep1.committed_sequence, 1);
        assert_eq!(
            anti_rb
                .load_state(&scope_id)
                .unwrap()
                .unwrap()
                .last_sequence,
            1
        );
        assert_eq!(ledger.read_and_verify().unwrap().len(), 1);

        // 2) SIGKILL after fsync'd ledger append before anti_rollback advance -> rolled forward to seq 2!
        spawn_and_kill("after_append");
        let rep2 = recover_enclave_metering(&enclave, &anti_rb, "vendor-sk", "app-sk").unwrap();
        assert!(rep2.rolled_forward_usage_state);
        assert_eq!(rep2.committed_sequence, 2);
        assert_eq!(
            anti_rb
                .load_state(&scope_id)
                .unwrap()
                .unwrap()
                .last_sequence,
            2
        );
        let events = ledger.read_and_verify().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].seq, 2);
        assert_eq!(events[1].units, 4);
    }

    #[cfg(unix)]
    #[test]
    fn cross_process_parallel_scope_writes_do_not_block() {
        use std::io::{BufRead, BufReader, Write as _};
        use std::process::{Command, Stdio};

        if std::env::var("OORT_SCOPE_LOCK_ROLE").as_deref() == Ok("hold_scope_a") {
            let enclave = PathBuf::from(std::env::var("OORT_SL_ENCLAVE").unwrap());
            let scope_a = metering_scope_id("vendor-par", "app-a").unwrap();
            let _guard = acquire_scoped_metering_locks(
                &enclave,
                &scope_a,
                LockMode::Exclusive,
                crate::lock::LockWait::Timeout(std::time::Duration::from_secs(10)),
            )
            .unwrap();
            println!("LOCKED_SCOPE_A");
            let _ = std::io::stdout().flush();
            let mut buf = String::new();
            let _ = std::io::stdin().read_line(&mut buf);
            return;
        }

        let tmp = tempfile::tempdir().unwrap();
        let enclave = tmp.path().join("enclave-par-scopes");
        let anti_rb = FileAntiRollbackStore::new(enclave.join("anti_rollback")).unwrap();
        let digest = sha256_prefixed(b"parallel-scopes");
        let _la = UsageLedger::open_scoped(&enclave, "vendor-par", "app-a").unwrap();
        let lb = UsageLedger::open_scoped(&enclave, "vendor-par", "app-b").unwrap();

        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "metering::audit_009_tests::cross_process_parallel_scope_writes_do_not_block",
                "--nocapture",
            ])
            .env("OORT_SCOPE_LOCK_ROLE", "hold_scope_a")
            .env("OORT_SL_ENCLAVE", &enclave)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).unwrap();
            assert!(n > 0, "scope holder exited unexpectedly");
            if line.trim() == "LOCKED_SCOPE_A" {
                break;
            }
        }

        // While child OS process STILL holds L1 Shared -> L2 Exclusive(scope_a), parent writes 4
        // events into L1 Shared -> L2 Exclusive(scope_b) completely unblocked!
        for _ in 0..4 {
            lb.record_event(&anti_rb, &digest, "app-b", "vendor-par", "runs", 3)
                .unwrap();
        }
        assert_eq!(lb.read_and_verify().unwrap().len(), 4);

        let mut stdin = child.stdin.take().unwrap();
        writeln!(stdin, "RELEASE").unwrap();
        let status = child.wait().unwrap();
        assert!(status.success());
    }
}
