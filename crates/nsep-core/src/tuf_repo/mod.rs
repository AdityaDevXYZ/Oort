//! Phase 3-A Standards-Based Offline TUF Repository & Update Verification Infrastructure.
//!
//! Implements the published TUF Specification **v1.0.37** (§4 metadata formats & canonical
//! serialization, §5 full offline update verification workflow, §6.1 key management & rotation,
//! §6.2 consistent snapshots) cleanly separated from NSEP's DSSE trust roles (`VendorRelease`,
//! `VendorProvenance`, `EnterpriseApproval`, `EnterprisePolicy`, `EnterpriseVulnerabilityFeed`,
//! `EnterpriseAssurance`), without HTTP/network dependencies or host wall-clock fallbacks.
//!
//! **Honest Software Custody & Time Boundary (`SIMULATED - NOT FOR PRODUCTION`):**
//! Local TUF private signing keys, persisted `repo_state.json` version floors, and operator
//! supplied `--trusted-epoch-s` values are software-backed Phase 3-A primitives. Hardware TPM/TEE
//! attestation, HSM/PKCS#11 custody, hardware monotonic rollback counters, and hardware-attested
//! clocks remain deferred to subsequent Phase 3 hardware milestones.

pub mod client;
pub mod keys;
pub mod metadata;
pub mod vendor;

pub use client::{
    bootstrap_trusted_root_at_trust_store_path, export_verified_tuf_target_at_trust_store_path,
    import_tuf_target_into_nsep_enclave_at_trust_store_path, inspect_offline_tuf_repository,
    inspect_trusted_enclave_tuf_state_at_trust_store_path, list_verified_tuf_targets,
    update_enclave_tuf_repository_at_trust_store_path,
    verify_enclave_tuf_source_at_trust_store_path, verify_offline_tuf_repository_with_trusted_root,
    EnclaveTufRepoInspection, TufRepoBootstrapSummary, TufRepoInspectReport, TufRepoStateSummary,
    TufRepoUpdateReport, TufTargetExportReport, TufTargetImportSummary, TufTargetListingEntry,
};
pub use keys::{
    collect_tuf_detached_signatures, collect_tuf_rotated_root_signatures,
    prepare_tuf_signing_request, read_tuf_json_file_bounded, sign_tuf_request_with_key,
    write_tuf_public_json_file, LocalSoftwareTufKey, TufDetachedSignature, TufKeyRecord, TufKeyVal,
    TufPublicKeyExport, TufSignatureEntry, TufSigningRequest, TUF_DETACHED_SIG_FORMAT_VERSION,
    TUF_PUBLIC_KEY_EXPORT_FORMAT_VERSION, TUF_SIGN_REQUEST_FORMAT_VERSION,
    TUF_SOFTWARE_KEY_FORMAT_VERSION,
};
pub use metadata::{
    validate_tuf_spec_version, TufDelegatedRole, TufDelegations, TufMetaFileDesc,
    TufRoleDefinition, TufRoleType, TufRootMetadata, TufSnapshotMetadata, TufTargetFileDesc,
    TufTargetsMetadata, TufTimestampMetadata, VerifiedTufBundle,
};
pub use vendor::{
    add_capsule_bundle_target_to_repo, add_file_target_to_repo, canonical_payload_digest_of_signed,
    init_offline_tuf_repository, inspect_vendor_tuf_repository, prepare_vendor_role_metadata,
    prepare_vendor_role_metadata_with_refs, publish_vendor_tuf_repository,
    read_vendor_tuf_root_definition, remove_target_from_repo,
    verify_published_vendor_tuf_repository, PublishRepoCredentials, VendorPublishSummary,
    VendorRepoInitRequest, VendorRepoInitSummary, VendorRepoInspectReport,
    VendorTargetRegistrationSummary,
};

use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::error::{NsepError, Result};
use crate::manifest::validate_non_empty_identifier;

/// Authoritative TUF specification version referenced and implemented by OORT Phase 3-A.
pub const TUF_REFERENCE_SPEC_VERSION: &str = "1.0.37";

/// Canonical semver written into OORT-authored TUF v1.0.37 metadata `spec_version` fields.
pub const TUF_AUTHORED_SPEC_VERSION: &str = "1.0.37";

/// Maximum accepted calendar epoch seconds (`9999-12-31T23:59:59Z`).
pub const MAX_VALID_UTC_EPOCH_S: u64 = 253_402_300_799;

/// Deterministic classification distinguishing TUF verification and lifecycle outcomes cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepositoryOutcomeKind {
    /// Signature chain, thresholds, versions, hashes, lengths, and expirations verified.
    Verified,
    /// Metadata or target failed signature, threshold, duplicate-key, rollback, hash, size, or layout checks.
    Invalid,
    /// Required bootstrap root, metadata artifact, or requested target file is missing/unavailable.
    Unavailable,
    /// Metadata uses an algorithm, transport, or optional TUF feature unsupported in this profile.
    Unsupported,
    /// Metadata has expired against the fixed trusted update-start epoch (potential freeze attack).
    Expired,
    /// Trusted time could not be established cleanly; verification stopped fail-closed without wall-clock fallback.
    Indeterminate,
}

impl RepositoryOutcomeKind {
    /// Classifies an [`NsepError`] returned from repository workflows into an explicit outcome.
    pub fn from_error(err: &NsepError) -> Self {
        match err {
            NsepError::TufExpired(_) => Self::Expired,
            NsepError::TufUnavailable(_) => Self::Unavailable,
            NsepError::TufUnsupported(_) => Self::Unsupported,
            NsepError::TufTimeIndeterminate(_) => Self::Indeterminate,
            _ => Self::Invalid,
        }
    }

    /// Lowercase machine-readable string name (`verified`, `invalid`, `unavailable`, etc.).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Invalid => "invalid",
            Self::Unavailable => "unavailable",
            Self::Unsupported => "unsupported",
            Self::Expired => "expired",
            Self::Indeterminate => "indeterminate",
        }
    }
}

/// Classification of the trusted clock source used for fixed update-start time capture (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeAssurance {
    /// Explicitly supplied offline via operator `--trusted-epoch-s` or host-external test clock.
    /// Relies on the enterprise operational time-attestation procedure (`not hardware-backed`).
    OperatorSuppliedNotHardwareBacked,
    /// Reserved for Phase 3 hardware-backed attested clocks (unsupported in Phase 3-A).
    HardwareTrustedClockUnsupported,
}

/// Fixed update-start instant captured once per TUF update transaction per TUF v1.0.37 §5.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedUpdateClock {
    /// Fixed UTC Unix epoch seconds used consistently for every expiration check in this transaction.
    pub epoch_s: u64,
    /// Provenance descriptor (e.g. `"manual_trusted_epoch_s"`).
    pub source: String,
    /// Explicit time-source assurance classification.
    pub assurance: TimeAssurance,
    /// Explicitly `false` in Phase 3-A (software-supplied trusted epoch).
    pub hardware_backed: bool,
}

/// Provider interface supplying a fixed trusted update-start timestamp without trusting raw OS wall clocks.
pub trait TrustedTimeProvider {
    /// Captures one fixed trusted update-start clock value for the entire TUF update workflow (§5.1).
    ///
    /// Must fail closed with [`NsepError::TufTimeIndeterminate`] when trusted time is absent rather
    /// than falling back to `std::time::SystemTime::now()` or filesystem modification timestamps.
    fn capture_update_start_time(&self) -> Result<TrustedUpdateClock>;
}

/// Explicit offline trusted-time provider backed by `--trusted-epoch-s`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ManualTrustedTime {
    /// Operator-supplied trusted UTC Unix epoch in seconds. `None` yields [`NsepError::TufTimeIndeterminate`].
    pub trusted_epoch_s: Option<u64>,
}

impl ManualTrustedTime {
    /// Constructs a provider requiring explicit `trusted_epoch_s`.
    pub const fn new(trusted_epoch_s: Option<u64>) -> Self {
        Self { trusted_epoch_s }
    }
}

impl TrustedTimeProvider for ManualTrustedTime {
    fn capture_update_start_time(&self) -> Result<TrustedUpdateClock> {
        let Some(epoch_s) = self.trusted_epoch_s else {
            return Err(NsepError::TufTimeIndeterminate(
                "no trusted time source supplied (`--trusted-epoch-s` missing); refusing OS wall clock fallback or unsafe expiration bypass"
                    .to_string(),
            ));
        };
        if epoch_s == 0 || epoch_s > MAX_VALID_UTC_EPOCH_S {
            return Err(NsepError::TufTimeIndeterminate(format!(
                "trusted epoch {epoch_s} is outside valid UTC range 1..={MAX_VALID_UTC_EPOCH_S}"
            )));
        }
        Ok(TrustedUpdateClock {
            epoch_s,
            source: "manual_trusted_epoch_s".to_string(),
            assurance: TimeAssurance::OperatorSuppliedNotHardwareBacked,
            hardware_backed: false,
        })
    }
}

/// Reports an unavailable/malformed trusted time provider cleanly (`Indeterminate` in Phase 3-A).
#[derive(Debug, Clone, Default)]
pub struct UnavailableTrustedTime {
    /// Operator-facing diagnostic reason why trusted time could not be queried.
    pub reason: String,
}

impl TrustedTimeProvider for UnavailableTrustedTime {
    fn capture_update_start_time(&self) -> Result<TrustedUpdateClock> {
        let detail = if self.reason.trim().is_empty() {
            "external trusted time oracle unavailable"
        } else {
            self.reason.trim()
        };
        Err(NsepError::TufTimeIndeterminate(detail.to_string()))
    }
}

/// Parsed UTC timestamp (`seconds` since Unix epoch + `nanos` within second) for TUF §4.2.3 & §5.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TufTimestamp {
    /// Whole seconds since `1970-01-01T00:00:00Z`.
    pub seconds: i64,
    /// Nanosecond subsecond precision (`0..=999_999_999`).
    pub nanos: u32,
}

impl TufTimestamp {
    /// Creates a [`TufTimestamp`] from non-negative whole UTC seconds.
    pub fn from_epoch_s(seconds: u64) -> Result<Self> {
        if seconds > MAX_VALID_UTC_EPOCH_S {
            return Err(NsepError::TufInvalid(format!(
                "timestamp {seconds} exceeds supported UTC range"
            )));
        }
        Ok(Self {
            seconds: seconds as i64,
            nanos: 0,
        })
    }

    /// Formats strictly per TUF v1.0.37 §4.2.3 as `"YYYY-MM-DDTHH:MM:SSZ"`.
    pub fn format_iso8601_utc(self) -> Result<String> {
        if self.seconds < 0 || self.seconds as u64 > MAX_VALID_UTC_EPOCH_S {
            return Err(NsepError::TufInvalid(format!(
                "timestamp {} is out of range 1970..=9999 for TUF ISO-8601 output",
                self.seconds
            )));
        }
        let days = self.seconds.div_euclid(86_400);
        let sod = self.seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = sod / 3_600;
        let minute = (sod % 3_600) / 60;
        let second = sod % 60;
        Ok(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    }

    /// Parses ISO-8601 / RFC-3339 date-time string into normalized UTC [`TufTimestamp`].
    ///
    /// Enforces exact calendar validity (month lengths, leap years), time bounds (`00..=23`,
    /// `00..=59`, `00..=59`), optional fractional seconds up to 9 digits, and explicit timezone
    /// designator (`Z` or `+HH:MM` / `-HH:MM`). Rejects missing timezone or malformed syntax.
    pub fn parse_rfc3339_utc(input: &str) -> Result<Self> {
        if input.len() < 20 || input.len() > 64 || !input.is_ascii() {
            return Err(NsepError::TufInvalid(format!(
                "malformed TUF expires/datetime `{input}`"
            )));
        }
        let b = input.as_bytes();
        if b[4] != b'-'
            || b[7] != b'-'
            || (b[10] != b'T' && b[10] != b't')
            || b[13] != b':'
            || b[16] != b':'
        {
            return Err(NsepError::TufInvalid(format!(
                "malformed TUF ISO-8601 date-time `{input}`"
            )));
        }
        let year = parse_ascii_u32(&input[0..4], input)? as i64;
        let month = parse_ascii_u32(&input[5..7], input)?;
        let day = parse_ascii_u32(&input[8..10], input)?;
        let hour = parse_ascii_u32(&input[11..13], input)?;
        let minute = parse_ascii_u32(&input[14..16], input)?;
        let second = parse_ascii_u32(&input[17..19], input)?;

        if !(1..=12).contains(&month) {
            return Err(NsepError::TufInvalid(format!(
                "invalid month {month} in `{input}`"
            )));
        }
        let max_day = days_in_month(year, month);
        if day == 0 || day > max_day {
            return Err(NsepError::TufInvalid(format!(
                "invalid day {day} for {year:04}-{month:02} in `{input}`"
            )));
        }
        if hour > 23 || minute > 59 || second > 59 {
            return Err(NsepError::TufInvalid(format!(
                "invalid time {hour:02}:{minute:02}:{second:02} in `{input}`"
            )));
        }

        let mut rest = &input[19..];
        let mut nanos = 0u32;
        if let Some(after_dot) = rest.strip_prefix('.') {
            let frac_len = after_dot.bytes().take_while(|c| c.is_ascii_digit()).count();
            if frac_len == 0 || frac_len > 9 {
                return Err(NsepError::TufInvalid(format!(
                    "invalid fractional seconds in TUF datetime `{input}`"
                )));
            }
            let frac_str = &after_dot[..frac_len];
            let mut scaled = parse_ascii_u32(frac_str, input)?;
            for _ in frac_len..9 {
                scaled *= 10;
            }
            nanos = scaled;
            rest = &after_dot[frac_len..];
        }

        let tz_offset_secs: i64 = if rest == "Z" || rest == "z" {
            0
        } else if (rest.starts_with('+') || rest.starts_with('-'))
            && rest.len() == 6
            && rest.as_bytes()[3] == b':'
        {
            let sign = if rest.starts_with('-') { -1i64 } else { 1i64 };
            let off_h = parse_ascii_u32(&rest[1..3], input)? as i64;
            let off_m = parse_ascii_u32(&rest[4..6], input)? as i64;
            if off_h > 23 || off_m > 59 {
                return Err(NsepError::TufInvalid(format!(
                    "invalid UTC offset in `{input}`"
                )));
            }
            sign * (off_h * 3_600 + off_m * 60)
        } else {
            return Err(NsepError::TufInvalid(format!(
                "invalid or missing UTC timezone suffix in `{input}`"
            )));
        };

        let days = days_from_civil(year, month as i64, day as i64);
        let local_secs = days
            .checked_mul(86_400)
            .and_then(|s| {
                s.checked_add((hour as i64) * 3_600 + (minute as i64) * 60 + (second as i64))
            })
            .ok_or_else(|| NsepError::TufInvalid(format!("datetime overflow in `{input}`")))?;
        let utc_secs = local_secs.checked_sub(tz_offset_secs).ok_or_else(|| {
            NsepError::TufInvalid(format!("datetime offset overflow in `{input}`"))
        })?;
        Ok(Self {
            seconds: utc_secs,
            nanos,
        })
    }

    /// Returns `true` when metadata expiration `self` is NOT strictly greater than `update_start`
    /// (`self <= update_start`, matching TUF v1.0.37 §5.3.10 / §5.4.4 / §5.5.4 / §5.6.4).
    pub fn is_expired_at(self, update_start: &TrustedUpdateClock) -> bool {
        let start = TufTimestamp {
            seconds: update_start.epoch_s as i64,
            nanos: 0,
        };
        self <= start
    }
}

fn parse_ascii_u32(slice: &str, full_ctx: &str) -> Result<u32> {
    if !slice.bytes().all(|c| c.is_ascii_digit()) {
        return Err(NsepError::TufInvalid(format!(
            "expected numeric digits in datetime `{full_ctx}`"
        )));
    }
    slice
        .parse::<u32>()
        .map_err(|_| NsepError::TufInvalid(format!("numeric overflow in datetime `{full_ctx}`")))
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Howard Hinnant's Euclidean civil-date algorithms over the proleptic Gregorian calendar.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    (y, m as u32, d as u32)
}

/// Serializes any JSON-compatible value into TUF OLPC Canonical JSON bytes (`olpc-cjson`).
pub fn canonical_tuf_json_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut ser =
        serde_json::Serializer::with_formatter(&mut out, olpc_cjson::CanonicalFormatter::new());
    value.serialize(&mut ser).map_err(|e| {
        NsepError::TufInvalid(format!("OLPC canonical JSON serialization failed: {e}"))
    })?;
    Ok(out)
}

/// Computes lowercase SHA-256 hex digest of `bytes`.
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes lowercase SHA-512 hex digest of `bytes`.
pub fn sha512_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha512::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Incremental dual SHA-256 / SHA-512 accumulator used during bounded target streaming.
pub(crate) struct DualHashWriter {
    sha256: Sha256,
    sha512: Sha512,
    bytes: u64,
}

impl DualHashWriter {
    pub(crate) fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            sha512: Sha512::new(),
            bytes: 0,
        }
    }

    pub(crate) fn update(&mut self, chunk: &[u8]) {
        self.sha256.update(chunk);
        self.sha512.update(chunk);
        self.bytes = self.bytes.saturating_add(chunk.len() as u64);
    }

    pub(crate) fn finish(self) -> (u64, String, String) {
        (
            self.bytes,
            hex::encode(self.sha256.finalize()),
            hex::encode(self.sha512.finalize()),
        )
    }
}

impl Write for DualHashWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Validates an OORT repository identifier (strict safe filename/directory identifier).
pub fn validate_tuf_repo_id(repo_id: &str) -> Result<()> {
    validate_non_empty_identifier("repo_id", repo_id).map_err(|e| {
        NsepError::TufInvalid(format!("invalid TUF repository ID `{repo_id}`: {e}"))
    })?;
    if repo_id.starts_with('.') {
        return Err(NsepError::TufInvalid(format!(
            "invalid TUF repository ID `{repo_id}`: cannot start with `.`"
        )));
    }
    Ok(())
}

/// Validates and normalizes a TUF target path (`TARGETPATH` per §4.5).
///
/// Enforces relative forward-slash POSIX segments, forbidding leading/trailing `/`, `.` / `..`,
/// empty components `//`, backslashes `\`, NUL/control bytes, dot-segments `.foo`, or Windows drive letters.
pub fn validate_tuf_target_path(raw: &str) -> Result<String> {
    if raw.is_empty() || raw.len() > 1024 {
        return Err(NsepError::TufInvalid(format!(
            "TUF target path length ({}) must be within 1..=1024",
            raw.len()
        )));
    }
    if raw.starts_with('/') || raw.ends_with('/') || raw.contains('\\') || raw.contains('\0') {
        return Err(NsepError::TufInvalid(format!(
            "unsafe TUF target path `{raw}`"
        )));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(NsepError::TufInvalid(format!(
            "TUF target path `{raw}` contains control characters"
        )));
    }
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(NsepError::TufInvalid(format!(
            "Windows-style drive prefix rejected in TUF target path `{raw}`"
        )));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(NsepError::TufInvalid(format!(
                "unsafe path segment `{seg}` in TUF target path `{raw}`"
            )));
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Validates a delegated/top-level TUF role name without `.json` extension (rejects traversal/separators).
pub fn validate_tuf_role_name(role_name: &str) -> Result<String> {
    if role_name.is_empty() || role_name.len() > 128 {
        return Err(NsepError::TufInvalid(format!(
            "TUF role name length ({}) must be within 1..=128",
            role_name.len()
        )));
    }
    if role_name.ends_with(".json")
        || role_name == "."
        || role_name == ".."
        || role_name.starts_with('.')
        || !role_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(NsepError::TufInvalid(format!(
            "invalid or unsafe TUF role name `{role_name}`"
        )));
    }
    Ok(role_name.to_string())
}

/// Computes the on-disk filename inside `targets/` for `target_path` per TUF §6.2.1:
/// - `consistent_snapshot == false`: `<target_path>`
/// - `consistent_snapshot == true`: `<dir>/<sha256_hex>.<basename>` (or `<sha256_hex>.<basename>` if flat)
pub fn consistent_target_relative_path(
    target_path: &str,
    sha256_hex: &str,
    consistent_snapshot: bool,
) -> Result<String> {
    let norm = validate_tuf_target_path(target_path)?;
    if !consistent_snapshot {
        return Ok(norm);
    }
    if sha256_hex.len() != 64
        || !sha256_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(NsepError::TufInvalid(format!(
            "invalid lowercase SHA-256 hex digest `{sha256_hex}` for consistent target `{norm}`"
        )));
    }
    match norm.rsplit_once('/') {
        Some((dir, file)) => Ok(format!("{dir}/{sha256_hex}.{file}")),
        None => Ok(format!("{sha256_hex}.{norm}")),
    }
}

/// Parses a relative target path into validated directory components + leaf filename.
pub(crate) fn split_safe_relative_components(rel: &str) -> Result<(Vec<String>, String)> {
    let norm = validate_tuf_target_path(rel)?;
    let mut segs: Vec<String> = norm.split('/').map(ToOwned::to_owned).collect();
    let leaf = segs
        .pop()
        .ok_or_else(|| NsepError::TufInvalid("empty relative target path".to_string()))?;
    Ok((segs, leaf))
}

/// Checks POSIX shell glob pattern (`*` and `?`, not matching `/`) per TUF v1.0.37 §4.5.
pub fn tuf_path_pattern_matches(pattern: &str, target_path: &str) -> bool {
    if validate_tuf_target_path(target_path).is_err() {
        return false;
    }
    // Validate pattern segments match forward-slash structure without traversal.
    if pattern.is_empty()
        || pattern.starts_with('/')
        || pattern.contains('\\')
        || pattern.contains('\0')
        || pattern.contains("..")
    {
        return false;
    }
    glob_match_no_slash(pattern.as_bytes(), target_path.as_bytes())
}

fn glob_match_no_slash(pat: &[u8], txt: &[u8]) -> bool {
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == b'?' && txt[ti] != b'/' || pat[pi] == txt[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            if txt[star_ti] == b'/' {
                return false;
            }
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

/// Validates unique set of strings cleanly (used for authorized key IDs or paths).
pub(crate) fn ensure_unique_strings(items: &[String], what: &str) -> Result<()> {
    let mut seen = BTreeSet::new();
    for item in items {
        if !seen.insert(item.as_str()) {
            return Err(NsepError::TufInvalid(format!(
                "duplicate entry `{item}` in {what}"
            )));
        }
    }
    Ok(())
}

impl fmt::Display for RepositoryOutcomeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
