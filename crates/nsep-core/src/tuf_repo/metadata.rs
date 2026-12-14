//! TUF v1.0.37 §4 canonical metadata models, strict deserialization, signature threshold
//! verification, delegated target resolution (§5.6.7), and full §5 verification state machine.

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use serde::de::{Deserializer, Error as DeError, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::error::{NsepError, Result};
use crate::limits::ResourceLimits;
use crate::manifest::validate_sha256_hex;
use crate::tuf_repo::keys::{TufKeyRecord, TufSignatureEntry};
use crate::tuf_repo::{
    ensure_unique_strings, sha256_hex_bytes, sha512_hex_bytes, tuf_path_pattern_matches,
    validate_tuf_role_name, validate_tuf_target_path, TrustedUpdateClock, TufTimestamp,
};

/// Top-level TUF role discriminator (`"root"`, `"timestamp"`, `"snapshot"`, `"targets"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TufRoleType {
    /// Trust-anchor key & threshold directory (`root.json`).
    Root,
    /// Freshness wrapper referencing current snapshot digest & version (`timestamp.json`).
    Timestamp,
    /// Consistent release state pinning targets & delegated role versions/digests (`snapshot.json`).
    Snapshot,
    /// Authenticated target file paths, lengths, hashes, and delegations (`targets.json`).
    Targets,
}

impl TufRoleType {
    /// Returns the canonical lowercase string name used in TUF `_type` fields.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Root => "root",
            Self::Timestamp => "timestamp",
            Self::Snapshot => "snapshot",
            Self::Targets => "targets",
        }
    }
}

/// Validates TUF semver specification version string (`"1.0"` or `"1.0.<patch>"`, including `"1.0.37"`).
pub fn validate_tuf_spec_version(spec_version: &str) -> Result<()> {
    if spec_version == "1.0" {
        return Ok(());
    }
    if let Some(patch) = spec_version.strip_prefix("1.0.") {
        if !patch.is_empty()
            && patch.bytes().all(|b| b.is_ascii_digit())
            && patch.parse::<u32>().is_ok()
        {
            return Ok(());
        }
    }
    Err(NsepError::TufInvalid(format!(
        "unsupported or invalid TUF spec_version `{spec_version}` (expected `1.0` or `1.0.x`)"
    )))
}

/// Custom JSON map deserializer rejecting duplicate object keys cleanly.
pub(crate) fn deserialize_map_reject_duplicates<'de, V, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, V>, D::Error>
where
    V: Deserialize<'de>,
    D: Deserializer<'de>,
{
    struct NoDupMapVisitor<V>(PhantomData<V>);

    impl<'de, V: Deserialize<'de>> Visitor<'de> for NoDupMapVisitor<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("JSON object with unique keys")
        }

        fn visit_map<M>(self, mut access: M) -> std::result::Result<Self::Value, M::Error>
        where
            M: MapAccess<'de>,
        {
            let mut map = BTreeMap::new();
            while let Some((key, value)) = access.next_entry::<String, V>()? {
                if map.insert(key.clone(), value).is_some() {
                    return Err(M::Error::custom(format!(
                        "duplicate JSON object key `{key}` rejected"
                    )));
                }
            }
            Ok(map)
        }
    }

    deserializer.deserialize_map(NoDupMapVisitor(PhantomData))
}

fn deserialize_opt_map_reject_duplicates<'de, V, D>(
    deserializer: D,
) -> std::result::Result<Option<BTreeMap<String, V>>, D::Error>
where
    V: Deserialize<'de>,
    D: Deserializer<'de>,
{
    struct OptNoDupVisitor<V>(PhantomData<V>);

    impl<'de, V: Deserialize<'de>> Visitor<'de> for OptNoDupVisitor<V> {
        type Value = Option<BTreeMap<String, V>>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("optional JSON object with unique keys")
        }

        fn visit_none<E: DeError>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: DeError>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(
            self,
            deserializer: D2,
        ) -> std::result::Result<Self::Value, D2::Error> {
            deserialize_map_reject_duplicates(deserializer).map(Some)
        }
    }

    deserializer.deserialize_option(OptNoDupVisitor(PhantomData))
}

/// Role threshold + authorized key IDs inside [`TufRootRoles`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRoleDefinition {
    /// Minimum distinct valid signatures required (`>= 1`).
    pub threshold: u32,
    /// Unique lowercase 64-char SHA-256 `keyid`s authorized for this role.
    pub keyids: Vec<String>,
}

impl TufRoleDefinition {
    /// Validates threshold bounds, non-empty unique `keyids`, and key dictionary membership.
    pub fn validate(&self, role_label: &str, keys: &BTreeMap<String, TufKeyRecord>) -> Result<()> {
        if self.threshold == 0 {
            return Err(NsepError::TufInvalid(format!(
                "TUF role `{role_label}` threshold must be >= 1"
            )));
        }
        if self.keyids.is_empty() {
            return Err(NsepError::TufInvalid(format!(
                "TUF role `{role_label}` must declare at least one keyid"
            )));
        }
        ensure_unique_strings(&self.keyids, &format!("roles.{role_label}.keyids"))?;
        for kid in &self.keyids {
            validate_sha256_hex(kid).map_err(|e| {
                NsepError::TufInvalid(format!("invalid keyid in roles.{role_label}: {e}"))
            })?;
            if !keys.contains_key(kid) {
                return Err(NsepError::TufInvalid(format!(
                    "TUF role `{role_label}` references unknown keyid `{kid}` not present in root.keys"
                )));
            }
        }
        if (self.threshold as usize) > self.keyids.len() {
            return Err(NsepError::TufInvalid(format!(
                "TUF role `{role_label}` threshold {} exceeds authorized key count {}",
                self.threshold,
                self.keyids.len()
            )));
        }
        Ok(())
    }
}

/// Top-level role definitions required in `root.json` per TUF §4.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufRootRoles {
    /// Root authority role.
    pub root: TufRoleDefinition,
    /// Snapshot consistency role.
    pub snapshot: TufRoleDefinition,
    /// Top-level Targets distribution role.
    pub targets: TufRoleDefinition,
    /// Timestamp freshness role.
    pub timestamp: TufRoleDefinition,
    /// Optional extension roles (e.g., `mirrors`); mirrors transport stays unsupported in Phase 3-A.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// TUF §4.3 Root metadata (`_type = "root"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufRootMetadata {
    /// Must equal `"root"`.
    #[serde(rename = "_type")]
    pub meta_type: String,
    /// TUF specification version (`"1.0"` or `"1.0.x"`).
    pub spec_version: String,
    /// Monotonic integer version (`>= 1`).
    pub version: u32,
    /// ISO-8601 UTC expiration date-time.
    pub expires: String,
    /// Consistent snapshot mode (optional in legacy roots, defaults to `false`).
    #[serde(default)]
    pub consistent_snapshot: bool,
    /// Map from canonical keyid -> public key object.
    #[serde(deserialize_with = "deserialize_map_reject_duplicates")]
    pub keys: BTreeMap<String, TufKeyRecord>,
    /// Required top-level role threshold/keyid definitions.
    pub roles: TufRootRoles,
    /// Preserved extension fields included during canonical JSON signing per TUF §4.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TufRootMetadata {
    /// Strictly validates structure, versions, key IDs, timestamps, and role definitions.
    pub fn validate(&self) -> Result<TufTimestamp> {
        if self.meta_type != TufRoleType::Root.as_str() {
            return Err(NsepError::TufInvalid(format!(
                "expected TUF root metadata `_type: root`, got `{}`",
                self.meta_type
            )));
        }
        validate_tuf_spec_version(&self.spec_version)?;
        if self.version == 0 {
            return Err(NsepError::TufInvalid(
                "TUF root version must be >= 1".to_string(),
            ));
        }
        let expires = TufTimestamp::parse_rfc3339_utc(&self.expires)?;
        if self.keys.is_empty() {
            return Err(NsepError::TufInvalid(
                "TUF root metadata `keys` must not be empty".to_string(),
            ));
        }
        validate_tuf_key_dictionary(&self.keys)?;
        self.roles.root.validate("root", &self.keys)?;
        self.roles.snapshot.validate("snapshot", &self.keys)?;
        self.roles.targets.validate("targets", &self.keys)?;
        self.roles.timestamp.validate("timestamp", &self.keys)?;
        Ok(expires)
    }

    /// Returns references to authorized `TufKeyRecord`s for a top-level role definition.
    pub fn keys_for_role(
        &self,
        role: &TufRoleDefinition,
    ) -> Result<BTreeMap<String, &TufKeyRecord>> {
        let mut out = BTreeMap::new();
        for kid in &role.keyids {
            let rec = self.keys.get(kid).ok_or_else(|| {
                NsepError::TufInvalid(format!("missing public key for authorized keyid `{kid}`"))
            })?;
            out.insert(kid.clone(), rec);
        }
        Ok(out)
    }

    /// Detects whether Timestamp or Snapshot keys or thresholds rotated relative to `prev_root`
    /// (requiring cached `timestamp`/`snapshot` purge per TUF §5.3.11 / §5.1.9 fast-forward recovery).
    pub fn timestamp_or_snapshot_rotated_since(&self, prev_root: &TufRootMetadata) -> bool {
        if self.roles.timestamp != prev_root.roles.timestamp
            || self.roles.snapshot != prev_root.roles.snapshot
        {
            return true;
        }
        for kid in &self.roles.timestamp.keyids {
            if self.keys.get(kid) != prev_root.keys.get(kid) {
                return true;
            }
        }
        for kid in &self.roles.snapshot.keyids {
            if self.keys.get(kid) != prev_root.keys.get(kid) {
                return true;
            }
        }
        false
    }
}

/// Validates every `(keyid, key)` entry in a TUF `keys` map, verifying canonical SHA-256 `keyid`,
/// key format validity, and uniqueness of underlying cryptographic public key encodings.
pub(crate) fn validate_tuf_key_dictionary(keys: &BTreeMap<String, TufKeyRecord>) -> Result<()> {
    let mut seen_public_encodings: BTreeMap<(&str, &str, &str), &str> = BTreeMap::new();
    for (declared_kid, record) in keys {
        validate_sha256_hex(declared_kid)
            .map_err(|e| NsepError::TufInvalid(format!("invalid keyid `{declared_kid}`: {e}")))?;
        record.validate_structure()?;
        let computed = record.compute_key_id()?;
        if computed != *declared_kid {
            return Err(NsepError::TufInvalid(format!(
                "TUF key `{declared_kid}` failed canonical keyid check (computed `{computed}`)"
            )));
        }
        let pub_identity = (
            record.keytype.as_str(),
            record.scheme.as_str(),
            record.keyval.public.as_str(),
        );
        if let Some(prev_kid) = seen_public_encodings.insert(pub_identity, declared_kid.as_str()) {
            return Err(NsepError::TufInvalid(format!(
                "duplicate TUF public key material registered under distinct keyids `{prev_kid}` and `{declared_kid}`"
            )));
        }
    }
    Ok(())
}

/// Metadata description entry inside `timestamp.meta` or `snapshot.meta` per TUF §4.4 / §4.6.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufMetaFileDesc {
    /// Positive metadata version (`>= 1`).
    pub version: u32,
    /// Optional byte length (`u64` positive).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    /// Optional map `"sha256" | "sha512"` -> lowercase hex digest.
    #[serde(
        default,
        deserialize_with = "deserialize_opt_map_reject_duplicates",
        skip_serializing_if = "Option::is_none"
    )]
    pub hashes: Option<BTreeMap<String, String>>,
    /// Unknown JSON fields preserved for TUF §4 canonical hashing.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TufMetaFileDesc {
    /// Validates `version >= 1`, `length`, and declared hash formats.
    pub fn validate(&self, label: &str) -> Result<()> {
        if self.version == 0 {
            return Err(NsepError::TufInvalid(format!(
                "metadata description `{label}` version must be >= 1"
            )));
        }
        if let Some(len) = self.length {
            if len == 0 {
                return Err(NsepError::TufInvalid(format!(
                    "metadata description `{label}` declared zero byte length"
                )));
            }
        }
        if let Some(hashes) = &self.hashes {
            validate_hash_map(hashes, label, false)?;
        }
        Ok(())
    }

    /// Verifies exact `bytes` length and hashes against this `TufMetaFileDesc`.
    pub fn verify_raw_bytes(&self, bytes: &[u8], label: &str) -> Result<()> {
        if let Some(expected_len) = self.length {
            if bytes.len() as u64 != expected_len {
                return Err(NsepError::TufInvalid(format!(
                    "mix-and-match/size mismatch for `{label}`: expected {expected_len} bytes, got {}",
                    bytes.len()
                )));
            }
        }
        if let Some(hashes) = &self.hashes {
            verify_bytes_against_hashes(bytes, hashes, label)?;
        }
        Ok(())
    }
}

/// Validates `"sha256"` / `"sha512"` digest dictionaries (optionally requiring >= 1 supported hash).
pub(crate) fn validate_hash_map(
    hashes: &BTreeMap<String, String>,
    label: &str,
    require_non_empty_supported: bool,
) -> Result<()> {
    let mut supported_count = 0usize;
    for (alg, hex_val) in hashes {
        match alg.as_str() {
            "sha256" => {
                validate_sha256_hex(hex_val).map_err(|e| {
                    NsepError::TufInvalid(format!("invalid sha256 digest in `{label}`: {e}"))
                })?;
                supported_count += 1;
            }
            "sha512" => {
                if hex_val.len() != 128
                    || !hex_val
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(NsepError::TufInvalid(format!(
                        "invalid 128-hex lowercase sha512 digest in `{label}`"
                    )));
                }
                supported_count += 1;
            }
            _ => {}
        }
    }
    if require_non_empty_supported && supported_count == 0 {
        return Err(NsepError::TufUnsupported(format!(
            "`{label}` contains no supported hash algorithm (require sha256 or sha512)"
        )));
    }
    Ok(())
}

/// Verifies `bytes` against every supported hash entry present in `hashes`.
pub(crate) fn verify_bytes_against_hashes(
    bytes: &[u8],
    hashes: &BTreeMap<String, String>,
    label: &str,
) -> Result<()> {
    let mut verified_any = false;
    for (alg, expected) in hashes {
        match alg.as_str() {
            "sha256" => {
                let actual = sha256_hex_bytes(bytes);
                if &actual != expected {
                    return Err(NsepError::TufInvalid(format!(
                        "SHA-256 mismatch for `{label}`: expected `{expected}`, got `{actual}`"
                    )));
                }
                verified_any = true;
            }
            "sha512" => {
                let actual = sha512_hex_bytes(bytes);
                if &actual != expected {
                    return Err(NsepError::TufInvalid(format!(
                        "SHA-512 mismatch for `{label}`: expected `{expected}`, got `{actual}`"
                    )));
                }
                verified_any = true;
            }
            _ => {}
        }
    }
    if !hashes.is_empty() && !verified_any {
        return Err(NsepError::TufUnsupported(format!(
            "`{label}` lists only unsupported hash algorithms"
        )));
    }
    Ok(())
}

/// TUF §4.6 Timestamp metadata (`_type = "timestamp"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufTimestampMetadata {
    /// Must equal `"timestamp"`.
    #[serde(rename = "_type")]
    pub meta_type: String,
    /// TUF specification version (`"1.0"` or `"1.0.x"`).
    pub spec_version: String,
    /// Monotonic integer version (`>= 1`).
    pub version: u32,
    /// ISO-8601 UTC expiration timestamp.
    pub expires: String,
    /// Strictly contains `"snapshot.json"` only per TUF §4.6.
    #[serde(deserialize_with = "deserialize_map_reject_duplicates")]
    pub meta: BTreeMap<String, TufMetaFileDesc>,
    /// Preserved extension fields for TUF §4 canonical hashing.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TufTimestampMetadata {
    /// Validates timestamp schema and returns `(expires, snapshot_desc)`.
    pub fn validate(&self) -> Result<(TufTimestamp, &TufMetaFileDesc)> {
        if self.meta_type != TufRoleType::Timestamp.as_str() {
            return Err(NsepError::TufInvalid(format!(
                "expected TUF timestamp metadata `_type: timestamp`, got `{}`",
                self.meta_type
            )));
        }
        validate_tuf_spec_version(&self.spec_version)?;
        if self.version == 0 {
            return Err(NsepError::TufInvalid(
                "TUF timestamp version must be >= 1".to_string(),
            ));
        }
        let expires = TufTimestamp::parse_rfc3339_utc(&self.expires)?;
        if self.meta.len() != 1 || !self.meta.contains_key("snapshot.json") {
            return Err(NsepError::TufInvalid(
                "TUF timestamp `meta` must contain exactly `snapshot.json`".to_string(),
            ));
        }
        let snap_desc = self
            .meta
            .get("snapshot.json")
            .ok_or_else(|| NsepError::TufInvalid("missing snapshot.json in timestamp".into()))?;
        snap_desc.validate("timestamp.meta[snapshot.json]")?;
        Ok((expires, snap_desc))
    }

    /// Returns reference to `"snapshot.json"` metadata description.
    pub fn snapshot_desc(&self) -> Result<&TufMetaFileDesc> {
        self.meta.get("snapshot.json").ok_or_else(|| {
            NsepError::TufInvalid("timestamp.meta missing `snapshot.json` entry".to_string())
        })
    }
}

/// TUF §4.4 Snapshot metadata (`_type = "snapshot"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufSnapshotMetadata {
    /// Must equal `"snapshot"`.
    #[serde(rename = "_type")]
    pub meta_type: String,
    /// TUF specification version (`"1.0"` or `"1.0.x"`).
    pub spec_version: String,
    /// Monotonic integer version (`>= 1`).
    pub version: u32,
    /// ISO-8601 UTC expiration timestamp.
    pub expires: String,
    /// Map of `<role>.json` -> [`TufMetaFileDesc`] binding targets & delegated roles.
    #[serde(deserialize_with = "deserialize_map_reject_duplicates")]
    pub meta: BTreeMap<String, TufMetaFileDesc>,
    /// Preserved extension fields for TUF §4 canonical hashing.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TufSnapshotMetadata {
    /// Validates snapshot schema, requiring `"targets.json"` and valid `<role>.json` keys.
    pub fn validate(&self) -> Result<TufTimestamp> {
        if self.meta_type != TufRoleType::Snapshot.as_str() {
            return Err(NsepError::TufInvalid(format!(
                "expected TUF snapshot metadata `_type: snapshot`, got `{}`",
                self.meta_type
            )));
        }
        validate_tuf_spec_version(&self.spec_version)?;
        if self.version == 0 {
            return Err(NsepError::TufInvalid(
                "TUF snapshot version must be >= 1".to_string(),
            ));
        }
        let expires = TufTimestamp::parse_rfc3339_utc(&self.expires)?;
        if !self.meta.contains_key("targets.json") {
            return Err(NsepError::TufInvalid(
                "TUF snapshot `meta` must include `targets.json`".to_string(),
            ));
        }
        for (meta_name, desc) in &self.meta {
            let role_stem = meta_name.strip_suffix(".json").ok_or_else(|| {
                NsepError::TufInvalid(format!(
                    "TUF snapshot `meta` entry `{meta_name}` must end in `.json`"
                ))
            })?;
            let _ = validate_tuf_role_name(role_stem)?;
            desc.validate(meta_name)?;
        }
        Ok(expires)
    }

    /// Returns the `"targets.json"` descriptor cleanly.
    pub fn targets_desc(&self) -> Result<&TufMetaFileDesc> {
        self.meta.get("targets.json").ok_or_else(|| {
            NsepError::TufInvalid("snapshot.meta missing `targets.json` entry".to_string())
        })
    }
}

/// TUF §4.5 target entry describing one signed release artifact (`length`, `hashes`, `custom`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTargetFileDesc {
    /// Exact target byte length (`0..=max_tuf_target_bytes`).
    pub length: u64,
    /// Map of digest algorithm (`"sha256"`, `"sha512"`) -> lowercase hex digest.
    #[serde(deserialize_with = "deserialize_map_reject_duplicates")]
    pub hashes: BTreeMap<String, String>,
    /// Optional opaque application metadata authenticated by the Targets role signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom: Option<BTreeMap<String, serde_json::Value>>,
}

impl TufTargetFileDesc {
    /// Validates hashes (requiring at least one supported digest `sha256` or `sha512`) and size bounds.
    pub fn validate(&self, path: &str, limits: &ResourceLimits) -> Result<()> {
        if self.length > limits.max_tuf_target_bytes {
            return Err(NsepError::TufInvalid(format!(
                "TUF target `{path}` length {} exceeds maximum allowed limit {}",
                self.length, limits.max_tuf_target_bytes
            )));
        }
        validate_hash_map(&self.hashes, &format!("target[{path}]"), true)?;
        Ok(())
    }

    /// Returns the canonical `"sha256"` hex digest if present.
    pub fn sha256_hex(&self) -> Option<&str> {
        self.hashes.get("sha256").map(String::as_str)
    }
}

/// TUF §4.5 delegated targets role definition inside `TargetsMetadata.delegations.roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufDelegatedRole {
    /// Delegated role name without `.json` extension.
    pub name: String,
    /// Authorized key IDs inside parent `delegations.keys`.
    pub keyids: Vec<String>,
    /// Signature threshold (`>= 1`).
    pub threshold: u32,
    /// Terminating delegation flag (`false` if omitted).
    #[serde(default)]
    pub terminating: bool,
    /// Explicit path patterns (shell globbing `*` / `?`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
    /// Explicit SHA-256 hex path prefixes (mutually exclusive with `paths`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_hash_prefixes: Option<Vec<String>>,
    /// Unknown attributes preserved for canonical JSON verification.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TufDelegatedRole {
    /// Validates delegation definition per TUF §4.5.
    pub fn validate(&self, keys: &BTreeMap<String, TufKeyRecord>) -> Result<()> {
        let _ = validate_tuf_role_name(&self.name)?;
        if matches!(
            self.name.as_str(),
            "root" | "timestamp" | "snapshot" | "targets"
        ) {
            return Err(NsepError::TufInvalid(format!(
                "delegated role cannot reuse top-level role name `{}`",
                self.name
            )));
        }
        if self.threshold == 0 || self.keyids.is_empty() {
            return Err(NsepError::TufInvalid(format!(
                "delegated role `{}` requires threshold >= 1 and keyids",
                self.name
            )));
        }
        ensure_unique_strings(&self.keyids, &format!("delegation `{}`.keyids", self.name))?;
        for kid in &self.keyids {
            validate_sha256_hex(kid)
                .map_err(|e| NsepError::TufInvalid(format!("invalid delegation keyid: {e}")))?;
            if !keys.contains_key(kid) {
                return Err(NsepError::TufInvalid(format!(
                    "delegated role `{}` references unknown keyid `{kid}`",
                    self.name
                )));
            }
        }
        if (self.threshold as usize) > self.keyids.len() {
            return Err(NsepError::TufInvalid(format!(
                "delegated role `{}` threshold exceeds key count",
                self.name
            )));
        }
        if self.paths.is_some() && self.path_hash_prefixes.is_some() {
            return Err(NsepError::TufInvalid(format!(
                "delegated role `{}` cannot specify both `paths` and `path_hash_prefixes` (TUF §4.5)",
                self.name
            )));
        }
        if let Some(paths) = &self.paths {
            ensure_unique_strings(paths, &format!("delegation `{}`.paths", self.name))?;
        }
        if let Some(prefixes) = &self.path_hash_prefixes {
            ensure_unique_strings(
                prefixes,
                &format!("delegation `{}`.path_hash_prefixes", self.name),
            )?;
            for p in prefixes {
                if p.is_empty()
                    || p.len() > 64
                    || !p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(NsepError::TufInvalid(format!(
                        "invalid hex prefix `{p}` in delegation `{}`",
                        self.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// Returns `true` when `target_path` is authorized by this delegation's `paths` or `path_hash_prefixes`.
    pub fn authorizes_target(&self, target_path: &str) -> bool {
        if let Some(paths) = &self.paths {
            return paths
                .iter()
                .any(|pat| tuf_path_pattern_matches(pat, target_path));
        }
        if let Some(prefixes) = &self.path_hash_prefixes {
            let path_sha = sha256_hex_bytes(target_path.as_bytes());
            return prefixes.iter().any(|pref| path_sha.starts_with(pref));
        }
        false
    }
}

/// Optional TUF §4.5 delegations section inside a Targets role document.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TufDelegations {
    /// Delegated public key map (`keyid -> key`).
    #[serde(deserialize_with = "deserialize_map_reject_duplicates")]
    pub keys: BTreeMap<String, TufKeyRecord>,
    /// Ordered list of prioritized delegated roles.
    pub roles: Vec<TufDelegatedRole>,
    /// Preserved extension fields.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TufDelegations {
    /// Validates delegated keys and prioritized role list per TUF §4.5.
    pub fn validate(&self) -> Result<()> {
        validate_tuf_key_dictionary(&self.keys)?;
        let mut seen_names = BTreeSet::new();
        for role in &self.roles {
            if !seen_names.insert(role.name.as_str()) {
                return Err(NsepError::TufInvalid(format!(
                    "duplicate delegated role name `{}` (TUF §4.5)",
                    role.name
                )));
            }
            role.validate(&self.keys)?;
        }
        Ok(())
    }
}

/// TUF §4.5 Targets / delegated Targets metadata (`_type = "targets"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufTargetsMetadata {
    /// Must equal `"targets"`.
    #[serde(rename = "_type")]
    pub meta_type: String,
    /// TUF specification version (`"1.0"` or `"1.0.x"`).
    pub spec_version: String,
    /// Monotonic integer version (`>= 1`).
    pub version: u32,
    /// ISO-8601 UTC expiration timestamp.
    pub expires: String,
    /// Map of relative POSIX `TARGETPATH` -> [`TufTargetFileDesc`].
    #[serde(deserialize_with = "deserialize_map_reject_duplicates")]
    pub targets: BTreeMap<String, TufTargetFileDesc>,
    /// Optional prioritized target delegations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegations: Option<TufDelegations>,
    /// Preserved extension fields for TUF §4 canonical hashing.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TufTargetsMetadata {
    /// Validates Targets schema, target count limits, path safety, target digests, and delegations.
    pub fn validate(&self, limits: &ResourceLimits) -> Result<TufTimestamp> {
        if self.meta_type != TufRoleType::Targets.as_str() {
            return Err(NsepError::TufInvalid(format!(
                "expected TUF targets metadata `_type: targets`, got `{}`",
                self.meta_type
            )));
        }
        validate_tuf_spec_version(&self.spec_version)?;
        if self.version == 0 {
            return Err(NsepError::TufInvalid(
                "TUF targets version must be >= 1".to_string(),
            ));
        }
        let expires = TufTimestamp::parse_rfc3339_utc(&self.expires)?;
        if self.targets.len() > limits.max_tuf_target_count {
            return Err(NsepError::TufInvalid(format!(
                "TUF targets count {} exceeds max_tuf_target_count {}",
                self.targets.len(),
                limits.max_tuf_target_count
            )));
        }
        for (path, desc) in &self.targets {
            let norm = validate_tuf_target_path(path)?;
            if norm != *path {
                return Err(NsepError::TufInvalid(format!(
                    "non-canonical TUF target path `{path}`"
                )));
            }
            desc.validate(path, limits)?;
        }
        if let Some(delegations) = &self.delegations {
            delegations.validate()?;
        }
        Ok(expires)
    }
}

/// Raw deserialized signed envelope preserving exact JSON `"signed"` value for TUF §4 canonicalization.
#[derive(Debug, Clone)]
pub struct ParsedSignedTuf<T> {
    /// Signatures list (`signatures` array).
    pub signatures: Vec<TufSignatureEntry>,
    /// Exact `"signed"` JSON value preserved verbatim (including undefined TUF extension fields).
    pub signed_raw: serde_json::Value,
    /// Strongly typed decoded payload (`Root`, `Timestamp`, `Snapshot`, or `Targets`).
    pub typed: T,
    /// Original file bytes length.
    pub raw_len: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeHelper {
    signatures: Vec<TufSignatureEntry>,
    signed: serde_json::Value,
}

/// Parses raw signed metadata JSON bytes without trusting any signature yet.
pub fn parse_signed_tuf_json<T: for<'de> Deserialize<'de>>(
    raw_bytes: &[u8],
    role_desc: &str,
) -> Result<ParsedSignedTuf<T>> {
    let env: EnvelopeHelper = serde_json::from_slice(raw_bytes).map_err(|e| {
        NsepError::TufInvalid(format!("malformed TUF JSON envelope `{role_desc}`: {e}"))
    })?;
    if !env.signed.is_object() {
        return Err(NsepError::TufInvalid(format!(
            "TUF metadata `{role_desc}` signed payload must be a JSON object"
        )));
    }
    let typed: T = serde_json::from_value(env.signed.clone()).map_err(|e| {
        NsepError::TufInvalid(format!("invalid TUF `{role_desc}` metadata schema: {e}"))
    })?;
    Ok(ParsedSignedTuf {
        signatures: env.signatures,
        signed_raw: env.signed,
        typed,
        raw_len: raw_bytes.len() as u64,
    })
}

/// Verifies `parsed.signatures` against `authorized_key_ids`, `keys`, and `threshold` per TUF §5:
///
/// - Rejects duplicate `keyid`s appearing in `"signatures"` (§4.2.1).
/// - Rejects malformed signature entries (`keyid` / lowercase hex).
/// - Counts at most one verified signature per distinct authorized `keyid`.
/// - Distinguishes unsupported algorithms (e.g., RSA) cleanly with [`NsepError::TufUnsupported`]
///   when valid supported signatures alone fail to reach threshold while unsupported authorized
///   signatures remain.
pub fn verify_parsed_signatures<T>(
    role_label: &str,
    parsed: &ParsedSignedTuf<T>,
    threshold: u32,
    authorized_key_ids: &[String],
    keys: &BTreeMap<String, TufKeyRecord>,
) -> Result<()> {
    if threshold == 0 {
        return Err(NsepError::TufInvalid(format!(
            "TUF threshold for `{role_label}` must be >= 1"
        )));
    }
    ensure_unique_strings(authorized_key_ids, &format!("{role_label}.keyids"))?;

    let mut seen_sig_keyids = BTreeSet::new();
    for sig in &parsed.signatures {
        sig.validate_format()?;
        if !seen_sig_keyids.insert(sig.keyid.as_str()) {
            return Err(NsepError::TufInvalid(format!(
                "duplicate signature keyid `{}` inside `{role_label}` signatures array (TUF §4.2.1)",
                sig.keyid
            )));
        }
    }

    let canonical_bytes = crate::tuf_repo::canonical_tuf_json_bytes(&parsed.signed_raw)?;
    let auth_set: BTreeSet<&str> = authorized_key_ids.iter().map(String::as_str).collect();

    let mut valid_count: u32 = 0;
    let mut unsupported_err: Option<NsepError> = None;

    for sig in &parsed.signatures {
        if !auth_set.contains(sig.keyid.as_str()) {
            continue;
        }
        let Some(key_rec) = keys.get(&sig.keyid) else {
            continue;
        };
        let computed_kid = key_rec.compute_key_id()?;
        if computed_kid != sig.keyid {
            return Err(NsepError::TufInvalid(format!(
                "keyid `{}` in `{role_label}` does not match canonical SHA-256 key hash `{computed_kid}`",
                sig.keyid
            )));
        }
        match key_rec.verify_signature(&canonical_bytes, &sig.sig) {
            Ok(()) => {
                valid_count = valid_count.saturating_add(1);
            }
            Err(err @ NsepError::TufUnsupported(_)) => {
                if unsupported_err.is_none() {
                    unsupported_err = Some(err);
                }
            }
            Err(_) => {
                // Invalid cryptographic signature: does not count toward threshold.
            }
        }
    }

    if valid_count < threshold {
        if valid_count == 0 {
            if let Some(unsup) = unsupported_err {
                return Err(unsup);
            }
        }
        return Err(NsepError::TufInvalid(format!(
            "threshold verification failed for `{role_label}`: {valid_count} valid distinct signatures < required threshold {threshold}"
        )));
    }
    Ok(())
}

/// Verified snapshot of complete TUF repository state produced by one §5 verification transaction.
#[derive(Debug, Clone)]
pub struct VerifiedTufBundle {
    /// Fixed trusted update-start clock captured at transaction start (§5.1).
    pub update_start_clock: TrustedUpdateClock,
    /// Latest verified Root metadata (plus raw bytes).
    pub root: TufRootMetadata,
    /// Raw JSON bytes of latest verified Root metadata.
    pub root_raw: Vec<u8>,
    /// Intermediate verified rotated root versions `(version -> raw_json_bytes)` stepped from old root.
    pub rotated_roots: BTreeMap<u32, Vec<u8>>,
    /// Verified Timestamp metadata (if present/updated).
    pub timestamp: TufTimestampMetadata,
    /// Raw JSON bytes of verified Timestamp metadata.
    pub timestamp_raw: Vec<u8>,
    /// Verified Snapshot metadata.
    pub snapshot: TufSnapshotMetadata,
    /// Raw JSON bytes of verified Snapshot metadata.
    pub snapshot_raw: Vec<u8>,
    /// Verified top-level Targets metadata.
    pub targets: TufTargetsMetadata,
    /// Raw JSON bytes of verified top-level Targets metadata.
    pub targets_raw: Vec<u8>,
    /// Verified delegated target role metadata indexed by role name.
    pub delegated_targets: BTreeMap<String, (TufTargetsMetadata, Vec<u8>)>,
    /// Persisted snapshot `meta` role versions after verification for monotonic §5.5.3 floor enforcement.
    pub trusted_snapshot_role_versions: BTreeMap<String, u32>,
    /// Whether Root key rotation of Snapshot/Timestamp purged cached timestamp/snapshot state (§5.3.11).
    pub fast_forward_recovery_purged: bool,
}

impl VerifiedTufBundle {
    /// Resolves `target_path` across `targets.json` and authorized `delegations` strictly per
    /// TUF v1.0.37 §5.6.7 (prioritized pre-order DFS, cycle prevention, visit limit, terminating rules,
    /// and ancestor path confinement).
    pub fn resolve_target(
        &self,
        target_path: &str,
        limits: &ResourceLimits,
    ) -> Result<TufTargetFileDesc> {
        let norm_path = validate_tuf_target_path(target_path)?;
        if let Some(desc) = self.targets.targets.get(&norm_path) {
            return Ok(desc.clone());
        }
        let mut visited_in_path = BTreeSet::new();
        let mut visit_budget = limits.max_tuf_delegation_visits;
        if let Some(found) = self.dfs_delegations(
            &self.targets,
            &norm_path,
            &mut visited_in_path,
            &mut visit_budget,
        )? {
            return Ok(found);
        }
        Err(NsepError::TufUnavailable(format!(
            "target `{norm_path}` not found in verified TUF targets or authorized delegations"
        )))
    }

    fn dfs_delegations(
        &self,
        parent: &TufTargetsMetadata,
        target_path: &str,
        visited_in_path: &mut BTreeSet<String>,
        visit_budget: &mut usize,
    ) -> Result<Option<TufTargetFileDesc>> {
        let Some(delegations) = &parent.delegations else {
            return Ok(None);
        };
        for role_def in &delegations.roles {
            if !role_def.authorizes_target(target_path) {
                continue;
            }
            if visited_in_path.contains(&role_def.name) {
                continue;
            }
            if *visit_budget == 0 {
                return Err(NsepError::TufInvalid(
                    "TUF delegation resolution exceeded max_tuf_delegation_visits limit"
                        .to_string(),
                ));
            }
            *visit_budget -= 1;

            let Some((child_meta, _raw)) = self.delegated_targets.get(&role_def.name) else {
                return Err(NsepError::TufUnavailable(format!(
                    "required delegated role `{}` missing or unverified during lookup of `{target_path}`",
                    role_def.name
                )));
            };

            if let Some(desc) = child_meta.targets.get(target_path) {
                return Ok(Some(desc.clone()));
            }

            visited_in_path.insert(role_def.name.clone());
            let found =
                self.dfs_delegations(child_meta, target_path, visited_in_path, visit_budget)?;
            visited_in_path.remove(&role_def.name);

            if found.is_some() {
                return Ok(found);
            }
            if role_def.terminating {
                return Ok(None);
            }
        }
        Ok(None)
    }

    /// Collects all reachable targets `(target_path, signing_role, desc)` cleanly across top-level
    /// and verified delegated roles obeying ancestor path authorization.
    pub fn list_all_targets(&self) -> Vec<(String, String, TufTargetFileDesc)> {
        let mut out = BTreeMap::new();
        for (path, desc) in &self.targets.targets {
            out.insert(path.clone(), ("targets".to_string(), desc.clone()));
        }
        if let Some(delegations) = &self.targets.delegations {
            let mut visited = BTreeSet::new();
            let mut ancestors: Vec<TufDelegatedRole> = Vec::new();
            let mut terminated_siblings: Vec<TufDelegatedRole> = Vec::new();
            self.collect_delegated_targets(
                delegations,
                &mut ancestors,
                &mut terminated_siblings,
                &mut visited,
                &mut out,
            );
        }
        out.into_iter()
            .map(|(p, (role, desc))| (p, role, desc))
            .collect()
    }

    fn collect_delegated_targets(
        &self,
        delegations: &TufDelegations,
        ancestors: &mut Vec<TufDelegatedRole>,
        terminated_siblings: &mut Vec<TufDelegatedRole>,
        visited: &mut BTreeSet<String>,
        out: &mut BTreeMap<String, (String, TufTargetFileDesc)>,
    ) {
        let initial_term_len = terminated_siblings.len();
        for role_def in &delegations.roles {
            if !visited.insert(role_def.name.clone()) {
                continue;
            }
            if let Some((meta, _)) = self.delegated_targets.get(&role_def.name) {
                for (path, desc) in &meta.targets {
                    let blocked_by_earlier_term = terminated_siblings
                        .iter()
                        .any(|term| term.authorizes_target(path));
                    let allowed_here = !blocked_by_earlier_term
                        && role_def.authorizes_target(path)
                        && ancestors.iter().all(|anc| anc.authorizes_target(path));
                    if allowed_here {
                        out.entry(path.clone())
                            .or_insert_with(|| (role_def.name.clone(), desc.clone()));
                    }
                }
                if let Some(sub) = &meta.delegations {
                    ancestors.push(role_def.clone());
                    self.collect_delegated_targets(
                        sub,
                        ancestors,
                        terminated_siblings,
                        visited,
                        out,
                    );
                    ancestors.pop();
                }
            }
            visited.remove(&role_def.name);
            if role_def.terminating {
                terminated_siblings.push(role_def.clone());
            }
        }
        terminated_siblings.truncate(initial_term_len);
    }
}
