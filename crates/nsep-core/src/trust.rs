//! Trust domain separation and role-bound offline TrustStore.
//!
//! Enforces strict separation across Vendor, Enterprise, and NECTRRA trust domains:
//! - `VendorRelease` keys authorize software/model capsule releases.
//! - `EnterpriseApproval` keys authorize local deployment inside an enterprise enclave.
//! - `EnterpriseMetering` keys sign offline usage receipts exported across the air gap.
//! - `NectrraProtocol` represents protocol/reference schema identity and holds no
//!   Vendor or Enterprise private keys.
//!
//! # TrustStore Invariants (AUDIT-002 Remediation)
//! - Every `key_id` is globally unique across the entire `TrustStore` (active and inactive).
//! - Every decoded 32-byte Ed25519 public key is globally unique across the entire `TrustStore`
//!   (no ambiguous reuse of the same cryptographic key across distinct identities, roles, or aliases).
//! - Identifiers (`key_id`, `entity_id`, `nectrra.publisher`) are validated non-empty identifiers.
//! - Domain/role pairs obey [`KeyRole::required_domain`].
//! - `public_key_b64` must be canonical RFC 4648 standard base64 decoding to a non-weak 32-byte
//!   Ed25519 public key.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use dsse::Ed25519Verifier;
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{NsepError, Result};
use crate::fs_safe::{
    prepare_output_parent_nofollow, read_bounded_regular_file_nofollow,
    validate_output_target_and_ancestors_nofollow, write_public_export_nofollow, BoundedReadKind,
    ParentDirPolicy,
};
use crate::limits::ResourceLimits;
use crate::lock::{
    acquire_trust_store_read_lock, acquire_trust_store_write_lock, default_lock_wait,
    trust_store_lock_path, TrustStoreLockGuard,
};
use crate::manifest::validate_non_empty_identifier;

/// Expected format version string for serialized `TrustStore` files.
pub const TRUST_STORE_FORMAT_VERSION: &str = "oort-trust-store/v0.1";

/// Independent trust domains defined by OORT/NSEP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustDomain {
    /// Software or AI model vendor releasing sealed capsules.
    Vendor,
    /// Disconnected enterprise operating the air-gapped control plane.
    Enterprise,
    /// NECTRRA protocol specification and reference tooling domain.
    Nectrra,
}

/// Explicit authorization role bound to a trusted public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyRole {
    /// Authorizes vendor capsule manifests (`Vendor` domain only).
    VendorRelease,
    /// Authorizes enterprise enclave deployment approvals (`Enterprise` domain only).
    EnterpriseApproval,
    /// Signs offline usage receipts (`Enterprise` domain only).
    EnterpriseMetering,
    /// Identifies NECTRRA protocol schemas/reference artifacts (`Nectrra` domain only).
    NectrraProtocol,
}

impl KeyRole {
    /// Returns the sole trust domain permitted to hold this key role.
    pub fn required_domain(self) -> TrustDomain {
        match self {
            Self::VendorRelease => TrustDomain::Vendor,
            Self::EnterpriseApproval | Self::EnterpriseMetering => TrustDomain::Enterprise,
            Self::NectrraProtocol => TrustDomain::Nectrra,
        }
    }
}

/// Metadata-only representation of the NECTRRA protocol authority.
///
/// NECTRRA holds no Vendor or Enterprise private keys and cannot decrypt payloads,
/// sign vendor releases, or approve enterprise deployments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NectrraIdentity {
    /// Protocol identifier (`"nsep/v0.1"`).
    pub protocol_version: String,
    /// Non-authoritative specification publisher identifier.
    pub publisher: String,
}

impl Default for NectrraIdentity {
    fn default() -> Self {
        Self {
            protocol_version: crate::NSEP_PROTOCOL_VERSION.to_string(),
            publisher: "NECTRRA".to_string(),
        }
    }
}

/// Public key record registered in an offline [`TrustStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKeyRecord {
    /// Stable key identifier (used as DSSE `keyid` hint; globally unique in a `TrustStore`).
    pub key_id: String,
    /// Trust domain owning this key.
    pub domain: TrustDomain,
    /// Specific authorization role bound to this key.
    pub role: KeyRole,
    /// Domain entity identifier (e.g., vendor ID or enterprise enclave ID).
    pub entity_id: String,
    /// Canonical standard base64-encoded 32-byte Ed25519 public key.
    pub public_key_b64: String,
    /// Whether this key is currently active for verification.
    pub active: bool,
}

impl TrustedKeyRecord {
    /// Validates canonical base64 encoding and returns the decoded 32-byte Ed25519 public key
    /// after verifying point decompression and rejecting weak small-order keys.
    pub fn decoded_public_key_bytes(&self) -> Result<[u8; 32]> {
        let pub_bytes = STANDARD
            .decode(&self.public_key_b64)
            .map_err(|e| NsepError::KeyError(format!("invalid base64 public key: {e}")))?;
        let arr: [u8; 32] = pub_bytes.try_into().map_err(|v: Vec<u8>| {
            NsepError::KeyError(format!(
                "invalid Ed25519 public key length: expected 32 bytes, got {}",
                v.len()
            ))
        })?;
        if STANDARD.encode(arr) != self.public_key_b64 {
            return Err(NsepError::KeyError(format!(
                "key `{}` public_key_b64 is not canonical standard base64",
                self.key_id
            )));
        }
        let verifying_key = VerifyingKey::from_bytes(&arr)
            .map_err(|e| NsepError::KeyError(format!("invalid Ed25519 public key: {e}")))?;
        if verifying_key.is_weak() {
            return Err(NsepError::KeyError(format!(
                "key `{}` uses a weak small-order Ed25519 public key",
                self.key_id
            )));
        }
        Ok(arr)
    }

    /// Validates identifiers, domain-to-role binding, canonical encoding, and constructs an
    /// [`Ed25519Verifier`] bound to this record's `key_id`.
    pub fn validate(&self) -> Result<Ed25519Verifier> {
        validate_non_empty_identifier("key_id", &self.key_id).map_err(|e| {
            NsepError::TrustViolation(format!("invalid trusted key_id `{}`: {e}", self.key_id))
        })?;
        validate_non_empty_identifier("entity_id", &self.entity_id).map_err(|e| {
            NsepError::TrustViolation(format!(
                "invalid trusted entity_id `{}`: {e}",
                self.entity_id
            ))
        })?;
        if self.domain != self.role.required_domain() {
            return Err(NsepError::TrustViolation(format!(
                "key `{}` mixes domain {:?} with incompatible role {:?}",
                self.key_id, self.domain, self.role
            )));
        }
        let arr = self.decoded_public_key_bytes()?;
        Ed25519Verifier::from_bytes(&arr)
            .map(|v| v.with_key_id(self.key_id.clone()))
            .map_err(|e| NsepError::KeyError(format!("invalid Ed25519 public key: {e}")))
    }
}

/// Helper used during deserialization so `load_from_path` / `from_json_bytes` can run
/// `TrustStore::validate()` and preserve typed `NsepError` variants, while direct
/// `serde_json::from_*::<TrustStore>` also validates and fails closed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTrustStore {
    format_version: String,
    nectrra: NectrraIdentity,
    keys: Vec<TrustedKeyRecord>,
}

impl From<RawTrustStore> for TrustStore {
    fn from(raw: RawTrustStore) -> Self {
        Self {
            format_version: raw.format_version,
            nectrra: raw.nectrra,
            keys: raw.keys,
        }
    }
}

/// Offline store of role-bound public keys across Vendor, Enterprise, and NECTRRA domains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustStore {
    /// Format version of the trust store file.
    pub format_version: String,
    /// NECTRRA protocol metadata (no private keys).
    pub nectrra: NectrraIdentity,
    /// Registered public keys across trust domains.
    pub keys: Vec<TrustedKeyRecord>,
}

impl<'de> Deserialize<'de> for TrustStore {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawTrustStore::deserialize(deserializer)?;
        let store = Self::from(raw);
        store.validate().map_err(serde::de::Error::custom)?;
        Ok(store)
    }
}

impl Default for TrustStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Validated [`TrustStore`] snapshot paired with a live Level-0 `Shared` `TsLock` guard.
///
/// Keeping this guard alive prevents concurrent [`TrustStore::update_at_path`] writers from
/// mutating on-disk keys until the guarded operation finishes (`TsLock(0) -> L1(1) -> L2(2) -> L3(3)`).
#[derive(Debug)]
pub struct LockedTrustStore {
    store: TrustStore,
    _guard: Option<TrustStoreLockGuard>,
}

impl LockedTrustStore {
    /// Borrows the validated [`TrustStore`] protected by this read lock.
    pub fn store(&self) -> &TrustStore {
        &self.store
    }

    /// Consumes the lock guard and returns the owned [`TrustStore`] snapshot.
    pub fn into_inner(self) -> TrustStore {
        self.store
    }
}

impl std::ops::Deref for LockedTrustStore {
    type Target = TrustStore;

    fn deref(&self) -> &Self::Target {
        &self.store
    }
}

impl TrustStore {
    /// Creates an empty offline `TrustStore` with default NECTRRA protocol identity.
    pub fn new() -> Self {
        Self {
            format_version: TRUST_STORE_FORMAT_VERSION.to_string(),
            nectrra: NectrraIdentity::default(),
            keys: Vec::new(),
        }
    }

    /// Centrally validates all invariants of the `TrustStore` across all records (active and inactive).
    ///
    /// Enforces:
    /// 1. Supported `format_version` and valid `nectrra` protocol metadata.
    /// 2. Per-record validity (`key_id`/`entity_id` identifiers, domain/role pairing, canonical
    ///    base64, valid non-weak 32-byte Ed25519 public key).
    /// 3. Global `key_id` uniqueness across the entire `TrustStore`.
    /// 4. Global public-key uniqueness across the entire `TrustStore` (preventing ambiguous key
    ///    reuse across distinct identities, authority roles, or alias `key_id`s).
    pub fn validate(&self) -> Result<()> {
        if self.format_version != TRUST_STORE_FORMAT_VERSION {
            return Err(NsepError::TrustViolation(format!(
                "unsupported trust store format_version `{}` (expected `{TRUST_STORE_FORMAT_VERSION}`)",
                self.format_version
            )));
        }
        if self.nectrra.protocol_version != crate::NSEP_PROTOCOL_VERSION {
            return Err(NsepError::TrustViolation(format!(
                "unsupported trust store nectrra.protocol_version `{}` (expected `{}`)",
                self.nectrra.protocol_version,
                crate::NSEP_PROTOCOL_VERSION
            )));
        }
        validate_non_empty_identifier("nectrra.publisher", &self.nectrra.publisher).map_err(
            |e| NsepError::TrustViolation(format!("invalid trust store nectrra.publisher: {e}")),
        )?;

        let mut seen_key_ids: BTreeSet<&str> = BTreeSet::new();
        let mut seen_pubkeys: BTreeMap<[u8; 32], &TrustedKeyRecord> = BTreeMap::new();

        for record in &self.keys {
            record.validate()?;
            let pub_bytes = record.decoded_public_key_bytes()?;

            if !seen_key_ids.insert(record.key_id.as_str()) {
                return Err(NsepError::TrustViolation(format!(
                    "duplicate key_id `{}` in trust store",
                    record.key_id
                )));
            }
            if let Some(existing) = seen_pubkeys.insert(pub_bytes, record) {
                return Err(NsepError::TrustViolation(format!(
                    "duplicate Ed25519 public key in trust store: `{}` ({:?}/{:?}/{}) conflicts with `{}` ({:?}/{:?}/{})",
                    existing.key_id,
                    existing.domain,
                    existing.role,
                    existing.entity_id,
                    record.key_id,
                    record.domain,
                    record.role,
                    record.entity_id,
                )));
            }
        }
        Ok(())
    }

    /// Parses and centrally validates a `TrustStore` from JSON bytes using [`ResourceLimits::default`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_json_bytes_with_limits(bytes, &ResourceLimits::default())
    }

    /// Parses and centrally validates a `TrustStore` from JSON bytes within `limits`.
    pub fn from_json_bytes_with_limits(bytes: &[u8], limits: &ResourceLimits) -> Result<Self> {
        limits.validate()?;
        if bytes.len() > limits.max_trust_store_bytes {
            return Err(NsepError::TrustViolation(format!(
                "TrustStore JSON input exceeds maximum allowed size ({} bytes)",
                limits.max_trust_store_bytes
            )));
        }
        let raw: RawTrustStore = serde_json::from_slice(bytes)
            .map_err(|e| NsepError::TrustViolation(format!("malformed TrustStore JSON: {e}")))?;
        let store = Self::from(raw);
        store.validate()?;
        Ok(store)
    }

    /// Loads and centrally validates a `TrustStore` from a JSON file using [`ResourceLimits::default`].
    pub fn load_from_path(path: &Path) -> Result<Self> {
        Self::load_from_path_with_limits(path, &ResourceLimits::default())
    }

    /// Loads and validates a `TrustStore` while returning an RAII [`LockedTrustStore`] guard that
    /// holds the Level-0 `Shared` `TsLock` continuously until dropped.
    ///
    /// Keeping this guard alive across enclave operations (`TsLock(0) -> L1(1) -> L2(2) -> L3(3)`)
    /// prevents concurrent `TrustStore` updates from invalidating an in-flight snapshot.
    pub fn open_locked(path: &Path) -> Result<LockedTrustStore> {
        Self::open_locked_with_limits(path, &ResourceLimits::default())
    }

    /// Bounded variant of [`Self::open_locked`].
    pub fn open_locked_with_limits(
        path: &Path,
        limits: &ResourceLimits,
    ) -> Result<LockedTrustStore> {
        limits.validate()?;
        validate_output_target_and_ancestors_nofollow(path)?;
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let lock_path = trust_store_lock_path(path)?;
                let guard = match std::fs::symlink_metadata(&lock_path) {
                    Ok(_) => acquire_trust_store_read_lock(path, default_lock_wait())?,
                    Err(le) if le.kind() == std::io::ErrorKind::NotFound => None,
                    Err(le) => return Err(NsepError::Io(le)),
                };
                let store = Self::load_from_path_unlocked_inner(path, limits)?;
                return Ok(LockedTrustStore {
                    store,
                    _guard: guard,
                });
            }
            Err(e) => return Err(NsepError::Io(e)),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(NsepError::UnsafePath(format!(
                        "TrustStore path `{}` must be a regular non-symlink file",
                        path.display()
                    )));
                }
            }
        }
        let guard = acquire_trust_store_read_lock(path, default_lock_wait())?;
        let store = Self::load_from_path_unlocked_inner(path, limits)?;
        Ok(LockedTrustStore {
            store,
            _guard: guard,
        })
    }

    /// Loads and centrally validates a `TrustStore` from a JSON file cleanly within `limits`
    /// under a shared OS advisory lock (when the lock exists or directory is writable).
    pub fn load_from_path_with_limits(path: &Path, limits: &ResourceLimits) -> Result<Self> {
        Ok(Self::open_locked_with_limits(path, limits)?.into_inner())
    }

    pub(crate) fn load_from_path_locked(
        _lock: &TrustStoreLockGuard,
        path: &Path,
        limits: &ResourceLimits,
    ) -> Result<Self> {
        limits.validate()?;
        Self::load_from_path_unlocked_inner(path, limits)
    }

    fn load_from_path_unlocked_inner(path: &Path, limits: &ResourceLimits) -> Result<Self> {
        let bytes = read_bounded_regular_file_nofollow(
            path,
            limits.max_trust_store_bytes,
            BoundedReadKind::TrustStore,
        )?;
        Self::from_json_bytes_with_limits(&bytes, limits)
    }

    /// Loads an existing offline `TrustStore` under an already-held exclusive lock if `path` exists
    /// as a regular file, or returns an empty `TrustStore` if `path` does not exist yet.
    pub(crate) fn load_or_init_for_update_locked(
        lock: &TrustStoreLockGuard,
        path: &Path,
    ) -> Result<Self> {
        validate_output_target_and_ancestors_nofollow(path)?;
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(NsepError::Io(e)),
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(NsepError::UnsafePath(format!(
                        "TrustStore path `{}` must be a regular non-symlink file",
                        path.display()
                    )));
                }
                Self::load_from_path_locked(lock, path, &ResourceLimits::default())
            }
        }
    }

    pub(crate) fn save_to_path_locked(
        &self,
        _lock: &TrustStoreLockGuard,
        path: &Path,
    ) -> Result<()> {
        self.validate()?;
        let json = serde_json::to_vec_pretty(self)?;
        let max_bytes = ResourceLimits::default().max_trust_store_bytes;
        if json.len() > max_bytes {
            return Err(NsepError::TrustViolation(format!(
                "serialized TrustStore exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        write_public_export_nofollow(path, &json, true)?;
        Ok(())
    }

    /// Validates and atomically persists the `TrustStore` as pretty public JSON (`0o644` on Unix)
    /// under an exclusive advisory lock, creating missing non-symlink parent directories when
    /// needed and refusing symlinks and non-regular targets.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        self.validate()?;
        validate_output_target_and_ancestors_nofollow(path)?;
        let json = serde_json::to_vec_pretty(self)?;
        let max_bytes = ResourceLimits::default().max_trust_store_bytes;
        if json.len() > max_bytes {
            return Err(NsepError::TrustViolation(format!(
                "serialized TrustStore exceeds maximum allowed size ({max_bytes} bytes)"
            )));
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        prepare_output_parent_nofollow(parent, ParentDirPolicy::CreateSafe { owner_only: false })?;
        let lock = acquire_trust_store_write_lock(path, default_lock_wait())?;
        self.save_to_path_locked(&lock, path)
    }

    /// Executes an atomic cross-process locked read-modify-write update on the `TrustStore`
    /// stored at `path` (creating a new store if `path` does not exist yet).
    pub fn update_at_path<F>(path: &Path, mut updater: F) -> Result<Self>
    where
        F: FnMut(&mut TrustStore) -> Result<()>,
    {
        validate_output_target_and_ancestors_nofollow(path)?;
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(NsepError::UnsafePath(format!(
                    "TrustStore path `{}` must be a regular non-symlink file",
                    path.display()
                )));
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(NsepError::Io(e)),
            _ => {}
        }
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        prepare_output_parent_nofollow(parent, ParentDirPolicy::CreateSafe { owner_only: false })?;
        let lock = acquire_trust_store_write_lock(path, default_lock_wait())?;
        let mut store = Self::load_or_init_for_update_locked(&lock, path)?;
        updater(&mut store)?;
        store.save_to_path_locked(&lock, path)?;
        Ok(store)
    }

    /// Registers a role-bound public key after validating all `TrustStore` invariants.
    pub fn add_key(&mut self, record: TrustedKeyRecord) -> Result<()> {
        self.validate()?;
        record.validate()?;
        let new_pub = record.decoded_public_key_bytes()?;
        if self.keys.iter().any(|k| k.key_id == record.key_id) {
            return Err(NsepError::TrustViolation(format!(
                "duplicate key_id `{}` in trust store",
                record.key_id
            )));
        }
        for existing in &self.keys {
            if existing.decoded_public_key_bytes()? == new_pub {
                return Err(NsepError::TrustViolation(format!(
                    "duplicate Ed25519 public key in trust store: `{}` conflicts with `{}`",
                    existing.key_id, record.key_id
                )));
            }
        }
        self.keys.push(record);
        Ok(())
    }

    /// Validates the `TrustStore` and returns active Ed25519 verifiers strictly matching
    /// `domain`, `role`, and optional `entity_id`.
    ///
    /// Fails closed if `self.validate()` fails, if `domain != role.required_domain()`,
    /// or if no matching active keys exist.
    pub fn verifiers_for(
        &self,
        domain: TrustDomain,
        role: KeyRole,
        entity_id: Option<&str>,
    ) -> Result<Vec<(TrustedKeyRecord, Ed25519Verifier)>> {
        self.validate()?;
        if domain != role.required_domain() {
            return Err(NsepError::TrustViolation(format!(
                "invalid domain/role query: {:?} cannot perform {:?}",
                domain, role
            )));
        }
        let mut out = Vec::new();
        for record in &self.keys {
            if !record.active || record.domain != domain || record.role != role {
                continue;
            }
            if let Some(expected_entity) = entity_id {
                if record.entity_id != expected_entity {
                    continue;
                }
            }
            let verifier = record.validate()?;
            out.push((record.clone(), verifier));
        }
        if out.is_empty() {
            return Err(NsepError::TrustViolation(format!(
                "no active trusted keys for domain={domain:?}, role={role:?}, entity={entity_id:?}"
            )));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;

    use super::*;

    fn test_pubkey_b64(seed_byte: u8) -> String {
        let sk = SigningKey::from_bytes(&[seed_byte; 32]);
        STANDARD.encode(sk.verifying_key().to_bytes())
    }

    #[test]
    fn rejects_cross_domain_role_binding() {
        let mut store = TrustStore::new();
        let rec = TrustedKeyRecord {
            key_id: "bad-vendor-approver".to_string(),
            domain: TrustDomain::Vendor,
            role: KeyRole::EnterpriseApproval,
            entity_id: "vendor-a".to_string(),
            public_key_b64: test_pubkey_b64(1),
            active: true,
        };
        let err = store
            .add_key(rec)
            .expect_err("must reject wrong domain/role");
        assert!(matches!(err, NsepError::TrustViolation(_)));
    }

    #[test]
    fn rejects_nectrra_with_vendor_or_enterprise_roles() {
        let rec = TrustedKeyRecord {
            key_id: "nectrra-sneaky".to_string(),
            domain: TrustDomain::Nectrra,
            role: KeyRole::VendorRelease,
            entity_id: "NECTRRA".to_string(),
            public_key_b64: test_pubkey_b64(2),
            active: true,
        };
        assert!(rec.validate().is_err());
    }

    #[test]
    fn rejects_weak_small_order_ed25519_key() {
        // All-zero compressed Edwards point (identity element, order 1) is a weak key.
        let rec = TrustedKeyRecord {
            key_id: "weak-zero-key".to_string(),
            domain: TrustDomain::Vendor,
            role: KeyRole::VendorRelease,
            entity_id: "vendor-a".to_string(),
            public_key_b64: STANDARD.encode([0u8; 32]),
            active: true,
        };
        assert!(matches!(rec.validate(), Err(NsepError::KeyError(_))));
    }
}
