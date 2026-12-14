//! TUF v1.0.37 key representations, multi-algorithm signature verification (`Ed25519` +
//! `ECDSA P-256`), simulated software key custody, and offline multi-party threshold ceremonies.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature as Ed25519Sig, Signer as _, SigningKey, VerifyingKey};
use p256::ecdsa::{
    signature::Verifier as _, Signature as P256Signature, VerifyingKey as P256VerifyingKey,
};
use p256::pkcs8::DecodePublicKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{NsepError, Result};
use crate::fs_safe::{
    read_bounded_regular_file_nofollow, write_public_export_nofollow, BoundedReadKind,
};
use crate::limits::ResourceLimits;
use crate::manifest::{validate_non_empty_identifier, validate_sha256_hex};
use crate::providers::{read_private_key_json_bounded, write_private_key_json_noclobber};
use crate::tuf_repo::{
    canonical_tuf_json_bytes, ensure_unique_strings, sha256_hex_bytes, TufTimestamp,
};
use crate::SIMULATED_MARKER;

/// Format version for local software TUF signing keys (`SIMULATED - NOT FOR PRODUCTION`).
pub const TUF_SOFTWARE_KEY_FORMAT_VERSION: &str = "oort-tuf-key/v1";

/// Format version for inspectable offline multi-party TUF signing requests.
pub const TUF_SIGN_REQUEST_FORMAT_VERSION: &str = "oort-tuf-sign-request/v1";

/// Format version for detached offline TUF signature fragments emitted per keyholder.
pub const TUF_DETACHED_SIG_FORMAT_VERSION: &str = "oort-tuf-sig-fragment/v1";

/// Format version for exported public-only TUF key records (`zero private key material`).
pub const TUF_PUBLIC_KEY_EXPORT_FORMAT_VERSION: &str = "oort-tuf-public-key/v1";

/// Safely reads any bounded TUF JSON artifact (`metadata`, `sign-request`, `sig-fragment`, or public key)
/// without following symlinks.
pub fn read_tuf_json_file_bounded(path: &Path, limits: &ResourceLimits) -> Result<Vec<u8>> {
    limits.validate()?;
    read_bounded_regular_file_nofollow(
        path,
        limits.max_tuf_metadata_bytes,
        BoundedReadKind::TufMetadata,
    )
}

/// Safely publishes a public non-secret TUF JSON artifact (`0o644`, no-follow, atomic publish)
/// via `nsep_core::fs_safe::write_public_export_nofollow`.
pub fn write_tuf_public_json_file(path: &Path, bytes: &[u8], overwrite: bool) -> Result<()> {
    write_public_export_nofollow(path, bytes, overwrite)
}

/// Public-only exported TUF key record safe to share across offline air-gapped keyholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufPublicKeyExport {
    /// Format version (`"oort-tuf-public-key/v1"`).
    pub format_version: String,
    /// Canonical TUF SHA-256 `keyid`.
    pub key_id: String,
    /// Vendor/authority entity identifier bound to this key.
    pub entity_id: String,
    /// Advisory role hint (`root` / `targets` / `snapshot` / `timestamp` / delegated name).
    pub role_hint: String,
    /// Canonical TUF §4.2.2 public key object.
    pub key: TufKeyRecord,
}

impl TufPublicKeyExport {
    /// Builds a public key export record directly from a [`LocalSoftwareTufKey`].
    pub fn from_signing_key(key: &LocalSoftwareTufKey) -> Result<Self> {
        let computed = key.public_key.compute_key_id()?;
        if computed != key.key_id {
            return Err(NsepError::TufInvalid(format!(
                "internal TUF keyid mismatch `{}` != `{computed}`",
                key.key_id
            )));
        }
        Ok(Self {
            format_version: TUF_PUBLIC_KEY_EXPORT_FORMAT_VERSION.to_string(),
            key_id: key.key_id.clone(),
            entity_id: key.entity_id.clone(),
            role_hint: key.role_hint.clone(),
            key: key.public_key.clone(),
        })
    }

    /// Writes this public-only record via atomic symlink-safe public export (`write_public_export_nofollow`).
    pub fn save_to_path(&self, path: &Path, overwrite: bool) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self)?;
        write_tuf_public_json_file(path, &bytes, overwrite)
    }

    /// Reads and validates a public-only TUF key record from disk (verifying canonical `keyid`).
    pub fn load_from_path(path: &Path, limits: &ResourceLimits) -> Result<Self> {
        let raw = read_tuf_json_file_bounded(path, limits)?;
        let parsed: Self = serde_json::from_slice(&raw)?;
        if parsed.format_version != TUF_PUBLIC_KEY_EXPORT_FORMAT_VERSION {
            return Err(NsepError::TufInvalid(format!(
                "unsupported TUF public key export format `{}`",
                parsed.format_version
            )));
        }
        let computed = parsed.key.compute_key_id()?;
        if computed != parsed.key_id {
            return Err(NsepError::TufInvalid(format!(
                "public key export keyid mismatch `{}` != `{computed}`",
                parsed.key_id
            )));
        }
        Ok(parsed)
    }
}

/// TUF §4.2.2 `"keyval"` payload containing the encoded public key material.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufKeyVal {
    /// Encoded public key string:
    /// - `"ed25519"`: 64-char lowercase hex encoding of the 32-byte public key.
    /// - `"ecdsa"` / `"ecdsa-sha2-nistp256"`: SubjectPublicKeyInfo PEM or hex-encoded SEC1 point.
    /// - `"rsa"`: SubjectPublicKeyInfo PEM.
    pub public: String,
    /// Preserved extension fields included during canonical `keyid` computation per TUF §4.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// TUF §4.2.2 public key object inside `root.json` or `targets.json` delegations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TufKeyRecord {
    /// Key type identifier (`"ed25519"`, `"ecdsa"`, `"ecdsa-sha2-nistp256"`, `"rsa"`, etc.).
    pub keytype: String,
    /// Signature scheme (`"ed25519"`, `"ecdsa-sha2-nistp256"`, `"rsassa-pss-sha256"`, etc.).
    pub scheme: String,
    /// Optional legacy compatibility hash-algorithm array (`["sha256", "sha512"]`), preserved for
    /// exact canonical `keyid` computation over reference TUF metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyid_hash_algorithms: Option<Vec<String>>,
    /// Public key value container.
    pub keyval: TufKeyVal,
    /// Unknown JSON attributes preserved verbatim for TUF §4 canonical hashing.
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl TufKeyRecord {
    /// Constructs a canonical TUF v1.0.37 Ed25519 public key record from 32 raw bytes.
    pub fn from_ed25519_bytes(raw_public: &[u8; 32]) -> Result<Self> {
        let vk = VerifyingKey::from_bytes(raw_public)
            .map_err(|e| NsepError::KeyError(format!("invalid Ed25519 public key: {e}")))?;
        if vk.is_weak() {
            return Err(NsepError::KeyError(
                "Ed25519 TUF public key is a weak small-order point".to_string(),
            ));
        }
        Ok(Self {
            keytype: "ed25519".to_string(),
            scheme: "ed25519".to_string(),
            keyid_hash_algorithms: None,
            keyval: TufKeyVal {
                public: hex::encode(raw_public),
                extra: BTreeMap::new(),
            },
            extra: BTreeMap::new(),
        })
    }

    /// Computes the standard TUF §4.2.1 key identifier: `sha256(olpc_cjson(self))`.
    pub fn compute_key_id(&self) -> Result<String> {
        let canonical = canonical_tuf_json_bytes(self)?;
        Ok(sha256_hex_bytes(&canonical))
    }

    /// Validates key material structurally (and cryptographically for supported schemes).
    ///
    /// Note: `"rsa"` keys pass canonical/structural validation for `keyid` auditing; actual RSA
    /// signature verification returns [`NsepError::TufUnsupported`].
    pub fn validate_structure(&self) -> Result<()> {
        if self.keytype.trim().is_empty() || self.scheme.trim().is_empty() {
            return Err(NsepError::TufInvalid(
                "TUF key entry must specify non-empty keytype and scheme".to_string(),
            ));
        }
        if self.keyval.public.trim().is_empty() {
            return Err(NsepError::TufInvalid(
                "TUF key entry has empty keyval.public".to_string(),
            ));
        }
        match (self.keytype.as_str(), self.scheme.as_str()) {
            ("ed25519", "ed25519") => {
                let _ = parse_ed25519_verifying_key(&self.keyval.public)?;
            }
            ("ecdsa" | "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256") => {
                let _ = parse_p256_verifying_key(&self.keyval.public)?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Verifies raw hex signature bytes over `canonical_signed_bytes` for this key's `(keytype, scheme)`.
    ///
    /// Returns:
    /// - `Ok(())` on cryptographic verification pass
    /// - `Err(NsepError::TufInvalid(_))` on malformed or non-verifying signature/key
    /// - `Err(NsepError::TufUnsupported(_))` for unsupported algorithms (e.g. `"rsa"`)
    pub fn verify_signature(&self, canonical_signed_bytes: &[u8], sig_hex: &str) -> Result<()> {
        let sig_bytes = decode_lowercase_hex(sig_hex, "TUF signature")?;
        match (self.keytype.as_str(), self.scheme.as_str()) {
            ("ed25519", "ed25519") => {
                let vk = parse_ed25519_verifying_key(&self.keyval.public)?;
                let arr: [u8; 64] = sig_bytes.try_into().map_err(|v: Vec<u8>| {
                    NsepError::TufInvalid(format!(
                        "Ed25519 signature must be 64 bytes (got {})",
                        v.len()
                    ))
                })?;
                let sig = Ed25519Sig::from_bytes(&arr);
                vk.verify_strict(canonical_signed_bytes, &sig).map_err(|e| {
                    NsepError::TufInvalid(format!("Ed25519 TUF signature verification failed: {e}"))
                })
            }
            ("ecdsa" | "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256") => {
                let vk = parse_p256_verifying_key(&self.keyval.public)?;
                let sig = P256Signature::from_der(&sig_bytes).map_err(|e| {
                    NsepError::TufInvalid(format!("invalid ASN.1 DER ECDSA P-256 signature: {e}"))
                })?;
                vk.verify(canonical_signed_bytes, &sig).map_err(|e| {
                    NsepError::TufInvalid(format!(
                        "ECDSA P-256 TUF signature verification failed: {e}"
                    ))
                })
            }
            (kt, sc) => Err(NsepError::TufUnsupported(format!(
                "TUF signature verification for keytype `{kt}` / scheme `{sc}` is unsupported in Phase 3-A pure-Rust Ed25519+P256 profile"
            ))),
        }
    }
}

fn decode_lowercase_hex(hex_str: &str, label: &str) -> Result<Vec<u8>> {
    if hex_str.is_empty() || (hex_str.len() & 1) != 0 {
        return Err(NsepError::TufInvalid(format!(
            "{label} hex length ({}) must be a non-empty even number",
            hex_str.len()
        )));
    }
    if !hex_str
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(NsepError::TufInvalid(format!(
            "{label} must contain canonical lowercase hexadecimal characters only"
        )));
    }
    hex::decode(hex_str).map_err(|e| NsepError::TufInvalid(format!("invalid {label} hex: {e}")))
}

fn parse_ed25519_verifying_key(public_hex: &str) -> Result<VerifyingKey> {
    if public_hex.len() != 64 {
        return Err(NsepError::TufInvalid(format!(
            "Ed25519 keyval.public must be 64 hex chars (got {})",
            public_hex.len()
        )));
    }
    let raw = decode_lowercase_hex(public_hex, "Ed25519 public key")?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| NsepError::TufInvalid("Ed25519 public key length != 32".to_string()))?;
    let vk = VerifyingKey::from_bytes(&arr)
        .map_err(|e| NsepError::TufInvalid(format!("invalid Ed25519 public key point: {e}")))?;
    if vk.is_weak() {
        return Err(NsepError::TufInvalid(
            "Ed25519 public key is a weak small-order key".to_string(),
        ));
    }
    Ok(vk)
}

fn parse_p256_verifying_key(public: &str) -> Result<P256VerifyingKey> {
    if public.trim_start().starts_with("-----BEGIN ") {
        P256VerifyingKey::from_public_key_pem(public.trim())
            .map_err(|e| NsepError::TufInvalid(format!("invalid PEM ECDSA P-256 public key: {e}")))
    } else {
        let sec1 = decode_lowercase_hex(public, "ECDSA P-256 SEC1 public key")?;
        P256VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|e| NsepError::TufInvalid(format!("invalid SEC1 ECDSA P-256 public key: {e}")))
    }
}

/// TUF §4.2.1 signature object inside metadata `"signatures"` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufSignatureEntry {
    /// Lowercase 64-char SHA-256 hex key identifier matching canonical public key hash.
    pub keyid: String,
    /// Lowercase hex signature over `olpc_cjson(signed)`.
    pub sig: String,
}

impl TufSignatureEntry {
    /// Validates formatting of `keyid` and `sig`.
    pub fn validate_format(&self) -> Result<()> {
        validate_sha256_hex(&self.keyid)
            .map_err(|e| NsepError::TufInvalid(format!("invalid signature keyid: {e}")))?;
        let _ = decode_lowercase_hex(&self.sig, "signature sig")?;
        Ok(())
    }
}

/// Persisted JSON layout for a simulated local TUF Ed25519 signing key (`oort-tuf-key/v1`).
///
/// **SIMULATED - NOT FOR PRODUCTION**: private key material is stored in owner-only (`0o600`)
/// JSON for software testing and offline demo ceremonies; replace with HSM/PKCS#11 in Phase 3.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct LocalSoftwareTufKeyFile {
    format_version: String,
    notice: String,
    entity_id: String,
    role_hint: String,
    key_id: String,
    #[zeroize(skip)]
    public_key: TufKeyRecord,
    secret_seed_b64: String,
}

/// In-memory simulated software Ed25519 key used exclusively for TUF repository signing.
///
/// Explicitly distinct from [`crate::trust::TrustedKeyRecord`] / [`crate::trust::KeyRole`] NSEP
/// custody providers so TUF signing keys cannot masquerade as NSEP capsule/policy keys.
#[derive(Clone)]
pub struct LocalSoftwareTufKey {
    entity_id: String,
    role_hint: String,
    key_id: String,
    public_key: TufKeyRecord,
    signing_key: SigningKey,
}

impl fmt::Debug for LocalSoftwareTufKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalSoftwareTufKey")
            .field("entity_id", &self.entity_id)
            .field("role_hint", &self.role_hint)
            .field("key_id", &self.key_id)
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl LocalSoftwareTufKey {
    /// Generates a fresh Ed25519 TUF signing key using OS randomness (`getrandom`).
    pub fn generate(entity_id: impl Into<String>, role_hint: impl Into<String>) -> Result<Self> {
        let entity_id = entity_id.into();
        let role_hint = role_hint.into();
        validate_non_empty_identifier("entity_id", &entity_id)
            .map_err(|e| NsepError::KeyError(format!("invalid TUF key entity_id: {e}")))?;
        validate_tuf_role_hint(&role_hint)?;

        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)
            .map_err(|e| NsepError::KeyError(format!("OS CSPRNG failed: {e}")))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_bytes = signing_key.verifying_key().to_bytes();
        let public_key = TufKeyRecord::from_ed25519_bytes(&pub_bytes)?;
        let key_id = public_key.compute_key_id()?;
        Ok(Self {
            entity_id,
            role_hint,
            key_id,
            public_key,
            signing_key,
        })
    }

    /// Loads a simulated TUF key from an owner-only (`0o600` on Unix) no-follow JSON file.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let key_file: Zeroizing<LocalSoftwareTufKeyFile> = read_private_key_json_bounded(
            path,
            ResourceLimits::default().max_tuf_key_file_bytes,
            "TUF private key file",
        )?;
        if key_file.format_version != TUF_SOFTWARE_KEY_FORMAT_VERSION {
            return Err(NsepError::KeyError(format!(
                "unsupported TUF key format_version `{}` (expected `{TUF_SOFTWARE_KEY_FORMAT_VERSION}`)",
                key_file.format_version
            )));
        }
        validate_non_empty_identifier("entity_id", &key_file.entity_id)
            .map_err(|e| NsepError::KeyError(format!("invalid entity_id in TUF key: {e}")))?;
        validate_tuf_role_hint(&key_file.role_hint)?;
        let raw_seed =
            Zeroizing::new(STANDARD.decode(&key_file.secret_seed_b64).map_err(|_| {
                NsepError::KeyError("invalid base64 secret seed in TUF key".into())
            })?);
        if raw_seed.len() != 32 {
            return Err(NsepError::KeyError(format!(
                "TUF key secret_seed_b64 must decode to 32 bytes (got {})",
                raw_seed.len()
            )));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw_seed);
        let signing_key = SigningKey::from_bytes(&seed);
        let expected_pub =
            TufKeyRecord::from_ed25519_bytes(&signing_key.verifying_key().to_bytes())?;
        if expected_pub != key_file.public_key {
            return Err(NsepError::KeyError(
                "TUF key file public_key does not match private seed".to_string(),
            ));
        }
        let computed_key_id = expected_pub.compute_key_id()?;
        if computed_key_id != key_file.key_id {
            return Err(NsepError::KeyError(format!(
                "TUF key file key_id `{}` does not match canonical SHA-256 keyid `{computed_key_id}`",
                key_file.key_id
            )));
        }
        Ok(Self {
            entity_id: key_file.entity_id.clone(),
            role_hint: key_file.role_hint.clone(),
            key_id: computed_key_id,
            public_key: expected_pub,
            signing_key,
        })
    }

    /// Saves this simulated software key to a brand-new `0o600` no-follow JSON file without clobbering.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        let key_file = Zeroizing::new(LocalSoftwareTufKeyFile {
            format_version: TUF_SOFTWARE_KEY_FORMAT_VERSION.to_string(),
            notice: format!(
                "{SIMULATED_MARKER}: plaintext local TUF signing key; replace with HSM/PKCS#11 in Phase 3"
            ),
            entity_id: self.entity_id.clone(),
            role_hint: self.role_hint.clone(),
            key_id: self.key_id.clone(),
            public_key: self.public_key.clone(),
            secret_seed_b64: STANDARD.encode(self.signing_key.as_bytes()),
        });
        write_private_key_json_noclobber(path, &key_file)
    }

    /// Returns the canonical SHA-256 TUF `keyid` (`hexdigest(sha256(cjson(public_key)))`).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Returns the vendor entity identifier bound to this key.
    pub fn entity_id(&self) -> &str {
        &self.entity_id
    }

    /// Returns the advisory role hint stored with this key (`root`, `targets`, `snapshot`, `timestamp`).
    pub fn role_hint(&self) -> &str {
        &self.role_hint
    }

    /// Returns the TUF v1.0.37 public key representation.
    pub fn public_key_record(&self) -> &TufKeyRecord {
        &self.public_key
    }

    /// Signs exact canonical TUF metadata payload bytes using Ed25519 and returns lowercase hex signature.
    pub fn sign_canonical_bytes(&self, canonical_payload: &[u8]) -> TufSignatureEntry {
        let sig = self.signing_key.sign(canonical_payload);
        TufSignatureEntry {
            keyid: self.key_id.clone(),
            sig: hex::encode(sig.to_bytes()),
        }
    }
}

fn validate_tuf_role_hint(role_hint: &str) -> Result<()> {
    match role_hint {
        "root" | "targets" | "snapshot" | "timestamp" | "delegation" => Ok(()),
        _ => Err(NsepError::KeyError(format!(
            "invalid TUF role hint `{role_hint}` (expected root, targets, snapshot, timestamp, or delegation)"
        ))),
    }
}

/// Offline multi-party TUF signing request prepared for distribution to separated keyholders.
///
/// Allows `M-of-N` threshold signing without assembling all private keys onto one host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufSigningRequest {
    /// Request schema identifier (`"oort-tuf-sign-request/v1"`).
    pub format_version: String,
    /// Honest software simulation notice.
    pub simulated_notice: String,
    /// Optional logical repository identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
    /// TUF role (`"root"`, `"targets"`, `"snapshot"`, `"timestamp"`, or delegated role name).
    pub role: String,
    /// Metadata integer version (`>= 1`).
    pub version: u32,
    /// Expiration timestamp (`"YYYY-MM-DDTHH:MM:SSZ"`).
    pub expires: String,
    /// Consistent snapshot flag (`Some(bool)` for `root`, `None` otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistent_snapshot: Option<bool>,
    /// Required signature threshold (`>= 1`).
    pub threshold: u32,
    /// Authorized TUF `keyid`s permitted to sign this ceremony request.
    pub authorized_key_ids: Vec<String>,
    /// SHA-256 hex digest of `canonical_payload_b64` bytes.
    pub canonical_payload_sha256: String,
    /// Standard base64 encoding of the exact OLPC canonical JSON `"signed"` bytes to sign.
    pub canonical_payload_b64: String,
}

/// Detached offline signature fragment generated by a single keyholder over a [`TufSigningRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufDetachedSignature {
    /// Fragment schema identifier (`"oort-tuf-sig-fragment/v1"`).
    pub format_version: String,
    /// Honest software simulation notice.
    pub simulated_notice: String,
    /// Repository identifier copied from the signing request (if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_id: Option<String>,
    /// TUF role bound by this fragment.
    pub role: String,
    /// Metadata integer version bound by this fragment.
    pub version: u32,
    /// Exact SHA-256 hex digest of the canonical payload signed.
    pub canonical_payload_sha256: String,
    /// Canonical TUF `keyid` of the signing keyholder.
    pub key_id: String,
    /// Lowercase hex signature produced by `key_id`.
    pub sig_hex: String,
}

/// Prepares an inspectable [`TufSigningRequest`] from an unsigned TUF metadata envelope or bare `"signed"` object.
pub fn prepare_tuf_signing_request(
    repository_id: Option<&str>,
    unsigned_or_signed_json: &[u8],
    threshold: u32,
    authorized_key_ids: &[String],
) -> Result<TufSigningRequest> {
    if threshold < 1 || authorized_key_ids.is_empty() {
        return Err(NsepError::TufInvalid(
            "TUF signing request requires threshold >= 1 and at least one authorized keyid"
                .to_string(),
        ));
    }
    ensure_unique_strings(authorized_key_ids, "authorized_key_ids")?;
    for kid in authorized_key_ids {
        validate_sha256_hex(kid)
            .map_err(|e| NsepError::TufInvalid(format!("invalid authorized keyid: {e}")))?;
    }
    if (threshold as usize) > authorized_key_ids.len() {
        return Err(NsepError::TufInvalid(format!(
            "TUF threshold {threshold} exceeds distinct authorized key count {}",
            authorized_key_ids.len()
        )));
    }

    let signed_val = extract_signed_value_json(unsigned_or_signed_json)?;
    let role = signed_val
        .get("_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| NsepError::TufInvalid("TUF signed object missing string `_type`".into()))?
        .to_string();
    let version_u64 = signed_val
        .get("version")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            NsepError::TufInvalid("TUF signed object missing integer `version`".into())
        })?;
    let version = u32::try_from(version_u64).map_err(|_| {
        NsepError::TufInvalid(format!(
            "TUF metadata version {version_u64} exceeds u32::MAX"
        ))
    })?;
    if version == 0 {
        return Err(NsepError::TufInvalid(
            "TUF metadata version must be >= 1".to_string(),
        ));
    }
    let expires = signed_val
        .get("expires")
        .and_then(|v| v.as_str())
        .ok_or_else(|| NsepError::TufInvalid("TUF signed object missing string `expires`".into()))?
        .to_string();
    let _ = TufTimestamp::parse_rfc3339_utc(&expires)?;
    let consistent_snapshot = if role == "root" {
        Some(
            signed_val
                .get("consistent_snapshot")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        )
    } else {
        None
    };

    let canonical_bytes = canonical_tuf_json_bytes(&signed_val)?;
    let canonical_payload_sha256 = sha256_hex_bytes(&canonical_bytes);

    Ok(TufSigningRequest {
        format_version: TUF_SIGN_REQUEST_FORMAT_VERSION.to_string(),
        simulated_notice: format!("{SIMULATED_MARKER}: offline software TUF signing ceremony"),
        repository_id: repository_id.map(ToOwned::to_owned),
        role,
        version,
        expires,
        consistent_snapshot,
        threshold,
        authorized_key_ids: authorized_key_ids.to_vec(),
        canonical_payload_sha256,
        canonical_payload_b64: STANDARD.encode(&canonical_bytes),
    })
}

/// Validates a [`TufSigningRequest`] and signs its canonical payload with one offline [`LocalSoftwareTufKey`].
pub fn sign_tuf_request_with_key(
    request: &TufSigningRequest,
    key: &LocalSoftwareTufKey,
    require_role_match: bool,
) -> Result<TufDetachedSignature> {
    if request.format_version != TUF_SIGN_REQUEST_FORMAT_VERSION {
        return Err(NsepError::TufInvalid(format!(
            "unsupported signing request format `{}`",
            request.format_version
        )));
    }
    if !request
        .authorized_key_ids
        .iter()
        .any(|kid| kid == key.key_id())
    {
        return Err(NsepError::TrustViolation(format!(
            "TUF key `{}` is not authorized in signing request authorized_key_ids for role `{}`",
            key.key_id(),
            request.role
        )));
    }
    if require_role_match && key.role_hint() != request.role && request.role != "targets" {
        return Err(NsepError::TrustViolation(format!(
            "TUF key `{}` role_hint `{}` does not match requested role `{}`",
            key.key_id(),
            key.role_hint(),
            request.role
        )));
    }
    let payload_bytes = STANDARD
        .decode(&request.canonical_payload_b64)
        .map_err(|e| {
            NsepError::TufInvalid(format!("invalid base64 in signing request payload: {e}"))
        })?;
    let actual_sha = sha256_hex_bytes(&payload_bytes);
    if actual_sha != request.canonical_payload_sha256 {
        return Err(NsepError::TufInvalid(format!(
            "signing request payload digest mismatch: declared `{}`, actual `{actual_sha}`",
            request.canonical_payload_sha256
        )));
    }
    let parsed: serde_json::Value = serde_json::from_slice(&payload_bytes).map_err(|e| {
        NsepError::TufInvalid(format!(
            "malformed canonical JSON inside signing request: {e}"
        ))
    })?;
    let recanonical = canonical_tuf_json_bytes(&parsed)?;
    if recanonical != payload_bytes {
        return Err(NsepError::TufInvalid(
            "signing request payload is not canonical OLPC JSON".to_string(),
        ));
    }
    if parsed.get("_type").and_then(|v| v.as_str()) != Some(request.role.as_str())
        || parsed.get("version").and_then(|v| v.as_u64()) != Some(u64::from(request.version))
        || parsed.get("expires").and_then(|v| v.as_str()) != Some(request.expires.as_str())
    {
        return Err(NsepError::TufInvalid(
            "signing request summary fields disagree with embedded canonical TUF metadata".into(),
        ));
    }

    let sig_entry = key.sign_canonical_bytes(&payload_bytes);
    Ok(TufDetachedSignature {
        format_version: TUF_DETACHED_SIG_FORMAT_VERSION.to_string(),
        simulated_notice: format!("{SIMULATED_MARKER}: offline software detached TUF signature"),
        repository_id: request.repository_id.clone(),
        role: request.role.clone(),
        version: request.version,
        canonical_payload_sha256: actual_sha,
        key_id: sig_entry.keyid,
        sig_hex: sig_entry.sig,
    })
}

/// Combines and verifies detached keyholder signatures against authorized public keys and threshold,
/// producing final canonical TUF `{ "signatures": [...], "signed": ... }` JSON bytes.
pub fn collect_tuf_detached_signatures(
    unsigned_or_signed_json: &[u8],
    authorized_keys: &BTreeMap<String, TufKeyRecord>,
    authorized_key_ids: &[String],
    threshold: u32,
    fragments: &[TufDetachedSignature],
) -> Result<Vec<u8>> {
    if threshold < 1 {
        return Err(NsepError::TufInvalid(
            "TUF signature threshold must be >= 1".to_string(),
        ));
    }
    ensure_unique_strings(authorized_key_ids, "authorized_key_ids")?;
    let signed_val = extract_signed_value_json(unsigned_or_signed_json)?;
    let role = signed_val
        .get("_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| NsepError::TufInvalid("signed TUF object missing `_type`".into()))?
        .to_string();
    let version = signed_val
        .get("version")
        .and_then(|v| v.as_u64())
        .and_then(|v| u32::try_from(v).ok())
        .ok_or_else(|| NsepError::TufInvalid("signed TUF object missing u32 `version`".into()))?;

    let canonical_payload = canonical_tuf_json_bytes(&signed_val)?;
    let payload_sha256 = sha256_hex_bytes(&canonical_payload);

    let auth_set: BTreeSet<&str> = authorized_key_ids.iter().map(String::as_str).collect();
    let mut seen_signers = BTreeSet::new();
    let mut verified_entries: Vec<TufSignatureEntry> = Vec::new();

    for frag in fragments {
        if frag.format_version != TUF_DETACHED_SIG_FORMAT_VERSION {
            return Err(NsepError::TufInvalid(format!(
                "unsupported detached signature format `{}`",
                frag.format_version
            )));
        }
        if frag.role != role
            || frag.version != version
            || frag.canonical_payload_sha256 != payload_sha256
        {
            return Err(NsepError::TufInvalid(format!(
                "detached signature from `{}` does not match metadata (role `{}` v{}, digest `{payload_sha256}`)",
                frag.key_id, role, version
            )));
        }
        if !seen_signers.insert(frag.key_id.as_str()) {
            return Err(NsepError::TufInvalid(format!(
                "duplicate detached signature from keyid `{}` rejected (TUF §4.2.1)",
                frag.key_id
            )));
        }
        if !auth_set.contains(frag.key_id.as_str()) {
            return Err(NsepError::TrustViolation(format!(
                "detached signature keyid `{}` is not authorized for role `{role}`",
                frag.key_id
            )));
        }
        let key_rec = authorized_keys.get(&frag.key_id).ok_or_else(|| {
            NsepError::TrustViolation(format!(
                "authorized keyid `{}` missing from public key dictionary",
                frag.key_id
            ))
        })?;
        let computed = key_rec.compute_key_id()?;
        if computed != frag.key_id {
            return Err(NsepError::TufInvalid(format!(
                "public key keyid mismatch `{}` != `{computed}`",
                frag.key_id
            )));
        }
        key_rec.verify_signature(&canonical_payload, &frag.sig_hex)?;
        verified_entries.push(TufSignatureEntry {
            keyid: frag.key_id.clone(),
            sig: frag.sig_hex.clone(),
        });
    }

    if (verified_entries.len() as u32) < threshold {
        return Err(NsepError::TufInvalid(format!(
            "insufficient detached signatures for `{role}`: verified {} distinct keys, threshold requires {threshold}",
            verified_entries.len()
        )));
    }

    verified_entries.sort_by(|a, b| a.keyid.cmp(&b.keyid));
    let envelope = serde_json::json!({
        "signatures": verified_entries,
        "signed": signed_val,
    });
    Ok(serde_json::to_vec_pretty(&envelope)?)
}

/// Combines and verifies detached keyholder signatures for a rotated `root` (`version >= 2`),
/// requiring BOTH the prior root threshold against `prior_root_keys` AND the new root threshold
/// against the new `root` key dictionary embedded in `next_root_raw_json`.
pub fn collect_tuf_rotated_root_signatures(
    prior_root_keys: &BTreeMap<String, TufKeyRecord>,
    prior_root_key_ids: &[String],
    prior_threshold: u32,
    next_root_raw_json: &[u8],
    fragments: &[TufDetachedSignature],
) -> Result<Vec<u8>> {
    if prior_threshold < 1 {
        return Err(NsepError::TufInvalid(
            "prior root signature threshold must be >= 1".to_string(),
        ));
    }
    ensure_unique_strings(prior_root_key_ids, "prior_root_key_ids")?;
    let signed_val = extract_signed_value_json(next_root_raw_json)?;
    let next_root: crate::tuf_repo::metadata::TufRootMetadata =
        serde_json::from_value(signed_val.clone())?;
    let _ = next_root.validate()?;

    let canonical_payload = canonical_tuf_json_bytes(&signed_val)?;
    let payload_sha256 = sha256_hex_bytes(&canonical_payload);

    let prior_auth: BTreeSet<&str> = prior_root_key_ids.iter().map(String::as_str).collect();
    let next_auth: BTreeSet<&str> = next_root
        .roles
        .root
        .keyids
        .iter()
        .map(String::as_str)
        .collect();
    let mut prior_verified = BTreeSet::new();
    let mut next_verified = BTreeSet::new();
    let mut verified_map: BTreeMap<String, TufSignatureEntry> = BTreeMap::new();

    for frag in fragments {
        if frag.format_version != TUF_DETACHED_SIG_FORMAT_VERSION {
            return Err(NsepError::TufInvalid(format!(
                "unsupported detached signature format `{}`",
                frag.format_version
            )));
        }
        if frag.role != "root"
            || frag.version != next_root.version
            || frag.canonical_payload_sha256 != payload_sha256
        {
            return Err(NsepError::TufInvalid(format!(
                "detached signature from `{}` does not match root v{} (digest `{payload_sha256}`)",
                frag.key_id, next_root.version
            )));
        }
        if verified_map.contains_key(&frag.key_id) {
            return Err(NsepError::TufInvalid(format!(
                "duplicate detached signature from keyid `{}` rejected (TUF §4.2.1)",
                frag.key_id
            )));
        }
        let in_prior = prior_auth.contains(frag.key_id.as_str());
        let in_next = next_auth.contains(frag.key_id.as_str());
        if !in_prior && !in_next {
            return Err(NsepError::TrustViolation(format!(
                "detached signature keyid `{}` is not authorized by prior or new root role",
                frag.key_id
            )));
        }
        if in_prior {
            let prior_rec = prior_root_keys.get(&frag.key_id).ok_or_else(|| {
                NsepError::TrustViolation(format!(
                    "prior root keyid `{}` missing from prior root key dictionary",
                    frag.key_id
                ))
            })?;
            let computed = prior_rec.compute_key_id()?;
            if computed != frag.key_id {
                return Err(NsepError::TufInvalid(format!(
                    "prior public key keyid mismatch `{}` != `{computed}`",
                    frag.key_id
                )));
            }
            prior_rec.verify_signature(&canonical_payload, &frag.sig_hex)?;
            prior_verified.insert(frag.key_id.clone());
        }
        if in_next {
            let next_rec = next_root.keys.get(&frag.key_id).ok_or_else(|| {
                NsepError::TrustViolation(format!(
                    "new root keyid `{}` missing from new root key dictionary",
                    frag.key_id
                ))
            })?;
            let computed = next_rec.compute_key_id()?;
            if computed != frag.key_id {
                return Err(NsepError::TufInvalid(format!(
                    "new public key keyid mismatch `{}` != `{computed}`",
                    frag.key_id
                )));
            }
            next_rec.verify_signature(&canonical_payload, &frag.sig_hex)?;
            next_verified.insert(frag.key_id.clone());
        }
        verified_map.insert(
            frag.key_id.clone(),
            TufSignatureEntry {
                keyid: frag.key_id.clone(),
                sig: frag.sig_hex.clone(),
            },
        );
    }

    if (prior_verified.len() as u32) < prior_threshold {
        return Err(NsepError::TufInvalid(format!(
            "insufficient prior-root detached signatures for root rotation v{}: verified {}, required {prior_threshold}",
            next_root.version,
            prior_verified.len()
        )));
    }
    if (next_verified.len() as u32) < next_root.roles.root.threshold {
        return Err(NsepError::TufInvalid(format!(
            "insufficient new-root detached signatures for root rotation v{}: verified {}, required {}",
            next_root.version,
            next_verified.len(),
            next_root.roles.root.threshold
        )));
    }

    let verified_entries: Vec<TufSignatureEntry> = verified_map.into_values().collect();
    let envelope = serde_json::json!({
        "signatures": verified_entries,
        "signed": signed_val,
    });
    Ok(serde_json::to_vec_pretty(&envelope)?)
}

pub(crate) fn extract_signed_value_json(raw: &[u8]) -> Result<serde_json::Value> {
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| NsepError::TufInvalid(format!("malformed TUF JSON payload: {e}")))?;
    if let Some(signed) = val.get("signed") {
        if !signed.is_object() {
            return Err(NsepError::TufInvalid(
                "TUF envelope `signed` field must be a JSON object".to_string(),
            ));
        }
        Ok(signed.clone())
    } else if val.is_object() && val.get("_type").is_some() {
        Ok(val)
    } else {
        Err(NsepError::TufInvalid(
            "expected signed TUF metadata envelope (`signed`) or bare metadata object (`_type`)"
                .to_string(),
        ))
    }
}
