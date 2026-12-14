//! Phase 2-B Sealed Capsule cryptography, HPKE DEK wrapping, HKDF subkey derivation,
//! and bounded chunked streaming AEAD (`nsep/v0.2`).
//!
//! Cryptographic selection (ADR 0004):
//! - Key-wrapping KEM / KDF / AEAD: RFC 9180 HPKE Base mode using `DHKEM(X25519, HKDF-SHA256)`,
//!   `HKDF-SHA256`, and `ChaCha20Poly1305`.
//! - Key derivation: `HKDF-SHA256` deriving independent 256-bit subkeys per payload and for the
//!   encrypted plaintext digest table from the fresh OS-CSPRNG 256-bit capsule DEK and salt.
//! - Payload AEAD: `XChaCha20Poly1305` wrapped in Rogaway/McGrew OAE2 `StreamBE32` over bounded
//!   streaming chunks, preventing chunk reordering, truncation, insertion, and ciphertext swapping.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use aead_stream::{DecryptorBE32, EncryptorBE32, StreamBE32};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use hpke::{
    aead::ChaCha20Poly1305 as HpkeChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256,
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::cbor::{from_canonical_cbor, sha256_prefixed, to_canonical_cbor};
use crate::error::{NsepError, Result};
use crate::fs_safe::{
    ensure_dir_nofollow, hash_opened_file_chunked, open_regular_file_path_nofollow,
    set_staged_file_permissions, sync_dir_nofollow,
};
use crate::limits::{
    checked_accumulate_payload_bytes, validate_single_payload_size, ResourceLimits,
};
use crate::manifest::{
    normalize_relative_path, validate_non_empty_identifier, validate_sha256_hex,
    ExecutionRequirements,
};
use crate::trust::{RecipientKeyStatus, TrustDomain, TrustedRecipientKeyRecord};

/// Protocol version identifier for NSEP Phase 2-B/2-C Sealed & Supply-Chain Capsules.
pub const NSEP_PROTOCOL_VERSION_V0_2: &str = "nsep/v0.2";

/// Explicit cipher suite identifier for `nsep/v0.2` payload & envelope sealing.
pub const SEALING_CIPHER_SUITE_HPKE_XCHACHA20: &str =
    "hpke-x25519-hkdf-sha256-chacha20poly1305+hkdf-sha256+xchacha20poly1305-stream-be32";

/// Explicit recipient key-wrapping algorithm identifier (RFC 9180 HPKE Base mode).
pub const RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA: &str = "hpke-x25519-hkdf-sha256-chacha20poly1305";

/// Nonce prefix length in bytes for `StreamBE32<XChaCha20Poly1305>` (`24 - 5 = 19` bytes).
pub const STREAM_NONCE_PREFIX_BYTES: usize = 19;

/// Full nonce length in bytes for `XChaCha20Poly1305` digest-table encryption.
pub const DIGEST_TABLE_NONCE_BYTES: usize = 24;

/// Per-chunk Poly1305 authentication tag overhead in bytes.
pub const AEAD_TAG_BYTES: u64 = 16;

type HpkeEncappedKey = <X25519HkdfSha256 as KemTrait>::EncappedKey;
type HpkePrivateKey = <X25519HkdfSha256 as KemTrait>::PrivateKey;
type HpkePublicKey = <X25519HkdfSha256 as KemTrait>::PublicKey;

/// Known low-order / non-canonical X25519 Curve25519 u-coordinates (after masking bit 255)
/// rejected to guard against small-subgroup / degenerate keys.
const X25519_LOW_ORDER_POINTS: [[u8; 32]; 7] = [
    // 0
    [0u8; 32],
    // 1
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    // e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    // 5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eede7f44500 (bit 255 masked)
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xed, 0xe7, 0xf4,
        0x45, 0x00,
    ],
    // p - 1 = 0xecff...7f
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p = 0xedff...7f
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    // p + 1 = 0xeeff...7f
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Validates raw 32-byte X25519 recipient public key bytes, rejecting all-zero and known
/// low-order Curve25519 small-subgroup points in constant time.
pub fn validate_x25519_public_key_bytes(pk: &[u8; 32]) -> Result<()> {
    let mut masked = *pk;
    masked[31] &= 0x7f;
    let mut is_bad = 0u8;
    for bad in &X25519_LOW_ORDER_POINTS {
        is_bad |= u8::from(ct_bytes_eq(&masked, bad));
    }
    if is_bad != 0 {
        return Err(NsepError::KeyError(
            "X25519 public key is all-zero or a low-order small-subgroup point".to_string(),
        ));
    }
    Ok(())
}

/// Derives an X25519 recipient `(secret_bytes, public_bytes)` pair using the OS CSPRNG
/// (`getrandom`), returning secret key material wrapped in [`Zeroizing`].
pub fn generate_x25519_keypair() -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    let ikm = generate_random_bytes::<32>()?;
    let (sk, pk) = X25519HkdfSha256::derive_keypair(&*ikm);
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    let mut raw_sk = sk.to_bytes();
    sk_bytes.copy_from_slice(raw_sk.as_slice());
    raw_sk.as_mut_slice().zeroize();

    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(pk.to_bytes().as_slice());
    validate_x25519_public_key_bytes(&pk_bytes)?;
    Ok((sk_bytes, pk_bytes))
}

/// Computes the canonical X25519 public key corresponding to a 32-byte X25519 secret scalar.
pub fn x25519_public_key_from_secret(secret_bytes: &[u8; 32]) -> Result<[u8; 32]> {
    let sk = HpkePrivateKey::from_bytes(secret_bytes)
        .map_err(|e| NsepError::KeyError(format!("invalid X25519 private key bytes: {e}")))?;
    let pk = X25519HkdfSha256::sk_to_pk(&sk);
    let mut out = [0u8; 32];
    out.copy_from_slice(pk.to_bytes().as_slice());
    validate_x25519_public_key_bytes(&out)?;
    Ok(out)
}

/// Generates `N` cryptographically random bytes from the OS CSPRNG wrapped in [`Zeroizing`].
pub fn generate_random_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut *buf)
        .map_err(|e| NsepError::KeyError(format!("OS CSPRNG failed: {e}")))?;
    Ok(buf)
}

/// Generates a fresh 256-bit Data Encryption Key (DEK) from the OS CSPRNG.
pub fn generate_capsule_dek() -> Result<Zeroizing<[u8; 32]>> {
    generate_random_bytes::<32>()
}

/// Canonical subset of supply-chain metadata committed inside [`SealContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealSupplyChainBinding {
    /// Declared SBOM format (`"cyclonedx"` or `"spdx"`).
    pub sbom_format: String,
    /// Declared SBOM specification version (e.g., `"1.6"` or `"SPDX-2.3"`).
    pub sbom_spec_version: String,
    /// Explicit completeness classification (`"vendor_attested"`, `"local_file_inventory"`, `"partial_evidence"`).
    pub sbom_completeness: String,
    /// Lowercase hex SHA-256 of `supply_chain/sbom.json`.
    pub sbom_sha256: String,
}

/// Immutable sealing context committed BEFORE wrapping DEKs or encrypting payload chunks so
/// HPKE envelopes and STREAM ciphertexts are cryptographically bound to release identity,
/// execution constraints, and supply-chain commitments without circular hashing of `manifest.cbor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealContext {
    /// Protocol version (`"nsep/v0.2"`).
    pub protocol_version: String,
    /// Vendor identifier owning this capsule release.
    pub vendor_id: String,
    /// Application identifier.
    pub application_id: String,
    /// Application version string.
    pub application_version: String,
    /// Monotonic release sequence (`>= 1`).
    pub release_sequence: u64,
    /// Execution policy/attestation requirements bound into this capsule.
    pub execution_requirements: ExecutionRequirements,
    /// Explicit sealing cipher suite identifier.
    pub cipher_suite: String,
    /// Canonical standard base64 32-byte per-capsule HKDF salt.
    pub hkdf_salt_b64: String,
    /// Optional supply-chain SBOM binding committed prior to sealing.
    pub supply_chain_binding: Option<SealSupplyChainBinding>,
}

impl SealContext {
    /// Validates every field of `SealContext` and decodes its 32-byte HKDF salt.
    pub fn validate_and_salt(&self) -> Result<[u8; 32]> {
        if self.protocol_version != NSEP_PROTOCOL_VERSION_V0_2 {
            return Err(NsepError::SealingError(format!(
                "unsupported sealed protocol_version `{}` (expected `{NSEP_PROTOCOL_VERSION_V0_2}`)",
                self.protocol_version
            )));
        }
        validate_non_empty_identifier("vendor_id", &self.vendor_id)?;
        validate_non_empty_identifier("application_id", &self.application_id)?;
        validate_non_empty_identifier("application_version", &self.application_version)?;
        if self.release_sequence == 0 {
            return Err(NsepError::InvalidManifest(
                "release_sequence must be >= 1".to_string(),
            ));
        }
        self.execution_requirements.validate(None)?;
        if self.cipher_suite != SEALING_CIPHER_SUITE_HPKE_XCHACHA20 {
            return Err(NsepError::SealingError(format!(
                "unsupported sealing cipher_suite `{}` (expected `{SEALING_CIPHER_SUITE_HPKE_XCHACHA20}`)",
                self.cipher_suite
            )));
        }
        let salt = decode_exact_b64::<32>("hkdf_salt_b64", &self.hkdf_salt_b64)?;
        if let Some(binding) = &self.supply_chain_binding {
            validate_non_empty_identifier("sbom_format", &binding.sbom_format)?;
            validate_non_empty_identifier("sbom_spec_version", &binding.sbom_spec_version)?;
            validate_non_empty_identifier("sbom_completeness", &binding.sbom_completeness)?;
            validate_sha256_hex(&binding.sbom_sha256)?;
        }
        Ok(salt)
    }

    /// Serializes `self` as deterministic canonical CBOR and computes its `"sha256:<hex>"` digest.
    pub fn canonical_cbor_and_sha256(&self) -> Result<(Vec<u8>, String)> {
        self.validate_and_salt()?;
        let cbor = to_canonical_cbor(self)?;
        let digest = sha256_prefixed(&cbor);
        Ok((cbor, digest))
    }
}

/// Encrypted recipient DEK envelope produced using RFC 9180 HPKE Base mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WrappedDekRecipient {
    /// Target recipient `key_id` registered under `TrustStore.recipients`.
    pub recipient_key_id: String,
    /// Enterprise identifier authorized to unwrap this envelope.
    pub enterprise_id: String,
    /// Canonical `"sha256:<hex>"` fingerprint of the recipient's raw 32-byte X25519 public key.
    pub recipient_public_key_sha256: String,
    /// Explicit HPKE cipher suite string ([`RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA`]).
    pub algorithm: String,
    /// Canonical standard base64 32-byte HPKE ephemeral encapsulated X25519 public key.
    pub encapped_key_b64: String,
    /// Canonical standard base64 HPKE AEAD ciphertext (48 bytes: 32-byte DEK + 16-byte tag).
    pub ciphertext_b64: String,
}

impl WrappedDekRecipient {
    /// Validates structural fields and decodes `(encapped_key_bytes, ciphertext_bytes)`.
    pub fn validate(&self) -> Result<([u8; 32], Vec<u8>)> {
        validate_non_empty_identifier("recipient_key_id", &self.recipient_key_id)?;
        validate_non_empty_identifier("enterprise_id", &self.enterprise_id)?;
        validate_sha256_prefixed(
            "recipient_public_key_sha256",
            &self.recipient_public_key_sha256,
        )?;
        if self.algorithm != RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA {
            return Err(NsepError::SealingError(format!(
                "unsupported wrapped DEK algorithm `{}` (expected `{RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA}`)",
                self.algorithm
            )));
        }
        let encapped = decode_exact_b64::<32>("encapped_key_b64", &self.encapped_key_b64)?;
        let ct = decode_canonical_b64("ciphertext_b64", &self.ciphertext_b64)?;
        // Wrapped 32-byte DEK + 16-byte ChaCha20Poly1305 tag = exactly 48 bytes.
        if ct.len() != 48 {
            return Err(NsepError::SealingError(format!(
                "invalid wrapped DEK ciphertext length {} (expected 48 bytes)",
                ct.len()
            )));
        }
        Ok((encapped, ct))
    }
}

/// Authenticated payload entry encrypted inside [`SealingHeader::encrypted_plaintext_digests_b64`]
/// so plaintext payload hashes remain confidential until an authorized recipient unwraps the DEK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaintextDigestEntry {
    /// Canonical relative payload path matching [`SealedPayloadDescriptor::logical_path`].
    pub logical_path: String,
    /// Exact original plaintext file byte length.
    pub plaintext_size: u64,
    /// Lowercase SHA-256 hex digest of original plaintext payload bytes.
    pub plaintext_sha256: String,
}

impl PlaintextDigestEntry {
    /// Validates canonical path, size, and SHA-256 hex encoding.
    pub fn validate(&self, limits: &ResourceLimits) -> Result<()> {
        let canonical = normalize_relative_path(&self.logical_path)?;
        if canonical != self.logical_path {
            return Err(NsepError::UnsafePath(format!(
                "non-canonical logical_path `{}` in digest table",
                self.logical_path
            )));
        }
        validate_single_payload_size(
            self.plaintext_size,
            limits.max_capsule_payload_file_bytes,
            &self.logical_path,
        )?;
        validate_sha256_hex(&self.plaintext_sha256)?;
        Ok(())
    }
}

/// Signed ciphertext payload descriptor committed inside `manifest.cbor` for `nsep/v0.2` sealed
/// capsules (`sealed/sha256/<ciphertext_sha256>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedPayloadDescriptor {
    /// Canonical relative target path once decrypted into staging/rootfs.
    pub logical_path: String,
    /// Exact ciphertext blob size in bytes under `sealed/sha256/<ciphertext_sha256>`.
    pub ciphertext_size: u64,
    /// Lowercase SHA-256 hex digest of ciphertext bytes.
    pub ciphertext_sha256: String,
    /// Exact content address `"sha256/<ciphertext_sha256>"` (relative path under `sealed/`).
    pub content_address: String,
    /// Canonical base64 19-byte random nonce prefix for `StreamBE32<XChaCha20Poly1305>`.
    pub stream_nonce_prefix_b64: String,
    /// Plaintext chunk frame size (`1..=1_048_576`) used during `StreamBE32` framing.
    pub chunk_plaintext_size: u32,
    /// Total STREAM chunks encrypted (`>= 1`, including zero-byte empty payload producing 1 tag block).
    pub chunk_count: u64,
    /// Whether this payload file requires executable permission when staged into workload execution.
    pub executable: bool,
}

impl SealedPayloadDescriptor {
    /// Validates structural bounds, canonical path, ciphertext digest, and `StreamBE32` framing.
    pub fn validate(&self, limits: &ResourceLimits) -> Result<[u8; STREAM_NONCE_PREFIX_BYTES]> {
        let canonical = normalize_relative_path(&self.logical_path)?;
        if canonical != self.logical_path {
            return Err(NsepError::UnsafePath(format!(
                "non-canonical sealed payload logical_path `{}`",
                self.logical_path
            )));
        }
        validate_sha256_hex(&self.ciphertext_sha256)?;
        let expected_addr = format!("sha256/{}", self.ciphertext_sha256);
        if self.content_address != expected_addr {
            return Err(NsepError::InvalidManifest(format!(
                "sealed payload `{}` content_address `{}` must match `{expected_addr}`",
                self.logical_path, self.content_address
            )));
        }
        if self.chunk_plaintext_size == 0 || self.chunk_plaintext_size > 1024 * 1024 {
            return Err(NsepError::SealingError(format!(
                "sealed payload `{}` chunk_plaintext_size {} out of range 1..=1048576",
                self.logical_path, self.chunk_plaintext_size
            )));
        }
        if self.chunk_count == 0 {
            return Err(NsepError::SealingError(format!(
                "sealed payload `{}` chunk_count must be >= 1",
                self.logical_path
            )));
        }
        let min_ct = self
            .chunk_count
            .checked_mul(AEAD_TAG_BYTES)
            .ok_or_else(|| NsepError::SealingError("chunk_count overflow".to_string()))?;
        if self.ciphertext_size < min_ct {
            return Err(NsepError::SealingError(format!(
                "sealed payload `{}` ciphertext_size {} smaller than tag overhead {}",
                self.logical_path, self.ciphertext_size, min_ct
            )));
        }
        let max_pt_for_chunks = self
            .chunk_count
            .checked_mul(u64::from(self.chunk_plaintext_size))
            .ok_or_else(|| {
                NsepError::SealingError("chunk plaintext upper bound overflow".into())
            })?;
        let max_ct_for_chunks = max_pt_for_chunks.checked_add(min_ct).ok_or_else(|| {
            NsepError::SealingError("chunk ciphertext upper bound overflow".into())
        })?;
        if self.ciphertext_size > max_ct_for_chunks {
            return Err(NsepError::SealingError(format!(
                "sealed payload `{}` ciphertext_size {} exceeds framing capacity {}",
                self.logical_path, self.ciphertext_size, max_ct_for_chunks
            )));
        }
        // Check implied plaintext size does not exceed single-payload limit.
        let implied_plaintext = self.ciphertext_size - min_ct;
        validate_single_payload_size(
            implied_plaintext,
            limits.max_capsule_payload_file_bytes,
            &self.logical_path,
        )?;
        decode_exact_b64::<STREAM_NONCE_PREFIX_BYTES>(
            "stream_nonce_prefix_b64",
            &self.stream_nonce_prefix_b64,
        )
    }
}

/// Cryptographic sealing metadata signed inside `nsep/v0.2` `manifest.cbor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealingHeader {
    /// Explicit cipher suite identifier.
    pub cipher_suite: String,
    /// `"sha256:<hex>"` digest of canonical CBOR [`SealContext`].
    pub seal_context_sha256: String,
    /// Canonical standard base64 32-byte per-capsule HKDF salt.
    pub hkdf_salt_b64: String,
    /// Canonical standard base64 24-byte `XChaCha20Poly1305` nonce for the digest table.
    pub digest_table_nonce_b64: String,
    /// Canonical standard base64 AEAD ciphertext of canonical CBOR `Vec<PlaintextDigestEntry>`.
    pub encrypted_plaintext_digests_b64: String,
    /// Authorized enterprise recipient wrapped-DEK envelopes.
    pub recipients: Vec<WrappedDekRecipient>,
}

impl SealingHeader {
    /// Validates sealing header structure, cipher suite, context binding, and recipient list.
    pub fn validate(&self, expected_ctx: &SealContext, limits: &ResourceLimits) -> Result<()> {
        let (_ctx_cbor, expected_ctx_sha) = expected_ctx.canonical_cbor_and_sha256()?;
        if self.cipher_suite != expected_ctx.cipher_suite {
            return Err(NsepError::SealingError(format!(
                "sealing header cipher_suite `{}` mismatches context `{}`",
                self.cipher_suite, expected_ctx.cipher_suite
            )));
        }
        if self.seal_context_sha256 != expected_ctx_sha {
            return Err(NsepError::SealingError(format!(
                "seal_context_sha256 `{}` does not match recomputed `{expected_ctx_sha}`",
                self.seal_context_sha256
            )));
        }
        if self.hkdf_salt_b64 != expected_ctx.hkdf_salt_b64 {
            return Err(NsepError::SealingError(
                "sealing header hkdf_salt_b64 mismatches SealContext".to_string(),
            ));
        }
        let _table_nonce = decode_exact_b64::<DIGEST_TABLE_NONCE_BYTES>(
            "digest_table_nonce_b64",
            &self.digest_table_nonce_b64,
        )?;
        let enc_table = decode_canonical_b64(
            "encrypted_plaintext_digests_b64",
            &self.encrypted_plaintext_digests_b64,
        )?;
        if enc_table.len() < 16 || enc_table.len() > limits.max_manifest_cbor_bytes {
            return Err(NsepError::SealingError(format!(
                "encrypted_plaintext_digests length {} invalid",
                enc_table.len()
            )));
        }
        if self.recipients.is_empty() {
            return Err(NsepError::SealingError(
                "sealed capsule must authorize at least one enterprise recipient".to_string(),
            ));
        }
        if self.recipients.len() > limits.max_sealed_recipients {
            return Err(NsepError::SealingError(format!(
                "sealed capsule recipient count {} exceeds limit ({})",
                self.recipients.len(),
                limits.max_sealed_recipients
            )));
        }
        let mut seen_key_ids = BTreeSet::new();
        for rcpt in &self.recipients {
            rcpt.validate()?;
            if !seen_key_ids.insert(rcpt.recipient_key_id.as_str()) {
                return Err(NsepError::SealingError(format!(
                    "duplicate wrapped recipient_key_id `{}` in SealingHeader",
                    rcpt.recipient_key_id
                )));
            }
        }
        Ok(())
    }
}

/// Wraps a 32-byte `capsule_dek` using RFC 9180 HPKE Base mode for one active enterprise
/// `TrustedRecipientKeyRecord`, authenticating recipient metadata and `SealContext`.
pub fn wrap_dek_for_recipient(
    recipient: &TrustedRecipientKeyRecord,
    dek: &[u8; 32],
    seal_context_cbor: &[u8],
    seal_context_sha256: &str,
) -> Result<WrappedDekRecipient> {
    recipient.validate()?;
    if recipient.domain != TrustDomain::Enterprise {
        return Err(NsepError::TrustViolation(format!(
            "refusing DEK wrap for non-Enterprise recipient `{}` ({:?})",
            recipient.key_id, recipient.domain
        )));
    }
    if !matches!(recipient.status, RecipientKeyStatus::Active) {
        return Err(NsepError::TrustViolation(format!(
            "refusing DEK wrap for revoked recipient key `{}`",
            recipient.key_id
        )));
    }

    let pk_bytes = recipient.decoded_public_key_bytes()?;
    let pk_r = HpkePublicKey::from_bytes(&pk_bytes)
        .map_err(|e| NsepError::SealingError(format!("invalid HPKE recipient public key: {e}")))?;

    // Verify OS RNG availability before delegating to `hpke::setup_sender`.
    let _rng_probe = generate_random_bytes::<1>()?;
    let info = build_hpke_info(seal_context_cbor);
    let aad = build_hpke_aad(
        &recipient.key_id,
        &recipient.entity_id,
        &recipient.public_key_sha256,
        seal_context_sha256,
    );

    let (encapped_key, mut sender_ctx) = hpke::setup_sender::<
        HpkeChaCha20Poly1305,
        HkdfSha256,
        X25519HkdfSha256,
    >(&OpModeS::Base, &pk_r, &info)
    .map_err(|e| NsepError::SealingError(format!("HPKE sender setup failed: {e}")))?;

    let ciphertext = sender_ctx
        .seal(dek, &aad)
        .map_err(|e| NsepError::SealingError(format!("HPKE DEK seal failed: {e}")))?;

    Ok(WrappedDekRecipient {
        recipient_key_id: recipient.key_id.clone(),
        enterprise_id: recipient.entity_id.clone(),
        recipient_public_key_sha256: recipient.public_key_sha256.clone(),
        algorithm: RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA.to_string(),
        encapped_key_b64: STANDARD.encode(encapped_key.to_bytes().as_slice()),
        ciphertext_b64: STANDARD.encode(ciphertext),
    })
}

/// Unwraps a 32-byte `capsule_dek` from `wrapped` using a recipient's X25519 secret scalar,
/// verifying expected public-key fingerprint and `SealContext` AAD binding.
pub fn unwrap_dek_with_secret_key(
    secret_key_bytes: &[u8; 32],
    expected_public_key_bytes: &[u8; 32],
    wrapped: &WrappedDekRecipient,
    seal_context_cbor: &[u8],
    seal_context_sha256: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    validate_x25519_public_key_bytes(expected_public_key_bytes)?;
    let expected_pk_sha = sha256_prefixed(expected_public_key_bytes);
    if wrapped.recipient_public_key_sha256 != expected_pk_sha {
        return Err(NsepError::SealingError(format!(
            "wrapped DEK recipient fingerprint `{}` does not match provider key `{expected_pk_sha}`",
            wrapped.recipient_public_key_sha256
        )));
    }
    let derived_pk = x25519_public_key_from_secret(secret_key_bytes)?;
    if !ct_bytes_eq(&derived_pk, expected_public_key_bytes) {
        return Err(NsepError::KeyError(
            "recipient private scalar does not match expected X25519 public key".to_string(),
        ));
    }

    let (encapped_bytes, ct_bytes) = wrapped.validate()?;
    let sk_r = HpkePrivateKey::from_bytes(secret_key_bytes)
        .map_err(|e| NsepError::KeyError(format!("invalid HPKE private key: {e}")))?;
    let encapped = HpkeEncappedKey::from_bytes(&encapped_bytes)
        .map_err(|e| NsepError::SealingError(format!("invalid HPKE encapped key: {e}")))?;

    let info = build_hpke_info(seal_context_cbor);
    let aad = build_hpke_aad(
        &wrapped.recipient_key_id,
        &wrapped.enterprise_id,
        &wrapped.recipient_public_key_sha256,
        seal_context_sha256,
    );

    let mut receiver_ctx =
        hpke::setup_receiver::<HpkeChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &sk_r,
            &encapped,
            &info,
        )
        .map_err(|e| NsepError::SealingError(format!("HPKE receiver setup failed: {e}")))?;

    let pt = Zeroizing::new(
        receiver_ctx
            .open(&ct_bytes, &aad)
            .map_err(|e| NsepError::SealingError(format!("HPKE DEK unwrap failed: {e}")))?,
    );
    if pt.len() != 32 {
        return Err(NsepError::SealingError(format!(
            "unwrapped DEK length {} invalid (expected 32 bytes)",
            pt.len()
        )));
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&pt);
    Ok(dek)
}

/// Decrypted DEK and authenticated per-payload plaintext metadata held strictly in transient memory
/// during authorized enclave staging / OCI rootfs decryption and zeroized upon drop.
pub(crate) struct OwnedUnsealedCapsule {
    pub(crate) dek: Zeroizing<[u8; 32]>,
    pub(crate) hkdf_salt: [u8; 32],
    pub(crate) seal_context_sha256: String,
    pub(crate) digests: BTreeMap<String, PlaintextDigestEntry>,
}

impl fmt::Debug for OwnedUnsealedCapsule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OwnedUnsealedCapsule")
            .field("dek", &"[REDACTED]")
            .field("seal_context_sha256", &self.seal_context_sha256)
            .field("digest_count", &self.digests.len())
            .finish()
    }
}

/// Encrypts `entries` (plaintext payload paths, sizes, and hashes) under an independent
/// `HKDF-SHA256` subkey and `XChaCha20Poly1305`.
pub fn encrypt_plaintext_digest_table(
    entries: &[PlaintextDigestEntry],
    dek: &[u8; 32],
    hkdf_salt: &[u8; 32],
    seal_context_sha256: &str,
    limits: &ResourceLimits,
) -> Result<(String, String)> {
    for entry in entries {
        entry.validate(limits)?;
    }
    let table_cbor = Zeroizing::new(to_canonical_cbor(&entries)?);
    if table_cbor.len() > limits.max_manifest_cbor_bytes {
        return Err(NsepError::SealingError(format!(
            "encoded digest table ({} bytes) exceeds limit ({})",
            table_cbor.len(),
            limits.max_manifest_cbor_bytes
        )));
    }
    let nonce = generate_random_bytes::<DIGEST_TABLE_NONCE_BYTES>()?;
    let subkey = derive_digest_table_subkey(dek, hkdf_salt, seal_context_sha256, &nonce)?;
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let aad = build_digest_table_aad(seal_context_sha256);
    let ct = cipher
        .encrypt(
            (&*nonce).into(),
            Payload {
                msg: table_cbor.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| {
            NsepError::SealingError(format!("digest table AEAD encryption failed: {e}"))
        })?;
    Ok((STANDARD.encode(*nonce), STANDARD.encode(ct)))
}

/// Decrypts and authenticates `SealingHeader`'s encrypted plaintext digest table.
pub fn decrypt_plaintext_digest_table(
    header: &SealingHeader,
    dek: &[u8; 32],
    hkdf_salt: &[u8; 32],
    limits: &ResourceLimits,
) -> Result<Vec<PlaintextDigestEntry>> {
    let nonce = decode_exact_b64::<DIGEST_TABLE_NONCE_BYTES>(
        "digest_table_nonce_b64",
        &header.digest_table_nonce_b64,
    )?;
    let ct = decode_canonical_b64(
        "encrypted_plaintext_digests_b64",
        &header.encrypted_plaintext_digests_b64,
    )?;
    if ct.len() > limits.max_manifest_cbor_bytes + 16 {
        return Err(NsepError::SealingError(
            "encrypted_plaintext_digests exceeds maximum CBOR bound".to_string(),
        ));
    }
    let subkey = derive_digest_table_subkey(dek, hkdf_salt, &header.seal_context_sha256, &nonce)?;
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let aad = build_digest_table_aad(&header.seal_context_sha256);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                NsepError::SealingError(
                    "digest table AEAD authentication failed (wrong key or tampered sealing header)"
                        .to_string(),
                )
            })?,
    );
    let entries: Vec<PlaintextDigestEntry> = from_canonical_cbor(&pt)?;
    if entries.len() > limits.max_capsule_payload_count {
        return Err(NsepError::SealingError(format!(
            "digest table entry count {} exceeds limit ({})",
            entries.len(),
            limits.max_capsule_payload_count
        )));
    }
    let mut seen_paths = BTreeSet::new();
    for entry in &entries {
        entry.validate(limits)?;
        if !seen_paths.insert(entry.logical_path.as_str()) {
            return Err(NsepError::SealingError(format!(
                "duplicate logical_path `{}` in decrypted digest table",
                entry.logical_path
            )));
        }
    }
    Ok(entries)
}

/// Computes `(chunk_count, ciphertext_size)` for a payload of `plaintext_size` bytes using
/// `chunk_plaintext_size` framing (`chunk_count >= 1`, `+ 16` tag bytes per chunk).
pub fn expected_ciphertext_size(
    plaintext_size: u64,
    chunk_plaintext_size: u32,
) -> Result<(u64, u64)> {
    if chunk_plaintext_size == 0 || chunk_plaintext_size > 1024 * 1024 {
        return Err(NsepError::SealingError(format!(
            "chunk_plaintext_size {chunk_plaintext_size} must be within 1..=1048576"
        )));
    }
    let chunk_u64 = u64::from(chunk_plaintext_size);
    let chunks = if plaintext_size == 0 {
        1u64
    } else {
        plaintext_size
            .checked_add(chunk_u64 - 1)
            .map(|n| n / chunk_u64)
            .ok_or_else(|| {
                NsepError::SealingError("plaintext_size chunk calculation overflow".into())
            })?
    };
    let tag_bytes = chunks
        .checked_mul(AEAD_TAG_BYTES)
        .ok_or_else(|| NsepError::SealingError("ciphertext tag overhead overflow".into()))?;
    let total = plaintext_size
        .checked_add(tag_bytes)
        .ok_or_else(|| NsepError::SealingError("ciphertext total size overflow".into()))?;
    Ok((chunks, total))
}

/// Streams a regular source payload file through fixed bounded chunks, encrypts with
/// `StreamBE32<XChaCha20Poly1305>` using an independent per-payload `HKDF-SHA256` subkey,
/// verifies readback ciphertext integrity, and atomically publishes `sealed/sha256/<ct_hex>`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_encrypt_payload_to_sealed(
    src_path: &Path,
    sealed_sha_dir: &Path,
    logical_path: &str,
    executable: bool,
    dek: &[u8; 32],
    hkdf_salt: &[u8; 32],
    seal_context_sha256: &str,
    limits: &ResourceLimits,
    current_plaintext_total: u64,
) -> Result<(SealedPayloadDescriptor, PlaintextDigestEntry)> {
    limits.validate()?;
    ensure_dir_nofollow(sealed_sha_dir)?;

    let mut src_file = open_regular_file_path_nofollow(src_path)?;
    let initial_len = src_file.metadata()?.len();
    validate_single_payload_size(
        initial_len,
        limits.max_capsule_payload_file_bytes,
        logical_path,
    )?;
    let _ = checked_accumulate_payload_bytes(
        current_plaintext_total,
        initial_len,
        limits.max_capsule_total_bytes,
        logical_path,
    )?;

    let chunk_cap = limits.stream_chunk_size_bytes;
    let stream_nonce_prefix = generate_random_bytes::<STREAM_NONCE_PREFIX_BYTES>()?;
    let subkey = derive_payload_subkey(
        dek,
        hkdf_salt,
        seal_context_sha256,
        logical_path,
        initial_len,
        &stream_nonce_prefix,
    )?;
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let stream_nonce: aead_stream::Nonce<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>> =
        (*stream_nonce_prefix).into();
    let mut encryptor = EncryptorBE32::from_aead(cipher, &stream_nonce);
    let aad = build_payload_chunk_aad(
        seal_context_sha256,
        logical_path,
        initial_len,
        &stream_nonce_prefix,
    );

    let mut tmp = tempfile::Builder::new()
        .prefix(".seal-tmp-")
        .tempfile_in(sealed_sha_dir)?;

    let mut pt_hasher = Sha256::new();
    let mut ct_hasher = Sha256::new();
    let mut plaintext_total: u64 = 0;
    let mut ciphertext_total: u64 = 0;
    let mut chunk_count: u64 = 0;

    let mut cur_buf = Zeroizing::new(Vec::with_capacity(chunk_cap + AEAD_TAG_BYTES as usize));
    read_exact_up_to(&mut src_file, chunk_cap, &mut cur_buf)?;

    if cur_buf.is_empty() {
        // 0-byte payload produces one authentic final STREAM block containing the 16-byte tag.
        let mut last_frame = Zeroizing::new(Vec::with_capacity(AEAD_TAG_BYTES as usize));
        encryptor
            .encrypt_last_in_place(&aad, &mut *last_frame)
            .map_err(|_| {
                NsepError::SealingError("empty payload STREAM encryption failed".into())
            })?;
        tmp.as_file_mut().write_all(&last_frame)?;
        ct_hasher.update(&last_frame);
        ciphertext_total = last_frame.len() as u64;
        chunk_count = 1;
    } else {
        let mut next_buf = Zeroizing::new(Vec::with_capacity(chunk_cap));
        loop {
            read_exact_up_to(&mut src_file, chunk_cap, &mut next_buf)?;
            let is_last = next_buf.is_empty();

            pt_hasher.update(&cur_buf);
            plaintext_total = plaintext_total
                .checked_add(cur_buf.len() as u64)
                .ok_or_else(|| NsepError::IntegrityFailure("plaintext length overflow".into()))?;
            validate_single_payload_size(
                plaintext_total,
                limits.max_capsule_payload_file_bytes,
                logical_path,
            )?;
            let _ = checked_accumulate_payload_bytes(
                current_plaintext_total,
                plaintext_total,
                limits.max_capsule_total_bytes,
                logical_path,
            )?;
            chunk_count = chunk_count
                .checked_add(1)
                .ok_or_else(|| NsepError::SealingError("STREAM chunk count overflow".into()))?;

            if is_last {
                encryptor
                    .encrypt_last_in_place(&aad, &mut *cur_buf)
                    .map_err(|_| {
                        NsepError::SealingError("STREAM final chunk encryption failed".into())
                    })?;
                tmp.as_file_mut().write_all(&cur_buf)?;
                ct_hasher.update(&cur_buf);
                ciphertext_total = ciphertext_total
                    .checked_add(cur_buf.len() as u64)
                    .ok_or_else(|| NsepError::SealingError("ciphertext size overflow".into()))?;
                break;
            } else {
                encryptor
                    .encrypt_next_in_place(&aad, &mut *cur_buf)
                    .map_err(|_| {
                        NsepError::SealingError("STREAM chunk encryption failed".into())
                    })?;
                tmp.as_file_mut().write_all(&cur_buf)?;
                ct_hasher.update(&cur_buf);
                ciphertext_total = ciphertext_total
                    .checked_add(cur_buf.len() as u64)
                    .ok_or_else(|| NsepError::SealingError("ciphertext size overflow".into()))?;
                cur_buf.clear();
                std::mem::swap(&mut *cur_buf, &mut *next_buf);
                cur_buf.reserve(AEAD_TAG_BYTES as usize);
            }
        }
    }

    tmp.as_file().flush()?;
    tmp.as_file().sync_all()?;

    let final_src_len = src_file.metadata()?.len();
    if final_src_len != initial_len || final_src_len != plaintext_total {
        return Err(NsepError::IntegrityFailure(format!(
            "source payload `{logical_path}` changed size during sealed packaging: initial={initial_len}, read={plaintext_total}, final={final_src_len}"
        )));
    }
    let (exp_chunks, exp_ct_size) = expected_ciphertext_size(plaintext_total, chunk_cap as u32)?;
    if chunk_count != exp_chunks || ciphertext_total != exp_ct_size {
        return Err(NsepError::SealingError(format!(
            "sealed framing invariant mismatch for `{logical_path}`"
        )));
    }

    let pt_sha256 = hex::encode(pt_hasher.finalize());
    let ct_sha256 = hex::encode(ct_hasher.finalize());
    let (rb_len, rb_ct_digest, _) = hash_opened_file_chunked(tmp.as_file_mut(), chunk_cap)?;
    if rb_len != ciphertext_total || rb_ct_digest != ct_sha256 {
        return Err(NsepError::IntegrityFailure(format!(
            "temporary sealed blob `{logical_path}` readback mismatch"
        )));
    }
    set_staged_file_permissions(tmp.as_file(), false)?;

    let dest_path = sealed_sha_dir.join(&ct_sha256);
    publish_sealed_blob_noclobber(
        tmp,
        &dest_path,
        sealed_sha_dir,
        ciphertext_total,
        &ct_sha256,
        chunk_cap,
    )?;

    let descriptor = SealedPayloadDescriptor {
        logical_path: logical_path.to_string(),
        ciphertext_size: ciphertext_total,
        ciphertext_sha256: ct_sha256.clone(),
        content_address: format!("sha256/{ct_sha256}"),
        stream_nonce_prefix_b64: STANDARD.encode(*stream_nonce_prefix),
        chunk_plaintext_size: chunk_cap as u32,
        chunk_count,
        executable,
    };
    let digest_entry = PlaintextDigestEntry {
        logical_path: logical_path.to_string(),
        plaintext_size: plaintext_total,
        plaintext_sha256: pt_sha256,
    };
    Ok((descriptor, digest_entry))
}

/// Streams and decrypts an authenticated `sealed/sha256/<ct_hex>` blob into `dst_file` inside
/// bounded chunk buffers, validating every `StreamBE32<XChaCha20Poly1305>` chunk tag, `SealContext`
/// AAD, total length, and plaintext SHA-256 digest before flushing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_decrypt_sealed_payload_to_file(
    sealed_src: &mut File,
    dst_file: &mut File,
    descriptor: &SealedPayloadDescriptor,
    digest_entry: &PlaintextDigestEntry,
    dek: &[u8; 32],
    hkdf_salt: &[u8; 32],
    seal_context_sha256: &str,
    limits: &ResourceLimits,
) -> Result<()> {
    limits.validate()?;
    let stream_nonce_prefix = descriptor.validate(limits)?;
    digest_entry.validate(limits)?;
    if descriptor.logical_path != digest_entry.logical_path {
        return Err(NsepError::SealingError(format!(
            "sealed descriptor path `{}` mismatches digest entry `{}`",
            descriptor.logical_path, digest_entry.logical_path
        )));
    }
    let (exp_chunks, exp_ct_size) =
        expected_ciphertext_size(digest_entry.plaintext_size, descriptor.chunk_plaintext_size)?;
    if exp_chunks != descriptor.chunk_count || exp_ct_size != descriptor.ciphertext_size {
        return Err(NsepError::SealingError(format!(
            "sealed payload `{}` ciphertext framing does not match plaintext size {}",
            descriptor.logical_path, digest_entry.plaintext_size
        )));
    }

    sealed_src.seek(SeekFrom::Start(0))?;
    let initial_ct_len = sealed_src.metadata()?.len();
    if initial_ct_len != descriptor.ciphertext_size {
        return Err(NsepError::IntegrityFailure(format!(
            "sealed blob `{}` size mismatch: expected {}, actual {initial_ct_len}",
            descriptor.logical_path, descriptor.ciphertext_size
        )));
    }

    let subkey = derive_payload_subkey(
        dek,
        hkdf_salt,
        seal_context_sha256,
        &descriptor.logical_path,
        digest_entry.plaintext_size,
        &stream_nonce_prefix,
    )?;
    let cipher = XChaCha20Poly1305::new((&*subkey).into());
    let stream_nonce: aead_stream::Nonce<XChaCha20Poly1305, StreamBE32<XChaCha20Poly1305>> =
        stream_nonce_prefix.into();
    let mut decryptor = DecryptorBE32::from_aead(cipher, &stream_nonce);
    let aad = build_payload_chunk_aad(
        seal_context_sha256,
        &descriptor.logical_path,
        digest_entry.plaintext_size,
        &stream_nonce_prefix,
    );

    let full_ct_frame_len = descriptor.chunk_plaintext_size as usize + AEAD_TAG_BYTES as usize;
    let mut frame_buf = Zeroizing::new(Vec::with_capacity(full_ct_frame_len));
    let mut pt_hasher = Sha256::new();
    let mut ct_hasher = Sha256::new();
    let mut decrypted_pt_total: u64 = 0;
    let mut read_ct_total: u64 = 0;

    for chunk_idx in 0..descriptor.chunk_count {
        let is_last = chunk_idx + 1 == descriptor.chunk_count;
        if !is_last {
            read_exact_up_to(sealed_src, full_ct_frame_len, &mut frame_buf)?;
            if frame_buf.len() != full_ct_frame_len {
                return Err(NsepError::SealingError(format!(
                    "sealed blob `{}` truncated at chunk {chunk_idx}",
                    descriptor.logical_path
                )));
            }
            ct_hasher.update(&frame_buf);
            read_ct_total = read_ct_total
                .checked_add(frame_buf.len() as u64)
                .ok_or_else(|| NsepError::SealingError("ciphertext read size overflow".into()))?;
            decryptor
                .decrypt_next_in_place(&aad, &mut *frame_buf)
                .map_err(|_| {
                    NsepError::SealingError(format!(
                        "sealed payload `{}` failed AEAD authentication at chunk {chunk_idx}",
                        descriptor.logical_path
                    ))
                })?;
            dst_file.write_all(&frame_buf)?;
            pt_hasher.update(&frame_buf);
            decrypted_pt_total = decrypted_pt_total
                .checked_add(frame_buf.len() as u64)
                .ok_or_else(|| NsepError::SealingError("decrypted plaintext overflow".into()))?;
        } else {
            // Final frame may contain up to `full_ct_frame_len` bytes; read 1 extra byte to detect trailing junk.
            read_exact_up_to(sealed_src, full_ct_frame_len + 1, &mut frame_buf)?;
            if frame_buf.len() < AEAD_TAG_BYTES as usize || frame_buf.len() > full_ct_frame_len {
                return Err(NsepError::SealingError(format!(
                    "sealed blob `{}` final chunk length {} invalid",
                    descriptor.logical_path,
                    frame_buf.len()
                )));
            }
            ct_hasher.update(&frame_buf);
            read_ct_total = read_ct_total
                .checked_add(frame_buf.len() as u64)
                .ok_or_else(|| NsepError::SealingError("ciphertext read size overflow".into()))?;
            decryptor
                .decrypt_last_in_place(&aad, &mut *frame_buf)
                .map_err(|_| {
                    NsepError::SealingError(format!(
                        "sealed payload `{}` failed AEAD authentication at final chunk",
                        descriptor.logical_path
                    ))
                })?;
            dst_file.write_all(&frame_buf)?;
            pt_hasher.update(&frame_buf);
            decrypted_pt_total = decrypted_pt_total
                .checked_add(frame_buf.len() as u64)
                .ok_or_else(|| NsepError::SealingError("decrypted plaintext overflow".into()))?;
            break;
        }
    }

    // Confirm EOF on sealed_src with zero trailing bytes.
    let mut eof_probe = [0u8; 1];
    if sealed_src.read(&mut eof_probe)? != 0 {
        return Err(NsepError::SealingError(format!(
            "sealed blob `{}` contains trailing bytes past final AEAD frame",
            descriptor.logical_path
        )));
    }
    let final_ct_len = sealed_src.metadata()?.len();
    if final_ct_len != initial_ct_len || read_ct_total != descriptor.ciphertext_size {
        return Err(NsepError::IntegrityFailure(format!(
            "sealed blob `{}` mutated concurrently during decryption",
            descriptor.logical_path
        )));
    }
    let ct_digest = hex::encode(ct_hasher.finalize());
    if ct_digest != descriptor.ciphertext_sha256 {
        return Err(NsepError::IntegrityFailure(format!(
            "sealed blob `{}` ciphertext digest mismatch (expected `{}`, got `{ct_digest}`)",
            descriptor.logical_path, descriptor.ciphertext_sha256
        )));
    }
    if decrypted_pt_total != digest_entry.plaintext_size {
        return Err(NsepError::SealingError(format!(
            "decrypted plaintext `{}` length mismatch (expected {}, got {decrypted_pt_total})",
            descriptor.logical_path, digest_entry.plaintext_size
        )));
    }
    let pt_digest = hex::encode(pt_hasher.finalize());
    if pt_digest != digest_entry.plaintext_sha256 {
        return Err(NsepError::IntegrityFailure(format!(
            "decrypted plaintext `{}` SHA-256 mismatch (expected `{}`, got `{pt_digest}`)",
            descriptor.logical_path, digest_entry.plaintext_sha256
        )));
    }

    dst_file.flush()?;
    dst_file.sync_all()?;
    Ok(())
}

/// Validates `"sha256:<64-lowercase-hex>"` formatting.
pub(crate) fn validate_sha256_prefixed(label: &str, digest: &str) -> Result<()> {
    let hex_part = digest.strip_prefix("sha256:").ok_or_else(|| {
        NsepError::InvalidManifest(format!("{label} must use `sha256:<64-hex>` format"))
    })?;
    validate_sha256_hex(hex_part)
}

pub(crate) fn decode_canonical_b64(label: &str, encoded: &str) -> Result<Vec<u8>> {
    let decoded = STANDARD
        .decode(encoded)
        .map_err(|e| NsepError::SealingError(format!("invalid base64 in {label}: {e}")))?;
    if STANDARD.encode(&decoded) != encoded {
        return Err(NsepError::SealingError(format!(
            "{label} is not canonical standard base64"
        )));
    }
    Ok(decoded)
}

pub(crate) fn decode_exact_b64<const N: usize>(label: &str, encoded: &str) -> Result<[u8; N]> {
    let decoded = decode_canonical_b64(label, encoded)?;
    let arr: [u8; N] = decoded.try_into().map_err(|v: Vec<u8>| {
        NsepError::SealingError(format!(
            "{label} decoded to {} bytes (expected {N})",
            v.len()
        ))
    })?;
    Ok(arr)
}

fn build_hpke_info(seal_context_cbor: &[u8]) -> Vec<u8> {
    let mut info = Vec::with_capacity(24 + seal_context_cbor.len());
    info.extend_from_slice(b"nsep/v0.2/hpke-dek-wrap\0");
    info.extend_from_slice(seal_context_cbor);
    info
}

fn build_hpke_aad(
    recipient_key_id: &str,
    enterprise_id: &str,
    recipient_public_key_sha256: &str,
    seal_context_sha256: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        32 + recipient_key_id.len()
            + enterprise_id.len()
            + recipient_public_key_sha256.len()
            + seal_context_sha256.len(),
    );
    aad.extend_from_slice(b"nsep/v0.2/recipient-aad\0");
    append_len_prefixed(&mut aad, recipient_key_id.as_bytes());
    append_len_prefixed(&mut aad, enterprise_id.as_bytes());
    append_len_prefixed(&mut aad, recipient_public_key_sha256.as_bytes());
    append_len_prefixed(&mut aad, seal_context_sha256.as_bytes());
    aad
}

fn derive_digest_table_subkey(
    dek: &[u8; 32],
    hkdf_salt: &[u8; 32],
    seal_context_sha256: &str,
    nonce: &[u8; DIGEST_TABLE_NONCE_BYTES],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(96 + seal_context_sha256.len());
    info.extend_from_slice(b"nsep/v0.2/digest-table-subkey\0");
    append_len_prefixed(&mut info, seal_context_sha256.as_bytes());
    append_len_prefixed(&mut info, nonce);
    hkdf_expand_subkey(dek, hkdf_salt, &info)
}

fn build_digest_table_aad(seal_context_sha256: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(40 + seal_context_sha256.len());
    aad.extend_from_slice(b"nsep/v0.2/digest-table-aad\0");
    append_len_prefixed(&mut aad, seal_context_sha256.as_bytes());
    aad
}

fn derive_payload_subkey(
    dek: &[u8; 32],
    hkdf_salt: &[u8; 32],
    seal_context_sha256: &str,
    logical_path: &str,
    plaintext_size: u64,
    stream_nonce_prefix: &[u8; STREAM_NONCE_PREFIX_BYTES],
) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(96 + seal_context_sha256.len() + logical_path.len());
    info.extend_from_slice(b"nsep/v0.2/payload-subkey\0");
    append_len_prefixed(&mut info, seal_context_sha256.as_bytes());
    append_len_prefixed(&mut info, logical_path.as_bytes());
    info.extend_from_slice(&plaintext_size.to_be_bytes());
    append_len_prefixed(&mut info, stream_nonce_prefix);
    hkdf_expand_subkey(dek, hkdf_salt, &info)
}

fn build_payload_chunk_aad(
    seal_context_sha256: &str,
    logical_path: &str,
    plaintext_size: u64,
    stream_nonce_prefix: &[u8; STREAM_NONCE_PREFIX_BYTES],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(96 + seal_context_sha256.len() + logical_path.len());
    aad.extend_from_slice(b"nsep/v0.2/payload-chunk-aad\0");
    append_len_prefixed(&mut aad, seal_context_sha256.as_bytes());
    append_len_prefixed(&mut aad, logical_path.as_bytes());
    aad.extend_from_slice(&plaintext_size.to_be_bytes());
    append_len_prefixed(&mut aad, stream_nonce_prefix);
    aad
}

fn hkdf_expand_subkey(ikm: &[u8; 32], salt: &[u8; 32], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<sha2::Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, &mut *out)
        .map_err(|_| NsepError::SealingError("HKDF-SHA256 subkey expansion failed".to_string()))?;
    Ok(out)
}

fn append_len_prefixed(dst: &mut Vec<u8>, slice: &[u8]) {
    dst.extend_from_slice(&(slice.len() as u64).to_be_bytes());
    dst.extend_from_slice(slice);
}

fn ct_bytes_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn read_exact_up_to(file: &mut File, max_bytes: usize, out: &mut Vec<u8>) -> Result<()> {
    out.clear();
    let mut total = 0usize;
    let mut chunk = Zeroizing::new([0u8; 16 * 1024]);
    while total < max_bytes {
        let want = (max_bytes - total).min(chunk.len());
        let n = file.read(&mut chunk[..want])?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        total += n;
    }
    chunk.zeroize();
    Ok(())
}

fn publish_sealed_blob_noclobber(
    tmp: tempfile::NamedTempFile,
    dest_path: &Path,
    sealed_sha_dir: &Path,
    expected_bytes: u64,
    expected_sha256: &str,
    chunk_size: usize,
) -> Result<()> {
    match fs::symlink_metadata(dest_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(NsepError::UnsafePath(format!(
                    "refusing non-regular or symlink sealed blob `{}`",
                    dest_path.display()
                )));
            }
            let mut existing = open_regular_file_path_nofollow(dest_path)?;
            let (existing_len, existing_digest, _) =
                hash_opened_file_chunked(&mut existing, chunk_size)?;
            if existing_len != expected_bytes || existing_digest != expected_sha256 {
                return Err(NsepError::IntegrityFailure(format!(
                    "existing sealed blob `{}` failed verification; refusing overwrite",
                    dest_path.display()
                )));
            }
            return Ok(());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(NsepError::Io(e)),
    }

    match tmp.persist_noclobber(dest_path) {
        Ok(_) => {
            sync_dir_nofollow(sealed_sha_dir)?;
            Ok(())
        }
        Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let mut existing = open_regular_file_path_nofollow(dest_path)?;
            let (existing_len, existing_digest, _) =
                hash_opened_file_chunked(&mut existing, chunk_size)?;
            if existing_len != expected_bytes || existing_digest != expected_sha256 {
                return Err(NsepError::IntegrityFailure(format!(
                    "existing sealed blob `{}` failed concurrent verification",
                    dest_path.display()
                )));
            }
            Ok(())
        }
        Err(e) => Err(NsepError::Io(e.error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_recipient_record(key_id: &str, ent: &str, pk: [u8; 32]) -> TrustedRecipientKeyRecord {
        TrustedRecipientKeyRecord {
            key_id: key_id.to_string(),
            domain: TrustDomain::Enterprise,
            entity_id: ent.to_string(),
            algorithm: RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA.to_string(),
            public_key_b64: STANDARD.encode(pk),
            public_key_sha256: sha256_prefixed(&pk),
            status: RecipientKeyStatus::Active,
        }
    }

    #[test]
    fn kat_xchacha20_poly1305_draft_appendix_a1_and_rfc5869_hkdf_sha256() {
        // Official XChaCha20Poly1305 test vector from `draft-irtf-cfrg-xchacha` Appendix A.1
        // (matching upstream RustCrypto `chacha20poly1305` v0.11.0 KAT suite).
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 24] = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
            0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct: &[u8] = &[
            0xbd, 0x6d, 0x17, 0x9d, 0x3e, 0x83, 0xd4, 0x3b, 0x95, 0x76, 0x57, 0x94, 0x93, 0xc0,
            0xe9, 0x39, 0x57, 0x2a, 0x17, 0x00, 0x25, 0x2b, 0xfa, 0xcc, 0xbe, 0xd2, 0x90, 0x2c,
            0x21, 0x39, 0x6c, 0xbb, 0x73, 0x1c, 0x7f, 0x1b, 0x0b, 0x4a, 0xa6, 0x44, 0x0b, 0xf3,
            0xa8, 0x2f, 0x4e, 0xda, 0x7e, 0x39, 0xae, 0x64, 0xc6, 0x70, 0x8c, 0x54, 0xc2, 0x16,
            0xcb, 0x96, 0xb7, 0x2e, 0x12, 0x13, 0xb4, 0x52, 0x2f, 0x8c, 0x9b, 0xa4, 0x0d, 0xb5,
            0xd9, 0x45, 0xb1, 0x1b, 0x69, 0xb9, 0x82, 0xc1, 0xbb, 0x9e, 0x3f, 0x3f, 0xac, 0x2b,
            0xc3, 0x69, 0x48, 0x8f, 0x76, 0xb2, 0x38, 0x35, 0x65, 0xd3, 0xff, 0xf9, 0x21, 0xf9,
            0x66, 0x4c, 0x97, 0x63, 0x7d, 0xa9, 0x76, 0x88, 0x12, 0xf6, 0x15, 0xc6, 0x8b, 0x13,
            0xb5, 0x2e, 0xc0, 0x87, 0x59, 0x24, 0xc1, 0xc7, 0x98, 0x79, 0x47, 0xde, 0xaf, 0xd8,
            0x78, 0x0a, 0xcf, 0x49,
        ];

        let cipher = XChaCha20Poly1305::new((&key).into());
        let actual_ct = cipher
            .encrypt((&nonce).into(), Payload { msg: pt, aad: &aad })
            .unwrap();
        assert_eq!(actual_ct.as_slice(), expected_ct);
        let roundtrip = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &actual_ct,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(roundtrip.as_slice(), pt);

        // RFC 5869 Section A.1 HKDF-SHA256 Test Case 1 deterministic extraction & expansion.
        let ikm = [0x0bu8; 22];
        let salt: [u8; 13] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let (prk, hk) = Hkdf::<sha2::Sha256>::extract(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).unwrap();
        assert_eq!(
            hex::encode(prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn kat_hpke_rfc9180_deterministic_keypair_and_context_binding() {
        // RFC 9180 §7.1.3 DeriveKeyPair deterministic key derivation over DHKEM(X25519, HKDF-SHA256).
        let ikm = [0x42u8; 32];
        let (sk_a, pk_a) = X25519HkdfSha256::derive_keypair(&ikm);
        let (sk_b, pk_b) = X25519HkdfSha256::derive_keypair(&ikm);
        assert_eq!(pk_a.to_bytes(), pk_b.to_bytes());
        assert!(sk_a == sk_b);

        let mut sk_raw = [0u8; 32];
        let mut pk_raw = [0u8; 32];
        sk_raw.copy_from_slice(sk_a.to_bytes().as_slice());
        pk_raw.copy_from_slice(pk_a.to_bytes().as_slice());
        assert_eq!(x25519_public_key_from_secret(&sk_raw).unwrap(), pk_raw);

        // Low-order / degenerate X25519 public keys rejected.
        for low in &X25519_LOW_ORDER_POINTS {
            assert!(validate_x25519_public_key_bytes(low).is_err());
        }

        // HPKE Base wrap & unwrap bound to SealContext AAD.
        let dek = generate_capsule_dek().unwrap();
        let salt = generate_random_bytes::<32>().unwrap();
        let ctx = SealContext {
            protocol_version: NSEP_PROTOCOL_VERSION_V0_2.to_string(),
            vendor_id: "vendor-a".to_string(),
            application_id: "app-x".to_string(),
            application_version: "1.0.0".to_string(),
            release_sequence: 1,
            execution_requirements: ExecutionRequirements::default(),
            cipher_suite: SEALING_CIPHER_SUITE_HPKE_XCHACHA20.to_string(),
            hkdf_salt_b64: STANDARD.encode(*salt),
            supply_chain_binding: None,
        };
        let (ctx_cbor, ctx_sha) = ctx.canonical_cbor_and_sha256().unwrap();
        let rec = make_recipient_record("ent-r1", "ent-a", pk_raw);
        let wrapped = wrap_dek_for_recipient(&rec, &dek, &ctx_cbor, &ctx_sha).unwrap();
        let unwrapped =
            unwrap_dek_with_secret_key(&sk_raw, &pk_raw, &wrapped, &ctx_cbor, &ctx_sha).unwrap();
        assert_eq!(&*unwrapped, &*dek);

        // Tampering any context parameter rejects HPKE unwrap.
        let mut altered_ctx = ctx.clone();
        altered_ctx.release_sequence = 2;
        let (alt_cbor, alt_sha) = altered_ctx.canonical_cbor_and_sha256().unwrap();
        assert!(
            unwrap_dek_with_secret_key(&sk_raw, &pk_raw, &wrapped, &alt_cbor, &alt_sha).is_err()
        );
    }

    #[test]
    fn stream_encrypt_decrypt_roundtrip_and_tampering_checks() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path();
        let src = root.join("model.bin");
        let sealed_sha_dir = root.join("sealed/sha256");
        fs::create_dir_all(&sealed_sha_dir).unwrap();

        // Span multiple small chunks (use 1 KiB chunk size via custom ResourceLimits).
        let limits = ResourceLimits {
            stream_chunk_size_bytes: 1024,
            ..ResourceLimits::default()
        };
        let data: Vec<u8> = (0..3_500u32)
            .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
            .collect();
        fs::write(&src, &data).unwrap();

        let dek = generate_capsule_dek().unwrap();
        let salt = generate_random_bytes::<32>().unwrap();
        let ctx_sha = sha256_prefixed(b"seal-ctx");

        let (desc, entry) = stream_encrypt_payload_to_sealed(
            &src,
            &sealed_sha_dir,
            "model/weights.bin",
            false,
            &dek,
            &salt,
            &ctx_sha,
            &limits,
            0,
        )
        .unwrap();
        assert_eq!(desc.chunk_count, 4);
        assert_eq!(entry.plaintext_size, 3500);
        assert_eq!(desc.ciphertext_size, 3500 + 4 * AEAD_TAG_BYTES);

        let ct_path = sealed_sha_dir.join(&desc.ciphertext_sha256);
        let mut sealed_file = open_regular_file_path_nofollow(&ct_path).unwrap();
        let dec_path = root.join("decrypted.bin");
        let mut dec_file = File::create(&dec_path).unwrap();

        stream_decrypt_sealed_payload_to_file(
            &mut sealed_file,
            &mut dec_file,
            &desc,
            &entry,
            &dek,
            &salt,
            &ctx_sha,
            &limits,
        )
        .unwrap();
        assert_eq!(fs::read(&dec_path).unwrap(), data);

        // Tampering context AAD must fail chunk authentication.
        let mut sealed_file = open_regular_file_path_nofollow(&ct_path).unwrap();
        let dec_bad_ctx = root.join("decrypted_bad_ctx.bin");
        let mut dec_bad_f = File::create(&dec_bad_ctx).unwrap();
        let err = stream_decrypt_sealed_payload_to_file(
            &mut sealed_file,
            &mut dec_bad_f,
            &desc,
            &entry,
            &dek,
            &salt,
            &sha256_prefixed(b"other-ctx"),
            &limits,
        )
        .unwrap_err();
        assert!(matches!(err, NsepError::SealingError(_)));

        // Corrupting ciphertext chunk 0 must fail AEAD verification.
        let mut tampered = fs::read(&ct_path).unwrap();
        tampered[12] ^= 0xff;
        let tampered_path = root.join("tampered.bin");
        fs::write(&tampered_path, &tampered).unwrap();
        let mut tampered_f = File::open(&tampered_path).unwrap();
        let mut out_f = File::create(root.join("out_tampered.bin")).unwrap();
        assert!(stream_decrypt_sealed_payload_to_file(
            &mut tampered_f,
            &mut out_f,
            &desc,
            &entry,
            &dek,
            &salt,
            &ctx_sha,
            &limits,
        )
        .is_err());

        // Truncating trailing bytes must fail AEAD / framing check.
        let truncated_path = root.join("truncated.bin");
        fs::write(&truncated_path, &tampered[..tampered.len() - 5]).unwrap();
        let mut trunc_f = File::open(&truncated_path).unwrap();
        let mut out_trunc = File::create(root.join("out_trunc.bin")).unwrap();
        assert!(stream_decrypt_sealed_payload_to_file(
            &mut trunc_f,
            &mut out_trunc,
            &desc,
            &entry,
            &dek,
            &salt,
            &ctx_sha,
            &limits,
        )
        .is_err());
    }
}
