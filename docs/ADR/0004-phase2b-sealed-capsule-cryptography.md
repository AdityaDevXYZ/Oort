# ADR 0004: Phase 2-B Sealed Capsule Cryptography & Envelope Architecture

- **Status:** Accepted
- **Date:** 2026-12-14
- **Protocol Scope:** Nectrra Sealed Execution Protocol (`nsep/v0.2`), preserving `nsep/v0.1` compatibility
- **Related ADRs:** [0001-foundational-decisions.md](./0001-foundational-decisions.md), [0002-phase1-protocol-decisions.md](./0002-phase1-protocol-decisions.md), [0003-oci-runtime-integration.md](./0003-oci-runtime-integration.md)

## Context

In Phase 1 and Phase 2-A (`nsep/v0.1`), capsules carry vendor-authenticated manifests (`manifest.cbor`) and DSSE signatures, while workload payload files sit as plaintext content-addressed blobs under `payload/sha256/<hex>`. That establishes authenticity and integrity, not confidentiality against unauthorized intermediaries or multi-enterprise distribution leakage.

Phase 2-B introduces **Sealed Capsule Distribution**: capsules whose workload payloads remain confidential at rest and in air-gapped transit, encrypted with per-capsule Data Encryption Keys (DEKs) wrapped specifically for one or more authorized enterprise recipients, without:

- inventing custom cryptographic primitives or key-wrapping protocols,
- introducing online KMS/PKI network dependencies,
- weakening `TrustDomain` boundaries (no NECTRRA escrow or vendor access to enterprise private keys),
- buffering unbounded payloads into memory, or
- violating workspace `#![forbid(unsafe_code)]`, `rust-version = "1.88"`, or `deny.toml` policies.

## Decision

### 1. Explicit Protocol Versioning (`nsep/v0.1` vs `nsep/v0.2`)

- Preserve `nsep/v0.1` (`CapsuleManifest`) canonical CBOR encoding and digest behavior **byte-for-byte unchanged**.
- Introduce **`nsep/v0.2`** (`CapsuleManifestV2`) with explicit `SealingMode`:
  - `SealingMode::Sealed`: encrypted payload blobs live exclusively under `sealed/sha256/<ciphertext_sha256>`; `payload/` MUST NOT exist in sealed bundles or inside the enclave persistent `capsules/` store.
  - `SealingMode::Plaintext`: unsealed `v0.2` capsule (for bundles carrying `nsep/v0.2` supply-chain metadata without confidentiality sealing), permitted **only** when policy `require_sealed == false`.
- **Fail-Closed Policy Rule:** Any verification, import, or deployment policy with `require_sealed == true` MUST reject both `nsep/v0.1` and unsealed `nsep/v0.2` capsules. Silent fallback to plaintext is forbidden.

### 2. Cryptographic Suite Selection & MSRV Evaluation

We evaluated two established AEAD constructions against OORT's actual workspace dependency graph (`cargo metadata --filter-platform aarch64-linux-android` + crates.io inspection with `rust-version = "1.88"` and `deny.toml`):

| Candidate | Key-Wrap / KDF | Streaming Payload AEAD | Workspace MSRV `1.88` Check | Decision |
|---|---|---|---|---|
| **AES-256-GCM** (`aes-gcm 0.11.1`) | HPKE RFC 9180 / AES-GCM | `aes-gcm` + `aead-stream` | **`aes 0.9.4` declares `rust-version = "1.89"` (> `1.88`)** | Deferred for future cipher-suite expansion once MSRV >= 1.89 or hardware KMS backends are added |
| **XChaCha20-Poly1305** (`chacha20poly1305 0.11.0`) + **RFC 9180 HPKE** (`hpke 0.15.3`) + `aead-stream 0.6.0` + `hkdf 0.13.0` | **HPKE Base Mode:** `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305` | **`XChaCha20Poly1305`** via Rogaway/McGrew OAE2 **`StreamBE32`** (64 KiB bounded chunks) | All transitive crates declare `rust-version <= 1.88`; zero `unsafe` in OORT; unifies cleanly with existing `curve25519-dalek 5.1.0`, `sha2 0.11.3`, `getrandom 0.4.x`, `zeroize 1.9.2`, `subtle 2.6.1` with zero duplicate crypto crates | **Selected for `nsep/v0.2` Suite v1** |

Justification for `XChaCha20Poly1305` + `StreamBE32`:
- Pure constant-time ARX operations without secret-dependent lookup tables across heterogeneous Linux/Android/macOS CPUs where hardware AES extensions cannot be assumed uniformly in software simulation.
- `StreamBE32` over `XChaCha20Poly1305` uses a **19-byte (152-bit) OS-CSPRNG nonce prefix** plus a big-endian 32-bit chunk counter and 1-byte finality flag (`24` bytes total), making per-payload nonce collisions negligible even at large archive counts while enforcing OAE2 chunk ordering, truncation resistance, and boundary finality.
- Explicit cipher-suite tag (`hpke-x25519-hkdf-sha256-chacha20poly1305+hkdf-sha256+xchacha20poly1305-stream-be32`) in canonical `SealContext` and signed `manifest.cbor` prevents downgrade and algorithm-confusion attacks. Unknown suite tags fail closed.

### 3. Non-Circular Envelope Architecture & Context Binding

To bind every DEK wrap and every payload chunk cryptographically to the capsule identity without introducing hash circularity with `manifest.cbor`:

1. **Pre-encryption `SealContext` (canonical CBOR + SHA-256):**
   Commits immutably to:
   - `protocol_version` (`"nsep/v0.2"`)
   - `vendor_id`, `application_id`, `application_version`, `release_sequence`
   - `execution_requirements`
   - `cipher_suite`
   - `hkdf_salt` (`32` bytes from OS CSPRNG)
   - optional `supply_chain_binding` (`sbom_sha256`, `sbom_format`, `sbom_spec_version`, `sbom_completeness`)
2. **Fresh 256-bit DEK (`capsule_dek`) & Subkeys:**
   - Generated from OS CSPRNG (`getrandom`), wrapped in `Zeroizing<[u8; 32]>`.
   - `HKDF-SHA256(ikm = capsule_dek, salt = hkdf_salt)` derives independent 256-bit subkeys:
     - **Digest-table subkey:** binds `(b"nsep/v0.2/plaintext-digest-table", seal_context_sha256, table_nonce)`. Encrypts the CBOR table mapping `(logical_path, plaintext_size, plaintext_sha256)` with `XChaCha20Poly1305` + AAD `seal_context_sha256` so even confirmation/dictionary attacks against low-entropy plaintext hashes are blocked without a recipient key.
     - **Per-payload subkey:** binds `(b"nsep/v0.2/payload-stream", seal_context_sha256, logical_path, plaintext_size, stream_nonce_prefix)`. Encrypts the payload in bounded `64 KiB` chunks (`StreamBE32`), authenticating each chunk with AAD binding `(seal_context_sha256, logical_path, plaintext_size, ciphertext_nonce_prefix)`.
3. **Multi-Recipient RFC 9180 HPKE Wrapping (`WrappedDekRecipient`):**
   - For each unique active authorized enterprise recipient X25519 public key:
     - HPKE `info` includes `b"nsep/v0.2/hpke-dek-wrap" || seal_context_cbor`.
     - HPKE `aad` binds `recipient_key_id`, `enterprise_id`, `recipient_public_key_sha256`, and `seal_context_sha256`.
   - Duplicate recipient `key_id`s, revoked recipient keys, vendor keys, and NECTRRA keys are rejected before wrapping.
4. **Vendor Signature (`signatures/vendor.dsse.json`):**
   - Vendor signs canonical `manifest.cbor` (`Vendor` + `VendorRelease`), committing to `SealContext`, ciphertext descriptors (`sealed/sha256/<ct_hex>`, chunk count, nonce prefix, ciphertext size), encrypted digest table, and wrapped DEK envelopes.
   - Recipients therefore authenticate **who produced the ciphertext** before ever attempting recipient unwrapping or decryption.

### 4. TrustStore Recipient Lifecycle & Custody Boundary

- Extend `TrustStore` to `oort-trust-store/v0.2` (backwards-compatible with `oort-trust-store/v0.1`; files tagged `v0.1` containing `recipients` fail closed).
- Add `TrustedRecipientKeyRecord` restricted strictly to `TrustDomain::Enterprise`:
  - `key_id` globally unique across **both** signing keys (`keys`) and recipient keys (`recipients`).
  - X25519 public key validated (32 bytes, non-all-zero low-order point rejected) and globally unique across recipients.
  - Explicit `RecipientKeyStatus::{Active, Revoked { reason, generation }}` enabling key rotation and immediate fail-closed revocation during both packaging and enclave decryption.
- Define `RecipientKeyProvider` trait + `KeyCustodyAssurance` (`SimulatedSoftware`, `OsProtectedKeystore`, `HardwareHsmOrTpm`).
- Provide `LocalSoftwareRecipientKeyProvider` explicitly labeled `SIMULATED - NOT FOR PRODUCTION`: OS CSPRNG X25519 keygen, `0o600` `O_NOFOLLOW` persistence, `Zeroizing` memory handling, redacted `Debug`.
- **NECTRRA Trust Domain Prohibition:** NECTRRA keys MUST NOT act as decryption recipients, vendor signers, or enterprise approvers.

### 5. Lifecycle Enforcement Gate (Verify -> Approve -> Commit Gates -> Unwrap -> Stage -> Cleanup)

- **Import / Verify Stage:** Verifies strict layout, canonical `manifest.cbor`, vendor DSSE signature, supply-chain evidence, ciphertext blob sizes & SHA-256 digests, and enclave-bound enterprise approvals **without writing plaintext**. `copy_verified_capsule` atomically persists only encrypted `sealed/sha256/<ct_hex>` blobs inside enclave `capsules/`.
- **Deploy / Update Staging Gate:** Decryption occurs **only after**:
  1. vendor authenticity succeeds,
  2. enclave-bound `EnterpriseApproval` v2 succeeds,
  3. supply-chain policy checks succeed,
  4. anti-rollback floor & execution requirements checks pass,
  5. `TrustedRecipientKeyRecord` in `TrustStore` matches local enterprise, is `Active` (not revoked), and matches local `RecipientKeyProvider`.
- **Plaintext Boundary & Staging:** Streaming decryption outputs directly into owner-only (`0o700`) private staging or OCI container `rootfs/` inside bounded I/O (`64 KiB` chunks), verifying both AEAD chunk authentication and post-decrypt plaintext SHA-256 + exact byte length against the decrypted digest table.

## Security Boundaries & Honest Limitations

1. **Software Simulation Custody (`LocalSoftwareRecipientKeyProvider`):** Protects keys on disk with `0o600` no-follow files in a single-host software model. It does **not** resist privileged host administrators, kernel memory inspection, or hardware cloning. Hardware HSM/TPM/TEE custody is deferred to Phase 3.
2. **Best-Effort `Zeroizing`:** `zeroize::Zeroizing` overwrites transient Rust buffers on drop, which reduces exposure lifetime in ordinary user-space memory. It does **not** eliminate kernel page caches, OS swap/core dumps if enabled on host, or compiler-spilled temporaries prior to drop.
3. **Vendor Origin Knowledge:** The vendor generates the DEK and plaintext before sealing, so zeroizing inside OORT packaging does **not** prove the vendor did not retain a copy of the plaintext or DEK prior to release.
4. **Authorized Runtime Plaintext Exposure:** While running under an authorized workload deployment in Phase 2 (`SimulatedWorkloadRuntime` or rootless OCI without hardware confidential computing), decrypted payload bytes necessarily reside transiently in private `0o700` staging/rootfs on the host filesystem, cleaned up after completion, failure, or crash recovery. Confidential-computing encrypted memory execution is Phase 3.
