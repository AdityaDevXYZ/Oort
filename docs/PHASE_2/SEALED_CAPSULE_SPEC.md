# OORT Phase 2-B: Sealed Capsule Format Specification (`nsep/v0.2`)

- **Protocol Version:** `nsep/v0.2` (`NSEP_PROTOCOL_VERSION_V0_2`)
- **Backward Compatibility:** `nsep/v0.1` canonical CBOR manifests (`CapsuleManifest`) remain byte-for-byte unchanged and verifiable unless policy sets `require_sealed: true`.
- **Architecture Decision:** [ADR 0004: Phase 2-B Sealed Capsule Cryptography & Envelope Architecture](../ADR/0004-phase2b-sealed-capsule-cryptography.md)
- **Primary Implementation:** [`crates/nsep-core/src/sealing.rs`](../../crates/nsep-core/src/sealing.rs), [`crates/nsep-core/src/manifest.rs`](../../crates/nsep-core/src/manifest.rs), [`crates/nsep-core/src/capsule.rs`](../../crates/nsep-core/src/capsule.rs)

---

## 1. Purpose & Trust Separation

Phase 2-B adds offline payload confidentiality for air-gapped OORT distribution without breaking the three-domain trust architecture:

1. **Vendor Authenticity Is Distinct From Confidentiality:** Vendors encrypt payloads with a fresh per-capsule DEK and wrap that DEK for one or more explicitly authorized Enterprise recipients, then sign canonical `manifest.cbor` with `KeyRole::VendorRelease` (`signatures/vendor.dsse.json`). Encryption without a trusted `VendorRelease` signature is rejected.
2. **Enterprise Custody Exclusivity:** Recipients decode DEKs locally using `RecipientKeyProvider` keys pinned in `TrustStore.recipients` under `TrustDomain::Enterprise`. Vendors never receive Enterprise private keys, and **NECTRRA holds zero escrow or decryption keys**.
3. **Fail-Closed Policy Posture:** `OfflineVerificationPolicy::require_sealed == true` unconditionally rejects `nsep/v0.1` capsules and `nsep/v0.2` capsules with `SealingMode::Plaintext`.

---

## 2. Cryptographic Primitives & Cipher Suite

Explicit suite identifier:
- Capsule cipher suite: `"hpke-x25519-hkdf-sha256-chacha20poly1305+hkdf-sha256+xchacha20poly1305-stream-be32"` (`SEALING_CIPHER_SUITE_HPKE_XCHACHA20`)
- Recipient KEM/AEAD identifier: `"hpke-x25519-hkdf-sha256-chacha20poly1305"` (`RECIPIENT_ALGORITHM_HPKE_X25519_CHACHA`)

| Mechanism | Standard / Construction | Parameters & Crate Backing |
|---|---|---|
| **Asymmetric DEK Wrap** | RFC 9180 HPKE Base Mode (`OpModeS::Base` / `OpModeR::Base`) | `DHKEM(X25519, HKDF-SHA256)`, KDF `HKDF-SHA256`, AEAD `ChaCha20Poly1305` via `hpke 0.15` |
| **Per-Capsule Salt & DEK** | OS CSPRNG via `getrandom` | Fresh 256-bit `capsule_dek` + 256-bit `hkdf_salt` held in `Zeroizing<[u8; 32]>` |
| **Subkey Derivation** | RFC 5869 `HKDF-SHA256` (`hkdf 0.13`) | Derives disjoint 256-bit keys for the plaintext digest table and each payload stream |
| **Plaintext Digest Table AEAD** | `XChaCha20Poly1305` (`chacha20poly1305 0.11`) | 24-byte random nonce (`DIGEST_TABLE_NONCE_BYTES`), AAD = `seal_context_sha256` |
| **Streaming Payload AEAD** | Rogaway/McGrew OAE2 `StreamBE32<XChaCha20Poly1305>` (`aead-stream 0.6`) | 19-byte random nonce prefix + 4-byte chunk counter + 1-byte finality flag; default `64 KiB` plaintext frame size (`stream_chunk_size_bytes <= 1 MiB`); 16-byte Poly1305 tag per frame (`AEAD_TAG_BYTES`) |

> [!NOTE]
> `aes 0.9.4` (required by `aes-gcm 0.11.1`) declares `rust-version = "1.89"`, exceeding OORT's `1.88` workspace MSRV. All selected Phase 2-B crates satisfy MSRV `<= 1.88`, `#![forbid(unsafe_code)]`, and `deny.toml` without duplicate cryptography stacks.

---

## 3. On-Disk Directory Layout (`nsep/v0.2`)

Strict layout validation in `capsule.rs` enforces mutually exclusive payload directories:

### Sealed Capsule (`SealingMode::Sealed`)
```text
<capsule_root>/
  manifest.cbor                 # Canonical RFC 8949 CBOR (CapsuleManifestV2, protocol_version="nsep/v0.2")
  signatures/
    vendor.dsse.json            # Required VendorRelease Ed25519 DSSE envelope over manifest.cbor
    provenance.dsse.json        # Optional in-toto v1 / SLSA Provenance v1 DSSE envelope (Phase 2-C)
  approvals/
    *.json                      # Optional / policy-required enclave-bound EnterpriseApproval v2 DSSEs
  sealed/
    sha256/<ciphertext_hex>     # Content-addressed STREAM ciphertext blobs (content_address="sha256/<ciphertext_hex>")
  supply_chain/                 # Optional directory present iff supply_chain.sbom is populated
    sbom.json                   # CycloneDX 1.5/1.6 or SPDX 2.3 JSON
```

- Sealed capsules **must not** contain a `payload/` directory, either in transport packages or inside `<enclave_dir>/capsules/<sha256>/`.
- Unsealed `nsep/v0.2` capsules (`SealingMode::Plaintext`) use `payload/sha256/<plaintext_hex>` and **must not** contain a `sealed/` directory or `sealing` header.
- Unknown root entries, symlinks, FIFOs/devices/sockets, unreferenced blobs, and `supply_chain/` directories with no manifest `sbom` commitment fail closed.

---

## 4. Non-Circular Envelope Architecture & Domain Separation

To prevent hash cycles while cryptographically binding HPKE key wrapping and payload streams to release metadata:

1. **`SealContext` Commitment (Pre-Encryption):**
   Canonical CBOR serialization (`seal_ctx_cbor`) and `"sha256:<hex>"` digest (`seal_context_sha256`) cover:
   - `protocol_version` (`"nsep/v0.2"`)
   - `vendor_id`, `application_id`, `application_version`, `release_sequence`
   - `execution_requirements` (`ExecutionRequirements` v2 or v3)
   - `cipher_suite` (`SEALING_CIPHER_SUITE_HPKE_XCHACHA20`)
   - `hkdf_salt_b64` (standard canonical base64 of 32-byte salt)
   - `supply_chain_binding`: `Option<SealSupplyChainBinding>` (`sbom_format`, `sbom_spec_version`, `sbom_completeness`, `sbom_sha256`)

2. **Encrypted Plaintext Digest Table:**
   Plaintext digests and byte lengths are **not exposed** in `manifest.cbor` for sealed capsules:
   - HKDF info: `"nsep/v0.2/plaintext-digest-table|" || seal_context_sha256 || "|" || table_nonce`
   - AAD: `"nsep/v0.2/digest-table-aad|" || seal_context_sha256`
   - Ciphertext stores canonical CBOR `Vec<PlaintextDigestEntry>` inside `SealingHeader::encrypted_plaintext_digests_b64`. This blocks dictionary/confirmation attacks against small or known plaintext artifacts by entities lacking a recipient key.

3. **Per-Payload OAE2 STREAM Encryption:**
   For each entry `(logical_path, plaintext_size, stream_nonce_prefix)`:
   - HKDF info: `"nsep/v0.2/payload-stream|" || seal_context_sha256 || "|" || logical_path || "|" || plaintext_size_be || "|" || stream_nonce_prefix`
   - Per-chunk AAD: `"nsep/v0.2/payload-chunk-aad|" || seal_context_sha256 || "|" || logical_path || "|" || plaintext_size_be || "|" || stream_nonce_prefix`
   - Ciphertext descriptor recorded in `CapsuleManifestV2::sealed_payloads` (`SealedPayloadDescriptor`: `logical_path`, `ciphertext_size`, `ciphertext_sha256`, `content_address = "sha256/<ciphertext_sha256>"`, `stream_nonce_prefix_b64`, `chunk_plaintext_size`, `chunk_count`, `executable`).
   - Exact framing check enforced on both encrypt and decrypt: empty file -> `chunk_count = 1`, `ciphertext_size = 16` (1 Poly1305 tag frame); `N > 0` bytes with chunk size `C` -> `chunk_count = ceil(N / C)`, `ciphertext_size = N + chunk_count * 16`. Truncation, extension, reordering, or swapping ciphertext blobs between payloads fails AEAD authentication.

4. **Multi-Recipient HPKE DEK Wrapping (`WrappedDekRecipient`):**
   - Supported up to `limits.max_sealed_recipients` (`MAX_SEALED_RECIPIENTS = 128` default).
   - Rejects weak/low-order Curve25519 points (`X25519_LOW_ORDER_POINTS`) before key exchange.
   - HPKE `info` parameter: `"nsep/v0.2/hpke-dek-wrap|" || seal_ctx_cbor`
   - HPKE `aad` parameter: `"nsep/v0.2/recipient-aad|" || recipient_key_id || "|" || enterprise_id || "|" || recipient_public_key_sha256 || "|" || seal_context_sha256`

5. **Verification & Recomputed Binding:**
   Before unwrapping any DEK or verifying any recipient envelope, verifiers reconstruct `SealContext` directly from the decoded `CapsuleManifestV2` and fail closed unless recomputed `seal_context_sha256` and `hkdf_salt_b64` match `SealingHeader` verbatim.

---

## 5. Honest Plaintext Boundary & Limitations

1. **Pre-Unwrap Authentication Ordering:** `import_capsule` and `verify_capsule` verify structural integrity, vendor DSSE signatures, supply-chain evidence, ciphertext SHA-256 digests, and approvals without writing plaintext to disk. Inside the enclave store (`<enclave_dir>/capsules/<sha256>/`), sealed payloads remain ciphertext.
2. **Runtime Execution Window:** Upon authorized `deploy` / `update` — strictly *after* approval, anti-rollback floor, `ExecutionRequirements`, host capabilities, and recipient revocation checks pass — payloads stream-decrypt chunk-by-chunk directly into transient `0o700` private `staging/` or rootless OCI `rootfs/` directories, which are removed when execution finishes, fails, or reconciles after a crash.
3. **Host Privileges & Vendor Origin:** Phase 2-B does **not** implement hardware confidential computing (Intel TDX / AMD SEV-SNP / NVIDIA CC) or HSM custody (deferred to Phase 3). A privileged host admin during active workload execution, or the originating vendor who constructed the plaintext before sealing, can observe the payload bytes.
