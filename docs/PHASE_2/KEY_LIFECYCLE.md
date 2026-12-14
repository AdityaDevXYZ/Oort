# OORT Phase 2-B: Recipient Key Lifecycle & Custody Boundary

- **TrustStore Schema:** `oort-trust-store/v0.2` (`TRUST_STORE_FORMAT_VERSION_V0_2`) — backward-compatible with `oort-trust-store/v0.1`
- **Primary Implementation:** [`crates/nsep-core/src/trust.rs`](../../crates/nsep-core/src/trust.rs), [`crates/nsep-core/src/providers.rs`](../../crates/nsep-core/src/providers.rs), [`crates/nsep-core/src/sealing.rs`](../../crates/nsep-core/src/sealing.rs)

---

## 1. Recipient Key Registry (`TrustStore v0.2`)

`TrustStore` stores signing keys (`keys: Vec<TrustedKeyRecord>`) and HPKE recipient keys (`recipients: Vec<TrustedRecipientKeyRecord>`) separately while enforcing **global uniqueness across both tables**:

- **Format Version Rule:**
  - `oort-trust-store/v0.1` stores **must not** contain `recipients` (`recipients.is_empty()` enforced on load and save, failing closed otherwise).
  - Adding an enterprise recipient upgrades the store cleanly to `oort-trust-store/v0.2` on save.
- **Trust Domain Restriction:**
  - Only `TrustDomain::Enterprise` keys may be registered in `TrustStore.recipients` or targeted during `pack --seal`.
  - Vendor and NECTRRA keys are strictly rejected from recipient registration and DEK wrapping.
- **Public Key & Identity Validation:**
  - Raw X25519 32-byte public keys undergo canonical base64 decoding and small-subgroup / low-order u-coordinate rejection (`validate_x25519_public_key_bytes`).
  - `public_key_sha256` must equal `"sha256:" || sha256_hex(&raw_pk_32)`.
  - `key_id` cannot collide with any signing key in `keys` or any other recipient key in `recipients`.
  - Raw 32-byte public keys cannot be duplicated across recipient entries.

---

## 2. `RecipientKeyProvider` & Software Simulation Boundary

Key custody is abstracted behind [`RecipientKeyProvider`](../../crates/nsep-core/src/providers.rs):

- `KeyCustodyAssurance`:
  - `SimulatedSoftware` *(Phase 2-B implemented)*
  - `OsProtectedKeystore` *(Reserved for OS keychains)*
  - `HardwareHsmOrTpm` *(Reserved for Phase 3 PKCS#11 / TPM 2.0 / TEE)*
- `LocalSoftwareRecipientKeyProvider` (**explicitly labeled `SIMULATED - NOT FOR PRODUCTION`**):
  - Generates fresh 32-byte X25519 keys via OS CSPRNG, deriving the public key via `x25519-dalek` and persisting JSON format `"oort-recipient-key/v1"` (`RECIPIENT_KEY_FILE_FORMAT_VERSION`) with bounded reads (`MAX_RECIPIENT_KEY_FILE_BYTES = 64 KiB`).
  - Uses atomic no-clobber writes, intermediate symlink path guards (`check_no_intermediate_user_symlinks`), `O_NOFOLLOW`, restrictive `0o600` POSIX permissions (rejecting existing permissive key files on load), and `zeroize::Zeroizing<[u8; 32]>` memory wrappers.
  - Custom `Debug` implementation redacts secret bytes (`secret_key_x25519_b64: "[REDACTED]"`).

---

## 3. Lifecycle Operations

### 3.1 Generation & Enrollment
```bash
oort-cp keygen \
  --role recipient \
  --key-id ent-a-rcpt-1 \
  --enterprise-id ent-a \
  --out ./ent-a-rcpt-1.json \
  --trust-store ./trust-store.json
```
- Acquires exclusive `TsLock` (`TrustStore::update_at_path`) when updating `--trust-store`, checks global uniqueness, validates the X25519 public key, upgrades format to `oort-trust-store/v0.2` if needed, and atomically replaces the store file.
- `oort-pkg` never holds or reads Enterprise private recipient files; vendors read only public `TrustedRecipientKeyRecord` entries from `trust-store.json`.

### 3.2 Listing & Inspection
```bash
oort-cp recipient list --trust-store ./trust-store.json [--enterprise-id ent-a]
```
Outputs public metadata (`key_id`, `enterprise_id`, `public_key_sha256`, `status`, `generation`).

### 3.3 Key Rotation & Multi-Recipient Transition
To rotate `ent-a-rcpt-1` -> `ent-a-rcpt-2` safely in offline operations:
1. Generate the new active recipient key (`--role recipient --key-id ent-a-rcpt-2 --trust-store ...`).
2. Vendors may wrap transition capsules (`pack --seal --recipient-enterprise ent-a`) for **both** active Enterprise keys so existing and rotated nodes can decrypt cleanly, or target `--recipient-key-id ent-a-rcpt-2` exclusively.
3. Revoke `ent-a-rcpt-1` once migration is complete.

### 3.4 Revocation (Fail-Closed Enforcement)
```bash
oort-cp recipient revoke \
  --trust-store ./trust-store.json \
  --key-id ent-a-rcpt-1 \
  --reason "annual key rotation"
```
- Transitions `status` from `RecipientKeyStatus::Active` to `RecipientKeyStatus::Revoked { reason, generation }` under exclusive `TsLock`.
- Revoking an already-revoked or unknown `key_id` returns a `TrustViolation` error cleanly.
- **Revocation effects enforced fail-closed:**
  1. `pack_capsule_v2` / `oort-pkg pack --seal` refuses to seal for any revoked recipient.
  2. `verify_capsule_with_policy` (`--recipient-key`) refuses unwrapping with a local provider whose `TrustStore` record is missing, wrong enterprise, key-fingerprint-mismatched, or `Revoked`.
  3. `deploy_capsule` / `update_capsule` refuse DEK unwrapping before touching payload staging/execution if the local recipient key has been revoked.

---

## 4. Lock Hierarchy Preservation

All recipient mutations and read/unwrap checks follow OORT's global acyclic lock hierarchy without inverse edges:
- `TrustStore` reads and revocations use `TsLock` (Tier 0, `Shared` for reads, `Exclusive` for registration/revocation).
- During enclave `deploy` / `update`, `TrustStore` loading acquires `TsLock` first (Tier 0) or reads snapshot under Tier 0 *before* holding `L1` (`enclave.lock`), keeping lock acquisition strictly `TsLock (0) -> L1 (1) -> L2 (2) -> L3 (3)` deadlock-free.

---

## 5. Honest Custody Limitations

1. **Software Disk Custody vs. Host Root (`TA-1`):** `LocalSoftwareRecipientKeyProvider` stores secret key seeds as `0o600` host JSON files (`SIMULATED - NOT FOR PRODUCTION`). A privileged root administrator or host snapshot clone can read those files. Phase 3 replaces this provider with TPM/HSM/TEE custody.
2. **Best-Effort `Zeroizing` Memory Clearing:** `Zeroizing` clears transient DEKs, subkeys, and HPKE shared secrets on Rust drop, minimizing user-space retention windows, but cannot purge host kernel caches, swap partitions, memory snapshots taken prior to drop, or compiler register spills.
3. **Prior Vendor Knowledge:** Because the vendor originates plaintext payloads and fresh per-capsule DEKs during `pack_capsule_v2`, OORT's best-effort zeroization does not prevent a malicious vendor build pipeline from retaining plaintext it sealed.
