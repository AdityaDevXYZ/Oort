# ADR 0002: Phase 1 Protocol, Serialization, and Cryptographic Decisions

**Status:** Accepted (Phase 1 — OORT MVP v0.1 Implementation)  
**Date:** 2026-12-06  
**Authors:** OORT Engineering / NECTRRA  
**Amends / Extends:** [ADR 0001](0001-foundational-decisions.md) (preserved unmodified)

---

## Context

Phase 1 implements the local end-to-end OORT MVP (`v0.1`) on the installed Rust toolchain (`rustc 1.97.1`, `cargo 1.97.1`, Rust 2021 edition). ADR 0001 left two implementation-level choices open for Phase 1 resolution:
1. Canonical serialization format (deterministic CBOR vs. canonical JSON).
2. Exact maintained cryptographic and signing crates.

This ADR records the concrete dependency selections, protocol encodings, and security boundaries adopted for Phase 1.

---

## Decisions

### Decision 1: RFC 8949 Core Deterministic CBOR via `serde_ipld_dagcbor` (`0.7.0`)
- **Choice:** Use `serde_ipld_dagcbor` (`0.7.0`, license `MIT OR Apache-2.0`) for encoding and strict decoding of signed NSEP manifests (`manifest.cbor`), enterprise approval payloads, and usage receipts.
- **Why `serde_ipld_dagcbor`:**
  - Built atop `cbor4ii` (`1.2.2`), encoding integers and lengths in minimal-byte form and prohibiting indefinite-length items (RFC 8949 Section 4.2.1).
  - Deterministically sorts map/struct keys in CBOR-encoded bytewise lexicographical order (for UTF-8 string keys, shorter strings sort before longer strings, then bytewise UTF-8) before emitting output.
  - On decode (default strict mode, without `less-strict-decoding`), rejects non-minimal integer/length encodings, duplicate map keys, and out-of-order map keys.
- **Float Exclusion Rule:** NSEP v0.1 signed structures strictly forbid floating-point fields (`f32`/`f64`), ensuring full alignment with RFC 8949 Core Deterministic Encoding without float-width differences.
- **Inspection Separation:** CLIs (`oort-pkg inspect`, `oort-cp inspect`) render human-readable JSON for operator visibility, while signatures and digests always bind exclusively to the canonical CBOR bytes.

### Decision 2: DSSE Pre-Authentication Encoding via `dsse` (`0.1.7`)
- **Choice:** Adopt `dsse` (`0.1.7`, license `Apache-2.0`, `#![forbid(unsafe_code)]`) for Dead Simple Signing Envelope construction and verification.
- **Verification Inspection:** Source inspection of `dsse 0.1.7` confirmed:
  - Exact PAE implementation: `"DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`.
  - Canonical base64 decoding (`STANDARD` / `URL_SAFE`, rejecting non-canonical padding bits).
  - Verify-then-read design: `dsse::verify` returns `VerifiedPayload` containing the exact authenticated payload bytes decoded during PAE verification, preventing post-verification re-parsing confusion.
  - Bounds signature arrays (`MAX_SIGNATURES = 1024`) and uses `ed25519_dalek::VerifyingKey::verify_strict` to reject small-order keys and non-canonical signatures.
- **Distinct NSEP Payload Types:** Every artifact class carries a distinct DSSE `payloadType` bound inside PAE to prevent cross-type signature replay:
  - `application/vnd.nectrra.nsep.capsule-manifest.v1+cbor`
  - `application/vnd.nectrra.nsep.enterprise-approval.v1+cbor`
  - `application/vnd.nectrra.nsep.usage-receipt.v1+cbor`

### Decision 3: Cryptography & Randomness Crates (Non-FIPS Development Implementation)
- **Ed25519 Signing:** `ed25519-dalek` (`3.0.0`, license `BSD-3-Clause`, `zeroize` enabled) paired with `dsse::Ed25519Signer` / `Ed25519Verifier`.
- **OS CSPRNG:** `getrandom` (`0.4.3`, license `MIT OR Apache-2.0`) for generating 32-byte Ed25519 secret seeds from the operating system cryptographic random source (`getrandom::fill`).
- **Digests:** `sha2` (`0.11.3`, license `MIT OR Apache-2.0`) for SHA-256 content addressing of payload files, capsule digests, and usage ledger hash chaining.
- **Encoding & CLI:** `base64` (`0.23.x`), `hex` (`0.4.3`), `serde` (`1.0`), `serde_json` (`1.0`), `thiserror` (`2.0`), `clap` (`4.6`).
- **Honest Non-Claim:** Phase 1 **does not claim FIPS 140-2/140-3 validation**.

### Decision 4: Sealed Capsule v0.1 Scope (Integrity + Authentication Only)
- **Choice:** Represent a Phase 1 NSEP v0.1 Sealed Capsule as a deterministic directory bundle:
  - `manifest.cbor`
  - `payload/sha256/<hex>`
  - `signatures/vendor.dsse.json`
  - `approvals/` (containing enterprise approval `.dsse.json` artifacts)
- **Boundary:** In Phase 1, "Sealed Capsule" provides **cryptographic authenticity and content-addressed integrity**, not payload encryption or confidential computing memory protection (deferred to later phases per [MVP_SCOPE.md](../MVP_SCOPE.md)).

### Decision 5: Dual-Authority Role Separation in `TrustStore`
- **Choice:** Every trusted key carries both a `TrustDomain` (`Vendor`, `Enterprise`, `Nectrra`) and a `KeyRole` (`VendorRelease`, `EnterpriseApproval`, `EnterpriseMetering`, `NectrraProtocol`).
- **Enforcement:**
  - Only `Vendor` + `VendorRelease` keys may authenticate `manifest.cbor`.
  - Only `Enterprise` + `EnterpriseApproval` keys may authenticate `approvals/`.
  - Only `Enterprise` + `EnterpriseMetering` keys may authenticate `UsageReceipt` artifacts.
  - `Nectrra` holds no Vendor or Enterprise private keys and cannot authorize releases or deployments.

### Decision 6: Explicit Simulation Markers
- **Choice:** All four Phase 1 provider implementations (`SimulatedAttestationProvider`, `LocalSoftwareKeyProvider`, `FileAntiRollbackStore`, `SimulatedWorkloadRuntime`) explicitly report `is_simulated() == true` and emit `SIMULATED - NOT FOR PRODUCTION` markers in CLI output and generated evidence/receipts.

---

## Consequences
- Zero custom cryptographic algorithms or CBOR serializers exist in OORT crates.
- All OORT workspace crates enforce `#![forbid(unsafe_code)]`.
- Replacing simulated providers with TPM 2.0 / TEE / HSM implementations in Phase 3 remains localized behind `nsep-core` provider traits.

---

## Addendum (Phase 1.2-A — AUDIT-001 Remediation)

- **Application-Scoped Ledgers:** Replaced the single shared `metering/usage-ledger.jsonl` with per-application ledgers under `metering/ledgers/<scope_id>.jsonl` + `<scope_id>.meta.json`.
- **Collision-Resistant Scope Derivation:** `metering_scope_id(vendor_id, application_id)` derives `"metering-" || sha256_hex(canonical_cbor(("nsep-metering-scope-v1", vendor_id, application_id)))` from validated identifiers, eliminating delimiter ambiguity.
- **Contiguous Receipt Batching Across Updates:** `export_signed_receipt` exports the earliest contiguous unexported event group sharing `(vendor_id, application_id, capsule_digest, unit_kind)` and advances `last_exported_sequence` to that group's `seq_end`, allowing subsequent exports for newer capsule versions or unit kinds without deadlock.
- **Legacy Global Ledger Handling:** `migrate_legacy_metering_if_present` verifies single-application legacy `metering/usage-ledger.jsonl` + `metering__<vendor>__<app>` state non-destructively (archiving to `.migrated`) and rejects corrupted, mixed-application, or inconsistent legacy files without discarding records.

---

## Addendum (Phase 1.2-B — AUDIT-002 Remediation)

- **Centralized `TrustStore::validate()` Invariants:** All `TrustStore` entry points (`add_key`, `load_from_path`, `from_json_bytes`, `save_to_path`, `verifiers_for`, and `serde::Deserialize`) enforce:
  1. Valid `format_version` (`oort-trust-store/v0.1`) and `nectrra` metadata (`protocol_version`, `publisher`).
  2. Valid non-empty identifiers (`key_id`, `entity_id`) and valid `(domain, role)` pairing (`KeyRole::required_domain()`).
  3. Canonical standard base64 encoding decoding to a 32-byte non-weak Ed25519 verifying key (`!VerifyingKey::is_weak()`).
  4. **Global `key_id` uniqueness** across the entire `TrustStore` (active and inactive records).
  5. **Global Ed25519 public-key uniqueness** across the entire `TrustStore` (no reuse of the same cryptographic key across distinct identities, roles, or alias `key_id`s).
- **Cryptographic Signer-to-Record Binding:** `verify_dsse_with_candidates` / `verify_dsse_envelope` evaluates each candidate `(TrustedKeyRecord, Ed25519Verifier)` individually via `dsse::verify(envelope, &[verifier], 1)` instead of batching and resolving `accepted_keys` by `key_id` string lookup. Every accepted record is bound directly to the exact Ed25519 verifier that validated the PAE signature, preventing colliding `key_id` or attacker-controlled `signatures[].keyid` hints from misattributing signatures.
- **Failure & Compatibility Behavior:** Existing trust stores that previously contained duplicate `key_id`s, reused the same public key across roles/identities, non-canonical base64, or weak Ed25519 keys are rejected fail-closed with typed `NsepError::TrustViolation` or `NsepError::KeyError` (existing files are never mutated or deleted on load failure).

---

## Addendum (Phase 1.2-C — AUDIT-003 Remediation)

- **Import-to-Deploy Trust Boundary:** `deploy_capsule` and `oort-cp deploy` no longer accept arbitrary filesystem/transfer paths. Callers must import a verified capsule into `<enclave_dir>/capsules/<sha256>` first and pass its `"sha256:<hex>"` digest to `deploy`; `deploy_capsule` resolves only the enclave-managed store directory, verifies dual-authority approvals and digest binding, and passes the verified digest to the runtime.
- **Race-Resistant No-Follow Staging:** `stage_verified_payloads` allocates a fresh private (`0o700`) staging directory inside `<enclave_dir>/staging/` via `tempfile::Builder` (`TempDir` cleans up incomplete staging automatically on any error without touching unrelated directories). On Unix (`#[cfg(unix)]`), directory traversal, regular-file source opening, and `O_EXCL` destination file creation use `rustix::fs::openat` with `OFlags::NOFOLLOW`, `OFlags::DIRECTORY`, and `fstat` descriptor checks.
- **Platform Limitation:** Non-Unix platforms lack kernel `openat` + `O_NOFOLLOW` primitives and fall back to user-space `symlink_metadata` + `OpenOptions::create_new(true)` checks (not race-resistant against concurrent local filesystem swaps).
- **Destination-Side Digest & Entrypoint Verification:** Payloads stream in fixed-size chunks from the opened source descriptor to the newly created destination descriptor while hashing the exact written bytes, followed by byte-count verification and destination descriptor readback SHA-256 verification. `SimulatedWorkloadRuntime` verifies `attestation` challenge binding to `capsule_digest`, private staging directory permissions (`0o700`), staged payload SHA-256 digests, and authenticated entrypoint membership immediately before execution, never falling back to any transfer directory.
- **Residual Limitations:** Phase 1 local execution (`SimulatedWorkloadRuntime`) remains a host subprocess simulation rather than a hardware-enforced TEE or OCI sandbox; a privileged host administrator or same-UID process with equivalent filesystem access can still alter local state.

---

## Addendum (Phase 1.2-D — AUDIT-004 Remediation)

- **Restrictive Key File Creation (`LocalSoftwareKeyProvider::save_to_path`):**
  - On Unix, private key JSON files are created atomically with `OpenOptions::create_new(true)` and `OpenOptionsExt::mode(0o600)` (enforcing `0o600` via `fchmod` if process umask altered owner-only bits), never following symlinks or overwriting pre-existing key files. Completed files are flushed and `sync_all()`-ed before returning; write failures clean up only the newly created partial file.
  - Non-Unix platforms use `OpenOptions::create_new(true)` after `symlink_metadata` validation and do not enforce POSIX `0o600` permission bits (explicit platform limitation).
- **Hardened Key Loading (`LocalSoftwareKeyProvider::load_from_path`):**
  - Opens key files via `open_private_key_file_nofollow` (`OFlags::RDONLY | OFlags::NOFOLLOW` + `fstat` regular-file verification on Unix), rejecting symlinks, directories, and non-regular files.
  - On Unix, checks `st_mode & 0o077 == 0` on the open descriptor and rejects group/world-accessible key files with an actionable error instructing the owner to run `chmod 600 <path>`. Existing files are never silently repaired, overwritten, or deleted.
- **Temporary Secret Zeroization & Redaction:**
  - Uses `zeroize::Zeroizing` (`zeroize 1.9.2`) for temporary `[u8; 32]` seed buffers, decoded base64 seed `Vec<u8>` buffers, serialized JSON byte buffers, and `LocalKeyFile` wrappers inside `save_to_path` / `load_from_path`.
  - `ed25519-dalek` (`3.0.0`, `zeroize` feature) implements `Drop` / `ZeroizeOnDrop` on `SigningKey` (zeroizing `secret_key`); `ExpandedSecretKey` constructed temporarily inside `SigningKey::from_bytes` and Rust `String`/`serde_json` intermediate allocations outside `Zeroizing` wrappers are not claimed to guarantee full process-memory erasure (e.g., OS page/swap/core-dump retention remains possible).
  - Custom `fmt::Debug` implementations on `LocalSoftwareKeyProvider`, `LocalKeyFile`, and `SimulatedAttestationProvider` redact secret fields (`[REDACTED]`), and load errors omit secret seed contents.
- **Explicit Production Limitation:** `LocalSoftwareKeyProvider` remains explicitly marked `SIMULATED - NOT FOR PRODUCTION`. Plaintext software keys on disk do not replace HSM, KMS, or TPM-sealed hardware custody required for production deployments.

---

## Addendum (Phase 1.2-E — AUDIT-005 Remediation)

- **Crash-Consistent Atomic State & File Durability (`FileAntiRollbackStore` & `fs_safe`):**
  - `FileAntiRollbackStore::advance_state` replaces shared predictable `.state.json.tmp` writes and unsynced `fs::write` calls with unique temporary files (`.state-tmp-*` created exclusively inside `anti_rollback/`), `flush()`, `sync_all()`, atomic replacement (`tempfile::NamedTempFile::persist`), and parent directory sync (`sync_dir_nofollow` via `rustix::fs::fsync` on Unix).
  - `FileAntiRollbackStore::load_state` opens state files via `O_NOFOLLOW` + regular-file `fstat` checks (`open_regular_file_path_nofollow`), validating `simulated == true`, `last_exported_sequence <= last_sequence`, and non-empty `tail_hash` when `last_sequence > 0`.
- **Usage Recording Transaction Protocol (Workflow A — `UsageLedger::record_event`):**
  - Runs deterministic recovery (`recover_transactions`) before planning the next sequence number.
  - Writes durable intent `<enclave_dir>/metering/ledgers/<scope_id>.pending_record.json` (`nsep-pending-usage-record/v1`) via `write_atomic_replace_nofollow`, then appends the complete `\n`-terminated canonical JSON event line using `open_or_create_append_file_nofollow` (`O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW` on Unix), `flush()`, `sync_all()`, and directory sync.
  - The durable `\n`-terminated append to `<scope_id>.jsonl` is the commit boundary: `AntiRollbackStore::advance_state` runs only *after* the event is durably synced on disk, followed by safe removal of `<scope_id>.pending_record.json` and parent directory sync.
- **Idempotent Outbox & Receipt Export Transaction Protocol (Workflow B — `export_signed_receipt`):**
  - Refuses symlinks and pre-existing unrelated files at `output_path` prior to mutating accounting state (`write_atomic_noclobber_nofollow` / `open_regular_file_path_nofollow`).
  - Stages signed DSSE `UsageReceipt` bytes inside an internal enclave outbox (`<enclave_dir>/metering/outbox/<scope_id>/rcpt-<seq_start>-<seq_end>.dsse.json`) before updating `last_exported_sequence`.
  - Persists `<enclave_dir>/metering/ledgers/<scope_id>.pending_export.json` (`nsep-pending-export-tx/v1`, recording `outbox_receipt_sha256` and receipt metadata without storing caller `output_path`), delivers idempotently to `output_path` (`0o644`), advances `AntiRollbackStore::advance_state`, marks `stage: CheckpointAdvanced`, and cleans up `.pending_export.json` + directory sync.
  - On interrupted retries before checkpoint advance, `export_signed_receipt` reuses the exact validated outbox bytes (never minting duplicate DSSE envelopes, enforcing `enclave_id` match, and allowing an already-delivered byte-identical `output_path` while refusing unrelated files).
- **Authoritative Records & Fail-Closed Recovery (`recover_scoped_metering`):**
  - `UsageLedger::read_and_verify` strictly rejects partial non-`\n`-terminated trailing lines (`MeteringError`).
  - `recover_scoped_metering` truncates uncommitted partial trailing bytes (`set_len` + `sync_all` + dir sync via `open_regular_file_rw_nofollow`) **only** when `<scope_id>.pending_record.json` matches `(prev_seq, prev_hash)`, `AntiRollbackStore` matches `prev_seq`, and the partial bytes are a strict UTF-8 prefix of the pending JSON line; otherwise it fails closed without mutating files.
  - If `<scope_id>.jsonl` is committed exactly 1 verified event ahead of `AntiRollbackStore`, recovery validates prefix hashes (and rejects `None` state if outbox receipts already exist) and rolls `AntiRollbackStore` forward monotonically; divergences of 2+ events, `AntiRollbackStore` ahead of ledger, `tail_hash` mismatches, corrupt journals, missing/SHA-256-mismatched outbox payloads, or `CheckpointAdvanced` without matching `last_exported_sequence` all fail closed non-destructively. Leftover `.tmp-*` / `.state-tmp-*` files are ignored.
- **Explicit Boundaries (`AUDIT-012` & Platform / Simulation Caveats):**
  - `FileAntiRollbackStore` remains explicitly marked `SIMULATED - NOT FOR PRODUCTION` (local disk state cannot defend against a privileged host attacker who snapshots or rewrites local files).
  - Cross-process advisory file locking (`AUDIT-012`) is tracked separately and intentionally not part of AUDIT-005; single-process sequential control-plane execution is assumed.
  - Non-Unix platforms lack portable directory `fsync` (`sync_dir_nofollow` is a documented no-op) and atomic `O_NOFOLLOW` / `RenameFlags::NOREPLACE` kernel guarantees.

---

## Addendum (Phase 1.2-F — AUDIT-006 Remediation)

- **Versioned Unambiguous `ExecutionRequirements` Schema (`nsep-exec-req/v2`):**
  - Replaced the ambiguous Phase 1 boolean `simulated_only: bool` with a self-describing schema (`schema_version = "nsep-exec-req/v2"`) and explicit `SimulationPolicy` enum (`prohibit_simulated`, `require_simulated`, `allow_simulated`).
  - **Compatibility Consequence:** Legacy v0.1 manifests carrying `simulated_only` instead of `schema_version` + `simulation_policy` fail strict canonical CBOR decoding (`#[serde(deny_unknown_fields)]`) rather than silently reinterpreting an ambiguous boolean; global `NSEP_PROTOCOL_VERSION` (`nsep/v0.1`) remains unchanged for `TrustStore`, `EnterpriseApproval`, and `UsageReceipt`.
  - **Field Semantics:**
    1. `schema_version`: Must equal `"nsep-exec-req/v2"`.
    2. `entrypoint`: Optional canonical relative logical path present in `CapsuleManifest.payloads`.
    3. `simulation_policy`:
       - `prohibit_simulated`: Rejects simulated runtimes; requires `RuntimeSimulationKind::NonSimulated`.
       - `require_simulated`: Requires `RuntimeSimulationKind::Simulated` (dev/demo capsules cannot execute in non-simulated production enclaves).
       - `allow_simulated`: Permits either `Simulated` or `NonSimulated` subject to all remaining requirements passing.
    4. `requires_attestation`: When `true`, requires `AttestationAssurance::HardwareBacked` evidence bound to `DeploymentChallenge` (`version`, `capsule_digest`, `runtime_id`, fresh 32-byte OS-random `nonce_hex`) and `expected_enclave_id` when configured. Simulated software quotes (`AttestationAssurance::Simulated`) are rejected.
    5. `network_isolated`: When `true`, requires `NetworkIsolationCapability::Enforced` declared natively by the runtime. Plain host subprocess execution or unverified labels are rejected.
    6. `min_memory_mb`: Required minimum enforceable workload memory allocation/limit in MiB (`1 MiB = 1_048_576 bytes`), checked via overflow-safe `checked_mul(BYTES_PER_MIB)`. A non-zero requirement rejects `MemoryEnforcementCapability::UnenforceableOrUnknown` or insufficient `max_enforceable_mb < min_memory_mb`; `0` requires no minimum enforceable memory guarantee.
  - **Defaults & Demo Packaging Alignment:** `ExecutionRequirements::default()` is strict (`ProhibitSimulated`, `requires_attestation = true`, `network_isolated = true`, `min_memory_mb = 64`), whereas `ExecutionRequirements::simulated_demo(...)` and `oort-pkg pack` default Phase 1 demo flags explicitly declare `require_simulated`, `requires_attestation = false`, `network_isolated = false`, and `min_memory_mb = 0` so manifests never claim unimplemented enforcement.
- **Typed Runtime Capabilities & Double Trust-Boundary Enforcement:**
  - `WorkloadRuntime::capabilities() -> RuntimeCapabilities` reports `runtime_id`, optional `expected_enclave_id`, `RuntimeSimulationKind`, `RuntimeAttestationCapability` (`None`, `SimulatedOnly`, `HardwareBacked`), `NetworkIsolationCapability` (`None`, `Enforced`), and `MemoryEnforcementCapability` (`UnenforceableOrUnknown`, `Enforceable { max_enforceable_mb }`). Capabilities originate exclusively from runtime/provider implementations, never from manifest or caller inputs.
  - **Pre-Staging Control-Plane Gate (`deploy_capsule`):** Verifies capsule signatures/approvals and release floors, checks consistency of `WorkloadRuntime::is_simulated()` and `AttestationProvider::is_simulated()` against their typed classifications, runs `validate_runtime_capabilities_for_requirements`, builds a fresh `DeploymentChallenge`, validates attestation assurance/challenge/identity binding, and only then stages payloads into the private enclave staging directory.
  - **Pre-Launch Runtime Gate (`validate_deployment_spec_and_runtime`):** Re-queries `self.capabilities()` immediately before workload execution inside `WorkloadRuntime::deploy_and_run` (catching mid-flight capability downgrades), verifies `sha256_prefixed(&authenticated_manifest_cbor) == capsule_digest`, decodes canonical `CapsuleManifest` and verifies `parsed.execution_requirements == spec.execution_requirements` and exact `expected_payloads` match (preventing caller-constructed `DeploymentSpec` overrides), verifies fresh `DeploymentChallenge` binding to `capsule_digest` and live `runtime_id`, and rejects missing/simulated/stale/mismatched evidence. No fallback to weaker runtimes occurs and failures execute zero payload code.
- **Honest Non-Production & Test-Fixture Distinction:**
  - `SimulatedAttestationProvider` (`SIMULATED - NOT FOR PRODUCTION`) classifies exclusively as `AttestationAssurance::Simulated` and signs claims in host user space without hardware roots of trust.
  - `SimulatedWorkloadRuntime` (`SIMULATED - NOT FOR PRODUCTION`) honestly declares `Simulation=Simulated`, `Attestation=SimulatedOnly`, `NetworkIsolation=None`, and `Memory=UnenforceableOrUnknown`. It therefore **cannot satisfy** `simulation_policy = prohibit_simulated`, `requires_attestation = true`, `network_isolated = true`, or `min_memory_mb > 0`.
  - Integration tests (`TestOnlyHardwareAttestationFixture`, `ConfigurableProbeRuntime`) are clearly labeled test-only controlled fixtures verifying protocol enforcement, not real TPM/TEE/cgroup hardware isolation.

### Phase 1.2-G Addendum (AUDIT-007 Remediation: Bounded-Memory Processing and Streaming Payload Integrity)

- **Centralized Size & Resource Bounds (`crates/nsep-core/src/limits.rs`):**
  - Explicit OORT Phase 1 defaults live in `ResourceLimits::default()` (`stream_chunk_size_bytes = 64 KiB` bounded within `1..=1 MiB`, `MAX_MANIFEST_CBOR_BYTES = 4 MiB`, `MAX_DSSE_ENVELOPE_BYTES = 8 MiB`, `MAX_TRUST_STORE_BYTES = 2 MiB`, `MAX_ENTERPRISE_APPROVAL_BYTES = 64 KiB`, `MAX_APPROVAL_FILES_PER_CAPSULE = 64`, `MAX_USAGE_RECEIPT_BYTES = 64 KiB`, `MAX_LEDGER_EVENT_LINE_BYTES = 16 KiB`, `MAX_LEDGER_META_BYTES = 16 KiB`, `MAX_PENDING_TX_JOURNAL_BYTES = 32 KiB`, `MAX_ANTI_ROLLBACK_STATE_BYTES = 16 KiB`, `MAX_ACTIVE_DEPLOYMENT_BYTES = 32 KiB`, `MAX_LOCAL_KEY_FILE_BYTES = 64 KiB`, `MAX_CAPSULE_PAYLOAD_COUNT = 4_096`, `MAX_CAPSULE_PAYLOAD_FILE_BYTES = 64 GiB`, and `MAX_CAPSULE_TOTAL_BYTES = 256 GiB`).
  - Overflow-safe aggregate size validation uses `checked_accumulate_payload_bytes` and `validate_single_payload_size` so malformed manifests (such as `u64::MAX` sums) fail cleanly with `NsepError::InvalidManifest` without wrapping.
  - Default public entry points enforce `ResourceLimits::default()`, while `*_with_limits` entry points (`pack_capsule_with_limits`, `verify_capsule_with_limits`, `inspect_capsule_with_limits`, `TrustStore::load_from_path_with_limits`, `TrustStore::from_json_bytes_with_limits`, `UsageLedger::verify_chain_summary_with_limits`, `UsageLedger::read_and_verify_with_limits`, `UsageLedger::record_event_with_limits`, `export_signed_receipt_with_limits`, `verify_signed_receipt_with_limits`, `recover_scoped_metering_with_limits`) accept custom limits for tight policy tuning and boundary testing.
- **Pre-Decode Bounded Metadata Reads (`crates/nsep-core/src/fs_safe.rs`):**
  - `read_bounded_from_reader` (`Read::take(max_bytes + 1)`) and `read_bounded_regular_file_nofollow` / `read_optional_bounded_regular_file_nofollow` reject oversized metadata before JSON/CBOR deserialization, and re-check the open descriptor's length after EOF to detect concurrent file growth during the read.
  - Applied across `manifest.cbor`, `signatures/vendor.dsse.json`, `approvals/*.dsse.json`, `TrustStore` loading, `UsageReceipt` verification/idempotent delivery, scoped ledger `.meta.json`, `.pending_record.json` and `.pending_export.json` journals, `FileAntiRollbackStore` `<scope_id>.state.json`, `deployments/<vendor>__<app>.json`, `LocalSoftwareKeyProvider` key loading, `copy_verified_capsule`, and `oort-pkg` / `oort-cp` `inspect` (`read_dsse_envelope_bounded`).
- **Chunked Streaming SHA-256 Packaging, Verification, and Staging:**
  - `stream_package_payload_nofollow` streams source payloads in `stream_chunk_size_bytes` (`64 KiB` default) chunks into temporary files under `payload/sha256/`, validates source byte-length stability across the stream, verifies destination readback SHA-256 via `hash_opened_file_chunked`, verifies any existing content-addressed blob before reuse (failing closed without overwriting corrupt blobs), and publishes atomically. Failed `pack_capsule` runs clean up partial newly created `output_dir` trees.
  - `verify_capsule` / `verify_capsule_with_limits` authenticates bounded manifest CBOR, DSSE envelopes, and approval counts/sizes *before* trusting payload entries, then streams each `payload/sha256/<hex>` file via `hash_opened_file_chunked` (rejecting mismatches, orphan blobs, and symlinks/non-regular objects). `stage_verified_payloads` streams staging copies under the same checked count and aggregate byte bounds.
- **Streaming `O(1)`-Working-Space Metering Verification & Receipt Aggregation (`crates/nsep-core/src/metering.rs`):**
  - `stream_ledger_file_summary` streams JSONL ledgers with `BufReader::with_capacity(limits.stream_chunk_size_bytes)` and `read_next_line_bounded` (`fill_buf`/`consume` capped at `max_ledger_event_line_bytes`), returning `LedgerChainSummary` (`verify_chain_summary` / `verify_chain_summary_with_limits`).
  - `recover_scoped_metering_with_limits`, `record_event_with_limits`, `export_signed_receipt_with_limits`, and `migrate_legacy_metering_if_present` consume bounded streams rather than materializing the entire ledger byte stream or `Vec<UsageEvent>` in memory, failing closed on oversized event lines or journals without discarding valid prior records.
- **Operational Scope & Honest Limitations:**
  - Streaming keeps per-operation heap chunk buffers bounded (`stream_chunk_size_bytes`, `64 KiB` default) regardless of individual payload size, within configured `ResourceLimits` (`4,096` payloads, `64 GiB` file, `256 GiB` capsule) and available host disk/I/O time; `UsageLedger::read_and_verify` / `read_and_verify_with_limits` remains an explicit `Vec<UsageEvent>` helper for callers requesting full event lists, while verification and receipt export use `O(1)` streaming passes.
  - Concurrent multi-process locking (`AUDIT-012`) and payload confidentiality/AEAD encryption remain separate follow-on remediations.

---

## Addendum (Phase 1.2-H — AUDIT-008 Remediation)

- **Separation of Imported Capsule State from Active Release State (`crates/nsep-core/src/control_plane.rs`):**
  - **Imported State (Available Artifacts Only):** Verified capsules live at `<enclave_dir>/capsules/<sha256>` with matching non-authoritative inventory records at `<enclave_dir>/imports/<sha256>.json` (`ImportedCapsuleRecord`, `nsep-imported-capsule/v1`). `import_capsule` checks against any already-activated release floor read-only (`enforce_active_release_floor`) and **never** advances `AntiRollbackStore.min_release_sequence` or `ActiveDeploymentRecord`.
  - **Non-Authoritative Inventory Rule:** `imports/*.json` exists solely for operator/enclave inventory inspection (`load_imported_capsule`, `list_imported_capsules`). Neither execution requirements nor anti-rollback decisions trust `imports/*.json`; `deploy_capsule` and `update_capsule` always re-verify `<enclave_dir>/capsules/<sha256>` against `TrustStore` and read reconciled `ActiveDeploymentRecord` + `AntiRollbackStore` state.
  - **Collision-Resistant Scopes:** `release_scope_id(vendor_id, application_id)` derives `"rel-" || sha256_hex(canonical_cbor(("nsep-release-scope-v1", vendor_id, application_id)))` so unrelated vendors, applications, and `__`-containing identifiers cannot collide. `save_active_deployment_raw` writes `<enclave_dir>/deployments/<scope_id>.json`, while `read_active_deployment_raw` retains read fallback for non-colliding legacy `<vendor>__<app>.json` records and `reconcile_activation_state` handles matching legacy `release__` state safely.
- **Activation Commit Point, Equivocation Protection & Crash Recovery:**
  - **Exact Floor Advancement Event:** The active release floor (`AntiRollbackState.min_release_sequence` + `tail_hash`) advances **only** inside `commit_activation_internal` at the end of `deploy_capsule`, after capsule signatures, dual-authority approvals, active-floor checks, runtime/attestation capability gates, private staging, successful `WorkloadRuntime::deploy_and_run` (`exit_code == 0`), and usage metering have all succeeded. Failed approvals, staging failures, runtime capability/attestation rejections, or non-zero workload exits leave the active release floor unchanged.
  - **Equivocation vs. Idempotency:** Re-deploying the exact active `capsule_digest` at the current active `release_sequence` remains idempotent (`commit_activation_internal` treats matching `ActiveDeploymentRecord` + `AntiRollbackState` as a clean no-op). Presenting a *different* authenticated `capsule_digest` claiming an already-activated `release_sequence` is rejected fail-closed with `NsepError::AntiRollbackViolation` on both `import_capsule` and `deploy_capsule`.
  - **Crash-Consistent Activation Commit (`PendingActivationTx`):**
    1. Write `<enclave_dir>/deployments/<scope_id>.pending_activation.json` (`nsep-pending-activation/v1`) atomically via `write_atomic_replace_nofollow`.
    2. **Authoritative Commit Point:** Advance `AntiRollbackStore::advance_state(&scope_id, expected_seq, next_state)` (atomically synced & replaced).
    3. Write `ActiveDeploymentRecord` (`<enclave_dir>/deployments/<scope_id>.json`) atomically via `write_atomic_replace_nofollow`.
    4. Remove `.pending_activation.json` safely (`remove_regular_file_nofollow` + `sync_dir_nofollow`).
  - **Recovery Semantics (`recover_active_deployment` / `active_release_floor`):**
    - While `.pending_activation.json` is present, 3-argument `load_active_deployment` fails closed rather than returning stale pre-crash records.
    - Reconcilers (`recover_active_deployment`, `active_release_floor`, `import_capsule`, `deploy_capsule`, `update_capsule`) inspect `PendingActivationTx` against `AntiRollbackStore`: if `AntiRollbackStore` already committed `next_anti_rollback_state`, recovery **rolls forward** `ActiveDeploymentRecord` and clears the journal; if `AntiRollbackStore` is still at the prior state, recovery **aborts** the uncommitted journal cleanly leaving prior floor/deployment intact; external divergence between `ActiveDeploymentRecord` and `AntiRollbackStore` without a matching journal fails closed.
- **Atomic Capsule Copy & Publication (`crates/nsep-core/src/fs_safe.rs`, `control_plane.rs`):**
  - **Existing Destination Policy:** Before staging, `copy_verified_capsule_internal` inspects the target `<enclave_dir>/capsules/<sha256>`. If it is a valid capsule matching the expected `capsule_digest`, the import returns idempotently without overwriting files in place. If it is corrupt, carries a wrong digest, or is a symlink or non-directory, import fails closed without modifying or deleting the existing destination.
  - **Same-Filesystem Private Staging:** New imports stage inside `<enclave_dir>/capsules/.import-tmp-*` (`0o700` dir on Unix, verified via `verify_private_staging_dir`), creating `0o700` subdirectories (`payload/sha256`, `signatures`, `approvals`) and `0o600` files (`create_staged_file_nofollow`, `write_atomic_noclobber_nofollow`) while refusing symlinks and non-regular objects.
  - **Bounded Streaming & Pre-Publish Self-Verification:** Payloads stream once per unique `content_address` through `stream_copy_and_verify_with_hook` (verifying pre/post source length stability, byte count, SHA-256, `flush`/`sync_all`, and destination readback SHA-256). Before publication, `verify_capsule_with_limits` authenticates the entire staged tree against `TrustStore` and expected `capsule_digest`, followed by `sync_dir_nofollow` on all staged directories.
  - **Atomic No-Clobber Publication & Import Recovery (`recover_imported_capsules`):** `publish_dir_noclobber_nofollow` publishes `.import-tmp-*` to `<sha256>` and syncs `<enclave_dir>/capsules/`, calling `TempDir::keep()` only after success; any staging error drops `TempDir` automatically without touching sibling capsules or destinations. After publication, `import_capsule` writes `imports/<sha256>.json`. On crash recovery, `recover_imported_capsules` sweeps abandoned `.import-tmp-*` / `.tmp-*` staging artifacts, verifies published `<sha256>` capsules, backfills missing `imports/<sha256>.json` records from verified manifests, and fails closed on corrupt/orphaned inventory records.
- **Platform & Concurrency Limitations:**
  - **Directory Publication:** On Linux, Android, macOS/Apple BSDs, FreeBSD, and Redox targets where the kernel/filesystem supports it, `publish_dir_noclobber_nofollow` issues `rustix::fs::renameat_with(..., RenameFlags::NOREPLACE)` inside an `O_NOFOLLOW` parent directory handle for atomic no-clobber directory commit. Where `RENAME_NOREPLACE` returns `ENOSYS`/`EINVAL`/`ENOTSUP` or on non-Unix platforms, publication falls back to checking `symlink_metadata == NotFound` immediately before `renameat`/`fs::rename` (because `hard_link` does not apply to directories), leaving a non-atomic pre-rename check window under concurrent processes; non-Unix targets also lack `O_NOFOLLOW` and directory `fsync`.
  - **No Cross-Process File Locking (`AUDIT-012`):** Multi-process concurrent execution locking remains tracked as `AUDIT-012` and is not implemented here; safe single-writer or external serialization of enclave mutations is still assumed in Phase 1.

## Addendum (Phase 1.2-I — AUDIT-009 Remediation)

- **Original Delimiter Preimage Weakness:** Pre-AUDIT-009 `UsageEvent::compute_hash()` formatted fields with raw `|` and `=` delimiters (`"seq={}|capsule={}|app={}|vendor={}|kind={}|units={}|prev={}|sim={}"`) without validating `capsule_digest`, `prev_event_hash`, `event_hash`, or `simulated_metering` before hashing, recovery, or streaming verification. Distinct logical `UsageEvent` values embedding `|` or `=` inside fields could yield identical preimage bytes and hashes.
- **Canonical CBOR v2 Preimage & Domain Separation (`crates/nsep-core/src/metering.rs`):**
  - **Domain & Version:** All newly emitted usage events use explicit domain `USAGE_EVENT_HASH_DOMAIN = "nsep.usage_event.hash"`, `USAGE_EVENT_HASH_VERSION_V2 = 2`, and `protocol_version = "nsep/v0.1"`. JSONL ledger lines and pending transaction records serialize `"hash_version": 2` via custom serialization while keeping the existing Rust `UsageEvent` struct fields compatible.
  - **Canonical Preimage (`CanonicalUsageEventPreimageV2`):** `UsageEvent::canonical_preimage_bytes_v2()` encodes the struct with `cbor::to_canonical_cbor` (deterministic RFC 8949 ordering, UTF-8 text length prefixing, and distinct integer/boolean/option CBOR types). It covers `domain`, `encoding_version` (`2`), `protocol_version`, `seq`, `capsule_digest`, `application_id`, `vendor_id`, `unit_kind`, `units`, `prev_event_kind` (`0` for genesis, `1` for sha256 chain link), `prev_event_hash` (`None` when genesis, `Some(sha256:...)` otherwise), and `simulated_metering`. The output field `event_hash` is excluded from the preimage.
- **Centralized Strict Field & Syntax Validation:**
  - `UsageEvent::validate_content()`, `UsageEvent::validate()`, and `UsageEvent::validate_for_version()` enforce: `seq >= 1`; `vendor_id` and `application_id` via `validate_non_empty_identifier` (`1..=128` ASCII `[A-Za-z0-9._-]`, excluding `.` and `..`); `capsule_digest` via `validate_sha256_prefixed` (`"sha256:"` followed by 64 lowercase `[0-9a-f]` characters); `unit_kind` via `validate_metering_unit_kind` (allowlisted `SUPPORTED_METERING_UNITS` — `"synthetic_demo_runs"`, `"runs"`, `"tokens"`, `"inference_tokens"`, `"compute_seconds"`, `"inference_token_batch"` — or `"inference_token_batch_<suffix>"` with lowercase alphanumeric/`_`/`-` suffix within identifier bounds); `units >= 1`; `prev_event_hash == "genesis"` when `seq == 1` or `"sha256:"` + 64 lowercase hex matching the preceding `event_hash` when `seq > 1`; `simulated_metering == true` in Phase 1; and `event_hash` matching the exact active hash version.
  - Wire parsing uses `WireUsageEvent` and `PendingUsageRecordWire` with `#[serde(deny_unknown_fields)]`, rejecting trailing/leading whitespace, carriage returns, blank lines, unknown fields, duplicate keys, and control characters before any content is accepted.
  - **Timestamp Scope Note:** Phase 1 `UsageEvent` and `UsageReceipt` records intentionally omit wall-clock timestamp fields to keep air-gapped enclave execution and receipts deterministic offline.
- **Explicit Version Resolution & Monotonic Upgrade Rules (`EventHashVersion`):**
  - `WireUsageEvent` maps `hash_version` explicitly: `Some(2) => CanonicalCborV2`, `Some(1) => ExplicitLegacyV1`, `None => LegacyUnversionedV1` (only for pre-AUDIT-009 unversioned legacy files), and rejects all other version numbers. Verification strictly selects the hash algorithm dictated by the line's declared version with zero fallback guessing across V1 and V2.
  - Once any `CanonicalCborV2` (`V2`) event appears in a ledger stream, all subsequent events must remain `V2`; any `V1` or unversioned event after a `V2` event fails closed (`V1* -> V2*` upgrade allowed, `V2* -> V1*` downgrade rejected).
- **Enforcement Across Metering, Recovery, Migration, and Receipts:**
  - `record_event_with_fault`, `validate_pending_record`, `recover_scoped_metering_with_limits`, `migrate_legacy_metering_if_present`, `stream_ledger_file_summary`, `UsageLedger::verify_chain_summary_with_limits`, `validate_pending_export_against_ledger_stream`, `UsageReceipt::validate`, `export_signed_receipt_with_limits`, and `verify_signed_receipt_with_limits` all enforce the centralized validators and overflow-checked arithmetic (`u64` checked unit summation).
  - Bounded streaming (`MAX_LEDGER_EVENT_LINE_BYTES = 16 * 1024` bytes in `crates/nsep-core/src/limits.rs` and bounded read chunks) ensures large or malformed ledgers fail closed cleanly without full-file heap buffering.
  - Rejected events, invalid JSONL lines, and tampered pending records fail before mutating the committed ledger tail or advancing `AntiRollbackStore`.
- **Remaining Phase 1 Limitations:** Usage events remain local simulated metering (`simulated_metering == true`) without wall-clock timestamps or hardware counter attestation; cross-process file locking remains tracked under `AUDIT-012`.

## Addendum (Phase 1.2-J — AUDIT-010 Remediation)

- **Original Missing Enclave-Identity Binding:** Pre-AUDIT-010 `EnterpriseApproval` (v1) authenticated `enterprise_id`, `approved_by_key_id`, `vendor_id`, `application_id`, `application_version`, `release_sequence`, `manifest_sha256`, and `capsule_digest`, without binding to any persistent OORT enclave instance identity. Any enclave instance sharing an `EnterpriseApproval` trust root could reuse another enclave's approvals, and `--enclave-id` / `SimulatedAttestationProvider` accepted ephemeral or user-supplied strings rather than persisted cryptographic identity.
- **OORT Enclave Instance Identity Model (`crates/nsep-core/src/providers.rs`):**
  - **Typed Provider & Assurance Distinction:** Introduces `EnclaveIdentityProvider`, `EnclaveInstanceIdentity` (`ENCLAVE_IDENTITY_FORMAT_VERSION = "nsep-enclave-identity/v1"`), and `EnclaveIdentityAssurance::{SimulatedSoftware, HardwareBacked}` alongside existing provider abstractions, strictly distinguishing Phase 1 software-backed identity from future hardware-rooted TPM/TEE custody.
  - **Cryptographic Fingerprint Construction:** `identity_public_key_sha256` equals `"sha256:" || lowercase_hex(SHA256(32_byte_Ed25519_public_key))`, validated against canonical RFC 4648 base64 `identity_public_key_b64` with weak small-order Ed25519 key rejection (`Ed25519::is_weak()`).
- **Initialization, Persistence & Explicit Authenticated Rotation (`LocalSoftwareEnclaveIdentityProvider`):**
  - **Initialization & Restarts:** Stored under `<enclave_dir>/identity/` (`0o700` on Unix) in `enclave_identity.key.json` (`0o600`, `O_CREAT | O_EXCL | O_NOFOLLOW` on init; secret seed zeroized via `Zeroize`/`Zeroizing` and redacted from `Debug`/JSON/logs) and `enclave_identity.pub.json`. Ordinary restarts reload existing state cleanly without silently regenerating identity, and initialization races or pre-existing conflicting files fail closed. Missing, incomplete, symlinked, overly permissive, or mismatched identity files fail closed across load, verification, deployment, update, and recovery.
  - **CLI Override Prevention (`crates/oort-cp/src/main.rs`):** Enclave identity is initialized explicitly (`oort-cp identity init`) and exported/inspected without secrets (`oort-cp identity show [--out <pub.json>]`). `oort-cp deploy`, `update`, and `usage export` always load the persisted enclave identity; passing a conflicting `--enclave-id` fails closed with exit code `2` instead of overriding the identity provider.
  - **Authenticated Rotation (`oort-cp identity rotate` / `rotate_identity`):** Requires an active trusted `EnterpriseApproval` key in `TrustStore` matching `enterprise_id`, increments `identity_generation`, generates a fresh Ed25519 keypair and `identity_key_id`, signs `EnclaveIdentityRotationStatement` (`application/vnd.nectrra.nsep.enclave-identity-rotation.v1+cbor`), and updates identity state crash-safely via `enclave_identity.pending_rotation.json` plus `enclave_identity.last_rotation.dsse.json`. Prior-generation approvals and pending activations bound to old generations fail closed immediately.
- **Versioned Enclave-Bound Enterprise Approvals (`crates/nsep-core/src/manifest.rs`, `signing.rs`, `capsule.rs`):**
  - **Approval Schema v2:** `EnterpriseApproval` (`schema_version = "nsep-enterprise-approval/v2"`, DSSE `payloadType = "application/vnd.nectrra.nsep.enterprise-approval.v2+cbor"`) adds authenticated canonical CBOR bindings for `enclave_id`, `enclave_identity_key_id`, `enclave_identity_public_key_sha256`, `enclave_identity_generation`, and `enclave_identity_assurance` without altering `CapsuleManifest` or `capsule_digest` computation (avoiding circular hashing).
  - **Legacy v1 Handling & Reapproval Procedure:** Original 10-field unbound approvals (`LegacyEnterpriseApprovalV1`, `application/vnd.nectrra.nsep.enterprise-approval.v1+cbor`) remain inspectable and verifiable under original v1 signature rules inside `VerifiedCapsule::legacy_unbound_approvals` and `inspect_dsse_preview_json` without rewriting envelopes or fabricating identity fields, and **fail closed** for execution authorization (`verify_capsule(..., true)`, `verify_capsule_for_enclave`, `deploy_capsule`, `update_capsule`). Previously approved capsules must be explicitly re-approved for the target enclave (`oort-cp approve <capsule> --trust-store <ts> --key <ent-key> (--enclave-dir <dir> | --target-identity <pub.json>)`).
  - **Unsupported Schemas & Cross-Version Isolation:** Unsupported `payloadType` or `schema_version` values and cross-version payload substitutions (`LegacyEnterpriseApprovalV1` under `.v2+cbor`) fail strict DSSE + `#[serde(deny_unknown_fields)]` decoding without fallback.
- **Trust Boundary Enforcement & Recovery (`crates/nsep-core/src/capsule.rs`, `control_plane.rs`):**
  - `validate_enclave_identity_and_challenge`, `approve_capsule`, `verify_capsule_for_enclave_with_limits`, `deploy_capsule`, `update_capsule`, `load_active_deployment_for_enclave`, and `recover_active_deployment` enforce identity validity, assurance consistency, live cryptographic challenge proof-of-possession, attestation/runtime `enclave_id` alignment, and matching v2 enclave-bound approval before staging, executing, or rolling forward active state (`ActiveDeploymentRecord` records the bound enclave identity snapshot).
  - Foreign-enclave approvals inside transferred or imported capsules never become authoritative inventory or authorize deployment and never mutate committed `UsageLedger` or `AntiRollbackStore` floors upon rejection.
- **Software vs. Hardware Identity Assurance & Cloning Limitations:**
  - `SimulatedSoftware` relies on local filesystem custody (`0o600`) and explicitly does **not** protect against privileged host administrators, VM snapshot cloning, or direct filesystem copying of `enclave_identity.key.json`. Phase 1 rejects `HardwareBacked` identity claims as unsupported (`validate_enclave_identity_and_challenge`). Future hardware providers must seal/attest `identity_public_key_sha256` inside TPM/TEE hardware so key custody cannot be cloned off-chip. Cross-process file locking remains out of scope (`AUDIT-012`).

## Addendum (Phase 1.2-K — AUDIT-011 Remediation)

- **Original AUDIT-011 Findings:**
  1. CLI file outputs and directory operations had inconsistent policies: `oort-cp identity show --out` (`save_public_to_path`) silently overwrote pre-existing files with default `0o600` temp permissions; `oort-pkg keygen` / `oort-cp keygen` persisted private `--out` keys *before* validating/updating `--trust-store` and probed `--trust-store` via symlink-following `.exists()`; `oort-pkg pack` wrote capsule subdirectories directly into `--out` rather than committing atomically; `oort-cp import` and `usage recover` created `<enclave_dir>/anti_rollback/` before verifying capsule/enclave validity; and `fs_safe` parent creation used raw `fs::create_dir_all` without intermediate ancestor symlink validation or explicit `0o700` on newly created private key directories.
  2. Strict capsule/package layout and inspection consistency had gaps: `verify_capsule` did not enumerate capsule root, `signatures/`, or `payload/` entries (allowing unexpected root files/subdirs, unexpected `signatures/` files, or extra `payload/` entries), `CapsuleManifest::validate` allowed file-vs-directory logical path prefix collisions (`bin` alongside `bin/run.sh`) and case-conflicting paths, `oort-pkg inspect` / `oort-cp inspect` used symlink-following `path.is_dir()`, `inspect_capsule` skipped manifest validation, layout enumeration, payload blob verification, and approval structural validation, and `inspect_dsse_preview_json` decoded CBOR without requiring signature presence or `payloadType` alignment.
  3. `NsepError::KeyError` returned generic CLI exit code `1` instead of security-validation exit code `2`.
- **Centralized CLI Output Policies (`crates/nsep-core/src/fs_safe.rs`, `providers.rs`, `trust.rs`, `metering.rs`):**
  - Parameterized explicit `ParentDirPolicy`, `OutputReplacePolicy`, and `OutputVisibility` policies in `fs_safe.rs`:
    - **Private Secret-Bearing Files** (`keygen --out`, `identity/enclave_identity.key.json`): `O_CREAT | O_EXCL | O_NOFOLLOW` + `fchmod 0o600` (`0o700` on newly created parent dirs) regardless of permissive process `umask`; never overwrites; cleans up only newly created files on failure; `keygen --trust-store` pre-validates `--trust-store` via `TrustStore::load_or_init_for_update` + size/conflict checks before creating `--out` (and cleans newly created `--out` if store persistence fails).
    - **Public Identity Exports** (`oort-cp identity show --out [--overwrite]`): default `NoClobber` (`0o644`, refuses overwriting pre-existing files, symlinks, non-regular targets, and `enclave_identity.key.json`); explicit `--overwrite` uses atomic same-dir temp replacement (`write_public_export_nofollow(..., true)`).
    - **Signed Receipts & TrustStore Updates:** `export_signed_receipt` validates target syntax and non-symlink ancestors read-only *before* mutating outbox/accounting state and publishes idempotently via `NoClobber` (`0o644`); `TrustStore::save_to_path` validates target/ancestors and performs `ReplaceExistingAtomic` (`0o644`) while refusing symlinks, FIFOs, and directories.
    - **Capsule Packaging (`oort-pkg pack --out`):** Validates signer/metadata/source tree before directory creation, stages inside hidden sibling `.pack-tmp-*`, runs full pre-publish self-verification (`verify_capsule_with_limits`), syncs staged directories, sets portable `0o755`/`0o644` transfer permissions, and commits atomically via `publish_dir_noclobber_nofollow`.
- **Path, Identifier & Filesystem-Object Validation (`fs_safe.rs`, `manifest.rs`, `capsule.rs`):**
  - Added `validate_regular_file_path_syntax` (rejects empty paths, NULs, trailing `/` or `\`, `.`, `..`), `validate_new_dir_output_path_syntax`, `validate_output_target_and_ancestors_nofollow`, `check_no_intermediate_user_symlinks` (rejects intermediate user symlinks while tolerating OS root temp prefixes such as macOS `/var -> /private/var`), and `ensure_dir_tree_nofollow` (component-by-component `mkdirat` + `openat(..., O_NOFOLLOW | O_DIRECTORY)` on Unix).
  - Non-regular objects (symlinks, directories as file outputs, regular files as dir outputs, FIFOs, sockets, devices) and `ENOTDIR`/`ELOOP` ancestor errors map deterministically to `NsepError::UnsafePath` (CLI exit code `2`).
  - Enclave-state commands (`oort-cp import`, `usage recover`, `identity show/rotate`, `deploy`, `update`) validate target directories/identifiers before creating `anti_rollback/` state dirs; `oort-cp`/`oort-pkg receipt verify` validate `--vendor-id` and `--capsule-digest` syntax up front.
- **Strict Capsule Layout & Inspect/Verify Consistency (`capsule.rs`, `manifest.rs`, `signing.rs`):**
  - Shared `validate_capsule_layout` and `verify_capsule_payloads_and_blobs` enforce the exact NSEP v0.1 bundle tree (`manifest.cbor`, `payload/sha256/<64-hex>`, `signatures/vendor.dsse.json`, `approvals/*.json`), rejecting unexpected root/subdir files or directories, malformed hex filenames, orphan or missing payload blobs, hidden/non-json/unsafe `approvals/` entries, symlinks, and non-regular objects.
  - `CapsuleManifest::validate` rejects control characters, non-UTF-8 source filenames, file-vs-directory prefix collisions (`"bin"` + `"bin/run.sh"`), ASCII case-folding collisions, and conflicting payload sizes for shared digests while preserving legitimate nested payload paths and content-address deduplication.
  - `inspect_capsule_with_limits` and shared CLI `inspect_path_strict` (`oort-pkg inspect`, `oort-cp inspect`) refuse symlinks/FIFOs, validate capsule layout, canonical CBOR, vendor/approval DSSE envelope structure, and streaming payload integrity, and reject malformed/unsupported `.dsse.json` files (`inspect_dsse_envelope_strict`) with exit code `2`. `inspect` continues to disclose clearly that it does not authenticate trust keys against a `TrustStore`.
- **CLI Diagnostics, Error Handling & Cross-Platform Limitations:**
  - `NsepError::cli_exit_code()` maps all security/validation failures including `NsepError::KeyError` to exit code `2` cleanly without panics or leaking private seeds in `Debug` or stderr/stdout.
  - Platform note: Unix kernels supporting `openat` + `O_NOFOLLOW`, `mkdirat`, `fchmod`, `fsync`, and `RENAME_NOREPLACE` provide race-resistant no-follow opening, umask-independent `0o600`/`0o700` enforcement, and atomic no-clobber publication; non-Unix targets fall back to user-space `symlink_metadata` + `create_new` checks without POSIX mode bits, directory `fsync`, or `O_NOFOLLOW` descriptor semantics.

## Addendum (Phase 1.2-L — AUDIT-012 Remediation)

Cross-process advisory file locking, `dsse` dependency assessment, and offline DSSE interoperability vector verification (`AUDIT-012`):

- **Centralized Cross-Process & Intra-Process Advisory Locking (`crates/nsep-core/src/lock.rs`):**
  - Uses kernel `rustix::fs::flock` (`rustix` `1.1`, `fs` feature; `#![forbid(unsafe_code)]`; zero new dependencies) combined with an in-process per-inode `(st_dev, st_ino)` RW coordinator (`OnceLock<Mutex<BTreeMap<InodeKey, Arc<InProcRwState>>>>` + `Condvar` with writer preference and strict same-thread non-reentrancy checks).
  - Contention, wait timeouts, same-thread lock re-acquisition, and unsupported locking backends fail closed as `NsepError::LockError` (`cli_exit_code() == 1`). Default timeout is `DEFAULT_LOCK_TIMEOUT = 30s`, overridable via `OORT_LOCK_TIMEOUT_MS` (`0` for non-blocking).
  - Non-Unix targets (`#[cfg(not(unix))]`) and Unix `ENOSYS` / `ENOTSUP` (`EOPNOTSUPP`) fail closed with `NsepError::LockError` rather than degrading silently to unlocked RMW operations; `EROFS` is tolerated solely for read-only operations (`TrustStore::load_from_path`, external `verify`, external `inspect`) when no lock file exists yet.
  - Lock files are created owner-only (`0o600` inside `0o700` `.locks/` directories or owner-only sibling files) with symlink/intermediate-symlink/`O_NOFOLLOW`/special-file/permission (`mode & 0o077 != 0`) checks (`NsepError::UnsafePath`), and are **never** unlinked, renamed, or opened with `O_TRUNC` while held.
  - Acyclic lock hierarchy:
    - `TsLock`: standalone `.<file_name>.oort.lock` guarding `TrustStore` reads (`Shared`) and atomic `TrustStore::update_at_path` / `save_to_path` writes (`Exclusive`), never nested with enclave/capsule locks.
    - `L1` (`EnclaveLockGuard` at `<enclave_dir>/.locks/enclave.lock`) or external `CapsuleLockGuard` (`L1_cap` at sibling `.<name>.oort-capsule.lock` when a capsule is outside an enclave; enclave-owned `capsules/<sha256>` routes to `L1`).
    - `L2` (`MeteringLockGuard` at `<enclave_dir>/.locks/<metering_scope_id>.lock` or `<ledger_parent>/.locks/ledger-<sha256>.lock`). Scoped metering operations take `ScopedMeteringLockGuard` (`L1 Shared -> L2 Shared/Exclusive`), serializing per-scope writes/exports/recoveries while allowing distinct `(vendor_id, app_id)` scopes and unrelated enclaves to execute concurrently.
    - `L3` (`AntiRollbackLockGuard` at `<arb_root>/.locks/arb-<sha256(scope_id)>.lock`), leaf-only lock for `FileAntiRollbackStore`.
  - Crash & forced-termination recovery: upon normal unwind (`Drop`), error return, or forced termination (`SIGKILL`/process abort), the OS kernel releases `flock` descriptors automatically. The next reader/writer acquires the appropriate lock and executes Phase 1.2 deterministic WAL/transaction recovery (`PendingActivationTx`, `UsageTxState`, `PendingRotationRecord`, partial staging cleanup) before observing or mutating durable state.

- **`dsse 0.1.7` Dependency Maturity & Security Boundary Assessment:**
  - `dsse` (`0.1.7` in `Cargo.lock`, Apache-2.0, MSRV `1.88`, `#![forbid(unsafe_code)]`, maintained under `github.com/probityai/agent-evidence-vectors`) is pre-`1.0` (`0.1.0` was yanked upstream per `CHANGELOG.md`) and carries **no** independent third-party audit or formal certification claim.
  - Known upstream limitations & OORT boundary controls:
    1. Upstream `dsse::Ed25519Signer` lacks an outer `ZeroizeOnDrop` bound on its wrapper struct; OORT avoids instantiating `dsse::Ed25519Signer` and instead routes signing through `CustodyDsseSigner` backed by `KeyCustodyProvider` (`LocalSoftwareKeyProvider` stores seeds in `Zeroizing<[u8; 32]>`).
    2. Upstream `dsse 0.1.7` provides only Ed25519 signing/verifying out of the box (`ECDSA P-256` remains future multi-algorithm phase work).
    3. `dsse::Envelope::from_json` has no built-in size cap; OORT enforces `ResourceLimits::max_dsse_envelope_bytes` before JSON parsing/verification (`crates/nsep-core/src/signing.rs`).
    4. Upstream `verify()` skips malformed `signatures[].sig` entries if at least one valid signature matches; OORT pairs `dsse` verification with explicit key-id lookup, `TrustDomain`/`KeyRole`/scope checks in `TrustStore`, and strict payload validation.

- **Offline DSSE Specification & Cross-Language Interoperability Vectors (`crates/nsep-core/tests/dsse_interoperability_audit_012.rs`):**
  - Verifies DSSE v1.0.2 specification worked PAE/envelope vectors (`"http://example.com/HelloWorld"` / `"hello world"`) and all 11 Ed25519 cross-language reference fixtures bundled locally in `dsse 0.1.7` (`vectors/cross_lang_signing.json`, produced from `go-securesystemslib/dsse v0.11.1`) end-to-end against `nsep_core::signing::verify_dsse_envelope` and `TrustStore`, alongside malformed-PAE/wrong-key/role/refusal tests.
  - Gaps outside offline Rust execution: live remote vector downloads, Sigstore JS consumer execution (requiring external Node.js tooling), and the DSSE spec example's ECDSA P-256 signature verification (Phase 1 uses Ed25519 only).

---

## Addendum (Phase 1.3-B — Consolidated Security Closure & Supply-Chain Policy)

- **Global Acyclic Lock Hierarchy (`crates/nsep-core/src/lock.rs`, `trust.rs`, `metering.rs`, `control_plane.rs`):**
  - Enforces a single unified partial order via thread-local tier checks (`LockTier`): **`TsLock (Tier 0, Shared/Exclusive) -> Enclave L1 (Tier 1) -> Capsule L2 / Metering L2 (Tier 2; mutually non-nestable) -> AntiRollback L3 (Tier 3)`**.
  - Eliminated library bypasses and split-lock windows (`RR-001`, `RR-002`): removed public `UsageLedger::new` (replaced by `UsageLedger::open_standalone_readonly` rejecting enclave paths and all mutations), restricted direct `record_event*` to `#[cfg(test)] pub(crate)` (all runtime metering enters `record_event_under_enclave_lock`), removed `TrustStore::load_or_init_for_update` in favor of `TrustStore::open_locked` (`LockedTrustStore`) and `TrustStore::update_at_path`, unified `export_enclave_signed_receipt` / `export_local_enclave_signed_receipt` / `recover_enclave_metering` under single continuous lock holds, and restricted `stage_verified_payloads` to `pub(crate)` requiring `&EnclaveLockProof<'_>` (`Exclusive`) + `verify_private_staging_dir(&staging_root)`.
- **Identity, Approval & Recovery Integrity (`RR-003`..`RR-008`):**
  - `PendingEnclaveRotationTx` recovery verifies `rotation_statement_dsse` signatures and all identity/generation/reason bindings against a live `TrustStore` (`recover_identity*`, `oort-cp identity recover`), while unauthenticated loads without `TrustStore` fail closed cleanly.
  - `oort-pkg verify --require-approval` requires `--target-identity` (`RR-004`).
  - `import_capsule_locked` and `active_release_floor` propagate local enclave identity into `enforce_active_release_floor_locked` / `reconcile_activation_state_locked` whenever `<enclave_dir>/identity` exists (`RR-008`).
  - `open_regular_file_path_nofollow` and `inspect_path_strict` validate intermediate ancestor directories via `check_no_intermediate_user_symlinks` (`RR-006`).
  - `FileAntiRollbackStore` uses per-scope `.state-tmp-<sha16>-*` prefixes under `L3`, and exclusive `L1` recovery cleans orphaned `staging/stage-*` dirs and `.state-tmp-*` files via symlink-safe `remove_dir_tree_nofollow` (`RR-005`).
- **CBOR Dependency Assessment (`serde_ipld_dagcbor 0.7.0` vs Direct `cbor4ii`) & CI Policy (`RR-010`):**
  - Host metadata (`aarch64-linux-android`, `--locked --offline`) resolves `77` external crates (`11` build scripts, `5` proc-macros; `Cargo.lock` locks `90` total including 13 Windows/platform-specific crates absent from local offline cache).
  - `serde_ipld_dagcbor 0.7.0` pulls `ipld-core -> cid -> multibase -> base256emoji -> match-lookup`, introducing duplicate `syn` (`2.0.119` alongside `3.0.10`) and `data-encoding-macro-internal`. Replacing `serde_ipld_dagcbor` with direct `cbor4ii 1.2.5` is retained as a clean Phase 2 simplification candidate (requires re-implementing DAG-CBOR RFC 8949 §4.2.1 length-then-byte key sorting, minimal-length checks, and duplicate-key rejection) rather than modifying locked dependencies mid-Phase-1.
  - Added workspace `deny.toml` (strict permissive license allowlist, `yanked = "deny"`, `unsound = "all"`, `multiple-versions = "warn"`, `crates.io` source pinning) and `.github/workflows/security-ci.yml` (`cargo fmt`, `clippy -D warnings`, `cargo test --locked`, `rustsec/audit-check@v2.0.0`, `EmbarkStudios/cargo-deny-action@v2`). Note: live `cargo-audit` / `cargo-deny` remain unexecuted locally in this offline environment and require connected CI execution on `main`.
