# OORT Phase 1.3-A — Integrated Security Assurance Review

**Project:** OORT (by NECTRRA) | **Protocol:** Nectrra Sealed Execution Protocol (`nsep/v0.1`)  
**Phase / Task:** Phase 1.3-A — Integrated Security Assurance Review (`READ-ONLY SOURCE AUDIT`)  
**Assurance Note:** This document records an internal read-only source, protocol, concurrency, and build assurance review of the workspace after `AUDIT-001` through `AUDIT-012`. It is **not** an independent third-party security audit, and no Phase 1 simulated mechanism is represented as hardware-backed, tamper-proof, confidential-computing-protected, or production-ready.

---

## Companion Deliverables

- [`AUDIT_CLOSURE_MATRIX.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/AUDIT_CLOSURE_MATRIX.md)
- [`SECURITY_INVARIANTS.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/SECURITY_INVARIANTS.md)
- [`RESIDUAL_RISK_REGISTER.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/RESIDUAL_RISK_REGISTER.md)
- [`PHASE_1_EXIT_CRITERIA.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/PHASE_1_EXIT_CRITERIA.md)

---

## 1. Executive Assessment

The post-`AUDIT-012` OORT repository (`30,854` lines of workspace Rust across `16` source files and `15` test files, all `#![forbid(unsafe_code)]` with zero production `.unwrap()`/`.expect(` calls) implements a **coherent, deterministic, genuinely engineered Phase 1 local protocol and control-plane prototype**. Every security remediation claimed in `AUDIT-001` through `AUDIT-012` exists in executable Rust rather than stubs: deterministic RFC 8949 CBOR serialization (`serde_ipld_dagcbor`), Ed25519 DSSE envelopes (`dsse 0.1.7`), three-domain trust isolation with enclave-bound v2 approvals, scoped append-only metering ledgers with CBOR v2 event hashes and outbox-backed idempotent receipts, bounded streaming SHA-256 I/O, separation of capsule import from activation release floors, strict CLI filesystem policies, and cooperative OS `flock` + per-inode RW coordination. Offline builds, strict Clippy linting (`-D warnings`), and all `114` test entries (`113` functional assertions plus `1` subprocess helper dispatch entry) execute cleanly with zero failures and zero ignored tests.

At the same time, direct source inspection identifies **six `PARTIALLY VERIFIED` audit closures**, concrete library-API bypasses, cross-audit recovery subtleties, and significant specification drift that prohibit an unconditioned exit:

1. **Public Library Bypass Surface (`nsep-core`):** While `oort-cp` and `oort-pkg` CLIs follow coordinated lock and scoping workflows, public functions inside `nsep-core` permit callers to bypass those guarantees: [`UsageLedger::new`](file:///data/data/com.termux/files/home/crates/nsep-core/src/metering.rs#L649) bypasses `L1 enclave.lock` and `.meta.json` validation if aimed at an enclave ledger (`RR-001`), `UsageLedger::record_event` writes metering records outside runtime execution (`RR-001`), [`TrustStore::load_or_init_for_update`](file:///data/data/com.termux/files/home/crates/nsep-core/src/trust.rs#L401) drops a shared lock before modification (`RR-002`), and [`stage_verified_payloads`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs#L955) is exposed unlocked (`RR-003`).
2. **Localized Edge & Cross-Audit Gaps:** `oort-pkg verify --require-approval` without `--target-identity` accepts approvals bound to *any* enclave (`RR-004`); `open_regular_file_path_nofollow` omits ancestor symlink validation on `LocalSoftwareKeyProvider::load_from_path` and standalone `.dsse.json` `inspect_path_strict` (`RR-006`); `PendingEnclaveRotationTx` recovery omits `TrustStore` re-verification of `rotation_statement_dsse` (`RR-007`); `import_capsule_locked` passes `expected_identity = None` to activation reconciliation after identity rotation (`RR-008`); and `SimulatedWorkloadRuntime::deploy_and_run` drops the verified entrypoint FD before `Command::new(&target)` (`RR-003`).
3. **Simulated Trust Boundaries:** Capsule payload files remain unencrypted on disk (`payload/sha256/`), private keys and enclave identity keys live in `0o600` host files, anti-rollback counters live in JSON files (`FileAntiRollbackStore`), attestation claims software metadata (`SimulatedAttestationProvider`), and execution runs inside an ordinary host child process (`SimulatedWorkloadRuntime`) with zero OS container/network/memory isolation (`RR-011`). All simulated components clearly declare `SIMULATED - NOT FOR PRODUCTION` and fail closed against stricter policies (`AUDIT-006`, `AUDIT-010`).
4. **Documentation & Supply-Chain Gaps:** `README.md` (`lines 5-8`) and Phase 0 specification docs still describe OORT as unimplemented or claim Phase 1 AEAD encryption, SBOMs, in-toto provenance, TUF `root/timestamp/snapshot/targets`, and `oort-cp receipt export` (`RR-012`), contradicting `ADR/0002` Decision 4 and actual code. Offline supply-chain visibility lacks `cargo-audit`/`cargo-deny`, unfiltered `cargo metadata --locked --offline` fails on `9` uncached Windows/target crates, and `dsse 0.1.7` is pre-1.0 (`0.1.0` yanked), Ed25519-only, and unaudited (`RR-010`).

**Exit Decision:** **`PHASE 1 EXIT CONDITIONALLY APPROVED`** strictly as a local Unix protocol prototype, subject to non-production enforcement and completion of six gate conditions (`COND-001`..`COND-006`) documented in [`PHASE_1_EXIT_CRITERIA.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/PHASE_1_EXIT_CRITERIA.md).

---

## 2. Actual Repository Baseline

Verified directly on host hardware under `--locked --offline` with zero source edits:

- **Git Status:** No `.git` repository metadata is present (`fatal: not a git repository`); this review audits the workspace snapshot on disk with no commit SHA or dirty-tree diff history available.
- **Toolchain:** `rustc 1.97.1 (8bab26f4f 2026-07-14)` and `cargo 1.97.1 (c980f4866 2026-06-30)` (`rust-version = "1.88"`, `edition = "2021"`).
- **Host OS & Architecture:** `Linux localhost 5.15.178-android13-8-00006-g0c6055fd2d8b-ab13363910 #1 SMP PREEMPT Tue Apr 15 22:34:18 UTC 2025 aarch64 Android`.
- **Workspace Packages & Line Counts (`31,989` lines total incl. `README.md`):**

| Package / Area | Version / License | Source Files (`src/*.rs`) | Test Files (`tests/*.rs`) | Key Safety Attributes |
| :--- | :--- | :---: | :---: | :--- |
| `nsep-core` ([`crates/nsep-core`](file:///data/data/com.termux/files/home/crates/nsep-core/Cargo.toml)) | `0.1.0` / `Apache-2.0` | `13` files (`16,714` lines) | `14` files (`11,367` lines) | `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` |
| `oort-cp` ([`crates/oort-cp`](file:///data/data/com.termux/files/home/crates/oort-cp/Cargo.toml)) | `0.1.0` / `Apache-2.0` | `1` file (`623` lines) | `1` file (`1,818` lines) | `#![forbid(unsafe_code)]` |
| `oort-pkg` ([`crates/oort-pkg`](file:///data/data/com.termux/files/home/crates/oort-pkg/Cargo.toml)) | `0.1.0` / `Apache-2.0` | `1` file (`305` lines) | `0` files | `#![forbid(unsafe_code)]` |
| `demo-workload` ([`examples/demo-workload`](file:///data/data/com.termux/files/home/examples/demo-workload/Cargo.toml)) | `0.1.0` / `Apache-2.0` | `1` file (`27` lines) | `0` files | `#![forbid(unsafe_code)]`, zero external deps |
| Manifests (`Cargo.toml` x5) & Docs | — | `97` manifest lines | `943` `docs/**/*.md` + `95` `README.md` | [`Cargo.lock`](file:///data/data/com.termux/files/home/Cargo.lock) (`90` entries) |

- **Offline Reproducibility:** `cargo tree --locked --offline`, `cargo check --workspace --all-targets --locked --offline`, `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`, `cargo build --workspace --locked --offline`, `cargo test --workspace --locked --offline`, and `cargo metadata --format-version 1 --locked --offline --filter-platform aarch64-linux-android` all succeed offline (`exit = 0`). Unfiltered `cargo metadata --locked --offline` fails (`exit = 101`: `failed to download anstyle-wincon v3.0.12`) because `9` Windows/optional target crates locked in `Cargo.lock` are absent from the local cache. Production source contains zero `#[ignore]`, `TODO`, `FIXME`, `unsafe`, `.unwrap()`, `.expect(`, `panic!(`, `todo!(`, or `unimplemented!(` occurrences outside `#[cfg(test)]`.

---

## 3. Audit Closure Matrix (Summary)

Full row-by-row source, test, and limitation citations live in [`AUDIT_CLOSURE_MATRIX.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/AUDIT_CLOSURE_MATRIX.md).

- **`VERIFIED` (6):**
  - `AUDIT-002` (TrustStore key/ID uniqueness + per-candidate DSSE verification eliminating `keyid` hint spoofing).
  - `AUDIT-005` (Crash-consistent WALs `PendingUsageRecord` / `PendingExportTx` / outbox / `FileAntiRollbackStore` durability on Unix under deterministic `FaultPoint` validation).
  - `AUDIT-006` (Versioned `nsep-exec-req/v2`, live capability checks, `DeploymentChallenge` binding, double enforcement across `deploy_capsule` and `deploy_and_run`).
  - `AUDIT-007` (`ResourceLimits`, `Take` + EOF length stability reads, checked arithmetic, `64 KiB` streaming pack/verify/stage, `O(1)` ledger stream verification).
  - `AUDIT-008` (Release floor separation from `imports/*.json`, atomic `.import-tmp-*` + `publish_dir_noclobber_nofollow`, equivocation prevention, `PendingActivationTx` recovery).
  - `AUDIT-009` (Canonical RFC 8949 CBOR v2 event hashes, centralized field/allowlist validation, strict wire deserialization, non-downgradeable `EventHashVersion`).
- **`PARTIALLY VERIFIED` (6):**
  - `AUDIT-001` (CLI/control-plane scope isolation works cleanly, but `pub fn UsageLedger::new` + `record_event` allow bypassing `L1` locking and workload association).
  - `AUDIT-003` (`deploy_capsule` requires enclave store digests and descriptor staging, but `deploy_and_run` drops FD before `Command::new(&target)`, `pub fn stage_verified_payloads` is unlocked, pre-existing `staging/` perms go unchecked, and `SIGKILL` staging orphans persist).
  - `AUDIT-004` (`0o600` creation, `O_NOFOLLOW`, `Zeroizing`, and redaction work, but `load_from_path` omits ancestor symlink validation, `serde_json` intermediates remain un-zeroized, and custody is plaintext host software).
  - `AUDIT-010` (`EnclaveInstanceIdentity`, PoP, rotation, and v2 approvals work cleanly in `oort-cp`, but `PendingEnclaveRotationTx` recovery skips `TrustStore` verification, `oort-pkg verify --require-approval` omits target identity checking, and `import_capsule_locked` reconciles pending activations with `expected_identity = None`).
  - `AUDIT-011` (Layout/output policies work well overall, but `open_regular_file_path_nofollow` skips ancestor symlink validation on `load_from_path` and standalone `.dsse.json` inspect, and `approve_capsule` uses `0o600` atomic overwrite).
  - `AUDIT-012` (Acyclic `flock` + inode RW locking and `go-securesystemslib` Ed25519 vector tests are solid, but public unlocked/split-lock APIs exist, `dsse 0.1.7` is pre-1.0/Ed25519-only/unaudited, ECDSA P-256 & JS vectors did not run offline, and unfiltered offline metadata fails on Windows cache omissions).
- **`NOT VERIFIED` / `REGRESSION DETECTED` / `NOT APPLICABLE`:** `0`.

---

## 4. Architecture Consistency Assessment

Comparison across `README.md`, `docs/*.md`, `docs/ADR/*.md`, and the actual workspace implementation (`crates/*/src/*.rs`):

| Capability / Claim | `README.md` / Phase 0 `docs/` (`ARCHITECTURE`, `MVP_SCOPE`, `ROADMAP`) | `ADR/0002` & Actual Code (`nsep-core`, `oort-pkg`, `oort-cp`) | Assessment |
| :--- | :--- | :--- | :--- |
| Implementation Status | `README.md` (`lines 5-8`) and `ARCHITECTURE.md` (`line 204`) state *"No application code implemented yet"* | `30,854` lines of implemented, compiling, tested Rust code (`v0.1.0`) | **Contradiction (`RR-012`)** — Phase 0 status headers were never updated. |
| Capsule Confidentiality & Layout | Claims AEAD payload encryption (`AES-256-GCM`/`ChaCha20-Poly1305`), wrapped DEKs (`keys/`), `blobs/sha256/`, SPDX/CycloneDX SBOMs, in-toto provenance | `ADR/0002` Decision 4 explicitly scopes Phase 1 capsules to **unencrypted** `payload/sha256/<hex>` for integrity + auth only; zero AEAD/SBOM/in-toto crates or code exist | **Partial Drift** — `ADR/0002` is accurate; Phase 0 docs (`PRODUCT_BRIEF`, `MVP_SCOPE`, `ARCHITECTURE`, `THREAT_MODEL`) still state AEAD/SBOM/in-toto as MVP/Phase 1. |
| Offline Updates & TUF | Claims full TUF (`root.json`, `timestamp.json`, `snapshot.json`, `targets.json`) in MVP/Phase 1 | Implements single-signer Ed25519 `TrustStore` (`vendor`/`enterprise`/`nectrra`) + monotonic `release_sequence` & digest equivocation floors (`control_plane.rs`); full TUF roles deferred | **Partial Drift** — `ROADMAP.md` lists TUF in Phase 3, while `ARCHITECTURE.md`/`MVP_SCOPE.md`/`THREAT_MODEL.md` imply TUF files in v0.1. |
| Metering CLI & Schema | `MVP_SCOPE.md` mentions `oort-cp receipt export` and `timestamp`/wall-clock epochs (`ARCHITECTURE.md` §4.5) | Actual CLI uses `oort-cp usage export` / `usage recover`; `UsageEvent` and `UsageReceipt` intentionally omit timestamps (`ADR/0002` line 232) | **Minor Spec Drift (`RR-012`)**. |
| Three-Domain Separation, DSSE, CBOR, Traits & Honest Sim Markers | Core sovereignty separation, DSSE, deterministic formats, trait boundaries, and `[SIMULATED - NOT FOR PRODUCTION]` banners | Implemented faithfully across `trust.rs`, `cbor.rs`, `signing.rs`, `providers.rs`, `metering.rs`, `control_plane.rs`, and CLIs | **Consistent & Verified**. |

**Summary:** The Rust implementation matches `docs/ADR/0002-phase1-protocol-decisions.md` very closely (nearly 1:1 across Decisions 1–6 and Addenda Phase 1.2-A through 1.2-L), whereas `README.md` and top-level Phase 0 architecture/scope documents lag significantly behind Phase 1 reality (`RR-012`).

---

## 5. Cross-Cutting Security Invariant Analysis

See [`SECURITY_INVARIANTS.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/SECURITY_INVARIANTS.md) for the complete `33`-invariant catalogue across Trust/Identity (`INV-T1`..`T8`), Capsule Lifecycle (`INV-C1`..`C8`), Metering/Receipts (`INV-M1`..`M6`), Filesystem (`INV-F1`..`F6`), and Concurrency (`INV-L1`..`L4`), plus the inventory of public `nsep-core` bypass paths.

Key cross-cutting conclusions:
- **Invariants hold consistently across the CLI boundaries (`oort-pkg` & `oort-cp`)**, with the notable exception of `oort-pkg verify --require-approval` without `--target-identity` (`RR-004`) and `inspect_path_strict` on standalone files traversing ancestor directory symlinks (`RR-006`).
- **Library-API vs. Control-Plane Boundary Asymmetry:** `nsep-core` exposes intermediate building blocks (`UsageLedger::new`, `UsageLedger::record_event`, `TrustStore::load_or_init_for_update`, `stage_verified_payloads`) whose `pub` signatures weaken lock-hierarchy, scope-binding, or runtime-execution invariants unless restricted to internal crate boundaries (`pub(crate)`) before external SDK reuse (`RR-001`, `RR-002`, `RR-003`).
- **Cross-Audit Recovery Edge Cases:** Interrupting `deploy_capsule` cleanly under `AUDIT-008` recovery (`PendingActivationTx`) followed by an `AUDIT-010` enclave identity rotation (`g1 -> g2`) produces divergent outcomes depending on which command runs next (`RR-008`): `recover_active_deployment` and `deploy_capsule` fail closed cleanly (`Some(pub2)`), while `import_capsule_locked` (`expected_identity = None`) rolls forward the stale `g1` `ActiveDeploymentRecord` and deletes the pending journal. Similarly, `PendingEnclaveRotationTx` recovery inside `load_from_enclave_dir_locked` trusts field equality without re-checking `TrustStore` (`RR-007`).

---

## 6. Cryptographic and Protocol Analysis

Inspected directly in [`cbor.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/cbor.rs), [`signing.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/signing.rs), [`trust.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/trust.rs), [`metering.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/metering.rs), cargo-cached `dsse-0.1.7/src/*.rs`, and [`dsse_interoperability_audit_012.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/tests/dsse_interoperability_audit_012.rs):

- **DSSE PAE & Envelope Parsing (`dsse 0.1.7`):** `pae.rs:14-27` implements canonical `"DSSEv1" SP LEN(type) SP type SP LEN(body) SP body` matching DSSE v1.0.2; `envelope.rs` enforces canonical base64 (`STANDARD`/`URL_SAFE`) and rejects extra signature arrays exceeding `MAX_SIGNATURES = 1024`; `verify.rs` uses `ed25519_dalek::VerifyingKey::verify_strict` (rejecting small-order keys & malleable signatures) and returns `VerifiedPayload` containing the verified decoded bytes.
- **Size Bounds & Upstream Gaps Mitigated by OORT:** Upstream `Envelope::from_json` has zero built-in size bounds, so `signing.rs` / `fs_safe.rs` enforce `MAX_DSSE_ENVELOPE_BYTES` (`8 MiB`) prior to JSON decode (`limits.rs`). OORT avoids `dsse::Ed25519Signer` (which lacks `ZeroizeOnDrop`) via `CustodyDsseSigner`. Upstream `verify()` skips malformed `signatures[].sig` entries if another valid signature exists; OORT constrains trusted keys via `TrustStore` domain/role rules and tests `keyid` hint non-trust (`AUDIT-002`).
- **Distinct PAE Payload Types & Version Isolation:** Six distinct domain-separated payload types bind CBOR types into PAE (`capsule-manifest.v1+cbor`, `enterprise-approval.v1+cbor` [legacy non-authorizing], `enterprise-approval.v2+cbor` [authorizing], `usage-receipt.v1+cbor`, `enclave-identity-rotation.v1+cbor`, plus `nsep-exec-req/v2`, `nsep.usage_event.hash` v2). Cross-type and cross-version substitutions fail decoding via `#[serde(deny_unknown_fields)]` and explicit `payloadType` matching.
- **Canonical CBOR (`serde_ipld_dagcbor 0.7.0` / `cbor4ii 1.2.5`):** Encodes minimal integers/lengths, sorts map keys by CBOR-encoded bytewise length-then-lexicographical order, prohibits floats in signed structs, and rejects non-minimal/duplicate/out-of-order CBOR maps on decode (`cbor.rs` tests).
- **Evidence Classification (Protocol Vectors vs. Internal Tests):**
  1. *Official DSSE v1.0.2 specification worked example (`protocol.md`):* Verified in [`dsse_interoperability_audit_012.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/tests/dsse_interoperability_audit_012.rs) for PAE construction (`"DSSEv1 28 http://example.com/HelloWorld 11 hello world"`) and envelope serialization/structural checks. Its **ECDSA P-256 signature itself was not verified** because `dsse 0.1.7` / OORT Phase 1 implement Ed25519 only.
  2. *Official upstream implementation fixtures:* All `11` Go-generated (`go-securesystemslib/dsse v0.11.1`) Ed25519 vectors bundled in `dsse 0.1.7/vectors/cross_lang_signing.json` were verified end-to-end through `nsep_core::signing::verify_dsse_envelope` and `TrustStore`. Upstream Sigstore JS consumer scripts and live remote vector fetches did **not** run offline.
  3. *OORT-authored tests:* Rejection of weak small-order Ed25519 keys, keyid spoofing, cross-type replay, legacy v1 non-authorization, and canonical CBOR rules are OORT-authored unit/integration tests.
- **Implementation Assumptions:** Single-signer `threshold = 1`, no key revocation / CRLs, no timestamps on receipts/events, Ed25519-only (`non-FIPS`), and non-zeroized transient `serde_json` string allocations during software key loading (`RR-011`, `RR-014`).

---

## 7. Concurrency Analysis

Inspected directly in [`lock.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/lock.rs) and callers across `trust.rs`, `providers.rs`, `capsule.rs`, `control_plane.rs`, and `metering.rs`:

- **Lock Mechanics & Hierarchy:** Persistent mutations coordinate via kernel advisory `rustix::fs::flock` (non-blocking poll + sleep backoff, `DEFAULT_LOCK_TIMEOUT = 30s`, `OORT_LOCK_TIMEOUT_MS`) paired with an in-process per-inode `(st_dev, st_ino)` writer-preferred RW coordinator (`InProcLockTable`) and thread-local `HELD_LOCKS` stack preventing same-thread deadlocks (`LockError`). The acyclic hierarchy is: standalone `TsLock` (`TrustStore`); and `L1 (enclave.lock)` or `L1_cap` (external capsule) -> `L2 (<scope_id>.lock)` -> `L3 (arb-<sha256>.lock)` leaf lock.
- **Lock Coverage & Identified Gaps:**
  - *Covered cleanly:* CLI/control-plane enclave imports, deploys, updates, approvals, identity init/rotate, `TrustStore::update_at_path`/`save_to_path`, scoped ledger `open_scoped`/`record_event`/`export_signed_receipt`/`recover_scoped_metering`/`migrate_legacy_metering_if_present`, and `FileAntiRollbackStore::advance_state`.
  - *Exposed gaps:* `TrustStore::load_or_init_for_update` drops `Shared` lock before returning (`RR-002`); `UsageLedger::new` drops down to standalone ledger locking bypassing `L1` (`RR-001`); `stage_verified_payloads` holds no `L1` lock (`RR-003`); `export_local_enclave_signed_receipt` releases `L1` between identity load and legacy migration/export (`RR-002`).
  - *Recovery Interleaving & Crash Behavior:* Upon `SIGKILL`, the OS kernel closes `flock` descriptors cleanly, allowing subsequent waiters to acquire locks and reconcile `PendingActivationTx`, `PendingUsageRecord`, `PendingExportTx`, `.import-tmp-*`, and `PendingRotationTx`. Note cross-audit edge case `RR-008` where `import_capsule` reconciles pending activation with `expected_identity = None`.
  - *Platform / Filesystem Limits:* Fails closed (`NsepError::LockError`, exit `1`) on non-Unix platforms and `ENOSYS`/`ENOTSUP` (`EROFS` tolerated read-only when lock files do not exist yet). Network filesystems with host-local `flock` (e.g., certain NFS configs) and privileged non-OORT processes bypass advisory locking (`THREAT_MODEL.md` §6.6).

---

## 8. Filesystem Security Analysis

Inspected in [`fs_safe.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/fs_safe.rs), [`limits.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/limits.rs), [`capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs), [`control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs), and [`providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs):

- **Strengths:** Descriptor-based `openat(..., OFlags::NOFOLLOW | OFlags::DIRECTORY)` + `fstat` traversal across capsule staging and pack/verify/import; `O_CREAT | O_EXCL | O_NOFOLLOW` + `fchmod(0o600)` for private keys; `check_no_intermediate_user_symlinks` across all CLI output paths and `TrustStore` loads; bounded `Read::take(max + 1)` + initial/final descriptor length check eliminating metadata OOM (`limits.rs`); `64 KiB` streaming SHA-256 verification and readback checks; strict layout (`manifest.cbor`, `payload/sha256/<64-hex>`, `signatures/vendor.dsse.json`, `approvals/*.json`); collision checks rejecting path traversal, control chars, case collisions, and file-vs-dir prefixes.
- **Concrete Residual Filesystem Weaknesses:**
  1. `open_regular_file_path_nofollow` (`fs_safe.rs:1221`) inspects final component `O_NOFOLLOW` only, omitting intermediate directory symlink checks (`RR-006`) on `LocalSoftwareKeyProvider::load_from_path` (`providers.rs:1193`) and standalone `.dsse.json` `inspect_path_strict` (`capsule.rs:1439`).
  2. `SimulatedWorkloadRuntime::deploy_and_run` drops `entry_file` (`providers.rs:1726`) before spawning `Command::new(&target)` (`1741`) by path rather than `fexecve` (`RR-003`).
  3. `stage_verified_payloads` creates `<enclave_dir>/staging` via `fs::create_dir` + `set_permissions` (`control_plane.rs:988-995`) without checking existing `staging/` permissions or sweeping orphaned `staging/stage-*` after `SIGKILL` (`RR-003`, `RR-005`).
  4. `publish_dir_noclobber_nofollow` degrades from `RenameFlags::NOREPLACE` to `symlink_metadata` + `renameat` on kernels returning `ENOSYS`/`EINVAL`/`ENOTSUP` (`RR-009`), and non-Unix builds lose kernel `O_NOFOLLOW`, `mkdirat`, `fchmod`, `sync_dir_nofollow`, and atomic no-clobber guarantees.

---

## 9. Simulated-Provider Limitations

Every security-critical hardware boundary in Phase 1 is explicitly software-emulated and labeled `SIMULATED - NOT FOR PRODUCTION`:

| Component (`providers.rs`) | What It Guarantees in Phase 1 | What It Does NOT Guarantee | Threat Actors Able to Bypass | Future Replacement Target |
| :--- | :--- | :--- | :--- | :--- |
| **`SimulatedAttestationProvider`** | Deterministic Ed25519 signature over `DeploymentChallenge` (`capsule_digest`, `runtime_id`, 32-byte nonce) & `enclave_id`; fails closed against `requires_attestation: true` (`AttestationAssurance::Simulated`). | Hardware platform measurement, PCR integrity, Silicon root endorsement, or isolation of workload memory. | `TA-1` (Host Admin / Root), `TA-4` (same-UID host process forging host-resident attestation key). | `TpmAttestationProvider` / `TeeAttestationProvider` (TPM 2.0 / TDX / SEV-SNP / NVIDIA CC) in **Phase 3**. |
| **`LocalSoftwareKeyProvider`** | `0o600` file custody (`O_NOFOLLOW`/`O_EXCL`), `Zeroizing` key seed buffers, `[REDACTED]` `Debug`/logs, domain/role metadata tagging. | Hardware non-exportability, protection against root file read / memory dumps / swap / un-zeroized `serde_json` copies. | `TA-1` (Host Admin / VM Snapshot), host malware running as same UID. | PKCS#11 HSM / KMS (`Vendor`), TPM/HSM-sealed custody (`Enterprise`) in **Phase 3**. |
| **`LocalSoftwareEnclaveIdentityProvider`** | Per-enclave Ed25519 identity persistence, PoP challenge signing, authenticated rotation lineage (`g1 -> g2`), separation from `HardwareBacked`. | Physical anti-cloning across VM snapshots or host copies of `enclave_identity.key.json`. | `TA-1` (Host Admin cloning `identity/` directory across VMs). | Hardware-rooted TPM EK/AK or TEE sealed enclave identity in **Phase 3**. |
| **`FileAntiRollbackStore`** | Atomic crash-consistent temp+`fsync`+rename local file persistence, monotonic counters across cooperative OORT crashes/processes. | Protection against VM/disk snapshots, offline file replacement, or privileged file deletion/restoration between receipt exports. | `TA-1` (Host Admin restoring snapshots), rogue root processes. | Hardware monotonic counters (TPM NV index / RPMB / HSM counters) in **Phase 3**. |
| **`SimulatedWorkloadRuntime`** | Verifies `authenticated_manifest_cbor`, staging `0o700`, payload digests, and `env_clear()` prior to launching demo process; rejects network/memory/`ProhibitSimulated` policies cleanly. | Container/VM namespaces, seccomp syscall filtering, egress network firewalling, `min_memory_mb` cgroup enforcement, or weight confidentiality in RAM/disk. | `TA-4` (malicious workload reading host files or opening network sockets directly), `TA-1` (inspecting plaintext `/staging` / memory). | Rootless OCI/containerd (`crun`) + network namespaces + AEAD decrypted tmpfs/TEE memory in **Phase 2/3**. |

---

## 10. Supply-Chain and Build Assessment

Inspected strictly offline using [`Cargo.toml`](file:///data/data/com.termux/files/home/Cargo.toml), [`Cargo.lock`](file:///data/data/com.termux/files/home/Cargo.lock), `cargo tree --locked --offline`, and `cargo metadata --format-version 1 --locked --offline --filter-platform aarch64-linux-android`:

- **Dependency Constraints vs. Lock Pins:** Root [`Cargo.toml`](file:///data/data/com.termux/files/home/Cargo.toml) uses semver caret constraints (`base64 = "0.23"`, `clap = "4.6"`, `dsse = "0.1.7"`, `ed25519-dalek = "3.0"`, `getrandom = "0.4"`, `serde_ipld_dagcbor = "0.7"`, `sha2 = "0.11"`, `tempfile = "3.27"`, `zeroize = "1.9"`), pinned cleanly in [`Cargo.lock`](file:///data/data/com.termux/files/home/Cargo.lock) (`90` locked entries; `43` pre-1.0). On host `aarch64-linux-android`, metadata resolves `81` packages (`4` workspace + `77` external, including **`33` pre-1.0 external crates**).
- **Pre-1.0 & High-Sensitivity Dependencies:** Notably `dsse v0.1.7` (`0.1.0` yanked upstream; unaudited pre-1.0), `cbor4ii v1.2.5` + `serde_ipld_dagcbor v0.7.0` + `ipld-core v0.4.3`, `rustix` (`1.1.6`, direct syscall bindings in `fs_safe`/`lock`), and crypto primitives (`ed25519-dalek v3.0.0`, `curve25519-dalek v5.1.0`, `sha2 v0.11.3`, `getrandom v0.4.3`, `subtle v2.6.1`, `zeroize v1.9.2`, `rand`/`fastrand` via `tempfile`).
- **Duplicate & Unnecessary Transitive Crates:** `serde_ipld_dagcbor v0.7.0` drags in `ipld-core -> cid -> multibase -> base256emoji -> match-lookup -> syn v2.0.119`, duplicating **`syn` (`2.0.119` alongside `3.0.10`)** and adding unused base58/base256emoji IPLD encoding crates for pure RFC 8949 DAG-CBOR serialization (`RR-010`). (`Cargo.lock` also locks duplicate `windows-link [0.2.1, 0.101.0]` and `windows-sys [0.61.2, 0.101.0]` for Windows targets.)
- **Build-Script & Proc-Macro Footprint:** Host target resolves **`11` build-script crates** (`curve25519-dalek`, `getrandom`, `libc`, `proc-macro2`, `quote`, `rustix`, `serde`, `serde_core`, `serde_json`, `thiserror`, `zmij`) and **`5` proc-macro crates** (`clap_derive`, `data-encoding-macro-internal`, `match-lookup`, `serde_derive`, `thiserror-impl`) — all executing arbitrary Rust at compile time.
- **Offline Reproducibility & Missing Assurance Evidence:** Cross-platform offline metadata fails without `--filter-platform` due to `9` uncached Windows/optional packages (`anstyle-wincon-3.0.12`, `curve25519-dalek-derive-0.1.1`, `fiat-crypto-0.3.0`, `once_cell_polyfill-1.70.2`, `r-efi-6.0.0`, `windows-link-{0.2.1, 0.101.0}`, `windows-sys-{0.61.2, 0.101.0}`). Neither `cargo-audit` nor `cargo-deny` is installed offline, so **zero CVE/advisory scan, license-graph verification, SBOM, or multi-host reproducible binary hash verification exists** (`RR-010`). An offline build pass does not imply crates are vulnerability-free.

---

## 11. Exact Test Inventory & Untested Behaviors

Observed directly via `cargo test --workspace --locked --offline`: **`114 passed; 0 failed; 0 ignored; 0 measured`**.

### Reconciliation of AUDIT-012 Arithmetic Gap (`110` vs `114`)

The Phase 1.2-L report stated *"114 passed"* while summarizing *"36 unit tests and 74 integration tests"* (`36 + 74 = 110`). The missing **`4` tests** are the `oort-cp` CLI end-to-end integration tests in [`crates/oort-cp/tests/cli_e2e.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/tests/cli_e2e.rs). Additionally, inside `concurrent_locking_audit_012.rs`, test `__audit012_worker_dispatch` is a child-process dispatcher stub (returns immediately as `ok` in normal test runs), so `113` of the `114` passing test items are primary test cases.

| Test Target | Category | Passed | Failed | Ignored |
| :--- | :--- | :---: | :---: | :---: |
| `demo_workload` (`src/main.rs`) | Unit | `0` | `0` | `0` |
| `nsep_core` (`src/lib.rs`) | Unit (`cbor`: 4, `fs_safe`: 3, `capsule`: 2, `manifest`: 3, `control_plane`: 5, `metering`: 14, `providers`: 2, `trust`: 3) | `36` | `0` | `0` |
| `oort_cp` (`src/main.rs`) | Unit | `0` | `0` | `0` |
| `oort_pkg` (`src/main.rs`) | Unit | `0` | `0` | `0` |
| `nsep-core/tests/atomic_import_release_audit_008.rs` | Library Integration | `5` | `0` | `0` |
| `nsep-core/tests/bounded_streaming_audit_007.rs` | Library Integration | `6` | `0` | `0` |
| `nsep-core/tests/cli_file_safety_and_layout_audit_011.rs` | Library Integration | `3` | `0` | `0` |
| `nsep-core/tests/concurrent_locking_audit_012.rs` *(incl. 1 worker dispatch helper)* | Library Integration | `6` | `0` | `0` |
| `nsep-core/tests/dsse_interoperability_audit_012.rs` | Library Integration | `3` | `0` | `0` |
| `nsep-core/tests/e2e_lifecycle.rs` | Library Integration | `4` | `0` | `0` |
| `nsep-core/tests/enclave_identity_approval_audit_010.rs` | Library Integration | `6` | `0` | `0` |
| `nsep-core/tests/event_hash_validation_audit_009.rs` | Library Integration | `5` | `0` | `0` |
| `nsep-core/tests/execution_requirements_audit_006.rs` | Library Integration | `4` | `0` | `0` |
| `nsep-core/tests/key_custody_audit_004.rs` | Library Integration | `6` | `0` | `0` |
| `nsep-core/tests/metering_audit_001.rs` | Library Integration | `6` | `0` | `0` |
| `nsep-core/tests/metering_audit_005.rs` | Library Integration | `8` | `0` | `0` |
| `nsep-core/tests/staging_audit_003.rs` | Library Integration | `5` | `0` | `0` |
| `nsep-core/tests/trust_audit_002.rs` | Library Integration | `7` | `0` | `0` |
| `oort-cp/tests/cli_e2e.rs` | CLI E2E Integration | `4` | `0` | `0` |
| `Doc-tests nsep_core` | Documentation Tests | `0` | `0` | `0` |
| **TOTAL** | **All Workspace Targets** | **`114`** | **`0`** | **`0`** |

**Important Untested Security Behaviors (`RR-013`):**
1. Multi-GiB (`>4 GiB`) payload streaming and disk-full (`ENOSPC`) abort/cleanup paths (largest tested payload is `~5 MiB`).
2. Real OS `SIGKILL` termination mid-`record_event`, mid-`export_signed_receipt`, mid-`pack_capsule`, or mid-`rotate_identity` (WAL tests inject synthetic `FaultPoint` variants rather than killing live mutator processes).
3. Cross-process interleaving of `rotate_identity` concurrently with `deploy`, `import` + `PendingActivationTx` recovery (`RR-008`), and `export_local_enclave_signed_receipt` (`RR-002`).
4. Compilation/execution of `#[cfg(not(unix))]` fallback paths and `ENOSYS` `RENAME_NOREPLACE` fallback paths (`RR-009`).
5. Crash inside `deploy_capsule_locked` between `ledger.record_event` and `commit_activation_internal_locked` followed by retry (`RR-014`).
6. Independent unit/CLI binary tests for `oort-pkg` verify flag edge cases (`--require-approval` without `--target-identity`, `RR-004`).

---

## 12. Unresolved Findings & Cross-Audit Interaction Analysis

Complete finding details, severity ratings, exploit assumptions, and remediation recommendations are recorded in [`RESIDUAL_RISK_REGISTER.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/RESIDUAL_RISK_REGISTER.md) (`RR-001` through `RR-014`). Highlights from cross-audit interaction analysis:

- **API Surface Lock/Scope Bypasses (`RR-001`, `RR-002`, `RR-003`):** Public `UsageLedger::new`, `UsageLedger::record_event`, `TrustStore::load_or_init_for_update`, `export_local_enclave_signed_receipt`, and `stage_verified_payloads` weaken the unified enclave lock/scope invariants enforced in CLI entry points.
- **Rotation vs. Recovery Interleavings (`RR-007`, `RR-008`):** `PendingEnclaveRotationTx` recovery verifies structural field continuity without re-checking `TrustStore` over `rotation_statement_dsse`; separately, `oort-cp import` reconciles any stale `PendingActivationTx` with `expected_identity = None`, rolling forward a `g1` `ActiveDeploymentRecord` instead of preserving the fail-closed `g1 -> g2` stop tested in `audit_010_recovery_tests`.
- **CLI Verification & Symlink Asymmetry (`RR-004`, `RR-006`, `RR-005`):** `oort-pkg verify --require-approval` omits `oort-cp`'s `--target-identity` requirement; `open_regular_file_path_nofollow` omits parent symlink traversal on two read paths; `staging/stage-*` dirs remain behind on `SIGKILL`.
- **Metering-Before-Activation Window (`RR-014`):** `deploy_capsule_locked` executes workload -> records usage (`ledger.record_event`) -> commits `ActiveDeploymentRecord` + release floor. A crash between usage commit and activation commit intentionally preserves the billed run while leaving `min_release_sequence` un-advanced until retry cleanly records and commits.

---

## 13. Recommended Remediation Sequence

1. **Phase 1.3-B — Pre-Phase-2 Hardening & Documentation Sync (Small, Localized Cleanup Before Any New Features):**
   - Restrict or scope-harden public `nsep-core` bypasses (`UsageLedger::new`, `TrustStore::load_or_init_for_update`, `stage_verified_payloads`, `export_local_enclave_signed_receipt`) [`RR-001`, `RR-002`, `RR-003`].
   - Fix `open_regular_file_path_nofollow` intermediate symlink checks [`RR-006`], enforce target identity on `oort-pkg verify --require-approval` [`RR-004`], sweep orphaned `staging/stage-*` in recovery [`RR-005`], pass enclave identity to `import` floor reconciliation [`RR-008`], and re-verify `rotation_statement_dsse` against `TrustStore` on interrupted rotation recovery [`RR-007`].
   - Synchronize `README.md`, `docs/ARCHITECTURE.md`, `docs/MVP_SCOPE.md`, `docs/PRODUCT_BRIEF.md`, and `docs/ROADMAP.md` with `ADR/0002` and real `v0.1` CLI/protocol semantics [`RR-012`].
   - Run `cargo-audit` / `cargo-deny` in connected CI, vendor cross-platform offline crates (`cargo vendor`), and add `SIGKILL` rotation/deployment/recovery stress tests [`RR-010`, `RR-013`].
2. **Phase 2 — Container Runtime Isolation, Payload Confidentiality & Supply-Chain Policy Engine:**
   - Replace `SimulatedWorkloadRuntime` with rootless OCI/containerd isolation (`NetworkIsolationCapability::Enforced`, `MemoryEnforcementCapability::Enforceable`, `seccomp`, read-only rootfs, no `Command::new` host execution) [`RR-003`, `RR-011`].
   - Implement streaming AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`) payload encryption + wrapped DEKs and SPDX/CycloneDX SBOM + in-toto provenance verification [`RR-011`, `RR-012`]; consider migrating CBOR encoding from `serde_ipld_dagcbor` directly to `cbor4ii` [`RR-010`].
3. **Phase 3 — Hardware Roots of Trust & Full TUF:**
   - Implement TPM 2.0 / Intel TDX / AMD SEV-SNP / NVIDIA CC `AttestationProvider`, HSM/TPM `KeyCustodyProvider` + hardware-rooted `EnclaveIdentityProvider`, hardware monotonic `AntiRollbackStore`, ECDSA P-256 / DSSE multi-algorithm interoperability, and full offline TUF (`root`/`timestamp`/`snapshot`/`targets` + revocation) [`RR-010`, `RR-011`, `RR-014`].
4. **Phase 4 — Pre-Pilot External Assurance:**
   - Continuous parser fuzzing (`cbor`/`dsse`/`capsule`/`metering`), SLSA reproducible builds, and an independent third-party cryptographic & systems security audit before customer air-gap pilots.

---

## 14. Phase 1 Exit Assessment

**Formal Determination:**

**PHASE 1 EXIT CONDITIONALLY APPROVED**

**Evidence Supporting Conditional Approval (Not Rejection, Not Unconditional Approval):**
- **Why not `NOT APPROVED`:** Within its defined scope as a local Unix protocol and control-plane prototype, the core NSEP architecture is cleanly engineered, `#![forbid(unsafe_code)]`, clippy-clean (`-D warnings`), offline-reproducible (`114/114` passing tests), cryptographically authentic across dual-authority signatures, deterministic in canonical CBOR and v2 metering hashes, crash-consistent in local WAL/outbox transactions, bounded in metadata/streaming memory, cooperatively locked across processes, and scrupulously honest (`SIMULATED - NOT FOR PRODUCTION`, fail-closed `AUDIT-006`/`010` gates).
- **Why not unconditionally `APPROVED`:** Concrete public-API lock/scope bypasses (`RR-001`..`RR-003`), CLI/recovery edge gaps (`RR-004`..`RR-008`), absent offline CVE/advisory scanning (`RR-010`), and contradicted Phase 0 documentation (`RR-012`) must not remain unaddressed before `nsep-core` is relied upon by Phase 2 consumers or shared with external evaluators.

Phase 1 is hereby **conditionally approved** strictly as a local protocol prototype under Conditions **`COND-001` through `COND-006`** in [`PHASE_1_EXIT_CRITERIA.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/PHASE_1_EXIT_CRITERIA.md), and remains explicitly **unapproved for production, multi-tenant, or sensitive-IP workloads** until Phase 2 and Phase 3 hardware/isolation milestones complete.
