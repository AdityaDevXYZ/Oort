# OORT Phase 1.3-A — Phase 1 Exit Criteria & Post-Phase-1 Gate Conditions

**Product:** OORT (by NECTRRA) | **Protocol:** NSEP (`nsep/v0.1`)  
**Decision:** **`PHASE 1 EXIT CONDITIONALLY APPROVED`**

---

## 1. Phase 1 Prototype Scope vs. Production Scope

Per [`docs/ADR/0001-foundational-decisions.md`](file:///data/data/com.termux/files/home/docs/ADR/0001-foundational-decisions.md), [`docs/ADR/0002-phase1-protocol-decisions.md`](file:///data/data/com.termux/files/home/docs/ADR/0002-phase1-protocol-decisions.md), and the security model in [`docs/THREAT_MODEL.md`](file:///data/data/com.termux/files/home/docs/THREAT_MODEL.md), **Phase 1 (`v0.1`)** is strictly a **local end-to-end protocol and control-plane prototype**. It is *not* approved for production air-gapped deployment, sensitive/proprietary AI models, or protection against host-level administrators (`TA-1`) or malicious workload containers (`TA-4`).

---

## 2. Phase 1 Prototype Criteria Evaluated

| Criterion | Status | Observed Evidence |
| :--- | :---: | :--- |
| **Offline Determinism & Protocol Format** | **MET** | RFC 8949 core deterministic CBOR (`serde_ipld_dagcbor`), DSSE PAE envelopes (`dsse 0.1.7`), SHA-256 content addressing verified offline. |
| **Dual-Authority Domain & Role Separation** | **MET** | Three domains (`Vendor`, `Enterprise`, `Nectrra`), four roles, global `TrustStore` key/ID uniqueness, per-verifier DSSE check, v2 enclave-bound approvals (`INV-T1`..`INV-T4`). |
| **Clean Offline Toolchain & Zero `unsafe`** | **MET** | `#![forbid(unsafe_code)]` across `nsep-core`, `oort-cp`, `oort-pkg`, `demo-workload`; zero warnings under `clippy --all-targets -- -D warnings`; `114/114` tests pass `--locked --offline`. |
| **Crash-Consistent Metering & Release Floor Isolation** | **MET** | Scoped ledgers, canonical CBOR v2 event hashes, WAL + outbox idempotent receipts, `import` vs `activation` floor separation, cooperative `flock` + per-inode locking (`AUDIT-001/005/008/009/012`). |
| **Bounded Streaming & Layout Hardening** | **MET** | Centralized `ResourceLimits`, pre-decode `Take` bounds, 64 KiB streaming pack/verify/stage, `O(1)` ledger verification, strict capsule layout (`AUDIT-007/011`). |
| **Explicit Non-Production Honesty** | **MET** | Simulated providers carry `SIMULATED - NOT FOR PRODUCTION`; `ExecutionRequirements` (`nsep-exec-req/v2`) and `validate_enclave_identity_and_challenge_locked` fail closed when real hardware isolation or non-simulated assurance is required (`AUDIT-006/010`). |
| **Documentation Accuracy & Library API Hygiene** | **CONDITIONAL** | Phase 0 docs (`README.md`, `ARCHITECTURE.md`, `MVP_SCOPE.md`, `PRODUCT_BRIEF.md`, `ROADMAP.md`) remain stale relative to `ADR/0002` & code (`RR-012`); `nsep-core` exposes legacy/unlocked bypass APIs (`RR-001`..`RR-008`). |

---

## 3. Conditions Required Under Conditional Phase 1 Approval (`COND-001`..`COND-006`)

Phase 1 exit is **CONDITIONALLY APPROVED** exclusively as a local Linux/Unix protocol prototype subject to the following mandatory conditions before onboarding external evaluators or starting Phase 2 implementation:

1. **`COND-001` — Strict Non-Production Usage Boundary:** OORT `v0.1` must be operated and presented solely as a local functional/protocol prototype on trusted Unix hosts. Unencrypted Phase 1 capsules (`payload/sha256/`), plaintext local keys (`0o600`), host subprocess execution (`SimulatedWorkloadRuntime`), and file-backed counters (`FileAntiRollbackStore`) must **never** be used with sensitive model IP, classified enterprise workloads, or untrusted multi-tenant hosts (`RR-011`).
2. **`COND-002` — Phase 1.3-B Library API & CLI Consistency Hardening:** Before treating `nsep-core` as a general multi-consumer Rust dependency in Phase 2, remediate the identified public bypasses and edge cases:
   - Restrict or scope-bind `UsageLedger::new` / remove unlocked bypasses (`RR-001`);
   - Deprecate/remove `TrustStore::load_or_init_for_update` and eliminate the lock split in `export_local_enclave_signed_receipt` (`RR-002`);
   - Make `stage_verified_payloads` `pub(crate)` or lock-guarded and validate pre-existing `<enclave_dir>/staging` permissions + orphan `stage-*` cleanup (`RR-003`, `RR-005`);
   - Align `oort-pkg verify --require-approval` with `oort-cp` identity enforcement or require explicit opt-in flags (`RR-004`);
   - Apply `check_no_intermediate_user_symlinks` inside `open_regular_file_path_nofollow` (`RR-006`);
   - Verify `PendingEnclaveRotationTx.rotation_statement_dsse` on identity recovery and pass current enclave identity into `import_capsule` floor checks (`RR-007`, `RR-008`).
3. **`COND-003` — Concurrency & Host Filesystem Operational Constraint:** Cooperative `flock` locking requires a POSIX/Unix kernel supporting `O_NOFOLLOW` and local kernel `flock` semantics (`RR-009`). Running Phase 1 binaries against network filesystems (NFS/SMB with host-local or broken `flock`) or on non-Unix platforms (where locking fails closed) is unsupported.
4. **`COND-004` — Immediate Documentation Synchronization:** Update `README.md`, `docs/ARCHITECTURE.md`, `docs/MVP_SCOPE.md`, `docs/PRODUCT_BRIEF.md`, and `docs/ROADMAP.md` to add links to `ADR/0002`, reflect the actual Phase 1 unencrypted `payload/sha256` layout and `oort-cp usage export` CLI, and mark AEAD encryption, SBOM/in-toto verification, full offline TUF (`root/timestamp/snapshot/targets`), and OCI runtime execution accurately as Phase 2/3 targets (`RR-012`).
5. **`COND-005` — Supply-Chain Advisory Scan & Offline Vendor Cache:** Prior to publishing source archives or starting Phase 2, run `cargo-audit` + `cargo-deny` in connected CI, reconcile duplicate `syn` / evaluate replacing `serde_ipld_dagcbor` with direct `cbor4ii`, and populate a complete multi-target vendor cache if offline cross-platform `cargo metadata` is required (`RR-010`).
6. **`COND-006` — Test Expansion for Interleaved Faults:** Add real subprocess `SIGKILL` tests for interrupted `rotate_identity` and `record_event`, post-metering pre-activation crash tests, and multi-thread/subprocess `identity rotate` + `deploy` interleaving tests (`RR-013`).

---

## 4. Mandatory Gates for Future Phases (Non-Negotiable Separation)

| Future Milestone | Mandatory Security Prerequisites (Cannot Ship Without) |
| :--- | :--- |
| **Phase 2 Entry / Completion (`OCI & Policy Engine`)** | Complete `COND-002` + `COND-004` + `COND-005`; implement real rootless OCI/containerd isolation (`NetworkIsolationCapability::Enforced`, `MemoryEnforcementCapability::Enforceable`, `seccomp`, read-only rootfs); implement streaming AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`) payload encryption & wrapped DEK policy; implement SPDX/CycloneDX SBOM & in-toto provenance verification (`RR-011`, `RR-012`). |
| **Phase 3 Entry / Completion (`Hardware Roots & Full TUF`)** | Replace `SimulatedAttestationProvider`, `LocalSoftwareKeyProvider`, `LocalSoftwareEnclaveIdentityProvider`, and `FileAntiRollbackStore` with verified TPM 2.0 / Intel TDX / AMD SEV-SNP / NVIDIA CC quotes, HSM/TPM key custody, and hardware monotonic NV/RPMB/HSM counters; enforce full TUF (`root`/`timestamp`/`snapshot`/`targets`) + revocation + threshold governance; complete ECDSA P-256 / DSSE vector expansion and third-party cryptographic audit (`RR-010`, `RR-011`, `RR-014`). |
| **Phase 4 Pilot Readiness** | Reproducible build pipeline, signed SLSA/SBOM artifacts for OORT binaries, fuzzing harness across CBOR/JSON/DSSE/tar/capsule parsers, and independent third-party penetration testing + cryptographic code audit. |
