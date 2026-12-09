# OORT Phase 1.3-B — Phase 1 Exit Criteria & Post-Phase-1 Gate Conditions

**Product:** OORT (by NECTRRA) | **Protocol:** NSEP (`nsep/v0.1`)  
**Decision:** **`PHASE 1 EXIT CONDITIONALLY APPROVED`** *(Local & Connected CI Unix Protocol Prototype Complete; Prototype & Hardware Boundaries Enforced Until Phase 2/3)*

---

## 1. Phase 1 Prototype Scope vs. Production Scope

Per [`docs/ADR/0001-foundational-decisions.md`](file:///data/data/com.termux/files/home/docs/ADR/0001-foundational-decisions.md), [`docs/ADR/0002-phase1-protocol-decisions.md`](file:///data/data/com.termux/files/home/docs/ADR/0002-phase1-protocol-decisions.md), and [`docs/THREAT_MODEL.md`](file:///data/data/com.termux/files/home/docs/THREAT_MODEL.md), **Phase 1 (`v0.1.0`)** is strictly a **local end-to-end protocol and control-plane prototype on POSIX/Unix**. It is *not* approved for production air-gapped deployment, sensitive/proprietary AI models, non-Unix systems, network/NFS storage, or defense against privileged host administrators (`TA-1`) or malicious workload containers (`TA-4`).

---

## 2. Phase 1 Prototype Criteria Evaluated

| Criterion | Status | Observed Evidence |
| :--- | :---: | :--- |
| **Offline Determinism & Protocol Format** | **MET** | RFC 8949 core deterministic CBOR (`serde_ipld_dagcbor`), DSSE PAE envelopes (`dsse 0.1.7`), SHA-256 content addressing verified offline. |
| **Dual-Authority Domain & Role Separation** | **MET** | Three domains (`Vendor`, `Enterprise`, `Nectrra`), four roles, global `TrustStore` key/ID uniqueness, per-verifier DSSE check, v2 enclave-bound approvals enforced consistently by `oort-cp` and `oort-pkg` (`INV-T1`..`INV-T4`). |
| **Clean Offline & Ubuntu CI Toolchain & Zero `unsafe`** | **MET** | `#![forbid(unsafe_code)]` across `nsep-core`, `oort-cp`, `oort-pkg`, `demo-workload`; `cargo fmt --all -- --check` clean; zero warnings under `cargo clippy --workspace --all-targets --locked -- -D warnings`; `124/124` tests pass locally (default & `umask 0022`) and on `ubuntu-latest` CI ([Run `48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659)). |
| **Crash-Consistent Metering, Locking & Floor Isolation** | **MET** | Scoped ledgers, canonical CBOR v2 hashes, global acyclic lock hierarchy (`TsLock(0) -> Enclave(1) -> Capsule/Metering(2) -> AntiRollback(3)`), unlocked bypasses removed, WAL + outbox idempotency, real OS `SIGKILL` recovery & concurrency race tests (`AUDIT-001/005/008/009/012`). |
| **Bounded Streaming & Path/Layout Hardening** | **MET** | Centralized `ResourceLimits`, pre-decode `Take` bounds, 64 KiB streaming pack/verify/stage, `O(1)` ledger verification, ancestor symlink checks on read/write/inspect, safe orphan cleanup (`remove_dir_tree_nofollow`). |
| **Explicit Non-Production Honesty & Doc Sync** | **MET** | Simulated providers carry `SIMULATED - NOT FOR PRODUCTION`; `ExecutionRequirements` v2 fails closed for hardware/OCI policies; `README.md`, `ARCHITECTURE.md`, `MVP_SCOPE.md`, `PRODUCT_BRIEF.md`, `ROADMAP.md`, `THREAT_MODEL.md`, and ADRs synchronized with Phase 1 code. |
| **Supply-Chain CI Gate (`COND-005`)** | **MET** | Connected GitHub Actions [Run `48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659) (commit `2461d50dc178081af3ce73b039a1e3726db6ed4b`) passed `cargo-audit v0.23.0` (`0` vulns, `0` warnings) and `cargo-deny 0.22.2` (`advisories ok, bans ok, licenses ok, sources ok`) cleanly. |

---

## 3. Closure Status of Phase 1.3-A Gate Conditions (`COND-001`..`COND-006`)

| Condition | Requirement | Phase 1.3-B Disposition |
| :--- | :--- | :--- |
| **`COND-001`** | **Strict Non-Production Usage Boundary:** Restrict `v0.1` strictly to local functional/protocol prototyping on trusted Unix hosts (`RR-011`). | **PERMANENT PROTOTYPE BOUNDARY (ENFORCED IN CODE & DOCS).** Plaintext payloads/keys and simulated providers fail closed on non-simulated policies and remain outside production approval until Phase 2/3. |
| **`COND-002`** | **Library API & CLI Consistency Hardening (`RR-001`..`RR-008`):** Close unlocked/unscoped `UsageLedger::new`, `record_event`, `TrustStore::load_or_init_for_update`, split-lock `export_local_enclave_signed_receipt`, `stage_verified_payloads`, `oort-pkg verify --require-approval`, ancestor symlink gaps, DSSE-verified `PendingEnclaveRotationTx`, orphan `stage-*`/`.state-tmp-*` cleanup, and identity-aware `import`/`active_release_floor`. | **COMPLETED IN PHASE 1.3-B.** Verified by code inspection, clippy `-D warnings`, new unit tests, integration suites, and `cli_e2e.rs`. *(Note: `Command::new` subprocess FD drop in `SimulatedWorkloadRuntime` remains deferred cleanly to Phase 2 OCI replacement per `RR-003`.)* |
| **`COND-003`** | **Concurrency & Host Filesystem Operational Constraint (`RR-009`):** Restrict Phase 1 to local POSIX/Unix filesystems supporting `O_NOFOLLOW`, `fchmod`, `fsync`, `flock`, and `RENAME_NOREPLACE`. | **DOCUMENTED & ENFORCED.** Non-Unix/unsupported filesystems fail closed (`NsepError::LockError`); constraints codified in `THREAT_MODEL.md` §6.7 and `MVP_SCOPE.md`. |
| **`COND-004`** | **Documentation Synchronization (`RR-012`):** Synchronize `README.md`, `ARCHITECTURE.md`, `MVP_SCOPE.md`, `PRODUCT_BRIEF.md`, `ROADMAP.md`, `THREAT_MODEL.md`, and ADRs. | **COMPLETED IN PHASE 1.3-B.** All docs match implemented `v0.1.0` paths, CLIs, and deferred Phase 2/3 milestones. |
| **`COND-005`** | **Supply-Chain Advisory Scan & Offline Vendor Cache (`RR-010`):** Configure and run `cargo-audit` + `cargo-deny` in CI; assess `serde_ipld_dagcbor` vs `cbor4ii` & duplicate `syn`; populate multi-target vendor cache before external air-gap source release. | **COMPLETED IN PHASE 1 (`COND-005` Round 1, Run [`48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659)).** Patched `serde_json -> 1.0.157`, updated `serde* -> 1.0.230`, pinned `nsep-core = { version = "0.1.0", path = ... }`, hardened `PrivateTempDir` (`0o700`), and passed connected `cargo-audit v0.23.0` (`0` vulns/`0` warnings), `cargo-deny 0.22.2` (`advisories ok, bans ok, licenses ok, sources ok`), and `ubuntu-latest` (`124/124` tests). Multi-target `cargo vendor` & `cbor4ii` migration remain Phase 2 pre-distribution items. |
| **`COND-006`** | **Test Expansion for Interleaved Faults & `SIGKILL` (`RR-013`):** Add genuine OS `SIGKILL` crash tests for `rotate_identity` and `record_event`, post-metering pre-activation crash test, and concurrent `rotate`+`deploy`+interleaved OS subprocess race tests. | **COMPLETED IN PHASE 1.3-B.** Verified with deterministic pipe-synchronized `kill -9` (`SIGKILL`) tests and multi-process contention suites. |

---

## 4. Mandatory Gates for Future Phases (Non-Negotiable Separation)

| Future Milestone | Mandatory Security Prerequisites (Cannot Ship Without) |
| :--- | :--- |
| **Pre-Phase 2 Distribution Packaging** | Populate multi-target `cargo vendor` bundle if full cross-platform air-gap builds are distributed (`RR-010`); keep connected CI (`security-ci.yml`) green on main. |
| **Phase 2 (`OCI, AEAD & Policy Engine`)** | Rootless OCI/containerd isolation (`NetworkIsolationCapability::Enforced`, `MemoryEnforcementCapability::Enforceable`, `seccomp`, read-only rootfs replacing `SimulatedWorkloadRuntime`'s `Command::new`); streaming AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`) payload encryption & DEK policy wrapping; SPDX/CycloneDX SBOM & in-toto provenance verification; evaluate replacing `serde_ipld_dagcbor` with direct `cbor4ii` (`RR-003`, `RR-009`, `RR-010`, `RR-011`, `RR-012`). |
| **Phase 3 (`Hardware Roots & Full TUF`)** | TPM 2.0 / Intel TDX / AMD SEV-SNP / NVIDIA CC attestation; HSM/TPM key custody (`EnclaveIdentityAssurance::HardwareBacked`) & hardware monotonic NV/RPMB counters; full multi-role offline TUF (`root`/`timestamp`/`snapshot`/`targets`) + revocation/threshold governance; ECDSA P-256/DSSE vector expansion & trusted epoch time bounds (`RR-010`, `RR-011`, `RR-014`). |
| **Phase 4 (`Pilot Readiness`)** | Reproducible build pipeline, signed SLSA/SBOM artifacts for OORT binaries, fuzzing harness across CBOR/JSON/DSSE/capsule parsers, and independent third-party cryptographic & architecture audit. |
