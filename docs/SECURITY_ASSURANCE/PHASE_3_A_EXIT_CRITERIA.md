# OORT Phase 3-A Security Assurance & Exit Criteria Closure

- **Product:** OORT (`AdityaDevXYZ/Oort`, `branch: main`)
- **Organization:** NECTRRA
- **Protocol:** NSEP (`nsep/v0.1` + `nsep/v0.2`) + **The Update Framework (TUF) Specification v1.0.37**
- **Scope:** Phase 3-A ONLY (Software-Only Offline TUF Repository & Update Verification Infrastructure)
- **Preserved Independent Gates:**
  - Phase 1 Unix Prototype: `PHASE 1 EXIT CONDITIONALLY APPROVED` (`COND-005` resolved)
  - Phase 2-A Rootless OCI Runtime: `PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED` (`P2A-M5`/`M7` remain awaiting dedicated rootless Linux VM)
  - Phase 2-B, 2-C & 2-D: Implemented & Verified (connected CI [Run `49252556244`](https://github.com/AdityaDevXYZ/Oort/actions/runs/49252556244))
  - **Phase 3-A Gate Status:** **`PHASE 3-A SOFTWARE INFRASTRUCTURE VERIFIED LOCALLY — AWAITING CONNECTED CI RUN AFTER PUSH`**

---

## 1. Phase 3-A Verification Matrix

| Gate ID | Requirement | Implementing Modules | Verification Evidence | Status |
|---|---|---|---|---|
| **P3A-01** | TUF v1.0.37 specification verification (`1.0.37`) & vetted Rust crate audit (`tough 0.24.1`, `tuf 0.3.0-beta14`, `libdd-tuf`, `tuffet`, `sigstore-tuf`), MSRV `1.88`, `#![forbid(unsafe_code)]`, strict `deny.toml` compliance (`olpc-cjson 0.1.4`, `p256 0.14.0`) | [ADR 0008](../ADR/0008-phase3a-offline-tuf-repository-architecture.md), `Cargo.toml`, `Cargo.lock` | 4-target offline `cargo metadata`, `scripts/prepare-offline-vendor.sh`, zero new duplicates (`syn` only), zero `deny.toml` exceptions | **PASS (local) / CI Pending** |
| **P3A-02** | Full TUF v1.0.37 metadata verification: OLPC Canonical JSON (`olpc-cjson`), no-duplicate-key JSON deserialization, `Root`/`Targets`/`Snapshot`/`Timestamp` role separation, independent thresholds, sequential `N -> N+1` Root rotation + §5.3.11 purge, prioritized recursive delegations + `terminating`/cycle bounds, §6.2 consistent snapshots | [`tuf_repo/mod.rs`](../../crates/nsep-core/src/tuf_repo/mod.rs), [`tuf_repo/keys.rs`](../../crates/nsep-core/src/tuf_repo/keys.rs), [`tuf_repo/metadata.rs`](../../crates/nsep-core/src/tuf_repo/metadata.rs) | `tuf_security_interop_phase_3a` (`5/5` pass), upstream `awslabs/tough` vectors (`tuf-reference-impl`, ECDSA PEM/hex, `duplicate-sigs`, `mismatched-root-json-keyids`), OpenSSL 3.6.3 `openssl-tuf-v1-0-37` interop repo | **PASS** |
| **P3A-03** | Fail-closed outcome taxonomy (`verified`, `invalid`, `unavailable`, `unsupported`, `expired`, `indeterminate`) & mandatory `TrustedTimeProvider` (`--trusted-epoch-s`) with fixed update-start time capture (§5.1), monotonic clock anti-freeze check, zero `SystemTime::now()` fallback, zero unsafe expiration bypass | [`tuf_repo/mod.rs`](../../crates/nsep-core/src/tuf_repo/mod.rs), [`tuf_repo/client.rs`](../../crates/nsep-core/src/tuf_repo/client.rs), [`error.rs`](../../crates/nsep-core/src/error.rs) | `tuf_security_interop_phase_3a` (`ManualTrustedTime::new(None)`, `UnavailableTrustedTime`, regressed clock, advancing clock boundary) + CLI exit code checks | **PASS** |
| **P3A-04** | Offline vendor authoring & multi-party threshold ceremonies (`keygen`, `init`, `targets add/remove`, `metadata prepare/sign-request/sign/collect-signatures/verify`, `publish`), deterministic `OORTCAP1` bundle packing/unpacking (preserving empty `approvals/`) | [`tuf_repo/vendor.rs`](../../crates/nsep-core/src/tuf_repo/vendor.rs), [`oort-pkg/src/main.rs`](../../crates/oort-pkg/src/main.rs) | `tuf_offline_repo_phase_3a` (`2/2` pass), `cli_e2e_phase3a_tuf_repository_ceremony_rotation_and_nsep_import` | **PASS** |
| **P3A-05** | Enterprise out-of-band root bootstrap (`oort-cp repository trust`), read-only dry-run verify, WAL-journaled updates (`.pending_tuf_tx.json`: `Prepared` rollback vs `MetadataCommitted` roll-forward), atomic no-symlink target export, lock hierarchy `TsLock(0) -> L1(1) -> L2 TufRepo(2) -> L3(3)` | [`tuf_repo/client.rs`](../../crates/nsep-core/src/tuf_repo/client.rs), [`lock.rs`](../../crates/nsep-core/src/lock.rs), [`oort-cp/src/main.rs`](../../crates/oort-cp/src/main.rs) | `wal_crash_recovery_covers_all_fault_points_without_mixed_versions` (all 5 `TufUpdateFaultPoint`s), `filesystem_safety_limits_atomic_export_and_concurrent_updates` | **PASS** |
| **P3A-06** | End-to-end `TUF -> NSEP` pipeline handoff (`oort-cp repository import`): verifies `custom.oort_capsule` BEFORE mutating enclave store, enforces Phase 2-B/C/D Rego policy + SBOM/Provenance + Assurance, never unwraps DEK during import, never executes workload during import, still requires `EnterpriseApproval` v2 for `deploy` | [`tuf_repo/client.rs`](../../crates/nsep-core/src/tuf_repo/client.rs) | `tuf_to_nsep_sealed_policy_approval_deploy_and_tamper_isolation`, `cli_e2e_phase3a_tuf_repository_ceremony_rotation_and_nsep_import` | **PASS** |
| **SEC-03** | Full workspace `cargo fmt --check`, `cargo clippy --all-targets -D warnings`, all unit/integration/E2E tests (`185` passed, `0` failed, `1` Tier 3 `#[ignore]` preserved verbatim) & connected CI | Workspace, [`.github/workflows/security-ci.yml`](../../.github/workflows/security-ci.yml) | Local workspace `185 passed, 0 failed, 1 ignored`; connected CI pending push verification | **PASS (local) / CI Pending** |

---

## 2. Honest Phase 3-A Boundaries (`SIMULATED - NOT FOR PRODUCTION`)

1. **Software TUF Custody (`0o600` Files):** `LocalSoftwareTufKey` stores private signing keys as `0o600` owner-only host files (`oort-tuf-key/v1`), NOT in an HSM or PKCS#11 security module.
2. **Software Rollback & Version Floors:** Enclave `repo_state.json` TUF version/epoch floors rely on filesystem persistence and cooperative POSIX `flock`, NOT TPM 2.0 NV / HSM hardware monotonic counters (`TA-1` disk snapshot restore remains out of scope until Phase 3 hardware providers).
3. **Operator Trusted Time Source:** `ManualTrustedTime` (`--trusted-epoch-s`) uses operational time assurance (`OperatorSuppliedNotHardwareBacked`) without hardware clock attestation. Missing or regressed times fail closed (`TufTimeIndeterminate`), never falling back to `SystemTime::now()`.
4. **Pure-Rust Scheme Profile (`Ed25519` + `ECDSA P-256`):** Unsupported TUF cryptographic algorithms such as legacy `rsa` pass canonical `keyid` SHA-256 structure checks and fail closed honestly as `NsepError::TufUnsupported` (`outcome: "unsupported"`), avoiding unsafe/vulnerable RSA dependencies (`RUSTSEC-2023-0071`).
5. **Hardware & Linux OCI Deferred Work:** TPM 2.0, Intel TDX, AMD SEV-SNP, NVIDIA Confidential Computing, hardware anti-rollback, PKCS#11 HSM, hardware clocks, and Tier 3 real Linux OCI behavioral qualification (`real_linux_oci_behavioral_qualification_t_oci_01_to_16`) remain explicitly deferred and unchanged per [`PHASE_3_DEFERRED_WORK.md`](PHASE_3_DEFERRED_WORK.md) and [`PHASE_2_A_EXIT_CRITERIA.md`](PHASE_2_A_EXIT_CRITERIA.md).
