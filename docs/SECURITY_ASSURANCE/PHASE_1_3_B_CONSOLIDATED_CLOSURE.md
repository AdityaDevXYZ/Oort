# OORT Phase 1.3-B — Consolidated Security Closure Report

**Product:** OORT (`v0.1.0`) — Organization: NECTRRA  
**Protocol:** Nectrra Sealed Execution Protocol (`NSEP v0.1`)  
**Mission:** Phase 1.3-B Consolidated Security Closure (`COND-001` through `COND-006`, `RR-001` through `RR-014`)  
**Target Baseline:** Workspace crates [`nsep-core`](file:///data/data/com.termux/files/home/crates/nsep-core/src/lib.rs), [`oort-pkg`](file:///data/data/com.termux/files/home/crates/oort-pkg/src/main.rs), [`oort-cp`](file:///data/data/com.termux/files/home/crates/oort-cp/src/main.rs), and `demo-workload` on `rustc 1.97.1` / `aarch64-linux-android`  
**Phase 1 Exit Decision:** **`PHASE 1 EXIT CONDITIONALLY APPROVED`** *(Local & Connected Ubuntu Linux Protocol Prototype Complete; CI Security Gate `COND-005` Passed on Run `48267407659`; Phase 2/3 Production Guardrails Enforced)*

---

## 1. Executive Summary

Phase 1.3-B consolidated all remaining actionable engineering, concurrency, recovery, CLI consistency, documentation, dependency-governance CI configuration, and real crash-testing obligations identified by the Phase 1.3-A integrated assurance review into one coordinated closure execution.

Across six workstreams (**A–F**), all confirmed library API bypasses (`RR-001`, `RR-002`, `RR-003` staging), CLI verification policy divergence (`RR-004`), orphan cleanup gaps (`RR-005`), read-path ancestor symlink gaps (`RR-006`), unauthenticated identity rotation recovery (`RR-007`), identity-mismatched activation recovery during `import`/floor queries (`RR-008`), and documentation drift (`RR-012`) are **resolved and verified**. Genuine OS `SIGKILL` (`kill -9`) subprocess crash tests, post-metering pre-activation crash tests, and concurrent `rotate`+`deploy` subprocess contention tests (`RR-013` / `COND-006`) were added and pass offline under `--locked --offline`.

Following `COND-005` Remediation Round 1 on **2026-12-09** (commit `2461d50dc178081af3ce73b039a1e3726db6ed4b`), `serde_json` was upgraded via Cargo to `1.0.157`, `serde`/`serde_core`/`serde_derive` were upgraded to non-yanked `1.0.230`, workspace `nsep-core` gained explicit `version = "0.1.0"`, and internal import/staging/pack temporary directories moved to `fs_safe::create_private_temp_dir_nofollow` (`mkdirat(0o700)` on Unix). Local Termux verification passed (`124 passed; 0 failed; 0 ignored` under both default and explicit `0022` umask), and connected GitHub Actions ([Run `48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659)) passed all three jobs: `cargo-audit v0.23.0` (`0` vulnerabilities, `0` warnings), `cargo-deny 0.22.2` (`advisories ok, bans ok, licenses ok, sources ok`), and `Format, Clippy, and Test Suite` (`124 passed; 0 failed` on `ubuntu-latest` + `cargo build --workspace --locked` success). On this basis, **`COND-005` is RESOLVED**. OORT `v0.1.0` formally holds **`PHASE 1 EXIT CONDITIONALLY APPROVED`** as a local Unix protocol and control-plane prototype (`COND-001`, `COND-003`), with production use remaining prohibited until Phase 2 (OCI, AEAD, SBOM/in-toto) and Phase 3 (hardware TEE/TPM/HSM roots, full TUF).

---

## 2. Scope & Objectives

### Included in Phase 1.3-B
1. Enforce a global acyclic lock hierarchy across `nsep-core`, `oort-pkg`, and `oort-cp`, closing unlocked and split-lock library/CLI API gaps (`RR-001`, `RR-002`).
2. Gate internal staging behind exclusive enclave locks and verified private directories (`RR-003`), require `--target-identity` on `oort-pkg verify --require-approval` (`RR-004`), enforce ancestor symlink checks on all file reads/inspections (`RR-006`), authenticate `PendingEnclaveRotationTx` recovery against `TrustStore` (`RR-007`), propagate initialized enclave identity through `import` and active-floor queries (`RR-008`), and sweep orphaned `stage-*` and `.state-tmp-*` artifacts (`RR-005`).
3. Expand automated verification with real OS `SIGKILL` (`kill -9`) subprocess crash tests (`rotate_identity`, `record_event`), post-metering pre-activation crash verification, >64 KiB streaming ledger verification, parallel per-scope metering checks, and concurrent `rotate`+`deploy` interleavings (`COND-006` / `RR-013`).
4. Audit the locked dependency graph, document migration trade-offs, and establish `deny.toml` + `.github/workflows/security-ci.yml` (`COND-005` / `RR-010`).
5. Synchronize `README.md`, core specification documents, ADRs, and security assurance artifacts with actual `v0.1.0` code (`COND-004` / `RR-012`).

### Explicitly Excluded (Preserved Phase 2/3 Boundaries)
- Container/OCI workload sandboxing (`Command::new` FD boundary replacement in `SimulatedWorkloadRuntime`), seccomp, cgroups, and AEAD payload encryption (**Deferred to Phase 2**).
- Hardware attestation (TPM 2.0 / Intel TDX / AMD SEV-SNP / NVIDIA CC), hardware key custody (HSM/TPM), hardware monotonic counters, full TUF multi-role quorum/revocation, ECDSA P-256 / Sigstore JS DSSE interop, and trusted wall-clock epochs (**Deferred to Phase 3**).
- Multi-GiB `ENOSPC` stress harnesses and non-Unix CI target execution (**Deferred to Phase 2 CI**).

---

## 3. Inspection Methodology

All remediation work was grounded in direct inspection of the actual Rust workspace crates (`nsep-core`, `oort-pkg`, `oort-cp`, `demo-workload`), integration test suites, dependency lockfile (`Cargo.lock`), platform dependency metadata (`cargo metadata --filter-platform aarch64-linux-android --locked --offline`), and repository documentation. Every assurance claim in this report reflects directly observed code behavior and post-edit verification runs executed locally offline (`--locked --offline`), with explicit separation between local offline checks and connected CI gates that could not run in this environment.

---

## 4. Workstream A — Lock Ordering & Trust/Metering Hardening

Workstream A eliminated concurrency bypasses and split-lock windows (`RR-001`, `RR-002`):

1. **Global Acyclic Lock-Tier Enforcement ([`crates/nsep-core/src/lock.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/lock.rs)):**
   - Implemented runtime thread-local `LockTier` tracking (`HELD_LOCK_TIERS` and `TierPermit`) enforcing strict acquisition ordering:
     `TrustStore (0) -> Enclave L1 (1) -> Capsule L2 (2) | Metering L2 (2) [mutually non-nestable] -> AntiRollback L3 (3)`.
   - Any same-thread lock-order inversion, reentrancy across protected resources, or simultaneous nesting of `Capsule` and `Metering` fails immediately with `NsepError::LockError`.
2. **Continuous `LockedTrustStore` ([`crates/nsep-core/src/trust.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/trust.rs)):**
   - Removed the racy read-modify-write helper `TrustStore::load_or_init_for_update`.
   - Added `LockedTrustStore` alongside `TrustStore::{open_locked, open_locked_with_limits}`, holding Level-0 `TsLock` (`Shared`) continuously across verification, import, approval, deployment, update, rotation, recovery, and receipt export in both `nsep-core` and CLI binaries (`oort-pkg`, `oort-cp`).
   - Preserved `TrustStore::update_at_path` holding exclusive `TsLock` across key generation updates.
3. **Scoped & Enclave-Locked Metering ([`crates/nsep-core/src/metering.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/metering.rs)):**
   - Removed public `UsageLedger::new`, eliminating arbitrary external ledger opens against internal enclave paths.
   - Added `UsageLedger::open_standalone_readonly`, enforcing `reject_enclave_storage_path` and refusing appends or exports.
   - Restricted `record_event` and `record_event_with_limits` to `#[cfg(test)] pub(crate)` so production metering appends execute exclusively through `record_event_under_enclave_lock` under `L1 -> L2`.
   - Refactored `recover_scoped_metering_with_limits`, `recover_enclave_metering`, `export_signed_receipt_internal`, `export_enclave_signed_receipt*`, and `export_local_enclave_signed_receipt*` onto continuous `TsLock -> L1 -> L2 -> L3` holds without intermediate lock drops.

---

## 5. Workstream B — Approval, Staging, Symlink, Floor & Recovery Fixes

Workstream B closed the remaining functional security, CLI parity, recovery authentication, and filesystem hygiene gaps (`RR-003`..`RR-008`):

1. **CLI Approval Verification Parity (`RR-004` — [`crates/oort-pkg/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-pkg/src/main.rs)):**
   - `oort-pkg verify --require-approval` now requires `--target-identity` and rejects invocations omitting it, matching `oort-cp verify --require-approval` fail-closed behavior and closing cross-enclave approval false-positives in vendor workflows.
2. **Enclave-Locked Staging Gating (`RR-003` — [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs)):**
   - Restricted `stage_verified_payloads` to `pub(crate)`, requiring `&EnclaveLockProof<'_>` (`Exclusive`).
   - Enforced `verify_private_staging_dir(&staging_root)` (`0o700`, non-symlink) on `<enclave_dir>/staging` prior to creating per-run `stage-*` directories, with unit coverage rejecting `0o755`, symlinked roots, and post-verify payload tampering (`stage_verified_payloads_rejects_post_verify_tampering_symlinks_and_bad_entrypoint`).
3. **Orphaned Staging/Temp Cleanup & Safe Tree Removal (`RR-005` — [`fs_safe.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/fs_safe.rs), [`providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs), [`control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs)):**
   - Implemented `remove_dir_tree_nofollow` in `fs_safe.rs` to recursively clean transient staging/import trees without following symlinks (`std::fs::remove_dir_all` replacement).
   - Scoped `FileAntiRollbackStore` temporary writes to `.state-tmp-<sha16>-*` with `L3` cleanup and added `cleanup_all_orphaned_temps_under_enclave_lock` under `L1`.
   - Wired `cleanup_orphaned_staging_dirs_locked` and `cleanup_anti_rollback_temps_dir_locked` into `recover_active_deployment` and `recover_imported_capsules`.
4. **Uniform Ancestor Directory Symlink Validation (`RR-006` — [`fs_safe.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/fs_safe.rs), [`capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs)):**
   - Added `check_no_intermediate_user_symlinks` inside `open_regular_file_with_flags_nofollow` so all key reads, trust reads, and manifest/payload reads reject intermediate directory symlinks uniformly.
   - Enforced `check_no_intermediate_user_symlinks` in `inspect_path_strict` for standalone `.dsse.json` and capsule path inspection.
5. **Authenticated `PendingEnclaveRotationTx` Recovery (`RR-007` — [`providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs), [`oort-cp/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/src/main.rs)):**
   - Interrupted `PendingEnclaveRotationTx` recovery now fails closed if invoked without a `TrustStore`, and verifies `rotation_statement_dsse` plus all identity fields/bindings against the `TrustStore` before rolling forward `enclave_identity.pub.json` and `enclave_identity.last_rotation.dsse.json`.
   - Added `load_from_enclave_dir_{with_trust_store, at_trust_store_path}`, `recover_identity*` returning `IdentityRecoveryReport`, `rotate_identity_at_trust_store_path`, `load_and_export_public_identity_at_trust_store_path`, and `validate_enclave_identity_and_challenge_with_trust_store_locked`, plus CLI command `oort-cp identity recover` and optional `--trust-store` flags on `oort-cp identity show` and `oort-cp usage export`.
   - Updated `verify_capsule_for_local_enclave*` and `approve_capsule_for_local_enclave*` in [`capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs) onto `TsLock` + `TrustStore`-backed identity loading.
6. **Identity-Aware `import` and `active_release_floor` Reconciliation (`RR-008` — [`control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs)):**
   - Propagated initialized local enclave identity into `import_capsule_locked` and `active_release_floor*` (plus `import_capsule_to_local_enclave*` / `*_at_trust_store_path` / `recover_local_enclave_deployment*`).
   - Verified in `rr008_pending_activation_after_rotation_fails_import_and_floor_and_rr005_cleans_temps` that an interrupted `PendingActivationTx` from prior identity generation `g1` after `g1 -> g2` rotation causes `import` and floor queries to fail closed cleanly without rolling forward `ActiveDeploymentRecord` or deleting `.pending_activation.json`.

---

## 6. Workstream C — Operational Constraints & Behavior Changes

### Tightened APIs & CLI Contracts
- **`UsageLedger::new` removed:** Read-only standalone ledger inspection uses `UsageLedger::open_standalone_readonly` (refuses paths inside `<enclave_dir>/metering/ledgers` and forbids writes/exports). Production appends happen solely inside `deploy_capsule` under `L1 -> L2`.
- **`TrustStore::load_or_init_for_update` removed:** Callers requiring read-locked verification hold `TrustStore::open_locked` (`LockedTrustStore`), while updates use `TrustStore::update_at_path`.
- **`stage_verified_payloads` made `pub(crate)`:** No external crate may invoke payload staging without an exclusive `EnclaveLockProof<'_>` acquired by the control plane.
- **`oort-pkg verify --require-approval` requires `--target-identity`:** Invoking approval-required verification without a bound target enclave identity JSON exits non-zero consistently with `oort-cp verify`.
- **`oort-cp identity recover` added; `--trust-store` optional on `identity show` & `usage export`:** Interrupted identity rotations fail closed on unauthenticated loads until recovered with a valid `TrustStore` (`oort-cp identity recover --enclave-dir ... --trust-store ...`).

### Preserved Operational & Platform Boundaries
- **Unix / Local-Filesystem Requirement (`COND-003` / `RR-009`):** Phase 1 requires POSIX/Unix kernels supporting `openat(O_NOFOLLOW)`, `fchmod`, `fsync`, `flock`, and atomic rename (`RENAME_NOREPLACE` preferred, `symlink_metadata` + `renameat` fallback under `L1`) on local filesystems (never NFS/network FS). Non-Unix and `ENOSYS`/`ENOTSUP` locking targets fail closed with `NsepError::LockError`.
- **Idempotent Re-Import & Same-Key Approval Replacement (`RR-009`):** Re-importing an already-stored `capsule_digest` returns idempotently without merging new approvals from the external transfer bundle (`oort-cp approve` must target the imported enclave capsule directly). `approve_capsule` replaces an existing approval signed by the same `(key_id, identity_key_id)` atomically at `0o600`.
- **Remaining Simulated Runtime Execution Boundary (`RR-003` / `RR-011`):** `SimulatedWorkloadRuntime::deploy_and_run` validates `authenticated_manifest_cbor`, `DeploymentChallenge`, and staged SHA-256 digests prior to launching `Command::new(&target)` (`env_clear`). Replacing host subprocess execution with rootless OCI/containerd read-only rootfs and verity mounts remains scheduled for Phase 2.

---

## 7. Workstream D — Real Crash (`SIGKILL`), Fault Injection & Concurrency Verification

Workstream D expanded test evidence beyond deterministic in-process `FaultPoint` enums to cover real OS `kill -9` (`SIGKILL`) process termination, cross-process races, >64 KiB streaming ledgers, and post-metering crash semantics (`COND-006` / `RR-013`):

1. **Real OS `SIGKILL` Identity Rotation Recovery:**
   - `providers::audit_010_tests::sigkill_mid_rotate_identity_recovers_cleanly_under_ts_lock` synchronizes a child process via OS pipes mid-`rotate_identity`, delivers `SIGKILL` (`kill -9`), verifies automatic kernel `flock` release, validates tampered pending rotation rejection, and verifies authenticated `TrustStore` roll-forward under `TsLock -> L1`.
2. **Real OS `SIGKILL` Metering WAL Recovery:**
   - `metering::audit_009_tests::sigkill_mid_record_event_recovers_cleanly` interrupts a child subprocess mid-ledger write with `SIGKILL` and verifies clean recovery, hash-chain continuity, and monotonic retry safety under `L1 -> L2 -> L3`.
3. **Post-Metering Pre-Activation Crash Semantics (`RR-014`):**
   - `control_plane::audit_010_recovery_tests::workstream_d_metering_before_activation_crash_preserves_floor_and_at_least_once_semantics` proves that crashing after workload execution + metering append (`record_event_under_enclave_lock`) and before `commit_activation_internal_locked` preserves the committed usage event while leaving `min_release_sequence` un-advanced until retry, documenting and verifying at-least-once metering guarantees.
4. **Concurrent Multi-Process `rotate` + `deploy` + Lifecycle Interleavings:**
   - `concurrent_locking_audit_012.rs::workstream_d_concurrent_rotate_deploy_and_interleaved_lifecycle_never_deadlocks` spawns contending OS subprocesses performing `rotate`, `deploy`, `import`, `recover`, and receipt export under `TsLock -> L1 -> L2 -> L3` without deadlocks, state corruption, or stale generation leakage.
5. **Large-Ledger Streaming & Cross-Scope Concurrency:**
   - `metering::audit_009_tests::standalone_readonly_and_internal_record_validation_and_large_streaming` validates 350 sequential events (`>64 KiB` JSONL) through `open_standalone_readonly`, enforcing write/export refusal and enclave-path rejection.
   - `metering::audit_009_tests::cross_process_parallel_scope_writes_do_not_block` confirms independent app scopes (`L2`) avoid unnecessary serialization bottlenecks across processes while maintaining `L1 -> L2 -> L3` safety.

---

## 8. Workstream E — Dependency Governance & Security CI Policy

### Local Dependency & Lockfile Inspection (`Cargo.lock` & `aarch64-linux-android`)
- **`Cargo.lock` Total:** `90` packages across all target graphs, including 3 multi-version entries across platforms (`syn` `2.0.119` & `3.0.10`; Windows-only `windows-link` `0.2.1` & `0.101.0`, `windows-sys` `0.61.2` & `0.101.0`).
- **Host Platform Graph (`cargo metadata --filter-platform aarch64-linux-android --locked --offline`):** Resolves `81` packages (`77` external crates + `4` workspace members), including `11` crates with build scripts (`curve25519-dalek 5.1.0`, `getrandom 0.4.3`, `libc 0.2.191`, `proc-macro2 1.0.107`, `quote 1.0.47`, `rustix 1.1.6`, `serde 1.0.230`, `serde_core 1.0.230`, `serde_json 1.0.157`, `thiserror 2.0.21`, `zmij 1.0.23`) and `5` proc-macro crates (`clap_derive 4.6.9`, `data-encoding-macro-internal 0.1.19`, `match-lookup 0.1.3`, `serde_derive 1.0.230`, `thiserror-impl 2.0.21`) after `COND-005` Round 1 (`serde* 1.0.229 -> 1.0.230`, `serde_json 1.0.154 -> 1.0.157`).
- **Licenses:** All `77` resolved external host crates carry permissive SPDX licenses (`MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-3-Clause`, `Unlicense`, `Unicode-3.0`).
- **Duplicate & Serialization Assessment (`RR-010`):**
  - Host duplicate: `syn 2.0.119` (pulled transitively via `serde_ipld_dagcbor 0.7.0 -> ipld-core 0.4.3 -> cid 0.11.4 -> multibase 0.9.3 -> base256emoji 1.0.2 -> match-lookup 0.1.3`) alongside `syn 3.0.10`. Direct `cbor4ii 1.2.5` replacement is deferred to Phase 2.
  - `dsse 0.1.7` remains pinned offline and wrapped by `CustodyDsseSigner` and `verify_dsse_with_candidates`; upstream ECDSA P-256 and Sigstore JS vectors remain deferred to Phase 3.
- **Offline Cache Scope:** Unfiltered `cargo metadata --locked --offline` fails (`exit=101`) in the local Termux cache because non-host Windows crates (`anstyle-wincon v3.0.12`, etc.) are not cached locally. Air-gapped multi-platform builds require `cargo vendor` prior to Phase 2 external distribution.

### Committed CI Policy, Pinned Workflow & Connected Execution (`COND-005`)
- Added [`deny.toml`](file:///data/data/com.termux/files/home/deny.toml) denying yanked crates, unmaintained workspace dependencies, unsound crates, wildcard versions, unknown registries, and unknown git sources; restricting licenses to approved permissive SPDX identifiers; and warning on duplicate crate versions (`syn`).
- Published SHA-pinned [`.github/workflows/security-ci.yml`](file:///data/data/com.termux/files/home/.github/workflows/security-ci.yml) (`actions/checkout@11d5960a326750d5838078e36cf38b85af677262`, `actions-rust-lang/setup-rust-toolchain@166cdcfd11aee3cb47222f9ddb555ce30ddb9659`, `rustsec/audit-check@69366f33c96575abad1ee0dba8212993eecbe998`, `EmbarkStudios/cargo-deny-action@2739ab21c6af9681b483ae4fe5f3d56604407b2b`) to `AdityaDevXYZ/Oort` (`main` commit [`bdc9690d041f212765cddf6fae8879f128ac55d5`](https://github.com/AdityaDevXYZ/Oort/blob/bdc9690d041f212765cddf6fae8879f128ac55d5/.github/workflows/security-ci.yml)).
- **Initial Run ([`48260840549`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48260840549) on `bdc9690` — Findings Detected):**
  - `cargo-audit v0.23.0` (`35cac1c5054654c38bccc4e77818412dd03f1f3d`) and `cargo-deny 0.22.2` detected `RUSTSEC-2026-0649`/`0650`/`0659` (`serde_json 1.0.154`), yanked `serde`/`serde_core`/`serde_derive` `1.0.229`, and 2 `error[wildcard]` hits on `nsep-core` path dependencies in `oort-cp` and `oort-pkg`; `ubuntu-latest` (`umask 0022`) failed 8 `nsep-core` tests where `tempfile::Builder::tempdir_in` created `0o755` temp dirs.
- **`COND-005` Remediation Round 1 (Commit [`2461d50dc178081af3ce73b039a1e3726db6ed4b`](https://github.com/AdityaDevXYZ/Oort/commit/2461d50dc178081af3ce73b039a1e3726db6ed4b)):**
  - Updated `Cargo.lock` via Cargo (`cargo update -p serde_json -p serde -p serde_core -p serde_derive`): `serde_json 1.0.154 -> 1.0.157`, `serde`/`serde_core`/`serde_derive` `1.0.229 -> 1.0.230` (preserving `MSRV 1.71 <= 1.88`, normalizing `curve25519-dalek-derive`'s `syn` edge to `2.0.119`, zero other dependency churn).
  - Pinned `nsep-core = { version = "0.1.0", path = "crates/nsep-core" }` in [`Cargo.toml`](file:///data/data/com.termux/files/home/Cargo.toml) while keeping `nsep-core.workspace = true` and `wildcards = "deny"` strict.
  - Added [`PrivateTempDir`](file:///data/data/com.termux/files/home/crates/nsep-core/src/fs_safe.rs) & `create_private_temp_dir_nofollow` (Unix `mkdirat(0o700)` inside `O_NOFOLLOW` parent fd + `fstat` verification + `remove_dir_tree_nofollow` cleanup) across [`control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs) (`.import-tmp-*`, `stage-*`) and [`capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs) (`.pack-tmp-*`), updated [`staging_audit_003.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/tests/staging_audit_003.rs) `test-stage-*` permissions to `0o700`, and added subprocess regression test `control_plane::audit_008_tests::umask_0022_import_and_staging_dirs_are_0700`.
- **Verified Connected CI Run ([`48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659) on `2461d50` — `conclusion = success`):**
  - **`RustSec Vulnerability Scan (cargo-audit)` (`148176242499`, `rustsec/audit-check@v2.0.0`, cached `cargo-audit v0.23.0`, DB `94bf588e60c2b4779286058de56a44d65725d6ec`, `1630` advisories, `last-updated: 2026-12-09T09:57:24+01:00`, `90` lockfile deps):** **Successful scan with zero findings** (`"vulnerabilities":{"found":false,"count":0,"list":[]}`, `"warnings":{}`).
  - **`Dependency Policy Gate (cargo-deny)` (`148176242027`, `cargo-deny 0.22.2`, `check --all-features --locked`):** **Successful gate pass** (`advisories ok, bans ok, licenses ok, sources ok`). Remaining non-blocking warnings: `license-not-encountered` (`BSD-2-Clause`, `Zlib` unused in `deny.toml`) and `duplicate` (`syn` `2.0.119` & `3.0.10`, tracked for Phase 2 `cbor4ii` evaluation).
  - **`Format, Clippy, and Test Suite` (`148176242954`, `ubuntu-latest`, `rustc 1.100.1`):** **`success`** (`cargo fmt --check` clean, `clippy -D warnings` clean, `124 passed; 0 failed; 0 ignored`, `cargo build --workspace --locked` clean).
  - **Disposition:** **`COND-005` RESOLVED.** Zero advisories suppressed; `deny.toml` policy unweakened. Note that local Termux still lacks installed `cargo-audit`/`cargo-deny` binaries (`RUST-CACHE`/`offline`), so ongoing advisory verification relies on GitHub Actions CI, and multi-target offline `cargo vendor` remains recommended before Phase 2 external source distribution (`RR-010`).

---

## 9. Workstream F — Documentation & Specification Synchronization

Synchronized repository documentation to eliminate contradictions between early Phase 0 design notes and the implemented `v0.1.0` codebase (`COND-004` / `RR-012`):

- [`README.md`](file:///data/data/com.termux/files/home/README.md) & [`docs/PRODUCT_BRIEF.md`](file:///data/data/com.termux/files/home/docs/PRODUCT_BRIEF.md): Replaced stale "not yet implemented" statements with current `v0.1.0` CLI/library status, prototype boundaries, and ADR references.
- [`docs/ARCHITECTURE.md`](file:///data/data/com.termux/files/home/docs/ARCHITECTURE.md), [`docs/MVP_SCOPE.md`](file:///data/data/com.termux/files/home/docs/MVP_SCOPE.md), & [`docs/ROADMAP.md`](file:///data/data/com.termux/files/home/docs/ROADMAP.md): Documented actual unencrypted `payload/sha256/<hex>` bundle format, `oort-cp usage export`, Phase 1 simulated boundaries vs Phase 2 (OCI, AEAD, SBOM, in-toto) and Phase 3 (hardware TEE/TPM/HSM, full TUF) milestones, and Unix local-filesystem constraints.
- [`docs/THREAT_MODEL.md`](file:///data/data/com.termux/files/home/docs/THREAT_MODEL.md), [`docs/ADR/0001-foundational-decisions.md`](file:///data/data/com.termux/files/home/docs/ADR/0001-foundational-decisions.md), & [`docs/ADR/0002-phase1-protocol-decisions.md`](file:///data/data/com.termux/files/home/docs/ADR/0002-phase1-protocol-decisions.md): Updated threat assumptions, filesystem/lock requirements, and Phase 1.3-B API/CLI security refinements.
- Assurance Artifacts: Updated [`AUDIT_CLOSURE_MATRIX.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/AUDIT_CLOSURE_MATRIX.md), [`SECURITY_INVARIANTS.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/SECURITY_INVARIANTS.md), [`RESIDUAL_RISK_REGISTER.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/RESIDUAL_RISK_REGISTER.md), and [`PHASE_1_EXIT_CRITERIA.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/PHASE_1_EXIT_CRITERIA.md), plus this consolidated report.

---

## 10. Updated Audit Closure Matrix (`AUDIT-001`..`AUDIT-012`)

Full per-finding mappings, code paths, and regression tests are maintained in [`AUDIT_CLOSURE_MATRIX.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/AUDIT_CLOSURE_MATRIX.md). Post-Phase 1.3-B summary:

| Audit ID | Security Area | Post-1.3-B Status | Key Phase 1.3-B Reinforcement |
| :--- | :--- | :---: | :--- |
| **AUDIT-001** | Scoped Metering & Isolation | **VERIFIED** | Removed `UsageLedger::new` (`open_standalone_readonly` refuses enclave paths/writes); `record_event*` restricted to test builds (`RR-001`). |
| **AUDIT-002** | TrustStore Key Identity & Signer Binding | **VERIFIED** | Removed `TrustStore::load_or_init_for_update`; added continuous `LockedTrustStore` via `TrustStore::open_locked` (`RR-002`). |
| **AUDIT-003** | TOCTOU-Resistant Import & Staging | **VERIFIED** | `stage_verified_payloads` made `pub(crate)` requiring `&EnclaveLockProof`; `staging/` mode checked; `stage-*` recovery sweep (`RR-003`, `RR-005`). |
| **AUDIT-004** | Local Key Custody & Redaction | **VERIFIED** | `open_regular_file_path_nofollow` enforces `check_no_intermediate_user_symlinks` on all key reads (`RR-006`). |
| **AUDIT-005** | Crash Consistency & WAL/Outbox Recovery | **VERIFIED** | Scoped `.state-tmp-<sha16>-*` isolation + `cleanup_all_orphaned_temps_under_enclave_lock`; real `SIGKILL` metering test & pre-activation crash test. |
| **AUDIT-006** | `ExecutionRequirements` v2 & Attestation | **VERIFIED** | Double enforcement preserved cleanly inside Phase 1 simulation boundary (`COND-001`). |
| **AUDIT-007** | Resource Bounds & Streaming SHA-256 | **VERIFIED** | Added 350-event (`>64 KiB`) streaming ledger & read-only verification test. |
| **AUDIT-008** | Release-Floor Separation & Atomic Import | **VERIFIED** | `create_private_temp_dir_nofollow` / `PrivateTempDir` (`mkdirat(0o700)` immune to `umask 0022`), `remove_dir_tree_nofollow` cleanup for `.import-tmp-*`, initialized identity propagated through `import_capsule_locked` & `active_release_floor*` (`RR-005`, `RR-008`, `umask_0022_import_and_staging_dirs_are_0700`). |
| **AUDIT-009** | Canonical CBOR v2 Event Hashing | **VERIFIED** | Unambiguous CBOR v2 preimage + `open_standalone_readonly` & `sigkill_mid_record_event_recovers_cleanly`. |
| **AUDIT-010** | Enclave Identity Binding & v2 Approvals | **VERIFIED** | `PendingEnclaveRotationTx` recovery verifies DSSE + fields against `TrustStore` (`oort-cp identity recover`), `oort-pkg verify --require-approval` requires `--target-identity`, plus `SIGKILL` rotation test (`RR-004`, `RR-007`). |
| **AUDIT-011** | CLI File Safety & Strict Capsule Layout | **VERIFIED** | `open_regular_file_with_flags_nofollow` and `inspect_path_strict` reject ancestor symlinks across reads/inspects (`RR-006`). |
| **AUDIT-012** | Cross-Process Locks & DSSE Interop | **VERIFIED** | Enforced global `LockTier` (`TsLock(0) -> L1 -> L2 -> L3`), removed split-lock receipt export, added `rotate`+`deploy` subprocess contention test, `deny.toml`, and `.github/workflows/security-ci.yml`. |

**Tally:** `12 VERIFIED` | `0 PARTIALLY VERIFIED` | `0 NOT VERIFIED` | `0 REGRESSION DETECTED`

---

## 11. Updated Security Invariants Summary

All 26 cross-cutting security invariants tracked in [`SECURITY_INVARIANTS.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/SECURITY_INVARIANTS.md) hold within Phase 1 Unix prototype guarantees:

- **Trust & Identity (`INV-T1`..`INV-T8`):** Global `key_id`/key uniqueness, signer-to-record binding without hint spoofing, 3-domain / 4-role separation, mandatory v2 enclave-bound approvals (`oort-cp` and `oort-pkg`), `TrustStore`-verified rotation recovery (`INV-T5`), live 32-byte challenge proof-of-possession, strict `SimulatedSoftware` vs `HardwareBacked` boundary separation, and `0o600` ancestor-symlink-safe key custody.
- **Capsule Lifecycle (`INV-C1`..`INV-C8`):** Canonical CBOR manifests (`cargo test`), strict layout across `inspect`/`verify`/`import`/`deploy`, verified staging (`&EnclaveLockProof`), separation of `imports/*.json` from active release floors, store-only deployment, double `ExecutionRequirements` enforcement, equivocation prevention + identity-checked pending activations (`RR-008`), and authenticated monotonic updates.
- **Metering & Receipts (`INV-M1`..`INV-M6`):** Collision-free CBOR scopes (`open_scoped`), read-only external inspection (`open_standalone_readonly`), canonical CBOR v2 event hashes, monotonic WAL + outbox idempotency under continuous `TsLock -> L1 -> L2 -> L3`, and schema-constrained air-gap receipts.
- **Filesystem & Concurrency (`INV-F1`..`INV-F6`, `INV-L1`..`INV-L4`):** Final-component `O_NOFOLLOW`, uniform ancestor symlink checks on read/write/inspect, explicit overwrite policies, bounded `Take` reads, 64 KiB streaming SHA-256, canonical path validation, cooperative `flock` + `InProcLockTable`, runtime acyclic `LockTier` checks, `0o600` lock files, and deterministic kernel lock release + orphan cleanup (`remove_dir_tree_nofollow`).

---

## 12. Residual Risk Disposition (`RR-001`..`RR-014`)

Updated per [`RESIDUAL_RISK_REGISTER.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/RESIDUAL_RISK_REGISTER.md):

| ID | Summary | Phase 1.3-B Status | Notes / Follow-On Phase |
| :--- | :--- | :--- | :--- |
| `RR-001` | Public `UsageLedger::new` & `record_event` bypasses | **`RESOLVED`** | `open_standalone_readonly` + `record_event_under_enclave_lock` |
| `RR-002` | `load_or_init_for_update` & split-lock receipt export | **`RESOLVED`** | `LockedTrustStore` + continuous `TsLock -> L1 -> L2 -> L3` |
| `RR-003` | Unlocked `stage_verified_payloads` & subprocess `execve` FD | **`PARTIALLY RESOLVED`** | Staging **`RESOLVED`**; subprocess FD boundary **`DEFERRED TO PHASE 2`** |
| `RR-004` | `oort-pkg verify --require-approval` target binding | **`RESOLVED`** | `--target-identity` mandatory when `--require-approval` set |
| `RR-005` | Orphan `staging/stage-*` & `.state-tmp-*` on `SIGKILL` | **`RESOLVED`** | Locked sweeps + `remove_dir_tree_nofollow` in recovery paths |
| `RR-006` | Read-path & inspect ancestor directory symlinks | **`RESOLVED`** | `check_no_intermediate_user_symlinks` on all read opens & `inspect` |
| `RR-007` | Unverified `PendingEnclaveRotationTx` recovery | **`RESOLVED`** | Mandatory `TrustStore` DSSE verification + `oort-cp identity recover` |
| `RR-008` | `import` / floor missing enclave identity after rotation | **`RESOLVED`** | Local enclave identity propagated; mismatched pending fails closed |
| `RR-009` | Re-import approval merge, `RENAME_NOREPLACE`, non-Unix FS | **`DOCUMENTED / ACCEPTED FOR PROTOTYPE`** | Re-import merge **`DEFERRED TO PHASE 2`**; Unix local-FS baseline enforced |
| `RR-010` | Dependency audit, `serde_ipld_dagcbor`, interop vectors | **`PARTIALLY RESOLVED`** | `serde_json`/`serde*`/CI gate **`RESOLVED`** (`Run 48267407659`); `cargo vendor` & `cbor4ii` **`DEFERRED TO PHASE 2`**; ECDSA/Sigstore **`DEFERRED TO PHASE 3`** |
| `RR-011` | Simulated trust roots, plaintext payloads/keys | **`DEFERRED TO PHASE 2`** / **`DEFERRED TO PHASE 3`** | Prototype boundary (`COND-001` / `COND-003`); blocks production |
| `RR-012` | Documentation & spec drift (`README.md`, `docs/`) | **`RESOLVED`** | Synchronized with `v0.1.0` code and ADRs (`COND-004`) |
| `RR-013` | Crash, `SIGKILL`, rotation race & multi-GiB test gaps | **`PARTIALLY RESOLVED`** | `SIGKILL` & race tests added (`COND-006`); multi-GiB `ENOSPC`/non-Unix CI **`DEFERRED TO PHASE 2`** |
| `RR-014` | Missing timestamps, CRL/quorum, pre-activation metering | **`DOCUMENTED / ACCEPTED FOR PROTOTYPE`** | Revocation/threshold/trusted time **`DEFERRED TO PHASE 2`** / **`DEFERRED TO PHASE 3`** |

---

## 13. Phase 1 Exit Criteria (`COND-001`..`COND-006`) Verification

Per [`PHASE_1_EXIT_CRITERIA.md`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/PHASE_1_EXIT_CRITERIA.md):

- **`COND-001` (Strict Non-Production Prototype Boundary):** Enforced in code (`ExecutionRequirements` / `SimulationPolicy` / `EnclaveIdentityAssurance`) and explicitly stated across `README.md`, `THREAT_MODEL.md`, `ADR/0002`, and assurance docs (**Permanent Prototype Boundary**).
- **`COND-002` (Library API & CLI Consistency Hardening `RR-001`..`RR-008`):** **Completed & Verified** (`124/124` passing tests across Termux & Ubuntu Linux, `Command::new` OCI replacement cleanly deferred per `RR-003`).
- **`COND-003` (Unix Local-Filesystem Operational Constraint `RR-009`):** Documented in `THREAT_MODEL.md` / `MVP_SCOPE.md` and enforced via fail-closed `LockError` (**Documented & Enforced**).
- **`COND-004` (Documentation Synchronization `RR-012`):** **Completed & Verified** across `README.md`, `docs/*.md`, `docs/ADR/*.md`, and `docs/SECURITY_ASSURANCE/*.md`.
- **`COND-005` (Supply-Chain Advisory/Deny Gate `RR-010`):** **RESOLVED & VERIFIED IN CONNECTED CI** (Commit [`2461d50dc178081af3ce73b039a1e3726db6ed4b`](https://github.com/AdityaDevXYZ/Oort/commit/2461d50dc178081af3ce73b039a1e3726db6ed4b), Run [`48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659): `cargo-audit v0.23.0` `0` vulns/`0` warnings; `cargo-deny 0.22.2` `advisories ok, bans ok, licenses ok, sources ok`; `ubuntu-latest` `124/124` tests + `build` `success`). Multi-target `cargo vendor` remains a pre-distribution packaging item if air-gap multi-target builds are shipped.
- **`COND-006` (Crash & Concurrency Test Expansion `RR-013`):** **Completed & Verified** (subprocess `kill -9` rotation and metering WAL tests, pre-activation crash test, >64 KiB streaming ledger test, parallel scope test, and concurrent `rotate`+`deploy` subprocess contention test).

---

## 14. Verification Output & Test Metrics

All commands below executed **after `COND-005` Remediation Round 1 edits** on local Termux (`rustc 1.97.1` / `aarch64-linux-android`, `--locked`) AND in connected GitHub Actions CI (`ubuntu-latest`, `rustc 1.100.1` / `x86_64-unknown-linux-gnu`, Run [`48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659)):

| Command / Job | Environment | Observed Result |
| :--- | :--- | :--- |
| `cargo fmt --all -- --check` | Local + Ubuntu CI | Exit `0` (`success`) |
| `cargo check --workspace --all-targets --locked` | Local | Exit `0` |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Local + Ubuntu CI | Exit `0` (`success`, 0 warnings) |
| `cargo build --workspace --locked` | Local + Ubuntu CI | Exit `0` (`success`) |
| `cargo test --workspace --locked` | Local (default umask) | **Exit `0` (`124 passed; 0 failed; 0 ignored`)** |
| `(umask 0022 && cargo test --workspace --locked)` | Local (`umask 0022` subprocess/shell) | **Exit `0` (`124 passed; 0 failed; 0 ignored`)** |
| `cargo test --workspace --locked` (`Format, Clippy, and Test Suite`) | Ubuntu CI (`148176242954`, `umask 0022`) | **Exit `0` (`124 passed; 0 failed; 0 ignored`)** |
| `cargo audit --json --file ./Cargo.lock` (`rustsec/audit-check`) | Ubuntu CI (`148176242499`) | **`success`** (`0` vulns, `0` warnings; DB `94bf588e60c2b4779286058de56a44d65725d6ec`) |
| `cargo deny check --all-features --locked` (`0.22.2`) | Ubuntu CI (`148176242027`) | **`success`** (`advisories ok, bans ok, licenses ok, sources ok`) |

### Per-Suite Test Breakdown (`cargo test --workspace --locked`, Local & Ubuntu CI)

| Suite / Binary | Passed | Failed | Ignored |
| :--- | :---: | :---: | :---: |
| `nsep-core` unit tests (`src/lib.rs`) | 45 | 0 | 0 |
| `tests/atomic_import_release_audit_008.rs` | 5 | 0 | 0 |
| `tests/bounded_streaming_audit_007.rs` | 6 | 0 | 0 |
| `tests/cli_file_safety_and_layout_audit_011.rs` | 3 | 0 | 0 |
| `tests/concurrent_locking_audit_012.rs` | 7 | 0 | 0 |
| `tests/dsse_interoperability_audit_012.rs` | 3 | 0 | 0 |
| `tests/e2e_lifecycle.rs` | 4 | 0 | 0 |
| `tests/enclave_identity_approval_audit_010.rs` | 6 | 0 | 0 |
| `tests/event_hash_validation_audit_009.rs` | 5 | 0 | 0 |
| `tests/execution_requirements_audit_006.rs` | 4 | 0 | 0 |
| `tests/key_custody_audit_004.rs` | 6 | 0 | 0 |
| `tests/metering_audit_001.rs` | 6 | 0 | 0 |
| `tests/metering_audit_005.rs` | 8 | 0 | 0 |
| `tests/staging_audit_003.rs` | 5 | 0 | 0 |
| `tests/trust_audit_002.rs` | 7 | 0 | 0 |
| `oort-cp` integration (`tests/cli_e2e.rs`) | 4 | 0 | 0 |
| `oort-cp` / `oort-pkg` / `demo-workload` bin unit runners + `nsep-core` doc-tests | 0 | 0 | 0 |
| **Total Workspace Result** | **124** | **0** | **0** |

*Note on Local Scanners:* `cargo-audit` and `cargo-deny` remain absent as local Termux binaries (`command -v cargo-audit cargo-deny`), so those two checks verified cleanly via connected GitHub Actions CI ([Run `48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659)). Unfiltered cross-platform `cargo metadata --locked --offline` still fails locally without Windows crates cached; if offline multi-platform source releases are needed in Phase 2, populate a complete `cargo vendor` bundle (`RR-010`).

---

## 15. Formal Phase 1 Exit Decision

**Decision:** **`PHASE 1 EXIT CONDITIONALLY APPROVED`**

### Governing Conditions (Phase 1 Prototype Scope Boundary)
1. **Prototype-Only Operation (`COND-001`, `COND-003`):** OORT `v0.1.0` may be used solely as a local Unix protocol and control-plane prototype with synthetic/non-sensitive test artifacts on POSIX local filesystems. Any production use, sensitive payload hosting, network/NFS enclave storage, or hostile-workload execution remains **prohibited** until Phase 2 (OCI containment + AEAD sealing) and Phase 3 (hardware TEE/TPM/HSM roots + full TUF) complete.
2. **Ongoing Supply-Chain Hygiene (`COND-005` Met; Phase 2 Packaging):** Continuous `rustsec-audit` and `cargo-deny` gates are active and passing on `main` ([Run `48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659)). Populate a complete multi-platform `cargo vendor` cache (`RR-010`) and evaluate migrating `serde_ipld_dagcbor` to direct `cbor4ii` before external air-gap distribution or Phase 2 milestones.
