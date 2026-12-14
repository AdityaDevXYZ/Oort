# OORT Phase 1.3-B — Residual Risk Register (Updated Post-Closure)

**Initial Review:** Read-Only Source Assurance Review (`Phase 1.3-A`)  
**Updated:** Consolidated Security Closure (`Phase 1.3-B`, `COND-001` through `COND-006`)  
**Protocol:** NSEP `v0.1`  
**Severity Scale:** `CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `INFORMATIONAL`  
**Disposition Vocabulary:** `RESOLVED`, `PARTIALLY RESOLVED`, `DOCUMENTED / ACCEPTED FOR PROTOTYPE`, `DEFERRED TO PHASE 2`, `DEFERRED TO PHASE 3`, `BLOCKED BY ENVIRONMENT`, `UNRESOLVED`  
**Important Classification Rule:** Every finding below distinguishes **confirmed implementation defects/bypass paths** from **cross-audit interactions**, **supply-chain/verification evidence gaps**, and **documented Phase 1 simulated security boundaries**. Simulated hardware/sandbox limitations are rated on their production risk exposure while marked **Non-Blocking for Phase 1 Prototype Exit** because Phase 1 explicitly isolates them behind traits for Phase 2/3 replacement (`ADR/0001`, `ADR/0002`, `THREAT_MODEL.md`).

---

## Summary Table

| ID | Category | Phase 1.3-A Severity | Affected Component | Phase 1.3-B Status | Phase 1 Exit Impact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `RR-001` | Confirmed API Bypass | `MEDIUM` | `nsep-core::metering` (`UsageLedger::new`, `record_event`) | **`RESOLVED`** | Closed (`open_standalone_readonly` + `record_event_under_enclave_lock`) |
| `RR-002` | Confirmed Concurrency API Gap | `MEDIUM` | `nsep-core::{trust, metering}` (`load_or_init_for_update`, `export_local_enclave_signed_receipt`) | **`RESOLVED`** | Closed (`LockedTrustStore` + continuous `TsLock -> L1 -> L2 -> L3`) |
| `RR-003` | Confirmed Staging / Exec Gap | `MEDIUM` | `nsep-core::{control_plane, providers}` (`stage_verified_payloads`, `Command::new`) | **`PARTIALLY RESOLVED`** | Staging **`RESOLVED`**; child `execve` FD boundary **`DEFERRED TO PHASE 2`** |
| `RR-004` | Confirmed CLI Policy Divergence | `MEDIUM` | `oort-pkg` CLI (`oort-pkg/src/main.rs` `verify --require-approval`) | **`RESOLVED`** | Closed (`--target-identity` mandatory when `--require-approval` is set) |
| `RR-005` | Confirmed Recovery Hygiene Gap | `LOW` | `nsep-core::{control_plane, providers, fs_safe}` (`staging/stage-*`, `.state-tmp-*`) | **`RESOLVED`** | Closed (locked recovery sweeps + `remove_dir_tree_nofollow`) |
| `RR-006` | Confirmed Read Symlink Gap | `LOW` | `nsep-core::{fs_safe, providers, capsule}` (`open_regular_file_with_flags_nofollow`) | **`RESOLVED`** | Closed (`check_no_intermediate_user_symlinks` on all read opens) |
| `RR-007` | Confirmed Cross-Audit Recovery Gap | `MEDIUM` | `nsep-core::providers` (`PendingEnclaveRotationTx` recovery check) | **`RESOLVED`** | Closed (mandatory `TrustStore` verification + `oort-cp identity recover`) |
| `RR-008` | Confirmed Cross-Audit State Gap | `LOW` | `nsep-core::control_plane` (`import_capsule_locked` + rotated `PendingActivationTx`) | **`RESOLVED`** | Closed (local identity propagated to `import_capsule_locked` & floor check) |
| `RR-009` | Platform & Operational Constraint | `LOW` | `nsep-core::{fs_safe, lock, capsule, control_plane}` (Non-Unix, `RENAME_NOREPLACE`, re-import) | **`PARTIALLY RESOLVED`** | Re-import approval merge **`RESOLVED`** in Phase 2-D (`merge_reimport_approvals_locked`); Unix/local-FS requirement retained |
| `RR-010` | Supply-Chain & Interop Evidence Gap | `MEDIUM` | Dependencies (`deny.toml`, `.github/workflows/security-ci.yml`, `serde_json 1.0.157`, `serde* 1.0.230`, `regorus 0.11.0`, `dsse 0.1.7`, `olpc-cjson 0.1.4`, `p256 0.14.0`) | **`PARTIALLY RESOLVED`** | `cargo-audit`/`cargo-deny` CI + `cbor4ii` decision + `scripts/prepare-offline-vendor.sh` + Phase 3-A TUF Ed25519/P-256 interop fixtures **`RESOLVED`**; DSSE P-256 / Sigstore JS interop **`DEFERRED TO PHASE 3 HW/INTEROP`** |
| `RR-011` | Design Limitation (Simulated Controls) | `HIGH` (in prod) | Simulated Providers & Plaintext Capsule Model (`providers.rs`, `capsule.rs`) | **`DEFERRED TO PHASE 2`** / **`DEFERRED TO PHASE 3`** | Prototype boundary (`COND-001` / `COND-003`); blocks production use until Phase 2/3 |
| `RR-012` | Documentation & Spec Drift | `MEDIUM` | `README.md`, `docs/{ARCHITECTURE,MVP_SCOPE,PRODUCT_BRIEF,ROADMAP,THREAT_MODEL}.md`, ADRs, Assurance docs | **`RESOLVED`** | Closed (`COND-004` documentation synchronization completed) |
| `RR-013` | Missing Verification Evidence | `LOW` | Test Suite (`SIGKILL` `rotate`/`record`, pre-activation crash, concurrent `rotate`+`deploy`, >4 GiB / `ENOSPC`) | **`PARTIALLY RESOLVED`** | Crash & rotation race tests added (`COND-006`); multi-GiB `ENOSPC` / non-Unix CI **`DEFERRED TO PHASE 2`** |
| `RR-014` | Protocol & Cryptographic Design Notes | `INFORMATIONAL` | `nsep-core::{metering, signing, control_plane, tuf_repo}` | **`DOCUMENTED / PARTIALLY ADDRESSED (PHASE 3-A TUF)`** | Phase 3-A adds TUF threshold ceremonies, sequential key rotation/revocation & explicit `--trusted-epoch-s`; NSEP DSSE multi-sig/hardware clocks remain **`DEFERRED TO PHASE 3`** |

---

## Detailed Register

### RR-001 — Public `UsageLedger::new` and `record_event` Bypass Scope Binding & `L1` Locking
- **Finding ID:** `RR-001`
- **Severity:** `MEDIUM`
- **Affected component:** [`crates/nsep-core/src/metering.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/metering.rs#L649-L739) (`UsageLedger::new`, `acquire_ledger_lock`, `record_event`, `record_event_with_limits`)
- **Technical explanation:** `UsageLedger::new(path)` is `pub` and sets `expected_scope: None`, `meta_path: None`, and `enclave_root: None`. When `acquire_ledger_lock` sees `enclave_root == None`, it acquires `acquire_standalone_ledger_lock` (`<parent>/.locks/ledger-<sha256>.lock`) rather than the enclave hierarchy (`L1 Shared enclave.lock -> L2 <scope_id>.lock`). A library consumer pointing `UsageLedger::new` at `<enclave_dir>/metering/ledgers/<scope_id>.jsonl` can race with `deploy_capsule`/`migrate_legacy_metering_if_present` (which synchronize via `enclave.lock`) and bypass `ScopedLedgerMeta` checks. Independently, `pub fn record_event` allows library callers to record synthetic usage events without executing a capsule through `deploy_capsule`.
- **Reproduction or evidence:** Inspected `crates/nsep-core/src/metering.rs:649-664, 730-739, 1326-1344`. All `oort-cp` CLI paths use `UsageLedger::open_scoped` or `export_enclave_signed_receipt`, so CLI workflows are unaffected.
- **Exploitability assumptions:** Requires custom Rust code calling `nsep_core::metering::UsageLedger::new` directly against an internal enclave ledger file, or calling `record_event` outside the control plane.
- **Existing mitigation:** `oort-cp` CLI and `control_plane::deploy_capsule` never call `UsageLedger::new` on enclave storage; `open_scoped` enforces `enclave_root` + `expected_scope` + `ScopedLedgerMeta` + `L1 -> L2`.
- **Recommended action:** Restrict `UsageLedger::new` (or deprecate/mark `#[doc(hidden)]` / reject paths under `metering/ledgers/`) and route enclave-scoped mutation APIs through `pub(crate)` or enclave-lock-authenticated capabilities before exposing `nsep-core` as a multi-consumer SDK in Phase 2.
- **Phase dependency:** Phase 1.3-B API hardening / Phase 2 SDK boundary cleanup.
- **Phase 1.3-B Closure Status:** **`RESOLVED`**
- **Phase 1.3-B Remediation Evidence:** Removed public `UsageLedger::new`; replaced with read-only `UsageLedger::open_standalone_readonly` enforcing `reject_enclave_storage_path` and refusing writes/exports. Restricted `record_event` and `record_event_with_limits` to `#[cfg(test)] pub(crate)` so runtime metering writes go through `record_event_under_enclave_lock` under the `L1 -> L2` lock hierarchy. Verified by `standalone_readonly_and_internal_record_validation_and_large_streaming`.
- **Whether it blocks Phase 1 exit:** No (`RESOLVED` in Phase 1.3-B).

---

### RR-002 — Unlocked RMW Helper `TrustStore::load_or_init_for_update` & Split-Lock `export_local_enclave_signed_receipt`
- **Finding ID:** `RR-002`
- **Severity:** `MEDIUM`
- **Affected component:** [`crates/nsep-core/src/trust.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/trust.rs#L401-L416) (`TrustStore::load_or_init_for_update`); [`crates/nsep-core/src/metering.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/metering.rs#L1897-L1916) (`export_local_enclave_signed_receipt`)
- **Technical explanation:** (1) `TrustStore::load_or_init_for_update(path)` acquires a `Shared` `TsLock` via `Self::load_from_path(path)` and drops the lock before returning an owned `TrustStore`; callers performing manual load-modify-`save_to_path` have a cross-process TOCTOU lost-update race unless they call `TrustStore::update_at_path`. (2) `export_local_enclave_signed_receipt` calls `LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir` (acquiring and dropping `L1 enclave.lock`) before calling `export_enclave_signed_receipt` (which acquires/drops `L1` for legacy migration checks and then acquires continuous `L1 -> L2` for export).
- **Reproduction or evidence:** `crates/nsep-core/src/trust.rs:401-416` (`load_or_init_for_update` doc comment acknowledges caller responsibility); `crates/nsep-core/src/metering.rs:1897-1916`. Note `oort-pkg`/`oort-cp` CLI `keygen` paths correctly use `TrustStore::update_at_path`.
- **Exploitability assumptions:** Requires Rust callers using `load_or_init_for_update` + `save_to_path` concurrently across processes, or concurrent `identity rotate` between the two `L1` acquisitions in `export_local_enclave_signed_receipt`.
- **Existing mitigation:** `TrustStore::update_at_path` (`trust.rs:459-484`) holds exclusive `TsLock` continuously; `export_enclave_signed_receipt` holds continuous `L1 Shared -> L2 Exclusive` across ledger export/checkpoint update.
- **Recommended action:** Deprecate or remove `pub fn TrustStore::load_or_init_for_update` (preferring `TrustStore::update_at_path`), and hold a single `L1` lock across identity validation, legacy migration, and export inside `export_local_enclave_signed_receipt`.
- **Phase dependency:** Phase 1.3-B concurrency cleanup.
- **Phase 1.3-B Closure Status:** **`RESOLVED`**
- **Phase 1.3-B Remediation Evidence:** Removed `TrustStore::load_or_init_for_update` and added `LockedTrustStore` + `TrustStore::{open_locked, open_locked_with_limits}` holding `TsLock` continuously; enforced global acyclic lock-tier ordering in [`crates/nsep-core/src/lock.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/lock.rs) (`TrustStore(0) -> Enclave(1) -> Capsule(2) | Metering(2) [mutually non-nestable] -> AntiRollback(3)`); refactored `recover_scoped_metering_with_limits`, `recover_enclave_metering`, `export_signed_receipt_internal`, `export_enclave_signed_receipt*`, and `export_local_enclave_signed_receipt*` onto continuous `TsLock -> L1 -> L2 -> L3` holds; updated CLI paths (`oort-pkg`, `oort-cp`) to hold `TrustStore::open_locked`.
- **Whether it blocks Phase 1 exit:** No (`RESOLVED` in Phase 1.3-B).

---

### RR-003 — Unlocked Public `stage_verified_payloads` & Path-Based Execution After Descriptor Drop
- **Finding ID:** `RR-003`
- **Severity:** `MEDIUM`
- **Affected component:** [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs#L955-L1000) (`stage_verified_payloads`, `stage_verified_payloads_with_hook`); [`crates/nsep-core/src/providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs#L1718-L1755) (`SimulatedWorkloadRuntime::deploy_and_run`)
- **Technical explanation:** (1) `pub fn stage_verified_payloads` does not acquire `L1 enclave.lock`, creates `<enclave_dir>/staging` with non-atomic `fs::create_dir` + `fs::set_permissions(0o700)` (`control_plane.rs:988-995`), and does not verify `mode & 0o077 == 0` on a pre-existing `staging/` parent (individual `stage-*` subdirectories *are* verified via `verify_private_staging_dir`). (2) Inside `SimulatedWorkloadRuntime::deploy_and_run`, `entry_file` is opened with `O_NOFOLLOW` and hashed (`providers.rs:1718-1725`), then `drop(entry_file)` closes the verified FD before `Command::new(&target)` (`1741`) re-resolves the path in the kernel, creating a path-swap race window for any host/same-UID attacker (inherent to non-`fexecve` subprocess execution).
- **Reproduction or evidence:** `crates/nsep-core/src/control_plane.rs:955-999`; `crates/nsep-core/src/providers.rs:1718-1748`.
- **Exploitability assumptions:** Unlocked staging call requires malicious/buggy library caller; post-drop execution swap requires same-UID local process or root modifying `<staging_dir>/<entrypoint>` within the sub-millisecond window between hash check and `execve` (same attacker can also read/modify `SimulatedWorkloadRuntime` memory anyway).
- **Existing mitigation:** `deploy_capsule` holds exclusive `L1 enclave.lock` around staging and `deploy_and_run`; `verify_private_staging_dir` enforces `0o700` on `stage-*`.
- **Recommended action:** Make `stage_verified_payloads` `pub(crate)` or acquire `L1`, enforce `ensure_private_dir_nofollow` + `verify_private_staging_dir` on `<enclave_dir>/staging`, and in Phase 2 replace subprocess execution with OCI/containerd rootfs mounting + read-only immutable image/verity bindings.
- **Phase dependency:** Phase 1.3-B (`stage_verified_payloads`) / Phase 2 (container runtime).
- **Phase 1.3-B Closure Status:** **`PARTIALLY RESOLVED`** (Staging gating **`RESOLVED`**; child `execve` FD boundary **`DEFERRED TO PHASE 2`**)
- **Phase 1.3-B Remediation Evidence:** Restricted `stage_verified_payloads` to `pub(crate)` requiring `&EnclaveLockProof<'_>` (`Exclusive`), enforced `verify_private_staging_dir(&staging_root)` (`0o700`), and added unit tests confirming non-private/symlinked staging roots fail closed. Host child-process `Command::new` execution remains a documented Phase 1 simulated boundary until Phase 2 OCI/container isolation.
- **Whether it blocks Phase 1 exit:** No (`stage_verified_payloads` `RESOLVED`; Phase 2 runtime isolation deferred under `COND-001` / `COND-003`).

---

### RR-004 — `oort-pkg verify --require-approval` Accepts Approvals Bound to Any Enclave When `--target-identity` Is Omitted
- **Finding ID:** `RR-004`
- **Severity:** `MEDIUM`
- **Affected component:** [`crates/oort-pkg/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-pkg/src/main.rs#L254-L265); [`crates/nsep-core/src/capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs#L383-L420) (`verify_capsule`)
- **Technical explanation:** Unlike `oort-cp verify --require-approval`, which rejects invocations lacking `--enclave-dir` or `--target-identity` (`oort-cp/src/main.rs:455-459`), `oort-pkg verify --require-approval` without `--target-identity` calls `verify_capsule(&args.capsule, &store, true)`. Inside `verify_capsule_internal`, `target_identity` is `None`, so *any* cryptographically valid `EnterpriseApproval` v2 for *any* `enclave_id` / `identity_key_id` satisfies `--require-approval` and exits `0`.
- **Reproduction or evidence:** `crates/oort-pkg/src/main.rs:254-265` vs `crates/oort-cp/src/main.rs:439-462`.
- **Exploitability assumptions:** A vendor operator running `oort-pkg verify --require-approval` without `--target-identity` could misinterpret `verified: true, enterprise_approvals: 1` as authorization for a specific customer enclave when the approval was issued for another enclave. Does not affect `oort-cp deploy` or `oort-cp verify`.
- **Existing mitigation:** `oort-cp verify --require-approval`, `oort-cp deploy`, and `oort-cp update` strictly enforce target enclave identity binding.
- **Recommended action:** Require `--target-identity` whenever `--require-approval` is supplied to `oort-pkg verify` (matching `oort-cp verify` fail-closed UX), or document explicitly in `oort-pkg` CLI output/help when identity matching was not performed.
- **Phase dependency:** Phase 1.3-B CLI consistency fix.
- **Phase 1.3-B Closure Status:** **`RESOLVED`**
- **Phase 1.3-B Remediation Evidence:** Updated [`crates/oort-pkg/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-pkg/src/main.rs) so `oort-pkg verify --require-approval` requires `--target-identity` and rejects invocations omitting it, aligned with `oort-cp verify` and covered by [`crates/oort-cp/tests/cli_e2e.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/tests/cli_e2e.rs).
- **Whether it blocks Phase 1 exit:** No (`RESOLVED` in Phase 1.3-B).

---

### RR-005 — Orphaned Staging / Temporary Directories Not Swept After `SIGKILL`
- **Finding ID:** `RR-005`
- **Severity:** `LOW`
- **Affected component:** [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs#L998, #L1170-L1215, #L1325-L1400) (`stage_verified_payloads_with_hook`, `recover_active_deployment`, `recover_imported_capsules`)
- **Technical explanation:** During `deploy_capsule`, `stage-*` directories are cleaned on normal return or error by `tempfile::TempDir::drop`. If an operator process receives `SIGKILL` mid-staging during `SimulatedWorkloadRuntime` execution, `Drop` does not run. Neither `recover_active_deployment` (which cleans `deployments/.tmp-*`) nor `recover_imported_capsules` (which cleans `capsules/.import-tmp-*` and `imports/.tmp-*`) sweeps abandoned `<enclave_dir>/staging/stage-*` directories, nor are orphaned `anti_rollback/.state-tmp-*` files swept automatically.
- **Reproduction or evidence:** `crates/nsep-core/src/control_plane.rs:998, 1340-1400, 1869`; `crates/nsep-core/src/providers.rs:1505-1560`.
- **Exploitability assumptions:** Repeated `SIGKILL` crashes during staging of multi-GiB AI models could accumulate stale plaintext payload copies in `staging/stage-*` consuming disk quota (each subsequent `deploy_capsule` creates a fresh `stage-*` without reading stale sibling dirs).
- **Existing mitigation:** Leftover `stage-*` and `.state-tmp-*` entries are never read as authoritative state or executed by any workflow.
- **Recommended action:** Sweep stale `<enclave_dir>/staging/stage-*` directories under exclusive `L1 enclave.lock` inside `recover_active_deployment` (or `recover_imported_capsules`) and consider cleaning orphaned `.state-tmp-*` under `L3` recovery.
- **Phase dependency:** Phase 1.3-B recovery polish.
- **Phase 1.3-B Closure Status:** **`RESOLVED`**
- **Phase 1.3-B Remediation Evidence:** Added `remove_dir_tree_nofollow` in `fs_safe.rs`, scoped `FileAntiRollbackStore` temp files to `.state-tmp-<sha16>-*` with L3/L1 cleanup (`cleanup_all_orphaned_temps_under_enclave_lock`), and wired `cleanup_orphaned_staging_dirs_locked` + `cleanup_anti_rollback_temps_dir_locked` into `recover_active_deployment` and `recover_imported_capsules`, verified by unit/crash tests.
- **Whether it blocks Phase 1 exit:** No (`RESOLVED` in Phase 1.3-B).

---

### RR-006 — Final-Component-Only `O_NOFOLLOW` in `open_regular_file_path_nofollow` Misses Ancestor Symlinks on Two Read Paths
- **Finding ID:** `RR-006`
- **Severity:** `LOW`
- **Affected component:** [`crates/nsep-core/src/fs_safe.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/fs_safe.rs#L1212-L1254) (`open_regular_file_path_nofollow`); [`crates/nsep-core/src/providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs#L1192-L1193) (`LocalSoftwareKeyProvider::load_from_path`); [`crates/nsep-core/src/capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs#L1438-L1439) (`inspect_path_strict` for standalone files)
- **Technical explanation:** `open_regular_file_path_nofollow` checks `symlink_metadata` and opens with `OFlags::NOFOLLOW`, which rejects a symlink at the final path component only. Unlike `TrustStore::load_from_path_with_limits` (`trust.rs:323`) and all write helpers (`validate_output_target_and_ancestors_nofollow`), `LocalSoftwareKeyProvider::load_from_path` and standalone `.dsse.json` reading inside `inspect_path_strict` (`read_dsse_envelope_bounded`) do not call `check_no_intermediate_user_symlinks` on parent directory components.
- **Reproduction or evidence:** `crates/nsep-core/src/fs_safe.rs:1212-1254`; `crates/nsep-core/src/providers.rs:1192-1193`; `crates/nsep-core/src/capsule.rs:1438-1440`. Passing `<symlink_dir>/key.json` succeeds if `key.json` itself is a `0o600` regular file inside the target dir.
- **Exploitability assumptions:** Attacker controls an intermediate directory symlink in a path manually supplied by an operator to `--key` or `inspect`.
- **Existing mitigation:** `O_NOFOLLOW` + `fstat` regular-file + `mode & 0o077 == 0` still prevents reading FIFOs, devices, direct symlinks, or world-readable key files.
- **Recommended action:** Call `check_no_intermediate_user_symlinks` inside `open_regular_file_path_nofollow` (and `open_private_key_file_nofollow`) so ancestor directory symlink rejection is uniform across all read and write CLI inputs.
- **Phase dependency:** Phase 1.3-B path-safety hardening.
- **Phase 1.3-B Closure Status:** **`RESOLVED`**
- **Phase 1.3-B Remediation Evidence:** Added `check_no_intermediate_user_symlinks` inside `open_regular_file_with_flags_nofollow` in [`crates/nsep-core/src/fs_safe.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/fs_safe.rs) and enforced intermediate-symlink checks in `inspect_path_strict` ([`crates/nsep-core/src/capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs)), uniformly covering key reads, standalone `.dsse.json` inspection, and trust/manifest opens; verified by CLI/unit ancestor-symlink rejection tests.
- **Whether it blocks Phase 1 exit:** No (`RESOLVED` in Phase 1.3-B).

---

### RR-007 — `PendingEnclaveRotationTx` Crash Recovery Does Not Re-Verify `rotation_statement_dsse` Against `TrustStore`
- **Finding ID:** `RR-007`
- **Severity:** `MEDIUM`
- **Affected component:** [`crates/nsep-core/src/providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs#L2269-L2326) (`LocalSoftwareEnclaveIdentityProvider::load_from_enclave_dir_locked`)
- **Technical explanation:** `rotate_identity` (`providers.rs:2448-2467`) verifies `EnclaveIdentityRotationStatement` against `trust_store` before persisting `enclave_identity.pending_rotation.json`. However, `load_from_enclave_dir_locked` takes no `&TrustStore` parameter; if `enclave_identity.pending_rotation.json` exists during load under an exclusive lock, recovery (`2306-2317`) rolls forward `enclave_identity.pub.json` and `enclave_identity.last_rotation.dsse.json` solely by checking schema validity and `key_identity == pending.next_identity`, without re-authenticating `pending.rotation_statement_dsse` against `TrustStore`.
- **Reproduction or evidence:** Inspected `crates/nsep-core/src/providers.rs:2269-2326, 2448-2485`.
- **Exploitability assumptions:** Assumes a privileged local attacker can already forge or alter both `enclave_identity.key.json` (`0o600`) and `enclave_identity.pending_rotation.json` inside `<enclave_dir>/identity/` (`0o700`). Under `TrustStore` authentication alone, an enterprise key tampered into `pending_rotation.json` without updating `key.json` fails at `key_identity == pending.next_identity`; however, defense-in-depth verification of the signed rotation statement during recovery is missing.
- **Existing mitigation:** During normal rotation (`rotate_identity`), signature verification occurs prior to journaling; recovery requires exclusive `L1`, validates `old_identity`/`next_identity` field continuity + `key_identity == pending.next_identity`, and any un-approved next-gen key cannot run capsules without fresh `EnterpriseApproval` v2.
- **Recommended action:** Pass `&TrustStore` (or accept an optional/mandatory store on recovery paths like `recover_active_deployment` / `deploy_capsule` / `identity rotate`) to re-verify `pending.rotation_statement_dsse` before finalizing an interrupted rotation journal.
- **Phase dependency:** Phase 1.3-B / Phase 2 identity recovery hardening.
- **Phase 1.3-B Closure Status:** **`RESOLVED`**
- **Phase 1.3-B Remediation Evidence:** Required `TrustStore` verification across `PendingEnclaveRotationTx` recovery (`load_from_enclave_dir_with_trust_store*`, `recover_identity*`, `rotate_identity_at_trust_store_path`), failing closed without `TrustStore` and verifying `rotation_statement_dsse` + field bindings prior to rolling forward; added CLI `oort-cp identity recover` and optional `--trust-store` support on `identity show`/`usage export`; verified by tampered-pending-rotation and real `SIGKILL` subprocess rotation tests.
- **Whether it blocks Phase 1 exit:** No (`RESOLVED` in Phase 1.3-B).

---

### RR-008 — `import_capsule_locked` Passes `expected_identity = None` to Activation Reconciler After Identity Rotation
- **Finding ID:** `RR-008`
- **Severity:** `LOW`
- **Affected component:** [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs#L377, #L1239, #L1883-L1899, #L1991-L2005) (`import_capsule_locked`, `active_release_floor`, `enforce_active_release_floor_locked`, `reconcile_activation_state_inner`)
- **Technical explanation:** In `audit_010_recovery_tests` (`control_plane.rs:3179-3205`), if a deployment crashes at `AfterAdvanceStoreBeforeSaveActive` under generation `g1` and the enclave rotates `g1 -> g2`, `recover_active_deployment` and `deploy_capsule` pass `Some(&pub2)` (`expected_identity`) and fail closed because `.pending_activation.json` records `g1`. However, `import_capsule_locked` (`line 377`) and `active_release_floor` (`line 1239`) call `reconcile_activation_state_locked` with `expected_identity = None`, causing `reconcile_activation_state_inner` (`1883-1899`) to roll forward `g1`'s `ActiveDeploymentRecord` and delete `.pending_activation.json` silently if an import runs after rotation.
- **Reproduction or evidence:** Inspected `crates/nsep-core/src/control_plane.rs:377, 1239, 1883-1899`. Note that `recover_active_deployment` still rejects the rolled-forward `g1` `ActiveDeploymentRecord` (`validate_active_record_for_enclave_locked`), and `deploy_capsule` still requires a valid `g2` approval before re-deploying, so cross-generation unauthorized execution does **not** succeed — only the pending-tx fail-closed stop condition is bypassed during `import`.
- **Exploitability assumptions:** Operator crashes `deploy`, rotates identity `g1 -> g2`, and runs `oort-cp import` before running `recover_active_deployment`.
- **Existing mitigation:** `deploy_capsule` still rejects capsules lacking `g2` approval; `AntiRollbackState` already committed monotonically; `recover_active_deployment` blocks `g1` active records until re-deployed under `g2`.
- **Recommended action:** Make `import_capsule_to_local_enclave` and CLI `import` pass the current local enclave identity into `enforce_active_release_floor_locked` (or only read floor without deleting/rolling forward mismatched-generation `PendingActivationTx`).
- **Phase dependency:** Phase 1.3-B cross-audit consistency cleanup.
- **Phase 1.3-B Closure Status:** **`RESOLVED`**
- **Phase 1.3-B Remediation Evidence:** Propagated initialized local enclave identity through `import_capsule_locked` and `active_release_floor*` in [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs) (`import_capsule_to_local_enclave*` / `*_at_trust_store_path`), ensuring a mismatched-generation `PendingActivationTx` after rotation fails closed without rolling forward or mutating state; verified by `RR-008` unit/integration tests.
- **Whether it blocks Phase 1 exit:** No (`RESOLVED` in Phase 1.3-B).

---

### RR-009 — Re-Import Approval Merge Behavior, `RENAME_NOREPLACE` Fallback, and Non-Unix Platform Degradation
- **Finding ID:** `RR-009`
- **Severity:** `LOW`
- **Affected component:** [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs#L2206-L2225); [`crates/nsep-core/src/capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs#L1291); [`crates/nsep-core/src/fs_safe.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/fs_safe.rs#L1564-L1602); [`crates/nsep-core/src/lock.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/lock.rs)
- **Technical explanation:** (1) Re-importing an already-imported `capsule_digest` with newly attached approvals inside the external transfer bundle returns early idempotently (`copy_verified_capsule_internal:2225`) without copying the new approvals into `<enclave_dir>/capsules/<sha256>/approvals/`. Operators must run `approve` directly on the imported enclave capsule or remove/re-stage out of band. (2) `approve_capsule` writes files via `write_atomic_replace_nofollow` (`0o600`), silently replacing any prior approval signed by the same `(key_id, identity_key_id)` (intended for note updates, unlike `keygen` no-clobber). (3) `publish_dir_noclobber_nofollow` falls back to non-atomic `symlink_metadata` + `renameat` on kernels returning `ENOSYS`/`EINVAL`/`ENOTSUP` for `RENAME_NOREPLACE`, and non-Unix builds lack `O_NOFOLLOW`, `0o600`/`0o700`, `fsync` on dirs, and `flock` (locking fails closed with `LockError` on non-Unix and `ENOSYS`/`ENOTSUP`).
- **Reproduction or evidence:** Direct source reading of `control_plane.rs:2206-2225`, `capsule.rs:1291`, `fs_safe.rs:1564-1602`, `lock.rs`.
- **Exploitability assumptions:** Workflow ergonomics (offline approval carried only in re-transferred bundle) or non-Linux/ancient-kernel deployment.
- **Existing mitigation:** `L1` exclusive lock prevents OORT concurrency races around `RENAME_NOREPLACE` fallback; `oort-cp approve` accepts `<enclave_dir>/capsules/<sha256>` directly.
- **Recommended action:** Document re-import vs in-enclave approval CLI workflow explicitly; consider merging verified new `approvals/*.dsse.json` on idempotent import in Phase 2; restrict production targets to Linux/POSIX kernels supporting `openat(O_NOFOLLOW)`, `RENAME_NOREPLACE`, and `flock` on local filesystems (never NFS).
- **Phase dependency:** Phase 2 operational ergonomics & OS target baseline.
- **Phase 2-D Closure Status:** **`PARTIALLY RESOLVED`** (Re-import approval merge **`RESOLVED`** in Phase 2-D; Unix/POSIX kernel + `RENAME_NOREPLACE`/local-FS constraint **`DOCUMENTED / ACCEPTED`**)
- **Phase 1.3-B & Phase 2-D Remediation Evidence:** Documented the Unix local-filesystem requirement (`O_NOFOLLOW`, `RENAME_NOREPLACE`, `flock`), and implemented `merge_reimport_approvals_locked` in [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs) (`copy_verified_capsule_internal`), authenticating incoming `nsep-enterprise-approval/v2` files against `TrustStore` + initialized local enclave identity, rejecting conflicting digests/legacy-v1/foreign enclaves before writing, and publishing atomically (`0o600` + `fsync` + post-merge verification); verified in `policy_engine_phase_2d` and `cli_e2e`.
- **Whether it blocks Phase 1 / Phase 2-D exit:** No.

---

### RR-010 — Supply-Chain Dependency Maturity, Offline Cache Completeness, and Interoperability Test Gaps
- **Finding ID:** `RR-010`
- **Severity:** `MEDIUM`
- **Affected component:** [`Cargo.toml`](file:///data/data/com.termux/files/home/Cargo.toml), [`Cargo.lock`](file:///data/data/com.termux/files/home/Cargo.lock), [`crates/nsep-core/src/signing.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/signing.rs), [`crates/nsep-core/tests/dsse_interoperability_audit_012.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/tests/dsse_interoperability_audit_012.rs)
- **Technical explanation:** (1) `Cargo.lock` locks `90` packages (`43` pre-1.0); host platform metadata (`aarch64-linux-android`) resolves `81` packages (`77` external, `33` pre-1.0, `11` build scripts, `5` proc-macros). Specifically, `dsse v0.1.7` is pre-1.0 (`0.1.0` yanked), unaudited, Ed25519-only, lacks `ZeroizeOnDrop` on unused `dsse::Ed25519Signer`, and silently skips malformed signatures when any valid signature matches; `serde_ipld_dagcbor v0.7.0` (`ipld-core -> cid -> multibase -> base256emoji -> match-lookup`) introduces transitive `syn 2.0.119` duplication alongside `syn 3.0.10`. (2) Unfiltered `cargo metadata --locked --offline` fails (`exit=101`, missing `anstyle-wincon v3.0.12` and 8 other Windows/optional crates from local Cargo cache). (3) Neither `cargo-audit` advisory scanning (`RustSec`), `cargo-deny` license/ban policy, SBOM generation, nor multi-host reproducible build verification ran in the offline environment. (4) DSSE spec v1.0.2 ECDSA P-256 signature verification, Sigstore JS consumer interop, and live upstream vector fetches were not executed offline.
- **Reproduction or evidence:** Observed via `cargo metadata --locked --offline` (`exit=101`), filtered `cargo metadata` (`81` packages, `syn [2.0.119, 3.0.10]`), `command -v cargo-audit cargo-deny` (absent), and `dsse-0.1.7` + `dsse_interoperability_audit_012.rs` inspection.
- **Exploitability assumptions:** Known/future CVEs in un-scanned dependencies, cross-platform offline builds missing Windows cache tarballs, or malicious build-script/proc-macro supply-chain compromise.
- **Existing mitigation:** Zero `unsafe` in OORT crates; `Cargo.lock` commits exact versions; `CustodyDsseSigner` bypasses `dsse::Ed25519Signer`; pre-parse DSSE bounds cap envelopes at `8 MiB`; offline `cargo test --locked --offline` validates bundled `go-securesystemslib` Ed25519 vectors.
- **Recommended action:** Run `cargo-audit` and `cargo-deny` in connected CI before Phase 2; cache full multi-target crates (`cargo vendor` for true air-gap builds); evaluate replacing `serde_ipld_dagcbor` with direct `cbor4ii` (eliminating `ipld-core`/`cid`/`multibase`/`syn 2.x` bloat) or monitoring `dsse` toward 1.0 / third-party crypto audit before Phase 4 pilot.
- **Phase dependency:** Pre-Phase 2 CI pipeline, Phase 2-D vendoring, & Phase 3/4 interop hardening.
- **Phase 2-D Closure Status:** **`PARTIALLY RESOLVED`** (Connected CI `cargo-audit`/`cargo-deny`, empirical `cbor4ii` vs `serde_ipld_dagcbor` retention decision, and [`scripts/prepare-offline-vendor.sh`](file:///data/data/com.termux/files/home/scripts/prepare-offline-vendor.sh) multi-target offline vendoring tooling **`RESOLVED`**; ECDSA P-256 / Sigstore JS interop **`DEFERRED TO PHASE 3`**)
- **Phase 1.3-B & Phase 2-D Remediation Evidence:** Added [`deny.toml`](file:///data/data/com.termux/files/home/deny.toml), SHA-pinned [`.github/workflows/security-ci.yml`](file:///data/data/com.termux/files/home/.github/workflows/security-ci.yml), updated `serde_json` (`1.0.154 -> 1.0.157`) and `serde`/`serde_core`/`serde_derive` (`1.0.229 -> 1.0.230`), and pinned `nsep-core` `"0.1.0"`. Connected GitHub Actions [Run `48267407659`](https://github.com/AdityaDevXYZ/Oort/actions/runs/48267407659) passed `cargo-audit v0.23.0` and `cargo-deny 0.22.2`. In Phase 2-D (`ADR 0007`), empirical inspection confirmed `cbor4ii::serde 1.2.5` omits canonical key sorting/duplicate-key/minimal-length rejection relative to `serde_ipld_dagcbor 0.7.0`, so `serde_ipld_dagcbor` is retained; [`scripts/prepare-offline-vendor.sh`](file:///data/data/com.termux/files/home/scripts/prepare-offline-vendor.sh) generates lockfile-verified offline `vendor/` bundles with SHA-256 checksums and platform metadata verification.
- **Whether it blocks Phase 1 / Phase 2-D exit:** No.

---

### RR-011 — Simulated Trust Boundaries, Plaintext Keys/Payloads, and Host-Privileged Threat Model (Explicit Design Limitation)
- **Finding ID:** `RR-011`
- **Severity:** `HIGH` *(Production Impact)* / **Phase 1 Design Limitation**
- **Affected component:** [`crates/nsep-core/src/providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs) (`SimulatedAttestationProvider`, `LocalSoftwareKeyProvider`, `LocalSoftwareEnclaveIdentityProvider`, `FileAntiRollbackStore`, `SimulatedWorkloadRuntime`); [`crates/nsep-core/src/capsule.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/capsule.rs)
- **Technical explanation:** Phase 1 implements all security roots in host user-space files: (1) `SimulatedAttestationProvider` signs static claims in host memory with zero hardware PCR/TEE quote verification; (2) `LocalSoftwareKeyProvider` & `LocalSoftwareEnclaveIdentityProvider` store private Ed25519 seeds on disk (`0o600`), cloneable by host admin/snapshots, and `serde_json` transient buffers retain plaintext copies outside `Zeroizing`; (3) `FileAntiRollbackStore` persists JSON counters on disk, trivially revertible via VM/filesystem snapshots (`TA-1`); (4) `SimulatedWorkloadRuntime` runs workloads as host child processes (`env_clear`) with no namespaces, seccomp, cgroups, or network/memory isolation; (5) Capsule payloads (`payload/sha256/<hex>`) and staged artifacts are unencrypted plaintext on disk (AEAD layer encryption deferred per `ADR/0002` Decision 4).
- **Reproduction or evidence:** Directly observed across `providers.rs`, `capsule.rs`, `THREAT_MODEL.md`, `ADR/0002`.
- **Exploitability assumptions:** Trivial for privileged host admin (`TA-1`), same-UID malware, offline disk snapshot attacker, or malicious workload (`TA-4`) escaping empty-env host subprocess.
- **Existing mitigation:** All simulated artifacts carry `SIMULATED - NOT FOR PRODUCTION`; `ExecutionRequirements` (`nsep-exec-req/v2`) and `validate_enclave_identity_and_challenge_locked` fail closed when real hardware attestation, network isolation, memory limits, or `ProhibitSimulated` policies are requested (`AUDIT-006`, `AUDIT-010`).
- **Recommended action:** Implement rootless OCI + seccomp/network-namespace isolation and AEAD payload sealing in Phase 2, and TPM 2.0 / Intel TDX / AMD SEV-SNP / NVIDIA CC attestation + HSM/TPM key custody + hardware monotonic counters in Phase 3 before any real workloads or customer/sensitive IP enter enclaves.
- **Phase dependency:** Phase 2 (OCI + AEAD) & Phase 3 (Hardware Roots).
- **Phase 1.3-B Closure Status:** **`DEFERRED TO PHASE 2`** (OCI runtime + AEAD payload encryption) & **`DEFERRED TO PHASE 3`** (TPM/TEE/HSM hardware roots)
- **Phase 1.3-B Remediation Evidence:** Explicit Phase 1 prototype boundary codified across `THREAT_MODEL.md`, `ADR/0002`, `SECURITY_INVARIANTS.md`, and `PHASE_1_EXIT_CRITERIA.md` (`COND-001`, `COND-003`). Fail-closed rejection of `ProhibitSimulated` / hardware-backed `ExecutionRequirements` remains verified.
- **Whether it blocks Phase 1 exit:** No (explicitly outside Phase 1 local prototype boundary; blocks any production deployment).

---

### RR-012 — Documentation Drift Between Phase 0 Specification Docs, `README.md`, and Implemented `v0.1` Code / `ADR/0002`
- **Finding ID:** `RR-012`
- **Severity:** `MEDIUM`
- **Affected component:** [`README.md`](file:///data/data/com.termux/files/home/README.md#L5-L8), [`docs/ARCHITECTURE.md`](file:///data/data/com.termux/files/home/docs/ARCHITECTURE.md#L5, #L94, #L138-L166, #L204), [`docs/MVP_SCOPE.md`](file:///data/data/com.termux/files/home/docs/MVP_SCOPE.md#L21-L29, #L53), [`docs/PRODUCT_BRIEF.md`](file:///data/data/com.termux/files/home/docs/PRODUCT_BRIEF.md), [`docs/ROADMAP.md`](file:///data/data/com.termux/files/home/docs/ROADMAP.md#L5, #L32)
- **Technical explanation:** Several Phase 0 specifications contradict the actual implemented Phase 1 codebase and `ADR/0002`: (1) `README.md` (`lines 5-8`) and `ARCHITECTURE.md` (`line 204`) still state "No application code implemented yet" / "Proposed (MVP Phase 1) — Not yet implemented" and omit `ADR/0002`. (2) `ARCHITECTURE.md`, `MVP_SCOPE.md`, `PRODUCT_BRIEF.md`, and `ROADMAP.md` describe Phase 1 MVP as performing AEAD payload encryption (`AES-256-GCM` / `ChaCha20-Poly1305`), wrapped DEKs (`keys/`), `blobs/sha256/`, SPDX/CycloneDX SBOMs, in-toto provenance predicates, full offline TUF (`root`, `timestamp`, `snapshot`, `targets`), and `oort-cp receipt export`. In actual Phase 1 code (`ADR/0002` Decision 4, `oort-cp/src/main.rs`), capsules are unencrypted `payload/sha256/<hex>` directories, no AEAD crate/SBOM/in-toto/TUF bundle parser exists, rollback uses `release_sequence` floors + active digests, and CLI exports receipts via `oort-cp usage export`.
- **Reproduction or evidence:** Directly observed by diffing `README.md`, `docs/*.md`, `docs/ADR/0002-phase1-protocol-decisions.md`, `Cargo.toml`, and `crates/oort-cp/src/main.rs`.
- **Exploitability assumptions:** External assessors, auditors, or Phase 2 engineers reading `README.md`/`ARCHITECTURE.md` instead of `ADR/0002` could mistakenly believe Phase 1 encrypts model weights at rest or parses SBOMs/TUF manifests.
- **Existing mitigation:** `docs/ADR/0002-phase1-protocol-decisions.md` Decision 4 explicitly narrowed Phase 1 capsules to integrity + authentication only, and `oort-pkg`/`oort-cp` `--help` documents real CLI commands.
- **Recommended action:** Synchronize `README.md`, `docs/ARCHITECTURE.md`, `docs/MVP_SCOPE.md`, `docs/PRODUCT_BRIEF.md`, and `docs/ROADMAP.md` (status matrix + ADR index + Phase 1 vs Phase 2 feature separation) before concluding Phase 1 / onboarding Phase 2 contributors.
- **Phase dependency:** Phase 1.3-B documentation synchronization.
- **Phase 1.3-B Closure Status:** **`RESOLVED`**
- **Phase 1.3-B Remediation Evidence:** Synchronized [`README.md`](file:///data/data/com.termux/files/home/README.md), [`docs/ARCHITECTURE.md`](file:///data/data/com.termux/files/home/docs/ARCHITECTURE.md), [`docs/MVP_SCOPE.md`](file:///data/data/com.termux/files/home/docs/MVP_SCOPE.md), [`docs/PRODUCT_BRIEF.md`](file:///data/data/com.termux/files/home/docs/PRODUCT_BRIEF.md), [`docs/ROADMAP.md`](file:///data/data/com.termux/files/home/docs/ROADMAP.md), [`docs/THREAT_MODEL.md`](file:///data/data/com.termux/files/home/docs/THREAT_MODEL.md), [`docs/ADR/0001-foundational-decisions.md`](file:///data/data/com.termux/files/home/docs/ADR/0001-foundational-decisions.md), [`docs/ADR/0002-phase1-protocol-decisions.md`](file:///data/data/com.termux/files/home/docs/ADR/0002-phase1-protocol-decisions.md), and [`docs/SECURITY_ASSURANCE/`](file:///data/data/com.termux/files/home/docs/SECURITY_ASSURANCE/AUDIT_CLOSURE_MATRIX.md) (`COND-004`).
- **Whether it blocks Phase 1 exit:** No (`RESOLVED` in Phase 1.3-B).

---

### RR-013 — Untested Edge Behaviors Across Crash, Scale, Non-Unix Fallbacks, and Rotation Interleavings
- **Finding ID:** `RR-013`
- **Severity:** `LOW`
- **Affected component:** Workspace integration & unit test suite (`114` tests)
- **Technical explanation:** Key behaviors remain unexercised by automated tests: (1) Multi-GiB (`>4 GiB`) payload streaming and disk-full (`ENOSPC`) / mid-write IO failures during real multi-megabyte `pack`/`verify`/`import` (largest tested blob is `~5 MiB` in `bounded_streaming_audit_007.rs:647`, while `limits.rs` permits `64 GiB` file / `256 GiB` capsule); (2) Real OS `SIGKILL` subprocess crashes mid-`record_event`, `export_signed_receipt`, `pack_capsule`, or `rotate_identity` (current WAL crash tests use deterministic in-process `FaultPoint` enums, while `lock.rs` tests `SIGKILL` on lock holders); (3) Concurrent `rotate_identity` interleaved across subprocesses with active `deploy`, `import`, and `export_signed_receipt`; (4) Compilation/execution of `#[cfg(not(unix))]` fallback paths; (5) Crash in `deploy_capsule_locked` between `ledger.record_event` (`control_plane.rs:741`) and `commit_activation_internal_locked` (`751`) followed by retry (verifying billed usage vs un-committed activation behavior).
- **Reproduction or evidence:** Complete inspection of all 14 integration test files in `crates/nsep-core/tests/`, inline unit tests, and `crates/oort-cp/tests/cli_e2e.rs`.
- **Exploitability assumptions:** Regression risk under stress conditions, platform ports, or rare concurrent operational sequences.
- **Existing mitigation:** Strong unit/integration coverage across happy and adversarial paths (`114` passing tests).
- **Recommended action:** Add subprocess `SIGKILL` crash tests around `rotate_identity` + `deploy` + `import`, post-metering pre-activation crash tests, and CI cross-check for non-Unix compilation targets during Phase 1.3-B / Phase 2.
- **Phase dependency:** Phase 1.3-B / Phase 2 verification expansion.
- **Phase 1.3-B Closure Status:** **`PARTIALLY RESOLVED`** (`SIGKILL` `rotate`/`record`, pre-activation crash, concurrent `rotate`+`deploy` resolved; multi-GiB `ENOSPC` / non-Unix CI target testing **`DEFERRED TO PHASE 2`**)
- **Phase 1.3-B Remediation Evidence:** Added real OS `SIGKILL` subprocess tests (`sigkill_mid_rotate_identity_recovers_cleanly_under_ts_lock`, `sigkill_mid_record_event_recovers_cleanly`), post-metering pre-activation crash test, concurrent `rotate` + `deploy` interleavings, 350-event (`>64 KiB`) streaming ledger verification, and parallel per-scope write concurrency tests (`COND-006`). Multi-GiB `ENOSPC` stress testing and non-Unix target checks are deferred to Phase 2 CI.
- **Whether it blocks Phase 1 exit:** No (`COND-006` Phase 1.3-B crash/concurrency tests complete).

---

### RR-014 — Cryptographic & Metering Design Notes (No Timestamps, No Revocation/Threshold, Pre-Activation Metering)
- **Finding ID:** `RR-014`
- **Severity:** `INFORMATIONAL`
- **Affected component:** [`crates/nsep-core/src/signing.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/signing.rs), [`crates/nsep-core/src/metering.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/metering.rs), [`crates/nsep-core/src/trust.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/trust.rs), [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs)
- **Technical explanation:** (1) `UsageEvent` and `UsageReceipt` intentionally omit wall-clock timestamps (`ADR/0002` line 232), providing monotonic sequencing rather than offline time-window entitlement enforcement. (2) `TrustStore` uses binary `active: bool` state and single-signer verification (`threshold = 1`); multi-party quorum thresholds (`k-of-n`) and offline signed TUF revocation lists / CRLs are deferred. (3) Inside `deploy_capsule_locked` (`control_plane.rs:726-760`), metering records after workload execution (`exit_code == 0`) and immediately *before* `commit_activation_internal_locked`: if power is lost between `749` and `751`, usage for the executed run is preserved while activation (`min_release_sequence`) stays uncommitted until retry (re-running bills again cleanly for the second execution). (4) Upstream `dsse 0.1.7` `verify()` ignores malformed entries in `signatures[]` if a valid signature for another entry passes (`AUDIT-012` boundary note).
- **Reproduction or evidence:** Observed in `control_plane.rs:726-760`, `signing.rs`, `trust.rs`, `dsse-0.1.7/src/verify.rs`.
- **Exploitability assumptions:** Expected design trade-offs in Phase 1 single-signer offline protocol.
- **Existing mitigation:** Documented in `ADR/0001`, `ADR/0002`, and `THREAT_MODEL.md`.
- **Recommended action:** Retain clear documentation; plan trusted epoch/time sources, TUF threshold key rotation/revocation, and idempotency semantics per deployment architecture in Phase 2/3.
- **Phase dependency:** Phase 2 / Phase 3 architecture evolution.
- **Phase 1.3-B Closure Status:** **`DOCUMENTED / ACCEPTED FOR PROTOTYPE`** (Revocation/threshold/trusted time **`DEFERRED TO PHASE 2`** / **`DEFERRED TO PHASE 3`**)
- **Phase 1.3-B Remediation Evidence:** Documented pre-activation metering idempotency properties (and verified via `Workstream D` crash tests), missing timestamps/CRLs/k-of-n thresholds, and upstream `dsse 0.1.7` verification behavior in `ADR/0002`, `SECURITY_INVARIANTS.md`, and `AUDIT_CLOSURE_MATRIX.md`.
- **Whether it blocks Phase 1 exit:** No.
