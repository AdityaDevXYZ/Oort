# OORT Phase 2-A: Phased Implementation Milestones

**Strict Boundary:** Phase 2-A implements **only** the direct rootless OCI runtime adapter and its NSEP execution/recovery integration (`ADR 0003`). **AEAD payload encryption (`Phase 2-B`)**, **SBOM/in-toto verification (`Phase 2-C`)**, and **Policy-as-Code (`Phase 2-D`)** remain cleanly separated subsequent workstreams.

---

## Milestone Sequence

```mermaid
flowchart LR
    M1["P2A-M1\nRuntime & Host Probe Types"] --> M2["P2A-M2\nOCI Bundle & Rootfs Builder"]
    M2 --> M3["P2A-M3\nOciEngineDriver (crun/runc) + PreStart Gate"]
    M3 --> M4["P2A-M4\nPendingExecutionTx & Orphan Reaper"]
    M4 --> M5["P2A-M5\nLinux Kernel Enforcement Qual Suite"]
    M5 --> M6["P2A-M6\nCLI Wiring + Async/Lock-Window Polish"]
    M6 --> M7["P2A-M7\nPhase 2-A Closure & Linux CI Gate"]
```

---

### `P2A-M1` — Runtime Discovery, Binary Verification & Host Capability Probe *(IMPLEMENTED)*
- **Status:** **IMPLEMENTED** (`HostCapabilityProbe`, `HostCapabilityReport`, `RuntimeBinaryVerifier`, `OciExecutionProfile` / `nsep-exec-req/v3`, `oort-cp runtime check`). Execution qualification remains pending until `P2A-M2`..`P2A-M5`.
- **Objective:** Implement `HostCapabilityProbe`, `HostCapabilityReport` (`Unsupported` / `Unavailable` / `ConfiguredUnverified` / `Verified`), and pin-first `RuntimeBinaryVerifier` (no `$PATH` resolution, `O_NOFOLLOW`, safe perms, version parsing, enterprise-pinned SHA-256 gate before execution), plus `OciExecutionProfile` / `nsep-exec-req/v3` additive schema types (retaining byte-for-byte `nsep-exec-req/v2` compatibility and blocking `SimulatedWorkloadRuntime` from accepting `v3` `oci_profile` manifests).
- **Implemented Files:** [`crates/nsep-core/src/manifest.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/manifest.rs), [`crates/nsep-core/src/providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs), [`crates/nsep-core/src/oci_runtime/mod.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/oci_runtime/mod.rs), [`crates/nsep-core/src/oci_runtime/probe.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/oci_runtime/probe.rs), [`crates/nsep-core/src/lib.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/lib.rs), [`crates/oort-cp/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/src/main.rs).
- **Verified Tests:** `manifest::tests` (incl. byte-identical pre-edit v2 canonical CBOR fixture & strict v2/v3 wire deserialization), `oci_runtime::probe::tests`, [`crates/nsep-core/tests/oci_runtime_probe_p2a_m1.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/tests/oci_runtime_probe_p2a_m1.rs), and `cli_runtime_check_reports_honestly_and_fails_closed_on_invalid_inputs` in [`crates/oort-cp/tests/cli_e2e.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/tests/cli_e2e.rs).
- **Failure Conditions:** Any silent downgrade (`Unavailable` treated as ready) or use of unsafe Rust (`#![forbid(unsafe_code)]` must hold).
- **Rollback Strategy:** Module sits isolated behind a `runtime` capability provider; revert commits without altering Phase 1 capsule/metering storage formats.

### `P2A-M2` — OCI Bundle Builder, Read-Only Rootfs Assembler & Symlink Guard
- **Objective:** Implement `RootfsAssembler` (building `rootfs/` inside `0o700` `PrivateTempDir` strictly from verified capsule store blobs via `O_NOFOLLOW`) and `OciBundleBuilder` emitting canonical OCI Runtime `config.json` (`root.readonly = true`, empty capability sets, `noNewPrivileges = true`, default-deny `net` namespace, explicit `seccomp` allowlist, cgroup v2 `linux.resources` with `memory.swap.max = 0` & `pids.max`). Dependency check: add pure-Rust `oci-spec` (`runtime` feature only) after verifying `cargo-audit`/`cargo-deny` cleanly, or use validated local typed structs if keeping dependency count minimal.
- **Files / Modules Expected to Change:** `crates/nsep-core/src/oci_runtime/bundle.rs` (new), `crates/nsep-core/src/control_plane.rs` (helper staging rootfs from verified capsule), optionally `Cargo.toml`/`Cargo.lock` if `oci-spec` added (guarded by `COND-005`).
- **Prerequisites:** `P2A-M1`.
- **Acceptance Criteria:** Deterministic, zero-secret `config.json` with verified NSEP annotations (`capsule_digest`, `scope_id`, `execution_id`, `enclave_generation`), zero unsafe host bind mounts, and automatic bundle cleanup via `RemoveDirTreeNofollow`.
- **Security Tests:** `T-OCI-04` (symlink/path-traversal injection rejected), invalid `min_memory_mb`/`max_memory_mb` overflow rejected, unit tests verifying generated `config.json` invariants (zero caps, `noNewPrivileges`, `readonly`, private `net`).
- **Failure Conditions:** Capsule payload escaping staging dir, host path leaking into `mounts`, or dependency triggering `cargo-audit`/`cargo-deny` violation.
- **Rollback Strategy:** Remove `bundle.rs` (keeping `stage_verified_payloads` untouched for `SimulatedWorkloadRuntime`).

### `P2A-M3` — `OciEngineDriver` (`crun`/`runc`), Split `Create`/`PreStartVerifier`/`Start` & Bounded I/O
- **Objective:** Implement `OciEngineDriver` wrapping OCI Runtime CLI (`create`, `state`, `start`, `kill`, `delete`) inside enclave-private `--root` state dirs, enforcing bounded `stdout`/`stderr` capture (`Take`), timeout termination (`SIGTERM` -> grace -> `SIGKILL` -> `delete --force`), and `PreStartVerifier` inspecting the paused `Created` container (`/proc/<pid>/ns/*`, `/proc/<pid>/mountinfo` `ro`, `/sys/fs/cgroup` limits, annotation match) before calling `start`.
- **Files / Modules Expected to Change:** `crates/nsep-core/src/oci_runtime/driver.rs` (new), `crates/nsep-core/src/oci_runtime/mod.rs` (`OciRuntimeAdapter` implementing `WorkloadRuntime`).
- **Prerequisites:** `P2A-M1`, `P2A-M2`.
- **Acceptance Criteria:** `WorkloadRuntime::deploy_and_run` drives full `create -> prestart_verify -> start -> monitor -> delete` cleanly; tampered `Created` state aborts before `start`; bounded log pipes stop multi-MiB floods cleanly.
- **Security Tests:** Tier 2 mocked OCI driver tests verifying pre-start abort, annotation mismatch abort, timeout kill+delete, and `T-OCI-11` bounded pipe streaming (`20 MiB` output -> `<= max` RAM).
- **Failure Conditions:** Calling `start` if `PreStartVerifier` failed; leaving orphaned container when `start` or monitor errors.
- **Rollback Strategy:** Revert driver module; `SimulatedWorkloadRuntime` remains untouched.

### `P2A-M4` — Pre-Execution Transaction Journal (`PendingExecutionTx`) & Orphan Reaper
- **Objective:** Add crash-consistent `<scope_id>.exec_tx.json` journal persisted under exclusive `L1` prior to `oci create`, integrate container state check + orphan termination (`oci kill KILL` + `oci delete --force` + bundle cleanup) into `recover_active_deployment` and pre-deploy barriers, and verify compatibility with `RR-008` identity-generation recovery (`PendingEnclaveRotationTx` -> `PendingExecutionTx` -> `PendingActivationTx`).
- **Files / Modules Expected to Change:** `crates/nsep-core/src/control_plane.rs`, `crates/nsep-core/src/oci_runtime/mod.rs`, `crates/nsep-core/src/lock.rs` (if new execution journal recovery invariants tested).
- **Prerequisites:** `P2A-M3`.
- **Acceptance Criteria:** Duplicate deployment fails/reaps cleanly while an interrupted container exists; `SIGKILL` recovery kills live orphans, deletes runtime state, and leaves floor/ledger consistent (`At-Least-Once` documented contract).
- **Security Tests:** `T-OCI-13` (real `SIGKILL` of parent during `Running` mock/real workload), `T-OCI-14` (`SIGKILL` of runtime during `Creating`), `T-OCI-16` (post-metering crash + identity rotation mismatch failing closed cleanly).
- **Failure Conditions:** Ghost container left running after `recover_active_deployment` returns `Ok`; double-billing or floor advance on aborted container.
- **Rollback Strategy:** Existing `.pending_activation.json` schema untouched; additive `.exec_tx.json` cleanly removed/reverted.

### `P2A-M5` — Real Linux Qualification Suite (`T-OCI-01` through `T-OCI-16`)
- **Objective:** Establish a real Linux qualification test suite (`tests/oci_runtime_linux_qual.rs`, Linux-gated + env-opted so non-Linux/Termux local dev builds don't spoof success) compiling small harmless static synthetic probe binaries and proving **real kernel enforcement** for `EROFS`, host Canary denial, `ENETUNREACH` netns, `memory.max` OOM (`137`), `cpu.max` throttle, `pids.max` fork block, `NoNewPrivs: 1` / `CapEff: 0` / `Seccomp: 2` (`ptrace` `EPERM`), zero leaked FDs, and real `SIGKILL` + `crun` cleanup.
- **Files / Modules Expected to Change:** `crates/nsep-core/tests/oci_runtime_linux_qual.rs` (new) + test fixture probe crate/script builders inside test workspace.
- **Prerequisites:** `P2A-M4` + accessible Linux VM/runner with `crun`, userns, cgroups v2, `Delegate=yes`.
- **Acceptance Criteria:** All 16 behavioral tests pass genuinely on Linux with `crun` (and baseline verified on `runc` compatibility pass).
- **Security Tests:** Direct execution of Tier 3 matrix (`T-OCI-01`..`T-OCI-16`).
- **Failure Conditions:** Any test merely parsing JSON instead of triggering/observing kernel failure behavior.
- **Rollback Strategy:** Test-only milestone.

### `P2A-M6` — CLI Runtime Integration & Control-Plane Operational Commands
- **Objective:** Wire `OciRuntimeAdapter` into `oort-cp deploy` and `oort-cp update` (selectable via `--runtime oci` / default enclave runtime config while retaining `--runtime simulated` explicitly gated by `SimulationPolicy`), add `oort-cp runtime cleanup` (complementing `oort-cp runtime check` from `P2A-M1` by running `recover` + orphan reaper), and evaluate/implement narrowed `L1` lock release during long `Running` monitor windows only if `PendingExecutionTx` contention tests pass cleanly.
- **Files / Modules Expected to Change:** `crates/oort-cp/src/main.rs`, `crates/oort-cp/tests/cli_e2e.rs`, `crates/nsep-core/src/control_plane.rs`.
- **Prerequisites:** `P2A-M5`.
- **Acceptance Criteria:** `oort-cp deploy` refuses `SimulationPolicy::ProhibitSimulated` unless runtime passes full verified OCI qualification; `cli_e2e.rs` passes both mocked & Linux OCI end-to-end runs.
- **Security Tests:** CLI `--runtime simulated` rejected on `ProhibitSimulated` capsules (`exit != 0`); `--runtime oci` rejected fail-closed on unqualified Termux/host.
- **Failure Conditions:** CLI silently falling back from failed OCI initialization to `SimulatedWorkloadRuntime` (forbidden!).
- **Rollback Strategy:** Revert CLI flags to Phase 1 default (`SimulatedWorkloadRuntime`) cleanly while retaining core tests.

### `P2A-M7` — Phase 2-A Verification, Documentation Update & Gate Review
- **Objective:** Update `ARCHITECTURE.md`, `THREAT_MODEL.md`, `ROADMAP.md`, `SECURITY_INVARIANTS.md`, and run complete local + connected Linux CI gates (`cargo fmt`, `clippy -D warnings`, `cargo test --locked`, `cargo-audit`, `cargo-deny`, Linux runtime qualification transcript).
- **Files / Modules Expected to Change:** `docs/`, `.github/workflows/` (if adding qualified Linux runner job).
- **Prerequisites:** `P2A-M1`..`P2A-M6`.
- **Acceptance Criteria:** Zero regressions in Phase 1 `AUDIT-001`..`AUDIT-012` suite (`124+` tests) + all Phase 2-A behavioral OCI tests green; clear separation preserved before beginning **Phase 2-B (AEAD sealing)**.
- **Failure Conditions:** Any unverified security guarantee claimed without kernel test evidence.
- **Rollback Strategy:** Documentation/tag gate only.

---

## Explicitly Separated Subsequent Phase 2 Workstreams (Not Part of Phase 2-A)

| Follow-On Workstream | Scope Deferred Here | Dependency on Phase 2-A |
| :--- | :--- | :--- |
| **Phase 2-B: AEAD Sealing & DEK Custody** | `AES-256-GCM` / `ChaCha20-Poly1305` streaming layer encryption (`blobs/sha256/`, `keys/` DEK envelopes) | Must unwrap/decrypt directly into enclave-private `0o700` staging/rootfs created cleanly by `P2A-M2` |
| **Phase 2-C: SBOM & in-toto Provenance** | SPDX / CycloneDX parsing & in-toto SLSA signature verification at `oort-pkg` / `oort-cp import` | Authenticates inputs prior to `RootfsAssembler` |
| **Phase 2-D: Policy-as-Code Compliance Engine** | OPA/Cedar evaluation emitting signed Assurance Evidence Bundles | Evaluates `HostCapabilityReport`, `SBOM`, and `ExecutionRequirements` before `P2A-M3` launch |
