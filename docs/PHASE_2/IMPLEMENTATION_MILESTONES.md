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

### `P2A-M2` — OCI Bundle Builder, Read-Only Rootfs Assembler & Symlink Guard *(IMPLEMENTED — TIER 1/2 VERIFIED)*
- **Status:** **IMPLEMENTED** (`RootfsAssembler`, `OciBundleBuilder`, `OciConfig::validate_strict`, `ApprovedReadOnlyMount`, `AssembledBundle::verify_before_create`, `cleanup_bundle_dir_path`). Kept zero new dependencies by using strict validated structs (`OciConfig`) over `serde` + `serde_json`.
- **Implemented Files:** [`crates/nsep-core/src/oci_runtime/bundle.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/oci_runtime/bundle.rs), [`crates/nsep-core/src/oci_runtime/mod.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/oci_runtime/mod.rs).
- **Verified Tests:** `oci_runtime::bundle::tests` and `t_oci_public_contract_v3_fail_closed_host_adapter_and_strict_spec_guards` in [`oci_linux_qualification_p2a_m5.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/tests/oci_linux_qualification_p2a_m5.rs).

### `P2A-M3` — `OciEngineDriver` (`crun`/`runc`), Split `Create`/`PreStartVerifier`/`Start` & Bounded I/O *(IMPLEMENTED — TIER 1/2 VERIFIED)*
- **Status:** **IMPLEMENTED** (`OciEngineDriver`, `PreStartVerifier`, `OciCgroupManager`, `ChildSubreaperGuard`, `pidfd_open`/`pidfd_send_signal`, bounded `16 KiB` pipe drainer `spawn_pipe_drainer`, timeout `SIGTERM -> grace -> SIGKILL`, `oci_query_state`/`oci_kill`/`oci_delete_force`). Note: `rustix` `"process"` feature enabled cleanly without changing `Cargo.lock`.
- **Implemented Files:** [`crates/nsep-core/src/oci_runtime/driver.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/oci_runtime/driver.rs), [`crates/nsep-core/Cargo.toml`](file:///data/data/com.termux/files/home/crates/nsep-core/Cargo.toml).
- **Verified Tests:** `oci_runtime::driver::tests` and `control_plane::oci_adapter_tests` (real subprocess `ChildSubreaperGuard` + `waitpid`, `PreStartVerifier` gate fail abort, exit 7, and timeout kill).

### `P2A-M4` — Pre-Execution Transaction Journal (`PendingExecutionTx`) & Orphan Reaper *(IMPLEMENTED — TIER 1/2 VERIFIED)*
- **Status:** **IMPLEMENTED** (`PendingExecutionTx` `nsep-pending-execution/v1`, `ExecutionTxPhase` [`Prepared`, `Creating`, `Created`, `PrestartVerified`, `Running`, `Exited`, `Metered`, `Activated`, `Cleaned`, `Aborted`, `CompletionUnknown`], `reconcile_execution_tx_locked` orphan reaper, `OrphanRecoveryDisposition`, `AmbiguousExecutionPolicy`, `At-Least-Once` accounting via `"runs"` unit kind).
- **Implemented Files:** [`crates/nsep-core/src/oci_runtime/journal.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/oci_runtime/journal.rs), [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs).
- **Verified Tests:** `oci_runtime::journal::tests` and `control_plane::oci_adapter_tests` (`SIGKILL` orphan reap + `CompletionUnknown` barrier + `g1 -> g2` identity rotation mismatch + `AfterOciExitBeforeMetering` & `BeforePendingTxWrite` fault recovery).

### `P2A-M5` — Real Linux Qualification Suite (`T-OCI-01` through `T-OCI-16`) *(HARNESS IMPLEMENTED — REAL LINUX EXECUTION BLOCKED)*
- **Status:** **HARNESS IMPLEMENTED / LINUX EXECUTION BLOCKED.** Complete Tier 3 behavioral qualification suite (`real_linux_oci_behavioral_qualification_t_oci_01_to_16`) with compiled static Linux C probe covering `EROFS`, `/tmp` `tmpfs` `ENOSPC`, host isolation, `NoNewPrivs: 1`/`CapEff: 0`/`Seccomp: 2`, `netns` `ENETUNREACH`, `memory.max` OOM (`137`), `cpu.max` throttle, `pids.max` `EAGAIN`, `ptrace`/`bpf`/`keyctl` seccomp blocks, `20 MiB` bounded pipe drainer, timeout, orphan reap + rotation, and `runc` compatibility is implemented in [`crates/nsep-core/tests/oci_linux_qualification_p2a_m5.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/tests/oci_linux_qualification_p2a_m5.rs).
- **Observed Qualification Blockers:**
  - Local dev host (Android/Termux `aarch64-linux-android`): `Unsupported` by Linux namespaces/cgroups v2/systemd (`HostCapabilityProbe`).
  - Connected GitHub-hosted `ubuntu-latest` (`ubuntu-24.04`, kernel `7.0.0-1020-azure`, [Run `49114428094`](https://github.com/AdityaDevXYZ/Oort/actions/runs/49114428094)): pinned `crun 1.21.0` SHA-256 verified cleanly, **but** `cgroups_v2` reported `Unavailable` (`process_cgroup=/system.slice/hosted-compute-agent.service`, child cgroup creation failed `Permission denied (os error 13)`, `DBUS_SESSION_BUS_ADDRESS=unset`) and `kernel.apparmor_restrict_unprivileged_userns = 1` was enabled. Rootful/`sudo` spoofing is strictly prohibited.
- **Unblocking Requirement:** Execute `cargo test -p nsep-core --test oci_linux_qualification_p2a_m5 -- --ignored --nocapture` with `OORT_OCI_QUAL_CRUN_BIN` and `OORT_OCI_QUAL_CRUN_SHA256` on a real unprivileged Linux VM / self-hosted runner with `Delegate=yes` user slice + permitted unprivileged user namespaces.

### `P2A-M6` — CLI Runtime Integration & Control-Plane Operational Commands *(IMPLEMENTED — TIER 1/2 VERIFIED)*
- **Status:** **IMPLEMENTED** (`OciRuntimeAdapter`, `WorkloadRuntime::as_oci_adapter`, `oort-cp deploy` / `update` `--runtime`, `--runtime-bin`, `--runtime-sha256`, `--runtime-kind`, `--oci-state-dir`, `--cgroup-manager`, `--arg` with zero simulation fallback, plus `oort-cp runtime cleanup [--reconcile]` and `recover_local_enclave_runtime_and_orphans[_at_trust_store_path]`). Preserved continuous exclusive `L1` enclave locking for strong Phase 2-A serialization (`L1` lock splitting deferred cleanly).
- **Implemented Files:** [`crates/nsep-core/src/oci_runtime/adapter.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/oci_runtime/adapter.rs), [`crates/nsep-core/src/providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs), [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs), [`crates/oort-cp/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/src/main.rs), [`crates/oort-cp/tests/cli_e2e.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/tests/cli_e2e.rs).
- **Verified Tests:** `cli_oci_fail_closed_and_runtime_cleanup` in `cli_e2e.rs` and `control_plane::oci_adapter_tests`.

### `P2A-M7` — Phase 2-A Verification, Documentation Update & Gate Review *(BLOCKED PENDING `P2A-M5` LINUX EXECUTION)*
- **Status:** **CODE & DOCS SYNCHRONIZED — EXIT GATE BLOCKED ON `P2A-M5`.** Local and CI `fmt`, `clippy -D warnings`, `cargo test` (`146` non-ignored tests on Ubuntu), `cargo-audit`, and `cargo-deny` all pass; Phase 2-A exit closure remains **`PHASE 2-A IMPLEMENTATION SUBSTANTIALLY COMPLETE — LINUX QUALIFICATION BLOCKED`** (`docs/SECURITY_ASSURANCE/PHASE_2_A_EXIT_CRITERIA.md`) until `P2A-M5` executes on a real rootless Linux host. Phase 2-B MUST NOT begin prematurely under `COND` gates unless explicitly approved.

---

## Explicitly Separated Subsequent Phase 2 Workstreams (Not Part of Phase 2-A)

| Follow-On Workstream | Scope Deferred Here | Dependency on Phase 2-A |
| :--- | :--- | :--- |
| **Phase 2-B: AEAD Sealing & DEK Custody** | `AES-256-GCM` / `ChaCha20-Poly1305` streaming layer encryption (`blobs/sha256/`, `keys/` DEK envelopes) | Must unwrap/decrypt directly into enclave-private `0o700` staging/rootfs created cleanly by `P2A-M2` |
| **Phase 2-C: SBOM & in-toto Provenance** | SPDX / CycloneDX parsing & in-toto SLSA signature verification at `oort-pkg` / `oort-cp import` | Authenticates inputs prior to `RootfsAssembler` |
| **Phase 2-D: Policy-as-Code Compliance Engine** | OPA/Cedar evaluation emitting signed Assurance Evidence Bundles | Evaluates `HostCapabilityReport`, `SBOM`, and `ExecutionRequirements` before `P2A-M3` launch |
