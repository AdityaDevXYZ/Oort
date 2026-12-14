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

### `P2A-M5` — Real Linux Qualification Suite (`T-OCI-01` through `T-OCI-16`) *(HARNESS & HOST SPEC COMPLETE — REAL LINUX EXECUTION BLOCKED)*
- **Status:** **HARNESS & HOST SPEC READY / LINUX EXECUTION BLOCKED.** Complete Tier 3 behavioral qualification suite (`real_linux_oci_behavioral_qualification_t_oci_01_to_16`) covering `T-OCI-01`..`T-OCI-16` (including `/proc/self/fd` `T-OCI-10`, host-loopback canary `T-OCI-05`, CFS CPU throttling `T-OCI-07`, `EROFS`, `ENOSPC`, `memory.max` OOM, `pids.max`, `Seccomp: 2`, bounded pipes, `Creating`/`Running` orphan reap, tamper checks, and optional `runc` pass) plus [`ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md`](ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md) and [`scripts/prepare-rootless-linux-qual-vm.sh`](../../scripts/prepare-rootless-linux-qual-vm.sh) are in place.
- **Observed Qualification Blockers:**
  - Local dev host (Android/Termux `aarch64-linux-android`): `Unsupported` (`HostCapabilityProbe`, `/dev/kvm` absent).
  - Self-hosted GitHub runners on `AdityaDevXYZ/Oort`: `0` registered.
  - Stock GitHub `ubuntu-latest` (`7.0.0-1020-azure`): `cgroups_v2 = unavailable` (`/system.slice/hosted-compute-agent.service`, `Permission denied (os error 13)`), `DBUS_SESSION_BUS_ADDRESS=unset`, `kernel.apparmor_restrict_unprivileged_userns = 1`.
- **CI Reporting Separation:** Normal [`.github/workflows/security-ci.yml`](../../.github/workflows/security-ci.yml) emits **`STATIC CI PASSED — OCI TIER 3 QUALIFICATION NOT YET ESTABLISHED`**; manual Tier 3 qualification executes via [`.github/workflows/oci-linux-qualification.yml`](../../.github/workflows/oci-linux-qualification.yml) on `["self-hosted", "linux", "x64", "oort-oci-rootless"]`.

### `P2A-M6` — CLI Runtime Integration & Control-Plane Operational Commands *(IMPLEMENTED — TIER 1/2 VERIFIED)*
- **Status:** **IMPLEMENTED** (`OciRuntimeAdapter`, `WorkloadRuntime::as_oci_adapter`, `oort-cp deploy/update --runtime oci` with zero simulation fallback, `oort-cp runtime cleanup [--reconcile]`). Preserved continuous exclusive `L1` enclave locking.
- **Implemented Files:** [`crates/nsep-core/src/oci_runtime/adapter.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/oci_runtime/adapter.rs), [`crates/nsep-core/src/providers.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs), [`crates/nsep-core/src/control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs), [`crates/oort-cp/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/src/main.rs), [`crates/oort-cp/tests/cli_e2e.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/tests/cli_e2e.rs).
- **Verified Tests:** `cli_oci_fail_closed_and_runtime_cleanup` in `cli_e2e.rs` and `control_plane::oci_adapter_tests`.

### `P2A-M7` — Phase 2-A Verification, Documentation Update & Gate Review *(BLOCKED PENDING `P2A-M5` LINUX EXECUTION)*
- **Status:** **CODE & DOCS SYNCHRONIZED — EXIT GATE BLOCKED ON `P2A-M5`.** Local and CI `fmt`, `clippy -D warnings`, workspace unit/mocked/CLI tests, `cargo-audit`, and `cargo-deny` all pass cleanly; formal Phase 2-A decision is **`PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED`** (`docs/SECURITY_ASSURANCE/PHASE_2_A_EXIT_CRITERIA.md`). Phase 2-B MUST NOT start until Decision A is genuinely established.

---

## Explicitly Separated Subsequent Phase 2 Workstreams (Not Part of Phase 2-A)

| Follow-On Workstream | Scope Separated From Phase 2-A | Status & Relationship to Phase 2-A |
| :--- | :--- | :--- |
| **Phase 2-B: Sealed Capsule Distribution (`nsep/v0.2`)** | RFC 9180 HPKE (`X25519`/`HKDF-SHA256`/`ChaCha20Poly1305`) + `XChaCha20Poly1305` `StreamBE32` (`sealed/sha256/`), `TrustStore v0.2` recipients/revocation, deferred unwrap | **IMPLEMENTED & TIER 1/2 VERIFIED** (`ADR 0004`; decrypts into `0o700` transient staging/`rootfs/` built by `P2A-M2` & `OciRuntimeAdapter`) |
| **Phase 2-C: Offline Supply-Chain Assurance (`nsep/v0.2`)** | Bounded CycloneDX `1.5`/`1.6` & SPDX `2.3` JSON, `SbomCompleteness` honesty, DSSE in-toto/SLSA Provenance v1, `OfflineVerificationReport` | **IMPLEMENTED & TIER 1/2 VERIFIED** (`ADR 0005`; authenticates inputs & completeness prior to `RootfsAssembler` & deployment) |
| **Phase 2-D: Policy-as-Code, Offline OSV & Signed Assurance (`nsep/v0.2`)** | `regorus 0.11.0` sandboxed Rego policy bundles, offline OSV vulnerability matching, `EnterpriseAssuranceEvidenceV1` DSSE, `RR-009` re-import approval merge, `RR-010` `cbor4ii` decision + `prepare-offline-vendor.sh` | **IMPLEMENTED & TIER 1/2 VERIFIED** (`ADR 0006`, `ADR 0007`; enforces policy & vuln gates prior to DEK unwrap & OCI launch) |
