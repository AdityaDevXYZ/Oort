# OORT Phase 2-A — Exit Criteria & Linux Qualification Gate Report

**Product:** OORT (by NECTRRA) | **Protocol:** NSEP (`nsep/v0.1` + `nsep-exec-req/v3`)  
**Formal Decision:** **`PHASE 2-A IMPLEMENTATION COMPLETE — LINUX QUALIFICATION BLOCKED`**  
**Prior Verified Code Run:** [`032c10b9474b9e709081a14b64a87f404ac865c9`](https://github.com/AdityaDevXYZ/Oort/commit/032c10b9474b9e709081a14b64a87f404ac865c9) ([Run `49116537832`](https://github.com/AdityaDevXYZ/Oort/actions/runs/49116537832))  
**Qualification Host Spec:** [`docs/PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md`](../PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md) & [`scripts/prepare-rootless-linux-qual-vm.sh`](../../scripts/prepare-rootless-linux-qual-vm.sh)

---

## 1. Executive Gate Summary

Per [`docs/ADR/0003-oci-runtime-integration.md`](../ADR/0003-oci-runtime-integration.md) and [`docs/PHASE_2/IMPLEMENTATION_MILESTONES.md`](../PHASE_2/IMPLEMENTATION_MILESTONES.md):

1. **Software Architecture, Core Implementation & CLI Integration (`P2A-M1`–`P2A-M4`, `P2A-M6`) ARE COMPLETE** and verified under `#![forbid(unsafe_code)]`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, offline unit/mocked-subreaper/CLI/workflow-hardening test suites (`nsep-core`, `oort-cp`, `oort-pkg`), `cargo-audit`, and `cargo-deny`.
2. **Focused Security & Qualification-Infrastructure Hardening Complete:**
   - Verified `OciBundleBuilder`, runtime executable revalidation before `create`/`start`, `pidfd_open` ordering ahead of `/proc/<pid>/stat` start-time snapshot, `ChildSubreaperGuard` + bounded `SIGKILL` zombie reap loop, `start` failure bundle/pid cleanup in [`driver.rs`](../../crates/nsep-core/src/oci_runtime/driver.rs), D-Bus-aware systemd user-session check in [`probe.rs`](../../crates/nsep-core/src/oci_runtime/probe.rs), `PendingExecutionTx`, `CompletionUnknown` barriers, identity rotation, and lock hierarchy (`TsLock -> L1 -> L2/Capsule -> L3`).
   - Hardened [`.github/workflows/oci-linux-qualification.yml`](../../.github/workflows/oci-linux-qualification.yml): removed all `${{ inputs.* }}` interpolation from `run:` blocks in favor of step-level `env:` bindings (`$CRUN_PATH`, `$CRUN_SHA256`, `$RUNC_PATH`, `$RUNC_SHA256`, `$CGROUP_MANAGER`), enforced newline/control-char/traversal/format/all-or-nothing `runc` pair validation before checkout/cargo, enforced mandatory `crun` success before summary emission, and separated optional `runc` `UNQUALIFIED` vs `QUALIFIED` status.
   - Hardened [`scripts/prepare-rootless-linux-qual-vm.sh`](../../scripts/prepare-rootless-linux-qual-vm.sh): documented `--confirm-dedicated-vm` explicitly as a manual operator assertion rather than proof of disposability, labeled `[VM-WIDE]` vs `[USER:oort-qual]` changes explicitly, added non-overlapping `/etc/subuid` & `/etc/subgid` validation/allocation across both tables, added runtime binary ownership/permission/version verification, and refused overwriting unrelated AppArmor or systemd files.
   - Added automated static & script-extractor regression tests (`t_oci_qualification_workflow_and_input_validation_hardening` and `t_oci_vm_prep_script_subid_allocator_and_guards`) alongside Tier 3 `T-OCI-01`..`T-OCI-16` coverage inside [`oci_linux_qualification_p2a_m5.rs`](../../crates/nsep-core/tests/oci_linux_qualification_p2a_m5.rs).
3. **Real Linux Kernel Behavioral Qualification (`P2A-M5` / `P2A-M7`) REMAINS BLOCKED ON ELIGIBLE HOST:**
   - Local workspace (`aarch64-linux-android` Termux, kernel `5.15.206`, `/dev/kvm` absent): `HostCapabilityProbe` returns `Unsupported`.
   - GitHub Actions self-hosted runners: `0` registered (`total_count: 0`).
   - GitHub-hosted `ubuntu-latest` (`7.0.0-1020-azure` `x86_64`, Runs `49114428094` / `49116537832`): verified pinned `crun 1.21.0`, **but** runner runs inside `/system.slice/hosted-compute-agent.service` (`cgroups_v2 = unavailable`, `os error 13` on writable child cgroup, `DBUS_SESSION_BUS_ADDRESS=unset`) with `kernel.apparmor_restrict_unprivileged_userns = 1`.
4. **Honest CI Separation vs. Real Linux Tier 3 Qualification:**
   - Normal CI ([`.github/workflows/security-ci.yml`](../../.github/workflows/security-ci.yml)) explicitly emits **`STATIC CI PASSED — OCI TIER 3 QUALIFICATION NOT YET ESTABLISHED`**. Green hosted CI checks prove static formatting, linting, unit/mocked contract suites, and clean `cargo-audit`/`cargo-deny` — **never** Linux kernel isolation qualification.
   - Dedicated Tier 3 execution lives separately in manual-only [`.github/workflows/oci-linux-qualification.yml`](../../.github/workflows/oci-linux-qualification.yml) targeting `["self-hosted", "linux", "x64", "oort-oci-rootless"]` on `main` only (no PRs/forks, read-only permissions, zero secrets, env-bound validated inputs). Mandatory `crun` qualification must pass before emitting success; optional `runc` compatibility (`T-OCI-15`) stays explicitly marked `UNQUALIFIED` unless configured and passed.
5. Rootful execution (`sudo crun`) and global AppArmor weakening were explicitly rejected. **`P2A-M5` and `P2A-M7` are NOT marked closed, and Phase 2-B/2-C/2-D/3 have NOT started.**

---

## 2. Milestone & Behavioral Qualification Ledger (`P2A-M1`–`P2A-M7`)

| Milestone | Scope | Status | Observed Evidence |
| :--- | :--- | :---: | :--- |
| **`P2A-M1`** | `HostCapabilityProbe`, `RuntimeBinaryVerifier`, `nsep-exec-req/v3` / `OciExecutionProfile`, `oort-cp runtime check` | **COMPLETE & VERIFIED** | `oci_runtime::probe::tests`, `tests/oci_runtime_probe_p2a_m1.rs`, `manifest::tests`, `cli_runtime_check_*` in `cli_e2e.rs`. |
| **`P2A-M2`** | `RootfsAssembler`, `OciBundleBuilder`, strict `OciConfig::validate_strict`, `ApprovedReadOnlyMount`, `0o700` staging | **COMPLETE & VERIFIED (Tier 1/2)** | `oci_runtime::bundle::tests`, `oci_linux_qualification_p2a_m5::t_oci_public_contract_*` (`x86_64` & `aarch64`). |
| **`P2A-M3`** | `OciEngineDriver` (`crun` primary / `runc` compat), `PreStartVerifier`, `ChildSubreaperGuard` + `pidfd`, bounded pipe drainers, timeout `SIGTERM -> SIGKILL` | **COMPLETE & VERIFIED (Tier 1/2)** | `oci_runtime::driver::tests` (incl. `build_oci_cmd` crun/runc flags, `PreStartVerifier`, bounded drain), `control_plane::oci_adapter_tests`. |
| **`P2A-M4`** | `PendingExecutionTx` (`nsep-pending-execution/v1`), strict `ExecutionTxPhase`, `reconcile_execution_tx_locked` orphan reaper, `CompletionUnknown`, `g1 -> g2` rotation | **COMPLETE & VERIFIED (Tier 1/2)** | `oci_runtime::journal::tests`, `control_plane::oci_adapter_tests`. |
| **`P2A-M5`** | Real Linux kernel behavioral qualification suite (`T-OCI-01`..`T-OCI-16`, `#[ignore]`) + `runc` pass + reproducible host spec & script | **HARNESS & HOST SPEC READY — BLOCKED ON ENV** | `oci_linux_qualification_p2a_m5.rs`, `docs/PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md`, `scripts/prepare-rootless-linux-qual-vm.sh`; blocked on Termux (`Unsupported`) & hosted `ubuntu-latest` (`os error 13` + `apparmor_restrict_unprivileged_userns = 1`). |
| **`P2A-M6`** | `OciRuntimeAdapter`, `oort-cp deploy/update --runtime oci` (zero simulation fallback), `oort-cp runtime cleanup [--reconcile]` | **COMPLETE & VERIFIED (Tier 1/2)** | `control_plane::oci_adapter_tests`, `cli_oci_fail_closed_and_runtime_cleanup` in `crates/oort-cp/tests/cli_e2e.rs`. |
| **`P2A-M7`** | Docs synchronization, CI reporting fix, security assurance closure | **BLOCKED ON `P2A-M5`** | Local + CI `fmt`/`clippy`/`test`/`cargo-audit`/`cargo-deny` green; Decision A awaits actual Tier 3 `T-OCI-01`..`16` execution transcript. |

### Behavioral Matrix Status (`T-OCI-01` through `T-OCI-16`)

- **Real Linux Kernel Status (`crun` / `runc`):** **BLOCKED (Not Executed on Real Rootless Linux Host; `runc` compatibility: UNQUALIFIED).**
- **Tier 1 / Tier 2 Coverage:** All protocol, bundle, driver pre-start, `ChildSubreaperGuard`, pipe-drain bounds, `SIGKILL` orphan reap, identity-rotation, `ETXTBSY`-free execution, and fail-closed CLI controls are covered by automated Tier 1/2 suites, without counting mocked/ignored runs as real Linux kernel qualification.

---

## 3. Exact Unblocking Procedure

See [`docs/PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md`](../PHASE_2/ROOTLESS_LINUX_QUALIFICATION_ENVIRONMENT.md) for the complete Linux VM specification, [`scripts/prepare-rootless-linux-qual-vm.sh`](../../scripts/prepare-rootless-linux-qual-vm.sh) preparation script, preflight checks, manual `.github/workflows/oci-linux-qualification.yml` dispatch setup, and exact `T-OCI-01`..`T-OCI-16` execution commands.
