# OORT Phase 2-A — Exit Criteria & Linux Qualification Gate Report

**Product:** OORT (by NECTRRA) | **Protocol:** NSEP (`nsep/v0.1` + `nsep-exec-req/v3`)  
**Decision:** **`PHASE 2-A IMPLEMENTATION SUBSTANTIALLY COMPLETE — LINUX QUALIFICATION BLOCKED`**  
**Code Baseline:** [`19f0cb14a7e0c76983713b27d608b79553ca3481`](https://github.com/AdityaDevXYZ/Oort/commit/19f0cb14a7e0c76983713b27d608b79553ca3481) | **CI Run:** [`49114428094`](https://github.com/AdityaDevXYZ/Oort/actions/runs/49114428094)

---

## 1. Executive Gate Summary

Per [`docs/ADR/0003-oci-runtime-integration.md`](../ADR/0003-oci-runtime-integration.md) and [`docs/PHASE_2/IMPLEMENTATION_MILESTONES.md`](../PHASE_2/IMPLEMENTATION_MILESTONES.md):

1. **Software Architecture, Core Implementation & CLI Integration (`P2A-M1`..`P2A-M4`, `P2A-M6`) ARE COMPLETE** and verified under `#![forbid(unsafe_code)]`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, offline unit/mocked-subreaper/CLI test suites (`146` non-ignored workspace tests on Ubuntu x86_64 CI), `cargo-audit`, and `cargo-deny`.
2. **Real Linux Kernel Behavioral Qualification (`P2A-M5` / `P2A-M7`) IS BLOCKED ON TARGET ENVIRONMENT:**
   - Local development workspace (`aarch64-linux-android` Termux) reports `Unsupported` honestly via `HostCapabilityProbe` (lacks Linux user namespaces, cgroup v2 hierarchy, and systemd delegation).
   - Connected GitHub Actions `ubuntu-latest` (`ubuntu-24.04`, kernel `7.0.0-1020-azure` `x86_64`, [Run `49114428094`](https://github.com/AdityaDevXYZ/Oort/actions/runs/49114428094), Job `151081354515`) installed `crun 1.21.0` and passed SHA-256 verification (`9ae5fb75871582ed167bc70958756a4059d9af260009a6407475fb37105eff27`), **but failed genuine rootless host admission cleanly** (`cgroups_v2 = Unavailable`, `Permission denied (os error 13)` inside `/system.slice/hosted-compute-agent.service`, `DBUS_SESSION_BUS_ADDRESS=unset`, and `kernel.apparmor_restrict_unprivileged_userns = 1`).
3. Rootful container execution (`sudo crun`) and AppArmor `sysctl` weakening were **explicitly refused** to preserve uncompromised rootless security guarantees. Consequently, **`P2A-M5` and `P2A-M7` are NOT marked closed**, and **Phase 2-B (`AEAD`), Phase 2-C (`SBOM/in-toto`), and Phase 2-D have NOT started**.

---

## 2. Milestone Status Ledger (`P2A-M1`..`P2A-M7`)

| Milestone | Scope | Status | Observed Evidence |
| :--- | :--- | :---: | :--- |
| **`P2A-M1`** | `HostCapabilityProbe`, `RuntimeBinaryVerifier`, `nsep-exec-req/v3` / `OciExecutionProfile`, `oort-cp runtime check` | **IMPLEMENTED & VERIFIED** | `oci_runtime::probe::tests`, `tests/oci_runtime_probe_p2a_m1.rs`, `manifest::tests`, `cli_runtime_check_*` in `cli_e2e.rs`. |
| **`P2A-M2`** | `RootfsAssembler`, `OciBundleBuilder`, strict `OciConfig::validate_strict`, `ApprovedReadOnlyMount`, `0o700` staging | **IMPLEMENTED & VERIFIED (Tier 1/2)** | `oci_runtime::bundle::tests`, `oci_linux_qualification_p2a_m5::t_oci_public_contract_*` (`x86_64` & `aarch64` seccomp/swap/caps/mounts/symlink guards). |
| **`P2A-M3`** | `OciEngineDriver` (`crun` primary / `runc` compat), `PreStartVerifier`, `ChildSubreaperGuard` + `pidfd`, bounded `16 KiB` pipe drainers, timeout `SIGTERM -> SIGKILL` | **IMPLEMENTED & VERIFIED (Tier 1/2)** | `oci_runtime::driver::tests` (`512 KiB -> 4096` drain + `PreStartVerifier` procfs/cgroup tamper rejection), `control_plane::oci_adapter_tests`. |
| **`P2A-M4`** | `PendingExecutionTx` (`nsep-pending-execution/v1`), strict `ExecutionTxPhase`, `reconcile_execution_tx_locked` orphan reaper, `CompletionUnknown` barrier, `g1 -> g2` rotation binding | **IMPLEMENTED & VERIFIED (Tier 1/2)** | `oci_runtime::journal::tests`, `control_plane::oci_adapter_tests` (live orphan reaper, `AfterOciExitBeforeMetering`, `BeforePendingTxWrite`, identity rotation reaper). |
| **`P2A-M5`** | Real Linux kernel behavioral qualification suite (`T-OCI-01`..`T-OCI-16`, `#[ignore]`) with static Linux C probe | **HARNESS IMPLEMENTED — EXECUTION BLOCKED** | `crates/nsep-core/tests/oci_linux_qualification_p2a_m5.rs` (`real_linux_oci_behavioral_qualification_t_oci_01_to_16`); blocked on Termux (`Unsupported`) and stock `ubuntu-latest` (`cgroups_v2 = Unavailable`, `apparmor_restrict_unprivileged_userns = 1`). |
| **`P2A-M6`** | `OciRuntimeAdapter`, `oort-cp deploy/update --runtime oci` (zero simulation fallback), `oort-cp runtime cleanup [--reconcile]` | **IMPLEMENTED & VERIFIED (Tier 1/2)** | `control_plane::oci_adapter_tests`, `cli_oci_fail_closed_and_runtime_cleanup` in `crates/oort-cp/tests/cli_e2e.rs`. |
| **`P2A-M7`** | Docs synchronization, full local/CI audit/deny verification & final gate closure | **BLOCKED ON `P2A-M5`** | Local + CI `fmt`/`clippy`/`test`/`cargo-audit`/`cargo-deny` pass; exit approval awaits real Linux rootless Tier 3 execution transcript. |

---

## 3. Empirical Live Linux Probe Output ([Run `49114428094`](https://github.com/AdityaDevXYZ/Oort/actions/runs/49114428094))

- **Host:** `Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT x86_64 GNU/Linux` (`uid=1001(runner)`)
- **Pinned Binary:** `/usr/bin/crun` (`crun 1.21.0`, SHA-256 `9ae5fb75871582ed167bc70958756a4059d9af260009a6407475fb37105eff27`, `owner=0`, `mode=0755`) -> **`Verified`**
- **Observed Kernel/Cgroup Posture:**
  - `kernel.apparmor_restrict_unprivileged_userns = 1`
  - `/proc/self/cgroup` = `0::/system.slice/hosted-compute-agent.service`
  - `DBUS_SESSION_BUS_ADDRESS=unset`
  - `cgroups_v2` status = **`unavailable`** (`cannot create writable delegated child cgroup /sys/fs/cgroup/system.slice/hosted-compute-agent.service/oort-cgroup-probe-*: Permission denied (os error 13)`)
- **Supply-Chain & Static Assurance (Ubuntu `ubuntu-latest`):**
  - `cargo fmt --all -- --check`: passed
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`: passed (`0` warnings)
  - `cargo test --workspace --locked`: `146` passed, `0` failed (`1` Linux-only behavioral test ignored by default)
  - `cargo-deny`: `advisories ok, bans ok, licenses ok, sources ok`
  - `rustsec/audit-check` (`cargo-audit`): passed (`90` lockfile dependencies checked against `1641` advisories; `0` vulnerabilities, `0` warnings)

---

## 4. Exact Unblocking Procedure

Execute on any non-root user account inside a Linux host (VM or self-hosted GitHub Actions runner) configured with unified cgroups v2, systemd user delegation (`loginctl enable-linger <user>` + `Delegate=cpu memory pids io`), working unprivileged `CLONE_NEWUSER` without restrictive AppArmor denial for `crun`/`runc`, and static C compiler toolchain (`gcc` + `libc6-dev`):

```bash
CRUN_BIN="$(readlink -f /usr/bin/crun)"
CRUN_SHA="$(sha256sum "$CRUN_BIN" | awk '{print $1}')"
OORT_OCI_QUAL_CRUN_BIN="$CRUN_BIN" \
OORT_OCI_QUAL_CRUN_SHA256="$CRUN_SHA" \
OORT_OCI_QUAL_CGROUP_MANAGER=systemd \
cargo test -p nsep-core --test oci_linux_qualification_p2a_m5 --locked -- --ignored --nocapture
```

Optional compatibility pass against pinned `runc` (`T-OCI-15`) by additionally setting `OORT_OCI_QUAL_RUNC_BIN` and `OORT_OCI_QUAL_RUNC_SHA256`.
