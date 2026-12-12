# ADR 0003: Phase 2-A Direct Rootless OCI Runtime Engine Integration

**Date:** 2026-12-12  
**Status:** Proposed (Phase 2-A Design Gate — Pending Implementation)  
**Author:** NECTRRA Architecture & Security Engineering  
**Baseline:** `OORT v0.1.0` (`main` commits `2461d50dc178081af3ce73b039a1e3726db6ed4b` / `66ce5fff3c7abc0467d360d5993d5b7540971d0e`, Phase 1 Conditionally Approved)

---

## Context

In Phase 1 (`v0.1.0`), [SimulatedWorkloadRuntime](file:///data/data/com.termux/files/home/crates/nsep-core/src/providers.rs#L1737-L1864) executes staged artifacts inside `<enclave_dir>/staging/stage-*` via a cleared-environment host subprocess (`Command::new(&target)`). Per [ADR 0002](file:///data/data/com.termux/files/home/docs/ADR/0002-phase1-protocol-decisions.md), [THREAT_MODEL.md](file:///data/data/com.termux/files/home/docs/THREAT_MODEL.md), and `RR-003` / `RR-011`, this provides **no** filesystem, namespace, network, cgroup resource, capability, or syscall isolation and leaves an inherent descriptor-drop TOCTOU window between entrypoint SHA-256 verification and host `execve`.

Phase 2-A defines the architecture for real Linux container isolation before any runtime code is written. Because OORT already owns offline capsule authentication, content-addressed SHA-256 storage, enclave locking, and metered activation state, the primary architectural choice is whether `oort-cp` should embed/drive a **`containerd` daemon stack (Option A)** or drive an **OCI Runtime Specification (`runtime-spec`) engine directly (Option B)**.

---

## Decision Drivers

1. **Disconnected Air-Gapped Operation:** Target enclaves have zero outbound network connectivity for runtime registry pulls, image resolvers, telemetry, or remote dependency checks.
2. **Minimal Trusted Computing Base (TCB) & Supply-Chain Auditability:** OORT binaries (`nsep-core`, `oort-cp`, `oort-pkg`) enforce `#![forbid(unsafe_code)]`, deterministic offline `--locked` builds, `rust-version = "1.88"`, zero `protoc` codegen, and strict `cargo-audit` / `cargo-deny` gates (`COND-005`).
3. **Rootless Enclave Execution:** Enclave operators should not require full host `root` (`UID 0`) daemon privileges where modern Linux user namespaces (`UID`/`GID` mapping) and `cgroups v2` systemd delegation (`Delegate=yes`) support unprivileged containment.
4. **Fail-Closed Verification Before `execve`:** Container setup guarantees (namespaces, read-only mounts, cgroup limits) must be verified before workload code executes, and syscall/network enforcement must fail closed rather than silently downgrading.
5. **Single Authoritative Enclave State Store:** Avoid split-brain lifecycle/inventory persistence between OORT's enclave workspace (`capsules/`, `deployments/`, `anti_rollback/`, `metering/`) and an external daemon database (`containerd` boltdb/content store).
6. **Zero Key Material Exposure:** The container runtime must never receive vendor or enterprise private keys, raw `TrustStore` custody, or anti-rollback write authority.

---

## Considered Options

### Option A: `containerd` Daemon + Runtime V2 Shim + OCI Engine (`runc`/`crun`)

Under Option A, OORT treats an unprivileged `containerd` daemon (launched via `rootlesskit` + `slirp4netns` + `--copy-up=/etc --copy-up=/run`) as the container lifecycle and snapshot layer, communicating over a Unix socket using [`containerd-client`](https://github.com/containerd/rust-extensions) (`v0.9.0`, gRPC over `tonic` 0.14 / `prost` 0.14 / `tokio` / `hyper-util`, requiring `protoc` during build). `containerd` manages image/content stores, overlay/native snapshotters, and spawns per-container `containerd-shim-runc-v2` supervisor processes communicating via `ttRPC` to drive `runc` or `crun`.

### Option B: Direct Rootless OCI Runtime Engine Adapter (`OciRuntimeAdapter` -> `crun` primary / `runc` compatible)

Under Option B, `oort-cp` acts as the sole local control plane and bundle assembler. An enclave runtime adapter validates host capabilities, materializes a sealed read-only rootfs and canonical `config.json` from already-verified enclave capsule blobs inside an `0o700` staging root, invokes a digest-verified OCI runtime binary (**`crun`** primary; **`runc`** supported via identical OCI Runtime CLI operations `state`, `create`, `start`, `kill`, `delete`), performs pre-`start` inspection on the parked `created` container process, monitors execution cleanly via bounded I/O pipes, records metering/activation state, and cleans up (`kill` + `delete`) deterministically. No persistent `containerd`, `rootlesskit`, or `slirp4netns` daemon runs.

---

## Detailed Option Comparison

| Dimension | Option A: `containerd` + Shim v2 + OCI Engine | Option B: Direct OCI Runtime Adapter (`crun` / `runc`) |
| :--- | :--- | :--- |
| **Rootless Execution** | Requires `containerd` + `rootlesskit` + `uidmap` + `--copy-up=/etc --copy-up=/run` + systemd cgroup v2 (`ctr --cgroup ... --runc-systemd-cgroup`) | Direct `crun` / `runc` rootless execution using OCI `user` namespace (`uidMappings`/`gidMappings`) + `XDG_RUNTIME_DIR` / `--root` state dir and systemd user slice delegation |
| **Offline / Air-Gap Fit** | Carries registry/snapshotter/CNI/CRI subsystems unused inside OORT's pre-verified NSEP air-gap transfer model | Native fit: OORT already authenticates, stores (`payload/sha256/`), and verifies artifacts offline without registries |
| **Runtime Lifecycle Ownership** | Split across `oort-cp`, `containerd` daemon (boltdb), `containerd-shim-v2` (ttRPC), and `runc`/`crun` | Single owner (`oort-cp` + OCI runtime `create`/`start`/`state`/`kill`/`delete` + OORT `PendingExecutionTx` journal) |
| **Filesystem & Snapshots** | Snapshotters (`overlayfs` kernel >= 5.11 or `fuse-overlayfs` rootless) managed inside `containerd` store | OORT assembles immutable read-only `rootfs/` directly from verified capsule store blobs inside `0o700` bundle directories; single source of truth |
| **Namespace & Network Isolation** | Configured via OCI spec generated by `containerd`; rootless wrappers often bundle `slirp4netns` unless explicitly suppressed | Explicitly emitted minimal `config.json` (private `net`, `pid`, `mount`, `ipc`, `uts`, `user`, `cgroup`); **no** `slirp4netns`/`vpnkit` binary needed when `network_isolated = true` |
| **CPU, Memory & PIDs Limits** | Enforced via OCI `linux.resources` passed through `containerd` + `--runc-systemd-cgroup` | Enforced identically via OCI `linux.resources` (`cpu`, `memory`, `pids`, `unified`) passed directly to `crun`/`runc` (`--cgroup-manager=systemd`) |
| **Seccomp & Read-Only Rootfs** | Supported via OCI `config.json` forwarded by `containerd` | Supported natively via OCI `config.json` (`root.readonly = true`, `noNewPrivileges = true`, strict `linux.seccomp` allowlist) |
| **Crash Recovery & Orphan Cleanup** | Daemon + shim survive `oort-cp` crash cleanly, but cross-store reconciliation (OORT active floor vs `containerd` task state) adds split-brain complexity | Requires explicit `PendingExecutionTx` journal + container orphan reaper (`state`/`kill`/`delete`) inside `oort-cp` recovery (`L1`), keeping one authoritative journal |
| **Rust Dependencies & MSRV** | `containerd-client v0.9.0` (`0.x`) introduces `tokio`, `tonic` (0.14), `prost` (0.14), `hyper-util`, and host `protoc` build requirement | Synchronous execution via `std::process::Command` + `oci-spec` (`runtime` feature, pure Rust, MSRV 1.54+) or explicit typed `serde_json` config structs; zero `tokio`, `tonic`, or `protoc` |
| **TCB & Audit Surface** | Large Go daemon + Go shim + `rootlesskit` + `slirp4netns` + runtime engine (`runc`/`crun`) | Minimal: ~300 KB C `crun` binary (zero Go stdlib/daemon) or conservative ~10–15 MB `runc`, plus synchronous `oort-cp` adapter |
| **Long-Term Maintainability** | Strong if evolving toward multi-container Kubernetes/CRI orchestration or persistent detached services | Clean trait boundary behind `WorkloadRuntime` + `OciEngineDriver`; trivial to add a `containerd`/shim v2 driver in Phase 3/4 *if* multi-container pods are ever needed |

---

## Decision

**Adopt Option B: Direct Rootless OCI Runtime Integration (`OciRuntimeAdapter`), targeting `crun` as the primary reference OCI engine and supporting `runc` through the shared OCI Runtime Specification CLI contract (`create`, `start`, `state`, `kill`, `delete`).**

Do **not** embed a custom container runtime, do **not** require a persistent `containerd` daemon for Phase 2-A, and do **not** introduce async/gRPC (`tokio`, `tonic`, `prost`, `containerd-client`, `protoc`) into `nsep-core` or `oort-cp`.

### Primary Rationale

1. **Zero Daemon Attack Surface & Minimal Air-Gap Footprint:** In disconnected enclaves running verified AI or batch inference capsules, removing `containerd`, `rootlesskit`, and `slirp4netns` eliminates hundreds of thousands of lines of Go daemon code, long-lived sockets, and external snapshot metadata databases from the enclave TCB.
2. **Default-Deny Networking Without Helper Complexity:** OORT's highest-priority network posture is `network_isolated = true` (completely offline `net` namespace with loopback/no external routes). Direct `crun` invocation creates an empty network namespace natively with zero `slirp4netns` user-space NAT helpers present on disk.
3. **Native Cgroups v2 & Low Overhead with `crun`:** `crun` (~300 KB C binary) implements cgroup v2 (`--cgroup-manager=systemd`), user-namespace `uidMappings`/`gidMappings`, `seccomp`, and `no_new_privileges` natively with roughly half the spawn overhead and a tiny auditable footprint compared to Go `runc`. Supporting standard OCI CLI flags preserves portability to `runc` in enterprise Linux shops standardized on `runc`.
4. **Clean Synchronous Integration with NSEP:** OORT's cooperative `flock` locking hierarchy, WAL journals, bounded streaming checks, and synchronous CLI model map naturally onto `OciRuntimeAdapter` + `oci-spec` (`runtime` feature) without refactoring `nsep-core` into an async runtime.
5. **Pre-`start` Verification Gate:** Splitting `oci create` and `oci start` allows `oort-cp` to verify that kernel namespaces, cgroup v2 controller placement/limits, and read-only mounts exist *before* releasing `exec.fifo` to run untrusted workload code.

---

## Consequences & Trade-Offs

### Positive Consequences
- Preserves `#![forbid(unsafe_code)]`, synchronous `nsep-core` APIs, offline `--locked` builds without `protoc`, and single-authority enclave storage (`<enclave_dir>`).
- Eliminates host-process TOCTOU window (`SimulatedWorkloadRuntime` dropping `entry_file` before `Command::new`) cleanly via kernel `pivot_root` on an immutable read-only `rootfs`.

### Negative Consequences / Engineering Obligations Accepted
1. **OORT Must Own Lifecycle Supervision & Orphan Reaping:** Because no `containerd-shim-v2` daemon exists, if `oort-cp` is killed (`SIGKILL`) mid-run, `oort-cp` must persist a pre-execution journal (`PendingExecutionTx` with deterministic `container_id`, bundle path, runtime path, and enclave lock/generation bindings) and perform orphan `state`/`kill`/`delete` cleanup during enclave recovery.
2. **Detached Multi-Container / Daemon Workloads Are Out of Scope for Phase 2-A:** Direct CLI invocation natively fits bounded single-container invocations (`deploy_and_run`). Long-lived persistent services or multi-container pods surviving `oort-cp` exit would require either a lightweight OORT per-container supervisor process (`oort-shim`) or revisiting Option A (`containerd` Shim v2) behind the same trait boundary.
3. **Host Linux Qualification Still Mandatory:** Rootless `crun`/`runc` resource enforcement still requires Linux kernel >= 5.11 (recommended), enabled unprivileged user namespaces, `newuidmap`/`newgidmap` (`/etc/subuid`, `/etc/subgid` when multi-UID mappings are used), and `systemd` cgroup v2 delegation (`Delegate=yes` on `user@.service` for `cpu`, `memory`, `pids`). Non-Linux hosts and Android/Termux cannot run or qualify the OCI runtime.

---

## Re-Evaluation Triggers for Option A (`containerd` / Shim v2)

NECTRRA will re-evaluate `containerd` + Shim v2 in a future ADR **only if**:
1. Phase 3/4 requires long-lived multi-container OCI Pods or standard Kubernetes CRI / CNI plugin compatibility across enterprise clusters; OR
2. Detached GPU inference servers must keep running independently across multiple upgrades/restarts of the `oort-cp` binary without adding a custom `oort-shim` daemon.

---

## Conformance & Verification Criteria

Option B implementation is acceptable only when Linux qualification tests demonstrate live kernel enforcement (not merely `config.json` generation) for:
- `rootfs` read-only mounts (`EROFS`) and host-path denial;
- dropped capabilities, `no_new_privileges = true`, and `Seccomp: 2` filter rejection of forbidden syscalls;
- default-deny network namespace (`connect()` failure) and explicit failure when host/cgroups/userns/seccomp cannot satisfy `ExecutionRequirements`;
- bounded I/O capture (`stdout`/`stderr`) preventing OOM DoS;
- pre-exec `PendingExecutionTx` persistence, `SIGKILL` recovery, orphan container deletion, and monotonic metering/activation consistency.
