# OORT Phase 2-A: OCI Workload Runtime Architecture

**Product:** OORT (by NECTRRA) | **Protocol:** NSEP (`nsep/v0.1` -> Phase 2 Runtime Bridge)  
**Document Role:** Phase 2-A Architecture Specification *(`P2A-M1` Probe/Schema Foundation Implemented; Container Execution & Qualification Pending)*  
**Architectural Decision:** [ADR 0003: Direct Rootless OCI Runtime Engine Integration](file:///data/data/com.termux/files/home/docs/ADR/0003-oci-runtime-integration.md)  
**Phase 1 Baseline:** Conditionally Approved Local Unix Prototype (`2461d50dc178081af3ce73b039a1e3726db6ed4b`, `COND-005` Resolved)

---

## Companion Specification Artifacts

1. [ADR 0003: OCI Runtime Integration Decision](file:///data/data/com.termux/files/home/docs/ADR/0003-oci-runtime-integration.md)
2. [Runtime Capability Matrix](file:///data/data/com.termux/files/home/docs/PHASE_2/RUNTIME_CAPABILITY_MATRIX.md)
3. [Lifecycle State Machine & Crash Recovery](file:///data/data/com.termux/files/home/docs/PHASE_2/LIFECYCLE_STATE_MACHINE.md)
4. [Threat & Attack-Surface Analysis](file:///data/data/com.termux/files/home/docs/PHASE_2/THREAT_AND_ATTACK_SURFACE.md)
5. [Runtime Verification & Acceptance-Test Plan](file:///data/data/com.termux/files/home/docs/PHASE_2/VERIFICATION_AND_TEST_PLAN.md)
6. [Phased Implementation Milestones (`P2A-M1`..`P2A-M7`)](file:///data/data/com.termux/files/home/docs/PHASE_2/IMPLEMENTATION_MILESTONES.md)

---

## 1. Current Phase 1 Architecture & Verified Lifecycle Trace

Inspection of [`crates/nsep-core/src/`](file:///data/data/com.termux/files/home/crates/nsep-core/src/lib.rs) and [`crates/oort-cp/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/src/main.rs) establishes the exact Phase 1 runtime behavior prior to Phase 2-A changes:

```mermaid
flowchart LR
    V["verify_capsule_internal\n(manifest + Vendor DSSE + payloads)"] --> A["EnterpriseApproval v2\n(enclave_id + identity_key_id + gen)"]
    A --> I["import_capsule_locked\n(.import-tmp-* mkdirat 0o700 -> capsules/sha256)"]
    I --> G["deploy_capsule_locked\n(TsLock Shared + L1 Exclusive)"]
    G --> S["stage_verified_payloads\n(staging/stage-* 0o700 + SHA-256)"]
    S --> R["WorkloadRuntime::deploy_and_run\n(SimulatedWorkloadRuntime: Command::new)"]
    R --> M["UsageLedger::record_event_under_enclave_lock\n(L1 -> L2 -> L3 + PendingUsageRecord)"]
    M --> C["commit_activation_internal_locked\n(PendingActivationTx -> FileAntiRollbackStore -> ActiveDeploymentRecord)"]
```

### Key Facts Verified in Phase 1 Source Code

1. **Control-Plane Entry Points ([`control_plane.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs#L517-L851), [`oort-cp/src/main.rs`](file:///data/data/com.termux/files/home/crates/oort-cp/src/main.rs#L574-L668)):**
   - `oort-cp deploy` and `oort-cp update` hardcode `let runtime = SimulatedWorkloadRuntime;` and invoke `deploy_for_local_enclave_at_trust_store_path` / `update_for_local_enclave_at_trust_store_path`.
   - `deploy_for_local_enclave_at_trust_store_path` holds `TrustStore` Level-0 shared lock (`TsLock(0)`) + Level-1 exclusive lock (`enclave.lock`, `L1`) continuously through identity validation (with live 32-byte challenge PoP), imported capsule verification, active release-floor check (`enforce_active_release_floor_locked`), runtime capability gating, attestation generation/verification, payload staging, **the full workload execution**, metering recording, and activation commit.
2. **Existing Capability & Attestation Bridge (`control_plane.rs:735-792`, `providers.rs:736-960`):**
   - `WorkloadRuntime` exposes `capabilities(&self) -> RuntimeCapabilities`, `deploy_and_run(&self, spec: &DeploymentSpec) -> Result<DeploymentExecutionResult>`, and `is_simulated(&self) -> bool`.
   - `ExecutionRequirements` (`"nsep-exec-req/v2"` in [`manifest.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/manifest.rs#L51-L67)) carries `schema_version`, `entrypoint: Option<String>`, `simulation_policy` (`ProhibitSimulated` | `RequireSimulated` | `AllowSimulated`), `requires_attestation: bool`, `min_memory_mb: u64`, and `network_isolated: bool`.
   - Both pre-staging control plane (`deploy_capsule_locked`) and inside the runtime boundary (`validate_deployment_spec_and_runtime`) verify `ExecutionRequirements` against `RuntimeCapabilities`, canonical manifest SHA-256 digest equality (`sha256_prefixed(&spec.authenticated_manifest_cbor) == spec.capsule_digest`), and fresh `DeploymentChallenge` binding (`"nsep-deploy-challenge/v1"`).
   - **Important Bridge Already Built Into Phase 1:** At `control_plane.rs:735-742`, if `!reqs.requires_attestation && runtime_caps.simulation == RuntimeSimulationKind::NonSimulated && provider_assurance == AttestationAssurance::Simulated`, `effective_assurance` resolves to `None` (`spec.attestation = None`). This intentionally permits a Phase 2 `NonSimulated` OCI runtime to execute capsules with `requires_attestation = false` while `SimulatedAttestationProvider` is still active on non-TEE hardware, while preserving fail-closed rejection whenever `requires_attestation = true` (deferred to Phase 3 hardware TPM/TEE attestation).
3. **Subprocess & Coupling Assumptions That Phase 2-A Must Eliminate:**
   - **FD-Drop `Command::new` Execution Race (`providers.rs:1790-1820`):** `SimulatedWorkloadRuntime` verifies `entry_file` via `O_NOFOLLOW`, drops the descriptor, and calls `Command::new(&target).current_dir(&spec.staging_dir).env_clear()`, creating a host-path TOCTOU race and zero sandbox containment.
   - **Flat Staged Directory Assumption:** `stage_verified_payloads` copies capsule payloads directly into a single flat directory `staging/stage-*` rather than assembling an OCI bundle (`config.json` + read-only `rootfs/` + private scratch mounts).
   - **Executable Metadata vs Rootfs:** Phase 1 checks `(meta.permissions().mode() & 0o111) != 0` on a standalone host binary (`bin/demo-workload`) and sets executable permission only on `entrypoint` or `application/x-sh`. Real OCI workloads require an entire filesystem layout (or ELF + minimal runtime libs / static binary + mounted model weights inside `rootfs/`), plus non-root UID/GID mapping and read-only rootfs guarantees.
   - **Unbounded Subprocess Stdout Buffer:** `Command::output()` buffers child `stdout`/`stderr` in heap memory without a byte cap (`TA-4` memory exhaustion vector against `oort-cp` if a container prints gigabytes of logs).
   - **Synchronous `L1` Lock Hold & Missing Pre-Execution Journal:** `deploy_capsule_locked` holds exclusive `L1` for the entire duration of `deploy_and_run` and writes **no** disk journal prior to launching the workload. An abrupt kill (`SIGKILL`) of `oort-cp` mid-workload can orphan child/container state without recovery cleanup or pre-metering tracking.
   - **`min_memory_mb` Overload Risk:** In `nsep-exec-req/v2`, `min_memory_mb` specifies **minimum required host/runtime capacity** (`max_enforceable_mb >= min_memory_mb`), **not** an upper cgroup `memory.max` bound! Phase 2 must separate **minimum required memory reservation/capacity** from **enforced upper container `memory.max` limit** cleanly.
   - **Hardcoded Synthetic Units (`control_plane.rs:831-832`, `providers.rs:1862`):** `SimulatedWorkloadRuntime` returns `synthetic_usage_units: 10`, logged under `"synthetic_demo_runs"`. Real OCI execution should preserve truthful synthetic run accounting unless trusted wall-clock/compute metrics are established, never falsifying GPU/token metrics.

---

## 2. Architecture Selection (`ADR 0003` Summary)

Per [ADR 0003](file:///data/data/com.termux/files/home/docs/ADR/0003-oci-runtime-integration.md), OORT selects **Option B: Direct Rootless OCI Runtime Engine Integration (`OciRuntimeAdapter`)**, using **`crun`** as the primary reference OCI engine and maintaining OCI CLI compatibility with **`runc`** (`state`, `create`, `start`, `kill`, `delete`).

Why **Option B** over **Option A (`containerd` + Shim v2 + `containerd-client`)**:
- Zero persistent background daemon (`containerd`), zero `rootlesskit`/`slirp4netns` helper stack in offline default-deny mode, and single source of truth for enclave files/state.
- Eliminates async gRPC stack bloat (`tokio`, `tonic`, `prost`, `containerd-client v0.9.0`) and `protoc` build requirements, keeping `nsep-core` synchronous, minimal, and compatible with Rust `1.88` + strict `cargo-audit`/`cargo-deny`.
- Supports a two-step **`oci create` -> kernel state verification -> `oci start`** gate before workload code runs `execve`.

---

## 3. Target Runtime Integration Architecture

### 3.1 Modular Component Breakdown

The runtime layer introduces a new feature-gated/Linux-qualified module `nsep_core::oci_runtime` (strictly keeping `SimulatedWorkloadRuntime` intact for Phase 1 regression tests and non-Linux unit verification):

```mermaid
flowchart TB
    CP["Control Plane\n(control_plane.rs)"] -->|"Verified DeploymentSpec +\nOciProfile"| AD["OciRuntimeAdapter\n(implements WorkloadRuntime)"]
    AD --> PROBE["HostCapabilityProbe\n(Fail-closed OS/kernel/cgroup/userns/seccomp)"]
    AD --> BIN["RuntimeBinaryVerifier\n(Absolute pinned path, O_NOFOLLOW,\nSHA-256 digest + version check)"]
    AD --> JRN["RuntimeExecutionJournal\n(PendingExecutionTx under L1)"]
    AD --> BLD["RootfsAssembler & OciBundleBuilder\n(0o700 bundle, read-only rootfs, config.json)"]
    AD --> DRV["OciEngineDriver\n(crun / runc CLI + bounded pipes + timeout)"]
    DRV -->|"1. create (exec.fifo paused)"| VER["PreStartVerifier\n(/proc/pid/ns, cgroup.controllers, ro mount)"]
    VER -->|"2. start (execve)"| MON["ContainerMonitor\n(bounded stdout/stderr, timeout, poststart verify)"]
    MON -->|"3. stop / kill / delete"| CLN["OrphanReaper & BundleCleaner\n(remove_dir_tree_nofollow + oci delete)"]
```

1. **Runtime Discovery & Binary Verification (`RuntimeBinaryVerifier`, implemented in `P2A-M1`):**
   - Never resolves `crun` or `runc` via mutable `$PATH` lookup at probe or deploy time.
   - Accepts an explicit absolute runtime path from enclave configuration/CLI, validates ancestor symlinks via `check_no_intermediate_user_symlinks` + `open_regular_file_path_nofollow`, checks owner (`UID 0` or current effective UID) and permissions (`(mode & 0o022) == 0`, executable bit present, parent directory non-group/world-writable), hashes the opened executable in 64 KiB chunks against an enterprise-pinned SHA-256 digest, and ONLY when the digest pin matches interrogates `<bin> --version` with `env_clear()`, null `stdin`, bounded pipes (`16 KiB`), and finite timeout (`crun >= 1.8.0` or `runc >= 1.1.0`). When no trusted pin is supplied (`expected_sha256: None`), reports `ConfiguredUnverified` without executing the binary, and always attaches a TOCTOU note requiring pre-launch revalidation in `P2A-M2`/`P2A-M3`.
2. **Host Capability Detection (`HostCapabilityProbe`, implemented in `P2A-M1`):**
   - Assesses OS/arch/Android-Termux, kernel release (`>= 5.13`), user namespaces + `/etc/subuid`/`/etc/subgid` + explicit helper binaries (`newuidmap`/`newgidmap`), unified cgroup v2 (`cpu`/`memory`/`pids` + optional transient child cgroup cleanup), netns procfs indicator, seccomp filter availability, and `--state-dir` (`0o700`, non-symlink, local filesystem) security. Produces a typed `HostCapabilityReport` (`host_kernel_prerequisites_met()`, `host_prerequisites_satisfied()` — active runtime enforcement stays `ConfiguredUnverified` until `P2A-M3`/`P2A-M5`).
3. **OCI Bundle & Rootfs Assembler (`RootfsAssembler` & `OciBundleBuilder`):**
   - Materializes an enclave-private bundle directory `<enclave_dir>/staging/oci-<exec_id>/` created via `create_private_temp_dir_nofollow` (`0o700` at creation time) containing:
     - `rootfs/`: Assembled cleanly from verified staged payloads (`bin/`, `lib/`, `weights/`, etc.) with `0o755`/`0o555`/`0o444` mapped ownership compatible with the container UID, mounted **read-only** (`root.readonly = true`).
     - `config.json`: Generated using pure-Rust OCI Runtime Spec v1 structs (`oci-spec` `runtime` feature or canonical typed `serde_json` schema) with zero host env inheritance, explicit UID/GID mappings, minimal devices, strict `mounts`, `linux.resources`, `noNewPrivileges: true`, dropped capabilities, and explicit `linux.seccomp` allowlist.
     - Optional scratch `tmpfs` (e.g. `/tmp`, bounded size `size=64m,nodev,nosuid,noexec` or explicit `nosuid,nodev`) only when declared by policy.
4. **OCI Engine Driver (`OciEngineDriver`):**
   - Drives `<runtime_bin> --root <enclave_oci_state_dir> --cgroup-manager=systemd` (or validated `cgroupfs` fallback if rootful/explicitly allowed by policy, **never** `--cgroup-manager=disabled` when resource limits are required!):
     1. `create --bundle <bundle_dir> --pid-file <bundle_dir>/container.pid <container_id>`
     2. Read `<bundle_dir>/container.pid` + invoke `state <container_id>`
     3. Execute `PreStartVerifier` (inspect `/proc/<pid>/ns/*`, `/proc/<pid>/mountinfo`, `/proc/<pid>/cgroup`, host cgroup limit files)
     4. `start <container_id>`
     5. Monitor completion / enforce execution timeout (`kill -TERM`, grace period, `kill -KILL`) while draining bounded stdout/stderr pipes (`max_output_bytes`, e.g., 1 MiB) and sampling `/proc/<pid>/status` (`NoNewPrivs`, `Seccomp`, `CapEff`)
     6. `delete --force <container_id>` (or `kill` + `delete` on error/timeout) and sync.
   - Emits `StructuredRuntimeEvent` trace records (containing timestamps/monotonic step, state transition, container ID, non-secret verification observations — **never** keys or workload stdin/weights).

### 3.2 API Evolution & Compatibility with Existing NSEP Traits

- **Preserve `WorkloadRuntime` Without Breaking Phase 1 Tests:**
  - `SimulatedWorkloadRuntime` continues implementing `WorkloadRuntime` cleanly for unit/integration and non-Linux hosts (`SimulationPolicy::RequireSimulated` / `AllowSimulated`).
  - `OciRuntimeAdapter` implements `WorkloadRuntime` (reporting `RuntimeSimulationKind::NonSimulated`, `attestation: None` in Phase 2 until Phase 3 TPM/TEE, verified `NetworkIsolationCapability`, and verified `MemoryEnforcementCapability`).
- **Additive OCI Resource / Profile Contract (Protecting `nsep-exec-req/v2`):**
  - Existing `ExecutionRequirements` (`"nsep-exec-req/v2"`) keeps `min_memory_mb`, `network_isolated`, `requires_attestation`, `simulation_policy`, and `entrypoint` untouched so Phase 1 capsules validate cleanly.
  - Phase 2-A defines `nsep-exec-req/v3` (`OciExecutionProfile` in [`manifest.rs`](file:///data/data/com.termux/files/home/crates/nsep-core/src/manifest.rs), implemented in `P2A-M1`) enforcing strict serialization boundaries (`"oci_profile"` wire key forbidden in `v2`, mandatory non-null in `v3`, `RequireSimulated` forbidden in `v3`, and `SimulatedWorkloadRuntime` rejects any `v3` `oci_profile`) with bounded fields:
    - `max_memory_mb: u64` (`1..=1_048_576`, `>= min_memory_mb`, overflow-checked `i64` bytes for cgroup `memory.max`)
    - `cpu_quota_us: u64`, `cpu_period_us: u64` (bounded CFS `cpu.max` parameters: period `1_000..=1_000_000`, quota `1_000..=64_000_000`)
    - `max_pids: u64` (`1..=65_536` for `pids.max`)
    - `readonly_rootfs: bool` (must be `true` in Phase 2-A baseline)
    - `writable_tmpfs_mb: u64` (`0..=min(65_536, max_memory_mb)` for bounded `/tmp` `tmpfs`)
    - `max_execution_seconds: u64` (`1..=86_400` bounded wall-clock timeout)
    - `seccomp_profile: SeccompProfile` (closed enum `StrictAllowlist`; `"unconfined"`/unknown variants rejected at deserialization)
  - **Enclave Policy Floor Rule:** If a manifest uses legacy `nsep-exec-req/v2` and targets `OciRuntimeAdapter`, enclave defaults apply fail-closed ceilings (strict seccomp, `pids.max = 64`, `readonly_rootfs = true`, `network_isolated` enforced per manifest, `max_memory_mb = max(min_memory_mb, enclave_default_cap)`), **never** relaxed defaults.

### 3.3 Trust Boundaries & Locking Interaction

- **Zero Key Exposure:** Neither `OciBundleBuilder` nor `OciEngineDriver` receives `TrustStore`, `LocalSoftwareKeyProvider`, `LocalSoftwareEnclaveIdentityProvider`, or `AntiRollbackStore` handles. The container only sees verified read-only payloads under `rootfs/` and non-secret `OORT_APP_ID` / `OORT_CAPSULE_DIGEST` env metadata.
- **Locking Hierarchy Preservation (`TsLock(0) -> L1(1) -> L2/Capsule(2) -> L3(3)`):**
  - Initial Phase 2-A **single-shot execution (`deploy_capsule_locked`)** executes inside existing exclusive `L1 enclave.lock` ownership (preventing concurrent `import`, `deploy`, `rotate_identity`, or `recover` during container execution and cleanup).
  - **Planned Lock-Hold Narrowing (Milestone `P2A-M6` / Pre-Execution WAL):** Holding `L1` continuously across long AI inference workloads stalls other app deployments in the same enclave. Once `PendingExecutionTx` + per-scope execution state (`deployments/<scope_id>.exec_tx.json`) and orphan reaping are verified under `L1`, OORT can transition to a **3-phase split transaction** (`L1 Exclusive`: pre-exec verify + persist `PendingExecutionTx` + `oci create` + prestart inspect + `oci start` -> **release `L1`/`TsLock`** while `ContainerMonitor` waits on the specific isolated `<container_id>` -> **re-acquire `L1 Exclusive`**: verify exit status, `oci delete`, record metering `L1 -> L2 -> L3`, commit activation `PendingActivationTx`, remove `PendingExecutionTx`) — **provided** any concurrent `rotate_identity` or conflicting scope operation checks active `PendingExecutionTx` journals first! Both designs preserve global lock order (`TsLock -> L1 -> L2 -> L3`) with zero lock inversion.

---

## 4. Isolation Security Contract (4-Layer Assurance Model)

Per Design Gate Section 4, OORT strictly distinguishes four assurance levels for **every** mechanism before execution:

1. **Configuration Requested (`Config`):** What `ExecutionRequirements` / `OciExecutionProfile` + enclave policy ask for in `config.json`.
2. **Runtime Supported (`Runtime`):** Whether the inspected `crun`/`runc` binary version understands and implements the OCI spec field.
3. **Host Available (`Host`):** Whether the running Linux kernel, user namespaces, cgroup v2 controllers, and systemd session delegation actually provide the primitive.
4. **Enforced & Verified (`Verified`):** Kernel-observable evidence inspected live on the container (`Created` pre-start gate and/or `Running` / behavioral qualification checks) proving the constraint took effect.

> [!IMPORTANT]
> **Only Layer 4 (`Verified`) satisfies a manifest requirement where `requires_*` / enforcement is mandatory.** Having a field present in `config.json` (Layer 1) **never** counts as proof of enforcement. Simulated runtime capabilities (`SimulatedWorkloadRuntime`) are permanently prevented from asserting Layer 2–4 OCI enforcement via `RuntimeCapabilities` checks (`deploy_capsule_locked:711` and `validate_runtime_capabilities_for_requirements`).

### Summary of Security Controls

| Domain | Enforced OCI Configuration Baseline | Pre-Start / In-Flight Verification Target |
| :--- | :--- | :--- |
| **Filesystem** | `root.readonly = true`; `pivot_root` into `0o700` staging `rootfs/`; NO arbitrary host bind mounts; optional bounded `tmpfs` `/tmp` (`nosuid,nodev,noexec`, size-capped); only approved persistent volumes read-only or explicitly scoped & `O_NOFOLLOW`-verified; `rootfs/proc`, `/sys` (`ro`), `/dev` (`nosuid,strictatime,mode=755,size=65536k`), minimal safe `/dev/{null,zero,full,random,urandom,tty}` | Verify bundle `rootfs` free of symlinks escaping bundle (`RootfsAssembler`); during `Created`, inspect `/proc/<pid>/mountinfo` root `/` options include `ro` and no forbidden host binds exist |
| **Process & Privileges** | Dedicated unprivileged mapped UID/GID (non-root container user inside user namespace or explicitly mapped non-0 UID); `process.noNewPrivileges = true`; `process.capabilities` empty (`bounding`, `effective`, `inheritable`, `permitted`, `ambient` = `[]`); private `pid`, `ipc`, `uts`, `mount`, `user`, `cgroup` namespaces; masked `/proc/{kcore,keys,latency_stats,timer_list,sched_debug,scsi}` & readonly `/proc/{asound,bus,fs,irq,sys,sysrq-trigger}` | During `Created`, verify `/proc/<pid>/ns/{pid,mnt,ipc,uts,user,cgroup}` inode != host `/proc/1/ns/*` and `uid_map`/`gid_map` strictly scoped (`size = 1` or bounded unprivileged map); during `Running` / qualification test, verify `/proc/<pid>/status` shows `NoNewPrivs: 1` and `CapEff: 0000000000000000` |
| **Network** | When `network_isolated = true`: dedicated private `net` namespace (`{ "type": "network" }`) with NO `path`, NO veth/bridge attachment, NO `slirp4netns`, loopback only (`127.0.0.1`/down) — zero host network sharing | During `Created`, verify `/proc/<pid>/ns/net` inode != host `/proc/1/ns/net` AND verify no non-loopback network interfaces exist; behavioral probe verifies `socket(AF_INET)` `connect()` fails (`ENETUNREACH`) |
| **Resources (cgroups v2)** | Dedicated systemd scope / cgroup v2 hierarchy: `memory.max` + `memory.swap.max = 0` (prevent swap evasion!), `cpu.max` (`quota`/`period`), `pids.max` (default `<= 64`, fork-bomb prevention), ephemeral `tmpfs` `size=` cap | During `Created`, verify `/proc/<pid>/cgroup` belongs to expected OORT slice/scope and read `memory.max`, `memory.swap.max`, `pids.max`, `cpu.max` directly from `/sys/fs/cgroup/...` confirming written kernel values match policy! Abort before `start` if `!= expected` |
| **System Calls (`seccomp`)** | Explicit OCI `linux.seccomp` **allowlist** (`defaultAction: "SCMP_ACT_ERRNO"`, matching Docker/Podman/containerd conservative baseline excluding dangerous syscalls like `bpf`, `kexec_load`, `ptrace`, `mount`, `umount2`, `setns`, `unshare`, `clone(CLONE_NEWUSER)` inside container, `keyctl`, `add_key`, `request_key`, `io_uring_setup`, `userfaultfd`, `perf_event_open`), explicit target arch (`SCMP_ARCH_X86_64` / `SCMP_ARCH_AARCH64`) | **Honesty Constraint:** Because `runc`/`crun` apply `seccomp` + `PR_SET_NO_NEW_PRIVS` immediately *after* `exec.fifo` unblocks in `start` (before workload `execve`), `config.json` presence alone is **not** proof. Preflight verifies host kernel `CONFIG_SECCOMP` + `CONFIG_SECCOMP_FILTER` (`Seccomp: 0/2` probe capability); `Running` check / `poststart` hook checks `Seccomp: 2` in `/proc/<pid>/status`; Linux qualification tests directly invoke blocked syscalls inside synthetic containers and assert `EPERM`/`ENOSYS`! |

---

## 5. Fail-Closed Host Capability Detection

Before deploying any non-simulated OCI capsule, `HostCapabilityProbe` builds a structured [`HostCapabilityReport`](file:///data/data/com.termux/files/home/docs/PHASE_2/RUNTIME_CAPABILITY_MATRIX.md) using the four-state lattice per capability:
- **`Unsupported`:** Architecture/OS permanently cannot support the capability (e.g., Windows, macOS, Android/Termux lacking Linux cgroups v2 / namespaces).
- **`Unavailable`:** Linux kernel feature, cgroup controller, delegation, or runtime binary is absent or disabled on this host right now.
- **`ConfiguredUnverified`:** System configuration files appear set, or OCI `config.json` specifies it, without runtime/kernel verification yet.
- **`Verified`:** Kernel/sysfs/procfs/probe check confirmed active enforcement capability on this host.

### Minimum Host Probes Checked Prior to Runtime Admission
1. **OS & Architecture (`uname`):** Must be Linux (`x86_64` or `aarch64`); Android (`target_os = "android"` / Termux) explicitly fails closed (`Unsupported`).
2. **Kernel Version & `seccomp`:** Kernel `>= 5.11` recommended for rootless overlay/idmap ergonomics (`>= 5.4` minimum if pure directory rootfs); verify `/proc/self/status` exposes `Seccomp:` and seccomp BPF filter creation (`Seccomp_filters:` support) is enabled in the kernel.
3. **User Namespaces & UID/GID Mapping:** Verify `/proc/sys/kernel/unprivileged_userns_clone` (if present, `== 1`) and `user.max_user_namespaces > 0`, and check `/etc/subuid`/`/etc/subgid` + `newuidmap`/`newgidmap` availability if multi-UID rootless ranges are configured (single-UID `uid=host_uid -> container_uid=0` or unprivileged UID requires no `/etc/subuid` when single-mapped, documented carefully!).
4. **Cgroup v2 Unified Hierarchy & Systemd Delegation:** Verify `/sys/fs/cgroup/cgroup.controllers` exists (pure cgroup v2; reject legacy cgroup v1 / hybrid unless explicitly verified) and verify the active user scope/session delegates `memory`, `cpu`, and `pids` controllers (`Delegate=yes` in `user@.service` slice + readable `/sys/fs/cgroup/.../cgroup.controllers` + writable child cgroup creation probe!).
5. **Network Isolation:** Verify unsharing `CLONE_NEWNET` inside a user namespace succeeds (`Unavailable` if disabled).
6. **OCI Runtime Binary & State Directory Security:** Verify `<runtime_bin>` (`crun` / `runc`) passes no-symlink, non-world-writable, optional pinned SHA-256 digest, and `--version` floor checks; verify state root (`$XDG_RUNTIME_DIR/oort-oci` or explicit `<enclave_dir>/oci-state`) is a regular non-symlink `0o700` directory on a local POSIX filesystem (`flock`/`O_NOFOLLOW`-safe).

**No Silent Downgrade Rule:** If `ExecutionRequirements` demands `network_isolated = true`, `max_memory_mb > 0`, `max_pids > 0`, or `SeccompPolicyKind::StrictAllowlist`, and ANY prerequisite probe reports `Unsupported`, `Unavailable`, or only `ConfiguredUnverified` when `Verified` is required, `OciRuntimeAdapter::capabilities()` reports `None` / `UnenforceableOrUnknown` / non-ready state so deployment **fails closed before bundle creation or container execution**.

> [!WARNING]
> **Platform Qualification Boundary:** Local development on **Android / Termux (`aarch64-linux-android`)** runs inside Android Bionic/SELinux without systemd, delegated cgroups v2, or standard OCI runtime qualification. Android/Termux test passes prove **zero** OCI runtime security. All Phase 2-A runtime security guarantees must be qualified in a dedicated **Linux qualification environment** (Ubuntu/Debian/RHEL Linux kernel with cgroup v2 + systemd user delegation + `crun`/`runc`).

---

## 6. NSEP Lifecycle, Metering & Activation Consistency

### Current Ordering & Crash Vulnerability Gap
In [`deploy_capsule_locked`](file:///data/data/com.termux/files/home/crates/nsep-core/src/control_plane.rs#L810-L845):
1. `runtime.deploy_and_run(&spec)` executes the workload.
2. `ledger.record_event_under_enclave_lock(...)` appends the usage event and advances metering `AntiRollbackStore`.
3. `commit_activation_internal_locked(...)` writes `PendingActivationTx`, advances release `AntiRollbackStore`, persists `ActiveDeploymentRecord`, and deletes `PendingActivationTx`.

With **real OCI workloads** (which may have side effects, consume real compute time, or run longer than milliseconds):
- **Guaranteed Delivery Model:** Because a physical crash / power loss / `SIGKILL` can strike *after* the container completes real work (`exit_code == 0`) and *before* `UsageLedger` appends its record, true hardware-free **exactly-once execution across abrupt power failure is physically impossible**. OORT honestly guarantees **At-Least-Once Execution Before Commit (Crash-Consistent Metering & Activation Commit Thereafter)**, paired with explicit pre-execution journaling to minimize duplicate runs and prevent orphaned containers:
  1. **Pre-Execution Journal (`PendingExecutionTx`):** Before invoking `oci create`, persist `<enclave_dir>/deployments/<scope_id>.exec_tx.json` atomically (`write_atomic_noclobber_nofollow` + `fsync`), recording `container_id` (unique per attempt, e.g. `oort-<scope16>-<nonce16>`), `capsule_digest`, `release_sequence`, `enclave_identity_generation`, `identity_public_key_sha256`, `runtime_id`, `bundle_dir`, and `created_state` phase.
  2. **Deterministic Identity & Digest Binding:** Label / store `capsule_digest`, `scope_id`, and `execution_tx_id` inside OCI bundle annotations/metadata and bind `container_id` strictly to `PendingExecutionTx` so recovery can never attach to or confuse a container from another capsule/enclave generation.
  3. **Interrupt During `Creating` / `Created` / `Running` (`oort-cp` `SIGKILL`):**
     - On next `deploy`, `import`, `update`, or `recover_active_deployment`:
       - Step 1: Check `PendingEnclaveRotationTx` (`TrustStore`-verified) & `PendingActivationTx` (`RR-008` identity-checked).
       - Step 2: Check `PendingExecutionTx`. Query `oci state <container_id>`!
       - If container still exists (`creating` / `created` / `running`): **abort/terminate** cleanly (`oci kill <id> KILL`, wait, `oci delete --force <id>`), remove `bundle_dir` via `remove_dir_tree_nofollow`, and mark recovery outcome explicitly (`aborted_uncommitted: true`, operator explicitly decides whether to retry `deploy`). **Never silently launch a second overlapping container while an orphan for the same scope is live!**
       - If container already exited (`stopped`, `exitCode` observable only if runtime/shim retained status or shimless wait lost status): `oci delete --force <id>`, clean bundle, and fail/report clearly that prior execution interrupted before metering commit so operators can reconcile safely before retry.
  4. **Interrupt After Container Exit + Metering Before Activation (`PendingActivationTx` boundary):** Already verified cleanly in Phase 1 (`workstream_d_metering_before_activation_crash_preserves_floor_and_at_least_once_semantics`): usage event stays committed in `UsageLedger`, `min_release_sequence` stays uncommitted until recovery/retry, and retry creates a new run + metering event + commits activation cleanly (`At-Least-Once`).
  5. **Idempotent Already-Active Same-Digest Deployment (`commit_activation_internal_locked:2372`):** Remember in Phase 1 `deploy_capsule` executes the workload every time `deploy` is called even if `capsule_digest` matches `ActiveDeploymentRecord` (because `deploy` is an imperative execution command, unlike `import`!). Any Phase 2 service mode or idempotent "ensure-active without re-running" mode must be exposed explicitly rather than silently skipping `deploy`.

---

## 7. Next Steps Inside Phase 2

1. Complete architecture review of all 7 design-gate deliverables (`docs/ADR/0003-oci-runtime-integration.md` + `docs/PHASE_2/*`).
2. Establish a dedicated **Linux qualification runner/VM** (e.g., Ubuntu/Debian Linux CI runner or local QEMU/Linux VM with cgroups v2 + `crun` installed — **not** Termux/Android).
3. Implement Milestones **`P2A-M1` through `P2A-M7`** strictly incrementally per [IMPLEMENTATION_MILESTONES.md](file:///data/data/com.termux/files/home/docs/PHASE_2/IMPLEMENTATION_MILESTONES.md), keeping AEAD payload encryption (`Phase 2-B`), SBOM/in-toto verification (`Phase 2-C`), and Policy Engine (`Phase 2-D`) isolated in subsequent phases.
