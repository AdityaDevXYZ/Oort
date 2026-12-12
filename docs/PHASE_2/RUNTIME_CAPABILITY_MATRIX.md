# OORT Phase 2-A: Runtime Capability Matrix

**Role:** Distinguishes Requested Policy, Runtime Support, Host Kernel/Systemd Availability, and Kernel-Verified Enforcement (`ADR 0003`)  
**Rule:** Only **`Verified (L4)`** satisfies a mandatory security requirement during non-simulated deployment. A config entry in OCI `config.json` (`L1`) alone never satisfies enforcement.

---

## 1. Four-Layer Assurance States Used in Host Capability Probing

| Probe State | Meaning | Effect When Requirement Is Mandatory | Effect When Requirement Is Optional / Disabled |
| :--- | :--- | :--- | :--- |
| **`Unsupported`** | OS/platform permanently lacks primitive (e.g., Windows, macOS, Android/Termux) | **Fail Closed** before bundle creation / deployment | Non-simulated runtime remains disabled; `SimulatedWorkloadRuntime` requires `SimulationPolicy::RequireSimulated` / `AllowSimulated` |
| **`Unavailable`** | Linux host/kernel/systemd/binary missing feature or controller currently (e.g., cgroup v1, `Delegate=yes` missing, `crun` missing) | **Fail Closed** (`RuntimeError`) | Explicit policy decision; Phase 2-A fails closed if core baseline (userns/mount/readonly/seccomp) unavailable |
| **`ConfiguredUnverified`** | Config field written or host config file exists, but live kernel state has not yet been inspected | **Insufficient** to satisfy mandatory enforcement gate; runtime stays gated until verified | Diagnostic only |
| **`Verified`** | Live probe or container `Created`/`Running` inspection confirmed kernel enforcement active | **Permitted** to execute verified capsule | Cleared |

---

## 2. Mechanism & Runtime Comparison Matrix

| Security Mechanism | Phase 1 `SimulatedWorkloadRuntime` | Phase 2-A Direct `crun` (Rootless Primary) | Phase 2-A Direct `runc` (Rootless Compatible) | Future Option A `containerd` + Shim v2 (Deferred) | Verification Checkpoint & Method |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Execution Classification** | `Simulated` (`Command::new` host child) | `NonSimulated` (Linux OCI container) | `NonSimulated` (Linux OCI container) | `NonSimulated` (Daemon-managed OCI container) | `RuntimeCapabilities::simulation` parity check (`control_plane.rs:711`) |
| **Root Filesystem (`readonly`)** | Host staging dir (`rw` to owner) | Requested `root.readonly = true`; `crun` mounts + `pivot_root` `ro` | Requested `root.readonly = true`; `runc` mounts + `pivot_root` `ro` | Requested via `containerd` OCI spec + snapshotter (`ro`) | **L4 (`Created`):** `/proc/<pid>/mountinfo` root `/` has `ro` option; **Qual test:** write probe fails `EROFS` |
| **Host Filesystem Isolation** | None (full access to host paths readable by UID) | Isolated `mount` ns + `pivot_root` + zero arbitrary host binds | Isolated `mount` ns + `pivot_root` + zero arbitrary host binds | Isolated `mount` ns + snapshotter rootfs | **L4 (`Created`):** `/proc/<pid>/ns/mnt` != host & `/proc/<pid>/mountinfo` matches allowlist; **Qual test:** read `/etc/passwd` host sentinel fails |
| **Symlink Escape Prevention** | `open_regular_file_nofollow` staging copy, dropped FD before `exec` | `RootfsAssembler` uses `O_NOFOLLOW` + canonical relative path validation prior to `pivot_root` `ro` | Same bundle verification in `oort-cp` before `create` | Verified pre-ingest; `containerd` snapshotter manages layer extraction | **Unit/Integ:** symlink inside bundle rootfs rejected before `oci create` |
| **Unprivileged User / `userns`** | Runs directly as caller host UID | `linux.namespaces` `user` + `uidMappings`/`gidMappings` (`crun` native rootless handling) | `linux.namespaces` `user` + `uidMappings`/`gidMappings` (`newuidmap`/`newgidmap` for multi-ID) | `rootlesskit` wraps whole daemon + `runc`/`crun` | **L4 (`Created`):** `/proc/<pid>/ns/user` != host + `/proc/<pid>/uid_map` exact expected range |
| **Capabilities & `no_new_privileges`** | Inherits caller process cap bounding / privs | Empty `bounding`/`effective`/`inheritable`/`permitted`/`ambient`; `noNewPrivileges: true` | Same OCI `config.json` enforcement via `runc init` | Same via `containerd` spec | **L4 (`Running`/Hook + Qual test):** `/proc/<pid>/status` shows `NoNewPrivs: 1` & `CapEff: 0000000000000000` *(applied after `exec.fifo` unblocks at `start`, never assume at `Created`)* |
| **PID Isolation & Process Limits** | None (shares host PID namespace; unbounded forks) | `pid` namespace + cgroup v2 `pids.max` (default `<= 64`) | `pid` namespace + cgroup v2 `pids.max` | `pid` namespace + cgroup v2 `pids.max` | **L4 (`Created`):** `/proc/<pid>/ns/pid` != host & `/sys/fs/cgroup/.../pids.max` equals policy; **Qual test:** fork probe stops at `pids.max` |
| **Network Isolation (`network_isolated`)** | `NetworkIsolationCapability::None` | Dedicated empty `net` ns (no veth, no `slirp4netns`) | Dedicated empty `net` ns (no veth, no `slirp4netns`) | Dedicated `net` ns (must explicitly disable `slirp4netns` if `rootlesskit` runs!) | **L4 (`Created`):** `/proc/<pid>/ns/net` != host; `/proc/<pid>/net/dev` has only `lo`; **Qual test:** `connect()` returns `ENETUNREACH` |
| **Memory Hard Limit (`memory.max`)** | `UnenforceableOrUnknown` | Cgroup v2 `memory.max` + `memory.swap.max = 0` via delegated `--cgroup-manager=systemd` | Cgroup v2 `memory.max` + `memory.swap.max = 0` via `--systemd-cgroup` | Cgroup v2 via `--runc-systemd-cgroup` | **L4 (`Created`):** read `/sys/fs/cgroup/.../memory.max` & `memory.swap.max` == bytes; **Qual test:** allocation beyond `memory.max` triggers OOM kill (`exit 137`) |
| **CPU Limit (`cpu.max`)** | None | Cgroup v2 `cpu.max` (`quota period`) | Cgroup v2 `cpu.max` (`quota period`) | Cgroup v2 `cpu.max` | **L4 (`Created`):** read `/sys/fs/cgroup/.../cpu.max` matches configured quota/period; **Qual test:** CPU burn wall-clock throttled |
| **Seccomp Filtering** | None | Explicit `SCMP_ACT_ERRNO` allowlist in OCI `config.json` | Explicit `SCMP_ACT_ERRNO` allowlist in OCI `config.json` | Explicit `SCMP_ACT_ERRNO` allowlist in OCI `config.json` | **Preflight:** kernel seccomp enabled; **L4 (`Running`/Qual test):** `/proc/<pid>/status` `Seccomp: 2` & blocked syscall probe (`ptrace`/`bpf`) returns `EPERM`/`ENOSYS` |
| **Hardware Attestation (`requires_attestation`)** | `SimulatedOnly` (fails `requires_attestation = true`) | `None` in Phase 2-A (fails `requires_attestation = true`; runs `false` capsules safely) | `None` in Phase 2-A (same) | `None` (same until Phase 3) | `effective_assurance` + `validate_runtime_capabilities_for_requirements` (`control_plane.rs:735-788`) |
| **Payload Confidentiality at Rest** | Plaintext `payload/sha256/` | Plaintext in Phase 2-A (`AEAD` in separate Phase 2-B!) | Plaintext in Phase 2-A (`AEAD` in Phase 2-B) | Plaintext until Phase 2-B | Explicit `RR-011` / Phase 2-B boundary |

---

## 3. Qualification Requirements for Linux Target Hosts

A host reports `HostCapabilityReport::is_oci_qualified() == true` **only** if all baseline checks pass simultaneously:
1. `os == "linux"` and `arch in {"x86_64", "aarch64"}` (**Termux/Android rejected**).
2. Pure **cgroup v2** unified hierarchy mounted at `/sys/fs/cgroup` (`/sys/fs/cgroup/cgroup.controllers` exists).
3. Active systemd user session (`$XDG_RUNTIME_DIR` regular `0o700` dir) with **`cpu`**, **`memory`**, and **`pids`** present in user session `cgroup.controllers` (`Delegate=yes` configured) AND transient scope creation test passes.
4. Unprivileged user namespaces operational (`unshare(CLONE_NEWUSER | CLONE_NEWNET)` probe passes).
5. Kernel `seccomp` BPF support active (`prctl` / `/proc/self/status` `Seccomp` field present).
6. Configured `crun` (preferred, e.g. `>= 1.8`) or `runc` binary verified (`O_NOFOLLOW`, safe path ownership/permissions, pinned SHA-256 if configured, `--version` parsed cleanly).
