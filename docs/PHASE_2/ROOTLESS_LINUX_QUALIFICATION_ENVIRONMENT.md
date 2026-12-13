# OORT Phase 2-A: Rootless Linux Qualification Environment Specification (`P2A-M5`)

**Product:** OORT (by NECTRRA) | **Milestone:** `P2A-M5` (Real Linux Kernel Behavioral Qualification)  
**Target CI Workflow:** [`.github/workflows/oci-linux-qualification.yml`](file:///data/data/com.termux/files/home/.github/workflows/oci-linux-qualification.yml)  
**Provisioning Script:** [`scripts/prepare-rootless-linux-qual-vm.sh`](file:///data/data/com.termux/files/home/scripts/prepare-rootless-linux-qual-vm.sh)

---

## 1. Why Existing Hosts Could Not Execute `P2A-M5`

Empirical inspection on `2026-12-13` established that **neither** available host satisfies rootless OCI kernel prerequisites without tampering or switching to rootful mode:

1. **Local Execution Host (Android 14 / Termux `aarch64-linux-android`, Kernel `5.15.206`):**
   - Lacks upstream systemd, cgroup v2 user delegation (`cpu`/`cpuset` split on cgroup v1 + `/uid_10204`), `crun`, `runc`, and KVM (`/dev/kvm` absent). `oort-cp runtime check` reports **`UNSUPPORTED`**.
2. **GitHub-Hosted `ubuntu-latest` (`Linux 7.0.0-1020-azure` `x86_64`, Runs `49114428094` / `49116537832`):**
   - `crun 1.21.0` verifies cleanly against SHA-256, **but** the runner process runs inside `/system.slice/hosted-compute-agent.service` (non-writable child cgroup: `Permission denied (os error 13)`, `DBUS_SESSION_BUS_ADDRESS=unset`, `cgroups_v2 = unavailable`) with `kernel.apparmor_restrict_unprivileged_userns = 1`.
   - Zero self-hosted runners are registered on `AdityaDevXYZ/Oort` (`total_count: 0`).

Switching tests to `sudo crun` or globally disabling AppArmor is explicitly prohibited. Therefore, genuine qualification requires provisioning an **isolated Linux VM**.

---

## 2. Reproducible Qualification Host Specification

| Requirement | Exact Specification | Enforcement / Verification Check |
| :--- | :--- | :--- |
| **Linux Distribution** | Ubuntu `24.04 LTS` (Noble) or Debian `12` (Bookworm) / `13` (Trixie) | Dedicated disposable VM only (`ID=ubuntu\|debian`) |
| **Architecture** | `x86_64` (`amd64`) primary or `aarch64` (`arm64`) | Matches `bundle.rs` target seccomp architectures (`SCMP_ARCH_X86_64` / `SCMP_ARCH_AARCH64`) |
| **Linux Kernel** | `>= 5.13` (recommended `>= 6.8` for full rootless userns + cgroup v2 PSI/memory/pids) | `uname -r` inspected by `HostCapabilityProbe` |
| **Cgroup Hierarchy** | Pure unified **cgroup v2** (`cgroup2` mounted at `/sys/fs/cgroup`) | `/sys/fs/cgroup/cgroup.controllers` lists `cpu`, `memory`, `pids` |
| **Systemd User Delegation** | `/etc/systemd/system/user@.service.d/oort-delegate.conf` setting `Delegate=cpu memory pids io` | `cat /sys/fs/cgroup/user.slice/user-<UID>.slice/user@<UID>.service/cgroup.controllers` includes `cpu memory pids` |
| **Lingered User Session** | Dedicated non-root user `oort-qual` with `loginctl enable-linger oort-qual` and active `dbus-user-session` (`$XDG_RUNTIME_DIR/systemd/private` + `$XDG_RUNTIME_DIR/bus`) | Runner/shell must be inside `user.slice`, NEVER `/system.slice/...` |
| **Unprivileged Userns** | `user.max_user_namespaces > 0`, `kernel.unprivileged_userns_clone != 0` (when sysctl exists), `/etc/subuid` & `/etc/subgid` populated (`100000:65536`), root-owned `newuidmap`/`newgidmap` | Checked by `HostCapabilityProbe` |
| **Narrow AppArmor Scope (Ubuntu 24.04+)** | Keep `kernel.apparmor_restrict_unprivileged_userns = 1` enabled host-wide; add **narrow** binary-specific `userns,` AppArmor profile ONLY for pinned `$(readlink -f /usr/bin/crun)` (and `/usr/bin/runc` if installed) | `/etc/apparmor.d/oort-crun-rootless` loaded via `apparmor_parser -r` |
| **OCI Primary Runtime (`crun`)** | Upstream distro `/usr/bin/crun >= 1.8.0` owned by `uid=0`, non-symlink (or resolved via `readlink -f`), mode `0755`, parent dir `/usr/bin` (`0755`, `uid=0`), pinned by SHA-256 | `RuntimeBinaryVerifier` fails closed if digest mismatches or binary is group/world-writable |
| **OCI Secondary Runtime (`runc`, Optional)** | Upstream distro `/usr/bin/runc >= 1.1.0` meeting identical ownership/pin rules (`T-OCI-15`) | Optional compatibility verification under `OORT_OCI_QUAL_RUNC_BIN` / `_SHA256` |
| **Build & Probe Toolchain** | `gcc` (or `cc`) + `libc6-dev` (providing `libc.a` for `-static` probe compilation), Rust `>= 1.88` | Required for `compile_static_probe_once()` in `oci_linux_qualification_p2a_m5.rs` |
| **Private State Directory** | Dedicated non-symlink directory (`0o700`) on local POSIX filesystem (`ext4` / `xfs`, NOT NFS/SMB) | Verified by `HostCapabilityProbe` and `OciEngineDriver` |

---

## 3. Isolated VM Provisioning Script & Scope Boundaries

Inside a freshly booted, dedicated Debian/Ubuntu Linux qualification VM, run:

```bash
sudo ./scripts/prepare-rootless-linux-qual-vm.sh --confirm-dedicated-vm --user oort-qual --with-runc
```

### Operator Assertion vs. Proof of Disposability

- `--confirm-dedicated-vm` is strictly a **manual operator assertion** confirming that the host is an isolated, disposable single-purpose VM. It provides **no** technical, hypervisor, or cryptographic proof of VM isolation or disposability; the operator must independently establish host isolation and disposability before running the script.
- The script never executes OCI qualification itself, never runs `sudo crun`, never disables AppArmor globally (`kernel.apparmor_restrict_unprivileged_userns` stays intact), and aborts cleanly via an `EXIT` cleanup trap without overwriting conflicting existing configuration files.

### Exact Split of VM-Wide vs. User-Scoped Actions

| Scope | Concrete Changes Applied by `prepare-rootless-linux-qual-vm.sh` |
| :--- | :--- |
| **Entire Disposable VM (`[VM-WIDE]`)** | 1. Installs distro tooling via `apt-get` (`crun`, `uidmap`, `dbus-user-session`, `systemd-container`, `gcc`, `libc6-dev`, `jq`, `curl`, optional `apparmor-utils`, optional `runc`).<br>2. Installs `/etc/systemd/system/user@.service.d/oort-delegate.conf` setting `Delegate=cpu memory pids io` across systemd `user@.service` instances (preserving identical config; aborting on conflicting existing config).<br>3. When `kernel.apparmor_restrict_unprivileged_userns=1` and no existing AppArmor profile attaches to the resolved binary, installs narrow binary-scoped `/etc/apparmor.d/oort-{crun,runc}-rootless` (`userns,` only) while keeping global restriction enabled and refusing to overwrite unrelated profiles. |
| **Dedicated User Only (`[USER:oort-qual]`)** | 1. Creates or validates non-root user `oort-qual` (`uid >= 1000`, refusing `root`/system accounts).<br>2. Validates `/etc/subuid` and `/etc/subgid` for overlaps, undersized blocks (`< 65536`), asymmetric state, numeric UID collisions, or malformed entries; preserves a valid allocation or assigns the lowest non-overlapping `65,536`-ID block `>= 100000` absent from both tables.<br>3. Enables systemd linger (`loginctl enable-linger oort-qual`) and verifies delegated `cpu`, `memory`, and `pids` controllers under `user@<UID>.service/cgroup.controllers`. |

### Additional Runtime & Environment Preflight Checks Inside the Script

- Verifies pure Linux `x86_64`/`aarch64`, PID 1 systemd, absence of Termux/Android and `hosted-compute-agent.service`, pure unified cgroup v2 (`cpu`/`memory`/`pids` in `/sys/fs/cgroup/cgroup.controllers` with zero hybrid cgroup v1 mounts), and kernel userns availability (`user.max_user_namespaces > 0`, `unprivileged_userns_clone != 0`).
- Verifies resolved non-symlink regular `/usr/bin/crun` (`>= 1.8`) and optional `/usr/bin/runc` (`>= 1.1`) are root-owned (`uid=0`), have no setuid/setgid or group/world-write bits (`mode & 06022 == 0`), reside in root-owned non-writable directories, and prints their exact pinned SHA-256 digests.

---

## 4. Exact Operator Preflight & Execution Commands

Log directly into a systemd user session as `oort-qual` (e.g. via SSH or `sudo machinectl shell oort-qual@` so `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, and `/proc/self/cgroup` live inside `user.slice`):

### Step 1: Preflight Verification

```bash
set -euo pipefail
CRUN_BIN="$(readlink -f /usr/bin/crun)"
CRUN_SHA="$(sha256sum "$CRUN_BIN" | awk '{print $1}')"
STATE_DIR="$(mktemp -d)"
chmod 700 "$STATE_DIR"

cargo run --locked -p oort-cp -- runtime check \
  --runtime-bin "$CRUN_BIN" \
  --runtime-sha256 "$CRUN_SHA" \
  --runtime-kind crun \
  --state-dir "$STATE_DIR" \
  --active-cgroup-probe \
  --strict \
  --json
```

All six prerequisite categories (`platform`, `cgroups_v2`, `runtime_state_dir`, `runtime_binary`, kernel indicators for `user_namespaces`/`network_namespaces`/`seccomp`) must report `host_prerequisites_satisfied: true`.

### Step 2: Execute Full Tier 3 Behavioral Suite (`T-OCI-01`..`T-OCI-16`)

```bash
OORT_OCI_QUAL_CRUN_BIN="$CRUN_BIN" \
OORT_OCI_QUAL_CRUN_SHA256="$CRUN_SHA" \
OORT_OCI_QUAL_CGROUP_MANAGER=systemd \
cargo test -p nsep-core \
  --test oci_linux_qualification_p2a_m5 \
  --locked -- --ignored --nocapture
```

To include the `runc` compatibility pass (`T-OCI-15`) in the same run:

```bash
RUNC_BIN="$(readlink -f /usr/bin/runc)"
RUNC_SHA="$(sha256sum "$RUNC_BIN" | awk '{print $1}')"

OORT_OCI_QUAL_CRUN_BIN="$CRUN_BIN" \
OORT_OCI_QUAL_CRUN_SHA256="$CRUN_SHA" \
OORT_OCI_QUAL_RUNC_BIN="$RUNC_BIN" \
OORT_OCI_QUAL_RUNC_SHA256="$RUNC_SHA" \
OORT_OCI_QUAL_CGROUP_MANAGER=systemd \
cargo test -p nsep-core \
  --test oci_linux_qualification_p2a_m5 \
  --locked -- --ignored --nocapture
```

---

## 5. Dedicated Self-Hosted GitHub Actions Runner & Workflow Model

### Mandatory Pre-Registration Conditions

Do **not** register a self-hosted runner until all of the following conditions are independently satisfied:

1. **Independently Verified Disposable VM:** Operator has verified that the host matches §2 inside an isolated single-purpose VM with zero shared secrets, unrelated repos, or multi-tenant workloads.
2. **Provisioned Non-Root `oort-qual` Session:** `oort-qual` (`uid >= 1000`) runs inside a lingered `user.slice` systemd session with delegated `cpu`, `memory`, `pids` controllers, verified non-overlapping `/etc/subuid`/`/etc/subgid`, and narrow binary AppArmor profiles (never root / UID 0).
3. **Ephemeral Single-Job Registration:** Install the GitHub Actions runner strictly as non-root `oort-qual` and register with `--ephemeral --labels linux,x64,oort-oci-rootless` (`self-hosted` is added automatically), tearing down / re-imaging the VM immediately after completion.

### Workflow Security & Input-Handling Model ([`.github/workflows/oci-linux-qualification.yml`](file:///data/data/com.termux/files/home/.github/workflows/oci-linux-qualification.yml))

1. **Zero Direct Shell Interpolation:** No `${{ inputs.* }}` expression appears inside any `run:` block. All `workflow_dispatch` inputs (`crun_path`, `crun_sha256`, `runc_path`, `runc_sha256`, `cgroup_manager`) are bound exclusively via step-level `env:` (`$CRUN_PATH`, `$CRUN_SHA256`, `$RUNC_PATH`, `$RUNC_SHA256`, `$CGROUP_MANAGER`) before entering shell validation.
2. **Strict Pre-Checkout Validation:** Step 1 rejects `uid == 0`, strips/checks control characters and newlines before regex checks (preventing multiline `grep` bypasses), requires canonical clean absolute paths (`^/[A-Za-z0-9._/+-]+$` without `..` traversal), requires strict 64 lowercase hex SHA-256 digests, rejects asymmetric `(RUNC_PATH, RUNC_SHA256)` pairs, and enforces `CGROUP_MANAGER` ∈ `{systemd, auto}`. `oort-cp runtime check --strict` and `RuntimeBinaryVerifier` then re-verify binary paths, ownership, modes, and pinned digests in Rust.
3. **Trigger & Privilege Restrictions:** `workflow_dispatch` only (`if: github.ref == 'refs/heads/main'`), forbidding PR/fork/schedule runs, `permissions: contents: read`, `persist-credentials: false`, and zero repository secrets exposed.

### CI Success vs. `crun` Qualification vs. Optional `runc` Compatibility

- **Normal Hosted CI (`security-ci.yml`)** emits **`STATIC CI PASSED — OCI TIER 3 QUALIFICATION NOT YET ESTABLISHED`** and proves static/Tier 1/2/supply-chain gates only — never Tier 3 Linux kernel enforcement.
- **Mandatory `crun` Qualification (`T-OCI-01`..`T-OCI-16`):** Only passing every mandatory `crun` test in `oci_linux_qualification_p2a_m5` allows the workflow to emit `MANDATORY CRUN TIER 3 QUALIFICATION COMPLETED`.
- **Optional `runc` Compatibility (`T-OCI-15`):** Supplying both `runc_path` and `runc_sha256` adds `oort-cp runtime check --strict --runtime-kind runc` and runs the optional `T-OCI-15` `runc` verification pass (`QUALIFIED`). When omitted, `OORT_OCI_QUAL_RUNC_*` stays unset and both the workflow summary and test log explicitly state that `runc` compatibility remains **`UNQUALIFIED`** (never silently implied).

---

## 6. Post-Qualification Cleanup

```bash
rm -rf /tmp/oort-p2am5-probe-build /tmp/oort_host_probe.json "${STATE_DIR:-}"
```

Verify zero lingering transient scopes or containers:

```bash
systemd-cgls --user-unit="user@$(id -u).service" || true
```
