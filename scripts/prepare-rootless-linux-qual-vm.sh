#!/usr/bin/env bash
# Isolated dedicated-VM preparation script for OORT Phase 2-A Rootless Linux Qualification (P2A-M5).
#
# IMPORTANT TRUST BOUNDARY:
# - `--confirm-dedicated-vm` is ONLY a manual operator assertion; it is NOT technical or
#   cryptographic proof that this host is disposable or isolated. The operator must independently
#   verify that this machine is a dedicated single-purpose Linux VM before running this script.
#
# CONFIGURATION SCOPE SUMMARY:
# - [VM-WIDE] Installs distro packages (crun, uidmap, dbus-user-session, systemd-container, gcc, libc6-dev, etc.).
# - [VM-WIDE] Installs `/etc/systemd/system/user@.service.d/oort-delegate.conf` (Delegate=cpu memory pids io).
# - [VM-WIDE] When `kernel.apparmor_restrict_unprivileged_userns=1` and no existing profile covers the binary,
#             installs narrow binary-scoped `/etc/apparmor.d/oort-{crun,runc}-rootless` profiles while
#             keeping global AppArmor restrictions ENABLED.
# - [USER:<qual_user>] Creates/validates one non-root qualification user, assigns non-overlapping
#                      `/etc/subuid` and `/etc/subgid` 65,536-ID ranges, and enables systemd linger for `<qual_user>`.
#
# SECURITY PROHIBITIONS:
# - NEVER disables AppArmor globally (`kernel.apparmor_restrict_unprivileged_userns=0` is forbidden).
# - NEVER configures rootful `sudo crun` wrappers or runs OCI qualification as root.
# - NEVER overwrites unrelated pre-existing systemd drop-ins or AppArmor profiles.

set -euo pipefail

CONFIRM_VM=0
QUAL_USER="oort-qual"
INSTALL_RUNC=0
TMP_STAGE=""

cleanup() {
  if [ -n "${TMP_STAGE:-}" ] && [ -d "$TMP_STAGE" ]; then
    rm -rf "$TMP_STAGE"
  fi
}
trap cleanup EXIT INT TERM

usage() {
  cat <<'USAGE'
Usage: sudo ./scripts/prepare-rootless-linux-qual-vm.sh --confirm-dedicated-vm [--user <username>] [--with-runc]

Prepares a dedicated, disposable Debian 12/13+ or Ubuntu 24.04+ Linux systemd VM for rootless
OORT OCI behavioral qualification (T-OCI-01..16).

NOTE: `--confirm-dedicated-vm` is an operator assertion (not proof of VM isolation/disposability).
      This script applies [VM-WIDE] package, systemd user-slice delegation, and narrow AppArmor
      changes in addition to [USER:<username>] subuid/subgid and linger configuration.

Refuses Android/Termux, non-systemd containers, shared GitHub hosted-compute-agent runners,
hybrid cgroup v1 hierarchies, invalid usernames, overlapping subuid/subgid allocations, or
conflicting existing config files. Never runs OCI qualification itself and never runs rootful crun.
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --confirm-dedicated-vm)
      CONFIRM_VM=1
      shift
      ;;
    --user)
      [ "$#" -ge 2 ] || { echo "ERROR: missing value for --user" >&2; exit 2; }
      QUAL_USER="$2"
      shift 2
      ;;
    --with-runc)
      INSTALL_RUNC=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$CONFIRM_VM" -ne 1 ]; then
  echo "REFUSING TO RUN: pass --confirm-dedicated-vm ONLY after independently verifying this host is a dedicated disposable Linux VM." >&2
  echo "NOTE: --confirm-dedicated-vm is an operator assertion and applies [VM-WIDE] changes." >&2
  exit 1
fi

if ! printf '%s' "$QUAL_USER" | LC_ALL=C grep -Eq '^[a-z_][a-z0-9_-]{0,31}$' || [ "$QUAL_USER" = "root" ]; then
  echo "REFUSING TO RUN: invalid --user '${QUAL_USER}' (must match ^[a-z_][a-z0-9_-]{0,31}$ and must not be root)." >&2
  exit 1
fi

if [ "$(uname -s)" != "Linux" ]; then
  echo "REFUSING TO RUN: Linux host required (observed $(uname -s))." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|aarch64) ;;
  *)
    echo "REFUSING TO RUN: unsupported architecture '${ARCH}' (Phase 2-A supports x86_64 and aarch64)." >&2
    exit 1
    ;;
esac

if [ -n "${ANDROID_ROOT:-}" ] || [ -n "${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux ]; then
  echo "REFUSING TO RUN: Android/Termux detected; never install privileged runtime tooling here." >&2
  exit 1
fi

if [ ! -d /run/systemd/system ] || [ ! -r /proc/1/comm ] || [ "$(cat /proc/1/comm)" != "systemd" ]; then
  echo "REFUSING TO RUN: PID 1 systemd (/run/systemd/system) is required for rootless user slice delegation." >&2
  exit 1
fi

if grep -q "hosted-compute-agent.service" /proc/self/cgroup 2>/dev/null || \
   systemctl list-units --all --no-legend 'hosted-compute-agent*' 2>/dev/null | grep -q "hosted-compute-agent"; then
  echo "REFUSING TO RUN: GitHub hosted-compute-agent runner detected; provisioning must run inside an isolated dedicated VM." >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root inside the dedicated VM (e.g., via sudo)." >&2
  exit 1
fi

if [ ! -f /etc/os-release ] || [ -L /etc/os-release ]; then
  echo "REFUSING TO RUN: missing or symlinked /etc/os-release." >&2
  exit 1
fi
# shellcheck source=/dev/null
. /etc/os-release
case "${ID:-}" in
  ubuntu)
    if [ -n "${VERSION_ID:-}" ] && awk -v vid="${VERSION_ID}" 'BEGIN { exit !(vid + 0 < 24.04) }' 2>/dev/null; then
      echo "REFUSING TO RUN: Ubuntu ${VERSION_ID} is older than supported baseline 24.04 LTS." >&2
      exit 1
    fi
    ;;
  debian)
    if [ -n "${VERSION_ID:-}" ] && printf '%s' "${VERSION_ID}" | grep -Eq '^[0-9]+$' && [ "${VERSION_ID}" -lt 12 ]; then
      echo "REFUSING TO RUN: Debian ${VERSION_ID} is older than supported baseline 12 (Bookworm)." >&2
      exit 1
    fi
    ;;
  *)
    echo "REFUSING TO RUN: unsupported distribution '${ID:-unknown}'; expected Ubuntu 24.04+ or Debian 12/13+." >&2
    exit 1
    ;;
esac

if [ ! -f /sys/fs/cgroup/cgroup.controllers ] || ! grep -q "cgroup2" /proc/mounts; then
  echo "REFUSING TO RUN: unified cgroup v2 (/sys/fs/cgroup/cgroup.controllers) is not mounted." >&2
  exit 1
fi
if grep -Eq '^cgroup[[:space:]]+/sys/fs/cgroup/' /proc/mounts; then
  echo "REFUSING TO RUN: legacy cgroup v1 hybrid mounts remain active; pure unified cgroup v2 is required." >&2
  exit 1
fi
ROOT_CTRLS=" $(cat /sys/fs/cgroup/cgroup.controllers) "
for ctrl in cpu memory pids; do
  case "$ROOT_CTRLS" in
    *" $ctrl "*) ;;
    *)
      echo "REFUSING TO RUN: required cgroup v2 root controller '$ctrl' is missing from /sys/fs/cgroup/cgroup.controllers." >&2
      exit 1
      ;;
  esac
done

if [ ! -r /proc/sys/user/max_user_namespaces ]; then
  echo "REFUSING TO RUN: /proc/sys/user/max_user_namespaces missing (kernel user namespaces unavailable)." >&2
  exit 1
fi
if [ "$(cat /proc/sys/user/max_user_namespaces)" -eq 0 ]; then
  echo "REFUSING TO RUN: user.max_user_namespaces is 0 (user namespaces disabled)." >&2
  exit 1
fi
if [ -r /proc/sys/kernel/unprivileged_userns_clone ] && [ "$(cat /proc/sys/kernel/unprivileged_userns_clone)" -eq 0 ]; then
  echo "REFUSING TO RUN: kernel.unprivileged_userns_clone is 0 (unprivileged user namespaces disabled)." >&2
  exit 1
fi

INITIAL_RESTRICT_USERNS="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)"
TMP_STAGE="$(mktemp -d)"
chmod 0700 "$TMP_STAGE"

echo "=== Operator Assertion Accepted (--confirm-dedicated-vm) ==="
echo "WARNING: --confirm-dedicated-vm asserts (does not prove) that this VM is disposable and dedicated."
echo "VM Target: ${ID} ${VERSION_ID:-rolling} (${ARCH}), kernel $(uname -r)"
echo "Qual User: ${QUAL_USER}"

echo "=== 1. [VM-WIDE] Installing required packages ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update
PKGS=(crun uidmap dbus-user-session systemd-container gcc libc6-dev jq curl)
if [ "$INITIAL_RESTRICT_USERNS" = "1" ] || [ -d /sys/kernel/security/apparmor ]; then
  PKGS+=(apparmor-utils)
fi
if [ "$INSTALL_RUNC" -eq 1 ]; then
  PKGS+=(runc)
fi
apt-get install -y --no-install-recommends "${PKGS[@]}"

echo "=== 2. [USER:${QUAL_USER}] Creating/validating dedicated non-root qualification user ==="
if id "$QUAL_USER" >/dev/null 2>&1; then
  EXISTING_UID="$(id -u "$QUAL_USER")"
  if [ "$EXISTING_UID" -eq 0 ] || [ "$EXISTING_UID" -lt 1000 ]; then
    echo "REFUSING TO RUN: existing user '$QUAL_USER' has privileged/system UID ${EXISTING_UID} (expected >= 1000)." >&2
    exit 1
  fi
  echo "Preserving existing non-root user '$QUAL_USER' (uid=${EXISTING_UID})."
else
  useradd -m -s /bin/bash "$QUAL_USER"
fi
QUAL_UID="$(id -u "$QUAL_USER")"
if [ "$QUAL_UID" -eq 0 ] || [ "$QUAL_UID" -lt 1000 ]; then
  echo "ERROR: resolved UID ${QUAL_UID} for '${QUAL_USER}' is unsafe (< 1000)." >&2
  exit 1
fi

echo "=== 3. [USER:${QUAL_USER}] Validating and assigning non-overlapping /etc/subuid & /etc/subgid ranges ==="
for subfile in /etc/subuid /etc/subgid; do
  if [ ! -f "$subfile" ] || [ -L "$subfile" ]; then
    echo "REFUSING TO RUN: ${subfile} must exist as a regular non-symlink file." >&2
    exit 1
  fi
done

# Validates all subordinate ID entries across /etc/subuid and /etc/subgid, rejects overlaps or
# undersized/ambiguous allocations for target user, preserves a valid existing allocation, or
# selects the lowest non-overlapping 65,536-ID block >= 100000 absent from both files.
# BEGIN OORT_SUBID_VALIDATOR
plan_subid_allocation() {
  local target_user="$1"
  local target_uid="$2"
  local subuid_file="$3"
  local subgid_file="$4"
  awk -v user="$target_user" -v uid="$target_uid" -v f1="$subuid_file" -v f2="$subgid_file" '
    function fail(msg) {
      printf "ERROR: %s\n", msg > "/dev/stderr"
      exit 1
    }
    function parse_file(path, kind,    line, n, parts, own, s, c, e) {
      while ((getline line < path) > 0) {
        if (line == "") continue
        n = split(line, parts, ":")
        if (n != 3) fail(sprintf("malformed line in %s: %s", path, line))
        own = parts[1]
        if (own !~ /^[A-Za-z0-9_.-]+$/) fail(sprintf("invalid owner field in %s: %s", path, own))
        if (parts[2] !~ /^[0-9]+$/ || parts[3] !~ /^[1-9][0-9]*$/) {
          fail(sprintf("invalid numeric range in %s: %s", path, line))
        }
        s = parts[2] + 0
        c = parts[3] + 0
        e = s + c - 1
        if (e > 4294967294 || e < s) fail(sprintf("range overflow in %s: %s", path, line))
        total_cnt++
        all_owner[total_cnt] = own
        all_kind[total_cnt] = kind
        all_start[total_cnt] = s
        all_end[total_cnt] = e
        if (own == user || own == uid) {
          if (own == uid && own != user) {
            fail(sprintf("ambiguous numeric UID %s entry in %s collides with user %s", uid, path, user))
          }
          if (kind == "subuid") {
            u_cnt++
            u_idx[u_cnt] = total_cnt
            u_len = c
            u_start = s
            u_end = e
          } else {
            g_cnt++
            g_idx[g_cnt] = total_cnt
            g_len = c
            g_start = s
            g_end = e
          }
        }
      }
      close(path)
    }
    BEGIN {
      total_cnt = 0; u_cnt = 0; g_cnt = 0;
      block = 65536;
      min_start = 100000;
      max_end = 4294967294;
      parse_file(f1, "subuid");
      parse_file(f2, "subgid");

      if (u_cnt > 1 || g_cnt > 1) {
        fail(sprintf("multiple subordinate ID entries exist for user %s (subuid=%d, subgid=%d)", user, u_cnt, g_cnt))
      }
      if ((u_cnt == 1 && g_cnt == 0) || (u_cnt == 0 && g_cnt == 1)) {
        fail(sprintf("asymmetric existing subordinate state for %s (subuid=%d, subgid=%d); clean up manually", user, u_cnt, g_cnt))
      }
      for (i = 1; i <= total_cnt; i++) {
        for (j = i + 1; j <= total_cnt; j++) {
          if (all_kind[i] == all_kind[j] && all_start[i] <= all_end[j] && all_start[j] <= all_end[i]) {
            fail(sprintf("existing overlapping %s allocations: %s (%d-%d) overlaps %s (%d-%d)", all_kind[i], all_owner[i], all_start[i], all_end[i], all_owner[j], all_start[j], all_end[j]))
          }
        }
      }
      if (u_cnt == 1 && g_cnt == 1) {
        if (u_len < block || g_len < block) {
          fail(sprintf("existing subordinate range for %s is smaller than %d IDs (subuid=%d, subgid=%d)", user, block, u_len, g_len))
        }
        if (u_start < 65536 || g_start < 65536) {
          fail(sprintf("existing subordinate range for %s overlaps reserved host UID space (< 65536)", user))
        }
        printf "PRESERVE %.0f %.0f %.0f %.0f\n", u_start, u_end, g_start, g_end
        exit 0
      }

      cand = min_start
      for (;;) {
        cand_end = cand + block - 1
        if (cand_end > max_end) fail("exhausted subordinate ID space searching for non-overlapping 65536 block")
        collision = 0
        for (i = 1; i <= total_cnt; i++) {
          if (cand <= all_end[i] && all_start[i] <= cand_end) {
            cand = all_end[i] + 1
            collision = 1
            break
          }
        }
        if (!collision) break
      }
      for (i = 1; i <= total_cnt; i++) {
        if (cand <= all_end[i] && all_start[i] <= cand + block - 1) {
          fail("internal non-overlap invariant violated")
        }
      }
      printf "ALLOCATE %.0f %.0f %.0f %.0f\n", cand, cand + block - 1, cand, cand + block - 1
    }
  '
}
# END OORT_SUBID_VALIDATOR

SUBID_PLAN="$(plan_subid_allocation "$QUAL_USER" "$QUAL_UID" /etc/subuid /etc/subgid)"
read -r SUBID_ACTION SUBUID_START SUBUID_END SUBGID_START SUBGID_END <<< "$SUBID_PLAN"

if [ "$SUBID_ACTION" = "ALLOCATE" ]; then
  echo "Assigning non-overlapping subordinate range ${SUBUID_START}-${SUBUID_END} to '${QUAL_USER}'."
  usermod --add-subuids "${SUBUID_START}-${SUBUID_END}" "$QUAL_USER"
  usermod --add-subgids "${SUBGID_START}-${SUBGID_END}" "$QUAL_USER"
  POST_PLAN="$(plan_subid_allocation "$QUAL_USER" "$QUAL_UID" /etc/subuid /etc/subgid)"
  case "$POST_PLAN" in
    PRESERVE\ *) echo "Verified clean non-overlapping /etc/subuid & /etc/subgid state (${POST_PLAN})." ;;
    *)
      echo "ERROR: post-allocation verification failed (${POST_PLAN})." >&2
      exit 1
      ;;
  esac
else
  echo "Preserving verified existing non-overlapping subordinate ranges (subuid=${SUBUID_START}-${SUBUID_END}, subgid=${SUBGID_START}-${SUBGID_END}) for '${QUAL_USER}'."
fi

echo "=== 4. [VM-WIDE] Configuring systemd user-session cgroup v2 controller delegation ==="
DELEGATE_DIR="/etc/systemd/system/user@.service.d"
DELEGATE_FILE="${DELEGATE_DIR}/oort-delegate.conf"
if [ -L "$DELEGATE_DIR" ] || [ -L "$DELEGATE_FILE" ]; then
  echo "REFUSING TO RUN: symlink detected at ${DELEGATE_DIR} or ${DELEGATE_FILE}." >&2
  exit 1
fi
cat > "${TMP_STAGE}/oort-delegate.conf" <<'CONF'
[Service]
Delegate=cpu memory pids io
CONF
mkdir -p "$DELEGATE_DIR"
if [ -e "$DELEGATE_FILE" ]; then
  if [ ! -f "$DELEGATE_FILE" ]; then
    echo "REFUSING TO RUN: ${DELEGATE_FILE} exists and is not a regular file." >&2
    exit 1
  fi
  if cmp -s "${TMP_STAGE}/oort-delegate.conf" "$DELEGATE_FILE"; then
    echo "Preserving identical existing ${DELEGATE_FILE}."
  else
    echo "REFUSING TO OVERWRITE: existing ${DELEGATE_FILE} differs from expected OORT config. Inspect or remove it manually." >&2
    exit 1
  fi
else
  install -m 0644 -o root -g root "${TMP_STAGE}/oort-delegate.conf" "$DELEGATE_FILE"
fi
systemctl daemon-reload

echo "=== 5. [USER:${QUAL_USER}] Enabling lingered user session and verifying controller delegation ==="
loginctl enable-linger "$QUAL_USER"
systemctl start "user@${QUAL_UID}.service"

USER_CTRL_FILE="/sys/fs/cgroup/user.slice/user-${QUAL_UID}.slice/user@${QUAL_UID}.service/cgroup.controllers"
if [ ! -r "$USER_CTRL_FILE" ]; then
  echo "ERROR: delegated user cgroup file ${USER_CTRL_FILE} not found after starting user@${QUAL_UID}.service." >&2
  exit 1
fi
USER_CTRLS=" $(cat "$USER_CTRL_FILE") "
for ctrl in cpu memory pids; do
  case "$USER_CTRLS" in
    *" $ctrl "*) ;;
    *)
      echo "ERROR: delegated controller '${ctrl}' missing in ${USER_CTRL_FILE} (observed: ${USER_CTRLS})." >&2
      exit 1
      ;;
  esac
done

echo "=== 6. Verifying runtime binary ownership, permissions, and version ==="
verify_distro_runtime_bin() {
  local raw_bin="$1"
  local kind="$2"
  local min_major="$3"
  local min_minor="$4"
  local real_bin parent p_uid p_mode b_uid b_mode ver_line maj min

  real_bin="$(readlink -f "$raw_bin")"
  if [ ! -f "$real_bin" ] || [ -L "$real_bin" ] || [ ! -x "$real_bin" ]; then
    echo "ERROR: ${kind} binary '${real_bin}' must be a regular non-symlink executable." >&2
    exit 1
  fi
  parent="$(dirname "$real_bin")"
  p_uid="$(stat -c '%u' "$parent")"
  p_mode="$(stat -c '%a' "$parent")"
  if [ "$p_uid" -ne 0 ] || [ $((8#$p_mode & 022)) -ne 0 ]; then
    echo "ERROR: parent directory '${parent}' of ${kind} has unsafe ownership/mode (uid=${p_uid}, mode=${p_mode})." >&2
    exit 1
  fi
  b_uid="$(stat -c '%u' "$real_bin")"
  b_mode="$(stat -c '%a' "$real_bin")"
  if [ "$b_uid" -ne 0 ] || [ $((8#$b_mode & 06022)) -ne 0 ]; then
    echo "ERROR: binary '${real_bin}' has unsafe ownership/mode (uid=${b_uid}, mode=${b_mode})." >&2
    exit 1
  fi
  ver_line="$("$real_bin" --version | head -n1)"
  if printf '%s' "$ver_line" | grep -Eq "${kind} version [0-9]+\.[0-9]+"; then
    maj="$(printf '%s' "$ver_line" | sed -nE "s/.*${kind} version ([0-9]+)\.([0-9]+).*/\1/p")"
    min="$(printf '%s' "$ver_line" | sed -nE "s/.*${kind} version ([0-9]+)\.([0-9]+).*/\2/p")"
    if [ "$maj" -lt "$min_major" ] || { [ "$maj" -eq "$min_major" ] && [ "$min" -lt "$min_minor" ]; }; then
      echo "ERROR: ${kind} version '${ver_line}' is older than required ${min_major}.${min_minor}." >&2
      exit 1
    fi
  else
    echo "ERROR: unexpected '${kind} --version' output: ${ver_line}" >&2
    exit 1
  fi
  printf '%s\n' "$real_bin"
}

CRUN_REAL="$(verify_distro_runtime_bin /usr/bin/crun crun 1 8)"
RUNC_REAL=""
if [ "$INSTALL_RUNC" -eq 1 ]; then
  if [ ! -e /usr/bin/runc ]; then
    echo "ERROR: --with-runc requested but /usr/bin/runc is missing." >&2
    exit 1
  fi
  RUNC_REAL="$(verify_distro_runtime_bin /usr/bin/runc runc 1 1)"
fi

echo "=== 7. [VM-WIDE] Checking narrow per-binary AppArmor compatibility ==="
configure_narrow_apparmor() {
  local kind="$1"
  local real_bin="$2"
  local profile_name="oort-${kind}-rootless"
  local profile_file="/etc/apparmor.d/${profile_name}"
  local existing_match

  if [ -L "$profile_file" ]; then
    echo "REFUSING TO RUN: ${profile_file} is a symlink." >&2
    exit 1
  fi

  # Do not collide with or overwrite an unrelated pre-existing AppArmor profile for the same binary.
  escaped_bin="$(printf '%s' "$real_bin" | sed 's/[.[\\(*+?^$|]/\\&/g')"
  existing_match="$(find /etc/apparmor.d -maxdepth 1 -type f ! -name "${profile_name}" -exec grep -l -E "(^|[[:space:]])${escaped_bin}([[:space:]]|\{|$)" {} + 2>/dev/null || true)"
  if [ -n "$existing_match" ]; then
    echo "Preserving existing AppArmor attachment for ${real_bin} found in: ${existing_match} (not overwriting)."
    return 0
  fi

  cat > "${TMP_STAGE}/${profile_name}" <<PROFILE
abi <abi/4.0>,
include <tunables/global>

profile ${profile_name} ${real_bin} flags=(unconfined) {
  userns,
  include if exists <local/${profile_name}>
}
PROFILE

  if [ -e "$profile_file" ]; then
    if [ ! -f "$profile_file" ]; then
      echo "REFUSING TO RUN: ${profile_file} exists and is not a regular file." >&2
      exit 1
    fi
    if cmp -s "${TMP_STAGE}/${profile_name}" "$profile_file"; then
      echo "Preserving identical existing ${profile_file}."
    else
      echo "REFUSING TO OVERWRITE: existing ${profile_file} differs from OORT narrow profile; inspect manually." >&2
      exit 1
    fi
  else
    install -m 0644 -o root -g root "${TMP_STAGE}/${profile_name}" "$profile_file"
  fi
  apparmor_parser -r "$profile_file"
}

if [ "$INITIAL_RESTRICT_USERNS" = "1" ]; then
  command -v apparmor_parser >/dev/null || { echo "ERROR: apparmor_parser missing while kernel.apparmor_restrict_unprivileged_userns=1." >&2; exit 1; }
  echo "Detected kernel.apparmor_restrict_unprivileged_userns=1; keeping global restriction enabled and scoping userns cleanly."
  configure_narrow_apparmor crun "$CRUN_REAL"
  if [ -n "$RUNC_REAL" ]; then
    configure_narrow_apparmor runc "$RUNC_REAL"
  fi
  FINAL_RESTRICT_USERNS="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"
  if [ "$FINAL_RESTRICT_USERNS" != "1" ]; then
    echo "ERROR: kernel.apparmor_restrict_unprivileged_userns unexpectedly changed to '${FINAL_RESTRICT_USERNS}'." >&2
    exit 1
  fi
fi

CRUN_SHA="$(sha256sum "$CRUN_REAL" | awk '{print $1}')"
echo ""
echo "=== Dedicated Qualification VM Ready ==="
echo "Assertion Note:  --confirm-dedicated-vm relied on manual operator confirmation."
echo "VM-Wide Scope:   distro packages, ${DELEGATE_FILE}, optional narrow AppArmor profiles (global userns restriction kept intact)"
echo "User Scope:      ${QUAL_USER} (uid=${QUAL_UID}, subuid=${SUBUID_START}-${SUBUID_END}, subgid=${SUBGID_START}-${SUBGID_END}, linger enabled)"
echo "crun binary:     $CRUN_REAL"
echo "crun SHA-256:    $CRUN_SHA"
if [ -n "$RUNC_REAL" ]; then
  RUNC_SHA="$(sha256sum "$RUNC_REAL" | awk '{print $1}')"
  echo "runc binary:     $RUNC_REAL (optional compatibility target)"
  echo "runc SHA-256:    $RUNC_SHA"
fi
echo ""
echo "Next steps as '$QUAL_USER' inside a clean user systemd session (SSH or machinectl shell ${QUAL_USER}@):"
echo "  1. STATE_DIR=\$(mktemp -d) && chmod 700 \"\$STATE_DIR\""
echo "  2. cargo run --locked -p oort-cp -- runtime check --runtime-bin \"$CRUN_REAL\" --runtime-sha256 \"$CRUN_SHA\" --runtime-kind crun --state-dir \"\$STATE_DIR\" --active-cgroup-probe --strict --json"
echo "  3. OORT_OCI_QUAL_CRUN_BIN=\"$CRUN_REAL\" OORT_OCI_QUAL_CRUN_SHA256=\"$CRUN_SHA\" OORT_OCI_QUAL_CGROUP_MANAGER=systemd cargo test -p nsep-core --test oci_linux_qualification_p2a_m5 --locked -- --ignored --nocapture"
