#!/usr/bin/env bash
# Isolated dedicated-VM preparation script for OORT Phase 2-A Rootless Linux Qualification (P2A-M5).
# SECURITY RULES:
# - Must execute ONLY inside a dedicated, disposable Debian 12/13 or Ubuntu 24.04 Linux systemd VM.
# - NEVER disables AppArmor globally (`apparmor_restrict_unprivileged_userns=0` is forbidden).
# - NEVER configures rootful `sudo crun` wrappers; runtime qualification executes strictly under a
#   dedicated non-root user with delegated cgroup v2 (`cpu memory pids io`) and user namespaces.

set -euo pipefail

CONFIRM_VM=0
QUAL_USER="oort-qual"
INSTALL_RUNC=0

usage() {
  cat <<'USAGE'
Usage: sudo ./scripts/prepare-rootless-linux-qual-vm.sh --confirm-dedicated-vm [--user <username>] [--with-runc]

Prepares an isolated Linux systemd qualification VM for rootless OORT OCI behavioral testing (T-OCI-01..16).
Refuses Android/Termux, non-systemd containers, shared desktop hosts without confirmation, or global AppArmor weakening.
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --confirm-dedicated-vm)
      CONFIRM_VM=1
      shift
      ;;
    --user)
      [ "$#" -ge 2 ] || { echo "missing value for --user" >&2; exit 2; }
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
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$CONFIRM_VM" -ne 1 ]; then
  echo "REFUSING TO RUN: pass --confirm-dedicated-vm only inside an isolated OORT Linux qualification VM." >&2
  exit 1
fi

if [ "$(uname -s)" != "Linux" ]; then
  echo "REFUSING TO RUN: Linux host required (observed $(uname -s))." >&2
  exit 1
fi

if [ -n "${ANDROID_ROOT:-}" ] || [ -n "${TERMUX_VERSION:-}" ] || [ -d /data/data/com.termux ]; then
  echo "REFUSING TO RUN: Android/Termux detected; never install privileged runtime tooling here." >&2
  exit 1
fi

if [ ! -d /run/systemd/system ]; then
  echo "REFUSING TO RUN: PID 1 systemd (/run/systemd/system) is required for rootless user slice delegation." >&2
  exit 1
fi

if grep -q "hosted-compute-agent.service" /proc/self/cgroup 2>/dev/null; then
  echo "REFUSING TO RUN: GitHub hosted-compute-agent runner detected; provisioning must run inside a dedicated VM." >&2
  exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: run as root inside the dedicated VM (e.g., via sudo)." >&2
  exit 1
fi

if [ ! -f /etc/os-release ]; then
  echo "REFUSING TO RUN: missing /etc/os-release." >&2
  exit 1
fi
# shellcheck source=/dev/null
. /etc/os-release
case "${ID:-}" in
  ubuntu|debian) ;;
  *)
    echo "REFUSING TO RUN: unsupported distribution '${ID:-unknown}'; expected Ubuntu 24.04+ or Debian 12/13+." >&2
    exit 1
    ;;
esac

if [ ! -f /sys/fs/cgroup/cgroup.controllers ]; then
  echo "REFUSING TO RUN: unified cgroup v2 (/sys/fs/cgroup/cgroup.controllers) is not mounted." >&2
  exit 1
fi

echo "=== 1. Installing required packages (crun, uidmap, gcc, libc6-dev) ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update
PKGS=(crun uidmap dbus-user-session systemd-container gcc libc6-dev apparmor-utils jq curl)
if [ "$INSTALL_RUNC" -eq 1 ]; then
  PKGS+=(runc)
fi
apt-get install -y --no-install-recommends "${PKGS[@]}"

echo "=== 2. Creating dedicated non-root qualification user '$QUAL_USER' ==="
if ! id "$QUAL_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$QUAL_USER"
fi

# Ensure subuid/subgid ranges exist cleanly for rootless helper completeness.
if ! grep -q "^${QUAL_USER}:" /etc/subuid; then
  usermod --add-subuids 100000-165535 "$QUAL_USER"
fi
if ! grep -q "^${QUAL_USER}:" /etc/subgid; then
  usermod --add-subgids 100000-165535 "$QUAL_USER"
fi

echo "=== 3. Configuring systemd user-session cgroup v2 controller delegation ==="
mkdir -p /etc/systemd/system/user@.service.d
cat > /etc/systemd/system/user@.service.d/oort-delegate.conf <<'CONF'
[Service]
Delegate=cpu memory pids io
CONF
systemctl daemon-reload

QUAL_UID="$(id -u "$QUAL_USER")"
loginctl enable-linger "$QUAL_USER"
systemctl start "user@${QUAL_UID}.service"

echo "=== 4. Checking Ubuntu AppArmor unprivileged userns restriction (narrowly scoped) ==="
RESTRICT_USERNS="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)"
CRUN_REAL="$(readlink -f /usr/bin/crun)"
if [ "$RESTRICT_USERNS" = "1" ]; then
  echo "Detected kernel.apparmor_restrict_unprivileged_userns=1; installing narrow AppArmor profile ONLY for ${CRUN_REAL} (NOT disabling globally)."
  cat > /etc/apparmor.d/oort-crun-rootless <<PROFILE
abi <abi/4.0>,
include <tunables/global>

profile oort-crun-rootless ${CRUN_REAL} flags=(unconfined) {
  userns,
  include if exists <local/oort-crun-rootless>
}
PROFILE
  chmod 0644 /etc/apparmor.d/oort-crun-rootless
  apparmor_parser -r /etc/apparmor.d/oort-crun-rootless

  if [ "$INSTALL_RUNC" -eq 1 ] && [ -x /usr/bin/runc ]; then
    RUNC_REAL="$(readlink -f /usr/bin/runc)"
    cat > /etc/apparmor.d/oort-runc-rootless <<PROFILE
abi <abi/4.0>,
include <tunables/global>

profile oort-runc-rootless ${RUNC_REAL} flags=(unconfined) {
  userns,
  include if exists <local/oort-runc-rootless>
}
PROFILE
    chmod 0644 /etc/apparmor.d/oort-runc-rootless
    apparmor_parser -r /etc/apparmor.d/oort-runc-rootless
  fi
fi

CRUN_SHA="$(sha256sum "$CRUN_REAL" | awk '{print $1}')"
echo ""
echo "=== Dedicated Qualification VM Ready ==="
echo "User:         $QUAL_USER (uid=$QUAL_UID)"
echo "crun binary:  $CRUN_REAL"
echo "crun SHA-256: $CRUN_SHA"
if [ "$INSTALL_RUNC" -eq 1 ] && [ -x /usr/bin/runc ]; then
  RUNC_REAL="$(readlink -f /usr/bin/runc)"
  RUNC_SHA="$(sha256sum "$RUNC_REAL" | awk '{print $1}')"
  echo "runc binary:  $RUNC_REAL"
  echo "runc SHA-256: $RUNC_SHA"
fi
echo ""
echo "Next steps as '$QUAL_USER' inside a clean user systemd session (SSH or machinectl shell ${QUAL_USER}@):"
echo "  1. STATE_DIR=\$(mktemp -d) && chmod 700 \"\$STATE_DIR\""
echo "  2. cargo run --locked -p oort-cp -- runtime check --runtime-bin \"$CRUN_REAL\" --runtime-sha256 \"$CRUN_SHA\" --runtime-kind crun --state-dir \"\$STATE_DIR\" --active-cgroup-probe --strict --json"
echo "  3. OORT_OCI_QUAL_CRUN_BIN=\"$CRUN_REAL\" OORT_OCI_QUAL_CRUN_SHA256=\"$CRUN_SHA\" OORT_OCI_QUAL_CGROUP_MANAGER=systemd cargo test -p nsep-core --test oci_linux_qualification_p2a_m5 --locked -- --ignored --nocapture"
