#!/usr/bin/env bash
# Synthetic tests for scripts/artex-vm.sh (variant A for SEC-01).
# No VM, no network, no Docker: limactl/lsof/qemu are stubs and all files live
# in a temporary directory. Covers the rendered Lima config, the tar excludes
# used by `copy`, verify's pass/fail logic, and `destroy` confirmation.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$ROOT/scripts/artex-vm.sh"

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

BIN="$T/bin"
STATE="$T/state"
LSOF_DIR="$T/lsof"
HOME_T="$T/home"
mkdir -p "$BIN" "$STATE" "$LSOF_DIR" "$HOME_T"
export PATH="$BIN:$PATH"
export HOME="$HOME_T"
export XDG_CONFIG_HOME="$T/xdg"
export STUB_STATE="$STATE"
export STUB_LSOF_DIR="$LSOF_DIR"
STUB_MODE=""
export STUB_MODE
STUB_REPORT=""
export STUB_REPORT
STUB_CAPTURE=""
export STUB_CAPTURE
STUB_GUEST_CAPTURE=""
export STUB_GUEST_CAPTURE

cat > "$BIN/limactl" <<'STUB'
#!/bin/sh
set -u
state="${STUB_STATE:?}"
printf '%s\n' "$*" >> "$state/calls.log"
cmd="${1:-}"
case "$cmd" in
  list)
    if [ -f "$state/exists" ]; then
      printf '{"name":"%s","status":"Running"}\n' "${STUB_VM_NAME:-artex-vm}"
    fi
    ;;
  start)
    touch "$state/exists"
    ;;
  shell)
    case "${STUB_MODE:-}" in
      copy)
        cat > "${STUB_CAPTURE:?}"
        ;;
      verify)
        cat > "${STUB_GUEST_CAPTURE:-/dev/null}"
        cat "${STUB_REPORT:?}"
        ;;
    esac
    ;;
  delete)
    rm -f "$state/exists"
    ;;
esac
exit 0
STUB
cat > "$BIN/lsof" <<'STUB'
#!/bin/sh
d="${STUB_LSOF_DIR:-}"
port=""
for a in "$@"; do
  case "$a" in
    *:8787) port=8787 ;;
    *:8789) port=8789 ;;
  esac
done
# Real lsof exits 1 when nothing matches; verify runs under `set -e` with
# pipefail, so the stub must reproduce that.
if [ -n "$d" ] && [ -n "$port" ] && [ -f "$d/$port" ]; then
  cat "$d/$port"
  exit 0
fi
exit 1
STUB
printf '#!/bin/sh\nexit 0\n' > "$BIN/qemu-system-x86_64"
chmod 755 "$BIN/limactl" "$BIN/lsof" "$BIN/qemu-system-x86_64"

TOTAL=0
PASSED=0
FAILED=0
ok(){ PASSED=$((PASSED + 1)); TOTAL=$((TOTAL + 1)); printf 'ok   %s\n' "$1"; }
bad(){ FAILED=$((FAILED + 1)); TOTAL=$((TOTAL + 1)); printf 'FAIL %s\n' "$1" >&2; }
check(){ local d="$1"; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
check_fail(){ local d="$1"; shift; if "$@" >/dev/null 2>&1; then bad "$d"; else ok "$d"; fi; }
has_line(){ grep -Fxq -- "$2" "$1"; }
lacks_line(){ ! grep -Fxq -- "$2" "$1"; }
HAS(){ if has_line "$1" "$2"; then ok "$3"; else bad "$3"; fi; }
LACKS(){ if lacks_line "$1" "$2"; then ok "$3"; else bad "$3"; fi; }
mode_of(){ if [ "$(uname -s)" = Darwin ]; then stat -f '%Lp' "$1"; else stat -c '%a' "$1"; fi; }

DIG64="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

# --- 1. rendered config -------------------------------------------------------
ARTEX_VM_TYPE=qemu "$SCRIPT" render > "$T/qemu.yaml" 2> "$T/err"
if [ -s "$T/qemu.yaml" ]; then ok "render qemu produces YAML"; else bad "render qemu produces YAML"; fi
HAS "$T/qemu.yaml" 'mounts: []' "qemu: no host mounts"
HAS "$T/qemu.yaml" 'containerd:' "qemu: containerd section present"
HAS "$T/qemu.yaml" '  system: false' "qemu: Lima containerd system disabled"
HAS "$T/qemu.yaml" '  user: false' "qemu: Lima containerd user disabled"
HAS "$T/qemu.yaml" 'cpus: 3' "default cpus 3"
HAS "$T/qemu.yaml" 'memory: "6GiB"' "default memory 6GiB"
HAS "$T/qemu.yaml" 'disk: "30GiB"' "default disk 30GiB"
HAS "$T/qemu.yaml" '  loadDotSSHPubKeys: false' "ssh host keys not loaded"
HAS "$T/qemu.yaml" '  forwardAgent: false' "ssh agent not forwarded"
HAS "$T/qemu.yaml" '  forwardX11: false' "X11 not forwarded"
HAS "$T/qemu.yaml" 'portForwards: []' "no custom port forwards"
HAS "$T/qemu.yaml" 'propagateProxyEnv: false' "host proxy env not propagated"
HAS "$T/qemu.yaml" '  enabled: false' "hostResolver disabled"
HAS "$T/qemu.yaml" '  name: "artex"' "guest user artex"
HAS "$T/qemu.yaml" '      apt-get install -y docker.io docker-buildx docker-compose-v2 git ca-certificates' "Docker from Ubuntu packages"
HAS "$T/qemu.yaml" '      usermod -aG docker artex' "artex added to docker group"
LACKS "$T/qemu.yaml" 'hostLoopback' "qemu: no vz-only hostLoopback key"
if grep -v '^[[:space:]]*#' "$T/qemu.yaml" | grep -Eq 'get\.docker\.com|curl[^|]*\|[[:space:]]*(sh|bash)'; then
  bad "provisioning must not pipe curl to a shell"
else
  ok "provisioning must not pipe curl to a shell"
fi
if grep -Eq 'location:[[:space:]]*"(~|/Users|/Volumes)' "$T/qemu.yaml"; then
  bad "no host path in image locations"
else
  ok "no host path in image locations"
fi

# vmType selection: vz only on macOS; hostLoopback only with vz.
if [ "$(uname -s)" = "Darwin" ]; then
  ARTEX_VM_TYPE=vz "$SCRIPT" render > "$T/vz.yaml"
  HAS "$T/vz.yaml" 'vmType: "vz"' "macOS: vz render uses vmType vz"
  HAS "$T/vz.yaml" '  hostLoopback: false' "vz: host loopback blocked"
else
  check_fail "vz is refused on non-macOS" env ARTEX_VM_TYPE=vz "$SCRIPT" render
fi
"$SCRIPT" render > "$T/default.yaml"
if grep -Eq '^vmType: "(vz|qemu)"$' "$T/default.yaml"; then ok "default vmType is vz or qemu"; else bad "default vmType is vz or qemu"; fi

if python3 -c 'import yaml' >/dev/null 2>&1; then
  if python3 - "$T/qemu.yaml" "$T/default.yaml" <<'PY' >/dev/null 2>&1
import sys, yaml
for path in sys.argv[1:]:
    with open(path) as fh:
        doc = yaml.safe_load(fh)
    assert doc["mounts"] == [], path
    assert doc["containerd"] == {"system": False, "user": False}, path
    assert doc["user"]["name"] == "artex", path
PY
  then ok "rendered YAML parses (PyYAML) and keeps mounts empty"; else bad "rendered YAML parses (PyYAML) and keeps mounts empty"; fi
else
  printf 'skip YAML parser check (PyYAML not installed)\n'
fi

# --- 2. resource and digest validation ---------------------------------------
check_fail "cpus 0 rejected" env ARTEX_VM_CPUS=0 "$SCRIPT" render
check_fail "cpus 9 rejected" env ARTEX_VM_CPUS=9 "$SCRIPT" render
check_fail "non-numeric cpus rejected" env ARTEX_VM_CPUS=two "$SCRIPT" render
check_fail "memory 1GiB rejected" env ARTEX_VM_MEMORY_GIB=1 "$SCRIPT" render
check_fail "memory 13GiB rejected" env ARTEX_VM_MEMORY_GIB=13 "$SCRIPT" render
check_fail "disk 5GiB rejected" env ARTEX_VM_DISK_GIB=5 "$SCRIPT" render
check_fail "short sha256 rejected" env ARTEX_VM_TYPE=qemu ARTEX_VM_AMD64_SHA256=abc "$SCRIPT" render
check_fail "non-hex sha256 rejected" env ARTEX_VM_TYPE=qemu ARTEX_VM_AMD64_SHA256="zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz" "$SCRIPT" render
check_fail "bad vm type rejected" env ARTEX_VM_TYPE=kvm "$SCRIPT" render
check_fail "bad VM name rejected" env ARTEX_VM_NAME='../evil' "$SCRIPT" render
if ARTEX_VM_TYPE=qemu ARTEX_VM_AMD64_SHA256="$DIG64" ARTEX_VM_CPUS=2 ARTEX_VM_MEMORY_GIB=4 "$SCRIPT" render > "$T/custom.yaml" 2>/dev/null \
  && grep -Fxq "    digest: \"sha256:$DIG64\"" "$T/custom.yaml" \
  && grep -Fxq 'cpus: 2' "$T/custom.yaml" \
  && grep -Fxq 'memory: "4GiB"' "$T/custom.yaml"; then
  ok "digest and resource overrides render"
else
  bad "digest and resource overrides render"
fi

# --- 3. create ----------------------------------------------------------------
CFG="$T/xdg/artex-hardened/artex-vm.yaml"
: > "$STATE/calls.log"
if ARTEX_VM_TYPE=qemu "$SCRIPT" create > "$T/create.out" 2>&1; then ok "create succeeds with stub limactl"; else bad "create succeeds with stub limactl"; fi
[ -f "$CFG" ] && ok "create writes rendered config" || bad "create writes rendered config"
[ "$(mode_of "$CFG")" = "600" ] && ok "config file mode 600" || bad "config file mode 600"
[ "$(mode_of "$T/xdg/artex-hardened")" = "700" ] && ok "config dir mode 700" || bad "config dir mode 700"
if grep -Fq "start --name artex-vm --tty=false $CFG" "$STATE/calls.log"; then ok "create calls limactl start with --name and --tty=false"; else bad "create calls limactl start with --name and --tty=false"; fi
if grep -Fq 'shell --tty=false artex-vm bash -c sudo pkill -u artex sshd' "$STATE/calls.log"; then ok "create refreshes the SSH session after provisioning"; else bad "create refreshes the SSH session after provisioning"; fi
check_fail "second create refuses existing instance" env ARTEX_VM_TYPE=qemu "$SCRIPT" create
check_fail "create with bad cpus fails before limactl" env ARTEX_VM_TYPE=qemu ARTEX_VM_CPUS=9 "$SCRIPT" create
check_fail "create with unknown limactl fails cleanly" env PATH="/usr/bin:/bin" ARTEX_VM_TYPE=qemu "$SCRIPT" create

# --- 4. copy (tar excludes secrets and host data) -----------------------------
FAKE="$T/fakerepo"
mkdir -p "$FAKE/scripts" "$FAKE/server/data" "$FAKE/knowledge/data" "$FAKE/backups" "$FAKE/keys" "$FAKE/data/tasks" "$FAKE/.git" "$FAKE/node_modules" "$FAKE/dist"
cp "$SCRIPT" "$FAKE/scripts/artex-vm.sh"
printf 'POSTGRES_PASSWORD=example\n' > "$FAKE/.env.example"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/.env"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/.env.bak"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/config.json"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/backups/db.dump"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/keys/secret.key"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/data/tasks/x"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/.git/config"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/node_modules/x.js"
printf 'HOST_SECRET_SENTINEL\n' > "$FAKE/dist/app.js"
printf 'package main\n' > "$FAKE/server/main.go"
printf 'keep nested data\n' > "$FAKE/server/data/keep.txt"
printf '{"id":"T0001"}\n' > "$FAKE/knowledge/data/attack.json"
printf 'readme\n' > "$FAKE/README.md"
: > "$STATE/calls.log"
CAP="$T/copied.tar"
if STUB_MODE=copy STUB_CAPTURE="$CAP" "$FAKE/scripts/artex-vm.sh" copy > "$T/copy.out" 2>&1; then
  ok "copy sends tar stream through limactl shell"
else
  bad "copy sends tar stream through limactl shell"
fi
if grep -Fq 'shell --tty=false artex-vm bash -c' "$STATE/calls.log"; then ok "copy uses non-interactive shell"; else bad "copy uses non-interactive shell"; fi
if [ -s "$CAP" ]; then
  LIST="$(tar -tf "$CAP")"
  for keep in './README.md' './.env.example' './server/main.go' './scripts/artex-vm.sh' './knowledge/data/attack.json' './server/data/keep.txt'; do
    if printf '%s\n' "$LIST" | grep -Fxq -- "$keep"; then ok "copy keeps $keep"; else bad "copy keeps $keep"; fi
  done
  for drop in './.env' './.env.bak' './config.json' './backups/db.dump' './keys/secret.key' './data/tasks/x' './.git/config' './node_modules/x.js' './dist/app.js'; do
    if printf '%s\n' "$LIST" | grep -Fxq -- "$drop"; then bad "copy excludes $drop"; else ok "copy excludes $drop"; fi
  done
  if grep -aFq 'HOST_SECRET_SENTINEL' "$CAP"; then bad "tar stream contains no host secret sentinel"; else ok "tar stream contains no host secret sentinel"; fi
else
  bad "copy capture is non-empty"
fi
NOENV="$T/emptytree"
mkdir -p "$NOENV/scripts"
cp "$SCRIPT" "$NOENV/scripts/artex-vm.sh"
check_fail "copy refuses a tree without .env.example" "$NOENV/scripts/artex-vm.sh" copy

# --- 5. verify ----------------------------------------------------------------
printf 'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n' > "$LSOF_DIR/8787"
printf 'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n' > "$LSOF_DIR/8789"
touch "$STATE/exists"
report(){
  cat > "$T/report" <<'EOF'
MOUNTS=
USERS_DIR=no
DOCKER_NAME=artex-vm
DOCKER_OS=Ubuntu 24.04.3 LTS
DOCKER_CONTEXT=default
PROJECTS=artex
EOF
}
report
if STUB_MODE=verify STUB_REPORT="$T/report" STUB_GUEST_CAPTURE="$T/guest.sh" "$SCRIPT" verify > "$T/verify.out" 2>&1; then
  ok "verify passes on a clean report"
else
  bad "verify passes on a clean report"
fi
if grep -Fq 'PASS: в VM нет 9p/virtiofs/sshfs host-монтирований' "$T/verify.out" \
  && grep -Fq 'PASS: Docker context внутри VM: default' "$T/verify.out" \
  && grep -Fq 'PASS: в VM только контейнеры ARTEX (projects: artex)' "$T/verify.out"; then
  ok "verify prints the expected PASS lines"
else
  bad "verify prints the expected PASS lines"
fi
if grep -Fq 'findmnt -rn -t 9p,virtiofs,sshfs' "$T/guest.sh" && grep -Fq 'docker ps -a' "$T/guest.sh"; then
  ok "guest check script inspects mounts and containers"
else
  bad "guest check script inspects mounts and containers"
fi

printf 'MOUNTS=/mnt/host\nUSERS_DIR=no\nDOCKER_NAME=artex-vm\nDOCKER_OS=Ubuntu\nDOCKER_CONTEXT=default\nPROJECTS=\n' > "$T/report"
if STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify > "$T/verify-bad1.out" 2>&1; then
  bad "verify fails when a host mount is reported"
elif grep -Fq 'FAIL: в VM есть host-монтирования: /mnt/host' "$T/verify-bad1.out"; then
  ok "verify fails when a host mount is reported"
else
  bad "verify fails when a host mount is reported (wrong message)"
fi
printf 'MOUNTS=\nUSERS_DIR=yes\nDOCKER_NAME=artex-vm\nDOCKER_OS=Ubuntu\nDOCKER_CONTEXT=default\nPROJECTS=\n' > "$T/report"
check_fail "verify fails when /Users is visible" env STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify
printf 'MOUNTS=\nUSERS_DIR=no\nDOCKER_NAME=docker-desktop\nDOCKER_OS=Docker Desktop\nDOCKER_CONTEXT=desktop-linux\nPROJECTS=\n' > "$T/report"
check_fail "verify fails when Docker is Docker Desktop" env STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify
printf 'MOUNTS=\nUSERS_DIR=no\nDOCKER_NAME=artex-vm\nDOCKER_OS=Ubuntu\nDOCKER_CONTEXT=default\nPROJECTS=artex otherapp\n' > "$T/report"
check_fail "verify fails on another compose project" env STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify
report
printf 'node 1 user 4u IPv4 0x0 0t0 TCP *:8787 (LISTEN)\n' >> "$LSOF_DIR/8787"
if STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify > "$T/verify-bad2.out" 2>&1; then
  bad "verify fails when 8787 listens on all interfaces"
elif grep -Fq 'FAIL: 8787 на хосте слушается не только на loopback' "$T/verify-bad2.out"; then
  ok "verify fails when 8787 listens on all interfaces"
else
  bad "verify fails when 8787 listens on all interfaces (wrong message)"
fi
printf 'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnode 2 user 5u IPv4 0x0 0t0 TCP 127.0.0.1:8787 (LISTEN)\n' > "$LSOF_DIR/8787"
if STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify > "$T/verify-ok2.out" 2>&1 && grep -Fq 'PASS: 8787 на хосте слушается только на loopback (127.0.0.1:8787)' "$T/verify-ok2.out"; then
  ok "verify accepts loopback-only 8787"
else
  bad "verify accepts loopback-only 8787"
fi
printf 'node 3 user 6u IPv4 0x0 0t0 TCP 127.0.0.1:8789 (LISTEN)\n' >> "$LSOF_DIR/8789"
if STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify > "$T/verify-bad3.out" 2>&1; then
  bad "verify fails when 8789 listens on the host"
elif grep -Fq 'FAIL: 8789 на хосте слушается' "$T/verify-bad3.out"; then
  ok "verify fails when 8789 listens on the host"
else
  bad "verify fails when 8789 listens on the host (wrong message)"
fi
rm -f "$LSOF_DIR/8787" "$LSOF_DIR/8789"
report
if STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify > "$T/verify-nolisten.out" 2>&1 \
  && grep -Fq 'INFO: 8787 на хосте не слушается' "$T/verify-nolisten.out" \
  && grep -Fq 'PASS: 8789 (runner) на хосте не слушается' "$T/verify-nolisten.out"; then
  ok "verify survives lsof exiting 1 when no ports are listening"
else
  bad "verify survives lsof exiting 1 when no ports are listening"
fi
rm -f "$STATE/exists"
check_fail "verify fails when the VM does not exist" env STUB_MODE=verify STUB_REPORT="$T/report" "$SCRIPT" verify

# --- 6. destroy and CLI safety -----------------------------------------------
touch "$STATE/exists"
: > "$STATE/calls.log"
check_fail "destroy without --force refuses on EOF" sh -c 'exec "$1" destroy </dev/null' sh "$SCRIPT"
if grep -Fq 'delete' "$STATE/calls.log"; then bad "refused destroy does not delete"; else ok "refused destroy does not delete"; fi
if "$SCRIPT" destroy --force > "$T/destroy.out" 2>&1; then ok "destroy --force succeeds"; else bad "destroy --force succeeds"; fi
if grep -Fq 'delete --force artex-vm' "$STATE/calls.log"; then ok "destroy calls limactl delete --force"; else bad "destroy calls limactl delete --force"; fi
[ ! -f "$STATE/exists" ] && ok "stub instance removed" || bad "stub instance removed"
[ ! -f "$CFG" ] && ok "rendered config removed" || bad "rendered config removed"
check_fail "unknown command is rejected" "$SCRIPT" frobnicate
check_fail "status fails when the VM does not exist" "$SCRIPT" status

printf '\n%d passed, %d failed\n' "$PASSED" "$FAILED"
[ "$FAILED" -eq 0 ]
