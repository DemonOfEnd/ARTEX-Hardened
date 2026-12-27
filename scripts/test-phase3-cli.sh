#!/usr/bin/env bash
# Mock host-CLI tests for the root `./artex` launcher (Phase 3).
#
# limactl, curl, lsof, uname, sw_vers, sysctl, git and brew are PATH stubs.
# scripts/artex-vm.sh is replaced by a stub inside a throwaway copy of the
# launcher. The real `artex` script, its bash-3.2-safe parsing, locking,
# protocol handling, argument validation and log handling are exercised.
# This is NOT a real-VM or Docker end-to-end test (see scripts/test-phase3-vm.sh,
# opt-in); the real guest bootstrap is tested separately with docker stubs in
# scripts/test-phase3-bootstrap.sh.
#
# Usage: scripts/test-phase3-cli.sh
set -uo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

PASS=0
FAIL=0
SKIP=0
ok_case(){ PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
bad_case(){ FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1"; }
skip_case(){ SKIP=$((SKIP + 1)); printf '  skip %s\n' "$1"; }
check(){ local desc="$1"; shift; if "$@"; then ok_case "$desc"; else bad_case "$desc"; fi; }

# ── Stub tools ───────────────────────────────────────────────────────────────
STUB="$T/stub"; LIMA_BIN="$T/lima-bin"; BASE_BIN="$T/base-bin"
mkdir -p "$STUB" "$LIMA_BIN" "$BASE_BIN"
# Every host tool except limactl/docker/brew comes from /bin and /usr/bin.
for f in /bin/* /usr/bin/* /usr/sbin/sysctl /sbin/sysctl; do
  [ -e "$f" ] || continue
  b="${f##*/}"
  [ -e "$BASE_BIN/$b" ] && continue
  case "$b" in limactl|docker|brew|qemu-system-x86_64|qemu-system-aarch64) continue ;; esac
  ln -s "$f" "$BASE_BIN/$b" 2>/dev/null || true
done

cat > "$T/limactl.stub" <<'STUB'
#!/bin/sh
S="${STUB_STATE:?}"
printf '%s\n' "$*" >> "$S/limactl.log"
VM="${ARTEX_VM_NAME:-artex-vm}"
case "${1:-}" in
  --version) echo "limactl version 2.3.2"; exit 0 ;;
  list)
    case "$(cat "$S/vm_status" 2>/dev/null || echo absent)" in
      Running) printf '{"name":"%s","hostname":"lima-%s","status":"Running","vmType":"vz"}\n' "$VM" "$VM" ;;
      Stopped) printf '{"name":"%s","hostname":"lima-%s","status":"Stopped","vmType":"vz"}\n' "$VM" "$VM" ;;
    esac
    exit 0 ;;
  start)
    if [ -e "$S/vm_start_fail" ]; then echo "stub: start failed" >&2; exit 1; fi
    echo Running > "$S/vm_status"; exit 0 ;;
  stop)
    if [ -e "$S/vm_stop_fail" ]; then echo "stub: stop failed" >&2; exit 1; fi
    echo Stopped > "$S/vm_status"; exit 0 ;;
  shell)
    if [ "$(cat "$S/vm_status" 2>/dev/null || echo absent)" != "Running" ]; then
      echo "stub limactl: VM $VM is not running" >&2; exit 1
    fi
    [ "${2:-}" = "--tty=false" ] && shift 2
    shift 1
    remote="${3:-}"
    case "$remote" in
      *"docker info"*)
        [ -e "$S/boot_fail" ] && exit 1
        exit 0 ;;
      *"findmnt"*)
        [ -f "$S/mounts" ] && cat "$S/mounts"
        exit 0 ;;
      *"test -f "*"artex-doctor-guest.sh"*)
        [ -e "$S/not_initialised" ] && exit 1
        exit 0 ;;
      *"artex-doctor-guest.sh --protocol"*)
        cat "$S/doctor.out" 2>/dev/null
        exit "$(cat "$S/doctor.rc" 2>/dev/null || echo 0)" ;;
      *"artex-bootstrap.sh"*)
        if [ -f "$S/slow_bootstrap" ]; then sleep "$(cat "$S/slow_bootstrap")"; fi
        cat "$S/bootstrap.out" 2>/dev/null
        exit "$(cat "$S/bootstrap.rc" 2>/dev/null || echo 0)" ;;
      *"docker compose ps"*)
        cat "$S/ps.out" 2>/dev/null
        exit "$(cat "$S/ps.rc" 2>/dev/null || echo 0)" ;;
      *"docker compose stop"*)
        [ -e "$S/stop_services_fail" ] && exit 1
        echo "stub: services stopped"; exit 0 ;;
      *"docker compose logs"*)
        echo "stub logs: $remote"; exit 0 ;;
      *"backup.sh"*)
        [ -e "$S/backup_fail" ] && exit 1
        cat "$S/backup.out" 2>/dev/null
        echo "stub: backup ok"
        exit 0 ;;
      *"tail -n 200"*)
        cat "$S/buildlog.out" 2>/dev/null
        exit 0 ;;
    esac
    echo "stub limactl shell (unhandled): $remote"
    exit 0 ;;
esac
exit 1
STUB
chmod +x "$T/limactl.stub"
ln -sf "$T/limactl.stub" "$LIMA_BIN/limactl"

cat > "$STUB/uname" <<'STUB'
#!/bin/sh
case "${1:-}" in
  -s) printf '%s\n' "${STUB_OS:-Darwin}" ;;
  -m) printf '%s\n' "${STUB_ARCH:-x86_64}" ;;
  *) for p in /usr/bin/uname /bin/uname; do [ -x "$p" ] && exec "$p" "$@"; done ;;
esac
STUB
cat > "$STUB/sw_vers" <<'STUB'
#!/bin/sh
printf '%s\n' "${STUB_MAC_VER:-14.5}"
STUB
cat > "$STUB/nproc" <<'STUB'
#!/bin/sh
if [ -n "${STUB_NCPU:-}" ]; then printf '%s\n' "$STUB_NCPU"; exit 0; fi
for p in /usr/bin/nproc /bin/nproc /usr/local/bin/nproc; do [ -x "$p" ] && exec "$p" "$@"; done
echo 4
STUB
cat > "$STUB/sysctl" <<'STUB'
#!/bin/sh
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "hw.memsize" ] && [ -n "${STUB_MEMSIZE:-}" ]; then printf '%s\n' "$STUB_MEMSIZE"; exit 0; fi
if [ "${1:-}" = "-n" ] && [ "${2:-}" = "hw.ncpu" ] && [ -n "${STUB_NCPU:-}" ]; then printf '%s\n' "$STUB_NCPU"; exit 0; fi
for p in /usr/sbin/sysctl /sbin/sysctl; do [ -x "$p" ] && exec "$p" "$@"; done
exit 1
STUB
cat > "$STUB/curl" <<'STUB'
#!/bin/sh
S="${STUB_STATE:?}"
printf '%s\n' "$*" >> "$S/curl.log"
case "$(cat "$S/http_mode" 2>/dev/null || echo ready)" in
  down) exit 7 ;;
  notready) echo '{"ready":false}'; exit 0 ;;
  *) echo '{"ready":true}'; exit 0 ;;
esac
STUB
cat > "$STUB/lsof" <<'STUB'
#!/bin/sh
S="${STUB_STATE:?}"
port=""
for a in "$@"; do case "$a" in -iTCP:*) port="${a#-iTCP:}" ;; esac; done
n=0; [ -f "$S/lsof.count" ] && n="$(cat "$S/lsof.count")"
n=$((n + 1)); echo "$n" > "$S/lsof.count"
printf '%s\n' "$*" >> "$S/lsof.log"
f="$S/lsof.$port"
if [ -f "$S/lsof.flip" ] && [ -f "$S/lsof.flip_at" ] && [ "$n" -ge "$(cat "$S/lsof.flip_at")" ]; then f="$S/lsof.flip"; fi
if [ -f "$f" ]; then
  echo "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME"
  cat "$f"
fi
exit 0
STUB
cat > "$STUB/git" <<'STUB'
#!/bin/sh
case "$*" in
  *--is-inside-work-tree*) echo true; exit 0 ;;
  *describe*) [ -n "${STUB_GIT_VERSION:-}" ] && { echo "$STUB_GIT_VERSION"; exit 0; }; exit 1 ;;
  *"rev-parse HEAD"*) [ -n "${STUB_GIT_REVISION:-}" ] && { echo "$STUB_GIT_REVISION"; exit 0; }; exit 1 ;;
esac
exit 1
STUB
cat > "$STUB/brew" <<'STUB'
#!/bin/sh
S="${STUB_STATE:?}"
printf '%s\n' "$*" >> "$S/brew.log"
[ -e "$S/brew_fail" ] && exit 1
if [ -n "${STUB_LIMA_STUB:-}" ]; then
  ln -sf "$STUB_LIMA_STUB" "$(dirname "$0")/limactl"
fi
echo "==> installed lima"
exit 0
STUB
chmod +x "$STUB"/*

# ── Case scaffolding ─────────────────────────────────────────────────────────
CASE=""
CLI_PATH="$STUB:$LIMA_BIN:$BASE_BIN"
CLI_ENV=()

setup_case(){
  CASE="$T/cases/$1"
  rm -rf "$CASE"
  mkdir -p "$CASE/checkout/scripts/lib" "$CASE/stub" "$CASE/home" "$CASE/state" "$CASE/config"
  cp "$ROOT/artex" "$CASE/checkout/artex"
  chmod +x "$CASE/checkout/artex"
  cp "$ROOT/scripts/lib/"*.sh "$CASE/checkout/scripts/lib/"
  cp "$ROOT/.env.example" "$CASE/checkout/.env.example"
  cat > "$CASE/checkout/scripts/artex-vm.sh" <<'STUB'
#!/bin/sh
S="${STUB_STATE:?}"
printf '%s\n' "$*" >> "$S/vm.log"
case "${1:-}" in
  create)
    [ -e "$S/create_fail" ] && exit 1
    echo Running > "$S/vm_status"
    printf 'create_env_memory=%s\n' "${ARTEX_VM_MEMORY_GIB:-}" >> "$S/vm.log"
    echo "stub artex-vm create" ;;
  copy)
    [ -e "$S/copy_fail" ] && exit 1
    echo "stub artex-vm copy" ;;
  *) exit 2 ;;
esac
STUB
  chmod +x "$CASE/checkout/scripts/artex-vm.sh"
  : > "$CASE/stub/limactl.log"
  : > "$CASE/stub/curl.log"
  rm -f "$CASE/stub/lsof.count" "$CASE/stub/lsof.8787" "$CASE/stub/lsof.8788" "$CASE/stub/lsof.flip" "$CASE/stub/lsof.flip_at"
  CLI_PATH="$STUB:$LIMA_BIN:$BASE_BIN"
  CLI_ENV=()
  # Default guest bootstrap transcript: a successful fresh install.
  cat > "$CASE/stub/bootstrap.out" <<'BOOT'
ARTEX_STAGE|OK|Runtime requirements|Docker 27.5.1 · Compose 2.32.4 · buildx · 4 CPU · 6 GiB RAM · 30 GiB free
ARTEX_STAGE|OK|Secrets|generated in .env (mode 0600; secrets never printed)
ARTEX_STAGE|OK|Container images|built from this checkout (4 images)
ARTEX_STAGE|OK|Services|started (postgres, artex-runner, artex; volumes preserved)
ARTEX_STAGE|OK|Application readiness|http://127.0.0.1:8787/api/ready -> ready (inside VM)
BOOT
  printf '0\n' > "$CASE/stub/bootstrap.rc"
  cat > "$CASE/stub/doctor.out" <<'DOC'
ARTEX_CHECK|OK|Container runtime|Docker 27.5.1|
ARTEX_CHECK|OK|Docker Compose|2.32.4|
ARTEX_CHECK|OK|docker buildx|available|
ARTEX_CHECK|OK|Secrets|POSTGRES_PASSWORD set|
ARTEX_CHECK|OK|Services|postgres healthy, artex-runner healthy, artex running|
ARTEX_CHECK|OK|Panel readiness (inside VM)|http://127.0.0.1:8787/api/ready -> ready|
DOC
  printf '0\n' > "$CASE/stub/doctor.rc"
  printf 'Running\n' > "$CASE/stub/vm_status"
}

run_cli(){
  OUT="$CASE/out.txt"; ERR="$CASE/err.txt"
  env PATH="$CLI_PATH" HOME="$CASE/home" XDG_STATE_HOME="$CASE/state" XDG_CONFIG_HOME="$CASE/config" \
    STUB_STATE="$CASE/stub" NO_COLOR=1 STUB_NCPU=4 STUB_MEMSIZE=17179869184 \
    ARTEX_HOST_READY_TIMEOUT=1 ARTEX_HOST_READY_POLL=0 ARTEX_READY_TIMEOUT=1 \
    ARTEX_VM_BOOT_TIMEOUT=1 ARTEX_VM_POLL=0 ${CLI_ENV[@]+"${CLI_ENV[@]}"} \
    "$CASE/checkout/artex" "$@" > "$OUT" 2> "$ERR"
  RC=$?
}
out_has(){ grep -qF -- "$1" "$OUT"; }
err_has(){ grep -qF -- "$1" "$ERR"; }
out_not(){ ! grep -qF -- "$1" "$OUT"; }
err_not(){ ! grep -qF -- "$1" "$ERR"; }
any_has(){ out_has "$1" || err_has "$1"; }
lima_has(){ grep -qF -- "$1" "$CASE/stub/limactl.log" 2>/dev/null; }
no_ready_banner(){ out_not "ARTEX is ready."; }
mode_of(){ stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null; }

echo "== help, usage errors and argument validation =="
setup_case help
run_cli help
check "help exits 0" test "$RC" -eq 0
check "help lists every command" bash -c 'for c in start stop restart status doctor logs update backup help; do grep -qE "^  $c " "'"$OUT"'" || exit 1; done'
check "help documents --verbose and --no-color" bash -c 'grep -q -- "--verbose" "'"$OUT"'" && grep -q -- "--no-color" "'"$OUT"'"'
run_cli
check "no command prints help and exits 0" bash -c '[ "'"$RC"'" -eq 0 ] && grep -q "Usage: ./artex COMMAND" "'"$OUT"'"'
run_cli bogus
check "unknown command exits 2" test "$RC" -eq 2
check "unknown command names the command" err_has "unknown command: bogus"
run_cli start extra
check "start with extra argument exits 2" test "$RC" -eq 2
check "extra argument reported" err_has "start does not take arguments: extra"
run_cli status --bogus
check "unknown option is rejected (never treated as data)" test "$RC" -eq 2
check "unknown option reaches no lima command" bash -c '[ ! -s "'"$CASE"'/stub/limactl.log" ]'
check "no limactl was invoked for usage errors" test ! -s "$CASE/stub/limactl.log"

setup_case bad-vm-name
CLI_ENV=(ARTEX_VM_NAME='Bad Name')
run_cli start
check "invalid ARTEX_VM_NAME is rejected with exit 2" test "$RC" -eq 2
check "invalid VM name message is explicit" err_has "ARTEX_VM_NAME must match [a-z][a-z0-9-]*"
check "invalid VM name invokes nothing" test ! -s "$CASE/stub/limactl.log"
CLI_ENV=(ARTEX_VM_NAME='-leading')
run_cli start
check "VM name starting with a dash is rejected" test "$RC" -eq 2
CLI_ENV=(ARTEX_VM_NAME='9starts-with-digit')
run_cli start
check "VM name starting with a digit is rejected" test "$RC" -eq 2
CLI_ENV=()

echo "== host preflight failures =="
setup_case preflight-os
CLI_ENV=(STUB_OS=Plan9)
run_cli start
check "unsupported OS fails at System requirements" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] System requirements: unsupported operating system: Plan9" "'"$ERR"'"'
check "failure shows the stage line" err_has "stage: System requirements"
check "failure shows a recovery line" err_has "recovery:"
check "unsupported OS never touches Lima" test ! -s "$CASE/stub/limactl.log"
check "no readiness banner on failure" no_ready_banner
CLI_ENV=(STUB_ARCH=sparc)
run_cli start
check "unsupported CPU architecture fails preflight" err_has "unsupported CPU architecture: sparc"
CLI_ENV=()

setup_case preflight-cpu
CLI_ENV=(STUB_NCPU=1)
run_cli start
check "too few host CPUs fails preflight" err_has "the host has 1 logical CPU(s), at least 2 required"
check "CPU failure runs no VM step" test ! -e "$CASE/stub/vm.log"
CLI_ENV=(STUB_MEMSIZE=4294967296)
run_cli start
check "too little host RAM fails preflight" err_has "the host has 4 GiB RAM, at least 8 GiB required"
CLI_ENV=(ARTEX_MIN_HOST_DISK_GIB=999999)
run_cli start
check "too little host disk fails preflight" err_has "free on the volume holding this checkout"
CLI_ENV=()

setup_case preflight-old-macos
CLI_ENV=(STUB_MAC_VER=12.6)
run_cli start
check "macOS older than 13.5 without qemu fails" err_has "older than 13.5"
check "old macOS recovery mentions qemu and ARTEX_VM_TYPE" err_has "ARTEX_VM_TYPE=qemu"
CLI_ENV=(STUB_MAC_VER=12.6 ARTEX_VM_TYPE=qemu)
run_cli start
check "old macOS with ARTEX_VM_TYPE=qemu is accepted" test "$RC" -eq 0
CLI_ENV=()

echo "== missing Lima (non-interactive: no silent install) =="
setup_case no-lima
CLI_PATH="$STUB:$BASE_BIN"
run_cli start
check "missing limactl fails preflight" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] System requirements: Lima (limactl) is not installed" "'"$ERR"'"'
check "missing limactl recovery gives install instruction" err_has "brew install lima"
check "non-TTY never calls brew without consent" test ! -e "$CASE/stub/brew.log"
check "missing limactl creates no host state or checkout changes" bash -c '[ ! -e "'"$CASE"'/checkout/.env" ]'
run_cli doctor
check "doctor reports missing limactl as a failure" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "limactl is not installed" "'"$OUT"'" "'"$ERR"'"'

# Interactive consent is exercised on a pseudo-terminal when `script` works.
if command -v script >/dev/null 2>&1; then
  setup_case pty-decline
  rm -f "$STUB/limactl"
  pty_wrapper="$CASE/wrapper.sh"
  cat > "$pty_wrapper" <<WRAP
#!/bin/sh
exec env PATH="$STUB:$BASE_BIN" HOME="$CASE/home" XDG_STATE_HOME="$CASE/state" XDG_CONFIG_HOME="$CASE/config" \\
  STUB_STATE="$CASE/stub" NO_COLOR=1 STUB_LIMA_STUB="$T/limactl.stub" \\
  "$CASE/checkout/artex" start
WRAP
  chmod +x "$pty_wrapper"
  pty_out="$CASE/pty.out"
  if [ "$(uname -s 2>/dev/null || echo unknown)" = "Darwin" ]; then
    { { sleep 1; printf 'n\n'; } | script -q "$pty_out" "$pty_wrapper" >/dev/null 2>&1; } || true
  else
    { { sleep 1; printf 'n\n'; } | script -q -c "$pty_wrapper" "$pty_out" >/dev/null 2>&1; } || true
  fi
  if grep -q "Lima (limactl) is required" "$pty_out" 2>/dev/null; then
    check "interactive prompt appears when limactl is missing" grep -q "\[y/N\]" "$pty_out"
    check "answering 'n' does not run brew" test ! -e "$CASE/stub/brew.log"
    check "answering 'n' reports Lima was not installed" grep -q "was not installed" "$pty_out"
  else
    skip_case "interactive prompt test (pseudo-terminal unavailable in this environment)"
  fi

  setup_case pty-accept
  rm -f "$STUB/limactl"
  : > "$CASE/stub/vm_status"
  cat > "$pty_wrapper" <<WRAP
#!/bin/sh
exec env PATH="$STUB:$BASE_BIN" HOME="$CASE/home" XDG_STATE_HOME="$CASE/state" XDG_CONFIG_HOME="$CASE/config" \\
  STUB_STATE="$CASE/stub" NO_COLOR=1 STUB_LIMA_STUB="$T/limactl.stub" \\
  "$CASE/checkout/artex" start
WRAP
  chmod +x "$pty_wrapper"
  pty_out="$CASE/pty.out"
  if [ "$(uname -s 2>/dev/null || echo unknown)" = "Darwin" ]; then
    { { sleep 1; printf 'y\n'; } | script -q "$pty_out" "$pty_wrapper" >/dev/null 2>&1; } || true
  else
    { { sleep 1; printf 'y\n'; } | script -q -c "$pty_wrapper" "$pty_out" >/dev/null 2>&1; } || true
  fi
  if grep -q "Lima (limactl) is required" "$pty_out" 2>/dev/null; then
    check "answering 'y' installs Lima through brew only after consent" bash -c 'grep -q "install lima" "'"$CASE"'/stub/brew.log"'
    check "after consent the VM is created and ARTEX becomes ready" bash -c 'grep -q "ARTEX is ready. http://127.0.0.1:8787" "'"$pty_out"'" && grep -q "create" "'"$CASE"'/stub/vm.log"'
  else
    skip_case "interactive consent test (pseudo-terminal unavailable in this environment)"
  fi
  rm -f "$STUB/limactl"
else
  skip_case "interactive consent tests (script(1) is not available)"
fi

echo "== start: happy path on a running VM =="
setup_case start-running
run_cli start
check "start exits 0" test "$RC" -eq 0
check "successful start prints no failures or warnings" bash -c '! grep -qE "^\[(FAIL|WARN)\]" "'"$ERR"'"'
check "System requirements OK" out_has "[OK] System requirements (Darwin x86_64 · 4 CPU · 16 GiB RAM"
check "Isolated VM OK with no host mounts" out_has "[OK] Isolated VM (artex-vm · Lima 2.3.2 · running, no host mounts)"
check "Source sync OK" out_has "[OK] Source sync (checkout copied; .env, keys, data, backups and .git stay out of the transfer)"
check "guest Runtime requirements relayed" out_has "[OK] Runtime requirements (Docker 27.5.1 · Compose 2.32.4"
check "guest Secrets relayed" out_has "[OK] Secrets (generated in .env (mode 0600; secrets never printed))"
check "guest Container images relayed" out_has "[OK] Container images (built from this checkout (4 images))"
check "guest Services relayed" out_has "[OK] Services (started (postgres, artex-runner, artex; volumes preserved))"
check "guest Application readiness line is not trusted blindly" out_not "[OK] Application readiness (http://127.0.0.1:8787/api/ready -> ready (inside VM))"
check "Application readiness verified from host" out_has "[OK] Application readiness (http://127.0.0.1:8787/api/ready -> ready (verified from host))"
check "final banner is exact" out_has "ARTEX is ready. http://127.0.0.1:8787"
check "progress block is in the expected stage order" bash -c 'grep "^\[OK\]" "'"$OUT"'" | awk "{print \$2}" | tr "\n" ";" | grep -qx "System;Isolated;Source;Runtime;Secrets;Container;Services;Application;"'
check "bootstrap called with --protocol and no rebuild/restart flags" bash -c 'grep -qE "artex-bootstrap.sh --protocol[[:punct:]]?\$" "'"$CASE"'/stub/limactl.log" && ! grep -q -- "--rebuild" "'"$CASE"'/stub/limactl.log" && ! grep -q -- "--restart" "'"$CASE"'/stub/limactl.log"'
check "sync copies into the guest checkout" bash -c 'grep -qx "copy" "'"$CASE"'/stub/vm.log"'
check "VM is never created or destroyed on an existing running VM" bash -c '! grep -qE "^(create|destroy) " "'"$CASE"'/stub/vm.log"'
check "host checkout never receives a .env" test ! -e "$CASE/checkout/.env"
check "host lock is released after success" test ! -e "$CASE/state/artex/artex-vm.lock"
check "host state dir is private (0700)" test "$(mode_of "$CASE/state/artex")" = 700
check "host guest log is private (0600)" test "$(mode_of "$CASE/state/artex/logs/guest.log")" = 600
check "guest transcript is recorded in the host log" grep -q "ARTEX_STAGE|OK|Secrets|" "$CASE/state/artex/logs/guest.log"
check "host readiness check hit /api/ready" grep -q "http://127.0.0.1:8787/api/ready" "$CASE/stub/curl.log"

echo "== start: fresh VM creation =="
setup_case start-fresh
: > "$CASE/stub/vm_status"
: > "$CASE/stub/limactl.log"
run_cli start
check "fresh start exits 0" test "$RC" -eq 0
check "fresh VM is created through scripts/artex-vm.sh" bash -c 'grep -qx "create" "'"$CASE"'/stub/vm.log"'
check "fresh VM passes isolation check after creation" out_has "[OK] Isolated VM (artex-vm · Lima 2.3.2 · running, no host mounts)"
check "16 GiB host leaves the VM memory default (6 GiB) untouched" bash -c 'grep -qx "create_env_memory=" "'"$CASE"'/stub/vm.log"'
check "fresh start waits for Docker inside the VM" bash -c 'grep -q "docker info" "'"$CASE"'/stub/limactl.log"'

setup_case start-lowmem
: > "$CASE/stub/vm_status"
CLI_ENV=(STUB_MEMSIZE=8589934592)
run_cli start
check "8 GiB host still boots (above the 8 GiB minimum)" test "$RC" -eq 0
check "8 GiB host sizes the VM to 4 GiB instead of 6 GiB" bash -c 'grep -qx "create_env_memory=4" "'"$CASE"'/stub/vm.log"'
CLI_ENV=(STUB_MEMSIZE=8589934592 ARTEX_VM_MEMORY_GIB=2)
: > "$CASE/stub/vm_status"; : > "$CASE/stub/vm.log"
run_cli start
check "explicit ARTEX_VM_MEMORY_GIB wins on a low-memory host" bash -c 'grep -qx "create_env_memory=2" "'"$CASE"'/stub/vm.log"'
CLI_ENV=()

setup_case start-fresh-create-fail
: > "$CASE/stub/vm_status"
: > "$CASE/stub/create_fail"
run_cli start
check "VM creation failure is reported at Isolated VM" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Isolated VM: creating Lima VM '\''artex-vm'\'' failed" "'"$ERR"'"'
check "VM creation failure points to the log and recovery" err_has "logs/vm-create.log"
check "VM creation failure does not claim readiness" no_ready_banner
check "VM creation failure never calls the guest bootstrap" bash -c '! grep -q "artex-bootstrap.sh" "'"$CASE"'/stub/limactl.log"'

echo "== start: stopped VM and reboot recovery =="
setup_case start-stopped
printf 'Stopped\n' > "$CASE/stub/vm_status"
run_cli start
check "stopped VM is started and start succeeds" test "$RC" -eq 0
check "limactl start is called for the stopped VM" bash -c 'grep -q "^start --tty=false artex-vm$" "'"$CASE"'/stub/limactl.log"'
check "stopped VM is not recreated" bash -c '! grep -q "^create" "'"$CASE"'/stub/vm.log"'
check "start after stop restores readiness" out_has "ARTEX is ready. http://127.0.0.1:8787"
run_cli stop
check "stop exits 0" test "$RC" -eq 0
check "stop stops the compose services first" bash -c 'grep -q "docker compose stop" "'"$CASE"'/stub/limactl.log"'
check "stop then stops the VM" bash -c 'grep -q "^stop artex-vm$" "'"$CASE"'/stub/limactl.log"'
check "stop keeps the VM and never calls destroy" bash -c '! grep -q "^destroy" "'"$CASE"'/stub/vm.log"'
check "stop prints a clear stopped message" out_has "ARTEX is stopped. Run ./artex start to start it again."
check "VM status is now stopped" test "$(cat "$CASE/stub/vm_status")" = Stopped
run_cli start
check "start after stop works again" test "$RC" -eq 0

setup_case start-vm-boot-fail
printf 'Stopped\n' > "$CASE/stub/vm_status"
: > "$CASE/stub/boot_fail"
CLI_ENV=(ARTEX_VM_BOOT_TIMEOUT=1 ARTEX_VM_POLL=0)
run_cli start
check "Docker not reachable in the VM fails at Isolated VM" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Isolated VM: Docker inside VM '\''artex-vm'\'' did not become reachable" "'"$ERR"'"'
check "boot failure recovery suggests systemctl status docker" err_has "systemctl status docker"
check "boot failure never reaches guest bootstrap" bash -c '! grep -q "artex-bootstrap.sh" "'"$CASE"'/stub/limactl.log"'
check "boot failure never claims readiness" no_ready_banner
CLI_ENV=()

setup_case start-vm-start-fail
printf 'Stopped\n' > "$CASE/stub/vm_status"
: > "$CASE/stub/vm_start_fail"
run_cli start
check "limactl start failure is reported at Isolated VM" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Isolated VM: starting Lima VM '\''artex-vm'\'' failed" "'"$ERR"'"'
check "limactl start failure names the log" err_has "logs/vm-start.log"

echo "== start: host mounts / isolation guard =="
setup_case start-host-mounts
printf '/Users\n' > "$CASE/stub/mounts"
run_cli start
check "host mount inside the VM fails at Isolated VM" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Isolated VM: host directories are mounted inside VM '\''artex-vm'\'': /Users" "'"$ERR"'"'
check "host mount failure mentions mounts: []" err_has "mounts: []"
check "host mount failure never syncs or bootstraps" bash -c 'grep -q "docker info" "'"$CASE"'/stub/limactl.log" && ! grep -q "artex-bootstrap.sh" "'"$CASE"'/stub/limactl.log" && [ ! -s "'"$CASE"'/stub/vm.log" ]'
check "host mount failure never claims readiness" no_ready_banner

echo "== start: host port handling =="
setup_case port-foreign-loopback
printf 'nginx 42 user 4u IPv4 0x1 0t0 TCP 127.0.0.1:8787\n' > "$CASE/stub/lsof.8787"
run_cli start
check "port 8787 held by a non-Lima process fails preflight" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] System requirements: port 8787 is already in use by nginx (pid 42)" "'"$ERR"'"'
check "port conflict recovery suggests freeing the port" err_has "free port 8787"
check "port conflict never touches Lima or the VM" bash -c '[ ! -s "'"$CASE"'/stub/vm.log" ] && ! grep -q "artex-bootstrap.sh" "'"$CASE"'/stub/limactl.log"'

setup_case port-non-loopback
printf 'python3 77 user 4u IPv4 0x1 0t0 TCP 0.0.0.0:8787\n' > "$CASE/stub/lsof.8787"
run_cli start
check "non-loopback listener fails preflight" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "port 8787 is listening on a non-loopback address (0.0.0.0:8787, python3 pid 77)" "'"$ERR"'"'
check "non-loopback recovery demands loopback" err_has "only exposes loopback ports"

setup_case port-8788-conflict
printf 'caddy 9 user 4u IPv4 0x1 0t0 TCP 127.0.0.1:8788\n' > "$CASE/stub/lsof.8788"
run_cli start
check "port 8788 conflicts are detected too" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "port 8788 is already in use by caddy (pid 9)" "'"$ERR"'"'

setup_case port-lima-running
printf 'limactl 993 user 4u IPv4 0x1 0t0 TCP 127.0.0.1:8787\n' > "$CASE/stub/lsof.8787"
printf 'limactl 993 user 5u IPv6 0x1 0t0 TCP [::1]:8788\n' > "$CASE/stub/lsof.8788"
run_cli start
check "loopback forwards owned by limactl on a running VM are accepted" test "$RC" -eq 0

setup_case port-lima-while-stopped
printf 'Stopped\n' > "$CASE/stub/vm_status"
printf 'limactl 993 user 4u IPv4 0x1 0t0 TCP 127.0.0.1:8787\n' > "$CASE/stub/lsof.8787"
run_cli start
check "leftover forward from another VM while stopped is refused" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "port 8787 is already in use by limactl (pid 993)" "'"$ERR"'"'
check "leftover forward refusal explains port conflicts" err_has "or free port 8787"

echo "== start: guest failure protocol =="
setup_case guest-build-fail
cat > "$CASE/stub/bootstrap.out" <<'BOOT'
ARTEX_STAGE|OK|Runtime requirements|Docker 27.5.1
ARTEX_STAGE|OK|Secrets|generated in .env (mode 0600; secrets never printed)
ARTEX_FAIL|Container images|docker compose build failed (exit 1); log: ~/.artex/logs/build.log|inside the VM run: tail -n 80 ~/.artex/logs/build.log; or rerun ./artex start --verbose
BOOT
printf '1\n' > "$CASE/stub/bootstrap.rc"
run_cli start
check "guest failure exits 1" test "$RC" -eq 1
check "guest failure is shown with stage and message" bash -c 'grep -qF "[FAIL] Container images: docker compose build failed (exit 1); log: ~/.artex/logs/build.log" "'"$ERR"'"'
check "guest failure keeps the guest recovery instruction" err_has "recovery: inside the VM run: tail -n 80 ~/.artex/logs/build.log; or rerun ./artex start --verbose"
check "stages completed before the failure are still shown" out_has "[OK] Runtime requirements (Docker 27.5.1)"
check "guest failure never reports readiness" bash -c '! grep -q "Application readiness" "'"$OUT"'" "'"$ERR"'"'
check "guest failure does not print the ready banner" no_ready_banner
check "host readiness is not attempted after guest failure" bash -c '! grep -q "api/ready" "'"$CASE"'/stub/curl.log"'

setup_case guest-fail-rc0
printf 'ARTEX_FAIL|Services|docker compose up -d failed (exit 1); log: ~/.artex/logs/up.log|inspect the log\n' > "$CASE/stub/bootstrap.out"
printf '0\n' > "$CASE/stub/bootstrap.rc"
run_cli start
check "a fail record fails even if the guest exit code is 0" test "$RC" -eq 1
check "fail record is surfaced at Services" err_has "[FAIL] Services: docker compose up -d failed"

setup_case guest-crash
printf 'totally unexpected noise\n' > "$CASE/stub/bootstrap.out"
printf '3\n' > "$CASE/stub/bootstrap.rc"
run_cli start
check "guest crash without a fail record exits 1" test "$RC" -eq 1
check "guest crash is reported as an unstructured failure" err_has "[FAIL] Guest bootstrap: the bootstrap inside VM 'artex-vm' exited with code 3 without a structured failure"
check "non-protocol noise is hidden without --verbose" bash -c '! grep -q "totally unexpected noise" "'"$OUT"'" "'"$ERR"'"'
check "noise is still captured in the guest log" grep -q "totally unexpected noise" "$CASE/state/artex/logs/guest.log"
check "guest crash does not claim readiness" no_ready_banner

setup_case guest-crash-verbose
printf 'totally unexpected noise\n' > "$CASE/stub/bootstrap.out"
printf '3\n' > "$CASE/stub/bootstrap.rc"
run_cli start --verbose
check "--verbose shows captured non-protocol output on stderr" err_has "totally unexpected noise"
check "--verbose crash still exits 1" test "$RC" -eq 1

setup_case guest-warn
printf 'ARTEX_WARN|could not record the image build fingerprint; the next start may rebuild\nARTEX_STAGE|OK|Runtime requirements|Docker 27.5.1\nARTEX_STAGE|OK|Secrets|existing .env preserved (mode 0600; secrets not regenerated)\nARTEX_STAGE|OK|Container images|up to date (build skipped)\nARTEX_STAGE|OK|Services|started (postgres, artex-runner, artex; volumes preserved)\nARTEX_STAGE|OK|Application readiness|http://127.0.0.1:8787/api/ready -> ready (inside VM)\n' > "$CASE/stub/bootstrap.out"
run_cli start
check "guest warning is relayed" out_has "[WARN] could not record the image build fingerprint; the next start may rebuild"
check "warnings do not fail the start" test "$RC" -eq 0
check "idempotent guest messages are relayed verbatim" out_has "[OK] Container images (up to date (build skipped))"
check "idempotent start still ends ready" out_has "ARTEX is ready. http://127.0.0.1:8787"

setup_case sync-fail
: > "$CASE/stub/copy_fail"
run_cli start
check "sync failure is reported at Source sync" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Source sync: copying the checkout into VM '\''artex-vm'\'' failed" "'"$ERR"'"'
check "sync failure never runs the guest bootstrap" bash -c '! grep -q "artex-bootstrap.sh" "'"$CASE"'/stub/limactl.log"'
check "sync failure never claims readiness" no_ready_banner

echo "== start: host readiness is authoritative =="
setup_case host-not-ready
printf 'notready\n' > "$CASE/stub/http_mode"
run_cli start
check "host readiness timeout exits 1" test "$RC" -eq 1
check "host readiness failure is reported at Application readiness" bash -c 'grep -qF "[FAIL] Application readiness: http://127.0.0.1:8787/api/ready did not report ready from the host within 1s" "'"$ERR"'"'
check "host readiness failure never prints the ready banner" no_ready_banner
check "guest success record alone is not reported as ready" bash -c '! grep -q "\[OK\] Application readiness" "'"$OUT"'"'

setup_case host-http-down
printf 'down\n' > "$CASE/stub/http_mode"
run_cli start
check "host readiness handles an unreachable endpoint" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "did not report ready from the host" "'"$ERR"'"'

setup_case host-port-exposed-late
printf 'limactl 993 user 4u IPv4 0x1 0t0 TCP 127.0.0.1:8787\n' > "$CASE/stub/lsof.8787"
printf 'evil 66 user 4u IPv4 0x1 0t0 TCP 0.0.0.0:8787\n' > "$CASE/stub/lsof.flip"
printf '5\n' > "$CASE/stub/lsof.flip_at"
run_cli start
check "a listener appearing beyond loopback after start is refused" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "port 8787 is listening beyond loopback" "'"$ERR"'"'
check "beyond-loopback failure prints no ready banner" no_ready_banner

echo "== start: parallel runs and stale locks =="
setup_case parallel
printf '2\n' > "$CASE/stub/slow_bootstrap"
( env PATH="$CLI_PATH" HOME="$CASE/home" XDG_STATE_HOME="$CASE/state" XDG_CONFIG_HOME="$CASE/config" \
    STUB_STATE="$CASE/stub" NO_COLOR=1 STUB_NCPU=4 STUB_MEMSIZE=17179869184 \
    ARTEX_HOST_READY_TIMEOUT=5 ARTEX_HOST_READY_POLL=0 ARTEX_READY_TIMEOUT=1 ARTEX_VM_BOOT_TIMEOUT=1 ARTEX_VM_POLL=0 \
    "$CASE/checkout/artex" start > "$CASE/first.out" 2> "$CASE/first.err"; echo $? > "$CASE/first.rc" ) &
first_pid=$!
i=0
while [ ! -f "$CASE/state/artex/artex-vm.lock/pid" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
check "first start acquired the host lock" test -f "$CASE/state/artex/artex-vm.lock/pid"
CLI_ENV=(ARTEX_LOCK_TIMEOUT=1 ARTEX_LOCK_POLL=0.1)
run_cli start
CLI_ENV=()
check "second concurrent start fails at Bootstrap lock" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Bootstrap lock: another ./artex command for VM '\''artex-vm'\'' is still running" "'"$ERR"'"'
check "lock failure gives a recovery instruction" err_has "remove $CASE/state/artex/artex-vm.lock"
check "waiting start reported the lock holder" err_has "waiting for another artex process to finish"
wait "$first_pid" 2>/dev/null
check "first start completes successfully while the second was rejected" bash -c '[ "$(cat "'"$CASE"'/first.rc")" = 0 ] && grep -q "ARTEX is ready. http://127.0.0.1:8787" "'"$CASE"'/first.out"'
check "only one bootstrap ran to completion" bash -c '[ "$(grep -c "artex-bootstrap.sh" "'"$CASE"'/stub/limactl.log")" = 1 ]'
check "host lock is released once the first start ends" test ! -e "$CASE/state/artex/artex-vm.lock"

setup_case stale-lock
mkdir -p "$CASE/state/artex/artex-vm.lock"
printf '999999\n' > "$CASE/state/artex/artex-vm.lock/pid"
run_cli start
check "stale host lock with a dead pid is recovered" test "$RC" -eq 0
check "stale lock is gone after a successful start" test ! -e "$CASE/state/artex/artex-vm.lock"

echo "== restart and update =="
setup_case restart
run_cli restart
check "restart exits 0" test "$RC" -eq 0
check "restart passes --restart to the guest bootstrap" bash -c 'grep -q "artex-bootstrap.sh --protocol --restart" "'"$CASE"'/stub/limactl.log"'
check "restart does not force a rebuild" bash -c '! grep -q -- "--rebuild" "'"$CASE"'/stub/limactl.log"'
check "restart verifies readiness from the host" out_has "[OK] Application readiness (http://127.0.0.1:8787/api/ready -> ready (verified from host))"
check "restart ends with the ready banner" out_has "ARTEX is ready. http://127.0.0.1:8787"

setup_case update
run_cli update
check "update exits 0" test "$RC" -eq 0
check "update syncs the checkout into the VM" bash -c 'grep -qx "copy" "'"$CASE"'/stub/vm.log"'
check "update passes --rebuild to the guest bootstrap" bash -c 'grep -q "artex-bootstrap.sh --protocol --rebuild" "'"$CASE"'/stub/limactl.log"'
check "update does not pass --restart" bash -c '! grep -q -- "--restart" "'"$CASE"'/stub/limactl.log"'
check "update finishes with host-verified readiness" out_has "ARTEX is ready. http://127.0.0.1:8787"

setup_case build-identity
CLI_ENV=(STUB_GIT_VERSION=v1.2.3 STUB_GIT_REVISION=0123456789abcdef0123456789abcdef01234567)
run_cli start
check "git version is passed to the guest bootstrap" grep -qF "ARTEX_BUILD_VERSION='v1.2.3'" "$CASE/stub/limactl.log"
check "git revision is passed to the guest bootstrap" grep -qF "ARTEX_BUILD_REVISION='0123456789abcdef0123456789abcdef01234567'" "$CASE/stub/limactl.log"
CLI_ENV=(STUB_GIT_VERSION='bad value; rm -rf /' STUB_GIT_REVISION='zzz')
run_cli start
check "invalid build identity strings are passed single-quoted (guest validates)" grep -qF "ARTEX_BUILD_VERSION='bad value; rm -rf /'" "$CASE/stub/limactl.log"
CLI_ENV=()

echo "== stop =="
setup_case stop-absent
: > "$CASE/stub/vm_status"
run_cli stop
check "stop on an absent VM exits 0" test "$RC" -eq 0
check "stop on an absent VM says nothing is running" out_has "[OK] Stop (VM artex-vm does not exist; nothing is running)"
check "stop on an absent VM never enters or stops a VM" bash -c '! grep -qE "^(shell|stop|start) " "'"$CASE"'/stub/limactl.log"'

setup_case stop-already-stopped
printf 'Stopped\n' > "$CASE/stub/vm_status"
run_cli stop
check "stop on an already stopped VM exits 0" test "$RC" -eq 0
check "stop on a stopped VM reports data kept" out_has "[OK] Stop (VM artex-vm is already stopped (status: Stopped); data, volumes and secrets are kept)"
check "stop on a stopped VM never enters or stops a VM" bash -c '! grep -qE "^(shell|stop|start) " "'"$CASE"'/stub/limactl.log"'

setup_case stop-services-fail
: > "$CASE/stub/stop_services_fail"
run_cli stop
check "compose stop failure is reported at Stop" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Stop: stopping the ARTEX services inside VM '\''artex-vm'\'' failed" "'"$ERR"'"'
check "compose stop failure leaves the VM running (no limactl stop)" bash -c '! grep -q "^stop " "'"$CASE"'/stub/limactl.log"'
check "compose stop failure says nothing was lost" err_has "the VM was left running so nothing is lost"

setup_case stop-vm-fail
: > "$CASE/stub/vm_stop_fail"
run_cli stop
check "limactl stop failure is reported at Isolated VM" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Isolated VM: stopping Lima VM '\''artex-vm'\'' failed" "'"$ERR"'"'
check "limactl stop failure recovery mentions --force" err_has "limactl stop --force artex-vm"
check "failed stop does not print the stopped banner" out_not "ARTEX is stopped."
check "host lock is released after a failed stop" test ! -e "$CASE/state/artex/artex-vm.lock"

echo "== status =="
setup_case status-absent
: > "$CASE/stub/vm_status"
run_cli status
check "status on an absent VM exits 0" test "$RC" -eq 0
check "status reports the VM state" out_has "VM: artex-vm (absent)"
check "status reports ARTEX is not running" out_has "ARTEX: not running (run ./artex start)"

setup_case status-stopped
printf 'Stopped\n' > "$CASE/stub/vm_status"
run_cli status
check "status on a stopped VM shows Stopped and not running" bash -c 'grep -qx "VM: artex-vm (Stopped)" "'"$OUT"'" && grep -q "ARTEX: not running" "'"$OUT"'"'
check "status on a stopped VM does not enter the guest" bash -c '! grep -q "docker compose ps" "'"$CASE"'/stub/limactl.log"'

setup_case status-running
cat > "$CASE/stub/ps.out" <<'PS'
NAME                IMAGE               STATUS
artex-postgres-1    postgres:16-alpine  Up 5 minutes (healthy)
artex-artex-runner-1 artex-runner:local Up 5 minutes (healthy)
artex-artex-1       artex:local         Up 5 minutes
PS
run_cli status
check "status on a running VM exits 0" test "$RC" -eq 0
check "status shows the compose services" out_has "artex-postgres-1"
check "status shows ready from the host check" out_has "Readiness: ready (http://127.0.0.1:8787/api/ready -> {\"ready\":true})"
check "status is read-only (no compose up/restart/stop)" bash -c '! grep -qE "compose (up|restart|stop|build)" "'"$CASE"'/stub/limactl.log"'

setup_case status-not-ready
printf 'notready\n' > "$CASE/stub/http_mode"
run_cli status
check "status reports not ready when /api/ready is false" bash -c '[ "'"$RC"'" -eq 0 ] && grep -q "Readiness: not ready" "'"$OUT"'"'

setup_case status-ps-fail
printf '1\n' > "$CASE/stub/ps.rc"
printf 'Cannot connect to the Docker daemon\n' > "$CASE/stub/ps.out"
run_cli status
check "status reports a services failure with exit 1" test "$RC" -eq 1
check "status failure names the stage and recovery" bash -c 'grep -q "\[FAIL\] Services: could not list containers inside VM artex-vm" "'"$ERR"'" && grep -q "stage: Status" "'"$ERR"'" && grep -q "recovery:" "'"$ERR"'"'

echo "== logs =="
setup_case logs-stopped
printf 'Stopped\n' > "$CASE/stub/vm_status"
run_cli logs
check "logs on a stopped VM fails at Logs" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Logs: VM '\''artex-vm'\'' is not running" "'"$ERR"'"'
run_cli logs --build
check "logs --build on a stopped VM fails at Logs" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Logs: VM '\''artex-vm'\'' is not running" "'"$ERR"'"'

setup_case logs-running
printf 'stub build log line\n' > "$CASE/stub/buildlog.out"
run_cli logs
check "logs default tail is 100 and unfollowed" bash -c 'grep -qF "docker compose logs --tail=100" "'"$OUT"'"'
run_cli logs --tail 5 artex
check "logs forwards a validated tail and service" bash -c 'grep -qF "docker compose logs --tail=5 artex" "'"$OUT"'"'
run_cli logs --tail=7 -f postgres
check "logs supports --tail=N and -f" bash -c 'grep -qF "docker compose logs --tail=7 --follow postgres" "'"$OUT"'"'
run_cli logs --build
check "logs --build shows the guest build log" bash -c 'grep -qF "tail -n 200 ~/.artex/logs/build.log" "'"$CASE"'/stub/limactl.log"'
check "logs --build prints the stub build log" out_has "stub build log line"
run_cli logs --tail 0
check "logs --tail 0 is rejected" test "$RC" -eq 2
run_cli logs --tail abc
check "logs --tail abc is rejected" test "$RC" -eq 2
run_cli logs --tail 999999
check "logs --tail above the limit is rejected" test "$RC" -eq 2
run_cli logs 'artex;rm -rf /'
check "logs rejects a service name outside the allowlist" test "$RC" -eq 2
check "rejected service name never reaches limactl" bash -c '! grep -q "rm -rf" "'"$CASE"'/stub/limactl.log"'
run_cli logs postgres artex
check "logs rejects two service names" test "$RC" -eq 2
run_cli logs --build -f
check "logs --build cannot be combined with --follow" test "$RC" -eq 2
run_cli logs --frobnicate
check "unknown logs option is rejected" test "$RC" -eq 2

setup_case logs-build-missing
printf 'no build log in ~/.artex/logs/build.log\n' > "$CASE/stub/buildlog.out"
run_cli logs --build
check "logs --build with no build log explains itself" out_has "no build log in ~/.artex/logs/build.log"

echo "== backup =="
setup_case backup-stopped
printf 'Stopped\n' > "$CASE/stub/vm_status"
run_cli backup
check "backup on a stopped VM fails at Backup" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Backup: VM '\''artex-vm'\'' is not running" "'"$ERR"'"'

setup_case backup-running
printf 'backup archive created: artex-db-20260101.sql.gz\n' > "$CASE/stub/backup.out"
run_cli backup
check "backup exits 0" test "$RC" -eq 0
check "backup runs scripts/backup.sh inside the VM without extra flags" bash -c 'grep -q "backup.sh" "'"$CASE"'/stub/limactl.log" && ! grep -q -- "--with-data" "'"$CASE"'/stub/limactl.log"'
check "backup output from the guest is shown" out_has "backup archive created: artex-db-20260101.sql.gz"
check "backup reports completion and storage location" out_has "[OK] Backup (complete; archives are inside artex-vm under ~/artex/backups (mode 0600))"
check "backup prints a copy-out hint" out_has "limactl shell artex-vm tar -C /home/artex/artex -cf - backups"
run_cli backup --with-data --keep 3
check "backup forwards --with-data and --keep" bash -c 'grep -q "backup.sh --with-data --keep 3" "'"$CASE"'/stub/limactl.log"'
run_cli backup --keep=0
check "backup --keep 0 is rejected" test "$RC" -eq 2
run_cli backup --keep abc
check "backup --keep abc is rejected" test "$RC" -eq 2
run_cli backup --bogus
check "backup rejects unknown options" test "$RC" -eq 2
run_cli backup extra
check "backup rejects positional arguments" test "$RC" -eq 2

setup_case backup-fail
: > "$CASE/stub/backup_fail"
run_cli backup
check "backup failure exits 1 with the stage" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "\[FAIL\] Backup: scripts/backup.sh inside the VM failed (exit 1)" "'"$ERR"'"'
check "backup failure never claims completion" out_not "[OK] Backup (complete"

echo "== doctor =="
setup_case doctor-healthy
run_cli doctor
check "healthy doctor exits 0" test "$RC" -eq 0
check "doctor reports host checks" out_has "[OK] Host (Darwin x86_64)"
check "doctor reports CPU, memory and disk" bash -c 'grep -q "\[OK\] CPU (4 logical CPUs)" "'"$OUT"'" && grep -q "\[OK\] Memory (16 GiB RAM)" "'"$OUT"'" && grep -q "\[OK\] Disk (" "'"$OUT"'"'
check "doctor reports Lima and tools" bash -c 'grep -q "\[OK\] Lima (limactl 2.3.2)" "'"$OUT"'" && grep -q "\[OK\] curl (available)" "'"$OUT"'"'
check "doctor reports VM running" out_has "[OK] VM artex-vm (running)"
check "doctor reports VM isolation clean" out_has "[OK] VM isolation (no host mounts (9p/virtiofs/sshfs) inside the VM)"
check "doctor shows guest checks" bash -c 'grep -q "\[OK\] Services (postgres healthy, artex-runner healthy, artex running)" "'"$OUT"'" && grep -q "\[OK\] Panel readiness (inside VM) (http://127.0.0.1:8787/api/ready -> ready)" "'"$OUT"'"'
check "doctor verifies readiness from the host" out_has "[OK] Application readiness (http://127.0.0.1:8787/api/ready -> ready (from host))"
check "doctor summary counts zero failures" grep -q "doctor: .* 0 failure(s)" "$OUT"
check "doctor does not modify state (no compose up/build/restart)" bash -c '! grep -qE "compose (up|build|restart|stop)" "'"$CASE"'/stub/limactl.log"'

setup_case doctor-host-env
printf 'POSTGRES_PASSWORD=host-side-secret-must-not-be-used\n' > "$CASE/checkout/.env"
run_cli doctor
check "doctor warns about a host .env without reading it" bash -c '[ "'"$RC"'" -eq 0 ] && grep -q "\[WARN\] Secrets: a .env exists in the host checkout; ./artex never reads or uses it" "'"$OUT"'"'
check "doctor output never contains the host .env secret" bash -c '! grep -q "host-side-secret-must-not-be-used" "'"$OUT"'" "'"$ERR"'"'

setup_case doctor-guest-fail
cat > "$CASE/stub/doctor.out" <<'DOC'
ARTEX_CHECK|OK|Container runtime|Docker 27.5.1|
ARTEX_CHECK|FAIL|Services|postgres=running unhealthy, artex-runner=running healthy, artex=running none|run ./artex start; if it persists: ./artex logs postgres
ARTEX_CHECK|WARN|VM disk|only 500 MiB free; at least 2 GiB recommended|
DOC
printf '1\n' > "$CASE/stub/doctor.rc"
run_cli doctor
check "guest doctor failure makes doctor exit 1" test "$RC" -eq 1
check "guest failure shows label, detail and recovery" bash -c 'grep -qF "[FAIL] Services: postgres=running unhealthy, artex-runner=running healthy, artex=running none" "'"$ERR"'" && grep -qF "recovery: run ./artex start; if it persists: ./artex logs postgres" "'"$ERR"'"'
check "guest warning is relayed as a warning" out_has "[WARN] VM disk: only 500 MiB free; at least 2 GiB recommended"
check "summary reflects the failure" grep -q "1 failure(s)" "$OUT"

setup_case doctor-guest-empty
: > "$CASE/stub/doctor.out"
run_cli doctor
check "guest doctor with no checks is a failure" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "guest doctor produced no checks" "'"$ERR"'"'

setup_case doctor-not-ready
printf 'notready\n' > "$CASE/stub/http_mode"
run_cli doctor
check "doctor fails when readiness fails from the host" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "ARTEX is not reachable/ready from the host" "'"$ERR"'"'

setup_case doctor-vm-absent
: > "$CASE/stub/vm_status"
run_cli doctor
check "doctor on an absent VM exits 1" test "$RC" -eq 1
check "doctor on an absent VM says it does not exist yet" bash -c 'grep -q "VM '\''artex-vm'\'' does not exist yet" "'"$ERR"'" && grep -q "recovery: run ./artex start" "'"$ERR"'"'
check "doctor on an absent VM skips host readiness" bash -c '! grep -q "api/ready" "'"$CASE"'/stub/curl.log"'

setup_case doctor-vm-stopped
printf 'Stopped\n' > "$CASE/stub/vm_status"
run_cli doctor
check "doctor on a cleanly stopped VM exits 0 with a warning" bash -c '[ "'"$RC"'" -eq 0 ] && grep -q "\[WARN\] Isolated VM: VM artex-vm is not running (status: Stopped)" "'"$OUT"'"'
check "doctor on a stopped VM does not enter the guest or claim readiness" bash -c '! grep -q "docker compose" "'"$CASE"'/stub/limactl.log" && ! grep -q "api/ready" "'"$CASE"'/stub/curl.log"'

setup_case doctor-not-initialised
: > "$CASE/stub/not_initialised"
run_cli doctor
check "doctor reports an uninitialised VM with recovery" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "ARTEX is not initialised inside the VM yet" "'"$ERR"'" && grep -q "recovery: run ./artex start" "'"$ERR"'"'

setup_case doctor-port-conflict
printf 'nginx 42 user 4u IPv4 0x1 0t0 TCP 127.0.0.1:8787\n' > "$CASE/stub/lsof.8787"
run_cli doctor
check "doctor reports an unexpected loopback port holder" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "port 8787 is held by an unexpected or non-loopback listener" "'"$ERR"'"'

setup_case doctor-nonloopback
printf 'runner 55 user 4u IPv4 0x1 0t0 TCP *:8788\n' > "$CASE/stub/lsof.8788"
run_cli doctor
check "doctor reports a non-loopback listener" bash -c '[ "'"$RC"'" -eq 1 ] && grep -q "port 8788 is held by an unexpected or non-loopback listener" "'"$ERR"'"'

echo "== output modes =="
setup_case no-color
run_cli --no-color start
check "--no-color produces no ANSI escapes" bash -c '! grep -q "$(printf "\033")" "'"$OUT"'" "'"$ERR"'"'
setup_case verbose-logs
run_cli --verbose start
check "--verbose prints captured host command logs" err_has "stub artex-vm copy"
check "--verbose still succeeds" test "$RC" -eq 0
check "--verbose still ends ready" out_has "ARTEX is ready. http://127.0.0.1:8787"
setup_case default-hides-logs
run_cli start
check "default mode hides host command output" err_not "stub artex-vm copy"

echo "== security invariants across the host launcher =="
setup_case invariants
CLI_ENV=(STUB_GIT_VERSION=v1.2.3)
run_cli start
check "launcher never creates or reads a host .env" test ! -e "$CASE/checkout/.env"
check "host state logs are all private (0600)" bash -c 'for f in "'"$CASE"'/state/artex/logs/"*; do m="$(stat -c "%a" "$f" 2>/dev/null || stat -f "%Lp" "$f" 2>/dev/null)"; [ "$m" = 600 ] || exit 1; done'
check "host state dir contains no .env copy" bash -c '! find "'"$CASE"'/state" -name ".env" | grep -q .'
check "no secrets are passed through the remote command line" bash -c '! grep -qiE "POSTGRES_PASSWORD=|ARTEX_RUNNER_TOKEN=" "'"$CASE"'/stub/limactl.log"'
check "readiness is never declared without /api/ready on the host" grep -q "api/ready" "$CASE/stub/curl.log"

printf '\nphase3 CLI mock tests: %d passed, %d failed, %d skipped\n' "$PASS" "$FAIL" "$SKIP"
[ "$FAIL" -eq 0 ]
