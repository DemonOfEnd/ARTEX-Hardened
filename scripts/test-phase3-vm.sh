#!/usr/bin/env bash
# Real-VM end-to-end test for the Phase 3 zero-configuration bootstrap.
#
# Opt-in only: it needs Lima (limactl), ~30 GiB of free disk, and 15-30 minutes
# for a fresh VM (Ubuntu image download, Docker installation, four image
# builds). It is NOT run by CI; CI prints SKIPPED.
#
#   ARTEX_E2E_VM=1 ./scripts/test-phase3-vm.sh
#
# The test refuses to run against an existing VM and never touches the default
# `artex-vm` instance: it creates a fresh disposable VM named by
# ARTEX_E2E_VM_NAME (default artex-e2e), exercises the full lifecycle
# (start, idempotent re-run, status, doctor, logs, restart, backup, stop,
# start-after-stop, update) and destroys ONLY that VM on exit. Set
# ARTEX_E2E_KEEP=1 to keep the VM for inspection (the test prints its name).
#
# It uses isolated host state/config directories, so it does not modify the
# user's ~/.local/state/artex, ~/.config/artex-hardened or the checkout's .env.
set -uo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0
FAIL=0
ok_case(){ PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
bad_case(){ FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1"; }
check(){ local desc="$1"; shift; if "$@"; then ok_case "$desc"; else bad_case "$desc"; fi; }

if [ "${ARTEX_E2E_VM:-0}" != "1" ]; then
  printf 'phase3 real-VM E2E: SKIPPED (opt-in: set ARTEX_E2E_VM=1; needs Lima, ~30 GiB disk, 15-30 min)\n'
  exit 0
fi

VM_NAME="${ARTEX_E2E_VM_NAME:-artex-e2e}"
case "$VM_NAME" in
  artex-vm) printf 'phase3 real-VM E2E: refusing to run against the default VM artex-vm (choose ARTEX_E2E_VM_NAME)\n' >&2; exit 2 ;;
  [a-z]*) ;;
  *) printf 'phase3 real-VM E2E: ARTEX_E2E_VM_NAME must match [a-z][a-z0-9-]*\n' >&2; exit 2 ;;
esac
case "$VM_NAME" in *[!a-z0-9-]*) printf 'phase3 real-VM E2E: ARTEX_E2E_VM_NAME must match [a-z][a-z0-9-]*\n' >&2; exit 2 ;; esac

for tool in limactl curl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'phase3 real-VM E2E: %s is required\n' "$tool" >&2
    exit 2
  fi
done

if limactl list --json 2>/dev/null | grep -q '"name"[[:space:]]*:[[:space:]]*"'"$VM_NAME"'"'; then
  printf 'phase3 real-VM E2E: VM %s already exists; refusing to reuse or destroy it. Destroy it first or set ARTEX_E2E_VM_NAME.\n' "$VM_NAME" >&2
  exit 2
fi
if command -v lsof >/dev/null 2>&1 && lsof -nP -iTCP:8787 -sTCP:LISTEN >/dev/null 2>&1; then
  printf 'phase3 real-VM E2E: host port 8787 is already in use (another ARTEX VM?). Stop it first (./artex stop for artex-vm) and rerun.\n' >&2
  exit 2
fi

T="$(mktemp -d)"
HOST_ENV="$ROOT/.env"
sha_of(){ if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }
if [ -e "$HOST_ENV" ]; then HOST_ENV_STATE="$(sha_of "$HOST_ENV")"; else HOST_ENV_STATE="absent"; fi
host_env_unchanged(){
  if [ "$HOST_ENV_STATE" = "absent" ]; then [ ! -e "$HOST_ENV" ]; else [ -f "$HOST_ENV" ] && [ "$(sha_of "$HOST_ENV")" = "$HOST_ENV_STATE" ]; fi
}
export ARTEX_VM_NAME="$VM_NAME"
export XDG_STATE_HOME="$T/state"
export XDG_CONFIG_HOME="$T/config"
export NO_COLOR=1
export ARTEX_READY_TIMEOUT="${ARTEX_READY_TIMEOUT:-300}"
export ARTEX_HOST_READY_TIMEOUT="${ARTEX_HOST_READY_TIMEOUT:-60}"
export ARTEX_VM_BOOT_TIMEOUT="${ARTEX_VM_BOOT_TIMEOUT:-300}"
mkdir -p "$T/out"
STEP=0

cleanup(){
  if [ "${ARTEX_E2E_KEEP:-0}" = "1" ]; then
    printf '\n[e2e] keeping VM %s (ARTEX_E2E_KEEP=1); destroy it manually with:\n  ARTEX_VM_NAME=%s XDG_CONFIG_HOME=%s ./scripts/artex-vm.sh destroy --force\n' "$VM_NAME" "$VM_NAME" "$XDG_CONFIG_HOME"
  else
    printf '\n[e2e] destroying disposable VM %s\n' "$VM_NAME"
    ARTEX_VM_NAME="$VM_NAME" XDG_CONFIG_HOME="$XDG_CONFIG_HOME" "$ROOT/scripts/artex-vm.sh" destroy --force >/dev/null 2>&1 || true
  fi
  rm -rf "$T"
}
trap cleanup EXIT

# run_artex ARGS... — run ./artex with isolated host state; sets OUT, ERR, RC.
run_artex(){
  STEP=$((STEP + 1))
  OUT="$T/out/$STEP.out"; ERR="$T/out/$STEP.err"
  "$ROOT/artex" "$@" > "$OUT" 2> "$ERR"
  RC=$?
}
out_has(){ grep -qF -- "$1" "$OUT"; }
err_has(){ grep -qF -- "$1" "$ERR"; }

# guest SHA_ARGS... — run a command inside the VM as the artex user.
guest(){
  limactl shell --tty=false "$VM_NAME" bash -c "$1"
}
# psql_guest SQL — run SQL in the application database inside the VM without
# putting credentials on any command line (psql reads them from the container
# environment). The SQL is base64-encoded so quotes survive the SSH boundary.
psql_guest(){
  local sql="$1" b64
  b64="$(printf '%s\n' "$sql" | base64 | tr -d '\n')"
  guest "printf '%s' '$b64' | base64 -d | (cd ~/artex && docker compose exec -T postgres sh -c 'psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -At -v ON_ERROR_STOP=1')" 2>/dev/null | tr -d '\r'
}
db_query(){ psql_guest "$1"; }
pg_volume(){
  guest "docker volume ls -q --filter label=com.docker.compose.project=artex --filter label=com.docker.compose.volume=pgdata 2>/dev/null | head -n 1" 2>/dev/null | tr -d '\r' || true
}
guest_env_hash(){ guest "sha256sum ~/artex/.env 2>/dev/null | awk '{print \$1}'" 2>/dev/null | tr -d '\r' || true; }
vm_ready_host(){
  curl -fsS --max-time 5 "http://127.0.0.1:8787/api/ready" 2>/dev/null | grep -Eq '"ready"[[:space:]]*:[[:space:]]*true'
}

echo "phase3 real-VM E2E on disposable VM '$VM_NAME' (opt-in, real Lima/Docker/network)"
echo "== clean install: ./artex start =="
run_artex start
check "clean start exits 0" test "$RC" -eq 0
check "clean start reports all stages and the ready banner" bash -c 'for s in "System requirements" "Isolated VM" "Source sync" "Runtime requirements" "Secrets" "Container images" "Services" "Application readiness (http://127.0.0.1:8787/api/ready -> ready (verified from host))"; do grep -qF "[OK] $s" "'"$OUT"'" || exit 1; done; grep -qF "ARTEX is ready. http://127.0.0.1:8787" "'"$OUT"'"'
check "clean start has no failure lines" bash -c '! grep -q "^\[FAIL\]" "'"$ERR"'"'
check "fresh install generated .env (not preserved)" out_has "[OK] Secrets (generated in .env (mode 0600; secrets never printed))"
check "fresh install built the four images" out_has "[OK] Container images (built from this checkout (4 images))"
check "guest /api/ready answers ready:true from the host" vm_ready_host
check "host checkout .env is unchanged (never created or modified by the launcher)" host_env_unchanged
check "VM .env is mode 0600" test "$(guest 'stat -c %a ~/artex/.env' 2>/dev/null | tr -d '\r')" = 600
check "POSTGRES_PASSWORD is 64 lowercase hex characters" test "$(guest "grep -c '^POSTGRES_PASSWORD=[0-9a-f]\\{64\\}\$' ~/artex/.env" 2>/dev/null | tr -d '\r')" = 1
check "ARTEX_RUNNER_TOKEN is 64 lowercase hex characters" test "$(guest "grep -c '^ARTEX_RUNNER_TOKEN=[0-9a-f]\\{64\\}\$' ~/artex/.env" 2>/dev/null | tr -d '\r')" = 1
check "VM has no host mounts (variant A, SEC-01 mitigation)" test -z "$(guest 'findmnt -rn -t 9p,virtiofs,sshfs -o TARGET 2>/dev/null | tr -d "\r"' 2>/dev/null)"
check "generated Lima config keeps mounts: []" bash -c 'grep -q "^mounts: \\[\\]" "'"$T/config/artex-hardened/artex-vm.yaml"'"'
ENV_HASH_1="$(guest_env_hash)"
VOL_1="$(pg_volume)"
check "PostgreSQL volume exists and has a stable name" test -n "$VOL_1"
SECRET_PW="$(guest 'grep "^POSTGRES_PASSWORD=" ~/artex/.env | cut -d= -f2-' 2>/dev/null | tr -d '\r')"
SECRET_TOK="$(guest 'grep "^ARTEX_RUNNER_TOKEN=" ~/artex/.env | cut -d= -f2-' 2>/dev/null | tr -d '\r')"
check "secret length/format check (values never printed)" bash -c 'for v in "$1" "$2"; do [ "${#v}" -eq 64 ] || exit 1; case "$v" in *[!0-9a-f]*) exit 1 ;; esac; done' _ "$SECRET_PW" "$SECRET_TOK"
check "password and runner token differ" test "$SECRET_PW" != "$SECRET_TOK"
HOST_LISTENERS="$(lsof -nP -iTCP:8787 -sTCP:LISTEN 2>/dev/null | awk 'NR > 1 {print $1 " " $9}' | sort -u || true)"
if [ -n "$HOST_LISTENERS" ]; then
  check "host port 8787 is forwarded by limactl on loopback only" bash -c '[ -z "$(printf "%s\n" "'"$HOST_LISTENERS"'" | grep -vE "^(limactl 127\.0\.0\.1:8787|limactl \[::1\]:8787)$")" ]'
fi
echo "== data marker, volume identity =="
DB_MARK_SQL="CREATE TABLE IF NOT EXISTS artex_e2e_marker (id int primary key, note text); INSERT INTO artex_e2e_marker VALUES (1, 'kept') ON CONFLICT (id) DO UPDATE SET note = 'kept';"
psql_guest "$DB_MARK_SQL" >/dev/null 2>&1
check "marker row inserted into the application database" test "$(db_query "SELECT note FROM artex_e2e_marker WHERE id=1" | tr -d '\r')" = kept

echo "== idempotent re-run: ./artex start on a ready install =="
run_artex start
check "second start exits 0" test "$RC" -eq 0
check "second start preserves secrets" out_has "[OK] Secrets (existing .env preserved (mode 0600; secrets not regenerated))"
check "second start skips the image build" out_has "[OK] Container images (up to date (build skipped))"
check "second start ends ready" out_has "ARTEX is ready. http://127.0.0.1:8787"
check "second start leaves .env byte-for-byte unchanged" test "$(guest_env_hash)" = "$ENV_HASH_1"
check "second start keeps the same database volume" test "$(pg_volume)" = "$VOL_1"
check "marker row survives the re-run" test "$(db_query "SELECT note FROM artex_e2e_marker WHERE id=1" | tr -d '\r')" = kept

echo "== status, doctor, logs =="
run_artex status
check "status exits 0" test "$RC" -eq 0
check "status shows the running containers" bash -c 'grep -q "artex-postgres-1" "'"$OUT"'" && grep -q "artex-artex-1" "'"$OUT"'" && grep -q "artex-artex-runner-1" "'"$OUT"'"'
check "status shows host-verified readiness" out_has "Readiness: ready (http://127.0.0.1:8787/api/ready -> {\"ready\":true})"

run_artex doctor
check "doctor exits 0 on a healthy install" test "$RC" -eq 0
check "doctor confirms VM isolation" out_has "[OK] VM isolation (no host mounts (9p/virtiofs/sshfs) inside the VM)"
check "doctor confirms guest services healthy" out_has "[OK] Services (postgres healthy, artex-runner healthy, artex running)"
check "doctor confirms host-verified readiness" out_has "[OK] Application readiness (http://127.0.0.1:8787/api/ready -> ready (from host))"
check "doctor summary has zero failures" grep -q "0 failure(s)" "$OUT"

run_artex logs --tail 10 artex
check "logs returns recent artex logs" test "$RC" -eq 0
check "logs output is not empty" test -s "$OUT"
run_artex logs --build
check "logs --build shows a non-empty build log" bash -c '[ "'"$RC"'" -eq 0 ] && [ -s "'"$OUT"'" ]'

echo "== restart =="
run_artex restart
check "restart exits 0" test "$RC" -eq 0
check "restart reuses the existing containers (compose restart)" out_has "[OK] Services (restarted (postgres, artex-runner, artex; data and volumes preserved))"
check "restart skips the build" out_has "[OK] Container images (up to date (build skipped))"
check "restart ends with host-verified readiness" out_has "[OK] Application readiness (http://127.0.0.1:8787/api/ready -> ready (verified from host))"
check "restart preserves .env" test "$(guest_env_hash)" = "$ENV_HASH_1"
check "marker row survives restart" test "$(db_query "SELECT note FROM artex_e2e_marker WHERE id=1" | tr -d '\r')" = kept

echo "== backup =="
run_artex backup
check "backup exits 0" test "$RC" -eq 0
check "backup reports completion" out_has "[OK] Backup (complete; archives are inside $VM_NAME under ~/artex/backups (mode 0600))"
BACKUP_FILE="$(guest 'ls -1t ~/artex/backups/artex-db-*.sql.gz 2>/dev/null | head -n 1' 2>/dev/null | tr -d '\r')"
check "a database dump exists inside the VM" test -n "$BACKUP_FILE"
check "the dump archive is mode 0600" test "$(guest "stat -c %a ~/artex/backups/$(basename "${BACKUP_FILE:-missing}") 2>/dev/null" | tr -d '\r')" = 600

echo "== stop, start after stop =="
run_artex stop
check "stop exits 0" test "$RC" -eq 0
check "stop reports services and VM stopped with data kept" out_has "[OK] Stop (services and VM $VM_NAME stopped; volumes, data and secrets are kept)"
check "stop prints the stopped message" out_has "ARTEX is stopped. Run ./artex start to start it again."
check "Lima VM is stopped (not deleted)" bash -c 'limactl list --json 2>/dev/null | grep "\"name\":\"'"$VM_NAME"'\"" | grep -q "\"status\":\"Stopped\""'
check "host checkout .env is still unchanged after stop" host_env_unchanged

run_artex start
check "start after stop exits 0" test "$RC" -eq 0
check "start after stop preserves secrets" out_has "[OK] Secrets (existing .env preserved (mode 0600; secrets not regenerated))"
check "start after stop keeps .env unchanged" test "$(guest_env_hash)" = "$ENV_HASH_1"
check "start after stop keeps the same database volume" test "$(pg_volume)" = "$VOL_1"
check "marker row survives a full VM stop/start" test "$(db_query "SELECT note FROM artex_e2e_marker WHERE id=1" | tr -d '\r')" = kept
check "start after stop ends with host-verified readiness" out_has "[OK] Application readiness (http://127.0.0.1:8787/api/ready -> ready (verified from host))"
check "stack is ready from the host again" vm_ready_host

echo "== update (rebuild + recreate) =="
run_artex update
check "update exits 0" test "$RC" -eq 0
check "update rebuilds the four images" out_has "[OK] Container images (built from this checkout (4 images))"
check "update ends with host-verified readiness" out_has "ARTEX is ready. http://127.0.0.1:8787"
check "update preserves .env" test "$(guest_env_hash)" = "$ENV_HASH_1"
check "update keeps the same database volume" test "$(pg_volume)" = "$VOL_1"
check "marker row survives an image rebuild and recreate" test "$(db_query "SELECT note FROM artex_e2e_marker WHERE id=1" | tr -d '\r')" = kept

run_artex doctor
check "doctor still exits 0 after update" test "$RC" -eq 0

echo "== host-side secret hygiene =="
check "host checkout .env is still unchanged at the end" host_env_unchanged
check "no captured host output or state log contains the database password" bash -c '! grep -R -qF -- "$1" "'"$T"'/out" "'"$T"'/state" 2>/dev/null' _ "$SECRET_PW"
check "no captured host output or state log contains the runner token" bash -c '! grep -R -qF -- "$1" "'"$T"'/out" "'"$T"'/state" 2>/dev/null' _ "$SECRET_TOK"
check "no host-side state stores .env" bash -c '! find "'"$T"'/state" -name ".env" | grep -q .'
unset SECRET_PW SECRET_TOK

printf '\nphase3 real-VM E2E: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
