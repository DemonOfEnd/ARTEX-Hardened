#!/usr/bin/env bash
# Mock tests for scripts/artex-bootstrap.sh (the guest bootstrap).
#
# Docker, curl, findmnt and uname are PATH stubs backed by a state directory;
# everything else (filesystem, secrets, locks, hashing, tar) is real. These are
# NOT end-to-end VM tests: no VM, no container engine and no network are used.
# The real-VM smoke test lives in scripts/test-phase3-vm.sh (opt-in).
#
# Usage: scripts/test-phase3-bootstrap.sh
set -uo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

PASS=0
FAIL=0
ok_case(){ PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
bad_case(){ FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1"; }
check(){ # check DESC COMMAND...
  local desc="$1"; shift
  if "$@"; then ok_case "$desc"; else bad_case "$desc"; fi
}

mkdir -p "$T/bin"

cat > "$T/bin/docker" <<'STUB'
#!/bin/sh
S="${STUB_STATE:?}"
mkdir -p "$S/images"
printf '%s\n' "$*" >> "$S/calls.log"
cmd="${1:-}"; shift 2>/dev/null || true
do_build(){
  printf 'BUILD %s\n' "$*" >> "$S/builds.log"
  if [ -e "$S/build_fail" ]; then echo 'stub: simulated build failure' >&2; exit 1; fi
  for img in artex:local artex-runner:local artex-worker:local artex-egress-proxy:local; do
    : > "$S/images/$(printf '%s' "$img" | tr ':/' '__')"
  done
  echo 'stub: build ok'
  exit 0
}
case "$cmd" in
  info)
    [ -e "$S/docker_down" ] && exit 1
    exit 0 ;;
  version) printf '27.5.1\n'; exit 0 ;;
  buildx) printf 'github.com/docker/buildx v0.19.0\n'; exit 0 ;;
  volume)
    [ -e "$S/db_exists" ] && printf 'artex_pgdata\n'
    exit 0 ;;
  image)
    if [ "${1:-}" = inspect ] && [ -n "${2:-}" ]; then
      f="$S/images/$(printf '%s' "$2" | tr ':/' '__')"
      [ -e "$f" ] && exit 0 || exit 1
    fi
    exit 0 ;;
  inspect)
    if [ -e "$S/never_ready" ]; then printf 'running starting\n'; exit 0; fi
    case "${3:-}" in
      id_postgres|id_artex-runner) printf 'running healthy\n' ;;
      *) printf 'running none\n' ;;
    esac
    exit 0 ;;
  compose)
    case "${1:-}" in
      version)
        if [ "${2:-}" = --short ]; then printf '2.32.4\n'; else printf 'Docker Compose version v2.32.4\n'; fi
        exit 0 ;;
      build) do_build "$@" ;;
      --profile) shift 2; do_build "$@" ;;
      ps)
        if [ "${2:-}" = -q ] && [ -e "$S/containers" ]; then
          if [ -n "${3:-}" ]; then printf 'id_%s\n' "$3"; else printf 'id_postgres\nid_artex-runner\nid_artex\n'; fi
        fi
        exit 0 ;;
      up)
        if [ -e "$S/up_fail" ]; then echo 'stub: simulated up failure' >&2; exit 1; fi
        : > "$S/containers"; echo 'stub: services up'; exit 0 ;;
      restart) : > "$S/containers"; echo 'stub: services restarted'; exit 0 ;;
      stop) rm -f "$S/containers"; echo 'stub: services stopped'; exit 0 ;;
      logs) echo 'stub: log line'; exit 0 ;;
    esac
    exit 0 ;;
esac
exit 0
STUB

cat > "$T/bin/curl" <<'STUB'
#!/bin/sh
S="${STUB_STATE:?}"
if [ -e "$S/http_down" ]; then exit 7; fi
if [ -e "$S/never_ready" ]; then printf '{"ready":false}\n'; exit 0; fi
printf '{"ready":true}\n'
exit 0
STUB

cat > "$T/bin/findmnt" <<'STUB'
#!/bin/sh
S="${STUB_STATE:?}"
if [ -e "$S/host_mounts" ]; then cat "$S/host_mounts"; fi
exit 0
STUB

cat > "$T/bin/uname" <<'STUB'
#!/bin/sh
case "${1:-}" in
  -s) printf 'Linux\n' ;;
  -m) printf 'x86_64\n' ;;
  *) exec /usr/bin/uname "$@" 2>/dev/null || exec /bin/uname "$@" ;;
esac
STUB
chmod +x "$T/bin/docker" "$T/bin/curl" "$T/bin/findmnt" "$T/bin/uname"

# PATH without docker (but with every other host tool the bootstrap needs) for
# the "missing dependency" case.
mkdir -p "$T/nodocker-bin"
for tool in awk basename bash cat chmod cp cut date df dirname env expr find \
            head id ln ls mkdir mktemp mv od openssl rm sed sh shasum sleep sort \
            stat sysctl tail tar tee touch tr wc; do
  p="$(command -v "$tool" 2>/dev/null || true)"
  [ -n "$p" ] && [ -x "$p" ] && ln -sf "$p" "$T/nodocker-bin/$tool"
done
cp "$T/bin/curl" "$T/bin/findmnt" "$T/bin/uname" "$T/nodocker-bin/"

CASE=""
setup_case(){
  CASE="$T/cases/$1"
  rm -rf "$CASE"
  mkdir -p "$CASE/repo" "$CASE/stub"
  cp "$ROOT/.env.example" "$CASE/repo/.env.example"
  printf 'FROM scratch\n' > "$CASE/repo/Dockerfile"
}
run_bootstrap(){
  local p="$T/bin:$PATH"
  if [ "${NODOCKER:-0}" = "1" ]; then p="$T/nodocker-bin"; fi
  OUT="$CASE/out.txt"; ERR="$CASE/err.txt"
  env PATH="$p" STUB_STATE="$CASE/stub" ARTEX_STATE_DIR="$CASE/state" ARTEX_VERBOSE=0 \
    ARTEX_READY_POLL=0 ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"} \
    bash "$ROOT/scripts/artex-bootstrap.sh" --protocol --dir "$CASE/repo" "$@" > "$OUT" 2> "$ERR"
  RC=$?
}
out_has(){ grep -qF -- "$1" "$OUT"; }
err_has(){ grep -qF -- "$1" "$ERR"; }
stage_ok(){ grep -qF -- "ARTEX_STAGE|OK|$1|" "$OUT"; }
stage_fail(){ grep -qF -- "ARTEX_FAIL|$1|" "$OUT"; }
env_value(){ awk -v k="$2" 'index($0, k "=") == 1 { sub(/^[^=]*=/, ""); print; exit }' "$1"; }
is_hex64(){ local v="$1"; [ "${#v}" -eq 64 ] || return 1; case "$v" in *[!0-9a-f]*) return 1 ;; esac; return 0; }
mode_of(){ stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null; }
sha_of(){ if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }
builds_count(){ [ -f "$CASE/stub/builds.log" ] && wc -l < "$CASE/stub/builds.log" | tr -d ' ' || printf '0'; }
calls_has(){ grep -qF -- "$1" "$CASE/stub/calls.log" 2>/dev/null; }
# secret_absent VALUE — VALUE must not appear in outputs, stub call logs, guest
# state logs or any checkout file except repo/.env.
secret_absent(){
  local s="$1"
  if [ -f "$OUT" ] && grep -qF -- "$s" "$OUT"; then return 1; fi
  if [ -f "$ERR" ] && grep -qF -- "$s" "$ERR"; then return 1; fi
  if [ -f "$CASE/stub/calls.log" ] && grep -qF -- "$s" "$CASE/stub/calls.log"; then return 1; fi
  if [ -f "$CASE/stub/builds.log" ] && grep -qF -- "$s" "$CASE/stub/builds.log"; then return 1; fi
  if [ -d "$CASE/state" ] && grep -R -qF -- "$s" "$CASE/state" 2>/dev/null; then return 1; fi
  local hits
  hits="$(grep -R -lF -- "$s" "$CASE/repo" 2>/dev/null | grep -vxF "$CASE/repo/.env" || true)"
  if [ -n "$hits" ]; then return 1; fi
  return 0
}

echo "== clean install =="
setup_case clean
run_bootstrap
check "clean install exits 0" test "$RC" -eq 0
check "reports Runtime requirements OK" stage_ok "Runtime requirements"
check "reports Secrets OK" stage_ok "Secrets"
check "reports Container images OK" stage_ok "Container images"
check "reports Services OK" stage_ok "Services"
check "reports Application readiness OK" stage_ok "Application readiness"
check "emits no failure line" bash -c '! grep -q "^ARTEX_FAIL|" "'"$OUT"'"'
check "no protocol noise on stderr" test ! -s "$ERR"
check ".env created with mode 0600" test "$(mode_of "$CASE/repo/.env")" = 600
PW="$(env_value "$CASE/repo/.env" POSTGRES_PASSWORD)"
TOK="$(env_value "$CASE/repo/.env" ARTEX_RUNNER_TOKEN)"
check "POSTGRES_PASSWORD is 32-byte hex" is_hex64 "$PW"
check "ARTEX_RUNNER_TOKEN is 32-byte hex" is_hex64 "$TOK"
check "password differs from runner token" test "$PW" != "$TOK"
check "password never appears in output/logs/argv/state" secret_absent "$PW"
check "runner token never appears in output/logs/argv/state" secret_absent "$TOK"
check "build ran exactly once on clean install" test "$(builds_count)" = 2
check "both compose build invocations ran" \
  bash -c '[ "$(grep -c "^BUILD" "'"$CASE"'/stub/builds.log")" = 2 ] && grep -q "^BUILD build artex-worker artex-egress-proxy" "'"$CASE"'/stub/builds.log"'
check "compose up -d ran" calls_has "compose up -d"
check "build log kept private (mode 0600)" test "$(mode_of "$CASE/state/logs/build.log")" = 600
check "no secret scratch directory remains in the checkout" \
  bash -c '! ls -A "'"$CASE"'/repo" | grep -q "^\.artex-secrets\."'
ENV_HASH_1="$(sha_of "$CASE/repo/.env")"

echo "== idempotent re-run: secrets kept, build skipped =="
run_bootstrap
check "re-run exits 0" test "$RC" -eq 0
check "re-run skips the build when inputs and images are unchanged" test "$(builds_count)" = 2
check "re-run reports build skipped" out_has "ARTEX_STAGE|OK|Container images|up to date (build skipped)"
check "re-run reports preserved secrets" out_has "ARTEX_STAGE|OK|Secrets|existing .env preserved"
check "re-run still converges services (up -d)" bash -c '[ "$(grep -c "compose up -d" "'"$CASE"'/stub/calls.log")" = 2 ]'
check ".env is byte-for-byte unchanged after re-run" test "$(sha_of "$CASE/repo/.env")" = "$ENV_HASH_1"
check "re-run reports readiness only when ready" stage_ok "Application readiness"

echo "== missing image forces a rebuild, unchanged build skips again =="
rm -f "$CASE/stub/images/artex-egress-proxy_local"
run_bootstrap
check "missing image triggers a build" test "$(builds_count)" = 4
check "build after missing image succeeds" test "$RC" -eq 0
run_bootstrap
check "next run skips the build again" test "$(builds_count)" = 4

echo "== changed build input triggers a rebuild =="
printf 'FROM scratch\n# changed\n' > "$CASE/repo/Dockerfile"
run_bootstrap
check "changed Dockerfile triggers a build" test "$(builds_count)" = 6
check "rebuilt run succeeds" test "$RC" -eq 0
check "secrets survive a rebuild" test "$(env_value "$CASE/repo/.env" POSTGRES_PASSWORD)" = "$PW"

echo "== --restart uses compose restart and keeps secrets =="
: > "$CASE/stub/calls.log"
run_bootstrap --restart
check "--restart succeeds" test "$RC" -eq 0
check "--restart uses docker compose restart" calls_has "compose restart"
check "--restart does not call up -d" bash -c '! grep -q "compose up -d" "'"$CASE"'/stub/calls.log"'
check "--restart keeps secrets" test "$(env_value "$CASE/repo/.env" POSTGRES_PASSWORD)" = "$PW"
rm -f "$CASE/stub/containers"
run_bootstrap --restart
check "--restart with no containers falls back to up -d" bash -c '[ "$(grep -c "compose up -d" "'"$CASE"'/stub/calls.log")" = 1 ]'

echo "== --rebuild always builds =="
before="$(builds_count)"
run_bootstrap --rebuild
check "--rebuild forces a build" test "$(builds_count)" -eq $((before + 2))

echo "== build identity recorded in .env =="
setup_case identity
EXTRA_ENV=(ARTEX_BUILD_VERSION=v9.9.9-test ARTEX_BUILD_REVISION=0123456789abcdef0123456789abcdef01234567)
run_bootstrap
check "valid build identity run succeeds" test "$RC" -eq 0
check "ARTEX_VERSION written to .env" bash -c 'grep -qx "ARTEX_VERSION=v9.9.9-test" "'"$CASE"'/repo/.env"'
check "ARTEX_REVISION written to .env" bash -c 'grep -qx "ARTEX_REVISION=0123456789abcdef0123456789abcdef01234567" "'"$CASE"'/repo/.env"'
check "secrets not in output with identity set" secret_absent "$(env_value "$CASE/repo/.env" POSTGRES_PASSWORD)"
EXTRA_ENV=(ARTEX_BUILD_VERSION='bad;value' ARTEX_BUILD_REVISION='nothex')
run_bootstrap
check "invalid build identity is ignored with a warning" out_has "ARTEX_WARN|ignoring invalid ARTEX_BUILD_VERSION"
check "invalid identity does not corrupt .env" bash -c 'grep -qx "ARTEX_VERSION=v9.9.9-test" "'"$CASE"'/repo/.env"'
EXTRA_ENV=()

echo "== build failure is reported and recoverable =="
setup_case build-fail
: > "$CASE/stub/build_fail"
run_bootstrap
check "build failure exits non-zero" test "$RC" -ne 0
check "build failure names Container images" stage_fail "Container images"
check "build failure points to the build log" out_has "compose build failed"
check "build log holds the hidden build output" bash -c 'grep -qF "stub: simulated build failure" "'"$CASE"'/state/logs/build.log"'
check "build failure does not run compose up" bash -c '! grep -q "compose up" "'"$CASE"'/stub/calls.log"'
check "build failure does not record the build hash" test ! -e "$CASE/state/build.hash"
check "build failure does not claim readiness" bash -c '! grep -q "ARTEX_STAGE|OK|Services" "'"$OUT"'"'
check "secrets generated before the failure are not leaked" secret_absent "$(env_value "$CASE/repo/.env" POSTGRES_PASSWORD)"
rm -f "$CASE/stub/build_fail"
: > "$CASE/stub/calls.log"
run_bootstrap
check "retry after build failure succeeds" test "$RC" -eq 0
check "retry rebuilds and starts services" calls_has "compose up -d"
check "retry is ready" stage_ok "Application readiness"

echo "== compose up failure =="
setup_case up-fail
: > "$CASE/stub/up_fail"
run_bootstrap
check "up failure exits non-zero" test "$RC" -ne 0
check "up failure names Services" stage_fail "Services"
check "up failure does not claim readiness" bash -c '! grep -q "ARTEX_STAGE|OK|Application readiness" "'"$OUT"'"'
rm -f "$CASE/stub/up_fail"
run_bootstrap
check "retry after up failure succeeds" test "$RC" -eq 0

echo "== readiness failure is never reported as success =="
setup_case not-ready
EXTRA_ENV=(ARTEX_READY_TIMEOUT=1)
: > "$CASE/stub/never_ready"
run_bootstrap
check "readiness timeout exits non-zero" test "$RC" -ne 0
check "readiness timeout names Application readiness" stage_fail "Application readiness"
check "readiness failure reports the last state" out_has "running starting"
check "readiness failure prints no success banner" bash -c '! grep -q "ARTEX_STAGE|OK|Application readiness" "'"$OUT"'"'
rm -f "$CASE/stub/never_ready"
run_bootstrap
check "run without the fault becomes ready" test "$RC" -eq 0
EXTRA_ENV=()

echo "== runtime prerequisites =="
setup_case no-docker
NODOCKER=1 run_bootstrap
NODOCKER=0
check "missing docker fails at Runtime requirements" stage_fail "Runtime requirements"
check "missing docker message names docker" out_has "docker is not installed inside the VM"
check "missing docker does not create .env" test ! -e "$CASE/repo/.env"

setup_case docker-down
: > "$CASE/stub/docker_down"
run_bootstrap
check "unreachable Docker engine fails at Runtime requirements" stage_fail "Runtime requirements"
check "unreachable engine does not build or start anything" bash -c '! grep -qE "compose (build|up)" "'"$CASE"'/stub/calls.log" 2>/dev/null'

setup_case host-mount
printf '/Users\n' > "$CASE/stub/host_mounts"
run_bootstrap
check "host mount inside the VM is refused" stage_fail "VM isolation"
check "host mount refusal mentions the mount target" out_has "/Users"
check "host mount refusal happens before .env creation" test ! -e "$CASE/repo/.env"

echo "== invalid configuration =="
setup_case bad-compose-name
printf 'COMPOSE_PROJECT_NAME=bad name;rm -rf /\nPOSTGRES_PASSWORD=existing-password-for-db-1\nARTEX_RUNNER_TOKEN=existing-runner-token-1\n' > "$CASE/repo/.env"
chmod 600 "$CASE/repo/.env"
run_bootstrap
check "hazardous COMPOSE_PROJECT_NAME is refused" stage_fail "Secrets"
check "hazardous project name never builds or starts" bash -c '! grep -qE "compose (build|up|restart)" "'"$CASE"'/stub/calls.log" 2>/dev/null'

setup_case duplicate-password
printf 'POSTGRES_PASSWORD=first-value\nPOSTGRES_PASSWORD=second-value\nARTEX_RUNNER_TOKEN=some-token-value\n' > "$CASE/repo/.env"
chmod 600 "$CASE/repo/.env"
before_hash="$(sha_of "$CASE/repo/.env")"
run_bootstrap
check "duplicate password lines are refused" stage_fail "Secrets"
check "duplicate password .env is left unchanged" test "$(sha_of "$CASE/repo/.env")" = "$before_hash"
check "invalid config never reaches build or compose up" bash -c '! grep -qE "compose (build|up|restart)" "'"$CASE"'/stub/calls.log" 2>/dev/null'

setup_case existing-db-missing-env
: > "$CASE/stub/db_exists"
run_bootstrap
check "existing database volume without .env is refused" stage_fail "Secrets"
check "existing database without .env gets no generated password" test ! -e "$CASE/repo/.env"
check "refusal is not masked as a different stage" bash -c '! grep -q "ARTEX_STAGE|OK|Container images" "'"$OUT"'"'

setup_case existing-db-placeholder
: > "$CASE/stub/db_exists"
cp "$CASE/repo/.env.example" "$CASE/repo/.env"; chmod 600 "$CASE/repo/.env"
before_hash="$(sha_of "$CASE/repo/.env")"
run_bootstrap
check "existing database volume with placeholder password is refused" stage_fail "Secrets"
check "existing database placeholder .env is untouched" test "$(sha_of "$CASE/repo/.env")" = "$before_hash"

setup_case existing-db-valid
: > "$CASE/stub/db_exists"
printf 'POSTGRES_PASSWORD=existing-password-for-db-1\nARTEX_RUNNER_TOKEN=existing-runner-token-1\n' > "$CASE/repo/.env"
chmod 644 "$CASE/repo/.env"
run_bootstrap
check "existing database with valid secrets succeeds" test "$RC" -eq 0
check "existing database password is preserved" test "$(env_value "$CASE/repo/.env" POSTGRES_PASSWORD)" = "existing-password-for-db-1"
check "existing runner token is preserved" test "$(env_value "$CASE/repo/.env" ARTEX_RUNNER_TOKEN)" = "existing-runner-token-1"
check "existing .env permissions tightened to 0600" test "$(mode_of "$CASE/repo/.env")" = 600
check "existing secrets never printed" secret_absent "existing-password-for-db-1"

echo "== unsafe permissions stop the bootstrap =="
setup_case chmod-fail
mkdir -p "$CASE/badbin"
cat > "$CASE/badbin/chmod" <<'STUB'
#!/bin/sh
case "$*" in
  */.env|*/.env.*) echo "chmod: Operation not permitted" >&2; exit 1 ;;
esac
exec /bin/chmod "$@"
STUB
chmod +x "$CASE/badbin/chmod"
OUT="$CASE/out.txt"; ERR="$CASE/err.txt"
PATH="$CASE/badbin:$T/bin:$PATH" STUB_STATE="$CASE/stub" ARTEX_STATE_DIR="$CASE/state" \
  bash "$ROOT/scripts/artex-bootstrap.sh" --protocol --dir "$CASE/repo" > "$OUT" 2> "$ERR"
RC=$?
check "unsettable 0600 stops the bootstrap" test "$RC" -ne 0
check "permission failure is reported at Secrets" stage_fail "Secrets"
check "permission failure creates no .env" test ! -e "$CASE/repo/.env"
check "permission failure never builds or starts" bash -c '! grep -qE "compose (build|up)" "'"$CASE"'/stub/calls.log" 2>/dev/null'

echo "== concurrent and interrupted bootstrap =="
setup_case lock-busy
mkdir -p "$CASE/state"
sed "s/^/ /" /dev/null >/dev/null 2>&1 || true
bash -c '. "'"$ROOT"'/scripts/lib/artex-common.sh"; artex_lock_acquire "'"$CASE"'/state/bootstrap.lock" 5; sleep 5' &
holder=$!
i=0
while [ ! -f "$CASE/state/bootstrap.lock/pid" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
EXTRA_ENV=(ARTEX_LOCK_TIMEOUT=0 ARTEX_LOCK_POLL=0.1)
run_bootstrap
EXTRA_ENV=()
check "second bootstrap waits/fails while the first holds the lock" stage_fail "Secrets"
check "locked-out bootstrap does not touch .env" test ! -e "$CASE/repo/.env"
check "locked-out bootstrap does not build" bash -c '! grep -qE "compose (build|up)" "'"$CASE"'/stub/calls.log" 2>/dev/null'
kill "$holder" 2>/dev/null || true
wait "$holder" 2>/dev/null || true

setup_case lock-stale
mkdir -p "$CASE/state/bootstrap.lock" "$CASE/repo/.artex-secrets.stale"
printf '999999\n' > "$CASE/state/bootstrap.lock/pid"
printf 'not-a-secret\n' > "$CASE/repo/.artex-secrets.stale/pw"
run_bootstrap
check "stale lock and interrupted scratch dir are recovered" test "$RC" -eq 0
check "stale scratch dir from an interrupted run is removed" \
  bash -c '! ls -A "'"$CASE"'/repo" | grep -q "^\.artex-secrets\."'
check "bootstrap lock is released after success" test ! -e "$CASE/state/bootstrap.lock"

echo "== human-readable mode (no --protocol) =="
setup_case human
OUT="$CASE/out.txt"; ERR="$CASE/err.txt"
PATH="$T/bin:$PATH" STUB_STATE="$CASE/stub" ARTEX_STATE_DIR="$CASE/state" \
  bash "$ROOT/scripts/artex-bootstrap.sh" --dir "$CASE/repo" > "$OUT" 2> "$ERR"
RC=$?
check "human mode succeeds" test "$RC" -eq 0
check "human mode prints [OK] stages" out_has "[OK] Secrets"
check "human mode prints no protocol lines" bash -c '! grep -q "^ARTEX_STAGE|" "'"$OUT"'"'
check "human mode never prints secrets" secret_absent "$(env_value "$CASE/repo/.env" POSTGRES_PASSWORD)"

printf '\nphase3 bootstrap mock tests: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
