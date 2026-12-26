#!/usr/bin/env bash
# Regression tests for hardening stage 1 (SEC-02, SEC-03, SEC-08, SEC-12).
# Every value here is synthetic. Only throwaway files and a stub docker/curl are
# used: no Docker daemon, network, real .env or real secret is touched.
set -euo pipefail
cd "$(dirname "$0")/.."

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
check(){ if "$@"; then ok_case "$1"; else bad_case "$1"; fi; }

mode_of(){ stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }

# Stage 1 functions under test, extracted from each installer script. die exits
# with a distinctive status so the guard tests can tell rejection from success.
extract_functions(){
  local script="$1" out="$2"
  {
    printf '%s\n' 'warn(){ echo "warn: $*" >&2; }'
    printf '%s\n' 'die(){ echo "die: $*" >&2; exit 23; }'
    sed -n '/^set_env(){/,/^}/p' "$script"
    sed -n '/^sed_env(){/,/^}/p' "$script"
    sed -n '/^fail_if_placeholder_password(){/,/^}/p' "$script"
  } > "$out"
}

for script in install.sh update.sh; do
  name="$(basename "$script")"
  dir="$TMP_ROOT/$name"
  mkdir -p "$dir"
  extract_functions "$script" "$dir/functions.sh"
  [ "$(grep -c '^set_env(){' "$dir/functions.sh")" = 1 ] || { echo "could not extract $name functions" >&2; exit 1; }

  # set_env: a weak 0644 .env becomes 0600, the key is replaced, other lines stay.
  case_dir="$dir/set-env"; mkdir -p "$case_dir"
  printf '%s\n' 'POSTGRES_PASSWORD=test-dummy' 'KEEP=this-line' > "$case_dir/.env"
  chmod 644 "$case_dir/.env"
  ( cd "$case_dir" && . "$dir/functions.sh" && set_env KEEP replaced >/dev/null )
  if [ "$(mode_of "$case_dir/.env")" = 600 ] \
      && grep -qx 'KEEP=replaced' "$case_dir/.env" \
      && grep -qx 'POSTGRES_PASSWORD=test-dummy' "$case_dir/.env"; then
    ok_case "$name: set_env tightens .env to 0600 and keeps other lines"
  else
    bad_case "$name: set_env mode or contents"
  fi

  # sed_env: success edits the file, tightens it, and leaves no .env.bak.
  case_dir="$dir/sed-env"; mkdir -p "$case_dir"
  printf '%s\n' 'A=old' > "$case_dir/.env"; chmod 644 "$case_dir/.env"
  ( cd "$case_dir" && . "$dir/functions.sh" && sed_env 's/^A=.*/A=new/' >/dev/null )
  if [ "$(mode_of "$case_dir/.env")" = 600 ] && grep -qx 'A=new' "$case_dir/.env" \
      && [ ! -e "$case_dir/.env.bak" ]; then
    ok_case "$name: sed_env edits, tightens, and removes .env.bak"
  else
    bad_case "$name: sed_env success path"
  fi

  # sed_env: a failing sed leaves no backup behind; .env is still tightened.
  case_dir="$dir/sed-env-fail"; mkdir -p "$case_dir"
  printf '%s\n' 'A=old' > "$case_dir/.env"; chmod 644 "$case_dir/.env"
  set +e
  ( cd "$case_dir" && . "$dir/functions.sh" && sed_env 's/[|' ) >/dev/null 2>&1
  rc=$?
  set -e
  if [ "$rc" -ne 0 ] && grep -qx 'A=old' "$case_dir/.env" \
      && [ "$(mode_of "$case_dir/.env")" = 600 ] && [ ! -e "$case_dir/.env.bak" ]; then
    ok_case "$name: sed_env failure keeps .env, removes .env.bak, tightens mode"
  else
    bad_case "$name: sed_env failure path (rc=$rc)"
  fi

  # fail_if_placeholder_password: empty and known example values are rejected,
  # a real-looking synthetic value is accepted.
  for value in '' 'change-me-please' '"change-me-please"' '""' "''" $'change-me-please\r'; do
    case_dir="$dir/guard"; mkdir -p "$case_dir"
    printf 'POSTGRES_PASSWORD=%s\n' "$value" > "$case_dir/.env"
    set +e
    ( cd "$case_dir" && . "$dir/functions.sh" && fail_if_placeholder_password ) >/dev/null 2>&1
    rc=$?
    set -e
    label="$(printf '%s' "$value" | tr '\r' 'R')"
    if [ "$rc" -eq 23 ]; then
      ok_case "$name: rejects POSTGRES_PASSWORD='${label:-<empty>}'"
    else
      bad_case "$name: accepted POSTGRES_PASSWORD='${label:-<empty>}' (rc=$rc)"
    fi
  done
  case_dir="$dir/guard-ok"; mkdir -p "$case_dir"
  printf '%s\n' 'POSTGRES_PASSWORD=synthetic-Passw0rd-NotReal-42' > "$case_dir/.env"
  if ( cd "$case_dir" && . "$dir/functions.sh" && fail_if_placeholder_password ) >/dev/null 2>&1; then
    ok_case "$name: accepts a synthetic non-placeholder password"
  else
    bad_case "$name: rejected a non-placeholder password"
  fi
done

# SEC-12: compose healthchecks pass the token on stdin (curl -H @-), never as a
# literal argument in the healthcheck command.
for f in docker-compose.yml docker-compose.ghcr.yml; do
  line="$(grep -F 'http://127.0.0.1:8789/v1/health' "$f" | head -1)"
  if LINE="$line" python3 - <<'PY2'
import json, os
line = os.environ["LINE"]
payload = json.loads(line.split("test:", 1)[1].strip())
expected = ("printf 'Authorization: Bearer %s\\n' \"$$ARTEX_RUNNER_TOKEN\" "
            "| curl -fsS -H @- http://127.0.0.1:8789/v1/health")
assert payload[0] == "CMD-SHELL" and payload[1] == expected, payload
PY2
  then
    ok_case "$f: runner healthcheck keeps the token out of curl argv"
  else
    bad_case "$f: runner healthcheck command"
  fi
done

# SEC-08: backup.sh keeps its output directory and archives private even when
# called with umask 022. docker is stubbed to emit a fixed dump; tar is real.
backup_dir="$TMP_ROOT/backup"
mkdir -p "$backup_dir/scripts" "$backup_dir/bin" "$backup_dir/data"
cp scripts/backup.sh "$backup_dir/scripts/backup.sh"
printf 'synthetic workspace file\n' > "$backup_dir/data/file.txt"
printf 'POSTGRES_USER=artex\nPOSTGRES_DB=artex\n' > "$backup_dir/.env"
cat > "$backup_dir/bin/docker" <<'STUB'
#!/usr/bin/env bash
if [ "${1:-}" = "compose" ] && [ "${2:-}" = "version" ]; then
  echo "Docker Compose version v2.29.0"; exit 0
fi
printf '%s\n' '-- synthetic fixture dump'
STUB
chmod +x "$backup_dir/bin/docker"
( cd "$backup_dir" && umask 022 && PATH="$backup_dir/bin:$PATH" \
    bash scripts/backup.sh --with-data --output-dir "$backup_dir/out" >/dev/null 2>&1 )
db_out="$(find "$backup_dir/out" -maxdepth 1 -name 'artex-db-*.sql.gz' -print -quit)"
data_out="$(find "$backup_dir/out" -maxdepth 1 -name 'artex-data-*.tar.gz' -print -quit)"
if [ -n "$db_out" ] && [ -n "$data_out" ] \
    && [ "$(mode_of "$backup_dir/out")" = 700 ] \
    && [ "$(mode_of "$db_out")" = 600 ] && [ "$(mode_of "$data_out")" = 600 ]; then
  ok_case "backup.sh: output dir 0700, dump and data archive 0600 under umask 022"
else
  bad_case "backup.sh: output permissions"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
