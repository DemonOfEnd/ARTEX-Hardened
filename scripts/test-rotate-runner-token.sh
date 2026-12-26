#!/usr/bin/env bash
# Regression tests for scripts/rotate-runner-token.sh (synthetic .env, stub docker).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

pass=0 fail=0
ok_case(){ pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad_case(){ fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }
check(){ if "$@"; then ok_case "$1"; else bad_case "$1"; fi; }

mode_of(){ stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }

BIN="$TMP_ROOT/bin"
mkdir -p "$BIN"
cat > "$BIN/docker" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG"
printf 'env-token=%s\n' "${ARTEX_RUNNER_TOKEN:-unset}" >> "$STUB_LOG"
exit 0
STUB
chmod +x "$BIN/docker"

make_env(){
  local dir="$1"
  mkdir -p "$dir"
  printf '%s\n' \
    'POSTGRES_PASSWORD=synthetic-password' \
    'ARTEX_RUNNER_TOKEN=old-synthetic-token' \
    'KEEP=this-line' > "$dir/.env"
  chmod 644 "$dir/.env"
}

# 1. Default run: token rotated, mode 0600, other lines kept, docker recreated both services,
#    token not printed, no stale temp/backup files.
D1="$TMP_ROOT/d1"; make_env "$D1"
LOG1="$TMP_ROOT/d1.log"; OUT1="$TMP_ROOT/d1.out"
if ( cd "$D1" && PATH="$BIN:$PATH" STUB_LOG="$LOG1" "$ROOT/scripts/rotate-runner-token.sh" > "$OUT1" 2>&1 ); then
  new_token="$(sed -n 's/^ARTEX_RUNNER_TOKEN=//p' "$D1/.env")"
  if [ "$(mode_of "$D1/.env")" = 600 ] \
      && [ "$new_token" != "old-synthetic-token" ] \
      && printf '%s' "$new_token" | grep -Eq '^[0-9a-f]{64}$' \
      && grep -qx 'POSTGRES_PASSWORD=synthetic-password' "$D1/.env" \
      && grep -qx 'KEEP=this-line' "$D1/.env" \
      && [ "$(grep -c '^ARTEX_RUNNER_TOKEN=' "$D1/.env")" = 1 ] \
      && ! grep -q 'old-synthetic-token' "$D1/.env" \
      && [ ! -e "$D1/.env.bak" ] \
      && ! find "$D1" -maxdepth 1 -name '.env.runner-token.*' | grep -q . \
      && grep -q -- 'compose --env-file .*/\.env up -d artex artex-runner' "$LOG1" \
      && ! grep -Fq "$new_token" "$OUT1"; then
    ok_case "default: token rotated, .env 0600, other lines kept, both services recreated, token not printed"
  else
    bad_case "default: rotation side effects"
  fi
else
  bad_case "default: script failed"
fi

# 2. --no-restart updates the file and does not call docker.
D2="$TMP_ROOT/d2"; make_env "$D2"
LOG2="$TMP_ROOT/d2.log"
if ( cd "$D2" && PATH="$BIN:$PATH" STUB_LOG="$LOG2" "$ROOT/scripts/rotate-runner-token.sh" --no-restart > "$TMP_ROOT/d2.out" 2>&1 ) \
    && [ "$(mode_of "$D2/.env")" = 600 ] \
    && ! grep -q 'old-synthetic-token' "$D2/.env" \
    && [ ! -e "$LOG2" ]; then
  ok_case "--no-restart updates .env without invoking docker"
else
  bad_case "--no-restart"
fi

# 3. An exported ARTEX_RUNNER_TOKEN is stripped for the compose call and warned about.
D3="$TMP_ROOT/d3"; make_env "$D3"
LOG3="$TMP_ROOT/d3.log"
if ( cd "$D3" && PATH="$BIN:$PATH" STUB_LOG="$LOG3" ARTEX_RUNNER_TOKEN=stale-shell-value "$ROOT/scripts/rotate-runner-token.sh" > "$TMP_ROOT/d3.out" 2>&1 ) \
    && grep -q '^env-token=unset$' "$LOG3" \
    && grep -q 'warning: ARTEX_RUNNER_TOKEN is exported' "$TMP_ROOT/d3.out"; then
  ok_case "exported ARTEX_RUNNER_TOKEN is ignored by the restart and warned about"
else
  bad_case "exported ARTEX_RUNNER_TOKEN handling"
fi

# 4. Missing env file is refused.
if ! ( cd "$TMP_ROOT" && PATH="$BIN:$PATH" STUB_LOG="$TMP_ROOT/nope.log" "$ROOT/scripts/rotate-runner-token.sh" --env-file "$TMP_ROOT/missing.env" >/dev/null 2>&1 ); then
  ok_case "missing env file is refused"
else
  bad_case "missing env file should fail"
fi

# 5. Env file without ARTEX_RUNNER_TOKEN is refused and left byte-identical.
D5="$TMP_ROOT/d5"; mkdir -p "$D5"
printf '%s\n' 'POSTGRES_PASSWORD=synthetic-password' > "$D5/.env"
cp "$D5/.env" "$TMP_ROOT/d5.orig"
if ! ( cd "$D5" && PATH="$BIN:$PATH" STUB_LOG="$TMP_ROOT/d5.log" "$ROOT/scripts/rotate-runner-token.sh" --no-restart >/dev/null 2>&1 ) \
    && cmp -s "$D5/.env" "$TMP_ROOT/d5.orig" && [ "$(mode_of "$D5/.env")" = 644 ]; then
  ok_case "env file without ARTEX_RUNNER_TOKEN is refused unchanged"
else
  bad_case "missing token line"
fi

# 6. Duplicate ARTEX_RUNNER_TOKEN lines are refused and the file is unchanged.
D6="$TMP_ROOT/d6"; mkdir -p "$D6"
printf '%s\n' 'ARTEX_RUNNER_TOKEN=one' 'ARTEX_RUNNER_TOKEN=two' > "$D6/.env"
cp "$D6/.env" "$TMP_ROOT/d6.orig"
if ! ( cd "$D6" && PATH="$BIN:$PATH" STUB_LOG="$TMP_ROOT/d6.log" "$ROOT/scripts/rotate-runner-token.sh" --no-restart >/dev/null 2>&1 ) \
    && cmp -s "$D6/.env" "$TMP_ROOT/d6.orig"; then
  ok_case "duplicate ARTEX_RUNNER_TOKEN lines are refused unchanged"
else
  bad_case "duplicate token lines"
fi

# 7. Symlinked env file is refused.
D7="$TMP_ROOT/d7"; make_env "$D7"
ln -s "$D7/.env" "$D7/link.env"
if ! ( cd "$D7" && PATH="$BIN:$PATH" STUB_LOG="$TMP_ROOT/d7.log" "$ROOT/scripts/rotate-runner-token.sh" --env-file "$D7/link.env" --no-restart >/dev/null 2>&1 ) \
    && grep -qx 'ARTEX_RUNNER_TOKEN=old-synthetic-token' "$D7/.env"; then
  ok_case "symlinked env file is refused"
else
  bad_case "symlink env file"
fi

# 8. Without docker on PATH a restart run fails before touching the file.
D8="$TMP_ROOT/d8"; make_env "$D8"
cp "$D8/.env" "$TMP_ROOT/d8.orig"
NODOCKER="$TMP_ROOT/nodocker"
mkdir -p "$NODOCKER"
for cmd in bash awk grep sed mktemp dirname basename cat rm chmod mv cp openssl python3; do
  p="$(command -v "$cmd" 2>/dev/null || true)"
  [ -n "$p" ] && ln -sf "$p" "$NODOCKER/$cmd"
done
if ! ( cd "$D8" && PATH="$NODOCKER" "$ROOT/scripts/rotate-runner-token.sh" >/dev/null 2>&1 ) \
    && cmp -s "$D8/.env" "$TMP_ROOT/d8.orig"; then
  ok_case "missing docker fails before changing .env"
else
  bad_case "missing docker guard"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
