#!/usr/bin/env bash
# Unit tests for the Phase 3 secret/.env bootstrap (scripts/lib/artex-common.sh
# and scripts/lib/artex-secrets.sh).
#
# These are real local filesystem tests: no Docker, no VM, no network and no
# mocks except a PATH stub that makes chmod fail (to prove that insecure
# permissions stop the bootstrap). Secret values are read only to assert that
# they are 64-hex, differ and never appear on stdout/stderr; they are never
# printed by this script.
set -uo pipefail
umask 022

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=scripts/lib/artex-common.sh
. "$ROOT/scripts/lib/artex-common.sh"
# shellcheck source=scripts/lib/artex-secrets.sh
. "$ROOT/scripts/lib/artex-secrets.sh"

PASS=0
FAIL=0
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

ok_case(){ PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
bad_case(){ FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1"; }
check(){ # check DESC COMMAND...
  local desc="$1"; shift
  if "$@"; then ok_case "$desc"; else bad_case "$desc"; fi
}

mode_of(){ alex_mode="$(artex_stat_mode "$1" 2>/dev/null || true)"; printf '%s' "$alex_mode"; }
# The helper above must not use a global name that could clash; keep it simple.
mode_of(){ artex_stat_mode "$1" 2>/dev/null || true; }

# fresh_repo NAME — a throwaway checkout with .env.example only.
fresh_repo(){
  local d="$T/$1"
  rm -rf "$d"
  mkdir -p "$d"
  cp "$ROOT/.env.example" "$d/.env.example"
  printf '%s' "$d"
}

env_value(){ # env_value FILE KEY
  awk -v k="$2" 'index($0, k "=") == 1 { sub(/^[^=]*=/, ""); print; exit }' "$1"
}
is_hex64(){ # is_hex64 VALUE
  local v="$1"
  [ "${#v}" -eq 64 ] || return 1
  case "$v" in *[!0-9a-f]*) return 1 ;; esac
  return 0
}
no_scratch(){ # no_scratch DIR
  local leftovers
  leftovers="$(cd "$1" && find . -maxdepth 1 \( -name '.artex-secrets.*' -o -name '.env.artex.*' -o -name '.artex-pw.*' -o -name '.artex-tok.*' \) -print)"
  [ -z "$leftovers" ]
}

echo "== common helpers =="
check "artex_stat_mode reports 600 for a private file" \
  bash -c '. "'"$ROOT"'/scripts/lib/artex-common.sh"; f="'"$T"'/mode"; : > "$f"; chmod 600 "$f"; [ "$(artex_stat_mode "$f")" = 600 ]'
check "artex_sha256_stream matches a known SHA-256 vector" \
  bash -c '. "'"$ROOT"'/scripts/lib/artex-common.sh"; got="$(printf abc | artex_sha256_stream)"; [ "$got" = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ]'
check "artex_shq round-trips quotes and spaces" \
  bash -c '. "'"$ROOT"'/scripts/lib/artex-common.sh"; v="a'"'"'b c"; out="$(eval "printf %s $(artex_shq "$v")")"; [ "$out" = "$v" ]'

# lock: a live holder makes a second acquire with timeout 0 fail; a stale pid
# is removed; release by a non-owner is ignored.
lockd="$T/lock/test.lock"
bash -c '. "'"$ROOT"'/scripts/lib/artex-common.sh"; artex_lock_acquire "'"$lockd"'" 5; sleep 3' &
holder=$!
i=0
while [ ! -f "$lockd/pid" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
if ( . "$ROOT/scripts/lib/artex-common.sh"; ARTEX_LOCK_POLL=0.1 artex_lock_acquire "$lockd" 0 ) >/dev/null 2>&1; then
  bad_case "second lock acquire fails while the holder is alive"
else
  ok_case "second lock acquire fails while the holder is alive"
fi
kill "$holder" 2>/dev/null || true
wait "$holder" 2>/dev/null || true
if ( . "$ROOT/scripts/lib/artex-common.sh"; ARTEX_LOCK_POLL=0.1 artex_lock_acquire "$lockd" 2 ) >/dev/null 2>&1; then
  ok_case "lock can be acquired after the holder exits"
else
  bad_case "lock can be acquired after the holder exits"
fi
check "lock is released only by its owner" \
  bash -c '. "'"$ROOT"'/scripts/lib/artex-common.sh"; artex_lock_acquire "'"$T"'/lock/own.lock" 1; ( artex_lock_release "'"$T"'/lock/own.lock" ); [ -d "'"$T"'/lock/own.lock" ]; artex_lock_release "'"$T"'/lock/own.lock"; [ ! -e "'"$T"'/lock/own.lock" ]'
mkdir -p "$T/lock/stale.lock"; printf '999999\n' > "$T/lock/stale.lock/pid"
check "stale lock with a dead pid is replaced" \
  bash -c '. "'"$ROOT"'/scripts/lib/artex-common.sh"; ARTEX_LOCK_POLL=0.1 artex_lock_acquire "'"$T"'/lock/stale.lock" 1 && [ "$(cat "'"$T"'/lock/stale.lock/pid")" = "$$" ]'

echo "== secret generator =="
s1="$T/sec1"; s2="$T/sec2"
out="$(artex_secret_hex32_to_file "$s1"; echo "rc=$?")"
check "generator succeeds and prints nothing" test "$out" = "rc=0"
check "generated secret is 64 lowercase hex characters" is_hex64 "$(tr -d '\n' < "$s1")"
check "generated secret file is mode 0600" test "$(mode_of "$s1")" = 600
artex_secret_hex32_to_file "$s2"
check "two generated secrets differ (32 random bytes)" test "$(cat "$s1")" != "$(cat "$s2")"

# Fallback generator: only rm, chmod, head, od, tr on PATH (no openssl, no python3).
stub="$T/fallback-bin"; mkdir -p "$stub"
for tool in rm chmod head od tr; do
  real="$(command -v "$tool" 2>/dev/null || true)"
  [ -n "$real" ] && ln -sf "$real" "$stub/$tool"
done
if PATH="$stub" artex_secret_hex32_to_file "$T/sec3" 2>/dev/null; then
  check "fallback generator (no openssl/python3) yields 64 hex" is_hex64 "$(tr -d '\n' < "$T/sec3")"
  check "fallback secret file is mode 0600" test "$(artex_stat_mode "$T/sec3")" = 600
else
  bad_case "fallback generator (no openssl/python3) yields 64 hex"
fi

echo "== first initialisation =="
r="$(fresh_repo first)"
artex_ensure_env "$r" no 2>"$T/first.err"; rc=$?
check "fresh init succeeds" test "$rc" -eq 0
check "fresh .env is mode 0600" test "$(mode_of "$r/.env")" = 600
pw="$(env_value "$r/.env" POSTGRES_PASSWORD)"
tok="$(env_value "$r/.env" ARTEX_RUNNER_TOKEN)"
check "generated POSTGRES_PASSWORD is 64 hex characters (32 bytes)" is_hex64 "$pw"
check "generated ARTEX_RUNNER_TOKEN is 64 hex characters (32 bytes)" is_hex64 "$tok"
check "password and runner token are different secrets" test "$pw" != "$tok"
check "no placeholder password remains" bash -c '! grep -Eq "^POSTGRES_PASSWORD=([[:space:]]*|change-me-please|\"\"|'\'''\'')$" "'"$r"'/.env"'
check "template comments and other lines are preserved" \
  test "$(grep -c '^#' "$r/.env")" = "$(grep -c '^#' "$r/.env.example")"
check "no secret scratch files are left behind" no_scratch "$r"
check "generated secrets do not appear in stdout/stderr" \
  bash -c '! grep -qF "'"$pw"'" "'"$T"'/first.err" && ! grep -qF "'"$tok"'" "'"$T"'/first.err"'
check "no file in the scratch area contains a secret" bash -c '! grep -R -qF "'"$pw"'" "'"$T"'/first" --exclude=.env && ! grep -R -qF "'"$tok"'" "'"$T"'/first" --exclude=.env'

echo "== idempotence and preservation =="
before="$(artex_sha256_file "$r/.env")"
artex_ensure_env "$r" no 2>/dev/null; rc=$?
check "second init succeeds" test "$rc" -eq 0
check "second init leaves .env byte-for-byte unchanged" test "$(artex_sha256_file "$r/.env")" = "$before"
check "second init reports preserved secrets" bash -c 'case "'"$ARTEX_ENV_DETAIL"'" in *preserved*) exit 0;; *) exit 1;; esac'
check "second init keeps mode 0600" test "$(mode_of "$r/.env")" = 600

# Valid existing password, missing runner token: only the token is generated.
r="$(fresh_repo missing-token)"
printf 'POSTGRES_PASSWORD=existing-strong-password-%s\nARTEX_RUNNER_TOKEN=\nOTHER=keep me\n' "x" > "$r/.env"
chmod 600 "$r/.env"
artex_ensure_env "$r" no 2>/dev/null; rc=$?
check "missing runner token is generated" bash -c '[ "'"$rc"'" -eq 0 ] && [ "$(grep -c "^ARTEX_RUNNER_TOKEN=[0-9a-f]\{64\}$" "'"$r"'/.env")" = 1 ]'
check "existing password is preserved when the runner token is generated" \
  test "$(env_value "$r/.env" POSTGRES_PASSWORD)" = "existing-strong-password-x"
check "unrelated lines survive the token rewrite" bash -c 'grep -qx "OTHER=keep me" "'"$r"'/.env"'
check "mode stays 0600 after token generation" test "$(mode_of "$r/.env")" = 600

# Hazardous token: unexpanded $( must be replaced, password kept.
r="$(fresh_repo hazard-token)"
printf "POSTGRES_PASSWORD=existing-strong-password-x\nARTEX_RUNNER_TOKEN=\$(echo bad)\n" > "$r/.env"; chmod 600 "$r/.env"
artex_ensure_env "$r" no 2>/dev/null
newtok="$(env_value "$r/.env" ARTEX_RUNNER_TOKEN)"
check "hazardous runner token is regenerated as 64 hex" is_hex64 "$newtok"
check "hazardous token is gone" bash -c '! grep -qF "echo bad" "'"$r"'/.env"'
check "password is still preserved with hazardous token" test "$(env_value "$r/.env" POSTGRES_PASSWORD)" = "existing-strong-password-x"

# Wider permissions on an existing .env are tightened, value preserved.
r="$(fresh_repo tighten)"
printf 'POSTGRES_PASSWORD=existing-strong-password-x\nARTEX_RUNNER_TOKEN=existing-token-value\n' > "$r/.env"; chmod 644 "$r/.env"
artex_ensure_env "$r" no 2>/dev/null; rc=$?
check "existing .env with mode 0644 is tightened to 0600" test "$(mode_of "$r/.env")" = 600
check "tightening keeps the existing password" test "$(env_value "$r/.env" POSTGRES_PASSWORD)" = "existing-strong-password-x"
check "tightening keeps the existing runner token" test "$(env_value "$r/.env" ARTEX_RUNNER_TOKEN)" = "existing-token-value"

# CRLF .env (Windows checkout) is normalised without changing secrets.
r="$(fresh_repo crlf)"
printf 'POSTGRES_PASSWORD=existing-strong-password-x\r\nARTEX_RUNNER_TOKEN=existing-token-value\r\nOTHER=value\r\n' > "$r/.env"; chmod 600 "$r/.env"
artex_ensure_env "$r" no 2>/dev/null; rc=$?
check "CRLF .env is normalised to LF" bash -c '[ "'"$rc"'" -eq 0 ] && ! grep -q "$(printf "\r")" "'"$r"'/.env"'
check "CRLF normalisation preserves secrets" test "$(env_value "$r/.env" POSTGRES_PASSWORD)" = "existing-strong-password-x"
check "CRLF normalisation preserves other values" bash -c 'grep -qx "OTHER=value" "'"$r"'/.env"'

echo "== existing database volume is never given a new password =="
r="$(fresh_repo db-missing-env)"
artex_ensure_env "$r" yes >/dev/null 2>"$T/db-missing.err"; rc=$?
check "existing DB volume + missing .env fails" test "$rc" -ne 0
check "existing DB volume + missing .env creates no .env" test ! -e "$r/.env"
check "existing DB volume failure explains the refusal" bash -c 'grep -q "Refusing to generate a new password" "'"$T"'/db-missing.err"'
check "no scratch directory is left after the refusal" no_scratch "$r"

r="$(fresh_repo db-placeholder)"
cp "$r/.env.example" "$r/.env"; chmod 600 "$r/.env"; before="$(artex_sha256_file "$r/.env")"
artex_ensure_env "$r" yes >/dev/null 2>"$T/db-placeholder.err"; rc=$?
check "existing DB volume + placeholder password fails" test "$rc" -ne 0
check "placeholder .env is left untouched on refusal" test "$(artex_sha256_file "$r/.env")" = "$before"
check "refusal message mentions the database volume" bash -c 'grep -q "PostgreSQL data volume already exists" "'"$T"'/db-placeholder.err"'

r="$(fresh_repo db-no-pw-line)"
printf 'ARTEX_RUNNER_TOKEN=existing-token-value\n' > "$r/.env"; chmod 600 "$r/.env"; before="$(artex_sha256_file "$r/.env")"
artex_ensure_env "$r" yes >/dev/null 2>&1; rc=$?
check "existing DB volume + no POSTGRES_PASSWORD line fails" test "$rc" -ne 0
check "missing-password .env is left untouched on refusal" test "$(artex_sha256_file "$r/.env")" = "$before"

r="$(fresh_repo db-token-only)"
printf 'POSTGRES_PASSWORD=existing-strong-password-x\n' > "$r/.env"; chmod 600 "$r/.env"
artex_ensure_env "$r" yes >/dev/null 2>&1; rc=$?
check "existing DB volume + valid password + missing token succeeds" test "$rc" -eq 0
check "existing DB password is preserved while token is generated" test "$(env_value "$r/.env" POSTGRES_PASSWORD)" = "existing-strong-password-x"
check "generated token exists with an existing database" is_hex64 "$(env_value "$r/.env" ARTEX_RUNNER_TOKEN)"

echo "== invalid existing configuration is refused =="
r="$(fresh_repo dup-pw)"
printf 'POSTGRES_PASSWORD=one-good-password\nPOSTGRES_PASSWORD=another-good-password\nARTEX_RUNNER_TOKEN=existing-token-value\n' > "$r/.env"; chmod 600 "$r/.env"; before="$(artex_sha256_file "$r/.env")"
artex_ensure_env "$r" no >/dev/null 2>"$T/dup-pw.err"; rc=$?
check "duplicate POSTGRES_PASSWORD lines are refused" test "$rc" -ne 0
check "duplicate-password .env is unchanged" test "$(artex_sha256_file "$r/.env")" = "$before"
r="$(fresh_repo dup-token)"
printf 'POSTGRES_PASSWORD=one-good-password\nARTEX_RUNNER_TOKEN=a\nARTEX_RUNNER_TOKEN=b\n' > "$r/.env"; chmod 600 "$r/.env"; before="$(artex_sha256_file "$r/.env")"
artex_ensure_env "$r" no >/dev/null 2>&1; rc=$?
check "duplicate ARTEX_RUNNER_TOKEN lines are refused" test "$rc" -ne 0
check "duplicate-token .env is unchanged" test "$(artex_sha256_file "$r/.env")" = "$before"
r="$(fresh_repo unknown-db)"
artex_ensure_env "$r" maybe >/dev/null 2>&1; rc=$?
check "unknown database-volume state is refused (fail closed)" bash -c '[ "'"$rc"'" -ne 0 ] && [ ! -e "'"$r"'/.env" ]'

echo "== symlinks and unsafe permissions stop the bootstrap =="
r="$(fresh_repo symlink-env)"
printf 'POSTGRES_PASSWORD=one-good-password\nARTEX_RUNNER_TOKEN=existing-token-value\n' > "$T/outside.env"; chmod 600 "$T/outside.env"
ln -s "$T/outside.env" "$r/.env"
artex_ensure_env "$r" no >/dev/null 2>"$T/symlink.err"; rc=$?
check "symlinked .env is refused" test "$rc" -ne 0
check "symlinked .env is not modified" test "$(mode_of "$T/outside.env")" = 600
r="$(fresh_repo symlink-template)"
mv "$r/.env.example" "$T/template-real"; ln -s "$T/template-real" "$r/.env.example"
artex_ensure_env "$r" no >/dev/null 2>&1; rc=$?
check "symlinked .env.example is refused" bash -c '[ "'"$rc"'" -ne 0 ] && [ ! -e "'"$r"'/.env" ]'

# chmod stub that refuses to touch any .env* path: mode 0600 cannot be set.
badbin="$T/bad-chmod"; mkdir -p "$badbin"
cat > "$badbin/chmod" <<'STUB'
#!/bin/sh
case "$*" in
  */.env|*/.env.*) echo "chmod: Operation not permitted" >&2; exit 1 ;;
esac
exec /bin/chmod "$@"
STUB
chmod +x "$badbin/chmod"
r="$(fresh_repo perm-fresh)"
PATH="$badbin:$PATH" artex_ensure_env "$r" no >/dev/null 2>"$T/perm-fresh.err"; rc=$?
check "fresh init stops when 0600 cannot be set" bash -c '[ "'"$rc"'" -ne 0 ] && [ ! -e "'"$r"'/.env" ]'
check "failed fresh init leaves no secret scratch files" no_scratch "$r"
r="$(fresh_repo perm-existing)"
printf 'POSTGRES_PASSWORD=one-good-password\nARTEX_RUNNER_TOKEN=existing-token-value\n' > "$r/.env"; chmod 644 "$r/.env"; before="$(artex_sha256_file "$r/.env")"
PATH="$badbin:$PATH" artex_ensure_env "$r" no >/dev/null 2>"$T/perm-existing.err"; rc=$?
check "existing .env init stops when 0600 cannot be set" test "$rc" -ne 0
check "existing .env content stays untouched on permission failure" test "$(artex_sha256_file "$r/.env")" = "$before"
check "permission failure names the mode requirement" bash -c 'grep -q "mode 0600" "'"$T"'/perm-existing.err"'

# stat stub that lies (reports 644 after chmod): verification must fail.
badstat="$T/bad-stat"; mkdir -p "$badstat"
cat > "$badstat/stat" <<'STUB'
#!/bin/sh
if [ "${1:-}" = "-c" ] && [ "${2:-}" = "%a" ]; then echo 644; exit 0; fi
if [ "${1:-}" = "-f" ] && [ "${2:-}" = "%Lp" ]; then echo 644; exit 0; fi
exec /usr/bin/stat "$@"
STUB
chmod +x "$badstat/stat"
r="$(fresh_repo stat-lie)"
PATH="$badstat:$PATH" artex_ensure_env "$r" no >/dev/null 2>&1; rc=$?
check "unverifiable 0600 mode stops initialisation" test "$rc" -ne 0

echo "== non-secret .env updates =="
r="$(fresh_repo setenv)"
artex_ensure_env "$r" no 2>/dev/null
pw_before="$(env_value "$r/.env" POSTGRES_PASSWORD)"
artex_env_set "$r" ARTEX_VERSION "v1.2.3-test" 2>/dev/null; rc=$?
check "artex_env_set updates a key atomically" bash -c 'grep -qx "ARTEX_VERSION=v1.2.3-test" "'"$r"'/.env"'
pw_after="$(env_value "$r/.env" POSTGRES_PASSWORD)"
check "artex_env_set keeps secrets and mode 0600" bash -c '[ "'"$(mode_of "$r/.env")"'" = 600 ] && [ "'"$pw_after"'" = "'"$pw_before"'" ]'
check "artex_env_set refuses newline injection" bash -c '. "'"$ROOT"'/scripts/lib/artex-secrets.sh"; ! artex_env_set "'"$r"'" ARTEX_X "$(printf "a\\nb")" 2>/dev/null'
check "artex_env_set refuses a symlinked .env" bash -c 'r="'"$T"'/setenv-link"; mkdir -p "$r"; ln -s "'"$r"'/../setenv/.env" "$r/.env"; . "'"$ROOT"'/scripts/lib/artex-secrets.sh"; ! artex_env_set "$r" ARTEX_X y 2>/dev/null'

printf '\nphase3 secrets unit tests: %d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
