#!/usr/bin/env bash
# Rotate ARTEX_RUNNER_TOKEN (the shared secret between the panel and
# artex-runner) in .env and restart both services so they pick it up.
#
# Usage:
#   scripts/rotate-runner-token.sh [--env-file PATH] [--no-restart]
#
# Guarantees:
#   1. Generates 32 random bytes (64 lowercase hex characters) with openssl or
#      python3 and never prints the token.
#   2. Replaces the single ARTEX_RUNNER_TOKEN= line in the env file through a
#      0600 temporary file in the same directory and an atomic rename; the
#      env file ends up mode 0600, other lines are untouched, no backup with
#      the old token is left behind. A symlinked env file, a missing file, a
#      missing line or duplicate lines are refused without changing anything.
#   3. Unless --no-restart is given, runs
#      `docker compose --env-file FILE up -d artex artex-runner` from the env
#      file's directory with ARTEX_RUNNER_TOKEN removed from the environment,
#      so a stale exported value cannot override the new .env value.
#
# The old token stops working as soon as both services are recreated; the panel
# and the runner are recreated together, so there is no partial-rotation state.
set -euo pipefail
umask 077

ENV_FILE=".env"
RESTART=1

usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
  echo "rotate-runner-token.sh: $*" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --env-file)
      [ $# -ge 2 ] || die "--env-file needs a path"
      ENV_FILE="$2"
      shift 2
      ;;
    --no-restart) RESTART=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "rotate-runner-token.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -f "$ENV_FILE" ] || die "env file not found: $ENV_FILE"
[ ! -L "$ENV_FILE" ] || die "refusing to rewrite a symlinked env file: $ENV_FILE"
if [ "$RESTART" -eq 1 ] && ! command -v docker >/dev/null 2>&1; then
  die "docker not found; rerun with --no-restart to only update the env file"
fi

ENV_DIR="$(CDPATH='' cd -- "$(dirname -- "$ENV_FILE")" && pwd)"
ENV_FILE="$ENV_DIR/$(basename -- "$ENV_FILE")"

matches="$(grep -c '^ARTEX_RUNNER_TOKEN=' "$ENV_FILE" || true)"
[ "$matches" -ge 1 ] || die "no ARTEX_RUNNER_TOKEN= line in $ENV_FILE"
[ "$matches" -eq 1 ] || die "more than one ARTEX_RUNNER_TOKEN= line in $ENV_FILE; resolve manually"

gen_token() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  else
    die "need openssl or python3 to generate a token"
  fi
}

TOKEN="$(gen_token)"
case "$TOKEN" in
  *[!0-9a-f]*|'') die "generated token is not 64 lowercase hex characters" ;;
esac
[ "${#TOKEN}" -eq 64 ] || die "generated token has unexpected length ${#TOKEN}"

TMP="$ENV_DIR/.env.runner-token.$$"
cleanup() {
  rm -f "$TMP"
}
trap cleanup EXIT

awk -v tok="$TOKEN" '
  /^ARTEX_RUNNER_TOKEN=/ { print "ARTEX_RUNNER_TOKEN=" tok; next }
  { print }
' "$ENV_FILE" > "$TMP"
chmod 0600 "$TMP"
mv -f "$TMP" "$ENV_FILE"
trap - EXIT

echo "[rotate-runner-token] rotated ARTEX_RUNNER_TOKEN in $ENV_FILE (mode 0600)."

if [ "${ARTEX_RUNNER_TOKEN+set}" = "set" ]; then
  echo "[rotate-runner-token] warning: ARTEX_RUNNER_TOKEN is exported in this shell; the restart ignores it and uses the env file." >&2
fi

if [ "$RESTART" -eq 0 ]; then
  echo "[rotate-runner-token] env file updated only; restart the panel and runner with:"
  echo "    docker compose up -d artex artex-runner"
  exit 0
fi

(
  cd "$ENV_DIR"
  env -u ARTEX_RUNNER_TOKEN docker compose --env-file "$ENV_FILE" up -d artex artex-runner
)
echo "[rotate-runner-token] panel and runner recreated with the new token."
