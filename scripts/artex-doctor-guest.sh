#!/usr/bin/env bash
# Read-only health checks inside the isolated ARTEX VM, used by `./artex doctor`.
#
# Usage: scripts/artex-doctor-guest.sh [--protocol] [--dir DIR]
#
# Never prints secret values and never changes files, containers or volumes.
# --protocol prints ARTEX_CHECK|STATUS|LABEL|DETAIL|RECOVERY lines for the host
# launcher; without it the same checks are printed for a human. Exit status is
# 0 when all checks pass, 1 when any check fails.
set -euo pipefail

_self_path="${BASH_SOURCE[0]:-$0}"
SELF_DIR="$(cd "$(dirname "$_self_path")" && pwd)"
# shellcheck source=scripts/lib/artex-common.sh
. "$SELF_DIR/lib/artex-common.sh"
# shellcheck source=scripts/lib/artex-secrets.sh
. "$SELF_DIR/lib/artex-secrets.sh"

PROTOCOL=0
DIR="$SELF_DIR/.."
while [ $# -gt 0 ]; do
  case "$1" in
    --protocol) PROTOCOL=1; shift ;;
    --dir)
      [ $# -ge 2 ] || { echo "artex-doctor-guest.sh: --dir needs a path" >&2; exit 2; }
      DIR="$2"; shift 2 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "artex-doctor-guest.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -d "$DIR" ] || { echo "artex-doctor-guest.sh: directory not found: $DIR" >&2; exit 1; }
DIR="$(cd "$DIR" && pwd -P)"

compose(){
  env -u COMPOSE_PROJECT_NAME -u POSTGRES_PASSWORD -u ARTEX_RUNNER_TOKEN \
    -u ARTEX_WORKER_IMAGE -u ARTEX_EGRESS_PROXY_IMAGE -u ARTEX_VERSION -u ARTEX_REVISION \
    -u ARTEX_IMAGE_TAG docker compose "$@"
}

OKS=0
WARNINGS=0
FAILS=0

check(){
  local status="$1" label="$2" detail="${3:-}" recovery="${4:-}"
  case "$status" in OK) OKS=$((OKS + 1)) ;; WARN) WARNINGS=$((WARNINGS + 1)) ;; FAIL) FAILS=$((FAILS + 1)) ;; esac
  if [ "$PROTOCOL" = "1" ]; then
    printf 'ARTEX_CHECK|%s|%s|%s|%s\n' "$status" \
      "$(artex_sanitize_field "$label")" "$(artex_sanitize_field "$detail")" "$(artex_sanitize_field "$recovery")"
  else
    case "$status" in
      OK)   if [ -n "$detail" ]; then printf '[OK] %s (%s)\n' "$label" "$detail"; else printf '[OK] %s\n' "$label"; fi ;;
      WARN) printf '[WARN] %s: %s\n' "$label" "$detail" ;;
      FAIL)
        printf '[FAIL] %s: %s\n' "$label" "$detail" >&2
        if [ -n "$recovery" ]; then printf '       recovery: %s\n' "$recovery" >&2; fi ;;
    esac
  fi
}

# ── Runtime ──────────────────────────────────────────────────────────────────
if command -v docker >/dev/null 2>&1; then
  if docker info >/dev/null 2>&1; then
    docker_ver="$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)"
    check OK "Container runtime" "Docker ${docker_ver:-ok}"
    if docker compose version >/dev/null 2>&1; then
      compose_ver="$(docker compose version --short 2>/dev/null || true)"
      check OK "Docker Compose" "${compose_ver:-v2}"
    else
      check FAIL "Docker Compose" "docker compose v2 is not available" "recreate the VM (./scripts/artex-vm.sh destroy --force && ./artex start) or install docker-compose-v2"
    fi
    if docker buildx version >/dev/null 2>&1; then
      check OK "docker buildx" "available"
    else
      check FAIL "docker buildx" "not available (needed to build images)" "recreate the VM or install docker-buildx"
    fi
  else
    check FAIL "Container runtime" "the Docker engine is not reachable" "wait a few seconds and rerun ./artex doctor; limactl shell ${ARTEX_VM_NAME:-artex-vm} sudo systemctl status docker"
    check FAIL "Docker Compose" "cannot be checked while Docker is unreachable" "fix Docker first"
    check FAIL "docker buildx" "cannot be checked while Docker is unreachable" "fix Docker first"
  fi
else
  check FAIL "Container runtime" "docker is not installed in the VM" "recreate the VM with ./scripts/artex-vm.sh destroy --force && ./artex start"
  check FAIL "Docker Compose" "docker is missing" "recreate the VM"
  check FAIL "docker buildx" "docker is missing" "recreate the VM"
fi

# ── Resources and isolation ──────────────────────────────────────────────────
free_kib="$(artex_free_kib "$DIR" || true)"
if artex_is_uint "$free_kib"; then
  if [ "$free_kib" -lt 2097152 ]; then
    check WARN "VM disk" "only $((free_kib / 1024)) MiB free; at least 2 GiB recommended"
  else
    check OK "VM disk" "$((free_kib / 1048576)) GiB free"
  fi
fi
mounts=""
if command -v findmnt >/dev/null 2>&1; then
  mounts="$(findmnt -rn -t 9p,virtiofs,sshfs -o TARGET 2>/dev/null | tr '\n' ' ' | sed 's/ *$//' || true)"
elif [ -r /proc/mounts ]; then
  if grep -Eq '[[:space:]](9p|virtiofs|sshfs|fuse\.sshfs)[[:space:]]' /proc/mounts; then mounts="(see /proc/mounts)"; fi
fi
if [ -z "$mounts" ]; then
  check OK "VM isolation" "no host mounts (9p/virtiofs/sshfs)"
else
  check FAIL "VM isolation" "host directories are mounted inside the VM: $mounts" "recreate the isolated VM with 'mounts: []' (docs/hardening/DOCKER_SOCKET_ISOLATION.md)"
fi

# ── Secrets (.env), checked without reading values into output ──────────────
ENV_FILE="$DIR/.env"
if [ -L "$ENV_FILE" ]; then
  check FAIL "Secrets" ".env is a symlink" "replace it with a regular mode-0600 file (limactl shell ${ARTEX_VM_NAME:-artex-vm}); secrets must never point outside the checkout"
elif [ ! -f "$ENV_FILE" ]; then
  check FAIL "Secrets" ".env is missing" "run ./artex start to initialise it (an existing database volume is never given a new password automatically)"
else
  mode="$(artex_stat_mode "$ENV_FILE" 2>/dev/null || true)"
  if [ "$mode" = "600" ]; then
    check OK ".env permissions" "mode 0600"
  else
    check FAIL ".env permissions" "mode is ${mode:-unknown}, expected 0600" "run ./artex start (it sets mode 0600 or stops) or fix manually inside the VM: chmod 600 ~/artex/.env"
  fi
  pw_count="$(grep -c '^POSTGRES_PASSWORD=' "$ENV_FILE" || true)"
  pw_line="$(grep '^POSTGRES_PASSWORD=' "$ENV_FILE" | head -n 1 || true)"
  if [ "$pw_count" != "1" ]; then
    check FAIL "POSTGRES_PASSWORD" "$pw_count lines in .env (expected exactly 1)" "resolve duplicate/missing POSTGRES_PASSWORD lines inside the VM"
  elif artex_env_password_is_placeholder "$pw_line"; then
    check FAIL "POSTGRES_PASSWORD" "empty or placeholder value" "run ./artex start (refuses to regenerate the password if a database volume exists); restore .env from backup if this is an existing install"
  else
    check OK "POSTGRES_PASSWORD" "set"
  fi
  tok_count="$(grep -c '^ARTEX_RUNNER_TOKEN=' "$ENV_FILE" || true)"
  tok_line="$(grep '^ARTEX_RUNNER_TOKEN=' "$ENV_FILE" | head -n 1 || true)"
  if [ "$tok_count" != "1" ]; then
    check FAIL "ARTEX_RUNNER_TOKEN" "$tok_count lines in .env (expected exactly 1)" "resolve duplicate/missing ARTEX_RUNNER_TOKEN lines inside the VM"
  elif artex_env_token_is_usable "$tok_line"; then
    check OK "ARTEX_RUNNER_TOKEN" "set"
  else
    check FAIL "ARTEX_RUNNER_TOKEN" "empty or contains an unexpanded \$( or \${" "run ./artex start to regenerate the runner token"
  fi
fi

# ── Database volume and images ───────────────────────────────────────────────
PROJECT_NAME="$(artex_env_get "$DIR" COMPOSE_PROJECT_NAME)"
PROJECT_NAME="${PROJECT_NAME:-$(basename "$DIR")}"
PROJECT_NAME="$(printf '%s' "$PROJECT_NAME" | sed "s/^[\"']//; s/[\"']$//")"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  case "$PROJECT_NAME" in
    ''|*[!a-zA-Z0-9_.-]*|-*)
      check FAIL "PostgreSQL volume" "unsupported COMPOSE_PROJECT_NAME '$PROJECT_NAME'" "fix COMPOSE_PROJECT_NAME in .env" ;;
    *)
      vols="$(docker volume ls --filter "label=com.docker.compose.project=$PROJECT_NAME" --filter "label=com.docker.compose.volume=pgdata" --format '{{.Name}}' 2>/dev/null || true)"
      if [ -n "$vols" ]; then
        check OK "PostgreSQL volume" "present (data is kept across restarts)"
      else
        check OK "PostgreSQL volume" "not created yet (fresh install)"
      fi ;;
  esac

  worker="$(artex_env_get "$DIR" ARTEX_WORKER_IMAGE)"; [ -n "$worker" ] || worker="artex-worker:local"
  egress="$(artex_env_get "$DIR" ARTEX_EGRESS_PROXY_IMAGE)"; [ -n "$egress" ] || egress="artex-egress-proxy:local"
  missing_images=""
  for img in "artex:local" "artex-runner:local" "$worker" "$egress"; do
    if ! docker image inspect "$img" >/dev/null 2>&1; then
      missing_images="$missing_images $img"
    fi
  done
  if [ -z "$missing_images" ]; then
    check OK "Container images" "four images present"
  else
    check WARN "Container images" "missing:${missing_images} (run ./artex start to build them)"
  fi
fi

# ── Services and readiness ───────────────────────────────────────────────────
service_state(){
  local svc="$1" id state
  id="$(cd "$DIR" && compose ps -q "$svc" 2>/dev/null | head -n 1 || true)"
  if [ -z "$id" ]; then printf 'missing'; return 0; fi
  if state="$(docker inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$id" 2>/dev/null)"; then
    printf '%s' "$state"
  else
    printf 'unknown'
  fi
}

if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  pg="$(service_state postgres)"
  runner="$(service_state artex-runner)"
  panel="$(service_state artex)"
  if [ "$pg" = "running healthy" ] && [ "$runner" = "running healthy" ] && [ "$panel" = "running none" ]; then
    check OK "Services" "postgres healthy, artex-runner healthy, artex running"
  elif [ "$pg" = "missing" ] && [ "$runner" = "missing" ] && [ "$panel" = "missing" ]; then
    check FAIL "Services" "containers are not created (stack is stopped or never started)" "run ./artex start"
  else
    check FAIL "Services" "postgres=${pg}, artex-runner=${runner}, artex=${panel}" "run ./artex start; if it persists: ./artex logs artex; ./artex logs postgres"
  fi
fi

ready_url="${ARTEX_GUEST_READY_URL:-http://127.0.0.1:8787/api/ready}"
body=""
if command -v curl >/dev/null 2>&1; then
  body="$(curl -fsS --max-time 3 "$ready_url" 2>/dev/null || true)"
elif command -v wget >/dev/null 2>&1; then
  body="$(wget -q -T 3 -O - "$ready_url" 2>/dev/null || true)"
fi
if printf '%s' "$body" | grep -Eq '"ready"[[:space:]]*:[[:space:]]*true'; then
  check OK "Panel readiness (inside VM)" "$ready_url -> ready"
else
  check FAIL "Panel readiness (inside VM)" "$ready_url did not answer ready:true" "run ./artex start; if it persists: ./artex logs artex"
fi

if [ "$PROTOCOL" != "1" ]; then
  printf '\ndoctor (guest): %d ok, %d warning(s), %d failure(s)\n' "$OKS" "$WARNINGS" "$FAILS"
fi
if [ "$FAILS" -gt 0 ]; then
  exit 1
fi
exit 0
