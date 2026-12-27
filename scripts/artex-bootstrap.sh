#!/usr/bin/env bash
# Guest-side bootstrap for `./artex start` (Phase 3). Runs inside the isolated
# Linux VM on the checkout copied there; it is not meant to run on the host.
#
# Usage:
#   scripts/artex-bootstrap.sh [--protocol] [--dir DIR] [--rebuild] [--restart]
#
# It is idempotent and safe to re-run:
#   1. checks the container runtime (Docker, Compose v2, buildx, resources);
#   2. initialises .env once (32-byte secrets, mode 0600, atomic, locked) and
#      never regenerates an existing database password;
#   3. builds the four images only when a build input or the build identity
#      changed, an image is missing, or --rebuild is given;
#   4. runs `docker compose up -d` (or `restart` with --restart);
#   5. waits for postgres/runner health and the panel's /api/ready.
# It never removes containers, volumes or data. Secrets are written straight
# into files and never appear on stdout, stderr, argv or in logs.
#
# --protocol prints machine-readable lines for the host `./artex` launcher:
#   ARTEX_STAGE|OK|<stage>|<detail>
#   ARTEX_FAIL|<stage>|<message>|<recovery>
#   ARTEX_WARN|<message>
# Without --protocol the same information is printed for a human.
set -euo pipefail
umask 022

_self_path="${BASH_SOURCE[0]:-$0}"
SELF_DIR="$(cd "$(dirname "$_self_path")" && pwd)"
# shellcheck source=scripts/lib/artex-common.sh
. "$SELF_DIR/lib/artex-common.sh"
# shellcheck source=scripts/lib/artex-secrets.sh
. "$SELF_DIR/lib/artex-secrets.sh"

PROTOCOL=0
DIR="$SELF_DIR/.."
REBUILD=0
RESTART=0

usage(){
  sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --protocol) PROTOCOL=1; shift ;;
    --rebuild) REBUILD=1; shift ;;
    --restart) RESTART=1; shift ;;
    --dir)
      [ $# -ge 2 ] || { echo "artex-bootstrap.sh: --dir needs a path" >&2; exit 2; }
      DIR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "artex-bootstrap.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

[ -d "$DIR" ] || { echo "artex-bootstrap.sh: checkout directory not found: $DIR" >&2; exit 1; }
DIR="$(cd "$DIR" && pwd -P)"
STATE_DIR="${ARTEX_STATE_DIR:-$HOME/.artex}"
LOGS_DIR="$STATE_DIR/logs"
VERBOSE="${ARTEX_VERBOSE:-0}"
TMP_OUT=""

cleanup(){
  [ -n "${TMP_OUT:-}" ] && rm -f "$TMP_OUT"
  [ -n "${LOCK_DIR:-}" ] && artex_lock_release "$LOCK_DIR"
}
trap cleanup EXIT

emit_ok(){
  local stage="$1" detail="${2:-}"
  if [ "$PROTOCOL" = "1" ]; then
    printf 'ARTEX_STAGE|OK|%s|%s\n' "$(artex_sanitize_field "$stage")" "$(artex_sanitize_field "$detail")"
  else
    if [ -n "$detail" ]; then printf '[OK] %s (%s)\n' "$stage" "$detail"; else printf '[OK] %s\n' "$stage"; fi
  fi
}

emit_fail(){
  local stage="$1" msg="$2" recovery="$3"
  if [ "$PROTOCOL" = "1" ]; then
    printf 'ARTEX_FAIL|%s|%s|%s\n' "$(artex_sanitize_field "$stage")" "$(artex_sanitize_field "$msg")" "$(artex_sanitize_field "$recovery")"
  else
    printf '[FAIL] %s: %s\n' "$stage" "$msg" >&2
    printf '       recovery: %s\n' "$recovery" >&2
  fi
}

fail_exit(){
  emit_fail "$1" "$2" "$3"
  exit 1
}

# compose ARGS... — run Docker Compose with the shell environment's copies of
# project/secret variables removed, so .env inside the checkout is the single
# source of truth (the same rule rotate-runner-token.sh follows).
compose(){
  env -u COMPOSE_PROJECT_NAME -u POSTGRES_PASSWORD -u ARTEX_RUNNER_TOKEN \
    -u ARTEX_WORKER_IMAGE -u ARTEX_EGRESS_PROXY_IMAGE -u ARTEX_VERSION -u ARTEX_REVISION \
    -u ARTEX_IMAGE_TAG docker compose "$@"
}

emit_warn(){
  if [ "$PROTOCOL" = "1" ]; then
    printf 'ARTEX_WARN|%s\n' "$(artex_sanitize_field "$1")"
  else
    printf '[WARN] %s\n' "$1" >&2
  fi
}

# ── Lock: serialise concurrent bootstraps (host and guest) ──────────────────
if ! mkdir -p "$STATE_DIR" 2>/dev/null || ! chmod 700 "$STATE_DIR" 2>/dev/null; then
  fail_exit "Secrets" "cannot prepare the bootstrap state directory $STATE_DIR" \
    "check permissions of your home directory inside the VM, then rerun ./artex start"
fi
if ! mkdir -p "$LOGS_DIR" 2>/dev/null || ! chmod 700 "$LOGS_DIR" 2>/dev/null; then
  fail_exit "Secrets" "cannot prepare the bootstrap log directory $LOGS_DIR" \
    "check disk space and permissions in the VM, then rerun ./artex start"
fi
LOCK_DIR="$STATE_DIR/bootstrap.lock"
if ! artex_lock_acquire "$LOCK_DIR"; then
  fail_exit "Secrets" "another bootstrap is running in this VM and did not finish in time" \
    "wait for it to finish and rerun ./artex start; if no artex process is alive, remove $LOCK_DIR"
fi
# Scratch directories left by a killed bootstrap (never the live one: we hold
# the lock and create ours later). They are mode 0700 and contain only
# transient secret files that are useless without .env.
for stale in "$DIR"/.artex-secrets.*; do
  [ -e "$stale" ] || continue
  rm -rf "$stale" 2>/dev/null || true
done

# ── 1. Runtime requirements ──────────────────────────────────────────────────
require_runtime(){
  local os arch docker_bin compose_ver docker_ver cpus mem_bytes mem_mib free_kib disk_mib
  local min_mem="${ARTEX_MIN_GUEST_MEM_MIB:-1024}" min_disk="${ARTEX_MIN_GUEST_DISK_MIB:-4096}" min_cpus="${ARTEX_MIN_GUEST_CPUS:-1}"
  os="$(uname -s 2>/dev/null || true)"
  arch="$(uname -m 2>/dev/null || true)"
  if [ "$os" != "Linux" ]; then
    fail_exit "Runtime requirements" "the guest bootstrap must run inside the Linux VM (found ${os:-unknown})" \
      "run ./artex start from the host checkout instead"
  fi
  case "$arch" in
    x86_64|aarch64|arm64) ;;
    *) fail_exit "Runtime requirements" "unsupported VM architecture: ${arch:-unknown}" "use a 64-bit x86_64 or arm64 host" ;;
  esac
  docker_bin="$(command -v docker 2>/dev/null || true)"
  [ -n "$docker_bin" ] || fail_exit "Runtime requirements" "docker is not installed inside the VM" \
    "recreate the VM with ./scripts/artex-vm.sh destroy --force && ./artex start (the VM installs Docker from Ubuntu packages)"
  if ! docker info >/dev/null 2>&1; then
    fail_exit "Runtime requirements" "the Docker engine inside the VM is not reachable" \
      "wait a few seconds and rerun ./artex start; if it persists, ./artex doctor and limactl shell ${ARTEX_VM_NAME:-artex-vm} sudo systemctl status docker"
  fi
  if ! docker compose version >/dev/null 2>&1; then
    fail_exit "Runtime requirements" "Docker Compose v2 ('docker compose') is not available inside the VM" \
      "install docker-compose-v2 in the VM or recreate it with ./scripts/artex-vm.sh destroy --force && ./artex start"
  fi
  if ! docker buildx version >/dev/null 2>&1; then
    fail_exit "Runtime requirements" "docker buildx is not available inside the VM (needed to build the images)" \
      "install docker-buildx in the VM or recreate it with ./scripts/artex-vm.sh destroy --force && ./artex start"
  fi
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    fail_exit "Runtime requirements" "neither curl nor wget is available inside the VM for readiness checks" \
      "install curl in the VM, then rerun ./artex start"
  fi
  cpus="$(artex_cpu_count)"
  if artex_is_uint "$cpus" && [ "$cpus" -lt "$min_cpus" ]; then
    fail_exit "Runtime requirements" "the VM has $cpus CPU(s), at least $min_cpus required" \
      "raise ARTEX_VM_CPUS or recreate the VM with more resources"
  fi
  mem_bytes="$(artex_mem_bytes)"
  if artex_is_uint "$mem_bytes"; then
    mem_mib=$((mem_bytes / 1048576))
    if [ "$mem_mib" -lt "$min_mem" ]; then
      fail_exit "Runtime requirements" "the VM has ${mem_mib} MiB RAM, at least ${min_mem} MiB required" \
        "raise ARTEX_VM_MEMORY_GIB and rerun ./artex start"
    fi
  else
    mem_mib=0
  fi
  free_kib="$(artex_free_kib "$DIR" || true)"
  if artex_is_uint "$free_kib"; then
    disk_mib=$((free_kib / 1024))
    if [ "$disk_mib" -lt "$min_disk" ]; then
      fail_exit "Runtime requirements" "only ${disk_mib} MiB free in the VM, at least ${min_disk} MiB required" \
        "free space inside the VM (limactl shell ${ARTEX_VM_NAME:-artex-vm} df -h) or recreate it with a larger ARTEX_VM_DISK_GIB"
    fi
  else
    disk_mib=0
  fi
  # Isolation guard: a host mount inside the VM would expose host data to any
  # compromised runner through the Docker socket (SEC-01). Refuse to run.
  if command -v findmnt >/dev/null 2>&1; then
    local mounts
    mounts="$(findmnt -rn -t 9p,virtiofs,sshfs -o TARGET 2>/dev/null | tr '\n' ' ' | sed 's/ *$//' || true)"
    if [ -n "$mounts" ]; then
      fail_exit "VM isolation" "host directories are mounted inside the VM: $mounts" \
        "destroy and recreate the isolated VM with a config that has 'mounts: []' (see scripts/artex-vm.sh render); data inside the VM is kept only until you do"
    fi
  elif [ -r /proc/mounts ]; then
    if grep -Eq '[[:space:]](9p|virtiofs|sshfs|fuse\.sshfs)[[:space:]]' /proc/mounts; then
      fail_exit "VM isolation" "a host mount (9p/virtiofs/sshfs) is present inside the VM" \
        "recreate the isolated VM with 'mounts: []' (see scripts/artex-vm.sh render)"
    fi
  fi
  docker_ver="$(docker version --format '{{.Server.Version}}' 2>/dev/null || docker --version 2>/dev/null || true)"
  compose_ver="$(docker compose version --short 2>/dev/null || docker compose version 2>/dev/null | head -n 1 || true)"
  docker_ver="${docker_ver#v}"
  compose_ver="${compose_ver#v}"
  emit_ok "Runtime requirements" "Docker ${docker_ver:-ok} · Compose ${compose_ver:-v2} · buildx · ${cpus:-?} CPU · $(( (mem_mib + 1023) / 1024 )) GiB RAM · $(( disk_mib / 1024 )) GiB free"
}
require_runtime

# ── 2. Secrets and .env ──────────────────────────────────────────────────────
PROJECT_NAME="$(artex_env_get "$DIR" COMPOSE_PROJECT_NAME)"
PROJECT_NAME="${PROJECT_NAME:-$(basename "$DIR")}"
PROJECT_NAME="$(printf '%s' "$PROJECT_NAME" | sed "s/^[\"']//; s/[\"']$//")"
case "$PROJECT_NAME" in
  ''|*[!a-zA-Z0-9_.-]*|-*) fail_exit "Secrets" "unsupported COMPOSE_PROJECT_NAME '${PROJECT_NAME}' for the database volume check" \
    "use a Compose project name of letters, digits, '_', '-' or '.', then rerun ./artex start" ;;
esac

TMP_OUT="$(mktemp "$LOGS_DIR/.check.XXXXXX")"
if docker volume ls \
    --filter "label=com.docker.compose.project=$PROJECT_NAME" \
    --filter "label=com.docker.compose.volume=pgdata" \
    --format '{{.Name}}' > "$TMP_OUT" 2>/dev/null; then
  if [ -s "$TMP_OUT" ]; then DB_EXISTS=yes; else DB_EXISTS=no; fi
else
  rm -f "$TMP_OUT"; TMP_OUT=""
  fail_exit "Secrets" "could not check whether a PostgreSQL data volume already exists" \
    "verify the Docker engine inside the VM (./artex doctor), then rerun ./artex start"
fi
rm -f "$TMP_OUT"; TMP_OUT=""

if ! artex_ensure_env "$DIR" "$DB_EXISTS" 2>"$LOGS_DIR/secrets.err"; then
  msg="${ARTEX_ENV_ERROR:-$(tail -n 1 "$LOGS_DIR/secrets.err" 2>/dev/null || true)}"
  rm -f "$LOGS_DIR/secrets.err"
  [ -n "$msg" ] || msg="could not initialise .env"
  fail_exit "Secrets" "$msg" \
    "resolve the condition inside the VM (./artex doctor; limactl shell ${ARTEX_VM_NAME:-artex-vm} ls -l ~/artex/.env); restore .env from backup if needed; never delete the pgdata volume to work around a password mismatch"
fi
rm -f "$LOGS_DIR/secrets.err"

# Record the build identity from the host checkout (validated, non-secret) so
# the UI reports the right version. A value that is invalid is ignored.
if [ -n "${ARTEX_BUILD_VERSION:-}" ]; then
  case "$ARTEX_BUILD_VERSION" in
    *[!A-Za-z0-9._+-]*) emit_warn "ignoring invalid ARTEX_BUILD_VERSION" ;;
    *)
      if [ "$(artex_env_get "$DIR" ARTEX_VERSION)" != "$ARTEX_BUILD_VERSION" ]; then
        if ! artex_env_set "$DIR" ARTEX_VERSION "$ARTEX_BUILD_VERSION" 2>/dev/null; then
          fail_exit "Secrets" "could not record ARTEX_VERSION in .env" "check .env permissions inside the VM, then rerun ./artex start"
        fi
      fi ;;
  esac
fi
if [ -n "${ARTEX_BUILD_REVISION:-}" ]; then
  case "$ARTEX_BUILD_REVISION" in
    *[!0-9a-f]*|'') emit_warn "ignoring invalid ARTEX_BUILD_REVISION" ;;
    *)
      if [ "${#ARTEX_BUILD_REVISION}" -ne 40 ]; then
        emit_warn "ignoring invalid ARTEX_BUILD_REVISION"
      elif [ "$(artex_env_get "$DIR" ARTEX_REVISION)" != "$ARTEX_BUILD_REVISION" ]; then
        if ! artex_env_set "$DIR" ARTEX_REVISION "$ARTEX_BUILD_REVISION" 2>/dev/null; then
          fail_exit "Secrets" "could not record ARTEX_REVISION in .env" "check .env permissions inside the VM, then rerun ./artex start"
        fi
      fi ;;
  esac
fi
emit_ok "Secrets" "$ARTEX_ENV_DETAIL"

# ── 3. Images ────────────────────────────────────────────────────────────────
# A hash over every build input (the checkout minus runtime/secret paths and
# .env*) plus the build identity. Docker layer caching still applies; this hash
# only lets a repeated `./artex start` skip invoking the builder at all when
# nothing changed and all four images exist.
build_inputs_hash(){
  local dir="$1" tar_out
  # The pipeline is intentionally a single sha256 over a tar stream of the
  # selected regular files; tar errors fail the pipeline under pipefail.
  tar_out="$( {
    printf 'identity %s %s\n' "${ARTEX_BUILD_VERSION:-}" "${ARTEX_BUILD_REVISION:-}"
    ( cd "$dir" && \
      find . \( -path './.git' -o -path './data' -o -path './keys' -o -path './backups' \
        -o -path './config.json' -o -path './node_modules' -o -path './bin' -o -path './dist' \
        -o -path './.env' -o -path './.env.*' -o -path './.artex-secrets.*' \
        -o -name '.DS_Store' \) -prune -o -type f -print | LC_ALL=C sort | \
      tar -cf - -T - )
  } | artex_sha256_stream )" || return 1
  printf '%s' "$tar_out"
}

image_names(){
  local worker egress
  printf '%s\n' "artex:local" "artex-runner:local"
  worker="$(artex_env_get "$DIR" ARTEX_WORKER_IMAGE)"
  [ -n "$worker" ] || worker="artex-worker:local"
  egress="$(artex_env_get "$DIR" ARTEX_EGRESS_PROXY_IMAGE)"
  [ -n "$egress" ] || egress="artex-egress-proxy:local"
  printf '%s\n' "$worker" "$egress"
}

build_hash="$(build_inputs_hash "$DIR" || true)"
[ -n "$build_hash" ] || fail_exit "Container images" "could not fingerprint the build inputs in $DIR" \
  "verify the checkout inside the VM (limactl shell ${ARTEX_VM_NAME:-artex-vm} ls -la ~/artex), then rerun ./artex start"

NEED_BUILD=0
if [ "$REBUILD" = "1" ]; then
  NEED_BUILD=1
fi
if [ "$NEED_BUILD" = "0" ]; then
  while IFS= read -r img; do
    [ -n "$img" ] || continue
    case "$img" in
      *[[:space:]]*) fail_exit "Container images" "image name in .env contains whitespace" \
        "fix ARTEX_WORKER_IMAGE / ARTEX_EGRESS_PROXY_IMAGE in .env, then rerun ./artex start" ;;
    esac
    if ! docker image inspect "$img" >/dev/null 2>&1; then
      NEED_BUILD=1
      break
    fi
  done <<EOF
$(image_names)
EOF
fi
STORED_HASH="$(cat "$STATE_DIR/build.hash" 2>/dev/null || true)"
if [ "$NEED_BUILD" = "0" ] && [ "$STORED_HASH" != "$build_hash" ]; then
  NEED_BUILD=1
fi

if [ "$NEED_BUILD" = "1" ]; then
  BUILD_LOG="$LOGS_DIR/build.log"
  ( umask 077; : > "$BUILD_LOG" ) 2>/dev/null || BUILD_LOG="/dev/null"
  if [ -f "$BUILD_LOG" ] && [ "$BUILD_LOG" != "/dev/null" ]; then chmod 600 "$BUILD_LOG" 2>/dev/null || true; fi
  build_images(){
    ( cd "$DIR" && compose build artex artex-runner \
      && compose --profile build-only build artex-worker artex-egress-proxy )
  }
  build_rc=0
  if [ "$VERBOSE" = "1" ]; then
    build_images 2>&1 | tee "$BUILD_LOG" >&2 || build_rc=$?
  else
    build_images >"$BUILD_LOG" 2>&1 || build_rc=$?
  fi
  if [ "$build_rc" -ne 0 ]; then
    fail_exit "Container images" "docker compose build failed (exit $build_rc); log: ~/.artex/logs/build.log" \
      "inside the VM run: tail -n 80 ~/.artex/logs/build.log; or rerun ./artex start --verbose"
  fi
  # Record the hash only after a successful build.
  if ( umask 077; printf '%s\n' "$build_hash" > "$STATE_DIR/build.hash.tmp" ) 2>/dev/null \
      && chmod 600 "$STATE_DIR/build.hash.tmp" 2>/dev/null \
      && mv -f "$STATE_DIR/build.hash.tmp" "$STATE_DIR/build.hash" 2>/dev/null; then
    :
  else
    rm -f "$STATE_DIR/build.hash.tmp" 2>/dev/null || true
    emit_warn "could not record the image build fingerprint; the next start may rebuild"
  fi
  emit_ok "Container images" "built from this checkout (4 images)"
else
  emit_ok "Container images" "up to date (build skipped)"
fi

# ── 4. Services ──────────────────────────────────────────────────────────────
UP_LOG="$LOGS_DIR/up.log"
( umask 077; : > "$UP_LOG" ) 2>/dev/null || UP_LOG="/dev/null"

SERVICE_ACTION="up"
if [ "$RESTART" = "1" ]; then
  existing="$(cd "$DIR" && compose ps -q 2>/dev/null | head -n 1 || true)"
  if [ -n "$existing" ]; then SERVICE_ACTION="restart"; fi
fi

compose_action(){
  if [ "$SERVICE_ACTION" = "restart" ]; then
    ( cd "$DIR" && compose restart )
  else
    ( cd "$DIR" && compose up -d )
  fi
}

up_rc=0
if [ "$VERBOSE" = "1" ]; then
  compose_action 2>&1 | tee "$UP_LOG" >&2 || up_rc=$?
else
  compose_action >"$UP_LOG" 2>&1 || up_rc=$?
fi
if [ "$up_rc" -ne 0 ]; then
  fail_exit "Services" "docker compose ${SERVICE_ACTION} failed (exit $up_rc); log: ~/.artex/logs/up.log" \
    "inside the VM run: tail -n 80 ~/.artex/logs/up.log; check docker compose ps; then rerun ./artex start"
fi
if [ "$SERVICE_ACTION" = "restart" ]; then
  emit_ok "Services" "restarted (postgres, artex-runner, artex; data and volumes preserved)"
else
  emit_ok "Services" "started (postgres, artex-runner, artex; volumes preserved)"
fi

# ── 5. Readiness ─────────────────────────────────────────────────────────────
# Containers must be running (postgres and the runner healthy) and the panel's
# own readiness endpoint must answer {"ready":true}. Never report success on a
# timeout or a failing endpoint.
service_state(){
  local svc="$1" id state health
  id="$(cd "$DIR" && compose ps -q "$svc" 2>/dev/null | head -n 1 || true)"
  if [ -z "$id" ]; then printf 'missing'; return 0; fi
  if state="$(docker inspect --format '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$id" 2>/dev/null)"; then
    printf '%s' "$state"
  else
    printf 'unknown'
  fi
}

service_ready(){
  local svc="$1" require_health="$2" state health
  state="$(service_state "$svc")"
  health="${state#* }"
  state="${state%% *}"
  [ "$state" = "running" ] || return 1
  if [ "$require_health" = "1" ]; then
    [ "$health" = "healthy" ] || return 1
  fi
  return 0
}

panel_ready(){
  local body=""
  if command -v curl >/dev/null 2>&1; then
    body="$(curl -fsS --max-time 3 "http://127.0.0.1:8787/api/ready" 2>/dev/null || true)"
  else
    body="$(wget -q -T 3 -O - "http://127.0.0.1:8787/api/ready" 2>/dev/null || true)"
  fi
  printf '%s' "$body" | grep -Eq '"ready"[[:space:]]*:[[:space:]]*true'
}

READY_TIMEOUT="${ARTEX_READY_TIMEOUT:-150}"
case "$READY_TIMEOUT" in ''|*[!0-9]*) READY_TIMEOUT=150 ;; esac
READY_POLL="${ARTEX_READY_POLL:-2}"
case "$READY_POLL" in ''|*[!0-9.]*) READY_POLL=2 ;; esac
DEADLINE=$(( $(date +%s) + READY_TIMEOUT ))
LAST_STATE=""
while :; do
  pg_state="$(service_state postgres)"
  runner_state="$(service_state artex-runner)"
  panel_state="$(service_state artex)"
  http_ok=no
  if panel_ready; then http_ok=yes; fi
  LAST_STATE="postgres=${pg_state}, artex-runner=${runner_state}, artex=${panel_state}, http-ready=${http_ok}"
  if service_ready postgres 1 && service_ready artex-runner 1 && service_ready artex 0 && [ "$http_ok" = "yes" ]; then
    emit_ok "Application readiness" "http://127.0.0.1:8787/api/ready -> ready (inside VM)"
    exit 0
  fi
  if [ "$(date +%s)" -ge "$DEADLINE" ]; then
    break
  fi
  sleep "$READY_POLL"
done

fail_exit "Application readiness" "ARTEX did not become ready within ${READY_TIMEOUT}s (${LAST_STATE})" \
  "./artex logs artex; ./artex doctor; rerun ./artex start when the cause is fixed"
