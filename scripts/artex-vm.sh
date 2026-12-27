#!/usr/bin/env bash
# artex-vm.sh — implement variant A from docs/hardening/DOCKER_SOCKET_ISOLATION.md:
# run ARTEX in its own small Linux VM (Lima) so the Docker socket that
# artex-runner must hold belongs to a daemon that sees no host directories.
#
# The VM is created with mounts: [] (Lima's built-in default is also no mounts;
# we never use the _default/mounts template) and its own Docker Engine installed
# from Ubuntu packages. The checkout is copied in as a tar stream that excludes
# .git, .env, other .env.* files, backups/, data/, keys/, config.json,
# node_modules, dist and bin, so host secrets are not sent to the VM. ARTEX's .env is then generated
# inside the VM by ./install.sh.
#
# This reduces the blast radius of SEC-01; it is not a proof that the risk is
# eliminated. Verify on a throwaway VM first (see `verify` and docs/hardening/
# FIX_VERIFICATION.md). Nothing here touches Docker Desktop or the host's
# running ARTEX installation.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VM_NAME="${ARTEX_VM_NAME:-artex-vm}"
CFG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/artex-hardened"
CFG_FILE="$CFG_DIR/artex-vm.yaml"
GUEST_DIR="/home/artex/artex"

info(){ printf '[*] %s\n' "$*"; }
ok(){   printf '[+] %s\n' "$*"; }
warn(){ printf '[!] %s\n' "$*" >&2; }
die(){  printf '[x] %s\n' "$*" >&2; exit 1; }

usage(){ cat <<'EOF'
Usage: scripts/artex-vm.sh COMMAND [ARGS]

Variant A for SEC-01: a dedicated Lima VM for ARTEX with no host mounts and
its own Docker Engine. Requires Lima (macOS: brew install lima; vmType vz is
used on macOS 13.5+, otherwise qemu: brew install qemu).

Commands:
  render            print the generated Lima YAML (no VM is touched)
  create            create and start the VM (downloads an Ubuntu cloud image
                    and installs docker.io, docker-buildx, docker-compose-v2)
  copy              copy this checkout into the VM (secrets/data excluded)
  install           copy, then run ./install.sh inside the VM (interactive)
  shell [CMD...]    shell (or CMD) inside the VM in ~/artex
  verify            check that no host mounts exist in the VM, Docker is local
                    to the VM, and 8787/8789 are loopback-only on the host
  status            show the Lima instance
  destroy [--force] delete the VM and its disk (asks for confirmation)

Environment (optional, validated):
  ARTEX_VM_NAME            default artex-vm      ([a-z][a-z0-9-]*)
  ARTEX_VM_TYPE            vz | qemu             (default: vz on macOS 13.5+, else qemu)
  ARTEX_VM_CPUS            default 3             (1..4)
  ARTEX_VM_MEMORY_GIB      default 6             (2..12)
  ARTEX_VM_DISK_GIB        default 30            (10..200)
  ARTEX_VM_AMD64_SHA256    optional sha256 of the amd64 cloud image (64 hex)
  ARTEX_VM_ARM64_SHA256    optional sha256 of the arm64 cloud image (64 hex)

After `create`: run `./scripts/artex-vm.sh install`, then open
http://localhost:8787 (Lima forwards guest loopback to host loopback only).
Destroy the VM when done with `destroy`; it holds the VM's .env, keys and data.
EOF
}

validate_name(){
  case "$VM_NAME" in
    ''|*[!a-z0-9-]*|-*) die "ARTEX_VM_NAME must match [a-z][a-z0-9-]* (got '$VM_NAME')" ;;
  esac
}

validate_digest(){
  local label="$1" value="$2"
  [ -n "$value" ] || return 0
  case "$value" in
    *[!0-9a-f]*) die "$label must be 64 lowercase hex characters" ;;
  esac
  [ "${#value}" -eq 64 ] || die "$label must be 64 lowercase hex characters"
}

validate_resources(){
  CPUS="${ARTEX_VM_CPUS:-3}"
  MEM_GIB="${ARTEX_VM_MEMORY_GIB:-6}"
  DISK_GIB="${ARTEX_VM_DISK_GIB:-30}"
  case "$CPUS" in (''|*[!0-9]*) die "ARTEX_VM_CPUS must be an integer 1..4" ;; esac
  { [ "$CPUS" -ge 1 ] && [ "$CPUS" -le 4 ]; } || die "ARTEX_VM_CPUS must be 1..4 (default 3: leave a core for macOS)"
  case "$MEM_GIB" in (''|*[!0-9]*) die "ARTEX_VM_MEMORY_GIB must be an integer 2..12" ;; esac
  { [ "$MEM_GIB" -ge 2 ] && [ "$MEM_GIB" -le 12 ]; } || die "ARTEX_VM_MEMORY_GIB must be 2..12 (default 6 on a 16 GB host)"
  case "$DISK_GIB" in (''|*[!0-9]*) die "ARTEX_VM_DISK_GIB must be an integer 10..200" ;; esac
  { [ "$DISK_GIB" -ge 10 ] && [ "$DISK_GIB" -le 200 ]; } || die "ARTEX_VM_DISK_GIB must be 10..200 (default 30)"
}

# detect_vm_type prints vz or qemu. Lima's own default is vz on macOS 13.5+
# and qemu elsewhere; networkOpts.hostLoopback is supported only with vz.
detect_vm_type(){
  if [ -n "${ARTEX_VM_TYPE:-}" ]; then
    case "$ARTEX_VM_TYPE" in
      vz|qemu) printf '%s' "$ARTEX_VM_TYPE"; return 0 ;;
      *) die "ARTEX_VM_TYPE must be vz or qemu (got '$ARTEX_VM_TYPE')" ;;
    esac
  fi
  if [ "$(uname -s)" = "Darwin" ]; then
    local ver
    ver="$(sw_vers -productVersion 2>/dev/null || printf '0')"
    if printf '%s\n' "$ver" | awk -F. '($1+0)>13 || (($1+0)==13 && ($2+0)>=5) {ok=1} END{exit ok?0:1}'; then
      printf 'vz'
    else
      printf 'qemu'
    fi
  else
    printf 'qemu'
  fi
}

validate_vm_type(){
  local vm_type="$1"
  if [ "$vm_type" = "vz" ] && [ "$(uname -s)" != "Darwin" ]; then
    die "vmType vz is supported only on macOS; set ARTEX_VM_TYPE=qemu"
  fi
}

require_limactl(){
  command -v limactl >/dev/null 2>&1 || die "limactl not found; install Lima first (macOS: brew install lima). See docs/hardening/DOCKER_SOCKET_ISOLATION.md"
}

instance_exists(){
  local out
  out="$(limactl list --json 2>/dev/null || true)"
  printf '%s\n' "$out" | grep -Eq "\"name\"[[:space:]]*:[[:space:]]*\"${VM_NAME}\""
}

# render_config prints the Lima YAML. The template is a quoted heredoc so the
# provisioning script keeps its $ variables; placeholders are replaced with
# values that validate_resources/validate_digest/detect_vm_type already checked.
render_config(){
  validate_name
  validate_resources
  validate_digest ARTEX_VM_AMD64_SHA256 "${ARTEX_VM_AMD64_SHA256:-}"
  validate_digest ARTEX_VM_ARM64_SHA256 "${ARTEX_VM_ARM64_SHA256:-}"
  local vm_type netopts="" amd64_digest="" arm64_digest="" cfg
  vm_type="$(detect_vm_type)"
  validate_vm_type "$vm_type"
  if [ "$vm_type" = "vz" ]; then
    netopts="networkOpts:
  hostLoopback: false"
  fi
  if [ -n "${ARTEX_VM_AMD64_SHA256:-}" ]; then
    amd64_digest="    digest: \"sha256:${ARTEX_VM_AMD64_SHA256}\""
  fi
  if [ -n "${ARTEX_VM_ARM64_SHA256:-}" ]; then
    arm64_digest="    digest: \"sha256:${ARTEX_VM_ARM64_SHA256}\""
  fi
  cfg="$(cat <<'YAML'
# Generated by scripts/artex-vm.sh (variant A for SEC-01). Do not add host
# mounts below: the Docker socket inside this VM would expose every mounted
# host directory to any compromised runner.
vmType: "__VM_TYPE__"
os: "Linux"
images:
  - location: "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img"
    arch: "x86_64"
__AMD64_DIGEST__
  - location: "https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-arm64.img"
    arch: "aarch64"
__ARM64_DIGEST__
cpus: __CPUS__
memory: "__MEM__GiB"
disk: "__DISK__GiB"
# No host directory is shared with the guest.
mounts: []
# Docker Engine is installed by the provisioning script; Lima's containerd is
# not needed and would only add another daemon.
containerd:
  system: false
  user: false
ssh:
  loadDotSSHPubKeys: false
  forwardAgent: false
  forwardX11: false
  forwardX11Trusted: false
video:
  display: "none"
portForwards: []
propagateProxyEnv: false
hostResolver:
  enabled: false
__NETOPTS__
user:
  name: "artex"
  home: "/home/artex"
  shell: "/bin/bash"
provision:
  - mode: system
    script: |
      #!/bin/bash
      set -eux -o pipefail
      export DEBIAN_FRONTEND=noninteractive
      # Ubuntu's own packages, not get.docker.com | sh.
      apt-get update -y
      apt-get install -y docker.io docker-buildx docker-compose-v2 git ca-certificates
      systemctl enable --now docker
      i=0
      while ! docker info >/dev/null 2>&1; do
        i=$((i + 1))
        if [ "$i" -ge 60 ]; then
          echo "docker daemon did not become ready" >&2
          exit 1
        fi
        sleep 1
      done
      usermod -aG docker artex
YAML
)"
  cfg="${cfg//__VM_TYPE__/$vm_type}"
  cfg="${cfg//__AMD64_DIGEST__/$amd64_digest}"
  cfg="${cfg//__ARM64_DIGEST__/$arm64_digest}"
  cfg="${cfg//__CPUS__/$CPUS}"
  cfg="${cfg//__MEM__/$MEM_GIB}"
  cfg="${cfg//__DISK__/$DISK_GIB}"
  cfg="${cfg//__NETOPTS__/$netopts}"
  printf '%s\n' "$cfg"
}

cmd_render(){
  render_config
}

cmd_create(){
  validate_name
  require_limactl
  render_config >/dev/null
  local vm_type
  vm_type="$(detect_vm_type)"
  if [ "$vm_type" = "qemu" ]; then
    if ! command -v qemu-system-x86_64 >/dev/null 2>&1 && ! command -v qemu-system-aarch64 >/dev/null 2>&1; then
      die "qemu is not installed (required for vmType qemu): brew install qemu"
    fi
  fi
  if instance_exists; then
    die "Lima instance '$VM_NAME' already exists; use 'status' or 'destroy', or set ARTEX_VM_NAME"
  fi
  info "rendering $CFG_FILE"
  if [ -L "$CFG_DIR" ]; then
    die "$CFG_DIR is a symlink; refusing to write the VM config through it"
  fi
  ( umask 077; mkdir -p "$CFG_DIR" )
  chmod 700 "$CFG_DIR"
  local tmp
  tmp="$(mktemp "$CFG_DIR/.artex-vm.yaml.XXXXXX")"
  if ! render_config > "$tmp"; then
    rm -f "$tmp"
    die "could not render $CFG_FILE"
  fi
  chmod 600 "$tmp"
  mv -f "$tmp" "$CFG_FILE"
  info "creating '$VM_NAME' (vmType=$vm_type, cpus=$CPUS, memory=${MEM_GIB}GiB, disk=${DISK_GIB}GiB)"
  info "first start downloads the Ubuntu cloud image and installs Docker inside the VM"
  limactl start --name "$VM_NAME" --tty=false "$CFG_FILE"
  # Lima establishes its SSH ControlMaster before cloud-init provisioning runs,
  # so that first session does not have the docker group that provisioning just
  # added. Drop the master connection once so the next login re-reads
  # /etc/group; without this `install` would hit "permission denied" on the
  # Docker socket until the VM is rebooted.
  info "refreshing the SSH session for docker group membership"
  limactl shell --tty=false "$VM_NAME" bash -c 'sudo pkill -u artex sshd || true' >/dev/null 2>&1 || true
  local tries=0
  while ! limactl shell --tty=false "$VM_NAME" bash -c 'docker info >/dev/null 2>&1' >/dev/null 2>&1; do
    tries=$((tries + 1))
    if [ "$tries" -ge 30 ]; then
      warn "docker is not reachable as user artex yet; check: limactl shell $VM_NAME id"
      break
    fi
    sleep 1
  done
  ok "VM '$VM_NAME' is running"
  info "next: ./scripts/artex-vm.sh install"
}

cmd_copy(){
  validate_name
  require_limactl
  [ -f "$ROOT/.env.example" ] || die "run this script from an ARTEX-Hardened checkout ($ROOT/.env.example not found)"
  info "copying $ROOT into '$VM_NAME':$GUEST_DIR (secrets and host data excluded)"
  # Select only top-level entries instead of using tar --exclude: macOS bsdtar
  # and GNU tar disagree on anchoring, and an unanchored "./data" also drops
  # knowledge/data/*.json, which knowledge/knowledge.go embeds at build time.
  # Nested directories named data/ (e.g. knowledge/data, server/data) are
  # legitimate sources and must be copied; only the top-level runtime dirs
  # (data, keys, backups, .git, node_modules, dist) and secret files are skipped.
  local entries=() f name
  shopt -s nullglob dotglob
  for f in "$ROOT"/*; do
    name="${f##*/}"
    case "$name" in
      .git|.env|.env.bak|backups|data|keys|config.json|node_modules|dist|bin) continue ;;
      .env.*)
        # Never send other host .env* files (possible real secrets); the
        # non-secret template is the one exception the VM needs.
        [ "$name" = ".env.example" ] || continue ;;
    esac
    entries+=("./$name")
  done
  shopt -u nullglob dotglob
  [ "${#entries[@]}" -gt 0 ] || die "nothing to copy from $ROOT"
  # Keep file mtimes: the guest bootstrap fingerprints the checkout with a tar
  # stream over build inputs (which includes mtimes), so a byte-identical copy
  # must not change the fingerprint. COPYFILE_DISABLE stops macOS bsdtar from
  # embedding extended attributes (SCHILY.fflags pax headers) that GNU tar
  # would otherwise warn about.
  ( cd "$ROOT" && COPYFILE_DISABLE=1 tar -cf - -- "${entries[@]}" ) | limactl shell --tty=false "$VM_NAME" bash -c 'set -eu; umask 077; mkdir -p "$HOME/artex"; tar -xf - -C "$HOME/artex"; chmod 700 "$HOME/artex"'
  ok "checkout copied (no host .env, backups, keys, data or config.json were sent)"
}

cmd_install(){
  cmd_copy
  info "running ./install.sh inside '$VM_NAME' (interactive; .env stays inside the VM)"
  limactl shell "$VM_NAME" bash -c 'cd "$HOME/artex" && exec ./install.sh'
}

cmd_shell(){
  validate_name
  require_limactl
  limactl shell --workdir "$GUEST_DIR" "$VM_NAME" "$@"
}

cmd_verify(){
  validate_name
  require_limactl
  instance_exists || die "Lima instance '$VM_NAME' not found"
  local report fails=0
  report="$(limactl shell --tty=false "$VM_NAME" bash -s <<'GUEST'
set -u
mounts="$(findmnt -rn -t 9p,virtiofs,sshfs -o TARGET 2>/dev/null | tr '\n' ' ' | sed 's/ *$//')"
if [ -e /Users ]; then has_users=yes; else has_users=no; fi
if command -v docker >/dev/null 2>&1; then
  dname="$(docker info --format '{{.Name}}' 2>/dev/null || echo missing)"
  dos="$(docker info --format '{{.OperatingSystem}}' 2>/dev/null || echo missing)"
  dctx="$(docker context show 2>/dev/null || echo missing)"
  projects="$(docker ps -a --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | sort -u | tr '\n' ' ' | sed 's/ *$//')"
else
  dname=missing; dos=missing; dctx=missing; projects=missing
fi
printf 'MOUNTS=%s\n' "$mounts"
printf 'USERS_DIR=%s\n' "$has_users"
printf 'DOCKER_NAME=%s\n' "$dname"
printf 'DOCKER_OS=%s\n' "$dos"
printf 'DOCKER_CONTEXT=%s\n' "$dctx"
printf 'PROJECTS=%s\n' "$projects"
GUEST
  )" || die "could not run checks inside '$VM_NAME'"
  get(){
    printf '%s\n' "$report" | sed -n "s/^$1=//p" | head -n 1
  }
  pass(){ ok "PASS: $*"; }
  fail(){ warn "FAIL: $*"; fails=$((fails + 1)); }

  local mounts users dname dos dctx projects
  mounts="$(get MOUNTS)"
  users="$(get USERS_DIR)"
  dname="$(get DOCKER_NAME)"
  dos="$(get DOCKER_OS)"
  dctx="$(get DOCKER_CONTEXT)"
  projects="$(get PROJECTS)"

  if [ -z "$mounts" ]; then
    pass "в VM нет 9p/virtiofs/sshfs host-монтирований"
  else
    fail "в VM есть host-монтирования: $mounts"
  fi
  if [ "$users" = "no" ]; then
    pass "/Users (домашние каталоги macOS) внутри VM отсутствует"
  else
    fail "/Users виден внутри VM"
  fi
  if [ "$dctx" = "default" ]; then
    pass "Docker context внутри VM: default"
  else
    fail "Docker context внутри VM не default: ${dctx:-missing}"
  fi
  case "$dname" in
    ''|missing) fail "Docker daemon внутри VM не отвечает" ;;
    docker-desktop) fail "Docker внутри VM смотрит на Docker Desktop ($dname)" ;;
    *) pass "Docker daemon локальный для VM (hostname=$dname, os=$dos)" ;;
  esac
  if [ "$projects" = "missing" ]; then
    fail "не удалось получить список контейнеров VM"
  elif [ -z "$projects" ]; then
    pass "в VM нет контейнеров (стек ещё не запущен)"
  else
    local p bad=0
    for p in $projects; do
      case "$p" in artex*) ;; *) bad=1 ;; esac
    done
    if [ "$bad" -eq 0 ]; then
      pass "в VM только контейнеры ARTEX (projects: $projects)"
    else
      fail "в VM есть контейнеры других проектов/без compose-проекта: $projects"
    fi
  fi
  if command -v lsof >/dev/null 2>&1; then
    local listeners a bad
    listeners="$(lsof -nP -iTCP:8787 -sTCP:LISTEN 2>/dev/null | awk 'NR>1 {print $9}' | sort -u | tr '\n' ' ' | sed 's/ *$//' || true)"
    if [ -z "$listeners" ]; then
      info "INFO: 8787 на хосте не слушается (стек ещё не запущен или остановлен)"
    else
      bad=0
      for a in $listeners; do
        case "$a" in
          127.0.0.1:8787|'[::1]:8787') ;;
          *) bad=1 ;;
        esac
      done
      if [ "$bad" -eq 0 ]; then
        pass "8787 на хосте слушается только на loopback ($listeners)"
      else
        fail "8787 на хосте слушается не только на loopback: $listeners"
      fi
    fi
    listeners="$(lsof -nP -iTCP:8789 -sTCP:LISTEN 2>/dev/null | awk 'NR>1 {print $9}' | sort -u | tr '\n' ' ' | sed 's/ *$//' || true)"
    if [ -z "$listeners" ]; then
      pass "8789 (runner) на хосте не слушается"
    else
      fail "8789 на хосте слушается: $listeners"
    fi
  else
    warn "INFO: lsof не найден; проверьте вручную: 8787 только на 127.0.0.1, 8789 — нигде"
  fi

  printf '\n'
  if [ "$fails" -eq 0 ]; then
    ok "проверки VM пройдены (нет host-mounts, Docker внутри VM, порты loopback)"
    warn "это не доказывает устранение SEC-01: доступ к LAN-сервисам хоста из VM, уязвимости гипервизора и цепочка поставки остаются; нужно независимое ревью"
  else
    die "$fails проверок изоляции не пройдено"
  fi
}

cmd_status(){
  validate_name
  require_limactl
  instance_exists || die "Lima instance '$VM_NAME' not found"
  limactl list "$VM_NAME"
}

cmd_destroy(){
  validate_name
  require_limactl
  instance_exists || die "Lima instance '$VM_NAME' not found"
  local force=0
  if [ "${1:-}" = "--force" ]; then
    force=1
  fi
  if [ "$force" -eq 0 ]; then
    local ans=""
    printf 'Удалить Lima VM "%s"? Внутри неё .env, keys, data и образы ARTEX — они будут потеряны. [y/N]: ' "$VM_NAME"
    read -r ans || ans=""
    case "$ans" in
      y|Y|yes|YES) ;;
      *) die "отменено" ;;
    esac
  fi
  limactl stop "$VM_NAME" >/dev/null 2>&1 || true
  limactl delete --force "$VM_NAME"
  rm -f "$CFG_FILE"
  ok "VM '$VM_NAME' удалена"
}

cmd="${1:-help}"
if [ "$#" -gt 0 ]; then
  shift
fi
case "$cmd" in
  render)  cmd_render ;;
  create)  cmd_create ;;
  copy)    cmd_copy ;;
  install) cmd_install ;;
  shell)   cmd_shell "$@" ;;
  verify)  cmd_verify ;;
  status)  cmd_status ;;
  destroy) cmd_destroy "$@" ;;
  help|-h|--help) usage ;;
  *) usage >&2; die "unknown command: $cmd" ;;
esac
