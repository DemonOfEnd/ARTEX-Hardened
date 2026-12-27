#!/usr/bin/env bash
# Shared helpers for the Phase 3 launcher (./artex), the guest bootstrap
# (scripts/artex-bootstrap.sh) and the guest doctor
# (scripts/artex-doctor-guest.sh).
#
# Bash 3.2 compatible (macOS /bin/bash): no associative arrays, no ${var,,},
# no mapfile/readarray. Nothing here prints, logs or passes secrets through
# process arguments; callers keep secret material in files and pass paths.

# artex_stat_mode FILE — print the permission bits (e.g. 600). Works with GNU
# stat (Linux) and BSD stat (macOS).
artex_stat_mode(){
  if stat -c '%a' "$1" >/dev/null 2>&1; then
    stat -c '%a' "$1"
  else
    stat -f '%Lp' "$1"
  fi
}

# artex_is_uint VALUE — succeed when VALUE is a non-empty string of digits.
artex_is_uint(){
  case "${1:-}" in
    ''|*[!0-9]*) return 1 ;;
  esac
  return 0
}

# artex_sanitize_field TEXT — single-line, pipe-free protocol field.
artex_sanitize_field(){
  printf '%s' "${1:-}" | tr '\n|' '  ' | tr -d '\r'
}

# artex_sha256_stream — read stdin, print the lowercase hex SHA-256.
artex_sha256_stream(){
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 | awk '{print $NF}'
  else
    return 1
  fi
}

# artex_lock_acquire LOCKDIR [TIMEOUT_SECONDS]
#
# mkdir(2) is atomic, so exactly one process creates LOCKDIR. The owner writes
# its pid; a lock whose pid is no longer alive is stale and is removed. When a
# live process holds the lock, wait up to TIMEOUT seconds (default 600, override
# with ARTEX_LOCK_TIMEOUT), then fail. A waiting process prints one notice to
# stderr so callers can surface progress.
artex_lock_acquire(){
  local lockdir="$1" timeout="${2:-${ARTEX_LOCK_TIMEOUT:-600}}" waited=0 pid="" poll="${ARTEX_LOCK_POLL:-1}"
  case "$timeout" in ''|*[!0-9]*) timeout=600 ;; esac
  if ! mkdir -p "$(dirname "$lockdir")" 2>/dev/null; then
    printf 'cannot create lock directory for %s\n' "$lockdir" >&2
    return 1
  fi
  while :; do
    if mkdir "$lockdir" 2>/dev/null; then
      printf '%s\n' "$$" > "$lockdir/pid" 2>/dev/null || true
      return 0
    fi
    pid="$(cat "$lockdir/pid" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      if [ "$waited" -ge "$timeout" ]; then
        printf 'another artex process holds the lock (pid %s); waited %ss. If that process is gone, remove %s\n' \
          "$pid" "$timeout" "$lockdir" >&2
        return 1
      fi
      if [ "$waited" -eq 0 ]; then
        printf 'waiting for another artex process to finish (pid %s)...\n' "$pid" >&2
      fi
      sleep "$poll"
      waited=$((waited + 1))
      continue
    fi
    if [ -z "$pid" ]; then
      # Window between mkdir and the owner writing its pid: give it a moment.
      sleep "$poll"
      pid="$(cat "$lockdir/pid" 2>/dev/null || true)"
      if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        continue
      fi
    fi
    # Stale lock (owner is gone). Remove and retry.
    rm -rf "$lockdir" 2>/dev/null || true
  done
}

# artex_lock_release LOCKDIR — remove the lock only when this process owns it.
artex_lock_release(){
  local lockdir="${1:-}" pid=""
  [ -n "$lockdir" ] || return 0
  pid="$(cat "$lockdir/pid" 2>/dev/null || true)"
  if [ "$pid" = "$$" ]; then
    rm -rf "$lockdir" 2>/dev/null || true
  fi
}

# artex_cpu_count — logical CPUs, portable across Linux and macOS.
artex_cpu_count(){
  local n=""
  if command -v nproc >/dev/null 2>&1; then
    n="$(nproc 2>/dev/null || true)"
  fi
  if ! artex_is_uint "$n"; then
    n="$(sysctl -n hw.ncpu 2>/dev/null || true)"
  fi
  if ! artex_is_uint "$n"; then
    n="$(getconf _NPROCESSORS_ONLN 2>/dev/null || true)"
  fi
  if artex_is_uint "$n"; then printf '%s' "$n"; fi
}

# artex_mem_bytes — total RAM in bytes, portable across Linux and macOS.
artex_mem_bytes(){
  local kb="" bytes=""
  bytes="$(sysctl -n hw.memsize 2>/dev/null || true)"
  if artex_is_uint "$bytes"; then printf '%s' "$bytes"; return 0; fi
  if [ -r /proc/meminfo ]; then
    kb="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo 2>/dev/null || true)"
    if artex_is_uint "$kb"; then
      printf '%s' $((kb * 1024))
      return 0
    fi
  fi
}

# artex_free_kib DIR — free KiB on the filesystem holding DIR.
artex_free_kib(){
  df -Pk "$1" 2>/dev/null | awk 'NR==2 {print $4}'
}

# artex_sha256_file FILE — lowercase hex SHA-256 of a file.
artex_sha256_file(){
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    return 1
  fi
}

# artex_shq VALUE — single-quote VALUE for safe use inside a remote shell command.
artex_shq(){
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}
