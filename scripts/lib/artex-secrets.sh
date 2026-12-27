#!/usr/bin/env bash
# Secret and .env initialisation for the Phase 3 zero-configuration bootstrap.
#
# Sourced by scripts/artex-bootstrap.sh (inside the isolated VM) and by
# scripts/test-phase3-secrets.sh (unit tests). Bash 3.2 compatible.
#
# Guarantees:
#   - POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN are generated only when the
#     value is missing/empty/a known placeholder (password) or unusable
#     (token with an unexpanded $( or ${). Each generated value is 32 random
#     bytes rendered as 64 lowercase hex characters.
#   - Generated secrets are written straight into 0600 files and are never put
#     on a command line, in an environment variable, or on stdout/stderr.
#   - An existing database volume (DB_EXISTS=yes) with a missing or placeholder
#     POSTGRES_PASSWORD is a hard error: the password is never regenerated
#     behind the database's back.
#   - .env is replaced through a 0600 temporary file in the same directory and
#     an atomic rename; other lines are preserved. If mode 0600 cannot be set /
#     verified the function fails without touching the existing .env.
#   - A symlinked .env (or .env.example) and duplicate secret keys are refused.

# shellcheck disable=SC2034  # ARTEX_ENV_ERROR / ARTEX_ENV_DETAIL are globals read by callers
ARTEX_ENV_ERROR=""
ARTEX_ENV_DETAIL=""

_artex_lib_path="${BASH_SOURCE[0]:-$0}"
_artex_secrets_dir="$(cd "$(dirname "$_artex_lib_path")" && pwd)"
# shellcheck source=scripts/lib/artex-common.sh
. "$_artex_secrets_dir/artex-common.sh"

_artex_env_fail(){
  ARTEX_ENV_ERROR="$1"
  printf 'artex: %s\n' "$1" >&2
  return 1
}

# artex_secret_file_valid FILE — exactly 64 lowercase hex characters.
artex_secret_file_valid(){
  local file="$1" value=""
  [ -f "$file" ] && [ ! -L "$file" ] || return 1
  value="$(tr -d '\n' < "$file")"
  [ "${#value}" -eq 64 ] || return 1
  case "$value" in
    *[!0-9a-f]*) return 1 ;;
  esac
  return 0
}

# artex_secret_hex32_to_file OUTFILE — create OUTFILE at mode 0600 holding 32
# random bytes as 64 lowercase hex characters. The bytes never enter a shell
# variable or argv: the generator writes directly into the file.
artex_secret_hex32_to_file(){
  local out="$1"
  ( umask 077; rm -f "$out"; : > "$out" ) || return 1
  if command -v openssl >/dev/null 2>&1; then
    ( umask 077; openssl rand -hex 32 > "$out" 2>/dev/null ) || return 1
  elif command -v python3 >/dev/null 2>&1; then
    ( umask 077; python3 -c 'import secrets; print(secrets.token_hex(32))' > "$out" 2>/dev/null ) || return 1
  else
    ( umask 077; head -c 32 /dev/urandom | od -An -v -tx1 | tr -d ' \n'; printf '\n' ) > "$out" 2>/dev/null || return 1
  fi
  if ! chmod 600 "$out" 2>/dev/null; then
    rm -f "$out"
    return 1
  fi
  artex_secret_file_valid "$out" || { rm -f "$out"; return 1; }
}

# artex_env_password_is_placeholder LINE — true when a POSTGRES_PASSWORD= line
# is empty, whitespace-only or one of the known example values.
artex_env_password_is_placeholder(){
  local line="$1" value=""
  case "$line" in
    POSTGRES_PASSWORD=*) value="${line#POSTGRES_PASSWORD=}" ;;
    *) return 1 ;;
  esac
  value="$(printf '%s' "$value" | tr -d ' \t\r')"
  case "$value" in
    ''|change-me-please|'"change-me-please"'|'""'|"''") return 0 ;;
  esac
  return 1
}

# artex_env_token_is_hazardous LINE — true when Compose would hand the panel a
# token holding an unexpanded $( or a single-quoted ${ (see install.sh).
artex_env_token_is_hazardous(){
  printf '%s\n' "$1" | grep -Eq "^ARTEX_RUNNER_TOKEN=([^#]*[$][(]|'[^']*[$][{])"
}

# artex_env_token_is_usable LINE — true when ARTEX_RUNNER_TOKEN has a non-empty
# value and no Compose expansion hazard.
artex_env_token_is_usable(){
  printf '%s\n' "$1" | grep -q '^ARTEX_RUNNER_TOKEN=[^[:space:]]' || return 1
  if artex_env_token_is_hazardous "$1"; then return 1; fi
  return 0
}

# _artex_env_require_regular FILE LABEL — refuse symlinks and non-regular files.
_artex_env_require_regular(){
  local file="$1" label="$2"
  if [ -L "$file" ]; then
    _artex_env_fail "$label is a symlink; refusing to read, write or trust it. Replace it with a regular file (mode 0600) or remove the link."
    return 1
  fi
  if [ -e "$file" ] && [ ! -f "$file" ]; then
    _artex_env_fail "$label is not a regular file; refusing to continue."
    return 1
  fi
  return 0
}

# _artex_env_make_private FILE — set mode 600 and verify it; fail otherwise.
_artex_env_make_private(){
  local file="$1" mode=""
  if ! chmod 600 "$file" 2>/dev/null; then
    _artex_env_fail "cannot set mode 0600 on $file; refusing to continue with a .env whose permissions are not private."
    return 1
  fi
  mode="$(artex_stat_mode "$file" 2>/dev/null || true)"
  if [ "$mode" != "600" ]; then
    _artex_env_fail "mode 0600 could not be verified on $file (got '${mode:-unknown}'); refusing to continue."
    return 1
  fi
  return 0
}

# _artex_env_render TEMPLATE OUT SET_PW SET_TOKEN PW_FILE TOKEN_FILE
# Render a fresh .env from the template, replacing or appending the two secret
# lines. _artex_env_rewrite does the same for an existing .env, normalising CRLF
# and leaving every other line byte-for-byte. Secrets are read by awk from
# files, never passed through argv.
_artex_env_render(){
  awk -v pwfile="$5" -v tokfile="$6" -v setpw="$3" -v settok="$4" '
    BEGIN {
      if (setpw)   { getline pw   < pwfile }
      if (settok)  { getline tok  < tokfile }
    }
    /^POSTGRES_PASSWORD=/ {
      if (setpw) print "POSTGRES_PASSWORD=" pw; else print
      seenpw = 1; next
    }
    /^ARTEX_RUNNER_TOKEN=/ {
      if (settok) print "ARTEX_RUNNER_TOKEN=" tok; else print
      seentok = 1; next
    }
    { print }
    END {
      if (setpw && !seenpw)   print "POSTGRES_PASSWORD=" pw
      if (settok && !seentok) print "ARTEX_RUNNER_TOKEN=" tok
    }
  ' "$1" > "$2"
}

_artex_env_rewrite(){
  awk -v pwfile="$5" -v tokfile="$6" -v setpw="$3" -v settok="$4" '
    BEGIN {
      if (setpw)   { getline pw   < pwfile }
      if (settok)  { getline tok  < tokfile }
    }
    {
      sub(/\r$/, "")
      if ($0 ~ /^POSTGRES_PASSWORD=/) {
        if (setpw) print "POSTGRES_PASSWORD=" pw; else print
        seenpw = 1; next
      }
      if ($0 ~ /^ARTEX_RUNNER_TOKEN=/) {
        if (settok) print "ARTEX_RUNNER_TOKEN=" tok; else print
        seentok = 1; next
      }
      print
    }
    END {
      if (setpw && !seenpw)   print "POSTGRES_PASSWORD=" pw
      if (settok && !seentok) print "ARTEX_RUNNER_TOKEN=" tok
    }
  ' "$1" > "$2"
}

# _artex_ensure_env_impl REPO_DIR DB_EXISTS WORKDIR — body of artex_ensure_env.
_artex_ensure_env_impl(){
  local repo="$1" db_exists="$2" work="$3"
  local env_file="$repo/.env" template="$repo/.env.example"
  local tmp="$work/.env.new" pw_secret="$work/pw" tok_secret="$work/tok"
  local set_pw=0 set_tok=0 need_write=0 crlf=0
  local pw_line="" tok_line="" count=""

  ARTEX_ENV_ERROR=""
  ARTEX_ENV_DETAIL=""

  case "$db_exists" in
    yes|no) ;;
    *) _artex_env_fail "cannot determine whether a PostgreSQL volume already exists (got '${db_exists:-empty}'); refusing to touch .env."; return 1 ;;
  esac
  [ -d "$repo" ] || { _artex_env_fail "checkout directory not found: $repo"; return 1; }

  _artex_env_require_regular "$env_file" ".env" || return 1
  _artex_env_require_regular "$template" ".env.example" || return 1

  if [ ! -e "$env_file" ]; then
    # First initialisation. Never invent a password for an existing database.
    if [ "$db_exists" = "yes" ]; then
      _artex_env_fail "a PostgreSQL data volume already exists but .env is missing. Refusing to generate a new password for an existing database. Restore .env from backup (it holds the original POSTGRES_PASSWORD), or rotate the database password deliberately first."
      return 1
    fi
    [ -f "$template" ] || { _artex_env_fail ".env.example not found in $repo; cannot create .env"; return 1; }
    if ! artex_secret_hex32_to_file "$pw_secret"; then
      _artex_env_fail "could not generate a 32-byte PostgreSQL password (need openssl, python3 or /dev/urandom with od)"
      return 1
    fi
    if ! artex_secret_hex32_to_file "$tok_secret"; then
      _artex_env_fail "could not generate a 32-byte runner token (need openssl, python3 or /dev/urandom with od)"
      return 1
    fi
    ( umask 077; : > "$tmp" ) || { _artex_env_fail "cannot create a temporary .env in $repo"; return 1; }
    _artex_env_make_private "$tmp" || return 1
    if ! _artex_env_render "$template" "$tmp" 1 1 "$pw_secret" "$tok_secret"; then
      _artex_env_fail "could not render .env from .env.example"
      return 1
    fi
    _artex_env_make_private "$tmp" || return 1
    if ! mv -f "$tmp" "$env_file" 2>/dev/null; then
      _artex_env_fail "could not atomically replace $env_file"
      return 1
    fi
    _artex_env_make_private "$env_file" || return 1
    # Verify the generated secret lines in the final file without printing them.
    if ! grep -Eq '^POSTGRES_PASSWORD=[0-9a-f]{64}$' "$env_file"; then
      _artex_env_fail "generated .env does not contain a 64-hex POSTGRES_PASSWORD"
      return 1
    fi
    if ! grep -Eq '^ARTEX_RUNNER_TOKEN=[0-9a-f]{64}$' "$env_file"; then
      _artex_env_fail "generated .env does not contain a 64-hex ARTEX_RUNNER_TOKEN"
      return 1
    fi
    ARTEX_ENV_DETAIL="generated in .env (mode 0600; secrets never printed)"
    return 0
  fi

  # Existing .env: it must already be a private regular file (or be fixable).
  _artex_env_make_private "$env_file" || return 1

  if grep -q $'\r' "$env_file" 2>/dev/null; then crlf=1; fi

  count="$(grep -c '^POSTGRES_PASSWORD=' "$env_file" || true)"
  case "$count" in
    0) pw_line="" ;;
    1) pw_line="$(grep '^POSTGRES_PASSWORD=' "$env_file" | head -n 1)" ;;
    *) _artex_env_fail ".env has more than one POSTGRES_PASSWORD= line; resolve the duplicate manually before starting."; return 1 ;;
  esac
  count="$(grep -c '^ARTEX_RUNNER_TOKEN=' "$env_file" || true)"
  case "$count" in
    0) tok_line="" ;;
    1) tok_line="$(grep '^ARTEX_RUNNER_TOKEN=' "$env_file" | head -n 1)" ;;
    *) _artex_env_fail ".env has more than one ARTEX_RUNNER_TOKEN= line; resolve the duplicate manually before starting."; return 1 ;;
  esac

  # PostgreSQL password: keep any real existing value, generate only when the
  # database has not been created yet. An existing database with a missing or
  # placeholder password is an error, never a silent regeneration.
  if [ -z "$pw_line" ] || artex_env_password_is_placeholder "$pw_line"; then
    if [ "$db_exists" = "yes" ]; then
      _artex_env_fail "a PostgreSQL data volume already exists but POSTGRES_PASSWORD in .env is empty or still the example value. Refusing to regenerate the password for an existing database. Restore .env from backup, or reset the password in PostgreSQL and update .env to match."
      return 1
    fi
    if ! artex_secret_hex32_to_file "$pw_secret"; then
      _artex_env_fail "could not generate a 32-byte PostgreSQL password (need openssl, python3 or /dev/urandom with od)"
      return 1
    fi
    set_pw=1; need_write=1
  fi

  # Runner token: never part of the database; an empty/hazardous value is safe
  # to regenerate because panel and runner are recreated together by compose.
  if ! artex_env_token_is_usable "$tok_line"; then
    if ! artex_secret_hex32_to_file "$tok_secret"; then
      _artex_env_fail "could not generate a 32-byte runner token (need openssl, python3 or /dev/urandom with od)"
      return 1
    fi
    set_tok=1; need_write=1
  fi

  if [ "$crlf" = "1" ]; then need_write=1; fi

  if [ "$need_write" = "1" ]; then
    rm -f "$tmp"
    ( umask 077; : > "$tmp" ) || { _artex_env_fail "cannot create a temporary .env in $repo"; return 1; }
    _artex_env_make_private "$tmp" || return 1
    if ! _artex_env_rewrite "$env_file" "$tmp" "$set_pw" "$set_tok" "$pw_secret" "$tok_secret"; then
      _artex_env_fail "could not rewrite .env"
      return 1
    fi
    _artex_env_make_private "$tmp" || return 1
    if ! mv -f "$tmp" "$env_file" 2>/dev/null; then
      _artex_env_fail "could not atomically replace $env_file"
      return 1
    fi
    _artex_env_make_private "$env_file" || return 1
  fi

  # Final sanity: still private, password present and not a placeholder.
  if [ "$(artex_stat_mode "$env_file" 2>/dev/null || true)" != "600" ]; then
    _artex_env_fail ".env is not mode 0600 after initialisation; refusing to continue."
    return 1
  fi
  if grep -Eq '^POSTGRES_PASSWORD=' "$env_file"; then
    local final_pw=""
    final_pw="$(grep '^POSTGRES_PASSWORD=' "$env_file" | head -n 1)"
    if [ -z "$final_pw" ] || artex_env_password_is_placeholder "$final_pw"; then
      _artex_env_fail "POSTGRES_PASSWORD in .env is empty or a placeholder; refusing to continue."
      return 1
    fi
  else
    _artex_env_fail ".env has no POSTGRES_PASSWORD= line; refusing to continue."
    return 1
  fi
  if ! grep -q '^ARTEX_RUNNER_TOKEN=[^[:space:]]' "$env_file"; then
    _artex_env_fail "ARTEX_RUNNER_TOKEN in .env is empty; refusing to continue."
    return 1
  fi

  if [ "$set_pw" = "1" ]; then
    if [ "$set_tok" = "1" ]; then
      ARTEX_ENV_DETAIL="existing .env updated to mode 0600; PostgreSQL password and runner token generated"
    else
      ARTEX_ENV_DETAIL="existing .env updated to mode 0600; PostgreSQL password generated, runner token preserved"
    fi
  elif [ "$set_tok" = "1" ]; then
    ARTEX_ENV_DETAIL="existing .env updated to mode 0600; secrets preserved, runner token regenerated (missing or unusable)"
  else
    ARTEX_ENV_DETAIL="existing .env preserved (mode 0600; secrets not regenerated)"
  fi
  return 0
}

# artex_ensure_env REPO_DIR DB_EXISTS
#
# DB_EXISTS: "yes" when a Compose pgdata volume already exists for this
# checkout, "no" when none exists. Any other value is refused (fail closed).
# Sets ARTEX_ENV_DETAIL on success and returns 0; on failure prints an error,
# sets ARTEX_ENV_ERROR and returns 1 without leaving a partial .env or secret
# scratch file behind.
artex_ensure_env(){
  local repo="$1" work="" rc=0
  work="$(umask 077; mktemp -d "$repo/.artex-secrets.XXXXXX" 2>/dev/null)" || {
    _artex_env_fail "cannot create a private scratch directory in $repo"
    return 1
  }
  if ! chmod 700 "$work" 2>/dev/null; then
    rmdir "$work" 2>/dev/null || true
    _artex_env_fail "cannot set mode 0700 on the scratch directory in $repo"
    return 1
  fi
  if _artex_ensure_env_impl "$repo" "$2" "$work"; then
    rc=0
  else
    rc=1
  fi
  rm -rf "$work"
  return "$rc"
}

# artex_env_get REPO_DIR KEY — print the raw non-secret value of KEY in .env,
# or nothing when the file/key is missing.
artex_env_get(){
  local file="$1/.env" key="$2"
  [ -f "$file" ] && [ ! -L "$file" ] || return 0
  awk -v k="$key" 'index($0, k "=") == 1 { sub(/^[^=]*=/, ""); sub(/\r$/, ""); print; exit }' "$file"
}

# artex_env_set REPO_DIR KEY VALUE — atomically set a non-secret KEY=VALUE in
# .env while keeping mode 0600 and every other line. Refuses symlinks.
artex_env_set(){
  local repo="$1" key="$2" value="$3"
  local env_file="$repo/.env" tmp="" rc=1
  case "$key" in
    ''|*[!A-Z0-9_]*) _artex_env_fail "invalid .env key: $key"; return 1 ;;
  esac
  case "$key" in
    [A-Z_]*) ;;
    *) _artex_env_fail "invalid .env key: $key"; return 1 ;;
  esac
  case "$value" in
    *$'\n'*) _artex_env_fail "value for $key contains a newline"; return 1 ;;
  esac
  [ -f "$env_file" ] && [ ! -L "$env_file" ] || { _artex_env_fail ".env not found or is a symlink in $repo"; return 1; }
  tmp="$(umask 077; mktemp "$repo/.env.artex.XXXXXX" 2>/dev/null)" || { _artex_env_fail "cannot create a temporary .env in $repo"; return 1; }
  if ( umask 077; awk -v k="$key" -v v="$value" '
        index($0, k "=") == 1 { sub(/\r$/, ""); print k "=" v; found = 1; next }
        { sub(/\r$/, ""); print }
        END { if (!found) print k "=" v }
      ' "$env_file" > "$tmp" ) \
    && chmod 600 "$tmp" 2>/dev/null \
    && [ "$(artex_stat_mode "$tmp" 2>/dev/null || true)" = "600" ] \
    && mv -f "$tmp" "$env_file" 2>/dev/null; then
    tmp=""
    rc=0
  else
    _artex_env_fail "could not update $key in .env atomically"
  fi
  [ -n "$tmp" ] && rm -f "$tmp"
  return "$rc"
}
