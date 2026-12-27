# ARTEX operations

## 1. Startup

### 1.1. Default: zero-configuration isolated VM (`./artex start`)

```bash
git clone https://github.com/DemonOfEnd/ARTEX-Hardened.git
cd ARTEX-Hardened && ./artex start
```

This is the supported secure path. `./artex start`:

- checks the host (macOS 13.5+ / Linux, x86_64 or arm64, ≥2 CPUs, ≥8 GiB RAM, ≥15 GiB free disk,
  `curl`, and Lima `limactl`); Lima is offered via Homebrew only on an interactive macOS terminal
  and never installed without a `y`; non-interactive runs fail with the install command;
- creates or reuses the Lima VM (`artex-vm`, no host mounts; 4 GiB RAM on 8–11 GiB hosts, 6 GiB
  otherwise; override with `ARTEX_VM_NAME`, `ARTEX_VM_CPUS`, `ARTEX_VM_MEMORY_GIB`,
  `ARTEX_VM_DISK_GIB`, `ARTEX_VM_TYPE`);
- copies the checkout into `/home/artex/artex` in the VM (`.env`, keys, data, backups, `.git`,
  `node_modules`, `dist`, `bin` are excluded) and runs `scripts/artex-bootstrap.sh` there;
- generates `POSTGRES_PASSWORD` and `ARTEX_RUNNER_TOKEN` (32 random bytes each, 64 lowercase hex)
  on first initialization only, writing them straight to `.env` (mode `0600`) inside the VM. The
  host launcher never creates, reads or prints `.env`; secrets are never passed on argv, stdout,
  stderr or logs. If an existing `pgdata` volume is present but `.env` is missing or has a
  placeholder password, bootstrap refuses to run instead of generating a new password for an
  existing database;
- records a SHA-256 fingerprint of all build inputs (excluding `.env*`, `.git`, runtime data) in
  `~/.artex/build.hash` inside the VM. A repeated `./artex start` skips the image build when the
  fingerprint matches and all four images exist; the hash is written only after a successful build;
- starts compose services, waits for `postgres`/`artex-runner` to be `healthy` and `artex` to be
  `running`, waits for the guest `/api/ready` to report `{"ready":true}`, and finally verifies the
  same endpoint from the host. Readiness is never claimed before that; a failure prints
  `[FAIL] <stage>: <message>`, `stage:` and `recovery:`.

Commands: `./artex start|stop|restart|update|status|doctor|logs|backup|help`; global flags
`--verbose` and `--no-color`. `stop` keeps the VM, volumes, data and secrets; `start` after `stop`
reuses them; `restart` restarts compose services without a rebuild; `update` syncs the checkout,
rebuilds and recreates services; `./artex backup [--with-data] [--keep N]` runs
`scripts/backup.sh` inside the VM. `./artex doctor` checks the host, tools, ports (only `limactl`
on loopback is accepted), VM isolation, guest services and host-side readiness; a cleanly stopped
VM is a warning, an absent or uninitialised VM is a failure.

State on the host: `~/.local/state/artex/` (lock, mode 0700; logs mode 0600; `XDG_STATE_HOME`
respected) and `~/.config/artex-hardened/artex-vm.yaml` (`XDG_CONFIG_HOME` respected). Inside the
VM: `~/artex/.env` and `~/artex/backups/` (mode 0600), `~/.artex/logs/{build,up,secrets}.log`
(mode 0600), `~/.artex/build.hash` (mode 0600). `./artex logs --build` shows the last 200 lines of
the build log; `./artex logs [--tail N] [--follow] [service]` shows compose logs.

Host timeout and lock overrides (rarely needed): `ARTEX_HOST_READY_TIMEOUT` (45 s),
`ARTEX_HOST_READY_POLL`, `ARTEX_READY_TIMEOUT` (guest, 150 s), `ARTEX_VM_BOOT_TIMEOUT` (180 s),
`ARTEX_LOCK_TIMEOUT` (600 s), `ARTEX_LOCK_POLL`, `ARTEX_NO_INSTALL=1` (never prompt for Lima).

For a clean reinstall destroy the VM explicitly — this deletes `.env`, keys, data and the database
inside it: `./scripts/artex-vm.sh destroy --force` (uses `ARTEX_VM_NAME`, default `artex-vm`). A
normal `./artex stop` or `./artex start` never deletes anything.

### 1.2. Manual host Docker (advanced; no VM isolation by default)

These steps are for development or environments where the Lima VM is not an option. They run
Docker on the host and do **not** provide the isolated-VM boundary; on Docker Desktop the shared
host directories remain visible to the runner's Docker socket. See
`docs/hardening/DOCKER_SOCKET_ISOLATION.md`.

```bash
cp .env.example .env && chmod 600 .env   # set POSTGRES_PASSWORD (openssl rand -base64 24) and ARTEX_RUNNER_TOKEN (openssl rand -hex 32); optionally an LLM key
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker compose logs artex | grep "Setup token"
```

The `--profile build-only` build is required: `artex-worker` and `artex-egress-proxy` are
build-only services the runner instantiates per task, and a plain `docker compose up -d --build`
skips them (the first task then fails with `No such image: artex-egress-proxy:local`, #900).

Open `http://localhost:8787`. The first visit to `/setup` asks for the one-time setup
token printed to the server's startup console (stderr). Compose collects this
stream for the command above. The persisted application log only records that
a token was issued. Remove the line containing the token before sharing
startup logs or screenshots.

### 1.3. From source (no embedded UI)


```bash
go run ./cmd/artex                       # backend only, 127.0.0.1:8787
cd web && npm run dev                    # UI on :5173, /api proxied to the backend
# or: ./dev.sh                           # both, plus the traffic proxy on :8788
```

The process prints one `[config] snapshot {...}` line at startup. It is the authoritative
record of the effective configuration: config path, DSN source and **redacted** DSN,
data/skill/key directories, listen address, proxy, noise profile, untrusted-output
boundary and trusted proxies. No password or token value is ever logged there.

## 2. Configuration precedence

| Setting | Resolution order | Code |
| --- | --- | --- |
| Config file | `ARTEX_CONFIG` → `./config.json` → `config.json` next to the binary | `config.Path` |
| PostgreSQL DSN | `ARTEX_PG_DSN` → `ARTEX_PG_HOST` / `ARTEX_PG_PORT` / `ARTEX_PG_USER` / `ARTEX_PG_PASSWORD` / `ARTEX_PG_DBNAME` / `ARTEX_PG_SSLMODE` → `database.dsn` → assembled `host/port/user/password/dbname` | `config.PostgresDSN` |
| Skill directory | `ARTEX_SKILL_DIR` → `skill_dir` → `<binary dir>/skills` | `config.SkillDir` |
| JWT / secret key directory | `ARTEX_JWT_KEY_DIR` → `<binary dir>` when `jwt.key` or `secret.key` is already there (installs from before `keys/` was the default) → `<binary dir>/keys` (never the browsable data dir) | `config.KeyDir` |
| Secret encryption key | `ARTEX_SECRET_KEY` → `<key dir>/secret.key` → newly generated key file | `db.InitSecrets` |
| Noise profile | `ARTEX_NOISE_PROFILE` (`off` default; `quiet`, `balanced`, `aggressive`), also settable in UI | `egress.ProfileFromEnv` |
| Untrusted-output boundary | on by default; `ARTEX_UNTRUSTED_BOUNDARY=0\|false\|off\|no` disables it | `agent/untrusted_boundary.go` |
| Trusted proxies for login rate limit | `ARTEX_TRUSTED_PROXIES` (comma-separated IPs/CIDRs; empty trusts none) | `server.ParseTrustedProxies` |
| Target user agent | `ARTEX_TARGET_USER_AGENT` (applied by non-`off` noise profiles) | `egress.ProfileByName` |
| Target backoff | on by default with traffic capture; `ARTEX_TARGET_BACKOFF=0\|false\|off\|no` disables it | `egress.NewBackoff` |
| Not-found storm | `ARTEX_NOT_FOUND_STORM` (`400` default; `0` or `off` disables it) | `traffic.NotFoundStorm` |
| Budgets | `ARTEX_TASK_BUDGET_TOKENS` / `_TURNS`, `ARTEX_INTENT_BUDGET_TOKENS` / `_TURNS` | `agent/budget.go` |
| World model sidecar | `ARTEX_JEPA_MODE` (`off` default; `shadow`, `active`; any other value is a startup error), `ARTEX_JEPA_URL` and `ARTEX_JEPA_TOKEN` (required unless `off`; a token holding `$(` or `${` is a startup error), `ARTEX_JEPA_TIMEOUT` (`25ms`, `1ms` to `1s`), `ARTEX_JEPA_TAU_SURPRISE` (`1`) / `ARTEX_JEPA_TAU_UNCERTAIN` (`0.5`); see `docs/jepa.md` | `jepa.FromEnv` |
| World model transition archive | `ARTEX_JEPA_RECORD` (`false` default; `true` appends to `<data dir>/jepa/transitions-YYYYMMDD.jsonl`, in every mode including `off` when set explicitly) | `jepa.FromEnv` |
| OpenTelemetry traces | off unless `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` is set (Compose passes these from `.env`); `OTEL_SDK_DISABLED=true` always wins. OTLP/HTTP only (`http/protobuf`, usually port 4318): a gRPC endpoint (port 4317, `OTEL_EXPORTER_OTLP_PROTOCOL=grpc`) does not work. Exports one `chat {model}` span per LLM call and one `execute_tool {tool}` span per catalog tool call. `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_RESOURCE_ATTRIBUTES` and `OTEL_SERVICE_NAME` (`artex`) apply as usual. Reply text and tool arguments/results only with `OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT=SPAN_ONLY` or `SPAN_AND_EVENT` (`NO_CONTENT` default); model reasoning also needs `ARTEX_OTEL_CAPTURE_REASONING=true`. Attribute values capped by `OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT` (`16384` when unset or invalid) | `telemetry.Init` |
| Live model judge test | `ARTEX_REVIEW_LIVE_CONFIG` (opt-in integration test only) | `server/intercept_live_test.go` |

Agent profiles, providers, notifications and other runtime settings live in the database
and are edited in **System → LLM / Settings / Notify**, not in `config.json`.

## 3. Backup and restore

With the VM launcher the dump runs inside the VM; archives stay in `~/artex/backups` inside
`artex-vm` (mode `0600`, 14 rotations, excluded from checkout sync):

```bash
./artex backup                          # database dump only
./artex backup --with-data --keep 30    # also archive the data directory
limactl shell artex-vm tar -C /home/artex/artex -cf - backups | tar -C <host-dir> -xf -
```

On the host, with manual Docker:

```bash
scripts/backup.sh                       # database dump only, 14 rotations
scripts/backup.sh --with-data --keep 30 # also archive the data/ bind mount
```

The dump runs inside the `postgres` compose service, so no host `psql` is needed. Restore into an empty database:

```bash
gunzip -c backups/artex-db-<ts>.sql.gz | docker compose exec -T postgres \
  sh -c 'exec psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Back up the key directory as well: without it, JWTs cannot be verified and sealed
secrets cannot be decrypted. Keep it outside the database backup but under the same
access controls.

Schema migrations are forward-only (`db/migrations/`, rules in `db/db.go`): there are
no down migrations. An older binary refuses to start against a database that has a
migration it does not ship. To roll back an upgrade, take a dump before upgrading,
then restore that dump into an empty database and start the previous release.

When rehearsing a restore with v0.7.0, keep the ARTEX server stopped if the restored
tasks and integrations must stay idle. This release has no read-only console mode.
During startup the server starts the scheduler, restores eligible tasks,
and starts tool discovery for enabled MCP servers with an empty tool cache.
To verify saved records without starting this work, inspect the restored PostgreSQL
copy in a read-only transaction.

## 4. Key rotation

- **`jwt.key`** — signing key for the 7-day HS256 session tokens. Replacing it
  invalidates every existing session; all users must log in again. Existing key files
  are never overwritten by startup (`loadOrCreateJWTKey`).
- **`secret.key`** (or `ARTEX_SECRET_KEY`) — AES-256-GCM key for API keys, MCP env,
  task credentials and captured auth headers. Startup never overwrites an existing key.
  If it changes, values sealed under the old key cannot be decrypted (the code returns
  an error rather than leaking ciphertext as plaintext). Re-enter those secrets in the
  UI, or keep the previous key available until the migration is complete.

Plan a short maintenance window for either rotation.

## 5. Diagnostics and local verification

- `GET /api/health` — liveness, build version and provider health.
- `GET /api/logs`, `GET /api/logs/stream` — live backend log sink; the UI shows it under
  **System → Logs**. The startup snapshot line is here too.
- At startup the log sink allows five seconds to restore the last 100 rows.
  If stderr reports `[logsink] db restore`, the live stream still works and
  the writer continues with queued entries. Each database insert has its own
  five-second deadline. Match `[logsink] db write: timeout seq=…` or
  `[logsink] db write: failed seq=…` to the live entry's `seq` within the same
  process. Only `db_id` survives a restart. A timed-out insert may already
  have committed, so the writer skips retries to avoid duplicate rows.
  A full queue or shutdown can also leave gaps in persisted history.
- `GET /api/logs/history` returns persisted entries oldest first. Use the first
  entry's `db_id` as `before` to read the next older page while `has_more` is true.
  The database read has a five-second timeout, including time spent waiting for
  a connection. HTTP 504 indicates a timeout. For HTTP 500, check server stderr
  for `[logsink] history read`. Disconnecting cancels the read.
- `scripts/verify.sh` — reproduces the CI checks locally (gofmt, build, vet, tests,
  web type-check and unit tests, shellcheck, python checks). `--full` adds `-race` and
  the web static build; `--go-only` / `--web-only` narrow the run.
- `./scripts/backup.sh --help` — backup options.

When Postgres is not configured, database-dependent tests skip themselves; that is
expected. Set `ARTEX_PG_DSN` to run them. CI uses `go test -p 1 ./...` because test
packages share a Postgres service and use suffixed per-package databases
(`SuffixTestDatabase`).

## Rotating `jwt.key` and `secret.key`

Run `scripts/rotate-secrets.sh` whenever key material may have been exposed (for
example after running unisolated or after an incident):

```bash
# With PostgreSQL (re-encrypts all enc:v1:* rows and bumps auth.password_version atomically):
ARTEX_PG_DSN="$ARTEX_PG_DSN" scripts/rotate-secrets.sh --key-dir ./keys

# Inside Docker Compose:
docker compose exec artex /app/scripts/rotate-secrets.sh --key-dir /app/keys --dsn "$ARTEX_PG_DSN" --artex-bin /app/artex
docker compose restart artex
```

What the script does:
1. Tightens `--key-dir` to `0700` and stages new `jwt.key` and `secret.key` files
   in the same directory with `umask 077` (`0600`).
2. Re-encrypts every sealed column and secret setting in PostgreSQL from the old
   `secret.key` to the new `secret.key` and increments `auth.password_version`
   inside a single database transaction **before** moving `secret.key` into place.
   If the database transaction fails, neither key file changes.
3. Atomically replaces `secret.key` and `jwt.key` via `mv` and `fsync`s the directory.
4. Invalidates all existing JWT sessions (both by replacing `jwt.key` and by
   incrementing `auth.password_version`). Restart ARTEX immediately afterwards so
   the running server loads the new keys.

## Container security profile and resource limits

`docker-compose.yml` and `docker-compose.ghcr.yml` run the three long-lived
services with the same hardening intent as the Helm chart:

- **Panel (`artex`)** — starts as root (`user: "0:0"`) only to drop each agent
  process to the unprivileged executor uid; `read_only: true` with a `/tmp`
  tmpfs; `cap_drop: [ALL]` plus `CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID,
  KILL`; `no-new-privileges`. Writable state lives only in the `./data`,
  `./keys` and `./skills` mounts and `/tmp`. If a new release needs another
  writable path, add a tmpfs or volume and document it here rather than
  dropping `read_only`.
- **Runner (`artex-runner`)** — `cap_drop: [ALL]`, `cap_add: [CHOWN]`,
  `no-new-privileges`, attached only to the internal `runner-net`. These
  reduce the runner's own attack surface; they do **not** isolate the Docker
  socket it holds (SEC-01 — run ARTEX in a separate VM, see
  `docs/hardening/DOCKER_SOCKET_ISOLATION.md`).
- **Postgres** — `max_wal_size` defaults to `1GB` (was a hard-coded `4GB`).

Resource caps are configurable in `.env`:

| Variable | Default | Service |
|---|---|---|
| `ARTEX_PANEL_MEM_LIMIT` / `ARTEX_PANEL_CPUS` / `ARTEX_PANEL_PIDS_LIMIT` | `3g` / `2.0` / `1024` | panel |
| `ARTEX_POSTGRES_MEM_LIMIT` / `ARTEX_POSTGRES_CPUS` / `ARTEX_POSTGRES_PIDS_LIMIT` | `1g` / `1.0` / `256` | postgres |
| `ARTEX_POSTGRES_MAX_WAL_SIZE` | `1GB` | postgres |
| `ARTEX_RUNNER_MEM_LIMIT` / `ARTEX_RUNNER_CPUS` / `ARTEX_RUNNER_PIDS_LIMIT` | `512m` / `0.5` / `256` | runner |

The panel and runner caps are separate from each task's worker container
(`ARTEX_WORKER_MEMORY_MIB`, default 2 GiB). Watch actual usage with
`docker stats --no-stream` and raise the caps on larger machines if tasks or
the database hit them.
