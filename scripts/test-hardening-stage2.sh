#!/usr/bin/env bash
# Regression tests for hardening stage 2 (SEC-05, SEC-06, SEC-07/R7.1):
# the compose security profile and resource caps of the panel, postgres and
# runner in docker-compose.yml and docker-compose.ghcr.yml.
#
# No containers are started and no real .env is read: the YAML is parsed
# directly and, when the docker compose CLI is installed, rendered with
# synthetic placeholder secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

OUT="$TMP_ROOT/out.txt"
python3 - "$ROOT" > "$OUT" <<'PY'
import json
import os
import shutil
import subprocess
import sys

root = sys.argv[1]
files = ("docker-compose.yml", "docker-compose.ghcr.yml")
PANEL_CAPS = {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETUID", "SETGID", "KILL"}

try:
    import yaml
except ImportError:
    print("  FAIL pyyaml is required to parse the compose files")
    sys.exit(0)

passed = failed = 0


def check(name, cond):
    global passed, failed
    if cond:
        passed += 1
        print("  ok   " + name)
    else:
        failed += 1
        print("  FAIL " + name)


def as_int(v):
    try:
        return int(str(v))
    except ValueError:
        return None


for name in files:
    path = os.path.join(root, name)
    with open(path) as fh:
        doc = yaml.safe_load(fh)
    svcs = doc.get("services", {})
    panel = svcs.get("artex", {})
    runner = svcs.get("artex-runner", {})
    pg = svcs.get("postgres", {})

    # --- panel (SEC-05) ---
    check(f"{name}: panel runs as explicit root for the agent uid drop", panel.get("user") == "0:0")
    check(f"{name}: panel rootfs is read-only", panel.get("read_only") is True)
    check(f"{name}: panel tmpfs includes /tmp", "/tmp" in (panel.get("tmpfs") or []))
    check(f"{name}: panel drops ALL capabilities", panel.get("cap_drop") == ["ALL"])
    check(f"{name}: panel keeps only the Helm capability set",
          isinstance(panel.get("cap_add"), list) and set(panel["cap_add"]) == PANEL_CAPS)
    check(f"{name}: panel keeps no-new-privileges",
          "no-new-privileges:true" in (panel.get("security_opt") or []))
    check(f"{name}: panel is not privileged", panel.get("privileged") is not True)
    check(f"{name}: panel is not on egress-net", "egress-net" not in list(panel.get("networks") or []))

    # --- resource caps (SEC-06) ---
    for svc_name, svc in (("panel", panel), ("runner", runner), ("postgres", pg)):
        for key in ("pids_limit", "mem_limit", "cpus"):
            check(f"{name}: {svc_name} sets {key}", key in svc and svc[key] not in (None, ""))
    check(f"{name}: panel caps are .env-tunable",
          str(panel.get("mem_limit", "")).startswith("${ARTEX_PANEL_MEM_LIMIT:-")
          and str(panel.get("cpus", "")).startswith("${ARTEX_PANEL_CPUS:-"))
    check(f"{name}: postgres WAL cap is tunable and no longer hard-coded 4GB",
          any(str(c).startswith("max_wal_size=${ARTEX_POSTGRES_MAX_WAL_SIZE:-1GB}")
              for c in (pg.get("command") or []))
          and "4GB" not in " ".join(str(c) for c in (pg.get("command") or [])))
    check(f"{name}: postgres publishes no host port", not pg.get("ports"))
    check(f"{name}: runner publishes no host port", not runner.get("ports"))

    # --- runner (R7.1) ---
    check(f"{name}: runner rootfs is read-only", runner.get("read_only") is True)
    check(f"{name}: runner tmpfs includes /tmp", "/tmp" in (runner.get("tmpfs") or []))
    check(f"{name}: runner drops ALL capabilities", runner.get("cap_drop") == ["ALL"])
    check(f"{name}: runner adds only CHOWN", runner.get("cap_add") == ["CHOWN"])
    check(f"{name}: runner keeps no-new-privileges",
          "no-new-privileges:true" in (runner.get("security_opt") or []))
    check(f"{name}: runner is attached only to runner-net",
          list(runner.get("networks") or []) == ["runner-net"])
    check(f"{name}: runner-net is internal",
          bool((doc.get("networks") or {}).get("runner-net", {}).get("internal")))
    runner_vols = [str(v) for v in (runner.get("volumes") or [])]
    check(f"{name}: runner does not mount ./keys",
          not any(v.startswith("./keys:") or "/app/keys" in v for v in runner_vols))

    # --- rendered config (needs the docker compose CLI, no daemon) ---
    docker = shutil.which("docker")
    env = dict(os.environ)
    env.update({"POSTGRES_PASSWORD": "synthetic-test-password",
                "ARTEX_RUNNER_TOKEN": "synthetic-test-token"})
    env.pop("COMPOSE_FILE", None)
    rendered = None
    if docker:
        proc = subprocess.run([docker, "compose", "-f", path, "config", "--format", "json"],
                              cwd=root, env=env, capture_output=True, text=True)
        if proc.returncode == 0:
            rendered = json.loads(proc.stdout)
    if rendered is None:
        print(f"  note {name}: docker compose CLI not available/failed; rendered checks skipped")
        continue
    rs = rendered["services"]
    rpanel, rrunner, rpg = rs["artex"], rs["artex-runner"], rs["postgres"]
    check(f"{name}: rendered panel read_only/user/caps",
          rpanel.get("read_only") is True and rpanel.get("user") == "0:0"
          and rpanel.get("cap_drop") == ["ALL"] and set(rpanel.get("cap_add") or []) == PANEL_CAPS)
    check(f"{name}: rendered panel caps 2 CPU / 3 GiB / 1024 pids / tmpfs",
          as_int(rpanel.get("mem_limit")) == 3 * 1024 ** 3
          and float(rpanel.get("cpus", 0)) == 2.0
          and rpanel.get("pids_limit") == 1024
          and any(t.startswith("/tmp") for t in (rpanel.get("tmpfs") or [])))
    check(f"{name}: rendered runner caps 0.5 CPU / 512 MiB / 256 pids",
          rrunner.get("read_only") is True and rrunner.get("cap_drop") == ["ALL"]
          and rrunner.get("cap_add") == ["CHOWN"]
          and as_int(rrunner.get("mem_limit")) == 512 * 1024 ** 2
          and float(rrunner.get("cpus", 0)) == 0.5
          and rrunner.get("pids_limit") == 256)
    check(f"{name}: rendered runner has only the internal runner-net",
          list((rrunner.get("networks") or {}).keys()) == ["runner-net"]
          and rrunner["networks"]["runner-net"] is None)
    check(f"{name}: rendered postgres caps 1 CPU / 1 GiB / 256 pids / WAL 1GB",
          as_int(rpg.get("mem_limit")) == 1024 ** 3
          and float(rpg.get("cpus", 0)) == 1.0
          and rpg.get("pids_limit") == 256
          and "max_wal_size=1GB" in (rpg.get("command") or []))

    # Overrides from .env / environment must reach the rendered config.
    env2 = dict(env)
    env2.update({"ARTEX_PANEL_MEM_LIMIT": "4g", "ARTEX_PANEL_CPUS": "1.5",
                 "ARTEX_RUNNER_CPUS": "0.25", "ARTEX_POSTGRES_MAX_WAL_SIZE": "2GB",
                 "ARTEX_POSTGRES_PIDS_LIMIT": "128"})
    proc = subprocess.run([docker, "compose", "-f", path, "config", "--format", "json"],
                          cwd=root, env=env2, capture_output=True, text=True)
    if proc.returncode == 0:
        o = json.loads(proc.stdout)["services"]
        check(f"{name}: .env overrides apply to limits and WAL",
              as_int(o["artex"].get("mem_limit")) == 4 * 1024 ** 3
              and float(o["artex"].get("cpus", 0)) == 1.5
              and float(o["artex-runner"].get("cpus", 0)) == 0.25
              and o["postgres"].get("pids_limit") == 128
              and "max_wal_size=2GB" in (o["postgres"].get("command") or []))
    else:
        check(f"{name}: .env override rendering", False)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
PY
cat "$OUT"
grep -q ', 0 failed$' "$OUT"
