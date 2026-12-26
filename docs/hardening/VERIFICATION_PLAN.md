# ARTEX-Hardened — план безопасной проверки

Назначение: для каждой находки `SEC-*` и каждого шага `REMEDIATION_PLAN.md` дать **безопасный** способ убедиться, что риск реален (до исправления) и устранён (после), **не затрагивая рабочую установку** и **не используя реальные секреты, цели и LLM API**.

## 0. Общие правила

1. **Стенд:** отдельная копия репозитория в отдельном каталоге; для runtime-проверок — одноразовая ВМ (Linux) или Docker Desktop/OrbStack с отдельным профилем/контекстом, **без** подключения к рабочей сети и без реальных данных. Для проверок, меняющих firewall (`egress-guard`), — только одноразовая ВМ со snapshot.
2. **Синтетика:** все пароли/токены/ключи — фиктивные (`test-only-...`, `openssl rand -hex 32` в тестовом `.env`); в БД — только тестовые записи; файлы — `dummy.txt`; никаких реальных URL целей, ключей Anthropic/OpenAI, корпоративных данных.
3. **Не запускать:** `curl get.docker.com | sh`, `install.sh` на рабочей машине, `update.sh` на рабочем checkout, `egress-guard` на рабочем хосте, exploi-подобные сценарии побега из контейнера, сканирование внешних адресов, обращение к LLM API.
4. **Фиксация результата:** дата, ОС/версия Docker, команда, вывод `stat`/`docker inspect`/`docker compose config`, ожидание «до/после». Логи без секретов.
5. **Проверка «до»** имеет смысл только на изолированной копии: она подтверждает находку, но не является эксплуатацией продакшн-системы.
6. После каждого шага — **регрессионный smoke** (раздел 4), чтобы не сломать функциональность и не ослабить защиту.

### 0.1. Статусы проверки (запрет ложного PASS)

- **PASS (config/script)** — фактически выполнена проверка конфигурации/скрипта на синтетических данных: `bash -n`, целевой запуск функции с реальными файлами в temp-каталоге, `docker compose config`, юнит-тест Go. Подтверждает только то, что проверено (например, права файла или наличие директивы), и **не** подтверждает рантайм-поведение.
- **PASS (runtime)** — фактически выполнен запуск на одноразовом стенде/ВМ и проверено наблюдаемое поведение. В рамках текущей фазы такие проверки не выполнялись (кроме локальных скриптов/юнитов без контейнеров).
- **UNVERIFIED** — проверка не выполнялась или невозможна в текущем окружении; не считается PASS. Для свойств, требующих Docker/браузера/сети, по умолчанию ставится UNVERIFIED.
- **Запрещены фиктивные тесты** (заглушки, всегда возвращающие успех). Заглушки допустимы только для внешних зависимостей (docker daemon, psql, curl), при этом проверяется реальная логика изменённого кода/скрипта и реальный ожидаемый результат (например, фактический режим файла, фактический вывод `docker compose config`).
- **Отдельное имя Compose-проекта (`-p`) не является изоляцией**: это лишь namespace для имён контейнеров/томов/сетей в том же Docker daemon/VM; оно не изолирует Docker socket, сеть, файловую систему и firewall. Изоляция обеспечивается только отдельным Docker daemon/VM/пользователем хоста.
- **Read-only rootfs не является защитой при наличии Docker socket**: он не ограничивает возможность создать новый контейнер с произвольными bind-монтированиями.
- **Digest не доказывает доверенность издателя**: он фиксирует содержимое манифеста; доверенность требует подписи/аттестации от ожидаемого identity.
- **«Эксплойт не сработал» не является PASS**: отсутствие попытки/успеха не доказывает отсутствие уязвимости.

Обозначения: `STAT_PERMS` — Linux: `stat -c '%a %U:%G %n' FILE`; macOS: `stat -f '%Lp %Su:%Sg %N' FILE`. В примерах ниже используется Linux-вариант, для macOS применять `-f`.

## 1. Подготовка стенда

```
# только для одноразового теста, не рабочая установка
TESTDIR="$(mktemp -d /tmp/artex-verify.XXXXXX)"
cp -R <repo-copy> "$TESTDIR/repo"
cd "$TESTDIR/repo"
# фиктивные секреты
cat > .env <<'EOF'
ARTEX_BIND_ADDR=127.0.0.1
POSTGRES_USER=artex
POSTGRES_PASSWORD=test-only-db-password-123
POSTGRES_DB=artex
ARTEX_RUNNER_TOKEN=test-only-runner-token-0123456789abcdef
ANTHROPIC_API_KEY=
OPENAI_API_KEY=
EOF
```

Если для проверки нужен запуск compose — использовать **отдельное имя проекта** и **отдельные тома**, чтобы не пересечься с рабочей установкой:

```
export COMPOSE_PROJECT_NAME=artex-verify
# в одноразовой ВМ или с отдельным Docker context; НЕ рядом с рабочей установкой
```

Проверки, требующие `docker compose config`, безопасны и не запускают контейнеры (только рендер конфигурации из фиктивного `.env`).

## 2. Матрица проверок по находкам

| ID | Что проверяем | Тип проверки | Достижимый статус в этой фазе | Ожидание «до» | Ожидание «после» |
|---|---|---|---|---|---|
| SEC-01 | Runner: root + socket, сети, ограничения | `docker compose config` (static); runtime — только отдельный стенд/VM | **PASS (config/runtime, limited)** для лимитов/read_only/runner-net и варианта A; **UNVERIFIED** для стойкости к побегу | нет лимитов/read_only; socket смонтирован | R7.1/R7.3 выполнены (`read_only`, `tmpfs`, лимиты, `rotate-runner-token.sh`); socket сужен/задокументирован; изоляция от хоста — `DOCKER_SOCKET_ISOLATION.md` (вариант A, `PASS (runtime, limited)`) |
| SEC-02 | Права `.env` | shell + `STAT_PERMS` на temp-файле | **PASS (script)** | `644` при `umask 022` | `600` |
| SEC-03 | Слабый пароль БД | `docker compose config` (пустой) + guard в скриптах (плейсхолдер) | **PASS (config/script)**; compose сам плейсхолдер не ловит | `change-me-please` принимается | пустой → ошибка compose; `change-me-please` → отказ guard в `install.sh`/`update.sh` |
| SEC-04 | `curl get.docker.com \| sh` | статика + подмена `curl` в `PATH` на temp-копии | **PASS (script, stub curl)**; реальная сеть — UNVERIFIED | нет проверки хеша/подтверждения | есть проверка/подтверждение |
| SEC-05 | Права/rootfs панели | `docker compose config` (static); runtime — стенд | **PASS (config) + PASS (runtime, limited)** | root, default caps, writable rootfs | `user: "0:0"`, `read_only: true`, `tmpfs: /tmp`, `cap_drop: ALL` + 6 caps Helm; на Lima VM панель стартует, self-test ok, `/api/health` ok; функциональный smoke (задача/браузер/MCP) — UNVERIFIED |
| SEC-06 | Лимиты ресурсов | `docker compose config` (static); memory-hog — стенд | **PASS (config) + PASS (runtime, limited)** | лимитов нет, WAL 4GB | лимиты 3g/1g/512m, pids 1024/256/256, cpus 2/1/0.5, WAL 1GB (`.env` override); в Lima VM cgroup-лимиты применены, тестовый 128m-контейнер с аллокацией 300 MiB убит OOM (rc=137); memory-hog внутри панели/postgres и длительная нагрузка — UNVERIFIED |
| SEC-07 | GHCR digest | `docker compose -f docker-compose.ghcr.yml config` | **PASS (config)** после появления digest; доверенность издателя — **UNVERIFIED/вне digest** | теги без `@sha256` | digest для всех 4 образов + проверка аттестации (отдельно) |
| SEC-08 | Права бэкапов | shell + `STAT_PERMS` (stub docker) | **PASS (script)** | `644`/`755` | `600`/`700` |
| SEC-09 | Обновление без подписи | локальный git-тест на temp-репозитории | **PASS (script)** для логики проверки; реальные подписи upstream — UNVERIFIED | нет проверки подписи | подписанный тег принимается, неподписанный — отклоняется/подтверждается явно |
| SEC-10 | CSP и TTL сессии | `curl -I` + одноразовый браузер + декод JWT + Go-тесты | **PASS (unit/headers)**; UI-совместимость CSP — **UNVERIFIED** без браузера | CSP неполный, TTL 7d | безопасные директивы CSP, TTL сокращён, UI проверен в браузере (отдельно) |
| SEC-11 | Unpinned зависимости | статический grep + изолированная сборка | **PASS (grep)**; сборка — **UNVERIFIED** | нет хешей/локов | lock/хеши на месте |
| SEC-12 | Токен в healthcheck argv | `docker compose config` + `ps` в тестовом контейнере | **PASS (config)**; `ps` — **UNVERIFIED** без запуска | токен в argv | токен через stdin |
| SEC-13 | egress-guard | одноразовая ВМ со snapshot: `iptables -S`, `ipset list` | **UNVERIFIED** (не запускалось; проект `-p` не изоляция) | host netns + NET_ADMIN/NET_RAW, правила | ограничения добавлены, правила только свои |
| SEC-14 | OTLP http | Go юнит-тест (`go test`) | **PASS (unit)** | http допускается | http на не-loopback отклоняется |
| SEC-15 | bench compose | `docker compose -f docker-compose.bench.yml config` | **PASS (config)** | ошибка (нет Dockerfile.bench) | файл удалён/исправлен и задокументирован |
| SEC-16 | env в `docker inspect` | тестовый контейнер с фиктивными значениями | **UNVERIFIED** (без запуска); свойство известно из документации Docker | значения видны | задокументировано/принято |

Ниже — детали по каждой проверке.

## 3. Детальные процедуры

### 3.1. SEC-02 / SEC-08 — права файлов (без запуска install.sh)

```bash
# Воспроизводим именно паттерн install.sh, а не «голый» cp: до R1 chmod не было.
umask 022
T="$(mktemp -d)"
cp .env.example "$T/.env"; chmod 644 "$T/.env"
stat -c '%a' "$T/.env"                  # до R1: 644

# После R1 паттерн install.sh: (umask 077; cp ...) + chmod 600 .env.
(umask 077; cp .env.example "$T/.env.new"); chmod 600 "$T/.env.new"
stat -c '%a' "$T/.env.new"              # 600
```

Для `backup.sh`: не запускать на рабочей БД. Либо проверить только создание каталога/архива в изолированной функции, либо выполнить против тестового compose-стека с фиктивной БД в одноразовой ВМ, затем:

```bash
stat -c '%a' backups            # до R1: 755; после: 700
stat -c '%a' backups/artex-db-*.sql.gz  # до R1: 644; после: 600
```

Критерий успеха: при `umask 022` все секретные файлы имеют `600`, каталог `backups` — `700`, временные `.env.bak` не остаются. Автотест: `bash scripts/test-hardening-stage1.sh` (проверяет `set_env`, `sed_env` при успехе и ошибке, права `backup.sh` с заглушкой docker; фактический прогон — в `FIX_VERIFICATION.md`).

### 3.2. SEC-03 — слабый пароль

```bash
# 1) Пустой пароль: compose отклоняет его сам (до и после R2).
docker compose --env-file .env.example -f docker-compose.yml config >/dev/null
echo "empty exit=$?"   # после R2 (POSTGRES_PASSWORD= в .env.example): ненулевой

# 2) Старый плейсхолдер: compose config его НЕ отклоняет (значение непустое),
#    поэтому проверяем именно guard из install.sh/update.sh на временном .env.
T="$(mktemp -d)"
printf 'POSTGRES_PASSWORD=change-me-please\n' > "$T/.env.test"
# запустить fail_if_placeholder_password из install.sh/update.sh в изоляции;
# ожидание после R2: ненулевой выход; на HEAD — функция отсутствует.
bash scripts/test-hardening-stage1.sh
```

`docker compose config` с `POSTGRES_PASSWORD=change-me-please` по-прежнему возвращает 0 — это не PASS для SEC-03: защита для существующих `.env` реализована в `install.sh`/`update.sh` (guard), а не в compose. Не запускать `up` с этим паролем и реальными томами.

### 3.3. SEC-05 / SEC-06 — compose-профиль панели и лимиты

```bash
docker compose -f docker-compose.yml config | sed -n '/^  artex:/,/^  [a-z]/p'
docker compose -f docker-compose.yml config --format json | jq '.services.artex | {read_only, cap_drop, cap_add, user, mem_limit, cpus, pids_limit, tmpfs, security_opt}'
```

После R5/R6 ожидаются: `read_only: true`, `cap_drop: ["ALL"]`, минимальный `cap_add`, `tmpfs` с `/tmp`, `mem_limit`, `cpus`, `pids_limit`, `security_opt: no-new-privileges`. Проверить то же для `artex-runner` и `postgres` (R6) и для `docker-compose.ghcr.yml`.

Runtime (только одноразовый стенд): `docker inspect artex-verify-artex-1 --format '{{json .HostConfig}}'` → `ReadonlyRootfs: true`, `CapDrop: [ALL]`, `Memory`/`NanoCpus`/`PidsLimit` > 0. Затем smoke из раздела 4. Для проверки лимитов памяти — запустить в тестовом контейнере безвредный аллокатор до превышения `mem_limit` и убедиться, что OOM происходит внутри контейнера, а не на хосте (в одноразовой ВМ).

**Фаза 2 (R5/R6):** автоматизировано в `scripts/test-hardening-stage2.sh` (70/70): YAML обоих compose + `docker compose config --format json` с синтетическими секретами (дефолты и override через env). На одноразовой Lima VM (см. `FIX_VERIFICATION.md`, 5.2): `docker inspect` панели — `user=0:0 ro=true capdrop=[ALL] capadd=[CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID] mem=3221225472 nanocpus=2000000000 pids=1024 tmpfs=/tmp`; runner — `ro=true mem=536870912 nanocpus=500000000 pids=256`, `touch /app/x` → `Read-only file system`; postgres — `mem=1073741824 nanocpus=1000000000 pids=256`, `max_wal_size=1GB`; тестовый контейнер `--memory=128m` с `bytearray(300 MiB)` убит OOM (rc=137). Панель: `[isolation] self-test passed`, `/api/health` `{"ok":true}`, с хоста HTTP 200, `verify` 7/7. **UNVERIFIED:** создание задачи/Playwright/браузер/MCP под `read_only`, memory-hog внутри самой панели/postgres, длительная нагрузка на postgres с WAL 1GB, pull/запуск `docker-compose.ghcr.yml`, `shellcheck`/CI.

**Статус без запуска контейнеров:** `PASS (config)` по выводу `docker compose config`; runtime-проверки выполнялись только на одноразовой Lima VM и помечены как `PASS (runtime, limited)`; всё, что помечено как smoke/нагрузка, — **UNVERIFIED**. Отдельное имя проекта (`-p`) не изолирует daemon/VM/файловую систему и не делает запуск безопасным для рабочей установки.

### 3.4. SEC-07 — GHCR digest

```bash
docker compose -f docker-compose.ghcr.yml config | grep 'image:'
```

После R11 в каждой строке `ghcr.io/baarai/...` должен быть `@sha256:<64 hex>`. Проверить, что локальный `docker-compose.yml` (`image: artex:local` и т.д.) не затронут. Проверку подписи/аттестации выполнять по инструкции релиза **без запуска** образа (например, `gh attestation verify oci://ghcr.io/...@sha256:...` в тестовой среде).

**Граница доказательства:** `@sha256` доказывает неизменность манифеста, но не доверенность издателя. Если подпись/аттестация не проверены (или в релизе их нет), доверенность образа остаётся **UNVERIFIED**; PASS по `docker compose config` относится только к наличию digest-строк.

### 3.5. SEC-04 — установка Docker

Статически:

```bash
grep -n 'get.docker.com' install.sh
grep -nE 'curl[^|]*\|\s*(sh|bash)' install.sh   # после R9 не должно быть такого без проверки
```

Синтетически (одноразовая ВМ, без выхода в интернет): создать в `PATH` заглушку `curl`, которая печатает `#!/bin/sh\necho FAKE_DOCKER_SCRIPT_RAN`; запустить ветку `install_docker_linux` с подменённым `/etc/os-release` (в контейнере/VM). До R9 заглушка исполнится сразу; после R9 — установщик должен запросить подтверждение/сверить хеш и не исполнять скрипт при несовпадении. Реальный `get.docker.com` не вызывать.

### 3.6. SEC-09 — проверка подписи обновлений

В локальном временном git-репозитории (без сети):

```bash
# тестовый репозиторий
T="$(mktemp -d)"; cd "$T"; git init -q; git config user.email t@example.test; git config user.name t
echo a > a; git add a; git commit -qm base
git tag -a v0.0.1 -m test                       # неподписанный тег
# (при наличии gpg) подписанный тег:
# git tag -s v0.0.2 -m test2
```

Проверить, что логика `update.sh` после R10: без подписи — предупреждает/требует подтверждения; с валидной подписью — принимает; при подмене тега/коммита — отказывает. Запускать только выделенную функцию/скрипт в копии, не `update.sh` целиком на рабочем checkout.

### 3.7. SEC-10 — CSP и TTL

На одноразовом запуске панели (локально, фиктивные данные):

```bash
curl -sI http://127.0.0.1:8787/ | grep -i '^content-security-policy:'
```

До исправления: только `frame-ancestors` и `img-src`. После — присутствуют `object-src 'none'`, `base-uri 'self'`, `form-action 'self'` (директивы, не ломающие скрипты), а также, если отдельным этапом добавлен полный CSP — `default-src`, `script-src`, `style-src`, `connect-src` (точный набор — по факту сборки фронтенда). **`curl -I` доказывает только наличие заголовка, но не работоспособность UI.** В одноразовом браузере открыть приложение под фиктивным админом и пройти smoke: логин → список задач → открыть задачу → отображение Markdown/логов. В консоли браузера не должно быть CSP-ошибок, ломающих UI; тестовый inline-скрипт, подсаженный в отдельную тестовую страницу, должен блокироваться. TTL: декодировать полезную нагрузку тестового JWT (без проверки подписи) и убедиться, что `exp - iat` соответствует новому значению. Реальные креды не вводить. Без браузерного прогона UI-совместимость CSP = **UNVERIFIED**, даже если заголовки присутствуют.

### 3.8. SEC-11 — зависимости сборки

```bash
grep -nE 'pip install|npm install -g|apt-get install|bbot .*--install-all-deps' Dockerfile
grep -n -- '--require-hashes' Dockerfile
```

После R12: для всех pip-установок есть `--require-hashes` и lock-файл; npm -g — lock/integrity или tarball с SHA; bbot ставится из закреплённого lock-набора. В изолированном builder-е (одноразовая ВМ, локальный registry-зеркало или без сети с предзагруженным кэшем) собрать образ и сравнить `pip freeze` внутри `/opt/...`/`dpkg -l`/`npm ls -g` с манифестом. Образ не публиковать.

### 3.9. SEC-12 — healthcheck без токена в argv

```bash
docker compose -f docker-compose.yml config | grep -A3 'healthcheck'
```

После R3 команда должна использовать `printf ... | curl -fsS -H @- ...` (или эквивалент без `Bearer $TOKEN` в аргументах). В одноразовом контейнере с фиктивным токеном запустить healthcheck и во время его работы выполнить `ps -ef` внутри контейнера — токена в командной строке нет (только в окружении/pipe).

### 3.10. SEC-13 — egress-guard (только одноразовая ВМ, snapshot)

```bash
# ДО запуска
sudo iptables -S DOCKER-USER | tee /tmp/before.txt
sudo ipset list -n | tee -a /tmp/before.txt
# ВНИМАНИЕ: -p меняет только имена объектов в том же Docker daemon/VM; это НЕ изоляция.
# Допустимо только внутри одноразовой ВМ с отдельным Docker daemon и snapshot.
docker compose -p artex-egress-verify -f docker-compose.yml -f docker-compose.egress.yml up -d egress-guard
sudo iptables -S DOCKER-USER | tee /tmp/during.txt
sudo ipset list -n
# ПОСЛЕ остановки
docker compose -p artex-egress-verify down
sudo iptables -S DOCKER-USER > /tmp/after.txt
diff /tmp/before.txt /tmp/after.txt   # посторонние правила не изменены
```

Проверить, что созданы только цепочки/ipset с метками `ARTEX`/`artex`, и после остановки они удалены. Убедиться, что в `docker-compose.egress.yml` после R8 добавлены ограничения (cap_drop, read_only/tmpfs, лимиты) и что без overlay основная установка не меняется. На рабочей машине не запускать. На macOS/Docker Desktop это правило действует для Linux-VM, а не для pf macOS; для проверки запускать отдельную Linux-ВМ. Без выполнения статус — **UNVERIFIED**.

### 3.11. SEC-14 — OTLP HTTPS

Юнит-тест (или локальный запуск с синтетическим конфигом): `OTEL_EXPORTER_OTLP_ENDPOINT=http://example.invalid:4318` → после R14 `Init` возвращает ошибку/предупреждение и не отправляет данные; `http://127.0.0.1:4318` (loopback) и `https://...` — допускаются. Для проверки фактической отправки поднять локальный приёмник на loopback (не внешний сервис) с фиктивным заголовком и убедиться, что заголовок не утекает на не-loopback http.

### 3.12. SEC-15 — bench compose

```bash
docker compose -f docker-compose.bench.yml config
```

Ожидание: ошибка из-за отсутствующего `Dockerfile.bench` (до R15). После R15 — либо файл удалён, либо конфиг валиден только как документированный пример для выделенной ВМ. Не запускать.

### 3.13. SEC-01 — что реально доказуемо статически, а что нет

Статически можно подтвердить (`PASS (config)`): состав сервисов, сети (`runner-net` internal), отсутствие `ports` у runner, наличие `cap_drop: ALL`, `CHOWN`, `no-new-privileges`, лимитов/`read_only` после изменений, отсутствие тома `./keys` у runner, передачу токена не через argv (SEC-12).

Нельзя подтвердить статически и нельзя получить из «неудавшейся попытки побега»:
- устойчивость к побегу через уязвимость ядра/рантайма;
- невозможность для скомпрометированного runner создать контейнер с host-bind и получить доступ к расшаренным каталогам;
- корректность изоляции на конкретной версии Docker Desktop/VM.

Эти свойства остаются **UNVERIFIED (runtime)** до независимого тестирования на одноразовой ВМ/отдельном хосте. `read_only`, `cap_drop`, `no-new-privileges` и отдельное имя проекта не меняют эту оценку. Архитектурное решение — `DOCKER_SOCKET_ISOLATION.md`.

**Фаза 1b (вариант A):** инструмент `scripts/artex-vm.sh` (Lima VM `mounts: []`, свой Docker Engine) проверен синтетическим тестом `scripts/test-sec01-vm.sh` (83/83, заглушки `limactl`/`lsof`/`qemu`) и на **реальной одноразовой Lima 2.3.2 VM** (`vz`, Ubuntu 24.04.5, Docker 29.1.3): `create` → `copy` → `install.sh` (all-docker; образы собраны, стек `artex`/`runner`/`postgres` запущен) → `verify` 7/7 PASS (нет host-mounts/`/Users`, context `default`, daemon `lima-artex-vm`, только `artex*`, `8787`/`8788` только loopback, `8789` закрыт) + базовые канарейки (`-v /Users` пуст, `host.lima.internal:8787` и `192.168.0.100:8787` refused, панель на `127.0.0.1:8787` — HTTP 200; Docker Desktop `desktop-linux` с чужими проектами не затронут) — **PASS (runtime, limited)**. В ходе прогона найдены и исправлены 3 дефекта инструмента (группа `docker` в первой SSH-сессии; `tar --exclude './data'` на macOS bsdtar вырезал вложенный `knowledge/data/*.json`; `verify` падал из-за `pipefail`+`lsof` exit 1); сборка worker один раз упала на hash-пине `frida` (транзиентно повреждённый ответ сети, повторная сборка прошла). Это не доказывает свойства выше полностью: полный smoke раздела 5.3 (worker через runner с реальным заданием, egress), LAN-сервисы macOS из VM, побег из гипервизора, цепочка поставки cloud-образа/Ubuntu-пакетов, `qemu`-режим и другие версии Lima — **UNVERIFIED**; `verify` автоматизирует только подмножество проверок раздела 5 `DOCKER_SOCKET_ISOLATION.md`.

**Фаза 2 (R5/R6/R7.1/R7.3):** `scripts/test-hardening-stage2.sh` — 70/70 (`docker compose config` для обоих compose: `read_only`, `cap_drop: ALL` + 6 caps, `/tmp`, лимиты, WAL 1GB, `runner-net` internal, без `./keys` у runner; override через env); `scripts/test-rotate-runner-token.sh` — 8/8. На той же Lima VM: панель/runner/postgres пересозданы с новым профилем, `docker inspect`/cgroup подтверждают значения, панель прошла self-test и отвечает 200, тестовый контейнер убит OOM на лимите 128m (rc=137), ротация токена пересоздала panel+runner (health ok), `verify` 7/7. Это `PASS (config/runtime, limited)`; функциональный smoke панели (задача/браузер/MCP), memory-hog внутри панели/postgres и нагрузка на postgres — **UNVERIFIED** (см. `FIX_VERIFICATION.md`, 5.2).

## 4. Регрессионный smoke после каждого шага (одноразовый стенд)

**Важно:** это рантайм-проверки. В текущей фазе они не выполнялись (UNVERIFIED), кроме локальных скриптовых/юнит-проверок из `FIX_VERIFICATION.md`. Запуск допустим только в одноразовой ВМ/на отдельном Docker daemon; `COMPOSE_PROJECT_NAME`/`-p` не изоляция.

Минимальный набор, подтверждающий, что исправления не сломали функциональность и безопасность:

1. `docker compose config` (без ошибок) для `docker-compose.yml` и `docker-compose.ghcr.yml`.
2. Запуск стека с фиктивными секретами на отдельном `COMPOSE_PROJECT_NAME` (одноразовая ВМ): панель отвечает на `/api/health`, логин под тестовым админом (пароль задаётся в тестовой БД/через setup token на стенде), создание тестовой задачи без реальных целей.
3. Проверка, что worker-контейнер, созданный runner, по-прежнему имеет `ReadonlyRootfs`, `CapDrop ALL`, `no-new-privileges`, uid 10001, лимиты (`docker inspect` созданного worker).
4. Проверка, что egress-политика не ослаблена (тестовый запрос к `127.0.0.1`/`169.254.169.254` из worker-контейнера должен быть заблокирован; тестовый запрос к локальному разрешённому серверу — по политике). Никаких внешних адресов.
5. Проверка, что `ARTEX_SANDBOX=required` и `ARTEX_LANDLOCK` не изменены; `docker compose config` показывает прежние значения по умолчанию.
6. Проверка, что `.env`/`backups`/`keys` имеют `600`/`700`, `config.json` — `600`.
7. `git diff` не содержит отключения `no-new-privileges`, `cap_drop`, `internal: true`, `read_only`, Landlock/egress-настроек; не содержит реальных секретов.
8. Для изменений в Go: `go test ./...` (или заявленный в `scripts/verify.sh` набор) в копии; для фронтенда: type-check/юнит-тесты и smoke в браузере.

## 5. Приёмка плана верификации

- Для каждой находки из `SECURITY_AUDIT.md` есть хотя бы одна процедура «до/после» (таблица выше).
- Ни одна процедура не требует реальных секретов, реальных целей или запуска `curl | sh`, `install.sh`/`update.sh` на рабочей установке, либо запуска `egress-guard` на рабочем хосте.
- Результаты сохранены вместе с выводами команд (без секретов) и приложены к PR/задаче.
- Проверки, которые невозможно выполнить статически/на стенде (например, реальная стойкость к побегу из контейнера), вынесены в отдельное независимое ревью/пентест и не считаются «проверенными» по этому плану.
