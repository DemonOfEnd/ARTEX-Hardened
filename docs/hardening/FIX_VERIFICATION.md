# ARTEX-Hardened — фактические результаты исправлений (фазы 1, 1b, 2, 3)

- Дата: 2026-12-25 (фазы 1, 1b, 2); 2026-12-27 (фаза 3).
- Исходная ревизия: `fbcf8cb44da71d3f8746ddcc95188c3c02a7ab2b` (`main`), отдельная рабочая копия `/Users/artyemkafafi/Documents/artex-hardened-audit/repo`.
- Окружение проверок: macOS Intel x86_64; `bash` 3.2.57; `curl` 8.7.1; Docker CLI 29.10.1, Docker Compose v5.8.1; Go 1.27.4; Python 3. Контейнеры **не собирались и не запускались**; использованы только временные каталоги, заглушки `docker`/`psql`, локальный loopback-сервер (`127.0.0.1:8789`) и фиктивные значения.
- Статусы: `PASS (script/config)` подтверждает только выполненную локальную проверку скрипта/конфигурации; `UNVERIFIED` означает, что проверка не выполнялась или невозможна без стенда/контейнеров. Термины — по `VERIFICATION_PLAN.md`, раздел 0.1.

## 1. Сводка

| Шаг | Находки | Что изменено | Статус | Ключевое доказательство |
|---|---|---|---|---|
| R1 | SEC-02, SEC-08 | `.env`/`.env.bak`, права `backup.sh` | **PASS (script)**; end-to-end установки — **UNVERIFIED** | `scripts/test-hardening-stage1.sh` 23/23; `backup.sh`: `755/644/644` → `700/600/600` при `umask 022` |
| R2 | SEC-03 | `.env.example` пустой пароль + guard в `install.sh`/`update.sh` + docs | **PASS (config/script)** | compose отклоняет `.env.example`; guard отклоняет пустой/`change-me-please`/кавычки/CR |
| R3 | SEC-12 | healthcheck runner в обоих compose | **PASS (script/synthetic host)**; внутри образа — **UNVERIFIED** | `docker compose config` показывает `-H @-`; loopback-сервер получил `Bearer <фиктивный токен>`, в `ps` токена нет |
| R4 | — (чек-лист) | `docs/hardening/OPERATOR_CHECKLIST.md` | **PASS (docs)** | Чек-лист создан, команды сверены с репозиторием; на реальном хосте владельцем не выполнялся |
| 1b | SEC-01 (вариант A, снижение риска) | `scripts/artex-vm.sh`, `scripts/test-sec01-vm.sh` | **PASS (runtime, limited)** + **PASS (synthetic, 83/83)**; SEC-01 открыт | Реальная Lima 2.3.2 VM (`vz`, Ubuntu 24.04.5): `create`/`install`/`verify` 7/7 PASS; канарейки `/Users` пуст, `host.lima.internal:8787` refused, `8789` на хосте закрыт, панель 200 на `127.0.0.1:8787`; 3 дефекта найдены и исправлены |
| R5 | SEC-05 | `docker-compose.yml`, `docker-compose.ghcr.yml`: `user: "0:0"`, `read_only`, `tmpfs: /tmp`, `cap_drop: ALL`, 6 capabilities из Helm | **PASS (config/runtime, limited)** | На Lima VM панель стартует с read-only rootfs, self-test прошёл, `/api/health` `{"ok":true}`, с хоста 200; `docker inspect`: `ro=true`, `capdrop=[ALL]`, `capadd=[CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID]`; полный сценарий задачи/браузера — UNVERIFIED |
| R6 | SEC-06 | `docker-compose*.yml`, `.env.example`, `docs/OPS.md`: `pids_limit`/`mem_limit`/`cpus` для panel/postgres/runner; `max_wal_size` 4GB → `${ARTEX_POSTGRES_MAX_WAL_SIZE:-1GB}` | **PASS (config/runtime, limited)** | `docker compose config` (оба compose) + `scripts/test-hardening-stage2.sh` 70/70; в VM cgroup `memory.max` = 3 GiB / 512 MiB / 1 GiB, pids 1024/256/256; тестовый контейнер 128m с аллокацией 300m убит OOM (rc=137); тяжёлая нагрузка на panel/postgres — UNVERIFIED |
| R7 (п.1, п.3) | SEC-01 (сужение blast radius) | runner `read_only: true` + `tmpfs: /tmp`; новый `scripts/rotate-runner-token.sh` + тест; п.2 (Lima VM) — см. 1b | **PASS (config/runtime, limited)**; SEC-01 открыт | В VM `touch /app/x` → `Read-only file system`, `/tmp` и `data/tasks` доступны, runner healthy; ротация токена в VM: `.env` изменён (600, 64 hex), panel+runner пересозданы, панель подключилась к runner, health ok; `test-rotate-runner-token.sh` 8/8; read_only/cap_drop/лимиты **не** изолируют Docker socket |

Исправления не ослабляют существующие механизмы безопасности: изменения касаются прав файлов, проверки пароля, healthcheck, документации, нового инструмента изоляции и **усиления** compose-профиля (read-only rootfs, сброс capabilities, лимиты ресурсов); `sandbox/`, `security_headers.go`, Landlock/egress/`no-new-privileges` не ослаблялись. `scripts/artex-vm.sh` добавляет отдельный контур, но не меняет поведение существующего compose/установки на Docker Desktop. Liveness/`no-new-privileges`/сеть `runner-net (internal)` сохранены.

## 2. R1 — SEC-02, SEC-08: права `.env`, временных файлов и резервных копий

### Доказательство проблемы (исходная ревизия)

- `install.sh:362` — `cp .env.example .env` без `umask`/`chmod`; при `umask 022` создавался `.env` с режимом `0644` (проверено на временном файле).
- `install.sh:26`, `update.sh:29` — `chmod --reference=.env "$tmp" 2>/dev/null || true`. На Linux (GNU) это копирует слабый режим старого `.env`; на macOS/BSD опция не поддерживается, ошибка подавляется, и остаётся режим `mktemp` (`0600`). Проверка на macOS: старый `set_env` на `.env` с `0644` дал `0600` — то есть на macOS баг маскировался, на Linux проявлялся; явной гарантии не было ни там, ни там.
- `install.sh:366-368` — `sed -i.bak` оставлял `.env.bak` до `rm -f`; при ошибке `set -e` завершал скрипт до удаления.
- `scripts/backup.sh` — до R1: при `umask 022` и заглушке docker каталог `out` получил `755`, дамп `artex-db-*.sql.gz` — `644`, архив `artex-data-*.tar.gz` — `644`.

### Изменённые файлы

- `install.sh`: `set_env` использует `chmod 600 "$tmp"` и `trap 'rm -f "$tmp"' RETURN`; добавлена `sed_env` (приватный `.env.bak` через `umask 077`, удаление по `EXIT`-trap в подоболочке, `chmod 600` даже при ошибке `sed`); `normalize_env` и создание `.env` используют `sed_env`/`umask 077`; при существующем `.env` выполняется `chmod 600`; `fail_if_placeholder_password` вызывается и после создания.
- `update.sh`: те же `set_env`/`sed_env`/`normalize_env`; `tighten_env` и `fail_if_placeholder_password` вызываются в `update_docker` до пересборки.
- `scripts/backup.sh`: `umask 077`; `chmod 700 "$OUTPUT_DIR"`; `chmod 600` на дамп и data-архив (с предупреждением, если `chmod` не сработал).
- `scripts/test-hardening-stage1.sh`: новый регрессионный тест (не заглушка: реально проверяет режимы файлов, содержимое `.env`, отсутствие `.env.bak` и вызов `backup.sh` с заглушкой только для `docker`).

### Проверка «до/после» (синтетика)

Команды (временные каталоги, фиктивные значения, без Docker daemon):

```bash
bash scripts/test-hardening-stage1.sh
bash scripts/test-backup-env.sh
bash scripts/test-runner-token.sh
bash scripts/test-docker-sock.sh
bash -n install.sh && bash -n update.sh && bash -n scripts/backup.sh
```

Фактический результат:

```text
== scripts/test-hardening-stage1.sh ==
23 passed, 0 failed
rc=0

== scripts/test-backup-env.sh ==
PASS: backup.sh parses .env safely without executing it
rc=0

== scripts/test-runner-token.sh ==
27 passed, 0 failed
rc=0

== scripts/test-docker-sock.sh ==
47 passed, 0 failed
rc=0

bash -n install.sh: ok
bash -n update.sh: ok
bash -n scripts/backup.sh: ok
```

Ручная проверка «до/после» (macOS `stat -f '%Lp'`):

```text
SEC-02 initial .env mode after cp (umask 022): 644
SEC-02 patched cp(umask077)+chmod mode: 600
SEC-02 set_env after (orig): mode=600 value=ARTEX_VERSION=1.0.0   # macOS: --reference не сработал, осталось 0600
SEC-02 set_env after (new):  mode=600 value=ARTEX_VERSION=1.0.0
SEC-08 (orig): dir=755 db=644 data=644
SEC-08 (new):  dir=700 db=600 data=600
```

`scripts/test-hardening-stage1.sh` также проверяет:

- `set_env` на `.env` с `0644` → `0600`, другие строки сохранены;
- `sed_env` при успехе: значение изменено, режим `0600`, `.env.bak` отсутствует;
- `sed_env` при ошибке `sed`: ненулевой код возврата, `.env` не изменён, режим `0600`, `.env.bak` отсутствует.

### Остаточные риски

- Полный прогон `install.sh`/`update.sh` на чистой установке не выполнялся (в окружении есть Docker CLI, но запуск мастера установки изменил бы состояние/потребовал интерактивных ответов и сети). Поэтому путь «реальный install → compose up» — **UNVERIFIED**; проверены только извлечённые функции и команды.
- `sed -i.bak`/запись `.env.bak` при получении SIGKILL может оставить файл до следующего запуска; `trap ... EXIT` в подоболочке покрывает обычные ошибки и выход по `EXIT`, но не `SIGKILL`. Рекомендуется не прерывать обновление без нужды и проверять отсутствие `.env.bak` после сбоя (`OPERATOR_CHECKLIST.md`).
- На Windows POSIX-права могут не применяться; в фазе 1 Windows не проверялся.
- Резервные копии, созданные до R1, могли остаться `644/755` — их нужно поправить вручную или пересоздать.

### Совместимость

Нулевая: `.env` читается тем же пользователем; `chmod 600` не мешает Compose. `scripts/backup.sh` по-прежнему поддерживает `--output-dir`, но меняет режим существующего целевого каталога на `700` — если владелец использовал общий каталог, это ожидаемое ужесточение (документировано в чек-листе). `set_env`/`sed_env` совместимы с bash 3.2 (проверено на macOS).

## 3. R2 — SEC-03: пустой пароль и отказ от `change-me-please`

### Доказательство проблемы

- Исходно `.env.example:22` содержал `POSTGRES_PASSWORD=change-me-please`; `docker compose --env-file` с этим значением успешно рендерил конфиг (`exit 0`).
- Compose проверяет только непустоту (`${POSTGRES_PASSWORD:?...}`), поэтому `change-me-please` для него — валидный пароль.

### Изменённые файлы

- `.env.example`: `POSTGRES_PASSWORD=` (пусто) + комментарий про `openssl rand -base64 24`.
- `install.sh`, `update.sh`: `fail_if_placeholder_password` отклоняет пустое значение и `change-me-please` (включая кавычки и CR); вызывается при создании `.env` и при существующем `.env`; `update.sh` — до пересборки.
- `README.md`, `INSTALL.md`, `docs/OPS.md`, `docs/install-video-script.md`: команды генерации пароля/токена и `chmod 600 .env`; убран пример с `change-me-please`.
- `scripts/test-hardening-stage1.sh`: проверки guard (см. R1).

### Проверка «до/после» (синтетика)

```bash
# пустой .env.example
docker compose --env-file .env.example -f docker-compose.yml config -q
# старый плейсхолдер: compose его НЕ отклоняет, поэтому проверяется guard
# (в тесте — fail_if_placeholder_password из install.sh/update.sh)
bash scripts/test-hardening-stage1.sh
```

Фактический результат:

```text
.env.example rejected by compose: error while interpolating services.artex.environment.ARTEX_PG_PASSWORD:
  required variable POSTGRES_PASSWORD is missing a value: Please set POSTGRES_PASSWORD in .env
placeholder accepted by compose config (scripts reject it)

ok   install.sh: rejects POSTGRES_PASSWORD='<empty>'
ok   install.sh: rejects POSTGRES_PASSWORD='change-me-please'
ok   install.sh: rejects POSTGRES_PASSWORD='"change-me-please"'
ok   install.sh: rejects POSTGRES_PASSWORD='""'
ok   install.sh: rejects POSTGRES_PASSWORD=''''
ok   install.sh: rejects POSTGRES_PASSWORD='change-me-pleaseR'   # CR
ok   install.sh: accepts a synthetic non-placeholder password
... (те же 7 проверок для update.sh)
```

`docker compose --env-file` с `POSTGRES_PASSWORD=change-me-please` по-прежнему возвращает `0` — это ограничение compose, а не PASS для SEC-03. `install.sh`/`update.sh` такой `.env` отклоняют.

### Остаточные риски

- Существующий `.env` с `change-me-please`, запущенный напрямую через `docker compose up` в обход скриптов, не будет остановлен compose. Для этого нужен отдельный механизм (проверка на старте приложения/init-сервиса) — не входил в R2.
- Полный `install.sh` с вводом пароля не запускался; проверена функция guard и вызовы в коде.
- Если оператор вручную задаст другой слабый пароль (не `change-me-please`), guard его не отклонит; это ответственность оператора (чек-лист).

### Совместимость

Существующие `.env` с нормальным паролем не затрагиваются. `.env` с `change-me-please` потребует смены пароля при следующем запуске `install.sh`/`update.sh` — желаемое поведение; для уже поднятой БД пароль нужно менять согласованно (см. `reset-password.sh`/инструкции проекта).

## 4. R3 — SEC-12: healthcheck runner без токена в argv

### Доказательство проблемы

- Исходно `docker-compose.yml:246` и `docker-compose.ghcr.yml:231`: `curl -fsS -H "Authorization: Bearer $$ARTEX_RUNNER_TOKEN" ...` — после подстановки Compose значение токена оказывалось аргументом `curl` и было бы видно в `ps`/`/proc/<pid>/cmdline` внутри контейнера.
- Helm уже использует безопасный вариант (`deploy/helm/artex/templates/runner.yaml:203`).

### Изменённые файлы

- `docker-compose.yml:246`, `docker-compose.ghcr.yml:231`: healthcheck заменён на
  `printf 'Authorization: Bearer %s\n' "$$ARTEX_RUNNER_TOKEN" | curl -fsS -H @- http://127.0.0.1:8789/v1/health`.

### Проверка «до/после» (синтетика)

1. `docker compose config` (синтетический `.env`, без запуска):

```text
healthcheck:
  test:
    - CMD-SHELL
    - 'printf ''Authorization: Bearer %s\n'' "$$ARTEX_RUNNER_TOKEN" | curl -fsS
      -H @- http://127.0.0.1:8789/v1/health'
```

2. Точная команда из `docker-compose.yml` выполнена на хосте с `curl 8.7.1` против локального Python-сервера на `127.0.0.1:8789`; токен — случайный фиктивный, сервер задерживал ответ, чтобы снять `ps`:

```text
$ ps -axo pid,command | grep -E '[c]url -fsS -H @-|[s]h -c printf'
39805 sh -c printf 'Authorization: Bearer %s\n' "$ARTEX_RUNNER_TOKEN" | curl -fsS -H @- http://127.0.0.1:8789/v1/health
39808 curl -fsS -H @- http://127.0.0.1:8789/v1/health
synthetic token visible in ps snapshot: no
curl exit=0
server saw: /v1/health Bearer synthetic-<redacted>
```

3. `scripts/test-hardening-stage1.sh` статически проверяет оба compose-файла на точную команду (23/23 PASS).

Вывод: на хосте команда работает и передаёт заголовок через stdin; в `argv` `sh`/`curl` токена нет (только имя переменной). `-H @-` поддерживается curl ≥7.55; в образе runner (Debian bookworm, `apt-get install curl`) ожидается 7.88+, но **в собранном образе это не проверялось**.

### Остаточные риски

- Внутри контейнера/собранного образа healthcheck не запускался: **UNVERIFIED**. Нужен одноразовый стенд после сборки образа; проверить `ps` внутри runner при работающем healthcheck.
- Токен остаётся в переменных окружения контейнера и виден через `docker inspect` (SEC-16) — это отдельная находка, не устраняется R3.
- Другие возможные места появления токена в argv/логах не проверялись в этой фазе.

### Совместимость

Нулевая для Compose; healthcheck зависит от `curl` в образе runner (он уже установлен в `Dockerfile.runner`). Если в будущем curl в образе будет заменён на версию без `-H @-`, healthcheck сломается — это нужно учесть при обновлении базового образа (проверка на стенде).

## 5. R4 — операторский чек-лист

- Создан `docs/hardening/OPERATOR_CHECKLIST.md`: права файлов/бэкапов, `ARTEX_BIND_ADDR`, публикация портов, Docker Desktop File sharing, ограничения ресурсов, риски обновлений/`egress-guard`/`bench`, команды быстрой диагностики без раскрытия секретов.
- Проверка: документ сверен с фактическими командами/путями репозитория; секретов не содержит. На реальной машине владельца чек-лист не выполнялся (это следующий шаг владельца); статус — **PASS (docs)**, не рантайм-подтверждение.

## 5.1. SEC-01 — вариант A: отдельная Lima VM (`scripts/artex-vm.sh`)

### Доказательство проблемы

- `artex-runner` монтирует `/var/run/docker.sock` (`docker-compose.yml:186-191`), поэтому компрометация runner даёт Docker API того daemon, который обслуживает ARTEX. В Docker Desktop на macOS это общая Linux-VM: по умолчанию в неё обычно расшарен `/Users` (и/или другие каталоги), а `docker ps/volume/image` видят чужие проекты. `read_only`, `cap_drop`, `no-new-privileges`, `pids_limit`, отдельное имя проекта и digest-пины это **не устраняют** (`SECURITY_AUDIT.md`, SEC-01; `DOCKER_SOCKET_ISOLATION.md`, раздел 1).

### Выбранное решение

- Выбран **вариант A** из `DOCKER_SOCKET_ISOLATION.md`: отдельная лёгкая Linux-VM только для ARTEX, без host-монтирований, со своим Docker Engine; `.env`, `keys`, `data`, PostgreSQL живут внутри диска VM. Вариант B (сужение File sharing в общем Docker Desktop) остаётся временной мерой, не реализован.
- Инструмент: `scripts/artex-vm.sh` (Lima), тест: `scripts/test-sec01-vm.sh`; документация: `docs/hardening/DOCKER_SOCKET_ISOLATION.md` (раздел 4.1 — команды владельцу).

### Что сделано

- `scripts/artex-vm.sh`:
  - `render` генерирует Lima YAML с `mounts: []`, `containerd.system: false`/`user: false`, `ssh.loadDotSSHPubKeys: false`, `forwardAgent: false`, `forwardX11: false`, `portForwards: []`, `propagateProxyEnv: false`, `hostResolver.enabled: false`, `video.display: none`; для `vmType: vz` — `networkOpts.hostLoopback: false`; по умолчанию `cpus: 3`, `memory: 6GiB`, `disk: 30GiB`; образы Ubuntu 24.04 cloud (можно закрепить `ARTEX_VM_AMD64_SHA256`/`ARTEX_VM_ARM64_SHA256`); cloud-init ставит `docker.io docker-buildx docker-compose-v2 git ca-certificates` из Ubuntu-пакетов (без `get.docker.com | sh`) и добавляет пользователя `artex` в группу `docker`.
  - `create` проверяет `limactl`, валидирует имя/ресурсы/дайджесты, пишет `~/.config/artex-hardened/artex-vm.yaml` с режимом `600` (каталог `700`), запускает `limactl start --name artex-vm --tty=false`. Затем пересоздаёт SSH-сессию (`sudo pkill -u artex sshd`) и ждёт, пока `docker info` заработает от пользователя `artex`: Lima поднимает ControlMaster до cloud-init provisioning, поэтому первая сессия не видит группу `docker`, добавленную provisioning-скриптом (дефект найден на реальной VM).
  - `copy` передаёт tar-поток через `limactl shell --tty=false ... bash -c '... tar -xmf - ...'`. Исключаются **только верхнеуровневые** `.git`, `.env`, `.env.bak`, `backups/`, `data/`, `keys/`, `config.json`, `node_modules/`, `dist/` — явным списком элементов, а не `tar --exclude`: на macOS bsdtar `--exclude './data'` вырезал и вложенные `knowledge/data/*.json` (из-за чего падала сборка: `//go:embed data/attack.json`), а GNU tar не поддерживает `^`-анкеровку так же, как bsdtar. Вложенные каталоги с именем `data/` (`knowledge/data`, `server/data`) сохраняются.
  - `install` = `copy` + `./install.sh` внутри VM; `shell` открывает shell в `~/artex`; `destroy` требует подтверждения (или `--force`) и удаляет VM и отрендеренный конфиг.
  - `verify` проверяет внутри VM: нет 9p/virtiofs/sshfs host-монтирований, нет `/Users`, `docker context` = `default`, daemon не `docker-desktop`, контейнеры только проекта `artex*`; на хосте через `lsof`: `8787` только `127.0.0.1`/`::1`, `8789` не слушается. Вызовы `lsof` обёрнуты в `|| true`: настоящий `lsof` при отсутствии слушателей возвращает 1, и из-за `set -e` + `pipefail` `verify` молча завершался после проверки 8787 (дефект найден на реальной VM).
- `scripts/test-sec01-vm.sh` (заглушки `limactl`/`lsof`/`qemu`, временные `HOME`/`XDG_CONFIG_HOME`, без сети и Docker): 83 проверки; stub `lsof` теперь возвращает 1 при отсутствии совпадений.

### Синтетические проверки (заглушки)

```text
$ bash scripts/test-sec01-vm.sh
...
83 passed, 0 failed
```

Что именно подтверждено тестом (не заглушка на сам результат — проверяются реальные файлы/потоки):
- YAML рендерится в обоих режимах; PyYAML успешно парсит и видит `mounts: []`, `containerd` отключён, пользователь `artex`; в qemu-варианте нет vz-only `hostLoopback`, в vz-варианте `hostLoopback: false`; невалидные CPU/память/диск/дайджест/имя/`vmType` отклоняются; provisioning не содержит `get.docker.com`/`curl | sh`.
- `create` с заглушкой: создаёт конфиг `600` в каталоге `700`, вызывает `limactl start --name artex-vm --tty=false <cfg>`, затем пересоздаёт SSH-сессию (`sudo pkill -u artex sshd`) и ждёт `docker info`; повторный `create` отклоняется; при отсутствии `limactl` — понятная ошибка.
- `copy`: реальный tar-поток с синтетического дерева захватывается заглушкой; `./README.md`, `./.env.example`, `./server/main.go`, `./scripts/artex-vm.sh`, `./knowledge/data/attack.json`, `./server/data/keep.txt` в архиве есть; верхнеуровневые `.env`, `.env.bak`, `config.json`, `backups/`, `data/`, `keys/`, `.git/`, `node_modules/`, `dist/` отсутствуют; sentinel-строка `HOST_SECRET_SENTINEL` в архиве не встречается.
- `verify`: проходит на чистом отчёте (PASS-строки проверяются), падает на `MOUNTS=/mnt/host`, `/Users`, `docker-desktop`, чужом compose-проекте, `*:8787`, `8789`; принимает `127.0.0.1:8787`; проходит, когда `lsof` возвращает 1 и порты не слушаются (INFO по 8787, PASS по 8789). Гость-скрипт действительно содержит `findmnt -rn -t 9p,virtiofs,sshfs` и `docker ps -a`.
- `destroy` без `--force` при EOF отменяется и не вызывает `delete`; `--force` вызывает `limactl delete --force artex-vm` и удаляет конфиг.
- `bash -n scripts/artex-vm.sh scripts/test-sec01-vm.sh` — OK; тест подключён к `scripts/verify.sh` и `.github/workflows/ci.yml` (shellcheck-список и run-step).

### Проверка на реальной VM (2026-12-26) — PASS (runtime, limited)

Окружение: macOS 15.8.3 Intel, `limactl` 2.3.2 установлен через Homebrew (сборка из исходников ~9 мин), конфиг по умолчанию (`vz`, 3 CPU / 6 GiB / 30 GiB, `mounts: []`, `hostLoopback: false`). `limactl validate` сгенерированного YAML — `OK`; `create` скачал Ubuntu 24.04 cloud image, VM поднялась; `limactl shell artex-vm`: Ubuntu 24.04.5, Docker 29.1.3 (Ubuntu), Compose 2.40.3, buildx 0.30.1, 3 CPU, ~5.9 GiB RAM, диск 29G.

Фактический ход:
1. `render` → `limactl validate` OK. `create` → VM `artex-vm` Running (`vz`, x86_64, 3/6GiB/30GiB), SSH/провижининг прошли. **Дефект 1:** в первой SSH-сессии `id` не содержал группу `docker` (`permission denied` на Docker socket) — исправлено в `create` (пересоздание SSH-сессии + ожидание `docker info`), после исправления `groups` включает `docker`, `docker info` возвращает `lima-artex-vm | Ubuntu 24.04.5 LTS | 29.1.3`, `docker context show` = `default`.
2. `copy` → `~/artex` (режим 700), хостовые `.env`/`.git`/`keys`/`data`/`backups`/`config.json` в VM отсутствуют. **Дефект 2:** первая сборка `install.sh` в VM упала на `knowledge/knowledge.go:17: pattern data/attack.json: no matching files found` — macOS bsdtar с `--exclude './data'` вырезал вложенный `knowledge/data/`. Исключения переписаны на явный список верхнеуровневых элементов; после `copy` в VM присутствуют `knowledge/data/{attack,cwe,sources,wstg}.json` (и `.env`, созданный внутри VM, сохранён).
3. `install.sh` в VM (неинтерактивно: `Choose 1`, случайный пароль БД, пустой `ANTHROPIC_API_KEY`): `.env` создан с `0600`; `ARTEX_RUNNER_TOKEN` сгенерирован; собраны образы `artex:local` (7.51 GB), `artex-runner:local`, `artex-worker:local`, `artex-egress-proxy:local`; `compose up -d` запустил `artex-artex-1`, `artex-artex-runner-1` (healthy), `artex-postgres-1` (healthy). Первая попытка сборки worker упала на проверке хеша `frida==17.23.2` («THESE PACKAGES DO NOT MATCH THE HASHES…»): хост и `curl` из VM получают файл с ожидаемым sha256 `c5b6c28…`, повторный запуск сборки прошёл — то есть это был транзиентно повреждённый/усечённый ответ сети внутри сборки, а не изменение артефакта; тем не менее это демонстрирует, что hash-пины в `Dockerfile.worker` реально работают как детектор.
4. `./scripts/artex-vm.sh verify` → **7/7 PASS**: нет 9p/virtiofs/sshfs host-монтирований; `/Users` отсутствует; Docker context `default`; daemon `lima-artex-vm` (Ubuntu, не `docker-desktop`); контейнеры только проекта `artex`; `8787` на хосте слушается только `127.0.0.1:8787`; `8789` на хосте не слушается.
5. Канарейки и сеть:
   - `docker run --rm --network none -v /Users:/host --entrypoint ls artex-runner:local -la /host` внутри VM: каталог пуст (`total 8`, только `.` и `..`) — Docker создал пустой `/Users` внутри VM, хост-файлов там нет; после проверки `sudo rmdir /Users`, повторный `verify` снова PASS.
   - из VM `curl http://host.lima.internal:8787/` → `Failed to connect ... Couldn't connect to server` (`host.lima.internal` = `192.168.5.2`), то есть `hostLoopback: false` работает; `192.168.0.100:8787` (LAN IP хоста) → `Connection refused` (порт на хосте только `127.0.0.1`).
   - с хоста `curl http://127.0.0.1:8787/` → HTTP 200; `lsof` на хосте: `limactl` слушает `127.0.0.1:8787` и `127.0.0.1:8788` (Lima автоматически пробросил и 8788 из VM — тоже только loopback); `8789` не слушается.
   - хостовый Docker Desktop не участвовал: `docker context show` = `desktop-linux`, в нём остались чужие проекты (`beauty-room-*` и др.); внутри VM их не видно (`docker ps -a` — только `artex-*`).
   - `docker inspect artex-artex-runner-1` в VM: сохранён ожидаемый профиль (`/var/run/docker.sock`, `data/tasks`, `data/egress-audit` rw, `skills` ro; сеть `artex_runner-net`; `read_only=false` — R7.1 не реализован). **Дефект 3:** в ходе живой проверки `verify` завершался с кодом 1 после PASS по 8787 без сообщения — `lsof` возвращает 1, когда слушателей нет, а `set -e`+`pipefail` обрывали скрипт; исправлено (`|| true`), stub `lsof` теперь воспроизводит код 1, добавлен тест.
6. Операционное наблюдение: `limactl stop artex-vm` (graceful) с последующим `limactl start artex-vm` на этой конфигурации (`vz`, Intel) завис на ожидании SSH; `limactl stop --force artex-vm` + `limactl start artex-vm` поднял VM за ~10 с. В `create`/`destroy` перезапуск не используется; при ручном перезапуске — `--force` при необходимости.

Состояние после проверки: VM `artex-vm` **оставлена запущенной** со стеком ARTEX (`dev`-сборка без `.git`; пароль БД случайный, `ANTHROPIC_API_KEY` пуст; реальные секреты владельца не использовались; автономные задачи/наступательные инструменты не запускались). Удалить: `./scripts/artex-vm.sh destroy` (или `--force`).

### Что остаётся UNVERIFIED

- Полный набор канареек и функциональный smoke раздела 5.3 `DOCKER_SOCKET_ISOLATION.md`: создание worker через runner и реальное задание, проверки `ReadonlyRootfs`/`CapDrop`/uid/лимитов worker, egress-блокировки — **не выполнялись** (автономные задачи и наступательные инструменты не запускались).
- Сетевой доступ из VM к LAN-сервисам macOS: проверен только порт 8787 на LAN-IP (refused); сервисы macOS, слушающие LAN-интерфейс, из VM по-прежнему достижимы по сети — это не проверялось и не устраняется `hostLoopback: false`.
- Устойчивость к побегу из гипервизора (`vz`/macOS), уязвимости Docker Engine/Ubuntu, цепочка поставки cloud-образа и Ubuntu-пакетов (версии не закреплены; digest-переменные не использовались).
- Другие версии Lima/macOS и `vmType: qemu` (не проверялись); парсинг `limactl list --json` в `instance_exists` — эвристика.
- Независимое ревью изменений.

### Остаточные риски и совместимость

- **SEC-01 не устранён**: вариант A внедрён на одноразовой VM и проверен ограниченно (`PASS (runtime, limited)`), но независимого ревью и полного smoke раздела 5.3 не было; runner остаётся Tier-0. Остаются: доступ из VM к LAN-сервисам хоста (`hostLoopback: false` блокирует только `host.lima.internal`/loopback — проверено; LAN-IP хоста остаётся достижимым для сервисов, слушающих LAN), уязвимости гипервизора/Docker Desktop/Ubuntu, компрометация самой VM (ключи ARTEX/LLM и данные задач внутри неё), цепочка поставки cloud-образа/Ubuntu-пакетов, а также сам факт, что VM со стеком сейчас запущена на машине владельца (её нужно либо использовать как рабочую, либо удалить `destroy`).
- Совместимость: существующие файлы/поведение ARTEX на Docker Desktop не меняются (проверено: `desktop-linux` и его контейнеры не затронуты); скрипт — opt-in. Внутри VM `install.sh` работает с `DOCKER_HOST_OS=Linux` и rootful Docker из Ubuntu; фактически проверены Docker 29.1.3, Compose 2.40.3, buildx 0.30.1 на Ubuntu 24.04.5, полный `install.sh` (all-docker) прошёл; версия в `.env` — `dev`, т.к. `.git` в VM не копируется. Если владелец уже использует `ARTEX_VM_NAME`, конфликт имён с другими Lima-инстансами даст ошибку `create` (безопасно).
- Если `ARTEX_VM_TYPE=qemu` (macOS < 13.5 или принудительно), `networkOpts.hostLoopback` отсутствует, а `verify` не проверяет сетевую доступность хоста — риск выше; рекомендуется `vz` на macOS 13.5+ (проверено на `vz`).

## 5.2. Этап 2 — R5/R6/R7.1/R7.3: профиль панели, лимиты, гигиена runner, ротация токена

### Доказательство проблемы (исходная ревизия)

- **SEC-05:** в `docker-compose.yml` и `docker-compose.ghcr.yml` сервис `artex` не задавал `user`, `read_only`, `tmpfs`, `cap_drop`, `cap_add` — только `security_opt: no-new-privileges`. Панель работала от root с полным набором Docker capabilities и записываемым rootfs, хотя Helm-чарт (`deploy/helm/artex/templates/panel.yaml`) уже задаёт эталонный профиль.
- **SEC-06:** `postgres`, `artex`, `artex-runner` не имели `pids_limit`, `mem_limit`, `cpus`; в `command` postgres стоял жёсткий `max_wal_size=4GB`.
- **R7.1:** runner не имел `read_only`/`tmpfs` (при этом уже был только в `runner-net` с `cap_drop: ALL`, `cap_add: CHOWN`).
- **R7.3:** `ARTEX_RUNNER_TOKEN` не ротировался скриптом; ручная замена требовала согласованно пересоздать панель и runner.

### Изменённые файлы

- `docker-compose.yml`, `docker-compose.ghcr.yml` — одинаковые блоки для `artex`, `artex-runner`, `postgres`.
- `.env.example` — документированные переменные лимитов (закомментированы, с дефолтами).
- `docs/OPS.md` — раздел «Container security profile and resource limits».
- `scripts/rotate-runner-token.sh` (новый), `scripts/test-rotate-runner-token.sh` (новый).
- `scripts/test-hardening-stage2.sh` (новый).
- `scripts/verify.sh`, `.github/workflows/ci.yml` — подключение новых тестов и shellcheck-списка.

### Что изменено (до → после)

| Сервис | До | После |
|---|---|---|
| `artex` (панель) | root по умолчанию, default caps, writable rootfs, без лимитов | `user: "0:0"` явно (для setuid к 10001), `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, KILL]`, `no-new-privileges`, `pids_limit: 1024`, `mem_limit: 3g`, `cpus: 2.0`; тома `./data`, `./keys`, `./skills` — как раньше |
| `postgres` | без лимитов, `max_wal_size=4GB` | `pids_limit: 256`, `mem_limit: 1g`, `cpus: 1.0`, `max_wal_size=${ARTEX_POSTGRES_MAX_WAL_SIZE:-1GB}` |
| `artex-runner` | `cap_drop: ALL`, `cap_add: CHOWN`, `no-new-privileges`, только `runner-net`, без лимитов, writable rootfs | то же + `read_only: true`, `tmpfs: /tmp`, `pids_limit: 256`, `mem_limit: 512m`, `cpus: 0.5`; по-прежнему без портов и без `./keys`; **read-only/cap_drop/лимиты не изолируют Docker socket (SEC-01)** |

Все лимиты переопределяются в `.env`: `ARTEX_PANEL_MEM_LIMIT`/`ARTEX_PANEL_CPUS`/`ARTEX_PANEL_PIDS_LIMIT`, `ARTEX_POSTGRES_MEM_LIMIT`/`ARTEX_POSTGRES_CPUS`/`ARTEX_POSTGRES_PIDS_LIMIT`/`ARTEX_POSTGRES_MAX_WAL_SIZE`, `ARTEX_RUNNER_MEM_LIMIT`/`ARTEX_RUNNER_CPUS`/`ARTEX_RUNNER_PIDS_LIMIT`. Дефолт памяти панели — 3 GiB (в Helm 4 GiB), чтобы на 6 GiB Lima VM оставался запас для postgres, runner и worker (2 GiB по умолчанию).

`scripts/rotate-runner-token.sh [--env-file PATH] [--no-restart]`: генерирует 64 hex (`openssl`/`python3`), не печатает токен; отказывается работать с symlink, отсутствующим файлом, отсутствующей или дублирующейся строкой `ARTEX_RUNNER_TOKEN=` (файл не меняется); переписывает строку через временный файл `0600` в том же каталоге и атомарный `mv` (итог — `0600`, без бэкапа со старым токеном); если переменная экспортирована в shell — предупреждает и запускает `env -u ARTEX_RUNNER_TOKEN docker compose --env-file <file> up -d artex artex-runner`; при отсутствии `docker` отказывает **до** изменения файла; `--no-restart` только обновляет `.env`, печатает команду перезапуска.

### Синтетические проверки (хост, без запуска контейнеров)

```text
$ bash scripts/test-hardening-stage2.sh
... (70 проверок: YAML обоих compose + docker compose config --format json, дефолты и override через env)
70 passed, 0 failed

$ bash scripts/test-rotate-runner-token.sh
  ok   default: token rotated, .env 0600, other lines kept, both services recreated, token not printed
  ok   --no-restart updates .env without invoking docker
  ok   exported ARTEX_RUNNER_TOKEN is ignored by the restart and warned about
  ok   missing env file is refused
  ok   env file without ARTEX_RUNNER_TOKEN is refused unchanged
  ok   duplicate ARTEX_RUNNER_TOKEN lines are refused unchanged
  ok   symlinked env file is refused
  ok   missing docker fails before changing .env

8 passed, 0 failed
```

`test-hardening-stage2.sh` проверяет для обоих compose-файлов: панель (`user` `0:0`, `read_only`, `/tmp`, `cap_drop [ALL]`, ровно 6 capabilities, `no-new-privileges`, не `privileged`, не в `egress-net`); лимиты у всех трёх сервисов и их `.env`-настраиваемость; `max_wal_size` с дефолтом 1GB и отсутствие `4GB`; отсутствие портов у runner/postgres; runner (`read_only`, `/tmp`, `cap_drop [ALL]`, `cap_add [CHOWN]`, только `runner-net`, `./keys` не монтируется, `runner-net.internal`); отрендеренные значения (`mem_limit` 3221225472/536870912/1073741824 Б, `cpus` 2.0/0.5/1.0, `pids_limit` 1024/256/256, `max_wal_size=1GB`) и применение override (`4g`/`1.5`/`0.25`/`128`/`2GB`). Если `docker compose` CLI недоступен, отрендеренная часть пропускается с `note` (YAML-часть всё равно выполняется); на этой машине и в VM CLI был доступен.

### Проверка на одноразовой Lima VM (2026-12-26, продолжение 5.1) — PASS (runtime, limited)

После `./scripts/artex-vm.sh copy` внутри VM выполнен `docker compose up -d` (пересозданы `artex` и `artex-runner`, postgres перезапущен с новым `command`):

- **Панель:** стартовала, в логах `[isolation] self-test passed`, `[sandbox] ARTEX_SANDBOX=required: connected to artex-runner`, `listening :8787`; `/api/health` → `{"ok":true}`; с хоста `http://127.0.0.1:8787/` → HTTP 200; `scripts/artex-vm.sh verify` → 7/7 PASS.
  `docker inspect`: `user=0:0 ro=true capdrop=[ALL] capadd=[CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID] mem=3221225472 nanocpus=2000000000 pids=1024 tmpfs=map[/tmp:] nnp=[no-new-privileges:true]`; `/sys/fs/cgroup/memory.max` = `3221225472`.
- **Runner:** `docker inspect`: `ro=true tmpfs=map[/tmp:] capdrop=[ALL] capadd=[CAP_CHOWN] mem=536870912 nanocpus=500000000 pids=256 nnp=[no-new-privileges:true]`; `status=healthy`; `memory.max` = `536870912`; `touch /app/x` → `Read-only file system`; `touch /tmp/x` и `touch /app/data/tasks/.probe` — успешно.
- **Postgres:** `mem=1073741824 nanocpus=1000000000 pids=256`; `Cmd` содержит `max_wal_size=1GB`; `healthy`.
- **Принудительное ограничение памяти:** синтетический `docker run --rm --memory=128m --memory-swap=128m --entrypoint python3 artex:local -c 'x=bytearray(300*1024*1024)'` внутри VM завершился с кодом **137** (OOM-kill по cgroup-лимиту 128m; промежуточных контейнеров не осталось). Это подтверждает, что лимиты памяти в этой VM реально применяются; сам memory-hog внутри контейнера панели не запускался.
- **Ротация токена:** `./scripts/rotate-runner-token.sh` внутри `~/artex` VM → `.env` изменился, режим `600`, одна строка `ARTEX_RUNNER_TOKEN=<64 hex>`, в выводе токен замаскирован; panel и runner пересозданы, оба `Up`, runner `healthy`, панель снова `connected to artex-runner`, `/api/health` `{"ok":true}`, с хоста HTTP 200, `verify` 7/7 PASS. Старый токен после этого не принимается, так как оба контейнера пересозданы с новым `.env` (прямой запрос к runner со старым токеном не выполнялся — 8789 не публикуется).

### Что остаётся UNVERIFIED / остаточные риски

- **Функциональный smoke панели под `read_only` + cap-профилем не выполнялся:** проверены только запуск, isolation self-test, `/api/health`, HTTP 200. Создание задачи, работа Playwright/браузера, MCP-серверов, запись артефактов в `./data` и другие сценарии не запускались; если релиз или инструмент пишет вне `/app/data`, `/app/keys`, `/tmp`, он сломается — тогда добавить узкий `tmpfs`/том, а не снимать `read_only`.
- **Лимиты:** memory-hog внутри самой панели/postgres не запускался; проверены cgroup-значения и OOM-kill на отдельном тестовом контейнере. Значения 3g/1g/512m — стартовые (по Helm и под 6 GiB VM); на реальной нагрузке могут потребовать увеличения через `.env`.
- **WAL 1GB:** длительная синтетическая нагрузка на postgres не проверялась; уменьшение WAL безопасно, но учащает checkpoints.
- **`docker-compose.ghcr.yml`:** проверен только `docker compose config` (pull/запуск GHCR-образов не выполнялись); в ghcr-варианте панель не монтирует `skills/` (как и раньше).
- **`rotate-runner-token.sh`:** проверен в VM (пересоздание и health), но без реального вызова runner API со старым/новым токеном; откат — вернуть прежнее значение в `.env` и снова пересоздать контейнеры.
- **SEC-01 не снижается этими изменениями:** `read_only`, `cap_drop`, `pids_limit`/`mem_limit`/`cpus` runner не ограничивают Docker socket; изоляция — только вариант A (`scripts/artex-vm.sh`), см. 5.1.
- `shellcheck` не установлен; CI не запускался (только локальный `bash -n`, `git diff --check`, тесты).

### Совместимость

- Панель: `read_only` — самое заметное изменение для будущих релизов; приложение уже пишет в `/app/data`, `/app/keys`, `/tmp` (проверено запуском). Capabilities взяты из Helm; `user: "0:0"` закрепляет ожидаемое поведение (setuid к 10001 внутри контейнера).
- Лимиты настраиваются через `.env`; старые `.env` без новых переменных работают на дефолтах. Для машины крупнее 6 GiB VM имеет смысл поднять `ARTEX_PANEL_MEM_LIMIT` (Helm: 4Gi).
- `ARTEX_POSTGRES_MAX_WAL_SIZE` по умолчанию `1GB` (было жёстко `4GB`): меньше пиковый диск, чаще checkpoints; вернуть 4GB можно переменной.
- `rotate-runner-token.sh` требует `.env` с ровно одной строкой `ARTEX_RUNNER_TOKEN=`; `openssl` или `python3`; `docker compose` (или `--no-restart`). Скрипт не меняет остальные строки `.env`.

## 6. Регрессионные проверки и ограничения

### 6.1. Что выполнено

- `git diff --check` — без ошибок.
- `bash -n install.sh update.sh scripts/backup.sh scripts/verify.sh scripts/rotate-runner-token.sh scripts/test-hardening-stage1.sh scripts/test-hardening-stage2.sh scripts/test-rotate-runner-token.sh scripts/artex-vm.sh scripts/test-sec01-vm.sh` — все `ok`.
- `docker compose --env-file <синтетика> -f docker-compose.yml config -q` — `OK`; то же для `docker-compose.ghcr.yml` — `OK`.
- `docker compose --env-file .env.example -f docker-compose.yml config -q` — ошибка на пустом `POSTGRES_PASSWORD` (ожидаемо).
- `scripts/test-hardening-stage1.sh` — 23/23; `scripts/test-hardening-stage2.sh` — 70/70; `scripts/test-rotate-runner-token.sh` — 8/8; `scripts/test-sec01-vm.sh` — 83/83 (заглушки `limactl`/`lsof`/`qemu`, без VM/сети); все подключены к `scripts/verify.sh` и к shell-джобе `.github/workflows/ci.yml` (на CI не запускались — только локально на macOS).
- Реальная Lima VM (см. 5.1): `limactl validate` OK; `scripts/artex-vm.sh create` → `copy` → `install.sh` внутри VM (all-docker, образы собраны, стек запущен) → `verify` 7/7 PASS; канарейки 5.1/5.2 — PASS (ограниченно).
- Реальная Lima VM, этап 2 (см. 5.2): обновлённый compose применён в VM (`docker compose up -d`), панель/runner/postgres пересозданы; `docker inspect` подтвердил read-only/caps/лимиты, панель прошла isolation self-test и отвечает 200; cgroup-лимит 128m убил тестовый контейнер с аллокацией 300m (rc=137); `rotate-runner-token.sh` в VM пересоздал panel+runner с новым токеном; `verify` 7/7 PASS. `scripts/test-backup-env.sh`, `scripts/test-runner-token.sh`, `scripts/test-docker-sock.sh`, `scripts/test-rotate-secrets.sh` — проходят (см. выводы выше и `MASTER_PLAN.md`).
- Полный прогон всех `scripts/test-*.sh` на macOS/bash 3.2 (после этапа 2): **14 из 15** проходят; `scripts/test-reset-password.sh` падает на `vars[@]: unbound variable` (строка 39) из-за пустого массива при `set -u` в bash 3.2. Это **воспроизведено на исходном `HEAD`** без наших изменений и к R1–R7 не относится; на bash ≥4.4 тест, вероятно, проходит, но это не проверялось.

### 6.2. Что не выполнялось (UNVERIFIED)

- Сборка образов и запуск контейнеров **на хосте/Docker Desktop** не выполнялись; в фазе 1b они выполнялись **только внутри одноразовой Lima VM** (см. 5.1): `artex`, `artex-runner`, `artex-worker`, `artex-egress-proxy` собраны, `artex`/`runner`/`postgres` запущены и отвечают (панель HTTP 200, runner/postgres healthy).
- Полный `install.sh` (all-docker) прошёл внутри VM; `update.sh` на чистой копии не запускался; `go test ./...` и фронтенд-тесты не запускались (код на Go/TS не менялся).
- Запуск worker через runner с реальным заданием, healthcheck внутри собранного runner под нагрузкой, egress-блокировки — не выполнялись (автономные задачи и наступательные инструменты не запускались).
- Docker Desktop File sharing и изоляция runner варианта B на стенде (`DOCKER_SOCKET_ISOLATION.md`) — не проверялись; вариант A проверен ограниченно (см. 5.1).
- Функциональный smoke панели под `read_only`+caps (создание задачи, Playwright/браузер, MCP, запись артефактов), memory-hog внутри панели/postgres, длительная нагрузка на postgres с WAL 1GB, pull/запуск образов `docker-compose.ghcr.yml` и проверка runner API после ротации токена — UNVERIFIED (см. 5.2).

## 7. Изменённые файлы (фазы 1, 1b, 2)

Исходные/отслеживаемые git файлы:

- `.env.example`
- `INSTALL.md`, `README.md`
- `docs/OPS.md`, `docs/install-video-script.md`
- `docker-compose.yml`, `docker-compose.ghcr.yml`
- `install.sh`, `update.sh`
- `scripts/backup.sh`
- `scripts/verify.sh` (подключение новых тестов)
- `.github/workflows/ci.yml` (подключение новых тестов; shellcheck-список)

Новые файлы:

- `scripts/artex-vm.sh`
- `scripts/rotate-runner-token.sh`
- `scripts/test-hardening-stage1.sh`
- `scripts/test-hardening-stage2.sh`
- `scripts/test-rotate-runner-token.sh`
- `scripts/test-sec01-vm.sh`
- `docs/hardening/OPERATOR_CHECKLIST.md`
- `docs/hardening/FIX_VERIFICATION.md` (этот файл)
- `docs/hardening/DOCKER_SOCKET_ISOLATION.md`
- обновлённые `docs/hardening/{THREAT_MODEL,SECURITY_AUDIT,REMEDIATION_PLAN,VERIFICATION_PLAN,MASTER_PLAN}.md`

Коммиты, push и merge не выполнялись.

## 8. Итог фаз 1, 1b, 2

Исправлены в коде/конфигурации: SEC-02, SEC-03, SEC-08, SEC-12 (с указанными ограничениями проверки), **SEC-05 и SEC-06** (профиль панели и лимиты ресурсов; проверены `docker compose config` и запуском на одноразовой Lima VM — `PASS (config/runtime, limited)`; функциональный smoke панели/нагрузка — UNVERIFIED). Для SEC-01: вариант A (`scripts/artex-vm.sh` + `scripts/test-sec01-vm.sh`, 83/83 синтетических проверок) реализован и проверен на реальной одноразовой Lima VM: `create`/`install`/`verify` PASS + базовые канарейки (`PASS (runtime, limited)`); дополнительно выполнены R7.1 (`read_only`+`tmpfs` runner) и R7.3 (`scripts/rotate-runner-token.sh`, 8/8), проверенные в VM. **SEC-01 остаётся открытым до независимого ревью и полной проверки раздела 5** (worker/egress smoke, LAN-сеть, гипервизор, цепочка поставки). Остаются открытыми: SEC-01, SEC-04, SEC-07, SEC-09, SEC-10, SEC-11, SEC-13, SEC-14, SEC-15, SEC-16. Статус: **READY FOR INDEPENDENT SECURITY REVIEW** (после независимой проверки; до этого ARTEX не объявляется безопасным).

## 9. Этап 3 (Phase 3) — Zero-Configuration Secure Bootstrap (`./artex start`)

- Дата: 2026-12-27.
- Статус: **PHASE 3 IMPLEMENTED — READY FOR INDEPENDENT REVIEW**; SEC-01 остаётся открытым.
- Цель: одна команда `./artex start` для чистой установки и повторного запуска без ручного
  `.env`, без стандартных паролей, без отключения аутентификации PostgreSQL, без ослабления
  R1–R7 и без тяжёлых зависимостей на хосте (только bash 3.2 + стандартные утилиты + Lima).

### 9.1. Что изменено

Новые файлы:

- `artex` — корневой host CLI (`start`, `stop`, `restart`, `update`, `status`, `doctor`, `logs`,
  `backup`, `help`; флаги `--verbose`, `--no-color`). Всегда работает через Lima VM (вариант A,
  `scripts/artex-vm.sh`); на хосте не создаёт и не читает `.env`, не запускает Docker.
- `scripts/lib/artex-common.sh` — bash 3.2-совместимые helper'ы: `stat`-режимы, SHA-256
  (sha256sum/shasum/openssl), CPU/RAM/диск, `shq`, атомарный `mkdir`-lock с pid и stale-detection.
- `scripts/lib/artex-secrets.sh` — генерация/сохранение секретов и `.env`: 32 случайных байта
  (`openssl rand -hex 32` / `python3 secrets.token_hex(32)` / `/dev/urandom`+`od`) в 64 hex;
  запись только в `.env` 0600 внутри VM (scratch-каталог 0700, `mktemp`+`chmod 600`+`mv`);
  отказ на symlink `.env`/`.env.example`, дубли ключей, placeholder-пароль при существующем
  volume БД, невозможность/непроверяемость 0600; существующие валидные секреты сохраняются;
  `.env.example` и несекретные `ARTEX_VERSION`/`ARTEX_REVISION` обновляются отдельно.
- `scripts/artex-bootstrap.sh` — гостевой bootstrap с протоколом
  `ARTEX_STAGE|OK|<stage>|<detail>`, `ARTEX_FAIL|<stage>|<msg>|<recovery>`, `ARTEX_WARN|<msg>`:
  проверка ОС/зависимостей/ресурсов/Docker/Compose/buildx/curl, guard от host-монтирований,
  секреты, fingerprint сборки (`~/.artex/build.hash`, 0600, пишется только после успешной
  сборки; при совпадении и наличии всех 4 образов сборка пропускается), compose build/up или
  restart, ожидание healthy/running и внутреннего `/api/ready`.
- `scripts/artex-doctor-guest.sh` — гостевой `doctor` (`ARTEX_CHECK|STATUS|LABEL|DETAIL|RECOVERY`):
  Docker/Compose/buildx, `.env` 0600, секреты заданы (без печати значений), 4 образа, статусы
  сервисов, `/api/ready`, диск VM, lock-файлы.
- `scripts/test-phase3-secrets.sh` — unit-тесты секретов (70 проверок).
- `scripts/test-phase3-bootstrap.sh` — mock-тесты bootstrap с заглушками `docker`/`curl`/
  `findmnt`/`uname` (101 проверка): clean install, идемпотентность, сохранение секретов/БД,
  build skip/rebuild, ошибки build/up/readiness, отсутствие Docker, недоступный Docker,
  host mount, некорректный `COMPOSE_PROJECT_NAME`, дубли в `.env`, существующая БД без `.env`
  или с placeholder-паролем, отказ `chmod 0600`, lock busy/stale, human-mode, отсутствие утечек
  секретов в stdout/stderr/логах/argv.
- `scripts/test-phase3-cli.sh` — mock-тесты host CLI с заглушками `limactl`/`curl`/`lsof`/
  `uname`/`sw_vers`/`sysctl`/`git`/`nproc`/`brew` (245 проверок): help/usage/валидация,
  preflight (ОС, архитектура, CPU, RAM, диск, старая macOS, отсутствие Lima и consent-prompt
  на PTY), порты (чужой процесс, non-loopback, limactl на stopped VM, появление non-loopback
  после старта), fresh/stopped VM, relay `ARTEX_FAIL`/`ARTEX_WARN`, unstructured crash,
  host readiness, параллельный `start` и stale-lock, `restart`/`update`/`stop`/`status`/
  `logs`/`backup`/`doctor`, `--verbose`/`--no-color`, инварианты секретов и прав.
- `scripts/test-phase3-vm.sh` — real-VM E2E (opt-in `ARTEX_E2E_VM=1`, одноразовая VM
  `ARTEX_E2E_VM_NAME`, по умолчанию `artex-e2e`, автоматически уничтожается; отказывается
  работать с `artex-vm` и при занятом порте 8787); в CI не запускается и печатает `SKIPPED`.

Изменённые файлы:

- `scripts/artex-vm.sh` — `copy` дополнительно исключает `bin` и `.env.*` (кроме `.env.example`);
  сохраняет mtime при копировании и не использует `tar -xmf`, чтобы fingerprint сборки не менялся
  от повторного `copy`;
- `install.sh`, `update.sh`, `start.sh` — локальная сборка/запуск используют `bin/artex`
  (конфликт имени корневого launcher'а `artex`); `ARTEX_BIN`/`./bin/artex`/`./artex`;
- `.gitignore` (`/artex` → `/bin/`), `.dockerignore` (`/bin`), `scripts/verify.sh` и
  `.github/workflows/ci.yml` — новые файлы в shellcheck и шаги тестов Phase 3 (real-VM шаг
  печатает SKIPPED);
- `README.md` — quickstart в две команды (`git clone https://github.com/DemonOfEnd/ARTEX-Hardened.git`;
  `cd ARTEX-Hardened && ./artex start`), команды, требования, секреты, восстановление; ручные
  установки перенесены в `Advanced Configuration`;
- `docs/OPS.md` — `./artex start` как основной путь, ручной Docker — advanced, backup/restore
  внутри VM;
- `docs/hardening/DOCKER_SOCKET_ISOLATION.md`, `docs/hardening/MASTER_PLAN.md` — Phase 3 как
  путь по умолчанию к варианту A; SEC-01 не закрывается.

### 9.2. Как обеспечены требования

- **Секреты:** генерируются только при первой инициализации (или если место пустое/небезопасное
  для Runner Token), 32 случайных байта до кодирования, только внутри VM, файл `.env` 0600;
  на хосте `.env` не создаётся; значения не печатаются, не передаются в argv или compose
  environment wrapper'а (`env -u POSTGRES_PASSWORD -u ARTEX_RUNNER_TOKEN ... docker compose` —
  единственный источник `.env`); при невозможности выставить/проверить 0600 bootstrap падает;
  существующий `.env`/`pgdata` сохраняются, при существующей БД без валидного пароля bootstrap
  отказывается генерировать новый пароль; аутентификация PostgreSQL не отключалась.
- **Идемпотентность:** повторный `./artex start` не перегенерирует секреты, не удаляет тома/БД,
  не пересоздаёт VM; сборка пропускается при совпадении fingerprint и наличии 4 образов;
  `stop` останавливает сервисы и VM, сохраняя данные; `restart`/`update` не трогают секреты и
  тома; успех сообщается только после `/api/ready`, проверенного с хоста.
- **Блокировки:** host lock `${XDG_STATE_HOME:-~/.local/state}/artex/<vm>.lock` и гостевой
  `~/.artex/bootstrap.lock` (атомарный `mkdir`, pid, stale-detection, таймаут); параллельный
  `start` получает понятную ошибку и не запускает второй bootstrap.
- **Ошибки/UX:** прогресс `[OK] System requirements` … `[OK] Application readiness`;
  финальная строка `ARTEX is ready. http://127.0.0.1:8787`; ошибки `[FAIL] <stage>: <msg>` +
  `stage:` + `recovery:`; Docker/build/sync вывод скрыт без `--verbose`; `--no-color`.
- **Безопасность хоста:** готовый CLI bash 3.2; на хосте только стандартные утилиты + Lima;
  единственная устанавливаемая зависимость (Lima через Homebrew) — только по явному `y` на
  интерактивном TTY; non-TTY завершается ошибкой с инструкцией; проверка, что 8787/8788 слушает
  только loopback и только `limactl`; VM создаётся с `mounts: []`.

### 9.3. Фактические результаты проверок

| Проверка | Результат |
|---|---|
| `scripts/test-phase3-secrets.sh` (unit) | **70 passed, 0 failed** |
| `scripts/test-phase3-bootstrap.sh` (mock `docker`/`curl`/`findmnt`/`uname`) | **101 passed, 0 failed** |
| `scripts/test-phase3-cli.sh` (mock host tools, включая parallel/pty) | **245 passed, 0 failed, 0 skipped** |
| `scripts/test-phase3-vm.sh` без `ARTEX_E2E_VM` (CI) | `SKIPPED`, exit 0 |
| Реальная чистая VM `artex-e2e` (см. 9.4) | clean install подтверждён вручную (2 host-вызова из-за таймаута сборки); lifecycle-проверки 62/63, единственный FAIL — баг BSD grep в тесте, исправлен и перепроверен |
| `scripts/test-hardening-stage1.sh` | 23 passed |
| `scripts/test-hardening-stage2.sh` | 70 passed |
| `scripts/test-sec01-vm.sh` | 83 passed |
| `scripts/test-docker-sock.sh` | 47 passed |
| `scripts/test-runner-token.sh` | 27 passed |
| `scripts/test-rotate-runner-token.sh` | 8 passed |
| `scripts/test-rotate-secrets.sh`, `test-backup-env.sh`, `test-verify.sh`, `test-start-sh.sh`, `test-build-packaging.sh`, `test-extract-changelog-section.sh`, `test-bot-mention.sh` | PASS (все) |
| `shellcheck -S warning` по всему списку CI (включая все новые файлы) | **pass, 0 warnings** (локально shellcheck 0.10.0) |
| `bash -n` всех новых/изменённых shell-скриптов | pass |
| `git diff --check` | pass |
| `scripts/test-reset-password.sh` на macOS bash 3.2 | падает как и на исходном `HEAD` (unbound array; не относится к Phase 3) |
| `scripts/verify.sh --go-only` (локально, Go 1.27.5, macOS) | gofmt: `traffic/wire.go` (файл не менялся с базовой ревизии); `traffic` тест `TestRecordWireExchangeRefusesBlobFailure`: FAIL. Go-код в Phase 3 не менялся; проверить по CI |

### 9.4. Реальные проверки на Lima VM

**Существующая VM `artex-vm` (Lima 2.3.2 `vz`, Ubuntu 24.04.5, Docker 29.1.3, Compose
2.40.3, 3 CPU / 6 GiB / 30 GiB):**

- `./artex start` (первый запуск после обновления кода): все 4 образа пересобраны (3m05s),
  существующий `.env` сохранён (0600, секреты не перегенерированы; в `.env` добавлены
  несекретные `ARTEX_VERSION`/`ARTEX_REVISION`), том `artex_pgdata` и маркерная строка
  `phase3-kept` в PostgreSQL сохранены; итог `ARTEX is ready. http://127.0.0.1:8787`
  (readiness проверен с хоста).
- Повторный `./artex start`: `Container images (up to date (build skipped))`, `.env` побайтно
  не изменился (`sha256` до/после совпал), маркер и том сохранены, 29s.
- `./artex doctor`: `24 ok, 0 warning(s), 0 failure(s)`; проверены host/Lima/CPU/RAM/диск/порты
  (только `limactl` на loopback), VM isolation, гостевые сервисы и `/api/ready` с хоста.
- `./artex logs --tail 2 artex`, `./artex logs --build`: работают.
- `./artex restart`: `compose restart`, сборка пропущена, готовность подтверждена с хоста.
- `./artex backup`: создан `backups/artex-db-20261227T130621Z.sql.gz` (92K), ротация 14, 0600.
- `./artex stop` → `status` (`VM: artex-vm (Stopped)`, `ARTEX: not running`) → `doctor`
  (`[WARN] Isolated VM: VM artex-vm is not running (status: Stopped)`, `0 failure(s)`, rc=0).
- `./artex start` после `stop`: VM запущена, `.env`/том/маркер сохранены, сборка пропущена,
  готовность подтверждена с хоста.
- Параллельный запуск: пока первый `./artex start` держал host lock, второй с
  `ARTEX_LOCK_TIMEOUT=0` завершился `[FAIL] Bootstrap lock: ...` (rc=1) без запуска второго
  bootstrap; первый завершился успешно, lock освобождён.
- `./artex update`: пересборка образов (27s, Docker cache) и пересоздание сервисов; `.env`
  не изменился, маркер `phase3-kept` и том сохранены; `doctor` — `24 ok, 0 failure(s)`.
- Найденные и исправленные в ходе реального прогона дефекты:
  1. гонка при получении кода выхода гостевого bootstrap/doctor через process substitution
     (иногда код пустой) — исправлено явным маркером `ARTEX_EXIT`/`ARTEX_DOCTOR_RC` в потоке;
  2. fingerprint сборки менялся после каждого `copy`, потому что гостевой `tar -xmf` сбрасывал
     mtime файлов, а tar-поток включает mtime → `./artex start` каждый раз пересобирал образы;
     исправлено сохранением mtime при `copy` (без `-m`), после чего повторный `start` стабильно
     пропускает сборку. (Fingerprint по-прежнему меняется при реальном изменении файлов
     checkout — это безопасное направление: лишняя пересборка вместо устаревших образов.)

**Чистая установка на одноразовой VM (real E2E, `scripts/test-phase3-vm.sh`):**

- Одноразовая VM `artex-e2e` (Lima 2.3.2 `vz`, Ubuntu 24.04, 3 CPU / 6 GiB / 30 GiB), изолированные
  `XDG_STATE_HOME`/`XDG_CONFIG_HOME`, `NO_COLOR=1`, запуск с `--verbose`:
  - первый `./artex start` на «холодной» VM дошёл до `[OK] Secrets (generated in .env (mode 0600;
    secrets never printed))` и приступил к сборке образов. Сборка `artex:local` (7.5 GB; внутри
    `bbot -y --install-all-deps`) на этой VM заняла около двух часов и превысила 3600-секундный
    таймаут моей оболочки: harness убил host-процесс, но гостевой `docker compose build` в VM
    продолжился и собрал все 4 образа (`artex:local` 7.51 GB, `artex-runner:local` 146 MB,
    `artex-worker:local` 701 MB, `artex-egress-proxy:local` 137 MB). Осиротевший гостевой
    bootstrap (от убитой SSH-сессии) удерживал гостевой lock и был заблокирован на записи
    build-вывода в мёртвый канал; он был завершён вручную (только на этой одноразовой VM).
  - следующий `./artex start` обнаружил stale-lock, сохранил ранее сгенерированный `.env` 0600
    (`[OK] Secrets (existing .env preserved (mode 0600; secrets not regenerated))`), выполнил
    сборку из кэша (`[OK] Container images (built from this checkout (4 images))`), поднял
    сервисы и дошёл до `[OK] Application readiness (http://127.0.0.1:8787/api/ready -> ready
    (verified from host))` и `ARTEX is ready. http://127.0.0.1:8787` (4 минуты). Т.е. чистая
    установка на новой VM выполнена и подтверждена, но одним непрерывным вызовом
    `scripts/test-phase3-vm.sh` она не прогонялась из-за описанного таймаута сборки.
  - `scripts/test-phase3-vm.sh` отказывается переиспользовать существующую VM, поэтому
    оставшиеся lifecycle-проверки были прогнаны на этой же чистой VM временным «resume»-вариантом
    скрипта (не входит в репозиторий) через реальный host CLI: **62 passed, 1 failed**. Провал —
    баг переносимости самого теста: `grep -v` с BRE-альтернацией `\|` не работает в macOS BSD
    grep и не отфильтровал строку `limactl 127.0.0.1:8787`. Исправлено на `grep -vE`
    (`scripts/test-phase3-vm.sh`), исправленная проверка вручную подтверждена на реальном
    listener'е (`limactl 127.0.0.1:8787`).
  - Пройденные проверки на чистой VM: `.env` 0600, оба секрета 64 hex и различны, нет host-mounts,
    Lima-конфиг `mounts: []`, наличие тома `pgdata`, маркерная строка в БД; повторный `start`
    (секреты сохранены, `.env` побайтно не изменён, сборка пропущена, маркер жив); `status`
    (контейнеры + readiness с хоста), `doctor` (изоляция, сервисы healthy, readiness, 0 failure);
    `logs --tail 10 artex`, `logs --build`; `restart` (compose restart, без сборки, маркер жив);
    `backup` (дамп `0600` в VM); `stop` (VM Stopped, не удалена) → `start` (секреты/том/маркер
    сохранены, readiness с хоста); `update` (пересборка 4 образов + recreate, `.env`/том/маркер
    сохранены); `doctor` после `update`; гигиена секретов (host `.env` отсутствует, в host-выводе
    и state-логах нет ни пароля, ни токена, host-state не содержит `.env`).
  - Наблюдение/остаточный риск: первый холодный build на новой VM очень долгий (≈2 ч на Intel VM
    с холодным кэшем; сеть + `bbot -y --install-all-deps`); без `--verbose` стадия `Container
    images` не показывает прогресс до завершения. При убийстве host-процесса во время сборки
    гостевой bootstrap может продолжать работу и удерживать lock до завершения; следующий
    `./artex start` ждёт освобождения lock (до `ARTEX_LOCK_TIMEOUT`, по умолчанию 600 с) и затем
    продолжает. Это безопасно (два bootstrap одновременно не идут), но прерывание лучше делать
    штатно (Ctrl-C/дождаться завершения).

### 9.5. Остаточные риски и UNVERIFIED

- **SEC-01 остаётся открытым.** Phase 3 автоматизирует и делает путём по умолчанию вариант A
  (Lima VM без host-mounts, свой Docker), но не доказывает устранение риска: устойчивость
  гипервизора, доступность LAN-сервисов macOS из VM, цепочка поставки cloud-образа Ubuntu и
  пакетов Docker, а также полный worker/egress smoke — по-прежнему вне проверенного объёма.
- **Чистая установка / E2E:** выполнена на реальной одноразовой VM `artex-e2e` (см. 9.4), но
  `scripts/test-phase3-vm.sh` одним непрерывным вызовом от начала до конца не прогонялся
  (первый холодный build ≈2 ч превысил таймаут harness). После исправления BSD-grep бага в тесте
  полный однократный прогон `ARTEX_E2E_VM=1 ./scripts/test-phase3-vm.sh` на новой VM —
  **UNVERIFIED** (требует ~2 ч и ~30 GiB).
- **Linux-хост (реальный KVM/QEMU) и macOS arm64 / QEMU-режим:** не проверялись на реальном
  железе; покрыты mock-тестами (Linux-совместимые команды, stub `uname`/`sysctl`/`nproc`/`sw_vers`).
  CI выполняет unit/mock-тесты на `ubuntu-latest`, но не поднимает Lima VM.
- **Установка Lima через Homebrew:** интерактивный consent проверен на PTY с заглушкой `brew`
  (реальный `brew install lima` не запускался; Lima уже установлена на хосте).
- **Реальные секреты владельца:** не читались и не использовались; на существующей VM
  использовались только уже созданные синтетические секреты этой VM; на одноразовой VM —
  сгенерированные bootstrap'ом. В отчёт значения не копировались.
- **Остаточные UNVERIFIED предыдущих этапов** (worker/egress smoke, функциональный smoke панели
  под `read_only`+caps, memory-hog в панели/postgres, длительная нагрузка postgres с WAL 1GB,
  GHCR pull/запуск, LAN-сервисы macOS, гипервизор, цепочка поставки) сохраняются.
- **`scripts/verify.sh --go-only`:** локально падают `gofmt` на `traffic/wire.go` и тест
  `traffic` (файлы Go не изменялись в Phase 3; см. 9.3). Полный `scripts/verify.sh` (web-часть,
  `npm ci`) локально не запускался; CI — источник истины.

### 9.6. Итог Phase 3

**PHASE 3 IMPLEMENTED — READY FOR INDEPENDENT REVIEW.** Единая команда `./artex start`
реализована, покрыта unit/mock/real-VM тестами и подключена к `scripts/verify.sh` и CI;
SEC-01 остаётся открытым, независимое ревью и проверки раздела 5 не заменяются этой фазой.
