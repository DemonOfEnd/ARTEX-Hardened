# ARTEX-Hardened — операторский чек-лист для macOS / Docker Desktop

Назначение: быстрые проверки и действия владельца на его машине **без запуска автономных задач, наступательных инструментов, LLM API и без чтения реальных секретов в чат/логи**. Чек-лист дополняет `REMEDIATION_PLAN.md` (шаг R4) и `DOCKER_SOCKET_ISOLATION.md`; он не заменяет независимый аудит.

## 1. Секреты и файлы на хосте

- [ ] `.env` доступен только владельцу: `stat -f '%Lp %Su:%Sg %N' .env` → `600 <вы>:<группа> .env`. Если режим шире — `chmod 600 .env` (обновлённые `install.sh`/`update.sh` делают это сами).
- [ ] `config.json` — `600`; `keys/` — `700`, файлы внутри — `600` (`stat -f '%Lp' keys keys/*`).
- [ ] `backups/` — `700`, дампы/архивы — `600`: `stat -f '%Lp' backups backups/artex-* 2>/dev/null`. `scripts/backup.sh` теперь выставляет это сам, но старые бэкапы могли остаться `644`.
- [ ] Резервные копии не лежат в облачной синхронизации (iCloud Drive, Dropbox, Google Drive, OneDrive) и не пересылаются в мессенджеры: в дампе БД есть сессии, настройки и данные задач.
- [ ] `.env` и `backups/` не коммитятся в git и не попадают в архив проекта/скриншоты/чаты.
- [ ] `POSTGRES_PASSWORD` не пустой и не равен `change-me-please`; при обновлении старый `.env` с `change-me-please` будет отклонён — задайте новый пароль (`openssl rand -base64 24`) и пересоздайте/обновите пароль в БД по инструкции проекта.
- [ ] `reset-password.sh` предпочтительно запускать в интерактивном режиме (без `-p`, чтобы пароль не попал в историю shell и список процессов).
- [ ] `docker inspect`/`docker compose config`/логи не публикуются: в env контейнеров и конфиге видны секреты (см. SEC-16). При передаче диагностики заменяйте значения на `<redacted>`.

## 2. Доступ к панели и runner

- [ ] В `.env`: `ARTEX_BIND_ADDR=127.0.0.1` (не `0.0.0.0`), если нет отдельного reverse proxy с TLS.
- [ ] Панель доступна только с localhost/через SSH-туннель; порт `8789` (runner) нигде не опубликован:
  ```bash
  docker compose config | grep -nE 'published|8789|8787|ARTEX_BIND_ADDR'
  ```
  В выводе не должно быть `8789` с `published`, а `8787` не должен слушать внешний интерфейс без осознанного решения.
- [ ] `ARTEX_RUNNER_TOKEN` — случайный (≥32 байт), хранится только в `.env` (`chmod 600`), не выводится в терминал/логи/healthcheck. Healthcheck после R3 передаёт его через stdin; при `docker inspect` токен всё ещё виден в env — это ожидаемо для Docker и отмечено как SEC-16.
- [ ] После обновлений и перед долгим запуском: `docker compose config -q` (оба compose-файла) завершается без ошибок; синтетический тест `bash scripts/test-hardening-stage1.sh` проходит.

## 3. Docker Desktop и границы изоляции

- [ ] Открыть Docker Desktop → Settings → Resources → File sharing и записать фактический список. **Не оставлять** широкий `/Users`/домашний каталог, если ARTEX не изолирован в отдельной VM: скомпрометированный runner с Docker socket сможет смонтировать любой расшаренный каталог (включая `~/.ssh`, `~/.aws`, `~/.docker`, `~/Documents`).
- [ ] Для рабочей ARTEX предпочтительна отдельная лёгкая Linux-VM/контекст только для ARTEX с минимальным набором расшаренных каталогов; временная мера — сузить File sharing до каталогов данных ARTEX, не включая `.env` и личные каталоги (см. `DOCKER_SOCKET_ISOLATION.md`). Помнить: отдельный `COMPOSE_PROJECT_NAME`/`-p` и `read_only` **не** изолируют Docker socket.
- [ ] **Вариант A (реализован в `scripts/artex-vm.sh`, проверен 2026-12-26 на реальной одноразовой Lima 2.3.2 VM: `create`/`install`/`verify` 7/7 PASS + базовые канарейки — `PASS (runtime, limited)`):** отдельная Lima VM `artex-vm` с `mounts: []`, своим Docker Engine и портом 8787 только на loopback. Docker Desktop в контуре ARTEX не участвует. Установка и порядок действий владельцем:
  ```bash
  brew install lima                      # + brew install qemu, если vmType qemu (macOS < 13.5)
  ./scripts/artex-vm.sh render           # проверить YAML: mounts: [], cpus/memory/disk, нет хостовых путей
  ./scripts/artex-vm.sh create           # скачает Ubuntu cloud image и поставит Docker внутри VM
  ./scripts/artex-vm.sh install          # копирует checkout без .env/backups/keys/data/config.json/.git и запускает ./install.sh в VM
  ./scripts/artex-vm.sh verify           # нет host-монтирований и /Users, контекст default, daemon не docker-desktop, 8787 только loopback, 8789 закрыт
  ```
  Пока стек не запущен внутри VM, `verify` ожидает только отсутствие контейнеров/слушателей 8787 — это не PASS изоляции; фиксируйте вывод `verify` **после** `install`/запуска. Найденные на реальном прогоне грабли: (1) первая SSH-сессия Lima может не видеть группу `docker` — `create` теперь пересоздаёт сессию и ждёт `docker info`; (2) `copy` исключает только верхнеуровневые `data/`, `keys/` и т.п. (вложенные `knowledge/data/*.json` обязательны для сборки); (3) на этой машине `limactl stop artex-vm && limactl start artex-vm` однажды завис на ожидании SSH — помогло `limactl stop --force artex-vm` + `limactl start --tty=false artex-vm`. Дополнительно вручную: проверить, что runner-socket внутри VM не даёт смонтировать хостовые каталоги (канарейка на `/Users` — пусто), и что из VM недоступны loopback/LAN-сервисы macOS (раздел 5 `DOCKER_SOCKET_ISOLATION.md`). `verify` не заменяет эти проверки и не доказывает устранение SEC-01. `ARTEX_VM_AMD64_SHA256`/`ARTEX_VM_ARM64_SHA256` позволяют закрепить digest образа (сверить с `SHA256SUMS` Ubuntu), `ARTEX_VM_CPUS`/`ARTEX_VM_MEMORY_GIB`/`ARTEX_VM_DISK_GIB` — сузить ресурсы (по умолчанию 3 / 6 GiB / 30 GiB под 4 ядра / 16 GB RAM).
- [ ] В VM `artex-vm`: `.env`, `keys/`, `data/`, PostgreSQL и бэкапы живут на диске VM. После стендового прогона 2026-12-26 VM `artex-vm` оставлена запущенной со `dev`-стеком (случайный пароль БД, пустой `ANTHROPIC_API_KEY`); решите, использовать её как рабочую или удалить `./scripts/artex-vm.sh destroy`. Не копировать туда `~/.ssh`, `~/.aws`, `~/.docker`, личные файлы и `.env` с хоста. `./scripts/artex-vm.sh destroy` удаляет VM вместе с ними (спрашивает подтверждение; `--force` — без вопроса). Перед удалением сделать `backup.sh` внутри VM и вынести архив с правами `600`.
- [ ] В Docker Desktop нет других проектов/контейнеров/томов, которые недопустимо показывать ARTEX-контуру; при необходимости — отдельный Docker context/VM.
- [ ] Не публиковать Docker API наружу и не включать «Expose daemon on tcp://localhost:2375 without TLS».
- [ ] Регулярно обновлять Docker Desktop (обновления безопасности VM/гипервизора/File sharing), но перед обновлением проверять, что File sharing не расширился.
- [ ] Не включать `docker-compose.egress.yml` на основной машине без необходимости: на Linux это host netns + `NET_ADMIN`/`NET_RAW`; на macOS изменения iptables/ipset идут внутри Linux-VM Docker Desktop, а не в firewall macOS, но дают контроль над сетью VM. Для экспериментов — только одноразовая ВМ.
- [ ] `docker-compose.bench.yml` не использовать: в репозитории нет `Dockerfile.bench`/каталога `bench/`; compose-файл использует host network (SEC-15).

## 4. Ресурсы (4 ядра / 16 GB RAM)

- [ ] Следить за потреблением: `docker stats --no-stream` (панель, postgres, runner, worker). С фазы 2 (R6) compose задаёт лимиты: панель 3 GiB / 2 CPU / 1024 pids, postgres 1 GiB / 1 CPU / 256 pids (WAL 1GB), runner 512 MiB / 0.5 CPU / 256 pids; значения переопределяются в `.env` (`ARTEX_PANEL_*`, `ARTEX_POSTGRES_*`, `ARTEX_RUNNER_*`, `ARTEX_POSTGRES_MAX_WAL_SIZE`) — на машине крупнее 6 GiB VM их можно поднять. Лимит панели/runner не заменяет изоляцию Docker socket (SEC-01) и не ограничивает worker (у него свой `ARTEX_WORKER_MEMORY_MIB`, по умолчанию 2 GiB).
- [ ] Панель в compose (фаза 2, R5) работает с `read_only: true`, `tmpfs: /tmp`, `cap_drop: ALL` и только 6 capabilities из Helm (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETUID`, `SETGID`, `KILL`), `user: "0:0"` — как в Helm. Если после обновления панель не стартует или не может записать что-то вне `/app/data`, `/app/keys`, `/tmp`, не снимайте `read_only`/`cap_drop` без разбора: найдите путь записи и добавьте узкий `tmpfs`/том (см. `docs/OPS.md`, «Container security profile and resource limits»).
- [ ] Токен runner (`ARTEX_RUNNER_TOKEN`) ротируется командой `./scripts/rotate-runner-token.sh` (в `.env`/каталоге проекта): скрипт генерирует новый 64-hex токен, атомарно переписывает `.env` (режим 0600) и пересоздаёт панель и runner. `--no-restart` — только обновить файл; `--env-file PATH` — другой env-файл. Токен не печатается; старый перестаёт действовать после пересоздания обоих контейнеров.
- [ ] В Docker Desktop → Settings → Resources ограничить память/CPU VM разумным значением (например, 6–8 GB / 3–4 CPU), оставив запас macOS и другим проектам; не запускать одновременно тяжёлые сборки и задачи.
- [ ] Ограничивать `--keep`/частоту `scripts/backup.sh`, следить за размером `backups/`, `data/`, томов PostgreSQL и логов (`docker compose logs --tail`).

## 5. Обновления и цепочка поставки (до реализации R9–R12)

- [ ] Не запускать `install.sh`/`update.sh` на рабочей установке без резервной копии и проверки диффа: сейчас `update.sh` делает `git pull --ff-only` и пересобирает образы без проверки подписи (SEC-09), а `install.sh` на Linux может использовать `curl get.docker.com | sh` (SEC-04).
- [ ] Для GHCR-образов (`docker-compose.ghcr.yml`) помнить: тег `0.7.1`/`ARTEX_IMAGE_TAG` — изменяемая ссылка; digest-пиннинг (R11) ещё не внедрён, а digest сам по себе не доказывает доверенность издателя.
- [ ] Не использовать непроверенные сторонние образы/плагины/MCP-серверы в `ARTEX_WORKER_EXTRA_BINDS`, `ARTEX_WORKER_EXTRA_BIND_ROOTS` и sidecar-профилях; это расширяет доступ к файлам/сети хоста.
- [ ] После каждого обновления: проверить `git diff` (не ослаблены ли `cap_drop`, `no-new-privileges`, `internal: true`, Landlock/egress), запустить `bash scripts/test-hardening-stage1.sh`, `docker compose config -q` и только затем `up -d`.

## 6. Быстрая диагностика (без раскрытия секретов)

```bash
# Права (macOS)
stat -f '%Lp %Su:%Sg %N' .env config.json keys backups 2>/dev/null

# Compose валиден? (значения из .env не печатать в чат)
docker compose config -q && echo "compose ok"
docker compose -f docker-compose.ghcr.yml config -q && echo "ghcr compose ok"

# Регрессия этапов 1–2 и инструмента изоляции (заглушки, без VM/сети; не заменяет verify на живой VM)
bash scripts/test-hardening-stage1.sh
bash scripts/test-hardening-stage2.sh   # профиль панели/лимиты через YAML и docker compose config
bash scripts/test-rotate-runner-token.sh
bash scripts/test-sec01-vm.sh
./scripts/artex-vm.sh verify            # только при запущенной VM со стеком

# Lima VM варианта A (если установлена)
./scripts/artex-vm.sh status
./scripts/artex-vm.sh verify

# Что реально опубликовано (без вывода env)
docker compose config | grep -nE 'published|host_ip|ports:' || true
```

Если `docker compose config` падает с `required variable POSTGRES_PASSWORD is missing a value` — в `.env` пустой пароль; задайте случайный (`openssl rand -base64 24`) и повторите. Если `install.sh`/`update.sh` пишет про `change-me-please` — замените значение в `.env`; это защита от старого примера, а не ошибка скрипта.
