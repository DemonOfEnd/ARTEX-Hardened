# ARTEX-Hardened — отчёт защитного аудита

- Репозиторий: `https://github.com/DemonOfEnd/ARTEX-Hardened`
- Ревизия: `fbcf8cb44da71d3f8746ddcc95188c3c02a7ab2b` (`main`, 2026-12-25)
- Копия для аудита: `/Users/artyemkafafi/Documents/artex-hardened-audit/repo`
- Режим: первичный аудит — статический. В фазе 1 выполнены локальные проверки скриптов/конфигурации на синтетике (временные каталоги, заглушки docker/psql, локальный loopback-сервер) и правки этапа 1; в фазе 1b реализован инструмент варианта A для SEC-01 (`scripts/artex-vm.sh`), проверенный синтетическим тестом с заглушками `limactl`/`lsof`/`qemu` (83/83) и на реальной одноразовой Lima VM 2.3.2 (`vz`, Ubuntu 24.04.5): `create` → `copy` → `install.sh` (all-docker) → `verify` 7/7 PASS + базовые канарейки (`PASS (runtime, limited)`); в фазе 2 (этап 2) реализованы R5 (профиль панели), R6 (лимиты ресурсов), R7.1 (`read_only` runner) и R7.3 (`scripts/rotate-runner-token.sh`) и проверены `docker compose config` + запуском на той же одноразовой VM (`PASS (config/runtime, limited)`; функциональный smoke панели/нагрузка не выполнялись). На Docker Desktop хоста контейнеры не собирались и не запускались; автономные задачи, наступательные инструменты, LLM API и внешние цели не использовались; реальные секреты владельца не читались. Оригинальная установка ARTEX не затрагивалась.
- Связанные документы: `THREAT_MODEL.md`, `REMEDIATION_PLAN.md`, `VERIFICATION_PLAN.md`, `MASTER_PLAN.md`, `FIX_VERIFICATION.md`, `DOCKER_SOCKET_ISOLATION.md`, `OPERATOR_CHECKLIST.md`.
- **Ссылки на строки** в разделе 3 — на исходную ревизию `fbcf8cb` (если не указано «после R#»); фактические результаты и новые строки изменённых файлов — в `FIX_VERIFICATION.md`.

## 1. Резюме

**Классификация находок после повторной проверки.** Все 16 находок — это **подтверждённые небезопасные настройки/условия риска** (Confirmed по коду/конфигурации), а не доказанные эксплуатируемые уязвимости: эксплойты не запускались, доказательств практической эксплуатации нет. Отклонённых находок нет; SEC-07 (digest) не считается доказательством доверенности издателя, SEC-05/06/12 — не доказательство эксплуатации. Ниже для каждой находки указано условие, при котором риск реализуется, и что именно подтверждено статически.

**Окружение владельца (macOS Intel, Docker Desktop, 4 ядра / 16 GB RAM).** На macOS Docker Desktop работает через Linux-VM: «root в контейнере» — это root в VM, а не в macOS, но Docker Desktop по умолчанию расшаривает в VM каталоги пользователя (`/Users`, `/Volumes`), поэтому компрометация runner с Docker socket даёт контроль над VM, всеми контейнерами/томами и доступ к расшаренным личным файлам. Права `.env`/бэкапов на macOS защищают от других локальных пользователей и процессов macOS. `network_mode: host` и iptables в `egress-guard` на Docker Desktop относятся к Linux-VM и её netns, а не к firewall macOS (see SEC-13). Ограничения памяти/CPU в compose помогают не выесть 16 GB RAM и диск VM.

| Показатель | Значение |
|---|---|
| Файлов непосредственно изучено | 53 (29 полностью, 24 частично/целевым grep) |
| Репозиторий целиком | 2600 tracked-файлов; аудит выборочный по областям задания |
| Подтверждённых находок (Confirmed) | 16 |
| High | 1 |
| Medium | 9 |
| Low | 4 |
| Informational | 2 |
| Непроверенные области | см. раздел 6 |
| Статус | **READY FOR INDEPENDENT SECURITY REVIEW** |

Главный вывод: архитектура уже содержит сильные защитные механизмы (см. раздел 4), и большинство находок — не «дыры» в коде панели, а **ослабленные края периметра вокруг уже жёстко изолированных worker-контейнеров**:

1. **`artex-runner` — доверенная точка с доступом к Docker socket и запуском от root.** Это неизбежно для его функции, но при компрометации даёт root-эквивалент на Linux-хосте и контроль над Docker Desktop VM + общими файлами хоста. Это риск №1.
2. **Секреты и бэкапы на хосте** создаются с обычным umask (`0644` при типичном `022`): `.env`, дампы БД. Слабый дефолт `POSTGRES_PASSWORD=change-me-please` принимается compose.
3. **Цепочка поставки установки/обновления**: `curl get.docker.com | sh`, `git pull` + пересборка без проверки подписи, GHCR-образы по тегу без digest, unpinned apt/pip/npm на этапе сборки.
4. **Compose-развёртывание слабее Helm-чарта**: панель работает root с полным набором capabilities, без read-only rootfs; у `artex`/`postgres`/`runner` нет лимитов CPU/RAM/PIDs; healthcheck runner передаёт токен в argv.
5. **Сессия админки** хранится в `localStorage` (7 дней), а CSP не содержит `script-src`/`default-src` — при XSS токен крадётся целиком.
6. **Опциональные надстройки** (`egress-guard`, bench) имеют высокий blast radius (host network + `NET_ADMIN`; host network) и должны оставаться явно opt-in.

Ни одна находка не является доказанным эксплойтом: все они подтверждены по коду/конфигурации (Confidence = Confirmed для наличия условия), эксплуатация не проверялась и не должна проверяться на реальной установке. Автор не выдумывал CVE и не запускал сканеры зависимостей.

## 2. Методика и ограничения

- Читались исходники и конфиги в отдельном клоне; для поиска использовались `grep`/`git grep`/`git` по 2600 tracked-файлам (без `node_modules`, без запуска кода).
- Секреты не искались в реальных файлах хоста; проверка на закоммиченные секреты — сигнатурным grep по репозиторию (найдено только определение regex для slack-токенов в `traffic/signals.go:2094`, не секрет).
- `Confidence`:
  - **Confirmed** — условие непосредственно видно в коде/конфигурации на указанных строках.
  - **Probable** — следует из нескольких косвенных признаков, но требует проверки в рантайме.
  - **Unverified** — не проверялось.
- `Severity` отражает реалистичный ущерб активу с учётом того, что находка может требовать дополнительного условия (XSS, компрометация зависимости, включённая опция). В тексте каждой находки условие оговорено.
- Не проверялись: актуальные CVE в зависимостях (сканеры не запускались), корректность бизнес-логики агента, все 1829 Go-файлов и 161 TSX-файл, `traffic/`, `intercept/`, `notify/`, `wire/`, `android/`, `landlock/`, `bench/` (отсутствует), а также фактическое состояние хоста владельца (права `.env`, firewall, настройки Docker Desktop).

## 3. Реестр находок

Сводка:

| ID | Severity | Confidence | Кратко | Основные файлы | Статус (фаза 1) |
|---|---|---|---|---|---|
| SEC-01 | High | Confirmed | Runner = root + Docker socket → root-эквивалент | `docker-compose.yml:169-192`, `Dockerfile.runner:28-44` | **Открыт (архитектурный)**; вариант A реализован (`scripts/artex-vm.sh`) и проверен на реальной одноразовой Lima VM — `PASS (runtime, limited)` + 83/83 stub-тестов; SEC-01 не устранён до независимого ревью и полного раздела 5 `DOCKER_SOCKET_ISOLATION.md` |
| SEC-02 | Medium | Confirmed | `.env` без `chmod 600`; `set_env` наследует/не фиксирует режим | `install.sh:18-30,362-370`, `update.sh:21-31` | **Исправлено (R1)**: PASS (script); end-to-end UNVERIFIED |
| SEC-03 | Low | Confirmed | Дефолтный `POSTGRES_PASSWORD=change-me-please` принимается compose | `.env.example:23`, `docker-compose.yml:15` | **Исправлено (R2)**: PASS (config/script); compose сам плейсхолдер не ловит |
| SEC-04 | Medium | Confirmed | `curl get.docker.com \| sh` без проверки целостности | `install.sh:147-160` | Открыт |
| SEC-05 | Medium | Confirmed | Панель в compose: root, default caps, writable rootfs | `Dockerfile:321-365`, `docker-compose.yml:46-167` | **Исправлено (config) + PASS (runtime, limited)**: `read_only`, `/tmp` tmpfs, `cap_drop: ALL` + 6 caps из Helm, `user: "0:0"`; на Lima VM панель стартует, self-test проходит; полный функциональный smoke — UNVERIFIED |
| SEC-06 | Medium | Confirmed | Нет лимитов CPU/RAM/PIDs у panel/postgres/runner; WAL 4GB | `docker-compose.yml:11-44,46-167,169-251` | **Исправлено (config) + PASS (runtime, limited)**: лимиты 3g/1g/512m, pids 1024/256/256, cpus 2/1/0.5, WAL 1GB (настраиваемо в `.env`); cgroup-лимиты и OOM-kill проверены на VM; тяжёлая нагрузка — UNVERIFIED |
| SEC-07 | Medium | Confirmed | GHCR-образы по тегу без digest | `docker-compose.ghcr.yml:59,162,241,245` | Открыт |
| SEC-08 | Medium | Confirmed | `backup.sh` пишет дампы/архивы с обычным umask | `scripts/backup.sh:447-498` | **Исправлено (R1)**: PASS (script) |
| SEC-09 | Medium | Confirmed | `update.sh`: `git pull` + rebuild без подписи/тега | `update.sh:81-97,237-286` | Открыт |
| SEC-10 | Medium | Confirmed | JWT в `localStorage` + CSP без `script-src` | `web/src/lib/auth.ts:1,33,37`, `server/security_headers.go:33` | Открыт |
| SEC-11 | Low | Confirmed | Unpinned apt/pip/npm/bbot extras при сборке образа | `Dockerfile:169-185,276,307-311` | Открыт |
| SEC-12 | Low | Confirmed | Healthcheck runner передаёт токен в argv curl | `docker-compose.yml:246`, `docker-compose.ghcr.yml:231` | **Исправлено (R3)**: PASS (script/synthetic host); контейнер UNVERIFIED |
| SEC-13 | Medium | Confirmed | `egress-guard`: host netns + NET_ADMIN, правит iptables хоста | `docker-compose.egress.yml:16-34`, `egress-guard/*` | Открыт |
| SEC-14 | Low | Confirmed | OTLP-экспорт не требует HTTPS при заданных заголовках | `telemetry/telemetry.go:44-89` | Открыт |
| SEC-15 | Informational | Confirmed | `docker-compose.bench.yml`: host network; `Dockerfile.bench` отсутствует | `docker-compose.bench.yml:12-24` | Открыт |
| SEC-16 | Informational | Confirmed | Секреты в env контейнеров видны через `docker inspect` | `docker-compose.yml:75-152` | Открыт (принято/задокументировано) |

---

### SEC-01 — `artex-runner`: root + `/var/run/docker.sock` даёт root-эквивалент на хосте

- **Severity:** High
- **Confidence:** Confirmed
- **Файлы/строки:** `docker-compose.yml:169-192` (образ, `cap_drop: ALL` + `cap_add: CHOWN`, `security_opt`, bind socket на строке 190), `docker-compose.ghcr.yml:161-180` (строки 162, 179), `Dockerfile.runner:28-44` (нет `USER` → root), `docker-compose.yml:205-251` (нет `user:`, `read_only`, лимитов).
- **Обоснование риска.** Runner по назначению монтирует Docker socket и запускает контейнеры. Внутри образа нет `USER`, в compose нет `user:` → процесс работает от root. На Linux доступ к `/var/run/docker.sock` равносилен root на хосте (создание privileged-контейнера с bind `/:/host`). На macOS Docker Desktop это root в Linux-VM, но через расшаренные в VM каталоги (`/Users`, `/Volumes` и т.д.) и общий daemon даёт доступ ко всем контейнерам, томам и файлам владельца, которые Docker Desktop показывает VM. Компрометация runner возможна через (а) кражу `ARTEX_RUNNER_TOKEN` (env контейнера, `docker inspect`, логи, healthcheck argv — см. SEC-12/SEC-16), (б) уязвимость в HTTP API runner, (в) скомпрометированную панель, которая валидно дергает runner. После этого — контроль над VM/хостом и данными других проектов. **Read-only rootfs самого runner, `cap_drop` и отдельное имя Compose-проекта не устраняют этот риск:** socket позволяет создать новый контейнер с любыми bind-монтированиями и привилегиями, а имя проекта не изолирует общий Docker daemon/VM.
- **Защитное исправление.** Признать runner Tier-0 и не «укреплять» его иллюзорно, а сужать blast radius:
  1. Никогда не публиковать порт 8789; оставить только `internal: true` сеть `runner-net` (уже так) и не подключать runner к `default`/`egress-net`/`capture-net`.
  2. Токен: ≥256 бит, только из `.env` с режимом 0600 (SEC-02), не логировать, не передавать в argv (SEC-12), регулярно ротировать (скрипт `scripts/rotate-secrets.sh` уже есть, добавить туда runner token отдельной инструкцией).
  3. Для Linux-хоста — предпочесть rootless Docker/Podman или вынести runner на отдельную VM; если это невозможно, ограничить socket прокси (например, docker-socket-proxy с allowlist: containers create/start/stop/remove/logs, images inspect/pull; запрет `exec`, `build`, `swarm`, `system`), а также смонтировать socket прокси-эндпоинт вместо сырого `/var/run/docker.sock`.
  4. Привести runner к профилю Helm: `read_only: true`, `tmpfs` для временных каталогов, `cap_drop: ALL` + `CHOWN` (уже есть), `no-new-privileges` (уже есть), `pids_limit`, `mem_limit`, `cpus`, логирование ограничено (уже есть `x-logging`). Эти меры уменьшают поверхность атаки, но **не являются исправлением SEC-01**: при наличии Docker socket они не мешают создавать контейнеры с host-mounts.
  5. Runner не должен иметь egress наружу (сети только internal). Проверить, что ни один compose-overlay не добавляет runner в egress-net.
  6. На macOS/Docker Desktop: ограничить File sharing в Docker Desktop только каталогом проекта (не расшаривать весь `/Users`), либо использовать отдельный Docker context/VM (Colima/OrbStack/Docker Desktop VM) только для ARTEX с минимальным набором расшаренных каталогов. Детали — в `DOCKER_SOCKET_ISOLATION.md`. Это снижает объём доступных владельцу файлов при компрометации, но не устраняет контроль над VM/контейнерами.
  7. **Реализация в фазе 1b (вариант A):** `scripts/artex-vm.sh` — отдельная Lima VM `artex-vm` с `mounts: []`, без `/Users`, со своим Docker Engine из Ubuntu-пакетов (`docker.io`, `docker-buildx`, `docker-compose-v2`; без `get.docker.com | sh`), `networkOpts.hostLoopback: false` для `vmType: vz`, копирование checkout tar-потоком без `.env`/`backups`/`keys`/`data`/`config.json`/`.git`/`node_modules`/`dist`, команда `verify` (нет 9p/virtiofs/sshfs host-монтирований, нет `/Users`, контекст `default`, daemon не `docker-desktop`, контейнеры только `artex*`, `8787` только loopback, `8789` не слушается). Проверено на заглушках (`scripts/test-sec01-vm.sh` 83/83 PASS) и на реальной одноразовой Lima VM 2.3.2 (2026-12-26): `create` → `copy` → `install.sh` внутри VM (образы собраны, стек `artex`/`runner`/`postgres` запущен) → `verify` 7/7 PASS; канарейки: `/Users` через Docker VM пуст, `host.lima.internal:8787` и `192.168.0.100:8787` из VM — refused, `8787`/`8788` на хосте только `127.0.0.1` (панель HTTP 200), `8789` закрыт, Docker Desktop (`desktop-linux`, чужие проекты) не затронут. В ходе прогона найдены и исправлены 3 дефекта: группа `docker` в первой SSH-сессии, `tar --exclude './data'` на macOS bsdtar вырезал вложенный `knowledge/data/*.json` (заменено явным списком верхнеуровневых элементов), `verify` обрывался из-за `pipefail`+`lsof` exit 1. Это `PASS (runtime, limited)`: **SEC-01 не считается устранённым** до независимого ревью и полного smoke раздела 5 (worker через runner, egress, LAN-сеть, гипервизор, цепочка поставки cloud-образа/пакетов).
- **Безопасная проверка на синтетических данных.** В одноразовой ВМ (не на рабочей машине): `docker compose -f docker-compose.yml config` → убедиться, что у `artex-runner` нет `ports`, сеть только `runner-net` (`internal: true`), источник socket = ожидаемый; `docker inspect` контейнера → нет `Privileged`, `NetworkMode` не `host`, нет лишних bind; атака/побег не воспроизводится. Проверка отсутствия токена в argv: запустить healthcheck-команду в тестовом контейнере и посмотреть `ps` ( токен не должен появляться).
- **Влияние на совместимость.** Ограничение socket через прокси может потребовать правок в `sandbox/docker.go` (какие API-вызовы использует runner) — проверять на одноразовом стенде. `read_only` + `tmpfs` требует знания путей записи runner (`/tmp`, возможные кэши) — тест на одноразовом compose. Rootless Docker/Podman уже частично поддержан (`install.sh` и `update.sh` ищут socket Podman).

---

### SEC-02 — `.env` создаётся без `chmod 600`; `set_env` сохраняет существующий (слабый) режим

- **Severity:** Medium
- **Confidence:** Confirmed
- **Файлы/строки (исходная ревизия):** `install.sh:362` (`cp .env.example .env`), `install.sh:366-368` (`sed -i.bak`), `install.sh:18-30` (`set_env`, строка 26 `chmod --reference=.env "$tmp"`), `update.sh:21-31` (строка 29 то же), `update.sh:68-78` (`ensure_runner_token` → `set_env`). В `install.sh`/`update.sh` нет ни одного `chmod 600 .env` и нет `umask 077`.
- **После R1:** `install.sh:18-53,387-400`, `update.sh:21-60,276`; временный `.env.bak` удаляется через `trap`, режим `.env` принудительно `600`.
- **Обоснование риска.** `.env` содержит `POSTGRES_PASSWORD`, `ANTHROPIC_API_KEY`/`OPENAI_API_KEY`/`ARTEX_LLM_API_KEY`, `ARTEX_RUNNER_TOKEN`, `ARTEX_SECRET_KEY`, `OTEL_EXPORTER_OTLP_HEADERS`. `cp` создаёт файл с режимом `0666 & ~umask` — при типичном `umask 022` это `0644`: любой локальный пользователь и любой процесс на хосте может прочитать все секреты. `set_env` при обновлении вызывает `chmod --reference=.env "$tmp"` — это GNU-специфичная опция: на Linux она копирует режим старого `.env` (слабый режим сохраняется), а на macOS/BSD команда завершается ошибкой, которая подавляется `|| true`, поэтому остаётся режим временного файла `mktemp` (0600). То есть на Linux баг сохраняет `0644`, а на macOS маскируется; в обоих случаях явной гарантии `0600` нет. `sed -i.bak` оставляет `.env.bak` (с теми же секретами) до `rm -f`, в том числе при ошибке/прерывании.
- **Защитное исправление.**
  - В начало `install.sh` и `update.sh` (и `normalize_env`) добавить `umask 077` (для операций с секретами) либо явный `chmod 600 .env` сразу после `cp` и после `set_env`, а также `chmod 600` для `config.json` (уже есть, `install.sh:442`).
  - В `set_env` использовать `install -m 600`/`chmod 600 "$tmp"`, не наследовать режим.
  - Удалять `.env.bak` через `trap`/`rm` сразу после `sed`; лучше заменить `sed -i.bak` на запись во временный файл с `600` и атомарный `mv`.
  - В `install.sh` при существующем `.env` проверять режим и предупреждать/исправлять (`chmod 600`).
  - Документировать: `chmod 600 .env`, не коммитить, не синхронизировать в облако.
- **Безопасная проверка (синтетика).** В пустом каталоге с `umask 022`: `cp /path/.env.example .env` → `stat -c '%a' .env` (или `stat -f '%Lp'` на macOS) → до фикса `644`, после паттерна `(umask 077; cp ...)` + `chmod 600` → `600`. Прогнать `set_env`/`sed_env` на временном `.env` с фиктивными значениями и проверить режим результата и отсутствие `.env.bak`; автотест — `bash scripts/test-hardening-stage1.sh`. Реальные секреты не использовать.
- **Влияние на совместимость.** Нулевое: compose читает `.env` под тем же пользователем; `chmod 600` не мешает. На macOS права POSIX применяются к файлу на хосте (защита от других локальных пользователей/процессов); Docker Desktop читает `.env` с хоста и это не ломает. На Windows-хостах права POSIX могут игнорироваться — задокументировать.

---

### SEC-03 — Слабый дефолтный пароль PostgreSQL принимается compose

- **Severity:** Low
- **Confidence:** Confirmed
- **Файлы/строки (исходная ревизия):** `.env.example:22` (`POSTGRES_PASSWORD=change-me-please`; после R2 — строка 23, значение пустое), `docker-compose.yml:15` (`${POSTGRES_PASSWORD:?Please set POSTGRES_PASSWORD in .env}` — проверяет только непустоту), `docker-compose.ghcr.yml` (та же переменная). Guard после R2: `install.sh:47-53`, `update.sh:54-60`.
- **Обоснование риска.** При ручном `cp .env.example .env && docker compose up` (без `install.sh`) база поднимается с общеизвестным паролем. PostgreSQL не публикует порт на хост, но доступен из всех контейнеров в сети `default` (панель, любые контейнеры оператора в этой сети) и изнутри контейнера postgres. Это не прямой доступ с хоста, поэтому Severity Low; но если в сеть default попадёт сторонний/взломанный контейнер, БД с секретами и данными будет доступна по известному паролю. `install.sh:364-368` заменяет пароль на сгенерированный, поэтому затронут только ручной путь.
- **Защитное исправление (реализовано в R2).**
  1. В `.env.example` `POSTGRES_PASSWORD=` пустой (тогда `:?` в compose откажется запускаться без явного значения).
  2. В `install.sh`/`update.sh` guard `fail_if_placeholder_password` отказывает при пустом значении и известных плейсхолдерах (`change-me-please`, в кавычках, с CR); вызывается и при создании, и при существующем `.env`.
  3. В `.env.example`/README/INSTALL/`docs/OPS.md` добавлена команда `openssl rand -base64 24`.
- **Безопасная проверка (синтетика).** Пустой пароль: `docker compose --env-file .env.example -f docker-compose.yml config` → после R2 ошибка. Старый плейсхолдер: **`docker compose config` его по-прежнему принимает** (значение непустое), поэтому проверяется guard `fail_if_placeholder_password` на временном `.env` (и `scripts/test-hardening-stage1.sh`). Использовать только фиктивные значения, не запускать `up` с реальными данными.
- **Остаточный риск после R2.** Если существующий `.env` с `change-me-please` использовать напрямую через `docker compose up`, минуя `install.sh`/`update.sh`, compose его примет. Для закрытия этого пути нужен отдельный механизм (например, проверка на старте приложения/init-сервиса); в рамках R2 он не реализован.
- **Влияние на совместимость.** Небольшое: пользователи, скопировавшие старый `.env.example` с `change-me-please`, получат предупреждение/ошибку и должны будут задать пароль. Для существующих установок `update.sh` не должен ломать уже заданный пароль (проверять только известный плейсхолдер). На macOS/Docker Desktop путь `install.sh` заменяет пароль автоматически; ручной `cp .env.example .env` остаётся главным сценарием риска.

---

### SEC-04 — `curl -fsSL https://get.docker.com | sh` без проверки целостности

- **Severity:** Medium
- **Confidence:** Confirmed
- **Файлы/строки:** `install.sh:147-160`, ключевая строка `159`.
- **Обоснование риска.** На перечисленных дистрибутивах (`ubuntu|debian|raspbian|centos|fedora|rhel|sles`) установщик скачивает и сразу исполняет от root скрипт с внешнего домена. TLS защищает канал, но не защищает от компрометации/подмены upstream, CDN или MITM с валидным сертификатом; скрипт ставит пакеты и добавляет apt-репозитории. Это классический вектор supply-chain с последствиями уровня root хоста.
- **Защитное исправление.**
  1. Предпочесть штатные пакеты дистрибутива или официальный репозиторий Docker с закреплённым GPG-ключом и версией (в скрипте уже есть ветка для apt-дистрибутивов — сделать её основной).
  2. Если оставлять get.docker.com: скачать во временный файл, сверить SHA-256 с закреплённым в репозитории значением (обновляемым осознанно), показать пользователю и запросить подтверждение, затем выполнить.
  3. Никогда не запускать этот путь неинтерактивно без явного флага согласия.
- **Безопасная проверка (синтетика).** Статически: `grep -n 'get.docker.com' install.sh` и отсутствие рядом проверки хеша/подписи. Функционально — в изолированной ВМ/сетевом namespace подменить `curl` в `PATH` заглушкой, возвращающей тестовый скрипт с маркером, и убедиться, что установщик (а) запрашивает подтверждение, (б) сверяет хеш и останавливается при несовпадении. Реальный `get.docker.com` не запускать.
- **Влияние на совместимость.** Требует ручного шага/подтверждения при установке Docker; для пользователей без интернета или с закрытым контуром — только ручная установка. Отразить в README/INSTALL.

---

### SEC-05 — Панель в docker-compose: root, полный набор capabilities, записываемый rootfs

- **Severity:** Medium
- **Confidence:** Confirmed
- **Файлы/строки:** `Dockerfile:321-323` (создаётся только пользователь-исполнитель 10001, `USER` не задан), `Dockerfile:325-365` (runtime-стадия без `USER`, `ENTRYPOINT /app/start.sh`), `docker-compose.yml:46-167` (нет `user:`, `cap_drop`, `read_only`, `tmpfs`; есть только `security_opt: no-new-privileges` на строках 60-61). Для сравнения — Helm уже делает это правильно: `deploy/helm/artex/templates/panel.yaml:197-210` (`readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, KILL]`, `resources` из values), а `deploy/helm/artex/values.yaml:76-83` задаёт лимиты.
- **Обоснование риска.** Панель обрабатывает недоверенные данные (ответы целей, вывод моделей, загруженные файлы) и имеет доступ к `./data`, `./keys`, БД, токену runner. Запуск от root с полным набором capabilities и записываемым rootfs увеличивает ущерб при RCE в панели: побег через уязвимость ядра/рантайма сразу даёт root на хосте; в контейнере можно писать в любые каталоги образа, менять бинарники/библиотеки, использовать setuid/capabilities. Панель действительно должна стартовать root (чтобы `setuid` к 10001 для агентских процессов — это описано в Helm-комментарии), но compose не повторяет ограничения Helm.
- **Защитное исправление.** Привести сервис `artex` в `docker-compose.yml` (и `docker-compose.ghcr.yml`) к профилю Helm:
  - `read_only: true`, `tmpfs: [/tmp]` (и любые каталоги, куда панель пишет вне томов — проверить на стенде);
  - `cap_drop: [ALL]`, `cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, KILL]` (минимально необходимый набор из Helm; проверить self-test);
  - `security_opt: ["no-new-privileges:true"]` уже есть — сохранить;
  - `user: "0:0"` явно (чтобы не зависеть от Dockerfile) с комментарием, почему root;
  - `pids_limit`, `mem_limit`, `cpus` (см. SEC-06).
  - Для `keys`/`data` проверить, что панель создаёт файлы с 0600/0700 (в коде уже есть `loadOrCreateJWTKey` 0700/0600, `datadir_private_unix.go`) — сохранить.
- **Безопасная проверка (синтетика).** На одноразовом стенде с `docker compose config`: проверить наличие `read_only`, `cap_drop`, `cap_add`, `tmpfs`, лимитов. Запустить стек с фиктивными секретами (`POSTGRES_PASSWORD=test...`, пустые API-ключи, тестовый `ARTEX_RUNNER_TOKEN`), убедиться, что панель стартует, self-test проходит, задачи создаются, файлы в `./data` и `./keys` пишутся с ожидаемыми правами. Проверить `docker inspect`: `CapDrop` содержит `ALL`, `CapAdd` — только разрешённые, `ReadonlyRootfs=true`, `Memory`/`NanoCpus`/`PidsLimit` заданы. Не запускать на рабочей установке.
- **Влияние на совместимость.** Среднее: `read_only` может сломать неучтённые пути записи (логи, кэши Playwright/Go-бинарников?), набор capabilities нужно проверить self-test’ом и сценариями задач. На macOS Docker Desktop контейнер панели работает в Linux-VM; `read_only`/`cap_drop` применяются к контейнеру в VM и проверяются одинаково. Read-only rootfs не защищает от Docker socket (он у runner, не у панели) и не заменяет изоляцию панели от секретов. Всё обратимо: сначала можно добавить `cap_drop`/`read_only`, прогнать smoke-тест на копии, при необходимости расширить `tmpfs`/capabilities. Helm-профиль — готовый эталон.
- **Реализация в фазе 2 (R5):** оба compose-файла (`docker-compose.yml`, `docker-compose.ghcr.yml`) приведены к профилю Helm: `user: "0:0"`, `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, KILL]`, `no-new-privileges` сохранён. Проверено: `scripts/test-hardening-stage2.sh` 70/70 (YAML + `docker compose config --format json`); в одноразовой Lima VM `docker inspect` показал `ro=true capdrop=[ALL] capadd=[CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID]`, в логах `[isolation] self-test passed`, `/api/health` `{"ok":true}`, с хоста HTTP 200; `verify` 7/7. **UNVERIFIED:** создание задачи, Playwright/браузер, MCP и запись артефактов под этим профилем. Подробности — `FIX_VERIFICATION.md`, 5.2.

---

### SEC-06 — Нет лимитов CPU/RAM/PIDs у `artex`, `postgres`, `artex-runner`; WAL 4GB

- **Severity:** Medium
- **Confidence:** Confirmed
- **Файлы/строки:** `docker-compose.yml:11-44` (postgres: нет `mem_limit`/`cpus`/`pids_limit`, `max_wal_size=4GB` на строке 33), `docker-compose.yml:46-167` (artex — лимитов нет), `docker-compose.yml:169-251` (runner — лимитов нет). `docker-compose.ghcr.yml` аналогично. Для контраста: worker/egress-proxy, создаваемые runner, лимитированы в `sandbox/docker.go:1853-1856,1954-1963`; сайдкары `docker-compose.jepa.yml:59-61,103-105,131-133` и `docker-compose.ghidra.yml:44-46` имеют лимиты.
- **Обоснование риска.** Задача агента или зависший процесс может исчерпать память/CPU/PIDs панели или postgres; на Docker Desktop это деградация/зависание всей VM и заполнение диска (WAL до 4 ГБ + логи + данные). `pids_limit` отсутствует → fork-bomb в контейнере может затронуть хост/VM. Это DoS активов владельца, а не утечка, но в сценарии «недоверенный вывод цели/модели» — реалистично.
- **Защитное исправление.** Добавить в `docker-compose.yml` (и в ghcr) для `artex`, `postgres`, `artex-runner` разумные лимиты по аналогии с Helm values (`deploy/helm/artex/values.yaml:76-133`: panel 2 CPU/4Gi, runner 500m/512Mi, postgres 1 CPU/2Gi, jepa 1 CPU/1Gi) — для compose можно начать с `mem_limit`, `cpus`, `pids_limit`; для postgres учесть `shared_buffers` и снизить `max_wal_size` (например, 1–2 ГБ) или задать `max_wal_size` через `.env` с дефолтом. Логи уже ограничены `x-logging` (`docker-compose.yml:1-8`) — сохранить.
- **Безопасная проверка (синтетика).** `docker compose config` → лимиты присутствуют. На одноразовой ВМ: запустить безвредный memory-hog внутри `artex` (тестовый контейнер/`stress-ng` с синтетическими данными) и убедиться, что OOM срабатывает на лимите контейнера, а не на хосте; `docker stats` показывает ограничение. Проверить, что postgres продолжает работать после длительной записи (синтетическая нагрузка) и диск не растёт бесконтрольно.
- **Влияние на совместимость.** Лимиты могут замедлить тяжёлые задачи/большие БД; подбирать по фактическому потреблению (мониторинг `docker stats`), сделать настраиваемыми через `.env`. Для postgres снижение WAL безопасно при обычной нагрузке, но может участить checkpoints. На машине владельца (4 ядра/16 GB, Docker Desktop) суммарные лимиты по умолчанию должны оставлять запас ОС и другим проектам; значения по умолчанию стоит выбрать консервативно и настраивать через `.env`.
- **Реализация в фазе 2 (R6):** `docker-compose.yml` и `docker-compose.ghcr.yml`: `artex` — `pids_limit: 1024`, `mem_limit: 3g`, `cpus: 2.0`; `postgres` — `256` / `1g` / `1.0`, `max_wal_size=${ARTEX_POSTGRES_MAX_WAL_SIZE:-1GB}` (было жёстко `4GB`); `artex-runner` — `256` / `512m` / `0.5`. Все значения переопределяются в `.env` (`ARTEX_PANEL_*`, `ARTEX_POSTGRES_*`, `ARTEX_RUNNER_*`), описаны в `.env.example` и `docs/OPS.md`. Панель 3 GiB (вместо 4 GiB Helm) — запас для 6 GiB Lima VM с учётом worker по умолчанию 2 GiB. Проверено: `scripts/test-hardening-stage2.sh` 70/70 (дефолты и override); в VM `memory.max` = 3221225472/536870912/1073741824, pids 1024/256/256, `nanocpus` 2e9/5e8/1e9, `max_wal_size=1GB`; тестовый контейнер с `--memory=128m` и аллокацией 300 MiB убит OOM (rc=137). **UNVERIFIED:** memory-hog внутри самой панели/postgres, длительная нагрузка на postgres/WAL, поведение на реальных тяжёлых задачах. Подробности — `FIX_VERIFICATION.md`, 5.2.

---

### SEC-07 — GHCR-образы подтягиваются по тегу без digest

- **Severity:** Medium
- **Confidence:** Confirmed
- **Файлы/строки:** `docker-compose.ghcr.yml:59,162,241,245` (`ghcr.io/baarai/artex:${ARTEX_IMAGE_TAG:-0.7.1}` и т.д.), `.env.example:2-4` (описание `ARTEX_IMAGE_TAG`). Release workflow делает SBOM и provenance (`.github/workflows/release.yml:125,202-203,288-289`), но compose их не проверяет.
- **Обоснование риска.** Тег — изменяемая ссылка. Если реестр/аккаунт/тег скомпрометированы или тег перезаписан, `docker compose pull` принесёт другой образ. Runner-образ исполняется с Docker socket (SEC-01), поэтому подмена образа runner = полный контроль. Дефолтный тег `0.7.1` фиксирован (не `latest`) — это плюс, но не гарантия неизменности. **Важно:** закрепление по digest фиксирует содержимое, но само по себе не доказывает доверенность издателя/реестра — это лишь неизменность конкретного манифеста. Доверенность должна подтверждаться подписью/аттестацией от ожидаемого identity и политикой проверки; digest от скомпрометированного издателя останется вредоносным.
- **Защитное исправление.**
  1. В `docker-compose.ghcr.yml` закрепить образы по digest (`image: ghcr.io/baarai/artex@sha256:...`) и оставить `ARTEX_IMAGE_TAG` только как явный override с предупреждением в документации.
  2. В `update.sh`/инструкции добавить шаг верификации: `docker buildx imagetools inspect`/`cosign verify-attestation`/`gh attestation verify` (согласно release workflow) перед `up -d`.
  3. Хранить digest-ы в отдельном `docker-compose.ghcr.pinned.yml` или генерировать при релизе автоматически.
- **Безопасная проверка (синтетика).** `docker compose -f docker-compose.ghcr.yml config` → в `image` присутствует `@sha256:` (после фикса). В тестовом registry/на тестовом теге изменить тег и показать, что compose с digest не тянет подмену. Верификацию аттестации проверять на релизном образе без запуска (только `gh attestation verify` в сухой среде).
- **Влияние на совместимость.** Обновление требует обновлять digest-ы (шаг релиза/`dependabot`); `ARTEX_IMAGE_TAG` можно сохранить как escape hatch. Для пользователей локальной сборки (`docker-compose.yml`) изменений нет. На macOS Docker Desktop digest-пиннинг работает так же; доверенность по-прежнему зависит от проверки attestation/подписи, а не от самого digest.

---

### SEC-08 — `scripts/backup.sh` пишет дампы БД и архивы данных с обычным umask

- **Severity:** Medium
- **Confidence:** Confirmed
- **Файлы/строки:** `scripts/backup.sh:22-33` (нет `umask`), `447` (`mkdir -p "$OUTPUT_DIR"`), `449` (`DB_OUT`), `472` (`pg_dump | gzip > "$DB_OUT"`), `481-497` (`tar -czf`), нет ни одного `umask`/`chmod` (проверено grep). `backups/` в `.gitignore:67`.
- **Обоснование риска.** Дамп содержит хеши паролей, сессии, настройки, зашифрованные секреты, журналы, данные задач/транскрипты (в тар-архиве — все артефакты, включая потенциальные учётные данные целей и клиентов). При `umask 022` файлы получают `0644`, каталог `0755` — читаемы другими локальными пользователями/процессами; при синхронизации каталога в облако/бэкап-систему — утекают. Если атакующий получит и дамп, и `keys/secret.key`, зашифрованные секреты будут расшифрованы.
- **Защитное исправление.** В начало `scripts/backup.sh` добавить `umask 077`; после создания — `chmod 700 "$OUTPUT_DIR"` и `chmod 600` на архивы; проверять/предупреждать, если `backups` лежит в синхронизируемом каталоге; опционально — шифрование архивов (age/gpg) и явная инструкция. Аналогично проверить `reset-password.sh` (работает с DSN/паролями — не печатать, не оставлять временные файлы).
- **Безопасная проверка (синтетика).** Во временном каталоге с `umask 022` выполнить только создание каталога/файла (или запустить backup против тестовой БД с фиктивными данными и заглушкой compose) и проверить `stat`: до фикса `644`, после — `600`/`700`. Не использовать реальные дампы.
- **Влияние на совместимость.** Нулевое; другие пользователи/скрипты, читавшие бэкапы, потеряют доступ (это и есть цель). На macOS `umask 077` и `chmod` применяются к файлам на хосте. На Windows-хостах — см. примечание в SEC-02.

---

### SEC-09 — `update.sh`: `git pull --ff-only` и пересборка без проверки подписи/релиза

- **Severity:** Medium
- **Confidence:** Confirmed
- **Файлы/строки:** `update.sh:81-97` (`sync_repo`, `git pull --ff-only` на строке 84), `update.sh:236-262` (`update_docker`, `docker compose build` на строках 253-256), `update.sh:265-286` (`update_local`: `npm ci --ignore-scripts` и `go build`), `install.sh:31-42` (`stamp_version`). Проверки подписи коммитов/тегов/релизов нет.
- **Обоснование риска.** Обновление исполняет код из ветки `main` (или любого fast-forward) и пересобирает образы/бинарь на хосте. TLS и аутентификация git защищают транспорт, но при компрометации upstream-аккаунта/репозитория или подмене git-remote атакующий получает исполнение кода при следующем `update.sh` (а образ runner — ещё и с Docker socket). Нет привязки к подписанному релизу/проверенной контрольной сумме.
- **Защитное исправление.**
  1. По умолчанию обновляться на подписанный тег (`git fetch --tags`, `git verify-tag <tag>` при наличии подписей; иначе — `git checkout <tag>` + сверка commit SHA с опубликованным в release notes/анонсе).
  2. Для GHCR-пути — сверять digest/аттестацию (SEC-07).
  3. Добавить в `update.sh` вывод текущего и целевого commit SHA и запрос подтверждения; опция `--to <tag>`; отказ при `--dirty`.
  4. Документировать: `main` — не стабильный канал (уже сказано в `SECURITY.md:5`), для продакшена — релизные теги.
- **Безопасная проверка (синтетика).** В локальном временном git-репозитории (без сети) сделать два коммита/тега: подписанный и неподписанный (тестовый GPG-ключ) и проверить, что логика `verify-tag` принимает подписанный и отклоняет неподписанный/подменённый. Проверить, что `sync_repo` не выполняется при грязном дереве (dry-run логика). Реальные origin не трогать.
- **Влияние на совместимость.** Среднее: пользователям придётся выбирать тег; выход новых версий станет явным шагом. Локальные сборки из `main` можно оставить под явным флагом `--allow-main`.

---

### SEC-10 — JWT сессии в `localStorage` + CSP без `script-src`/`default-src`

- **Severity:** Medium
- **Confidence:** Confirmed (конфигурация); риск реализуется при наличии XSS
- **Файлы/строки:** `web/src/lib/auth.ts:1` (`TOKEN_KEY = "artex_token"`), `:33` (`localStorage.getItem`), `:37` (`localStorage.setItem(token)`), `:42-43` (cookie-маркер `=1`, `SameSite=Lax`, `Secure` только на https); `server/security_headers.go:33` — CSP содержит только `frame-ancestors` и `img-src`, нет `default-src`/`script-src`/`object-src`/`base-uri`; `server/auth.go:38` — `jwtTTL = 7 * 24 * time.Hour`; `server/auth.go:1005` — bcrypt DefaultCost.
- **Обоснование риска.** Токен сессии (7 дней) доступен любому JS на origin. CSP не ограничивает источники скриптов, поэтому внедрение скрипта (XSS через Markdown/лог/имя файла/сторонний компонент, либо через сторонний скрипт при наличии) приведёт к краже токена и полному управлению панелью, включая запуск задач и доступ к данным/секретам панели. Плюсы: cookie не содержит креденшел, `Referrer-Policy: same-origin`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`/`frame-ancestors`, CORS не отражает произвольный Origin (`server/auth.go:743-757`), `img-src` блокирует exfil картинками. Но защита от XSS неполная.
- **Защитное исправление (поэтапно, с проверкой совместимости).**
  1. Усилить CSP: добавить `default-src 'self'; script-src 'self' ...; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'`. Для Next.js static export может понадобиться `'unsafe-inline'`/sha256 для inline-скриптов — сначала собрать реальные inline-хэши/проверить, что ломается на тестовом стенде (не гадать). Не выставлять политику, ломающую UI.
  2. Уменьшить время жизни токена (например, 12–24 ч) с refresh-механизмом или скользящим продлением; сократить окно кражи.
  3. Долгосрочно — перенести сессию в `HttpOnly; Secure; SameSite=Strict` cookie, принимаемую API (с CSRF-защитой), либо оставить Bearer, но добавить привязку/ротацию.
  4. Провести отдельный XSS-ревью мест рендера Markdown/HTML/логов (в этом аудите не выполнялось — см. непроверенные области).
- **Безопасная проверка (синтетика).** Запустить панель на localhost с фиктивными данными: `curl -sI http://localhost:8787/` → проверить полный набор заголовков (после фикса — `default-src`, `script-src`, `object-src`, `base-uri`). В одноразовом браузере открыть тестовую страницу с inline-скриптом при загруженной панели — консоль должна показать CSP-блокировку, UI при этом работает (пройти smoke-сценарий логина/списка задач). Проверить, что сокращённый TTL реально применяется (декод JWT в тестовом токене).
- **Влияние на совместимость.** CSP — высокий риск сломать статический Next.js (inline-скрипты/стили); внедрять с тестовым стендом и, при необходимости, хэшами/nonce. Смена TTL — требует UX-обновления (чаще логин). Перенос в cookie — существенное изменение API/фронта, отдельный этап.

---

### SEC-11 — Сборка образа: unpinned apt/pip/npm и `bbot --install-all-deps`

- **Severity:** Low
- **Confidence:** Confirmed
- **Файлы/строки:** `Dockerfile:169-175` (`apt-get install` без версий), `:177-185` (`pip install` с версиями, но без `--require-hashes`), `:276` (`bbot -y --install-all-deps` — резолвит зависимости в момент сборки), `:307-311` (`npm install -g playwright...` без lock/integrity; `npm ci --ignore-scripts` на строке 22 для web — хорошо). Плюсы: базовые образы по digest, node tarball с SHA-256 (`:190-192`), bbot lock с `--require-hashes` (`:259-265`).
- **Обоснование риска.** Каждая пересборка тянет свежие версии apt/pip/npm и модули bbot, поэтому compromise registry/mirror или подмена пакета попадёт в образ (и далее в worker, который исполняет агентский код). Вероятность ниже, чем у SEC-04/09, и образ worker изолирован, поэтому Low.
- **Защитное исправление.** Для Python — `pip-compile --generate-hashes`/`uv lock` и `pip install --require-hashes`; для apt — закрепление версий или snapshot-репозиторий; для npm -g — lock-файл/`npm ci --ignore-scripts` или установка из tarball с проверкой SHA; для bbot — заменить `--install-all-deps` на явный lock для нужных модулей (или зафиксировать набор модулей и их зависимости). Добавить в CI `govulncheck`/`npm audit`/`pip-audit` (в `scripts/verify.sh --security` уже есть `govulncheck` — расширить).
- **Безопасная проверка (синтетика).** Статически: `grep` по Dockerfile на `--require-hashes`, версии apt, lock-файлы. В изолированном builder-е (без доступа к прод-хосту) собрать образ и сравнить `pip freeze`/`npm ls -g`/`dpkg -l` с закреплённым манифестом. Не публиковать образ.
- **Влияние на совместимость.** Низкое/среднее: обновление зависимостей станет явным шагом (Dependabot/Renovate), возможны конфликты версий bbot-модулей — проверять на стенде.

---

### SEC-12 — Healthcheck runner передаёт токен в argv curl

- **Severity:** Low
- **Confidence:** Confirmed
- **Файлы/строки:** `docker-compose.yml:245-246`, `docker-compose.ghcr.yml:230-231`: `test: ["CMD-SHELL", "curl -fsS -H \"Authorization: Bearer $$ARTEX_RUNNER_TOKEN\" http://127.0.0.1:8789/v1/health"]`. Для сравнения Helm уже использует безопасный вариант: `deploy/helm/artex/templates/runner.yaml:203` (readinessProbe, `printf ... | curl -H @-`).
- **Обоснование риска.** Внутри контейнера runner (root) любой процесс/дамп может увидеть argv healthcheck-процесса и извлечь токен. Runner и так root и имеет socket, поэтому это не повышает привилегии внутри runner, но токен может попасть в логи/дампы/системы мониторинга. Низкий риск.
- **Защитное исправление (реализовано в R3).** Healthcheck в обоих compose-файлах заменён на вариант Helm (заголовок через stdin, `curl -fsS -H @-`).
- **Безопасная проверка (синтетика).** `docker compose config` → команда не содержит `Bearer $` в argv (после R3: `printf ... | curl -fsS -H @-`). Синтетический тест на хосте: запустить точную команду healthcheck с фиктивным токеном против локального loopback-сервера, убедиться, что сервер получил заголовок, а в `ps` токена нет (результат — в `FIX_VERIFICATION.md`). В одноразовом контейнере/собранном образе это ещё не проверялось — UNVERIFIED.
- **Влияние на совместимость.** Нулевое.

---

### SEC-13 — `egress-guard` (opt-in): host network + NET_ADMIN/NET_RAW, изменяет iptables хоста

- **Severity:** Medium (только если включён overlay)
- **Confidence:** Confirmed
- **Файлы/строки:** `docker-compose.egress.yml:16-34` (`network_mode: host` строка 20, `cap_add: NET_ADMIN, NET_RAW` строки 21-23), `egress-guard/Dockerfile:4-5` (Alpine по digest, но `apk add` без версий), `egress-guard/entrypoint.sh:62-75` (создание/вставка правил в `DOCKER-USER`), `:98-169` (цепочки `ARTEX-EGRESS`, `ARTEX-EGRESS-HOST`, NAT/DNS), `:193` (dnsmasq config).
- **Обоснование риска.** Это документированный opt-in (`docker-compose.egress.yml:1-5`), но при включении контейнер получает сетевой namespace «хоста» с правом менять firewall. **На Linux** это сетевой стек самой машины (правила `DOCKER-USER` хоста). **На macOS Docker Desktop** `network_mode: host` означает netns Linux-VM, а iptables/ipset меняются внутри Docker Desktop VM, а не в firewall macOS (pf). Тем не менее компрометация контейнера/образа (unpinned apk, dnsmasq/iptables) даёт управление сетью всех контейнеров в VM и может влиять на доступ VM к сети. Скрипт аккуратно работает с собственными цепочками/ipset и пытается чистить свои правила, но blast radius остаётся высоким для выбранной платформы.
- **Защитное исправление.**
  1. Документировать как «повышенный риск»: включать только на выделенном хосте/VM или там, где это действительно нужно; не включать на машине с другими критичными сервисами.
  2. Добавить в сервис `read_only: true` + `tmpfs` (если dnsmasq не пишет на диск), `cap_drop: ALL` + `NET_ADMIN` (и `NET_RAW` только если реально нужен — проверить, нужен ли он dnsmasq/ipset), `security_opt: no-new-privileges`, `pids_limit`/`mem_limit`/`cpus`.
  3. Зафиксировать версии apk (`dnsmasq=...` и т.д.) или pin всего образа по digest (уже есть digest alpine, но пакеты — нет).
  4. Проверять входные списки доменов/CIDR на валидность (сейчас `while read` + `ipset add` с кавычками — выглядит безопасно, но добавить валидацию формата).
- **Безопасная проверка (синтетика).** Только в одноразовой ВМ со snapshot: до запуска `iptables -S DOCKER-USER`, `ipset list -n`; после — правила с комментариями `ARTEX`/`artex` и цепочки `ARTEX-EGRESS*`; после остановки контейнера — правила удалены, посторонние правила не тронуты. Проверить, что `docker compose config` показывает host netns/capabilities. На рабочей машине не запускать.
- **Влияние на совместимость.** `read_only`/cap-сужение может потребовать правок entrypoint (временные файлы dnsmasq). Отключение NET_RAW — проверить, что ipset/iptables работают. На Docker Desktop проверка правил должна выполняться внутри VM (например, через отдельный контейнер с `nsenter`/`iptables` в тестовой среде), а не на macOS; выводы о firewall macOS неприменимы.

---

### SEC-14 — OTLP-экспорт не требует HTTPS при заданных заголовках

- **Severity:** Low
- **Confidence:** Confirmed
- **Файлы/строки:** `telemetry/telemetry.go:44-89` (`Init` создаёт `otlptracehttp.New(ctx)` на строке 51, `configured()` на строках 83-89 проверяет только непустой endpoint; проверки схемы `https` нет). `docker-compose.yml:132-141` пробрасывает `OTEL_EXPORTER_OTLP_*`, включая `OTEL_EXPORTER_OTLP_HEADERS`.
- **Обоснование риска.** Экспорт включается только явно (endpoint пуст по умолчанию), и это плюс. Но если оператор укажет `http://`-endpoint (или коллектор за TLS-терминацией без проверки), заголовки авторизации из `OTEL_EXPORTER_OTLP_HEADERS` и (при двойном opt-in `OTEL_INSTRUMENTATION_GENAI_CAPTURE_CONTENT` + `ARTEX_OTEL_CAPTURE_REASONING`) содержимое промптов/ответов пойдут по сети в открытом виде. Также возможна отправка на неожиданный хост, если оператор ошибётся.
- **Защитное исправление.** В `configured()`/`Init` отклонять `http://` для не-loopback endpoint (или требовать явный `OTEL_EXPORTER_OTLP_INSECURE=true`), логировать предупреждение; в документации — только `https://` и минимальные права для токена. Проверить, что заголовки не логируются (env уже скрубится `env_scrub.go`).
- **Безопасная проверка (синтетика).** Запустить юнит-тест/локальный бинарь с `OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318` и dummy-заголовком → после фикса ожидается отказ/предупреждение (для не-loopback — отказ). Синтетический локальный приёмник (не реальный сервис) фиксирует, уходит ли заголовок. Секреты не использовать.
- **Влияние на совместимость.** Низкое: пользователи с локальным http-коллектором должны либо использовать loopback (разрешён), либо явно включить insecure-флаг. Отразить в docs/OPS.

---

### SEC-15 — `docker-compose.bench.yml`: host network; отсутствует `Dockerfile.bench`

- **Severity:** Informational
- **Confidence:** Confirmed
- **Файлы/строки:** `docker-compose.bench.yml:12-24` (`dockerfile: Dockerfile.bench` строка 15, `network_mode: host` строка 23, `env_file: bench/.env`), в репозитории `Dockerfile.bench` и каталог `bench/` отсутствуют (проверено `ls`/`find`). `bench/` упомянут в `.dockerignore:21-27`, но пуст/отсутствует.
- **Обоснование риска.** Сейчас файл неработоспособен (сборка упадёт из-за отсутствующего Dockerfile), поэтому практического риска нет. Если его вернут, `network_mode: host` + порты 8787/8788/5432 на хосте и отсутствие лимитов создают риск для хоста; это бенчмарк-инструмент, не продакшн.
- **Защитное исправление.** Либо удалить файл/перенести в `bench/` как пример, либо добавить недостающий Dockerfile и явную пометку «только для выделенной тестовой машины», ограничить bind адрес loopback, добавить лимиты/`cap_drop`.
- **Безопасная проверка (синтетика).** Статически: `ls Dockerfile.bench` → отсутствует; `docker compose -f docker-compose.bench.yml config` → ошибка. Не запускать.
- **Влияние на совместимость.** Нулевое для основной установки.

---

### SEC-16 — Секреты в env контейнеров видны через `docker inspect`

- **Severity:** Informational
- **Confidence:** Confirmed
- **Файлы/строки:** `docker-compose.yml:75-152` (пароль БД, API-ключи, `ARTEX_RUNNER_TOKEN`, `ARTEX_SECRET_KEY`, `OTEL_EXPORTER_OTLP_HEADERS`), `docker-compose.yml:205-244` (runner token, прочие настройки). `server/envseal.go:15-25,38-42` и `server/env_scrub.go:5-57` защищают `/proc/<pid>/environ` и дочерние процессы, но не меняют то, что Docker хранит env контейнера и показывает в `docker inspect`.
- **Обоснование риска.** Любой, у кого есть доступ к Docker API (член группы `docker`), и так имеет root-эквивалент; поэтому это не отдельная эскалация, а напоминание о цене такого доступа. Плюс секреты могут попасть в `docker inspect`/диагностические дампы/скрипты мониторинга.
- **Защитное исправление (опционально).** Для чувствительных значений использовать Docker secrets/file-based env (`*_FILE`) там, где приложение это поддерживает, или смонтированные с 0600 файлы; ограничить круг лиц с доступом к Docker API; не прикладывать вывод `docker inspect` к тикетам.
- **Безопасная проверка (синтетика).** На тестовом контейнере с фиктивными значениями: `docker inspect <ctr> --format '{{json .Config.Env}}'` показывает значения — задокументировать как известное свойство. Никаких реальных секретов.
- **Влияние на совместимость.** Переход на file-based секреты потребует поддержки в приложении — отдельная задача, не в первой фазе.

---

### 3.1. Статус исправлений после фаз 1, 1b, 2

| Находка | Шаг | Статус | Что фактически проверено | Что остаётся |
|---|---|---|---|---|
| SEC-02 | R1 | Исправлено в коде | `bash -n`; `scripts/test-hardening-stage1.sh`: `set_env`/`sed_env` дают `0600`, `.env.bak` удаляется при успехе и ошибке; ручной before/after для `cp`-паттерна | Полный прогон `install.sh`/`update.sh` на чистой установке — UNVERIFIED (не запускались) |
| SEC-08 | R1 | Исправлено в коде | `backup.sh` с заглушкой docker и `umask 022`: каталог `700`, дамп и архив `600`; `test-backup-env.sh` проходит | Реальный дамп PostgreSQL/`--with-data` на стенде — UNVERIFIED |
| SEC-03 | R2 | Исправлено (config/script) | `.env.example` отклоняется compose; guard отклоняет пустой/`change-me-please`/кавычки/CR, принимает синтетический пароль | Прямой `docker compose up` со старым `.env` с плейсхолдером не блокируется compose |
| SEC-12 | R3 | Исправлено (config/script), контейнер UNVERIFIED | `docker compose config` показывает `-H @-`; точная команда с реальным curl 8.7.1 и loopback-сервером передала `Authorization` и не показала токен в `ps` | Сборка/запуск runner-образа и `ps` внутри контейнера не выполнялись |
| SEC-01 | R7 / вариант A (1b) | **Открыт**; вариант A (`scripts/artex-vm.sh`) проверен на реальной одноразовой Lima VM — `PASS (runtime, limited)` | `scripts/artex-vm.sh verify` 7/7 PASS на Lima 2.3.2 (`vz`, Ubuntu 24.04.5, Docker 29.1.3): нет host-mounts/`/Users`, context `default`, daemon `lima-artex-vm`, только `artex*`, `8787`/`8788` только loopback, `8789` закрыт; канарейка `-v /Users` пуста, `host.lima.internal:8787` refused; `scripts/test-sec01-vm.sh` 83/83 (заглушки; stub `lsof` возвращает 1) | Полный раздел 5.3: worker через runner с реальным заданием, egress-блокировки, LAN-сервисы macOS из VM, устойчивость гипервизора, цепочка поставки cloud-образа/Ubuntu-пакетов, другие версии Lima/`qemu` — **UNVERIFIED**; независимое ревью |
| SEC-05 | R5 | Исправлено (config) + PASS (runtime, limited) | `test-hardening-stage2.sh` 70/70; в Lima VM `docker inspect`: `ro=true`, `capdrop=[ALL]`, `capadd` = 6 caps Helm, `user=0:0`, `tmpfs=/tmp`; `[isolation] self-test passed`; `/api/health` `{"ok":true}`; HTTP 200 с хоста; `verify` 7/7 | Создание задачи, Playwright/браузер, MCP, запись артефактов под `read_only` — UNVERIFIED; неучтённые пути записи в будущих релизах |
| SEC-06 | R6 | Исправлено (config) + PASS (runtime, limited) | `test-hardening-stage2.sh` 70/70 (YAML + `compose config`, дефолты и override); в VM cgroup `memory.max` 3 GiB/512 MiB/1 GiB, pids 1024/256/256, `max_wal_size=1GB`; тестовый контейнер 128m с аллокацией 300 MiB убит OOM (rc=137) | Memory-hog внутри панели/postgres, длительная нагрузка на postgres с WAL 1GB, GHCR pull/запуск — UNVERIFIED |
| SEC-01 (R7.1/R7.3) | R7 | **Открыт** (сужение blast radius) | runner: `read_only: true` + `tmpfs /tmp` + лимиты; в VM `touch /app/x` → `Read-only file system`, `/tmp`/`data/tasks` доступны, healthy; `rotate-runner-token.sh`: в VM `.env` ротирован (600, 64 hex), panel+runner пересозданы, панель подключилась к runner, health ok; `test-rotate-runner-token.sh` 8/8 | `read_only`/caps/лимиты **не** изолируют Docker socket; изоляция — только вариант A + независимое ревью; проверка runner API со старым токеном не выполнялась |
| SEC-04, 07, 09–11, 13–16 | — | Не исправлялись в фазе 1/2 | — | См. `REMEDIATION_PLAN.md`; SEC-01 — `DOCKER_SOCKET_ISOLATION.md` |

Подробные логи и ограничения — `FIX_VERIFICATION.md`.

---

## 4. Подтверждённые защитные механизмы (не ломать)

- **Worker/egress-proxy контейнеры** (`sandbox/docker.go:1853-1856,1954-1963`): `ReadonlyRootfs: true`, `CapDrop: ALL`, `no-new-privileges`, `PidsLimit` 128/512, лимиты памяти/CPU, `User 10001`, tmpfs, минимум bind-монтирований. Egress-политика default-deny и `IsNeverAllowedIP` (loopback/link-local/metadata) — сохранять при любых изменениях.
- **Runner API** (`sandbox/runner.go:57,71-77`): Bearer-токен обязателен, сравнение constant-time, пустой токен запрещён; `/v1/health` тоже за авторизацией; сеть `runner-net` — `internal: true`.
- **Панель**: JWT подписывается ключом `keys/jwt.key` (0700/0600, `server/auth.go:91-120,175`), сессии в БД с ревокацией (`issueSession`/`authLogout`), bcrypt, лимитер логина по IP с экспоненциальной блокировкой (`server/login_limit.go`), защита от timing (dummy hash), CSRF-защита через Origin-проверку, cookie-маркер не является креденшелом, rate limit на смену пароля, серверные security-заголовки (`server/security_headers.go`), `no-new-privileges`, очистка/запечатывание env (`envseal.go`/`env_scrub.go`), маскирование URL-креденшелов в логах (`logsink.go:175`), редакция логов.
- **Секреты в БД шифруются** (`ARTEX_SECRET_KEY`/`keys/secret.key`), есть скрипт атомарной ротации `scripts/rotate-secrets.sh`; JWT-ключ и secret key не монтируются в runner (`docker-compose.yml:197-200`).
- **Установщик**: генерирует пароль БД и runner token, `config.json` создаёт с `chmod 600` (`install.sh:442`), проверяет world-writable Docker socket (`install.sh:297-299`), нормализует CRLF в `.env`, не печатает токены.
- **Compose**: loopback bind по умолчанию (`ARTEX_BIND_ADDR=127.0.0.1`, `.env.example:5`; `docker-compose.yml:153-155`), отдельные internal-сети, `x-logging` с ротацией, digest-пины базовых образов и инструментов, `security_opt`/`cap_drop` у runner, сайдкары jepa/ghidra с read-only/лимитами.
- **CI/релиз**: GitHub Actions закреплены по SHA, `permissions` минимизированы, release делает SBOM (Syft) и provenance attestations (`.github/workflows/release.yml`), есть `dependabot.yml`.
- **Обновления/телеметрия — opt-in**: `ARTEX_UPDATE_CHECK` по умолчанию выключен (`server/update_check.go:15-27`), OTEL по умолчанию выключен (`telemetry/telemetry.go:83-89`), захват содержимого GenAI — отдельный opt-in (`telemetry/telemetry.go:130-137`).

## 5. Проверенные файлы

Полностью (29): `Dockerfile`, `Dockerfile.runner`, `Dockerfile.worker`, `Dockerfile.egress-proxy`, `Dockerfile.mcp-rea`, `Dockerfile.jepa`, `egress-guard/Dockerfile`, `docker-compose.yml`, `docker-compose.ghcr.yml`, `docker-compose.desktop.yml`, `docker-compose.sandbox.yml`, `docker-compose.egress.yml`, `docker-compose.ghidra.yml`, `docker-compose.jepa.yml`, `docker-compose.bench.yml`, `docker-compose.orbstack.yml`, `docker-compose.selinux.yml`, `.env.example`, `.dockerignore`, `.gitignore`, `SECURITY.md`, `install.sh`, `reset-password.sh`, `start.sh`, `sandbox/runner.go`, `server/login_guard.go`, `server/update_check.go`, `server/security_headers.go`, `server/frame_ancestors.go`.

Частично/целевым grep (24): `update.sh`, `cmd/artex-runner/main.go`, `web/src/lib/auth.ts`, `scripts/verify.sh`, `sandbox/docker.go`, `sandbox/types.go`, `server/auth.go`, `server/login_limit.go`, `server/envseal.go`, `server/env_scrub.go`, `server/logsink.go`, `server/isolation_unix.go`, `server/isolation.go`, `telemetry/telemetry.go`, `scripts/backup.sh`, `scripts/rotate-secrets.sh`, `egress-guard/entrypoint.sh`, `deploy/helm/artex/templates/panel.yaml`, `deploy/helm/artex/templates/runner.yaml`, `deploy/helm/artex/values.yaml`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `.github/workflows/bot.yml`, `go.mod`.

Дополнительно выполнены репозиторные grep-сверки (без чтения всех совпадений): сигнатуры закоммиченных секретов, `chmod/umask`, JWT/cookie/CSRF/bcrypt, логирование токенов, CSP, `get.docker.com`/`curl | sh`, опасно закреплённые GitHub Actions, `npm` lifecycle, `pip`/`apt`/`bbot`, права бэкапов, телеметрия/update-check.

**Фаза 1b:** добавлены `scripts/artex-vm.sh`, `scripts/test-sec01-vm.sh` (изучены Lima YAML/CLI, `install.sh` run-flow, `docker-compose.yml` порты/тома, пакеты Ubuntu noble); проверялись заглушками (83/83), затем реальным прогоном на одноразовой Lima VM 2.3.2 (`create`/`copy`/`install.sh`/`verify` + базовые канарейки; 3 дефекта найдены и исправлены; см. `FIX_VERIFICATION.md`, 5.1).

**Фаза 2 (этап 2, R5/R6/R7.1/R7.3):** перепроверены `docker-compose.yml`, `docker-compose.ghcr.yml`, `deploy/helm/artex/templates/panel.yaml`, `deploy/helm/artex/values.yaml`, `Dockerfile` (runtime-стадия), `Dockerfile.runner`, `start.sh`, `sandbox/docker.go`, `sandbox/policy.go`, `cmd/artex-runner/main.go`, `scripts/rotate-secrets.sh`; добавлены `scripts/test-hardening-stage2.sh` (70/70) и `scripts/rotate-runner-token.sh` + `scripts/test-rotate-runner-token.sh` (8/8); профиль и лимиты проверены на той же одноразовой Lima VM (см. `FIX_VERIFICATION.md`, 5.2).

**Фаза 1:** перепроверены изменённые файлы (`install.sh`, `update.sh`, `.env.example`, `docker-compose.yml`, `docker-compose.ghcr.yml`, `scripts/backup.sh`, `README.md`, `INSTALL.md`, `docs/OPS.md`, `docs/install-video-script.md`, `docs/hardening/*`) и относящиеся к ним тесты/скрипты (`scripts/test-hardening-stage1.sh` — новый, `scripts/test-backup-env.sh`, `scripts/test-runner-token.sh`, `scripts/test-docker-sock.sh`, `scripts/test-rotate-secrets.sh`, `scripts/test-reset-password.sh`, `scripts/rotate-secrets.sh`, `scripts/start.sh` — только заголовки/выборочно, `Dockerfile.runner`, `deploy/helm/artex/templates/runner.yaml`). Исходный перечень 53 файлов выше относится к первичному аудиту; фактическое число файлов, затронутых в фазе 1, — в `FIX_VERIFICATION.md` и `MASTER_PLAN.md`.

## 5.1. Отклонённые и переклассифицированные утверждения

- **Отклонённых находок нет**: все SEC-01…SEC-16 повторно подтверждены на ревизии `fbcf8cb…`.
- **Переклассифицировано:** ни одна находка не является «доказанной уязвимостью» или эксплойтом. SEC-01/SEC-05/SEC-13 — небезопасные архитектурные/конфигурационные условия; SEC-02/SEC-03/SEC-08/SEC-12/SEC-14/SEC-16 — небезопасные настройки/дефолты; SEC-04/SEC-07/SEC-09/SEC-11 — риски цепочки поставки; SEC-10 — условие риска (требует XSS). Практическая эксплуатация не проверялась.
- **Подтверждённые, но не доказанные как эксплуатируемые:** SEC-01 (нужен доступ к runner/панели/токену), SEC-10 (нужен XSS), SEC-13 (нужен включённый overlay и компрометация контейнера), SEC-07/SEC-09/SEC-04/SEC-11 (нужна компрометация upstream/реестра/канала).
- **Ложные PASS-критерии из первой версии `VERIFICATION_PLAN.md` исправлены:** конфигурационная проверка (`docker compose config`) больше не считается доказательством рантайм-свойств; «атака не воспроизвелась» не считается PASS; отдельное имя Compose-проекта не считается изоляцией; digest не считается доверенностью издателя; read-only rootfs не считается защитой от Docker socket.

## 6. Непроверенные области

- **Зависимости и CVE**: сканеры (`govulncheck`, `pip-audit`, `npm audit`, Trivy/Grype) не запускались; версии в `go.mod`/`go.sum`, `web/package-lock.json`, lock-файлах bbot/JEPA не анализировались на известные уязвимости.
- **Рантайм-поведение**: реальный запуск панели, runner, worker, egress-proxy, проверка self-test’ов и Landlock на конкретном ядре/ОС не выполнялись.
- **XSS-поверхность фронтенда**: `web/src/**` (161 TSX/135 TS) полностью не ревьюились; места `dangerouslySetInnerHTML`, рендер Markdown/логов, обработка имён файлов не проверялись.
- **Агентская логика и инструменты**: `agent/`, `cmd/artex-worker`, MCP-мост, `landlock/`, `intercept/`, `traffic/`, `sandbox/egress`, `sandbox/policy.go` (кроме общих сведений), `notify/`, `wire/`, `android/` — не аудировались детально.
- **Полный Helm-чарт**: просмотрены только `panel.yaml`, `runner.yaml` и фрагменты `values.yaml`; сетевые политики/admission/RBAC не проверялись.
- **Реальная конфигурация хоста владельца**: права `.env`/`./data`/`./keys`/`./skills`, состояние Docker Desktop, firewall, наличие иных контейнеров/проектов, содержимое бэкапов — не проверялись (и не должны были). В фазе 1 проверялись только синтетические временные файлы на macOS.
- **Windows/macOS-специфика**: на macOS проверены права файлов в temp-каталогах и loopback-команда healthcheck (curl 8.7.1); Docker Desktop File sharing, сборка/запуск контейнеров, Podman/OrbStack и Windows не тестировались.
- **Опциональные сайдкары** `jepa`, `ghidra`, `mcp-rea`: проверены только Dockerfile/compose-обвязки, не код сервисов.

## 7. Ограничение ответственности

Отчёт описывает состояние репозитория на исходной ревизии `fbcf8cb` и результаты этапа 1 в отдельной рабочей копии. Он не является пентестом и не гарантирует отсутствие уязвимостей в непроверенных областях. Перед применением исправлений владельцу следует сделать резервную копию и проверять изменения на отдельной копии/стенде в соответствии с `VERIFICATION_PLAN.md`. Статус: **READY FOR INDEPENDENT SECURITY REVIEW**.
