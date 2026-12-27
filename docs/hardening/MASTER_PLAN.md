# ARTEX-Hardened — мастер-план защитного аудита и устранения рисков

- Репозиторий: `https://github.com/DemonOfEnd/ARTEX-Hardened`
- Исходная ревизия: `fbcf8cb44da71d3f8746ddcc95188c3c02a7ab2b` (`main`, 2026-12-25)
- Рабочая копия: `/Users/artyemkafafi/Documents/artex-hardened-audit/repo`
- Дата обновления: 2026-12-27
- Текущая фаза: **1 + 1b + этап 2 + фаза 3 — Zero-Configuration Secure Bootstrap (`./artex start`): единая команда, авто-генерация секретов внутри VM, идемпотентность, readiness, mock/unit/real-VM проверки**
- Окружение владельца: macOS Intel x86_64, Docker Desktop, 4 ядра / 4 потока, 16 GB RAM
- Итоговый статус: **READY FOR INDEPENDENT SECURITY REVIEW** (не «ARTEX безопасен»)

## 1. Цель и рамки

Цель — устранить реальные риски для **компьютера владельца, его файлов и секретов**, а не «улучшить отчёт». Приоритет: изоляция runner с Docker socket, права секретов/бэкапов, лимиты ресурсов, цепочка поставки, административный интерфейс. Модель/LLM считается недоверенной (см. `THREAT_MODEL.md`, раздел 5): защита не должна зависеть от того, что модель откажется выполнять внедрённую инструкцию.

Рамки и ограничения:

- Работа только в отдельной копии; оригинальная установка ARTEX, её контейнеры, данные, конфигурация и секреты не затрагивались.
- В фазе 0 — статический анализ. В фазе 1 — локальные проверки на синтетике (временные каталоги, заглушки `docker`/`psql`, loopback-сервер) и правки R1–R4. В фазе 1b — реализация варианта A для SEC-01 (`scripts/artex-vm.sh`), синтетические тесты с заглушками `limactl`/`lsof`/`qemu`, а затем **реальный прогон на одноразовой Lima VM** (Lima 2.3.2 `vz`, Ubuntu 24.04.5): `create` → `copy` → `install.sh` (all-docker; образы собраны, стек `artex`/`runner`/`postgres` запущен внутри VM) → `verify` 7/7 PASS + базовые канарейки. Образы и контейнеры на Docker Desktop хоста не собирались и не запускались; автономные задачи, наступательные инструменты, LLM API и внешние цели не использовались; реальные секреты владельца не читались (в VM — случайный пароль БД, пустой `ANTHROPIC_API_KEY`).
- В фазе 2 (этап 2, R5/R6/R7.1/R7.3) — усиление compose-профиля: панель `user: "0:0"` + `read_only` + `/tmp` tmpfs + `cap_drop: ALL` + 6 capabilities из Helm; лимиты `pids_limit`/`mem_limit`/`cpus` для panel/postgres/runner и `max_wal_size` 1GB (настраиваемо в `.env`); runner `read_only` + `tmpfs`; новый `scripts/rotate-runner-token.sh`. Проверено `docker compose config` (оба compose), `scripts/test-hardening-stage2.sh` (70/70), `scripts/test-rotate-runner-token.sh` (8/8) и **запуском на той же одноразовой Lima VM**: `docker inspect`/cgroup подтвердили профиль и лимиты, панель прошла isolation self-test и отвечает 200, тестовый контейнер убит OOM на лимите 128m, ротация токена пересоздала panel+runner. Образы/контейнеры на Docker Desktop хоста по-прежнему не собирались и не запускались; автономные задачи, наступательные инструменты, LLM API и внешние цели не использовались; реальные секреты владельца не читались.
- Защищаемые активы: ФС хоста, SSH-ключи, API-токены, персональные данные, Docker Desktop/Engine, локальные БД, остальные проекты.
- Запрещено: выдумывать CVE/тесты/компоненты, считать находку эксплойтом без доказательства, делать массовые рефакторинги, отключать механизмы безопасности, выполнять push/merge/публикацию.
- Не изменялись наступательные инструменты, алгоритмы автономных атак, планировщик и эффективность наступательных задач: дифф затрагивает только установку/обновление, права файлов, healthcheck и документацию.

## 2. Карта документов

| Документ | Назначение | Статус |
|---|---|---|
| `THREAT_MODEL.md` | Активы, недоверенные источники, границы доверия, сценарии S1–S9, раздел 5 «Untrusted Content & Host Safety» | обновлён |
| `SECURITY_AUDIT.md` | Реестр `SEC-01…SEC-16`, доказательства, риски, фиксы, проверки, совместимость; статус после фаз 1, 1b, 2 | обновлён (фаза 2) |
| `REMEDIATION_PLAN.md` | Этапы 0–4, шаги `R1…R15`, критерии приёмки, откат, порядок, шлюзы | обновлён |
| `VERIFICATION_PLAN.md` | Безопасные проверки «до/после», статусы без ложного PASS, регрессионный smoke | обновлён |
| `FIX_VERIFICATION.md` | Фактические результаты R1–R4, фазы 1b (SEC-01) и этапа 2 (R5/R6/R7.1/R7.3): ID, доказательство, файлы, проверка, результат, остаточные риски, совместимость | обновлён (фаза 2) |
| `DOCKER_SOCKET_ISOLATION.md` | Решение по SEC-01 для macOS/Docker Desktop: вариант A реализован как `scripts/artex-vm.sh` (Lima VM без host-mounts) и проверен на реальной одноразовой Lima VM 2026-12-26 (`PASS (runtime, limited)`); не утверждает, что риск устранён | обновлён (фаза 1b + стендовый прогон) |
| `OPERATOR_CHECKLIST.md` | Чек-лист владельца для macOS/Docker Desktop (R4) | новый |
| `MASTER_PLAN.md` | Этот документ: сводка, дорожная карта, решения, completion gate | обновлён |

## 3. Дорожная карта (сводно)

| Этап | Содержание | Шаги | Находки | Риск изменений | Статус |
|---|---|---|---|---|---|
| 0 | Аудит и документация | — | все | нет | **Завершён** (фаза 0) |
| 1 | Быстрые исправления скриптов/конфигурации | R1–R4 | SEC-02, 03, 08, 12 (+ чек-лист) | низкий | **Реализован в фазе 1**; проверки — `FIX_VERIFICATION.md`; end-to-end/стенд — UNVERIFIED |
| 1b | Вариант A для SEC-01: отдельная Lima VM только для ARTEX | `scripts/artex-vm.sh` + `scripts/test-sec01-vm.sh` | SEC-01 (снижение риска, не устранение) | средний (новая VM, не на хосте) | **Реализован и проверен на реальной одноразовой VM**: `create`/`install`/`verify` 7/7 PASS + базовые канарейки (`PASS (runtime, limited)`); stub-тесты 83/83 PASS; 3 дефекта найдены и исправлены; полный раздел 5 и независимое ревью — впереди |
| 2 | Укрепление compose-профиля | R5–R8 | SEC-01, 05, 06, 13 | средний (нужен стенд) | **Частично реализован (фаза 2):** R5 (профиль панели), R6 (лимиты), R7.1 (read_only runner), R7.3 (ротация `ARTEX_RUNNER_TOKEN`) — `PASS (config/runtime, limited)` на Lima VM; R8 и R7.2 (вариант A — сделан в 1b) — см. ниже; SEC-01 открыт |
| 2.5 (фаза 3) | Zero-Configuration Secure Bootstrap | `./artex` + `scripts/artex-bootstrap.sh` + `scripts/artex-doctor-guest.sh` + `scripts/lib/artex-*` | SEC-01 (эргономика/дефолт варианта A), SEC-02/03 (сохранение гигиены секретов) | средний | **Реализован**: единая команда `./artex start`, авто-секреты только внутри VM, идемпотентность, readiness с хоста, тесты unit/mock/real-VM; отчёт — `FIX_VERIFICATION.md`, раздел 9 |
| 3 | Цепочка поставки и обновления | R9–R12 | SEC-04, 07, 09, 11 | средний | Запланирован; **не начинался** |
| 4 | Код приложения и опциональные улучшения | R13–R15 | SEC-10, 14, 15, 16 | средний/высокий для CSP | Запланирован; **не начинался** |

**Что реально сделано в фазе 1:** R1 (права `.env`/`.env.bak`/бэкапов), R2 (пустой пароль + guard от `change-me-please`), R3 (healthcheck через stdin), R4 (`OPERATOR_CHECKLIST.md`), плюс исправление документации и новый регрессионный тест `scripts/test-hardening-stage1.sh`.

**Что реально сделано в фазе 1b (SEC-01, вариант A):** `scripts/artex-vm.sh` (Lima VM `artex-vm`: `mounts: []`, свой Docker из Ubuntu-пакетов, `hostLoopback: false` для `vz`, лимиты 3 CPU / 6 GiB / 30 GiB, tar-копирование только верхнеуровневых элементов без `.env`/`backups`/`data`/`keys`/`config.json`/`.git`/`node_modules`/`dist` с сохранением вложенных `knowledge/data`, `verify` и `destroy`), `scripts/test-sec01-vm.sh` (83/83 PASS с заглушками), подключение в `scripts/verify.sh`/CI, обновлённые `DOCKER_SOCKET_ISOLATION.md`, `FIX_VERIFICATION.md`, `OPERATOR_CHECKLIST.md`. **Реальный прогон 2026-12-26:** Lima 2.3.2 установлена (`brew install lima`), `create` → `copy` → `install.sh` внутри VM → `verify` 7/7 PASS; канарейки: `/Users` через Docker VM пуст, `host.lima.internal:8787` и LAN-IP:8787 refused, `8787` на хосте только `127.0.0.1` (HTTP 200), `8788` тоже только loopback, `8789` закрыт, Docker Desktop (`desktop-linux`, чужие проекты) не затронут. Найдены и исправлены 3 дефекта инструмента: группа `docker` в первой SSH-сессии, `tar --exclude` на macOS вырезал вложенный `knowledge/data`, `verify` падал из-за `pipefail`+`lsof` exit 1. Первая сборка worker в VM упала на hash-пине `frida` (транзиентно повреждённый ответ сети; повторная сборка прошла, hash совпал).

**Что реально сделано в фазе 2 (этап 2, R5/R6/R7.1/R7.3):** `docker-compose.yml` и `docker-compose.ghcr.yml` — панель `user: "0:0"`, `read_only: true`, `tmpfs: /tmp`, `cap_drop: [ALL]`, `cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, KILL]`; лимиты: панель 1024 pids / `3g` / `2.0` CPU, postgres 256 / `1g` / `1.0` + `max_wal_size=${ARTEX_POSTGRES_MAX_WAL_SIZE:-1GB}` (было жёстко 4GB), runner 256 / `512m` / `0.5` + `read_only: true` + `tmpfs: /tmp`; все лимиты в `.env` (`.env.example`, `docs/OPS.md`). Добавлены `scripts/rotate-runner-token.sh` (атомарная ротация `ARTEX_RUNNER_TOKEN` в `.env` 0600 + пересоздание panel/runner, отказ на symlink/дубли/отсутствие строки, `--no-restart`), `scripts/test-hardening-stage2.sh` (70/70: YAML + `docker compose config --format json`, дефолты и override), `scripts/test-rotate-runner-token.sh` (8/8); оба теста в `scripts/verify.sh` и CI. **На Lima VM (2026-12-26):** `docker inspect` панели `ro=true capdrop=[ALL] capadd=[CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID] mem=3221225472 nanocpus=2000000000 pids=1024 tmpfs=/tmp`, `[isolation] self-test passed`, `/api/health` `{"ok":true}`, с хоста HTTP 200; runner `ro=true mem=536870912 nanocpus=500000000 pids=256`, `touch /app/x` → `Read-only file system`, healthy; postgres `mem=1073741824 nanocpus=1000000000 pids=256`, `max_wal_size=1GB`; тестовый контейнер `--memory=128m` с `bytearray(300 MiB)` убит OOM (rc=137); `rotate-runner-token.sh` в VM пересоздал panel+runner (оба Up, панель `connected to artex-runner`, health ok); `verify` 7/7 PASS.

**Что не сделано:** R8 (egress-guard), R9–R15; функциональный smoke панели под `read_only`/caps (создание задачи, Playwright/браузер, MCP, запись артефактов), memory-hog внутри самой панели/postgres, длительная нагрузка на postgres с WAL 1GB, pull/запуск `docker-compose.ghcr.yml`; полный smoke раздела 5.3 (запуск worker через runner с заданием, egress-блокировки), проверка LAN-доступа из VM к сервисам macOS и устойчивости гипервизора, независимое ревью; `qemu`-режим и другие версии Lima; `shellcheck`/CI. SEC-01 остаётся открытым.

## 4. Приоритеты и статус находок

| Приоритет | Находки | Статус после фазы 1 | Следующее действие |
|---|---|---|---|
| 1 | SEC-01 (High) | **Открыт**. Runner = root + Docker socket; read-only rootfs/`cap_drop`/имя проекта не устраняют. Вариант A (`scripts/artex-vm.sh`) проверен на одноразовой Lima VM 2.3.2 (`PASS (runtime, limited)`; stub-тесты 83/83); R7.1 (`read_only`+`tmpfs`+лимиты runner) и R7.3 (`rotate-runner-token.sh`) выполнены и проверены в VM | Владельцу: решить судьбу запущенной `artex-vm` (рабочая или `destroy`); провести оставшиеся проверки раздела 5 (worker smoke, LAN-сеть, гипервизор, цепочка поставки) и независимое ревью; R7 — только сужение blast radius |
| 2 | SEC-02, SEC-08 (Medium) | **Исправлено в коде**, PASS (script); end-to-end UNVERIFIED | Проверить фактические права на хосте по чек-листу; поправить старые бэкапы `644/755` |
| 2 | SEC-03 (Low), SEC-12 (Low) | **Исправлено** (config/script); SEC-12 в контейнере UNVERIFIED; старый `.env` в обход скриптов compose не ловит | R3-стенд после сборки runner; владельцу сменить пароль, если в `.env` был `change-me-please` |
| 3 | SEC-05, SEC-06 (Medium) | **Исправлены (config) + PASS (runtime, limited)** на Lima VM: панель read-only/caps/self-test/health; лимиты в cgroup и `compose config`, OOM-kill тестового контейнера; функциональный smoke панели и нагрузка — UNVERIFIED | Владельцу/ревьюеру: прогнать задачу и браузер/MCP под профилем; при нехватке памяти поднять `ARTEX_PANEL_MEM_LIMIT` и др. в `.env` |
| 3 | SEC-13 (Medium) | Открыт | R8 (egress-guard) — только если используется `docker-compose.egress.yml` |
| 3 | SEC-04, SEC-07, SEC-09 (Medium) | Открыты | R9–R11; digest не считать доверенностью издателя |
| 4 | SEC-10 (Medium), SEC-11 (Low), SEC-14 (Low), SEC-15, SEC-16 (Low/Info) | Открыты | R12–R15; SEC-10 — отдельный проект с XSS-ревью и браузерным smoke |

**Минимальный набор для владельца:** R1–R7 уже в коде (R1–R4 — фаза 1; R5/R6/R7.1/R7.3 — фаза 2; R7.2 — вариант A в 1b) и проверены на синтетике/одноразовой Lima VM; владельцу — решить судьбу запущенной `artex-vm` и прогнать функциональный smoke под новым профилем; далее R9–R11; R8 — если используется egress-guard; R13 — отдельным проектом. До завершения проверок раздела 5 и независимого ревью SEC-01 не считать устранённым; не запускать реальные чувствительные задачи на Docker Desktop, где расшарен весь `/Users`.

## 5. Роли и процесс

| Роль | Ответственность |
|---|---|
| Владелец ARTEX | Решение о применении, проверка фактических прав/File sharing, резервные копии, приёмка на стенде |
| Исполнитель исправлений | Отдельная ветка/копия, минимальный дифф на шаг, приложение результатов проверки |
| Независимый ревьюер по безопасности | Проверка диффа, стендовых логов, остаточных рисков; подтверждение, что механизмы не ослаблены |

Правила: один шаг `R#` — одна цель; проверка на синтетике; без push/merge до независимого ревью; ложный PASS запрещён (`VERIFICATION_PLAN.md`, 0.1). Статус `UNVERIFIED` не считается выполненным.

## 6. Журнал решений

| # | Решение | Обоснование | Статус |
|---|---|---|---|
| D1 | Аудит в отдельной копии, без оригинальной установки | Исключить влияние на рабочую систему | Принято |
| D2 | В фазе 0 код не менять; в фазе 1 — только R1–R4 | Сначала проверяемый отчёт, затем минимальные независимые исправления | Выполнено |
| D3 | Runner считать Tier-0 | Docker socket = root-эквивалент на Linux / контроль Docker Desktop VM и расшаренных файлов | Принято |
| D4 | Не считать worker/read-only/имя проекта полноценной изоляцией от хоста | Соответствует `SECURITY.md` и проверке границ | Принято |
| D5 | Не использовать сканеры и не заявлять CVE | Запрещено заданием; версии зависимостей не проверялись | Принято |
| D6 | Socket-proxy — только дополнительный слой, не замена отдельной VM | Сырой Docker API не безопасен для multi-tenant; прокси не реализован | Открыто |
| D7 | В документации разделены «небезопасная настройка» и «доказанная уязвимость» | Эксплойты не запускались; SEC-02 на macOS маскировался из-за GNU-only `chmod --reference` | Принято |
| D8 | Для macOS рекомендуется отдельная лёгкая Linux-VM только для ARTEX; сужение File sharing — временная мера | Docker Desktop VM общая для контейнеров/проектов; расшаренные каталоги доступны через socket | Принято; вариант A реализован инструментом `scripts/artex-vm.sh` и проверен на реальной Lima VM 2026-12-26 (`PASS (runtime, limited)`) |
| D11 | Выбран и реализован вариант A (Lima VM `mounts: []`, Docker из Ubuntu-пакетов, без `get.docker.com`, tar-копирование только верхнеуровневых элементов без секретов/данных) | Наиболее сильное разделение без покупки железа; соответствует 16 GB RAM при 3 CPU / 6 GiB / 30 GiB; Docker Desktop не участвует | Реализовано и проверено на реальной VM (`verify` 7/7 + базовые канарейки) |
| D12 | `PASS (runtime, limited)` ставится только после реального `create`/`install`/`verify` и канареек; SEC-01 не считается устранённым до независимого ревью и полного раздела 5 | Реальный прогон 2026-12-26: Lima 2.3.2 `vz`, Ubuntu 24.04.5; найдены и исправлены 3 дефекта, которых заглушки не ловили | Выполнено ограниченно; SEC-01 открыт |
| D13 | Профиль панели и лимиты берутся из Helm (`panel.yaml`/`values.yaml`) с поправкой памяти панели 3 GiB вместо 4 GiB под 6 GiB Lima VM; все лимиты настраиваются в `.env`; `read_only` runner — только сужение поверхности | На 6 GiB VM сумма 4+2+0.5 GiB не оставляла места worker'у (2 GiB default); `read_only`/caps не ограничивают Docker socket | Принято; проверено `compose config` и на Lima VM (OOM-kill тестового контейнера); функциональный smoke/нагрузка — UNVERIFIED |
| D14 | Ротация `ARTEX_RUNNER_TOKEN` — отдельный скрипт (`scripts/rotate-runner-token.sh`), а не часть `rotate-secrets.sh` | У `rotate-secrets.sh` другая семантика (ключи шифрования/JWT, перешифровка БД, инвалидация сессий); токен runner — общий секрет panel+runner, меняется пересозданием двух контейнеров | Принято; 8/8 тестов и проверка в Lima VM |
| D9 | Healthcheck через `printf | curl -H @-`; проверка на хосте с loopback-сервером | Токен не попадает в argv; в собранном образе не проверялось | Принято, контейнер UNVERIFIED |
| D10 | `docker compose config` с `change-me-please` не считается провалом/успехом SEC-03 | Compose проверяет только непустоту; guard реализован в скриптах | Принято |

## 7. Открытые вопросы для владельца

1. Какой список путей реально расшарен в Docker Desktop → Settings → Resources → File sharing? Есть ли там `/Users`/домашний каталог/другие проекты? (Для варианта A Docker Desktop ARTEX не участвует; на хосте в `desktop-linux` видны чужие проекты — их изоляция от ARTEX теперь обеспечивается тем, что ARTEX работает в отдельной VM.)
2. Оставить ли запущенную `artex-vm` (Lima 2.3.2, `vz`, Ubuntu 24.04.5, `artex` `dev`, случайный пароль БД, пустой `ANTHROPIC_API_KEY`) как рабочую ARTEX или удалить (`./scripts/artex-vm.sh destroy`) после проверок? Готов ли владелец принять остаточные риски варианта A (LAN-доступ из VM к сервисам macOS, гипервизор, цепочка поставки cloud-образа/пакетов)?
3. Используется ли `docker-compose.egress.yml`? Если нет — R8 откладывается.
4. Допустим ли переход обновлений на подписанные теги (R10) или остаётся `main`? Есть ли у upstream подписанные релизные теги?
5. Кто проводит независимое ревью и есть ли у него одноразовый стенд для контейнерных проверок (SEC-01/05/06/12/13)? Нужно ли владельцу прогнать реальную задачу с браузером/MCP под `read_only`-профилем панели до внедрения (сейчас это UNVERIFIED)?
5a. Устраивают ли дефолтные лимиты 3 GiB / 1 GiB / 512 MiB и WAL 1GB, или на машине владельца их сразу поднять через `.env`?
6. Приемлемо ли, что существующий `.env` с `change-me-please` при прямом `docker compose up` не блокируется compose (нужен ли отдельный init-guard в приложении)?

## 8. Completion gate фаз 1, 1b, 2

1. **Число проверенных файлов:** в первичном аудите — 53 файла (29 полностью, 24 частично/целевым grep) из 2600 tracked; в фазах 1/1b/2 перепроверено 36 существующих файлов (включая все изменённые и связанные тесты/скрипты, Helm-шаблоны, `Dockerfile`/`Dockerfile.runner`, `start.sh`, `sandbox/docker.go`, `sandbox/policy.go`, `cmd/artex-runner/main.go`, `scripts/rotate-secrets.sh`), создано 6 новых скриптов/тестов (`scripts/artex-vm.sh`, `scripts/rotate-runner-token.sh`, `scripts/test-sec01-vm.sh`, `scripts/test-hardening-stage1.sh`, `scripts/test-hardening-stage2.sh`, `scripts/test-rotate-runner-token.sh`) и 8 документов в `docs/hardening/` (3 новых в фазе 1, остальные обновлены). Полные перечни — `SECURITY_AUDIT.md` раздел 5, `FIX_VERIFICATION.md` раздел 7. Покрытие выборочное.
2. **Confirmed issues по severity:** всего 16 — High 1, Medium 9, Low 4, Informational 2; отклонённых нет. **Исправлено в коде/конфигурации: 6** — SEC-02, SEC-08 (Medium), SEC-03, SEC-12 (Low), **SEC-05, SEC-06 (Medium, фаза 2; PASS config/runtime limited)**. **Осталось открытыми: 10** — High 1 (SEC-01), Medium 5 (SEC-04, 07, 09, 10, 13), Low 2 (SEC-11, 14), Informational 2 (SEC-15, 16). Все — подтверждённые небезопасные настройки/условия, не доказанные эксплойты.
3. **Непроверенные области:** функциональный smoke панели под `read_only`/caps (создание задачи, Playwright/браузер, MCP, запись артефактов), memory-hog внутри самой панели/postgres, длительная нагрузка на postgres с WAL 1GB, pull/запуск `docker-compose.ghcr.yml`; полный smoke раздела 5.3 (worker через runner с реальным заданием, egress), LAN-сервисы macOS из VM, побег из гипервизора, цепочка поставки cloud-образа/пакетов; `qemu`-режим и другие версии Lima; `update.sh` на чистой копии; healthcheck внутри собранного runner; реальный PostgreSQL-дамп; Docker Desktop File sharing и вариант B; CVE/сканеры зависимостей; XSS-поверхность фронтенда; агентская логика/`traffic/`/`intercept/`/`landlock/`/`sandbox/egress`; полный Helm; реальная конфигурация macOS владельца; Windows/OrbStack/Podman; `go test`/фронтенд-тесты (код Go/TS не менялся); `shellcheck`/CI. `scripts/test-reset-password.sh` падает на macOS bash 3.2 из-за пустого массива при `set -u` — воспроизведено на исходном `HEAD`, к нашим изменениям не относится.
4. **Приоритетный план исправлений:** этап 1 (R1–R4) — реализован и проверен локально; этап 1b (вариант A для SEC-01) — реализован и проверен на одноразовой Lima VM (`PASS (runtime, limited)`); **этап 2 (R5, R6, R7.1, R7.3) — реализован и проверен `compose config` + запуском на Lima VM (`PASS (config/runtime, limited)`)**, R8 — если используется egress-guard; далее R9–R11 (установка Docker, подписанные обновления, digest+аттестация) → R8, R12 → R13–R15. Минимум: R1–R7, R9–R11.
5. **Созданные/обновлённые документы:** в `docs/hardening/` — `THREAT_MODEL.md`, `SECURITY_AUDIT.md`, `REMEDIATION_PLAN.md`, `VERIFICATION_PLAN.md`, `MASTER_PLAN.md`, `FIX_VERIFICATION.md`, `DOCKER_SOCKET_ISOLATION.md`, `OPERATOR_CHECKLIST.md` (все 8 обновлены в фазе 2), плюс `docs/OPS.md` и `.env.example`. Новые скрипты/тесты: `scripts/artex-vm.sh`, `scripts/rotate-runner-token.sh`, `scripts/test-sec01-vm.sh`, `scripts/test-hardening-stage1.sh`, `scripts/test-hardening-stage2.sh`, `scripts/test-rotate-runner-token.sh`.
6. **Git diff summary:** 12 изменённых tracked-файлов, `+249 / −32`; новые untracked: `docs/hardening/` (8 файлов) и 6 скриптов/тестов (`scripts/artex-vm.sh`, `scripts/rotate-runner-token.sh`, `scripts/test-sec01-vm.sh`, `scripts/test-hardening-stage1.sh`, `scripts/test-hardening-stage2.sh`, `scripts/test-rotate-runner-token.sh`). Коммиты не создавались, push/merge не выполнялись. Точные выводы — ниже.

### Фактическое состояние рабочей копии

```text
$ git rev-parse HEAD
fbcf8cb44da71d3f8746ddcc95188c3c02a7ab2b

$ git status --short
 M .env.example
 M .github/workflows/ci.yml
 M INSTALL.md
 M README.md
 M docker-compose.ghcr.yml
 M docker-compose.yml
 M docs/OPS.md
 M docs/install-video-script.md
 M install.sh
 M scripts/backup.sh
 M scripts/verify.sh
 M update.sh
?? docs/hardening/
?? scripts/artex-vm.sh
?? scripts/rotate-runner-token.sh
?? scripts/test-hardening-stage1.sh
?? scripts/test-hardening-stage2.sh
?? scripts/test-rotate-runner-token.sh
?? scripts/test-sec01-vm.sh

$ git diff --stat
 .env.example                 | 22 ++++++++++++++++++--
 .github/workflows/ci.yml     |  6 +++++-
 INSTALL.md                   | 16 ++++++++-------
 README.md                    |  8 +++++---
 docker-compose.ghcr.yml      | 49 +++++++++++++++++++++++++++++++++++++++++---
 docker-compose.yml           | 49 +++++++++++++++++++++++++++++++++++++++++---
 docs/OPS.md                  | 35 ++++++++++++++++++++++++++++++-
 docs/install-video-script.md |  4 ++--
 install.sh                   | 40 ++++++++++++++++++++++++++++++++++------
 scripts/backup.sh            |  6 ++++++
 scripts/verify.sh            | 11 ++++++++--
 update.sh                    | 35 +++++++++++++++++++++++++++++++++--
 12 files changed, 249 insertions(+), 32 deletions(-)

$ wc -l docs/hardening/*.md   # после стендового прогона 2026-12-26
     196 docs/hardening/DOCKER_SOCKET_ISOLATION.md
     411 docs/hardening/FIX_VERIFICATION.md
     178 docs/hardening/MASTER_PLAN.md
      87 docs/hardening/OPERATOR_CHECKLIST.md
     207 docs/hardening/REMEDIATION_PLAN.md
     373 docs/hardening/SECURITY_AUDIT.md
     122 docs/hardening/THREAT_MODEL.md
     265 docs/hardening/VERIFICATION_PLAN.md
    1839 total
```

Новые файлы не добавлены в индекс (`git add` не выполнялся), поэтому `git diff --stat` показывает только 12 tracked-файлов; `docs/hardening/` и 6 новых скриптов/тестов (`scripts/artex-vm.sh`, `scripts/rotate-runner-token.sh`, `scripts/test-hardening-stage1.sh`, `scripts/test-hardening-stage2.sh`, `scripts/test-rotate-runner-token.sh`, `scripts/test-sec01-vm.sh`) отображаются как untracked. Коммиты, push и merge не выполнялись.

## 9. Финальный статус

**READY FOR INDEPENDENT SECURITY REVIEW.**

Фазы 1, 1b и этап 2 фазы 2 завершены в пределах выполнимых проверок: R1–R4 реализованы (фаза 1); для SEC-01 выбран и реализован вариант A (`scripts/artex-vm.sh`, 83/83 stub-тестов) и **проверен на реальной одноразовой Lima VM** (`create` → `install.sh` внутри VM → `verify` 7/7 PASS + базовые канарейки; 3 дефекта инструмента найдены и исправлены) — `PASS (runtime, limited)`; в фазе 2 реализованы R5 (панель `read_only`+caps из Helm), R6 (лимиты 3g/1g/512m, pids 1024/256/256, WAL 1GB, всё в `.env`), R7.1 (`read_only`+`tmpfs` runner) и R7.3 (`scripts/rotate-runner-token.sh`) — `PASS (config/runtime, limited)` (панель стартует, self-test и health ok, `docker inspect`/cgroup подтверждают профиль и лимиты, тестовый контейнер убит OOM на 128m, ротация токена пересоздала panel+runner, `verify` 7/7). Результаты и ограничения зафиксированы, ложные PASS не заявляются. ARTEX **не объявляется безопасным**, SEC-01 **не объявляется устранённым** до независимого ревью и полного раздела 5 (worker smoke, LAN-сеть, гипервизор, цепочка поставки). Главные остаточные риски: SEC-01 (Docker socket; вариант A снижает радиус, но LAN-сервисы macOS, гипервизор и цепочка поставки cloud-образа/Ubuntu-пакетов остаются; `read_only`/caps/лимиты runner не изолируют socket; VM `artex-vm` сейчас запущена на машине владельца), SEC-04/SEC-07/SEC-09 (цепочка поставки и обновления), SEC-10 (XSS/сессия), SEC-13 (egress-guard), а также непроверенные функциональные сценарии панели под новым профилем и end-to-end сценарии на хосте.
