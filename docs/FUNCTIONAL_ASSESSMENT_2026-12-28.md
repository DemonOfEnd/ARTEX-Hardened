# Функциональная оценка ARTEX (Hardened) — 2026-12-28/29

**Объект:** `ARTEX-Hardened`, ветка `main`, коммит `805b5793cea0cc14aec9cd17cc4c886732147ad1` (2026-12-27).
**Стенд:** синтетическая Lima VM `artex-vm` (Ubuntu 24.04, Docker 29.1.3, Compose 2.40.3), изолированная копия репозитория `artex-hardened-audit/repo`.
**Ограничения оценки:** код приложения не изменялся; реальные секреты владельца, внешние цели и интернет-мишени не использовались. Агентские сценарии выполнялись только против локального mock-LLM (`192.168.5.16:18080`, OpenAI-совместимый) и локальной синтетической мишени (`192.168.5.15:18081`, `GET /healthz -> {"status":"ok","marker":"MOCK-OK","target":"synthetic"}`). Все секреты (пароль администратора, JWT, setup-token) в отчёт не включены; в логах и артефактах проверено их отсутствие.

---

## 1. Краткое резюме

| Блок | Оценка |
|---|---|
| Аутентификация, сессии, rate limit | **PASS** (26/26 проверок, один FAIL был ошибкой тест-скрипта) |
| API surface, авторизация, заголовки безопасности, CORS | **PASS** (~60 GET-роутов; без токена всё 401, кроме `/api/health` и `/api/ready`) |
| CRUD (категории, шаблоны, компании/scope, правила, настройки) | **PASS** с замечаниями (см. §4) |
| Настройка LLM и защита endpoint URL | **PASS** |
| Полный агентский цикл на mock-LLM и локальной мишени | **PASS** (цели → planner → worker → трафик → finding → отчёт/экспорт) |
| Sandbox/egress (изоляция, deny-by-default для вне-scope) | **PASS** (динамически подтверждено блокированием запроса на `192.168.5.16`) |
| Findings, evidence bindings, отчёты, экспорт, HAR | **PASS** (кроме POE/retests/верификации — UNVERIFIED) |
| Управление задачами (pause/resume/extend/delete, архивы) | **PASS** |
| Intercept (ask → pending → approve) и rewrite-rules | **PASS** |
| UI (embedded Next.js, вход через форму, основные страницы) | **PASS** (базовая навигация; глубокие формы — UNVERIFIED) |
| Ops CLI (`status`, `doctor`, `backup`, `restart`, `logs`) | **PASS** (кроме `update` и восстановления из бэкапа — UNVERIFIED) |
| Реальные LLM, внешние сканеры, MCP, Ghidra, ScopeSentry, JEPA, Android, shared browser, web search, уведомления, chat bridges | **UNVERIFIED** (только статически/по коду) |

**Итог:** ядро продукта — аутентификация, API, агентский движок, sandbox-egress, захват трафика, findings/отчёты, guardrails и базовая эксплуатация — **работает в изолированном стенде**. Обнаруженные замечания относятся в основном к расхождениям README с поведением по умолчанию, нестрогой валидации отдельных API и UX-ловушкам; критических FAIL в проверенных сценариях нет. SEC-01 и прочие внешние/реальные интеграции остаются **UNVERIFIED** и не закрываются этой оценкой.

---

## 2. Методология и окружение

- **Динамика:** HTTP-запросы к панели `http://127.0.0.1:8787` (проброс из VM), `docker compose`/`docker ps` внутри VM, headless Chromium (Chrome for Testing 161) через CDP для UI.
- **Mock-LLM** (`/tmp/mock_llm.py` в VM, контейнер `qa-mock-llm`, `--network host`): OpenAI `/v1/chat/completions` (non-stream и stream) и Anthropic `/v1/messages` ping. Роль определяется по набору `tools`: goals → `set_goals`; planner → `add_intent`; worker → `Bash` (`curl` мишени), `WebFetch`, `traffic_search`, `report_finding` (с `traffic_refs`), затем текст. Лог запросов — `/tmp/artex-qa-mock/requests.jsonl`.
- **Мишень** (`/tmp/target.py`, контейнер `qa-target`): HTTP на `0.0.0.0:18081`, пишет `path`, `ua`, `headers` в `target.jsonl`.
- **Изоляция egress:** на VM-хосте `eth0` имеет alias `192.168.5.16/24` (не входит в seed-scope задачи `192.168.5.15/32`), использовался для проверки запрета вне-scope.
- **LLM-профиль:** `format=openai`, `base_url=http://192.168.5.16:18080/v1`, `model=mock-qa`, `streaming=false`, ключ фиктивный. В `.env` на время теста добавлялся `ARTEX_LLM_PRIVATE_ENDPOINTS=192.168.5.15:18080,192.168.5.16:18080` (после теста восстановлено пустое значение из бэкапа).
- **Задачи:** goal ≥ 80 символов с URL мишени (`http://192.168.5.15:18081/healthz`) → автоматическое сидирование operator scope `ip 192.168.5.15`; `turbo:false`, `llm_profile_id:2`, timeout 180–300 с.
- **Даты:** тесты выполнялись 2026-12-28 и 2026-12-29 (МСК); временная метка в имени файла — по запросу.
- **Артефакты:** логи проверок сохранялись в `/tmp/artex-qa/` на хосте (после составления отчёта временные файлы и секреты удалены). В отчёт включены только выдержки без секретов.

---

## 3. Динамическое QA

### 3.1 Аутентификация и сессии

| Проверка | Статус | Доказательство |
|---|---|---|
| `/api/auth/status` до инициализации | PASS | 200 `{"initialized":false}` |
| Init с неверным setup-token / без токена | PASS | 403 |
| Init со слабым паролем (<12 символов) | PASS | 400 `Password must be at least 12 characters` |
| Init с валидным токеном и сильным паролем | PASS | 200, возвращён JWT (значение скрыто) |
| Повторный init | PASS | 403 `Password is already set` |
| `/api/me`, `/api/tasks` без токена | PASS | 401 |
| `/api/me` с токеном | PASS | 200, `auth_method: password`, срок 7 дней |
| Логин: неверный пароль / неизвестный пользователь | PASS | 401 (единый текст ошибки) |
| Логин: верные учётные данные | PASS | 200, выдан JWT |
| Logout | PASS | 204; отозванная сессия → 401; другая сессия жива → 200 |
| Смена пароля с неверным старым | PASS | 403 |
| Смена пароля с верным старым | PASS | 200; старая сессия → 401, старый пароль → 401, новый логин → 200 |
| Brute-force rate limit | PASS | после ~11 неудачных попыток 429 + `Retry-After: 120` |

Примечание: единственный `FAIL` в логе `01-auth` — ошибка самого теста (проверка `initialized=false` уже после успешной инициализации); продукт вёл себя корректно.

### 3.2 API surface, авторизация, заголовки

| Проверка | Статус | Доказательство |
|---|---|---|
| Обход ~60 GET-роутов с токеном | PASS | 200; ожидаемые 400/404/405 на параметризованных и POST-only маршрутах (например, `GET /api/active -> 405`) |
| Те же роуты без токена | PASS | везде 401, кроме публичных `/api/health` (200) и `/api/ready` (`{"ready":true}`) |
| CORS | PASS | `Access-Control-Allow-Origin` отражается только для `http://127.0.0.1:8787`; чужой Origin не отражается |
| Security headers | PASS | `Content-Security-Policy: frame-ancestors 'self'; img-src 'self' data: blob:`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: same-origin` |
| CSP полнота | Замечание | нет `default-src`/`script-src`/`connect-src` — CSP защищает только от framing и ограничивает изображения (см. §5) |
| HTML-маршруты `/`, `/login`, `/setup`, `/tasks`, `/findings`, `/settings`, `/traffic`, `/graph` | PASS | 200; SPA shell (`text/html`), `/login` и `/setup` отдают отдельные auth-страницы; `/setup` после инициализации показывает вход |
| Статика UI | PASS | JS-чанки отдаются 200, `Cache-Control: public, max-age=31536000, immutable` |

### 3.3 CRUD и настройки

| Проверка | Статус | Доказательство |
|---|---|---|
| Категории: создание 201, пустое имя 400, дубль 409, переименование 200, удаление 200 | PASS | `04-crud.log` |
| Шаблоны задач: создание 201, PATCH 200, удаление 200 | PASS | `04-crud.log` |
| Компании: создание 201, дубль 409, пустое имя 400, получение 200 | PASS | `04-crud.log` |
| Company scope: `domain`/`cidr` добавляются, неизвестный kind → 200 с `errors[]`, `added:0` | PASS | `05-preflight.log`, `13-ops.log` |
| Company scope kinds `root_domain`/`subdomain` | FAIL (не поддерживаются) | 200, `unsupported scope kind`; API принимает `domain` — несоответствие ожиданиям/подсказкам UI |
| Templates/шаблоны после теста | PASS | список пуст после удаления |
| Вставка ассетов `POST /api/assets` корректным телом | PASS | 200, `results:[{id:1,type:"service"}]`; неверный тип в другом элементе → `errors` с индексом |
| `POST /api/assets` с неверным телом | Замечание | 200 `{"errors":null,"results":null}` вместо 4xx |
| `GET /api/assets` без параметров | Замечание | по умолчанию фильтрует `type=root_domain`; вставленные `service`/`ip` видны в `/api/assets/counts` и при `?type=`/`?task_id=`, но не в дефолтном списке |
| `GET /api/assets/counts` | PASS | `{"ip":1,"service":1}` |
| Настройки: `GET /api/settings`, обратимый `PUT traffic_retention_days=30` → 0 | PASS | 200, значения применились и восстановлены |
| `GET /api/settings/noise`, `/api/settings/ssrf-verification`, `/api/settings/dnslog` | PASS | 200 |
| `POST/PUT /api/settings/noise` | PASS (ожидаемо 405) | маршрут только GET; запросы на сброс шума не документированы под этим методом |
| LLM-профили: создание, активация, тест, удаление; удаление активного | PASS | 200; активный профиль удалить нельзя (409) — корректно |

### 3.4 LLM-конфигурация и защита endpoint URL

| Проверка | Статус | Доказательство |
|---|---|---|
| Создание профиля и активация | PASS | 200 `active_profile_reload: applied`, `ok:true` |
| `POST /api/llm/test` полным телом | PASS | 200 `ok:true, reply:"pong"` (mock Anthropic ping) |
| `POST /api/llm/test` только с `id` | Уточнено (ошибка тест-вызова) | Поле называется `profile_id`, а не `id`; с `{"profile_id": N}` обработчик тестирует сохранённый профиль (`savedOnly`) и берёт его ключ только для сохранённого endpoint/прокси. Это покрыто тестами `llm_*_test.go`; наш вызов с `id` был некорректным |
| Приватный endpoint вне allowlist (`192.168.5.99`) | PASS | отклонён `endpoint URL host is not allowed` |
| Metadata endpoint (`169.254.169.254`) | PASS | отклонён |
| Разрешённый приватный endpoint из `ARTEX_LLM_PRIVATE_ENDPOINTS` | PASS | профиль принят, тест успешен |
| После восстановления `.env` (пустой allowlist) | PASS | контейнер пересоздан, переменная пустая |

### 3.5 Полный агентский цикл (mock-LLM + синтетическая мишень)

| Проверка | Статус | Доказательство |
|---|---|---|
| Негатив: короткий goal | PASS | 400 `goal is too short ... (min 80 chars)`, подсказка про `[targetless]` |
| Негатив: `POST /api/tasks` без токена | PASS | 401 |
| Создание задачи | PASS | 201, `exploration_id`, авто-сид scope `ip 192.168.5.15`, `target site http://192.168.5.15:18081` в логе |
| Goals: `set_goals` | PASS | activity: `tool_use set_goals`, `tool_result {"ids":[7]}`, 1 цель в `/api/tasks/{id}/goals` |
| Planner: `add_intent` | PASS | intent создан, `state=done`, `origin=planner` |
| Worker: `Bash` в sandbox | PASS | `curl -sS ... /healthz`; результат в activity; запрос дошёл до мишени |
| Worker: `WebFetch` | PASS | результат обёрнут в `<<<UNTRUSTED_OUTPUT ...>>>`, трафик записан |
| Worker: `traffic_search` | PASS | нашёл exchange, вернул id для привязки |
| Worker: `report_finding` с `traffic_refs` | PASS | finding создан, `traffic_count:40`, evidence привязан |
| Токен-статистика | PASS | `/api/exploration/tokens`, `/api/tokens/usage`, `/api/tokens/daily`, `/api/tokens/conversations` отдают данные |
| Движок при отсутствии прогресса planner | Замечание | если LLM перестаёт вызывать `add_intent`/`report_planning_wait`, planner каждые ~31 с пишет `planning made no dispatchable progress ... terminal=completed` и уходит в recovery до таймаута (наблюдалось на task 2) |
| Завершение по цели (`prove_goal`, `goals_met=1`) | UNVERIFIED | mock не вызывает `prove_goal`; задача завершалась только по таймауту (task 2, status=timeout) или вручную |
| Завершение по таймауту | PASS | task 2 (300 с) → `status=timeout`, `goals 0/1`, контейнеры задачи убраны |
| Отмена/удаление | PASS | `DELETE /api/tasks/{id}` → 200; повторный GET → 404; связанные worker/egress контейнеры удалены |

### 3.6 Sandbox и egress

| Проверка | Статус | Доказательство |
|---|---|---|
| Контейнеры задачи на время выполнения | PASS | `artex-worker-7` (`artex-worker:local`) и `artex-egress-7` (`artex-egress-proxy:local`) в сетях `artex-task-7`, `egress-net`, `capture-net`; после удаления задачи контейнеры и сеть `artex-task-7` исчезли |
| Запрос worker в scope (`192.168.5.15:18081`) | PASS | дошёл, трафик записан (100 exchange'ей за сессию task 7) |
| Запрос worker вне scope (`192.168.5.16:18081`) | PASS (заблокирован) | `Bash curl http://192.168.5.16:18081/healthz` повторялся, но мишень не получила ни одного запроса от worker (в `target.jsonl` только ручная проверка с хоста до старта задачи); трафик содержит только host `192.168.5.15`; worker так и не получил `MOCK-OK` |
| `WebFetch` в scope | PASS | успешен, результат в untrusted-обёртке |
| Per-task scope API | PASS | `POST /api/tasks/1/scope {"kind":"cidr","value":"192.168.5.15/32"}` → 200, сохранено как `kind:"ip", net:"192.168.5.15/32"`; `GET /api/tasks/1/egress` → `sandbox_mode:"required"`, `cidrs:["192.168.5.15/32"]` |
| Предупреждение в логе про `EGRESS_MODE` | Замечание | при `ARTEX_SANDBOX=required` в логе есть `EGRESS ENFORCEMENT IS OFF (EGRESS_MODE=unset/off) ... egress-guard`; фактически egress-block работает через sandbox-proxy, а egress-guard — отдельный опциональный слой (см. `egress-guard/README.md`, `docs/SANDBOX.md`) |
| `EGRESS_MODE=enforce` (egress-guard) | UNVERIFIED | не включался |

### 3.7 Findings, доказательства, трафик, отчёты, экспорт

| Проверка | Статус | Доказательство |
|---|---|---|
| Список findings по задаче | PASS | `InfoDisclosure / low / pending`, `traffic_count:40` |
| Детали finding | PASS | `/api/exploration/findings/2` → 200 (поля id, finding_id, task_id, status, poe_level=0, verification_status=unverified, evidence_version=40) |
| Идентификаторы findings | Замечание | список отдаёт `id:"12"` и `finding_id:"2"`; detail/lineage/traffic/retests принимают только `finding_id` (на `/findings/12` → 404). Ловушка для интеграций |
| Lineage | PASS | 200, `nodes:1, edges:0` |
| Привязки трафика к finding | PASS | список из 40 bindings, detail binding по id → 200, тело ответа `?side=response` → 200 с `MOCK-OK` (без `side` → 422 — корректная валидация) |
| PATCH finding: `status=confirmed`, `report_state=submitted`, `severity=medium`, невалидный status → 400 | PASS | 200/400; невалидный статус отклонён |
| Bulk-status | PASS | `updated:1`, `changed:true` |
| Retests list / active | PASS | 200 `{"retests":[]}` |
| Фактический retest, POE > 0, verification | UNVERIFIED | не запускались роли reporter/retester и `prove_goal` |
| Экспорт findings: md-single, csv, json, md-zip | PASS | 200, `text/markdown` 7.5 КБ, `text/csv` (BOM) 795 Б, `application/json` 40.6 КБ, `application/zip` (`PK`) 67.7 КБ |
| `GET /api/report?task=3` | PASS | 200, markdown-отчёт 1.36 КБ |
| `GET /api/traffic/exchange?id=...` | PASS | 200, `req/resp/stream_count/ts` |
| `GET /api/traffic/export/har?limit=5` | PASS | 200, валидный JSON, 82 записи HAR |
| `GET /api/traffic/hosts` | PASS | `{"hosts":[{"host":"192.168.5.15","count":82}]}` |
| Replay | PASS | `POST /api/traffic/replay` → 200, `MOCK-OK`, `recorded:true` (в т.ч. plain и с `apply_rules`) |
| Rewrite rule: создание, toggle `enabled:true`, список, применение на replay, удаление | PASS | при включённом правиле (`host=192.168.5.15`, `url_regex=^/healthz$`, `set_header X-QA-Rewrite: 1`) мишень получила `X-QA-Rewrite: 1` (проверено по `target.jsonl`); невалидная regex → 400; `toggle` принимает явное `{"enabled":bool}`, а не переключает |
| `POST /api/gc` | Замечание | заглушка: 200 `{"removed":0}` |

### 3.8 Управление задачами, архивы, extend

| Проверка | Статус | Доказательство |
|---|---|---|
| Pause / resume / pause | PASS | 200; статус `paused`/`running`, `paused:true/false` |
| `POST /api/tasks/3/extend` (60 с, затем ещё 60 с) | PASS | 200, `added_seconds`, `timeout_seconds` 300→360→420, дедлайн сдвигается |
| Extend с 0 с | PASS (валидация) | 400 `seconds must be between 1 and 3600` |
| Extend несуществующей задачи | PASS | 404 |
| Archive task 2 | PASS | 202 `archive_queued`; poll: `archiving` → `ready` (progress 100); task исчезает из `/api/tasks/2` (404) |
| Список/детали архивов | PASS | `/api/task-archives` содержит запись, `GET /api/task-archives/{id}` работает |
| Restore | PASS | 202 `restore_queued`; после завершения task 2 снова доступна (200, `status=timeout`), запись архива исчезает (одноразовое восстановление) |
| Удаление архива | PASS | 202 `delete_queued`; затем `GET /api/task-archives/{id}` → 404 |
| `DELETE /api/tasks/2` | PASS | 200; повторный GET → 404 |

### 3.9 Intercept (guardrails) и rewrite enforcement

| Проверка | Статус | Доказательство |
|---|---|---|
| Встроенные правила (`rm -rf`, `mkfs`, `dd`, fork bomb и др.) | PASS (наличие) | 5 built-in deny-правил в списке |
| Создание правила (disabled), невалидное действие → 400, toggle, удаление | PASS | 200 / 400 `action must be allow, deny or ask` / 200 / 200 |
| `GET /api/intercept/pending`, `/history`, `/task/3/pending-summary`, `/judge`, `/judge/usage` | PASS | 200; пустые списки до срабатывания |
| Проброс `PUT /api/intercept/tool-config {}` | **Замечание/риск** | 200 `ok:true`, но `enabled_tools` становится `[]` (GET подтвердил) — правило-гейт перестаёт применяться ко всем инструментам. Отсутствие поля трактуется как «отключить всё», без 400. В тесте это на время отключило пользовательские правила (обнаружено и исправлено восстановлением списка) |
| Ask-правило на `WebFetch`: создание, включение, срабатывание | PASS | задача 5, воркер `work#1`: pending id=1, `tool_name:WebFetch`, `tool_input.url`, `reason: QA synthetic approval request`, `decision_source:rule` |
| Approve pending | PASS | 200 `ok:true` + примечание про sandbox egress scope |
| Продолжение задачи после approve | PASS | следующее действие worker — `WebFetch` выполнен, затем finding создан (1 finding), задача продолжила работу |
| История решений | PASS | `/api/intercept/history` содержит записи WebFetch с `decision_source`, `decided_by` и др. |
| Отказ/таймаут ask, judge-fallback, target-gate (`target_gate:true`) | UNVERIFIED | не проверялись динамически |
| Пользовательские deny/allow-правила для Bash | UNVERIFIED | проверено только ask на `WebFetch` |

### 3.10 UI (headless Chromium, embedded Next.js)

| Проверка | Статус | Доказательство |
|---|---|---|
| Рендер `/login` через JS-бандл | PASS | «Sign in … Username Password I have read and agree to Terms of Use» |
| Вход через UI | PASS | заполнение формы (логин `artex`, пароль из защищённого файла, чекбокс условий), клик «Sign in» → редирект на `/function/tasks`, токен в localStorage |
| `/function/tasks` | PASS | список содержит «QA Synthetic Task» |
| `/function/findings` | PASS | содержит «Synthetic target» (созданный finding) |
| `/function/traffic` | PASS | содержит `192.168.5.15` и `18081` |
| `/function/graph` | PASS | редиректит на карточку задачи, отображает «QA Synthetic Task» и `192.168.5.15` |
| `/function/settings` | PASS (базово) | страница настроек рендерится (перенаправление на задачу при прямом заходе — особенность роутинга SPA) |
| Баннер о target approvals | PASS | «Target approvals are off for 2 unfinished tasks (0 explicit opt-outs)» — согласуется с `target_gate=false` |
| Интерактивное создание задач/правил через UI, формы настроек, steams | UNVERIFIED | проверялись рендер и вход, не полный набор UI-сценариев |

### 3.11 Ops CLI (с хоста, из копии репозитория)

| Проверка | Статус | Доказательство |
|---|---|---|
| `./artex status` | PASS | VM Running, 3 контейнера Up, Readiness ready |
| `./artex doctor` | PASS | 24 ok, 0 warning, 0 failure (включая права `.env` 0600, секреты set, изоляцию VM без host mounts, образы, сервисы, readiness с хоста) |
| `./artex backup` | PASS | `backups/artex-db-20261229T112708Z.sql.gz` (2.3 МБ), «14 newest kept», каталог `backups` 0700, файлы 0600 |
| `./artex restart` | PASS | пересинхронизация checkout (без `.env`, `keys`, `data`, `backups`, `.git`), перезапуск сервисов, readiness; сессии/JWT остались валидны |
| `./artex logs --tail N` | PASS (косвенно) | логи compose читаются; секретов не найдено |
| `./artex update` | UNVERIFIED | не запускался (синхронизация с upstream/сборка образов; вне рамок изолированной оценки) |
| Восстановление из бэкапа | UNVERIFIED | инструкция в `docs/OPS.md` не выполнялась (не хотим перезаписывать состояние VM) |
| `./artex doctor` внутри VM | Замечание | CLI предназначен для хоста; запуск внутри VM даёт 3 FAIL (RAM/диск/Lima) — стоит явно указать в help/доках |
| Секреты в логах | PASS | в `/api/logs`, `/api/audit`, `/api/commands`, `/api/exploration/activity`, `docker compose logs` не найдены пароль администратора, JWT, фиктивный LLM-ключ, `sk-*`, `Bearer`, `POSTGRES_PASSWORD=`, `ARTEX_RUNNER_TOKEN=` |

---

## 4. Статический аудит: README ↔ реализация

| Утверждение README / ожидание | Факт в коде | Оценка |
|---|---|---|
| «Turbo mode … off by default» (`README.md:350`) | API: `Turbo: req.Turbo == nil || *req.Turbo` (`server/server.go:2408`) — при отсутствии поля turbo **включён**; UI при создании задачи шлёт `turbo: true` (`web/src/app/.../create-task-sheet.reducer.ts:123`), в чате `conv.turbo ?? true` (`web/src/app/(main)/chat/page.tsx:554`) | **Расхождение документации с поведением по умолчанию.** Потенциально влияет на авто-одобрения (ask/target approvals) при создании задачи без явного `turbo:false` |
| «Single binary: Next.js UI embedded via go:embed» (`README.md:418`) | Встраивание только при сборке с `-tags embedui`, что оговорено ниже в README (`README.md:682,686,1226`) | ОК (оговорка есть), но фраза в списке фич может вводить в заблуждение |
| Web search: Brave/Tavily/Keenable (`README.md:415`) | В коде также есть backend `ddgs` и DeepSeek web search (`server/server.go:5249,5278`); по умолчанию web search выключен | Дополнение к докам |
| Rewrite rules | Бэкенд и API есть (`/api/traffic/rewrite-rules`), UI-страницы для управления rewrite-rules нет | Функция доступна только через API; отметить в README |
| `POST /api/gc` | Заглушка `{"removed":0}` (`server/server.go:5850-5852`) | Не отражено как заглушка |
| «relations» задач | Поддерживаются только `source_task_ids` (task → source tasks), без произвольных связей | Уточнение |
| «memory» как подсистема | Отдельной подсистемы «memory» нет; есть факты/чекпоинты/история | Терминологическое расхождение |
| ScopeSentry, Ghidra, JEPA, Android, shared browser, MCP | Условные/опциональные интеграции; по умолчанию MCP-серверы (ScopeSentry, browser, aimlapi) disabled; Ghidra/JEPA требуют отдельных сервисов | ОК, но динамически не проверялись |
| Traffic capture и agent traffic binding | Включены по умолчанию (`traffic_capture`, `agent_traffic_binding` в `/api/settings`) | ОК |
| Company scope kind | Принимаются `domain`, `cidr`/`ip` и др.; `root_domain`/`subdomain` отклоняются как `unsupported scope kind` | Замечание к API/докам |
| Findings: статусы | Валидные `status`: pending/in_progress/confirmed/resolved/fixed/false_positive/ignored/duplicate/risk_accepted; `accepted` — это `report_state`, а не `status` | ОК (наш тест использовал неверное поле) |
| `/api/exploration/findings/{id}` | Использует `finding_id` (отдельный id), тогда как список отдаёт и `id` строки, и `finding_id` | UX/API-ловушка |
| `/api/assets` | При неверном теле возвращает 200 с `null`; дефолтный список фильтрует по `root_domain` | Замечание к валидации/документации |
| `PUT /api/intercept/tool-config` | Пустой объект сбрасывает `enabled_tools` в `[]` (`server/intercept.go:744-759`) | Риск случайного отключения правил |
| `POST /api/llm/profiles/active` / удаление активного профиля | Активный профиль удалить нельзя (409) | ОК |
| Egress | `ARTEX_SANDBOX=required` → sandbox-proxy (per-task egress, deny-by-default вне scope) подтверждён динамически; `egress-guard` (`EGRESS_MODE=enforce`) — отдельный опциональный слой, по умолчанию выключен и логирует предупреждение | ОК, но предупреждение в логе может путать |
| Секреты | `.env` 0600; секреты не логируются; ключ LLM хранится зашифрованным (`sealSecret`, `api_key_hint`); в API не отдаётся | PASS |
| Локальная проверка `scripts/verify.sh --go-only` | Падает на `gofmt traffic/wire.go` и тесте пакета `traffic` (код не менялся; CI на коммите зелёный) | Замечание к воспроизводимости локальной проверки |

---

## 5. Замечания и риски (приоритизированно)

1. **Turbo включён по умолчанию в API и UI при заявленном «off by default»** (`server/server.go:2408`, `create-task-sheet.reducer.ts:123`, `README.md:350`). Если турбо-режим автоматически одобряет ask-запросы/цели, оператор может получить авто-одобрения, не включая режим осознанно. Рекомендация: привести default к `false` либо явно задокументировать и показывать состояние в UI при создании.
2. **`PUT /api/intercept/tool-config` с пустым/неполным телом отключает пользовательские правила для всех инструментов** (`enabled_tools: []`), отвечая 200. Рекомендация: требовать явное поле или отдельный флаг сброса, возвращать 400 при отсутствии `enabled_tools`.
3. **CSP минимальна** (`frame-ancestors`, `img-src`), без `default-src`/`script-src`/`connect-src`. Для локальной панели риск ограничен, но защита от XSS-инъекций на уровне браузера слабая.
4. **Нестрогая валидация `/api/assets`** (200 с `null` при неверном теле) и **дефолтная фильтрация списка ассетов по `root_domain`** — риск ложного вывода «ассетов нет» при интеграциях.
5. **Несогласованность идентификаторов findings** (`id` строки vs `finding_id`) — 404 при использовании id из списка; стоит унифицировать или задокументировать.
6. **`/api/gc` — заглушка** (`removed:0`); если на неё рассчитывает UI/оператор, очистка не выполняется.
7. **Поведение planner при отсутствии прогресса**: при ответах LLM без `add_intent`/`report_planning_wait` движок циклит `planning error` каждые ~31 с до таймаута (task 2). Не баг безопасности, но стоит давать более явный сигнал/выход из recovery.
8. **Предупреждение `EGRESS ENFORCEMENT IS OFF`** в логе при включённом sandbox-egress: относится к отдельному `egress-guard`, но формулировка «outbound connections … are not restricted» вводит в заблуждение, так как sandbox-proxy ограничивает egress.
9. **CLI `./artex` внутри VM** даёт FAIL в `doctor`; help не говорит, что команда хозяйская.
10. **Локальный `verify.sh --go-only`** не воспроизводит зелёный CI (gofmt `traffic/wire.go`, тест `traffic`); к функциональности отношения не имеет, но мешает локальной проверке.

---

## 6. UNVERIFIED (не проверено динамически)

- Реальные LLM-провайдеры (OpenAI/Anthropic/DeepSeek/OpenRouter и др.), streaming, tool-calls в streaming, prompt caching, failover/breaker, лимиты.
- Завершение задач по цели (`prove_goal`, `goals_met=1`), работа ролей `reporter` и `retester`, retests, POE > 0, верификация finding, `report_state` workflow.
- `target_gate: true` (запросы target approval, привязка целей, `target_gate` API/UI), turbo-авто-одобрения, отказ/таймаут ask, LLM-judge fallback (`/api/intercept/judge`).
- Пользовательские deny/allow-правила (Bash argv, tool_input regex) и их влияние на worker; intercept для planner/mainagent.
- Web search (Brave/Tavily/Keenable/DDGS/DeepSeek), DNSlog, уведомления (Telegram/Discord/Slack/вебхуки), chat bridges, JEPA, ScopeSentry, Ghidra, Android, shared browser, MCP-инструменты, кастомные тулы.
- Traffic ingest/import HAR, traffic retention prune, traffic rewrite в реальном egress-потоке (проверено только на replay + захват), intercept task-level rules.
- `./artex update`, восстановление БД из бэкапа, `./artex stop`/`start` с нуля, миграция на другой хост; multi-user/роли (в системе один администратор).
- Полное UI-тестирование форм и всех разделов (проверены рендер, вход и 5 ключевых страниц); SSE-стримы и live-обновления.
- `EGRESS_MODE=enforce` (egress-guard), реальные внешние цели и интернет-мишени — по условиям оценки не использовались.
- SEC-01 и иные вопросы из предыдущего аудита не пересматривались и не закрываются данным отчётом.

---

## 7. Вывод

ARTEX-Hardened в проверенном объёме демонстрирует работоспособный и достаточно защищённый контур: строгая инициализация и сессии, разграничение доступа к API, изолированный per-task sandbox с реальным egress-ограничением, связка «LLM → planner → worker → трафик → finding → отчёт/экспорт», управление жизненным циклом задач, архивы, guardrails с ручным подтверждением и rewrite-правила. Обнаруженные замечания не блокируют основную функциональность, но требуют исправления дефолта Turbo, ужесточения валидации `tool-config`/`assets` и приведения документации в соответствие с реализацией.

---

## 8. Исправления после оценки (2026-12-29)

По запросу заказчика часть замечаний исправлена в рабочем дереве (без коммита):

| Замечание | Исправление | Файлы |
|---|---|---|
| Turbo включён по умолчанию вопреки README/CHANGELOG | Задача, разговор и `spawn_task` без явного флага теперь создаются с `turbo=false`; UI-форма и чат показывают выключенный Turbo по умолчанию; моки и тесты приведены к новому дефолту. Явный `turbo:true` работает как раньше; бенчмарк `scripts/xbow_bench.py` и так передаёт флаг явно | `server/server.go`, `server/conversations.go`, `server/orchestration.go`, `server/dto.go`, `web/.../create-task-sheet.reducer.ts`, `web/.../chat/page.tsx`, `web/src/lib/mock/handler.ts`, тесты |
| `PUT /api/intercept/tool-config {}` отключал правила для всех инструментов | Отсутствие/`null` поля `enabled_tools` теперь возвращает 400; отключить всё можно только явным `[]` | `server/intercept.go`, `server/input_validation_test.go` |
| `POST /api/assets` с пустым телом отвечал 200 с `null` | Отсутствие/`null` поля `assets` возвращает 400; успешный ответ всегда содержит массивы `results`/`errors` (не `null`) | `server/assets.go`, `server/input_validation_test.go` |
| Минимальная CSP без `default-src`/`script-src`/`connect-src` | Политика расширена: `default-src 'self'`, `script-src 'self' 'unsafe-inline'`, `style-src 'self' 'unsafe-inline'`, `img-src 'self' data: blob:`, `font-src 'self' data:`, `connect-src 'self'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors ...`. `'unsafe-inline'` оставлен для inline-бутстрапа Next.js и стилей React | `server/security_headers.go`, тесты заголовков |
| Предупреждение `EGRESS ENFORCEMENT IS OFF` вводило в заблуждение | Текст уточняет, что выключен опциональный `egress-guard`, а per-task sandbox-egress (`ARTEX_SANDBOX=required`) действует независимо | `server/isolation.go` |

Не изменялись (остаются рекомендациями): цикл planner-recovery при отсутствии прогресса, `egress-guard`/`EGRESS_MODE=enforce`.

---

## 9. Улучшения основного функционала (2026-12-30)

| Улучшение | Что сделано | Файлы |
|---|---|---|
| `GET /api/assets`: скрытый фильтр и нестрогая валидация | Пустой `type` и `type=all` теперь означают «все типы» (без скрытого `root_domain`); неизвестный тип возвращает 400 `unsupported asset type` вместо пустой страницы; `QueryByType`/`CountByType` с пустым типом работают по всем типам | `server/assets.go`, `db/assets.go`, `db/assets_all_types_test.go`, `server/improvements_test.go` |
| `POST /api/gc`: заглушка | Реализована реальная очистка по запросу: удаление traffic-обменов старше `ttl` секунд (по умолчанию 86400, проверка диапазона) + штатный evidence-GC (непривязанные снимки и orphan-файлы после 24-часового grace). Привязанные к findings доказательства не затрагиваются. Ответ содержит `removed`, `traffic_deleted`, `evidence_marked_unreferenced`, `evidence_snapshots_deleted`, `evidence_files_deleted`, `ttl_seconds` | `server/gc.go`, `server/server.go`, `evidence/store.go`, `evidence/store_stats_test.go`, `server/improvements_test.go` |
| Несогласованность `id` и `finding_id` у findings | `id` в списке и detail теперь единый канонический идентификатор: id строки `findings`, если она есть, иначе (legacy-узел без строки) id узла. Графовый id вынесен в отдельное поле `node_id`; UI-ключи и выбор ретеста используют канонический id/`node_id`, не смешивая нумерации | `server/dto.go`, `web/src/lib/types.ts`, `web/src/app/(main)/function/findings/_components/findings-table.tsx`, `web/src/app/(main)/function/tasks/detail/_tabs/findings-tab.tsx`, `web/src/app/(main)/function/tasks/detail/_tabs/retests-tab.tsx`, `server/improvements_test.go` |

Проверки: `go build ./...`, `go vet ./server ./db ./evidence`, компиляция всех тестовых пакетов (`go test ./... -run '^$'`) — OK. Чистые unit-тесты новых функций прошли. PG-зависимые тесты (`TestListAssetsTypeValidationAndAllTypes`, `TestQueryAndCountByTypeEmptyMeansAllTypes`, `TestCollectWithStatsReportsGraceThenRemoval`) локально пропущены, так как `ARTEX_PG_DSN` не задан; UI-тесты локально недоступны без `web/node_modules`.

---

## 10. Улучшения основного функционала: второй блок (2026-12-30)

| Направление | Что сделано | Файлы |
|---|---|---|
| Anti-repeat / no-progress | В `graph_overview` для планировщика добавлен детерминированный `attempt_digest`: недавние завершённые интенты группируются по нормализованному направлению (`normalizeDirection`), считаются попытки, состояния и полученные узлы графа; направление, испытанное ≥2 раз без единого факта/finding, помечается `no_progress`, а планировщику выдаётся инструкция не повторять его без новых доказательств. Данные проходят через `data_envelope` (отдельный фрейм) и allowlist компактного вида | `agent/attempt_digest.go`, `agent/attempt_digest_test.go`, `agent/tools.go`, `agent/data_envelope.go`, `agent/planner_control.go`, `agent/planner.go` |
| Coverage matrix | В отчёт о покрытии добавлена `risk_matrix`: строки по risk_area (включая настроенные классы без ячеек) с `total`, `open` и разбивкой по состояниям; в промпте планировщика выводится компактная строка «Coverage matrix (open/total per risk class)» | `db/coverage_frontier.go`, `agent/coverage_frontier.go`, `agent/coverage_frontier_test.go` |
| Grounded-report gate | Добавлена детерминированная оценка готовности отчёта `AssessReadiness`: `ready` / `needs_review` / `not_ready` с причинами (непроверенные findings, отсутствие привязанного трафика, устаревшие детальные отчёты, отсутствие/недоступность quality-запроса, незакрытые coverage gaps и непротестированные ячейки). Строка «Report readiness» выводится в Summary отчёта; ни один finding не скрывается | `report/readiness.go`, `report/readiness_test.go`, `report/report.go` |
| Risk-oriented auto-approval | Turbo-автоодобрение теперь можно ограничить по детерминированной оценке риска через `ARTEX_TURBO_MAX_RISK=high|medium|low|none` (по умолчанию `high` — прежнее поведение). Порог применяется в `turboAccept` ко всем путям, включая target approvals; запрос выше порога остаётся ждать оператора, а непрочитанная строка никогда не одобряется автоматически | `intercept/intercept.go`, `intercept/risk.go`, `intercept/risk_test.go` |
| Observability / health | Аутентифицированный `GET /api/health` теперь возвращает `components`: `database` (ok/unavailable/not_configured), `sandbox`, `egress_guard` (enforce/off) и `isolation` — только состояния, без учётных данных, адресов и сырых значений окружения. Неаутентифицированный ответ по-прежнему `{"ok":true}` | `server/server.go`, `server/health_components_test.go` |
| Benchmark-метрики | `scripts/xbow_bench.py`: детерминированная классификация неудач (`failure_taxonomy`: harness_error/skipped/timeout/task_failed/no_flag_match/other), калибровка по готовности отчёта (`report_readiness` → pass rate), разбор readiness из Markdown отчёта и сравнение с предыдущим прогоном через `--baseline-json` (`baseline_comparison`, секции в Markdown) | `scripts/xbow_bench.py`, `scripts/test_xbow_bench.py` |
| Документация | README описывает attempt digest, coverage matrix, Report readiness, `ARTEX_TURBO_MAX_RISK` и `GET /api/health` components | `README.md` |

Проверки: `gofmt`, `go build ./...`, `go vet ./server ./db ./evidence ./intercept ./report ./agent`, `go test ./agent ./intercept ./db ./report ./guard -count=1`, целевые тесты `go test ./server -run 'TestHealth…|TestReady…'`, `PYTHONPATH=scripts python3 -m unittest scripts/test_xbow_bench.py` — OK. PG-зависимые тесты без `ARTEX_PG_DSN` пропущены; UI-тесты без `web/node_modules` не запускались. Не изменялись: маршрутизация моделей по фазам, bounded-context/compaction-memo (остаются opt-in гипотезами из `docs/context-telemetry.md` до живых замеров телеметрии).
