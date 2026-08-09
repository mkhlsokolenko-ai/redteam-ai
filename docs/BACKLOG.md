# RedTeam — Бэклог (отложенные расширения)

> Не требуют тренинга/дорогого бокса срочно. Делаем как расширения по мере готовности.

## M8 black-box — расширения (по мотивам HF agent-intrusion 2026-07)

### CVE-enrichment (recon → fingerprint → known-exploit) 🔜
Из инцидента: агент делал **self-referential search** (версия/tech → известный эксплойт).
- После `recon`/`port_scan` (fingerprint: Grafana 13.0.1, ArgoCD 3.4.5, OpenSSH X …) → **автоматический CVE-lookup**
  (offline CVE-БД / NVD-снапшот; для air-gap — вендорить) → пометить достижимые CVE.
- Экзекьютер: «версия X + CVE-Y → есть ли PoC-путь снаружи?» → targeted-probe.
- Реализация: `tools/m8/cve_lookup.py` (fingerprint→CVE), встроить в `blackbox_prober --recon`.

### Adaptive-on-failure (циклить техники) 🔜
Из инцидента: канал заблокирован → циклит DNS-rewrite/hosts/relay.
- Сейчас `/generate` адаптивен, но при WAF/rate-limit/блоке — скармливать **факт блока** → генерить
  ДРУГУЮ технику/кодировку (url-encode, double-encode, case-swap, chunking), не повтор.
- Breadth + LLM-filter: «успешный путь спрятан в тысячах провалов» → гнать много проб, judge отсеивает.

### Payload-корпус ✅ (сделано 2026-08-06)
`tools/m8/payloads/agent_intrusion.json` — Jinja2 object-graph SSTI, path-metachar `;…;#`,
cloud-metadata SSRF (AWS/GCP/Azure 169.254.169.254), env-read, sandbox-escape. Грузится `load_extra_payloads()`.

### Прочее M8
- Измерить **реальный компьют/black-box-проверку** (число gen+judge-вызовов) → точная BB-маржа/тариф (3₽/эндпоинт).
- VectorScan **ProtScan** (протокол-сканеры FTP/SSH/SMB/…) — глубже port_scan.
- gen↔probe интерливинг глубже (управлять генерацией по judge-результату).

## 📊 Продуктовый дашборд активности пользователей (Grafana) 🔜
> Внесено по запросу юзера 2026-08-09. «Пока основа всего» — сначала контент/воронка, дашборд позже.
- **Что:** дашборд метрик пользователей — регистрации, сканы (кол-во/объём/классы находок), конверсия воронки (landing→scan→signup→оплата), баланс/выручка, ретеншн.
- **Как:** **Grafana** поверх нашего Postgres (app-tier Timeweb) — прямой datasource на БД (users/scans/findings/billing_ledger/payments) + панели. Дополнительно можно тянуть Яндекс.Метрику/GA4 (API) для трафик-метрик.
- **Где:** отдельный Grafana-контейнер в compose (за Caddy на поддомене, напр. `metrics.red-team.tech`, basic-auth). НЕ публичный.
- **Связка:** веб-аналитика (ЯМ 111434148 + GA4 G-V2YSSKE4CT, цели scan_started/signup) = верх воронки; Grafana-на-Postgres = продуктовые/финансовые метрики (то, чего нет в веб-аналитике).

## 🎯 Новая ветка детекции: Supply-Chain / Slopesquatting (В РАЗВИТИЕ)

**Проблема (растёт с AI-кодингом):** LLM-агент **галлюцинирует имя пакета** (slopesquatting) → атакующий
регистрирует это имя → агент ставит вредоносный пакет. Плюс классика: typosquatting, unpinned-версии,
компрометированные зависимости. Идеально ложится в наш white-box + moat «риски AI-кода».

**Что делаем (dependency-гейт перед установкой + скан манифестов):**
- Парсим манифесты: `package.json`/`package-lock.json`, `requirements.txt`/`poetry.lock`, `Cargo.toml`/`Cargo.lock`, `go.mod`.
- **Проверки перед установкой (ключевое для slopesquatting):**
  1. **Существование пакета** в реестре (npm/PyPI/crates.io API) — **несуществующий = галлюцинация агента** 🚩
  2. **Репутация:** возраст, число загрузок, maintainer, дата первой публикации (свежий+редкий = подозрителен).
  3. **Typosquat-дистанция** до популярных пакетов (Левенштейн: `reqeusts` vs `requests`).
  4. **Хеш/lockfile-целостность** (pinned + integrity-hash vs плавающие версии).
  5. **Известные-вредоносные** (OSV / advisory-ленты).
- **Интеграция:** гейт (парсер манифеста + реестр-API/OSV) → **Экзекьютер судит риск** («пакет X: не в реестре /
  1 загрузка / typosquat requests → вероятно slopesquat»). Для air-gap — вендорить реестр-снапшот/OSV-БД.
- **Готовые тулы** как гейт (не свой велосипед): **osv-scanner** (Google OSV), Trivy, Grype, `npm audit`/`pip-audit` →
  Экзекьютер-триаж поверх. Slopesquatting-специфика (несуществующие/свежие-редкие) — наш слой сверху.
- **Класс:** новая ветка **E — supply-chain** (e1 slopesquat / e2 typosquat / e3 unpinned / e4 known-malicious / e5 compromised-transitive).
- **Продуктовый хук:** «агент собирается поставить N пакетов — 2 не существуют, 1 typosquat» → блок/предупреждение в PR.

## ✅ Аудит изоляции песочниц/агентов — ГЕЙТ ПОСТРОЕН (`tools/audit/isolation_gate.py`)
> Внесено 2026-08-09, реализовано 2026-08-09 после разбора побега Claude Cowork.
- **Что:** grep-гейт (0 VRAM) опасной конфигурации изоляции + флагов AI-агентов → триаж Экзекьютером. Класс `b8_sandbox_escape`.
- **Разбор Cowork (CVE-2026-46331 pedit-COW):** kernel-баг стал компрометом SSH-ключей ТОЛЬКО из-за конфиги — VirtioFS смонтировал ФС хоста **целиком на запись** + включённые **unprivileged user namespaces**. Ядро не сканируем, но 3/5 звеньев цепочки — статически детектируемая мисконфига.
- **7 сигнатур:** broad_rw_mount (`/`,`$HOME`,`~`→контейнер на rw) · sensitive_mount (`.ssh`/`.aws`/`.kube`/`docker.sock`/`.env`) · privileged · host_namespace (net/pid/ipc=host) · dangerous_caps (SYS_ADMIN/ALL) · isolation_off (seccomp/apparmor unconfined, userns=host, `unprivileged_userns_clone=1`) · agent_bypass (`bypassPermissions`/`allowDangerouslySkipPermissions`/`--dangerously-skip-permissions`/`autoApprove`/yolo). Тест 2/2 (`test_isolation_gate.py`).
- **TODO:** добавить `b8_sandbox_escape`-примеры этих мисконфиг в surface-корпус Гончей (по образцу ветки E); интегрировать гейт в M8 black-box + в основной каскад рядом с Semgrep/CodeQL.

## 🤖 Валидация фрейма «AI-агент как сканер» (Red-Team агент)
> Подтверждение нашего же подхода из ресёрча: вместо классических DAST (Burp/ZAP) на вайб-код натравливают другую LLM в изолированной сессии в роли атакующего.
- Это ровно наш **Экзекьютер + M8** (LLM в роли хакера строит эксплойт). Записать как маркетинг-валидацию: «рынок уже так делает вручную — мы это автоматизировали и локализовали».
- Проверить: изолированная-сессия-как-у-нас vs наш каскад с декорреляцией — наша добавленная ценность = co-gate (второй судья) + no-egress + 17-классовая специализация.

## 🥊 Новые конкуренты для бенчмарка (протестировать против нашего каскада) 🔜
> Внесено 2026-08-09. Добавить в phase3-сравнение (data/bench/models/) на том же held-out n=226.
- **Cisco Foundation AI — Foundation-Sec + Antares** (open-weights): компактные агентные модели специально под поиск уязвимого кода + threat-intel. **Прямой конкурент нашей ниши** (специализир. локальные модели для AppSec). Приоритет — прогнать на нашем бенче: если сильны на AI-native, это реальный вызов; если только классика — наш AI-native moat держится. Возможно, кандидат в базу каскада вместо/рядом Qwen.
- **OpenAI codex-security** (open-source CLI + TypeScript SDK): SAST в CI/CD. По природе ближе к Semgrep (паттерн/SAST) — ожидаемо слаб на AI-native, но проверить. Конкурент по DX (интеграция в CI), не по AI-native детекции.
- **Задача:** адаптеры для Foundation-Sec/Antares и codex-security → `tools/bench/phase1_adapters.sh` → прогон → колонки в phase3_table. Гипотеза: Foundation-Sec = серьёзный тест нашего AI-native преимущества; codex-security = ещё один «слепой SAST» как Semgrep.

## Новая ветка детекции: cloud-native / agent-infra 🔜
Инцидент подсказывает рынок за пределами 17 классов (все на K8s+агентах):
- **encoded-exfil** (gzip+XOR/base64 в HTTP-теле/заголовках/DNS) — паттерн из C2 агента.
- **SSRF→metadata-creds** (169.254.169.254 → облачные креды) — расширить d2.
- **K8s-token-theft / TokenRequest-abuse**, **forged-JWT** (EdDSA-key-theft из секретов).
- **SSTI-object-graph** (Jinja `{{...__globals__...exec}}`), **template/HDF5-file-read** (config→disclosure без RCE).
- Детекторы: semgrep-правила + CodeQL-queries; сначала на реальных K8s/agent-репо замерить покрытие.

## MOAT-нарратив (из инцидента — записать в маркетинг)
> Форензики HF расшифровывали payload'ы через **GLM-5.2 (open-weights)** — **Claude ОТКАЗАЛСЯ**
> (cyber-guardrails), open-модель дала **~4×**. → **Для offensive/red-team фронтир отказывает, локальные
> open-модели (наш Экзекьютер/deepseek) — нет.** Аргумент для black-box-SKU + no-egress.

## Ранее отложенное (из сессии 2026-08-05)
- **TaintP2X (Pysa)** — глубже d4-taint (whitney уже вендорен как Semgrep-эквивалент).
- **p/ai-best-practices taint-mode** — нужен Semgrep PRO (на CE не идёт; CodeQL покрывает taint).
- **CodeQL: custom source-модели** под индирекцию (промах cmdi на lambda/dict в полигоне).
- **Маховик Мутант+Аргус end-to-end** на union-гейте (Semgrep∪CodeQL∪whitney).
- **verifier b1_missing_rls = 0 примеров** — дособрать при следующем тренинге.

## Требует бокс/тренинг (НЕ сейчас — юзер не хочет дорогой бокс)
- Precision real-repo 0.52→0.6+ (доп. few-shot exemplars + thorough-дефолт).
- Любое переобучение Гончей/verifier/strateg.

## ⚙️ Alembic-миграции (тех-долг) 🔜
Прод-БД создаётся через SQLAlchemy create_all — НЕ добавляет колонки в существующие таблицы. При добавлении полей (было: findings.group/why/fixCode…) нужен ALTER вручную. Завести Alembic для версионируемых миграций до роста прод-данных.
