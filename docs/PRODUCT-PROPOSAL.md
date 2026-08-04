# Red Team AI — предложение по продукту (вход в PRD)

Не пайплайн (он выверен), а **продукт**: что вокруг движка делает его покупаемым. Ориентир —
как устроены Semgrep AppSec Platform, Snyk, GitHub Advanced Security, Endor Labs, Socket,
ZeroPath, Corgea, Aikido. Наши отличия усиливаем, table-stakes закрываем.

## 0. Позиционирование (одна фраза)
**Локальный AI-native AppSec-сканер, который не просто флагает, а СТРОИТ атаку** — on-prem, без
egress кода, покрывает RAG/vector/agent/prompt-классы, где SAST слеп, а фронтир требует слать код в облако.

## 1. Три差ференциатора (наш moat — на них строим маркетинг и UX)
1. **Exploit-evidence, не «уверенность модели».** Каждая находка = attack-chain (точка ввода →
   sink → отсутствующий guard → PoC-набросок). Это то, чего нет у SAST (только паттерн) и что
   продаёт находку разработчику. ← прямой выхлоп Экзекьютера.
2. **No-egress / on-prem.** Код и модели не покидают периметр (свои локальные модели, не OpenAI/
   Anthropic). Убийца возражения безопасников — конкуренты либо SaaS-only, либо шлют код в чужой LLM.
3. **AI-native покрытие.** 10 классов (RAG-poison, vector/embed-egress, prompt-injection, agent-tools,
   sandbox-escape, sysprompt-leak, insecure-output, cloud-misconfig, public-share) — слепое пятно
   всех SAST (Semgrep ai-native 0.00).

## 2. Функциональные модули

### M1. Движок детекции (ГОТОВ)
v-next каскад: Layer-0 Semgrep → Гончая/Gemma recall-гейт → Контекст v2 → Mistral-Экзекьютер.
Выхлоп на находку: `{class, verdict: EXPLOITABLE, attack_chain, file:line, confidence, code-snippet}`.

### M2. Интерфейс решения / триаж (table-stakes + наш акцент)
- **Карточка находки:** класс (+OWASP LLM Top-10 / CWE-маппинг), вердикт EXPLOITABLE/CONFIRMED,
  **attack-chain развёрнуто** (наш козырь), файл:строка, сниппет с подсветкой sink, confidence.
- **Действия триажа:** Confirm · Mute/Ignore-with-reason · Assign (codeowner) · Snooze · Mark-FP ·
  bulk. Каждое — с аудит-следом.
- **Дедуп/группировка:** стабильный fingerprint (класс+нормализованный код-хэш+путь) → одна находка
  живёт через сканы/ветки/переименования, не плодит дубли.
- **Приоритизация:** exploitability (наш вердикт) > severity > reachability. Опц. EPSS/asset-контекст.

### M3. База находок по классам/типам (то, что ты назвал — «база проэксплуатированных»)
- **Персистентная БД находок** с lifecycle: `open → triaged → fixed → wontfix → regressed → reopened`.
- **Хранит attack-chain + PoC-набросок** как evidence (versioned) — это и есть «база
  проэксплуатированных уязвимостей по классам».
- **Индексы:** по классу, по репо/продукту, по severity, по статусу, по времени. Regression-детект
  (та же находка вернулась после fix → reopened + алерт).
- **Экспорт:** SARIF, JSON, CSV; отчёт-владельцу (PDF/MD) с редакцией секретов.

### M4. Алертинг и мониторинг
- **Каналы:** PR/MR inline-комментарий (главный), Slack/Teams/email/webhook, Jira/Linear-тикет.
- **Логика:** NEW-vs-KNOWN (алертим только на новое), routing по codeowner/команде, digest vs
  real-time, порог шума. **Blocking gate:** PR падает, если новая EXPLOITABLE-находка (настраиваемо).
- **Дашборд:** risk-posture по времени, introduced-vs-fixed, MTTR, разбивка по классу/репо/команде,
  SLA-трекинг. Тренд AI-native-долга отдельно (наш angle).

### M5. Интеграции / подключения
- **CI/CD:** GitHub Actions / GitLab CI / Jenkins — как PR-чек и/или ночной/недельный полный скан.
  Pre-commit hook (быстрый Гончая-гейт). **SARIF** → нативно в GitHub Security tab.
- **CLI:** `redteam scan <repo>` для локального/CI-запуска, exit-code для гейта.
- **API + webhooks:** REST для находок/триажа/статуса; webhook на новые EXPLOITABLE.
- **IDE (фаза 2):** inline-подсветка при вводе (Гончая-гейт локально).

### M6. Деплой / подключение (no-egress-first — наш архитектурный козырь)
Три модели (клиент выбирает):
- **(A) Self-hosted appliance** — весь каскад + локальный дашборд в одном Docker-compose/образе на
  GPU клиента. Ничего наружу. Air-gap-совместимо. ← дефолт для безопасников. (`deploy/` уже готов.)
- **(B) On-prem data-plane + SaaS control-plane** — сканер/модели у клиента (код не уходит), в облако
  синкается ТОЛЬКО **findings-metadata** (класс, файл:строка, статус — БЕЗ сырого кода) по outbound
  mTLS. Даёт SaaS-дашборд/мультирепо/командную работу, сохраняя «код не покидает периметр».
- **(C) Air-gapped** — полностью изолированно, обновления моделей/правил через оффлайн-пакет.

### M7. Enterprise / compliance (гейт закупки)
SSO/SAML/SCIM · RBAC/команды · audit-log · **редакция секретов в находках** · retention-контроль ·
compliance-репорты (OWASP LLM Top-10, CWE, PCI-маппинг) · SOC2/ISO-трек. Отдельный selling-point:
**«свои локальные модели — ноль стороннего LLM-egress»** (в отличие от конкурентов на OpenAI/Anthropic).

## 3. Что table-stakes, что дифференциатор

| Дифференциатор (наш) | Table-stakes (закрыть, чтоб быть credible) |
|---|---|
| Attack-chain как evidence (M1/M3) | PR-инлайн-комментарии + blocking gate (M4/M5) |
| No-egress / свои модели (M6/M7) | SARIF + GitHub Security tab (M5) |
| AI-native классы (M1) | Дедуп/fingerprint + lifecycle (M2/M3) |
| База проэксплуатированных с PoC (M3) | Mute/ignore-with-reason + аудит (M2) |
| | Дашборд trends/MTTR/SLA (M4) |
| | SSO/RBAC/audit (M7) |

## 4. MVP (что строим первым — минимум для первого клиента)
1. **M1 движок** (готов) + **CLI** + **SARIF-экспорт**.
2. **M4 PR-чек** (GitHub Action, inline-комментарий с attack-chain) + blocking-gate-флаг.
3. **M3 findings-DB** (SQLite/Postgres, fingerprint + lifecycle) + простой локальный дашборд.
4. **M6(A) self-hosted appliance** (`deploy/` + дашборд-контейнер).
→ этого хватает продать on-prem «сканер с exploit-evidence» первому клиенту. M2-богатый UI, M5-прочие
интеграции, M6(B) SaaS-control-plane, M7-enterprise — фаза 2 по спросу.

## 5. Первая валидация (реальные авторизованные цели)
RoE-реестр: `docs/engagements/consent.md`. Первый прогон v-next: pmhucks/mira/julia/scid (owned+
permission) → находки с attack-chain → это и demo-кейсы продукта, и honest real-repo precision-трек.
