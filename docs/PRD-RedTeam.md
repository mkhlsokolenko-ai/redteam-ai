# PRD — RedTeam (локальный AI-native AppSec-сканер с exploit-evidence)

| | |
|---|---|
| **Продукт** | RedTeam |
| **Версия PRD** | 0.1 (draft) |
| **Дата** | 2026-08-04 |
| **Статус** | Draft — вход в дизайн |
| **Арх-ревизия движка** | v-next (каскад 3-стадии, DEVLOG [2026-08-04]) |

---

## 1. Проблема

Vibe-coding (Cursor/Lovable/Bolt/Replit/Copilot) плодит работающие AI-продукты со скрытыми
уязвимостями: кривые RLS, ключи на клиенте, IDOR, SSRF, а также **AI-native** дыры —
prompt-injection, отравление RAG, утечки vector-store/эмбеддингов, побеги из agent-песочниц,
утечки системного промпта. **Классический SAST это структурно не видит** (проблема в *потоках
данных* и *конфигурации доверия*, а не в паттернах «плохого кода»): Semgrep на AI-native классах
= **0.00**. **Фронтир-LLM видят, но требуют слать код в облако** (OpenAI/Anthropic) — что
запрещено безопасниками. И даже фронтир в бинарном режиме флудит ложными (FP 40-60%).

## 2. Видение

**Локальный сканер, который не просто флагает, а СТРОИТ атаку.** On-prem, код не покидает
периметр (свои локальные модели), покрывает reasoning + AI-native классы, и каждую находку
сопровождает **attack-chain** (ввод → sink → отсутствующий guard → PoC-набросок) — evidence,
а не «уверенность модели».

## 3. Цели и не-цели

**Цели (v1):**
- G1. Детектить 17 классов (reasoning-классик + AI-native) в исходном коде репозитория, локально.
- G2. Каждая CONFIRMED-находка = attack-chain evidence.
- G3. On-prem, no-egress: ни код, ни данные не покидают периметр; ноль стороннего LLM-egress.
- G4. Встраивание в CI/CD (PR-гейт) и standalone-скан.
- G5. Product-precision на РЕАЛЬНОМ коде на уровне, приемлемом для разработчика (низкий флуд).

**Не-цели (v1):**
- Живая эксплуатация PoC против боевых сервисов (только статика; live-exploit — отдельный RoE).
- DAST/web-сканирование живых доменов (RedTeam = статический анализ кода).
- Замена SAST на signature-классах (мы суперсет: покрываем их дёшево + reasoning/AI-native).
- Автофикс кода в v1 (M5 remediation — фаза 2).

## 4. Целевые пользователи

| Персона | Боль | Что даёт RedTeam |
|---|---|---|
| **AppSec-инженер** | SAST слеп к AI-native; фронтир нельзя (egress) | локальный детектор AI-native + attack-chain для триажа |
| **Разработчик (vibe-coder)** | не видит дыр в своём AI-коде | PR-коммент с конкретной атакой, а не абстрактный флаг |
| **CISO / безопасник** | код не должен уходить в облако | on-prem appliance, ноль egress, compliance-репорты |

## 5. Позиционирование и дифференциаторы (moat)

1. **Exploit-evidence** — attack-chain на каждую находку (движок Экзекьютера). Нет у SAST.
2. **No-egress / свои модели** — код и модели в периметре. Конкуренты SaaS-only или шлют код в чужой LLM.
3. **AI-native покрытие** — RAG/vector/embed/agent/prompt классы, слепое пятно всех SAST.

## 6. Функциональные требования (модули M1-M7)

### M1 — Движок детекции *(ГОТОВ)*
- **FR-M1-1.** Каскад: Semgrep Layer-0 → recall-гейт (Гончая-3B ai-native / Gemma-12B классик) →
  Контекст v2 (tree-sitter, кандидат-локальный) → Экзекьютер (Mistral-24B, exploit-construction).
- **FR-M1-2.** Выхлоп на находку: `{class, verdict(EXPLOITABLE/NOT), attack_chain, file:line, snippet, confidence}`.
- **FR-M1-3.** Покрытие 17 классов (§таксономия ниже).
- **FR-M1-4.** `EXECUTOR_MODE`: `balanced`(дефолт) / `discovery`(recall-first) / `strict`(CI-gate, мин.шум) / `reasoning`(CoT про источник ввода, precision).
- **FR-M1-4b. ДВА ТИРА СКАНА (слабость в фичу):** **Fast** (быстрая проверка, standard-защита) для business-operations · **Thorough** (тщательная: reasoning + co-гейт-верификатор + глубокое рассуждение, медленно но точно) — включается ТОЛЬКО по флагнутым/business-critical репо. Медленный тщательный проход = не баг, а премиум-тир по критичности актива.
- **FR-M1-4c. Верификатор-опция (thorough-тир):** декоррелир. co-гейт. Скорость тут = ГЛУБИНА РАССУЖДЕНИЯ (Qwen3-8B — thinking-модель, reasoning-верификация по природе генерит длинный CoT → ~30с/вызов; это не kernel-баг, а стоимость рассуждения) → медленно = точно = уместно в thorough-тире. Кандидаты: (a) Qwen-8B (декоррелир., reasoning), (b) **дообученная Gemma-14B (+3.1.3-clean)** — крупнее/точнее (оценить завтра). Fast-тир — БЕЗ reasoning-верификатора (только Гончая+быстрый Экзекьютер).
- **FR-M1-5.** Полностью локальный инференс (bnb-4bit), ~27 ГБ VRAM, одна карта.

### M2 — Интерфейс решения / триаж
- **FR-M2-1.** Карточка находки: класс (+OWASP-LLM/CWE), вердикт, **развёрнутый attack-chain**, файл:строка, сниппет с подсветкой sink, confidence.
- **FR-M2-2.** Действия: Confirm · Mute/Ignore-with-reason · Assign(codeowner) · Snooze · Mark-FP · bulk; каждое с аудит-следом.
- **FR-M2-3.** Дедуп/группировка: стабильный fingerprint (класс + норм. код-хэш + путь) → одна находка через сканы/ветки/переименования.
- **FR-M2-4.** Приоритизация: exploitability(наш вердикт) > severity > reachability; опц. EPSS/asset-контекст.

### M3 — База находок по классам/типам
- **FR-M3-1.** Персистентная БД (SQLite/Postgres) с lifecycle: `open→triaged→fixed→wontfix→regressed→reopened`.
- **FR-M3-2.** Хранит **attack-chain + PoC-набросок** как versioned evidence — «база проэксплуатированных по классам».
- **FR-M3-3.** Индексы: класс, репо/продукт, severity, статус, время. Regression-детект (вернулась после fix → reopened + алерт).
- **FR-M3-4.** Экспорт: SARIF / JSON / CSV; отчёт-владельцу (MD/PDF) с редакцией секретов.

### M4 — Алертинг и мониторинг
- **FR-M4-1.** Каналы: PR/MR inline-комментарий, Slack/Teams/email/webhook, Jira/Linear-тикет.
- **FR-M4-2.** Логика: NEW-vs-KNOWN (алерт только на новое), routing по codeowner/команде, digest/real-time, порог шума.
- **FR-M4-3.** Blocking gate: PR падает на новой EXPLOITABLE (настраиваемо; `strict`-режим).
- **FR-M4-4.** Дашборд: risk-posture во времени, introduced-vs-fixed, MTTR, разбивка по классу/репо/команде, SLA, AI-native-долг отдельно.

### M5 — Интеграции
- **FR-M5-1.** CI/CD: GitHub Actions / GitLab CI / Jenkins — PR-чек и/или недельный полный скан.
- **FR-M5-2.** Pre-commit hook (быстрый Гончая-гейт).
- **FR-M5-3.** CLI `redteam scan <repo>` с exit-code для гейта.
- **FR-M5-4.** SARIF-экспорт (нативно в GitHub Security tab); REST API + webhook на новые EXPLOITABLE.
- **FR-M5-5.** IDE-плагин (фаза 2).

### M6 — Деплой (no-egress-first)
- **FR-M6-A.** Self-hosted appliance: весь каскад + локальный дашборд в Docker-compose на GPU клиента; air-gap-совместимо. *(deploy/ готов.)*
- **FR-M6-B.** On-prem data-plane + SaaS control-plane: модели/скан у клиента, наружу по outbound mTLS ТОЛЬКО findings-metadata (класс, файл:строка, статус — БЕЗ сырого кода).
- **FR-M6-C.** Air-gapped: полная изоляция, обновления моделей/правил оффлайн-пакетом.

### M7 — Enterprise / compliance
- **FR-M7-1.** SSO/SAML/SCIM · RBAC/команды · audit-log.
- **FR-M7-2.** Редакция секретов в находках (не логируем ключи/токены/PII).
- **FR-M7-3.** Compliance-репорты: OWASP LLM Top-10, CWE, PCI-маппинг; SOC2/ISO-трек.
- **FR-M7-4.** «Ноль стороннего LLM-egress» как аудируемое свойство (в отличие от конкурентов на OpenAI/Anthropic).

## 7. Нефункциональные требования
- **NFR-1 (No-egress).** В режиме A/C код и находки не покидают периметр; в B наружу только метаданные по mTLS.
- **NFR-2 (Железо).** Полный каскад ≤ ~27 ГБ VRAM (4-bit) на одной карте (A6000/L40S/RTX 6000).
- **NFR-3 (Precision).** Product-precision на реальном коде — низкий флуд (цель: приемлемо для PR-гейта; финалим на реальных репо, `strict`-режим для CI).
- **NFR-4 (Локальность моделей).** Все модели локальные; никаких вызовов внешних LLM в резидентном пайпе.
- **NFR-5 (Прайваси).** Секреты редактируются в отчётах и логах.

## 8. Архитектура (движок RedTeam, v-next)

```
репозиторий
  → Semgrep Layer-0 (кастомные правила greenfield AI-native)
  → RECALL-ГЕЙТ: классика a3/a5/b2→Gemma-12B · ai-native→Гончая-3B
  → КОНТЕКСТ v2 (tree-sitter: enclosing + callers + guards на пути)
  → 🎯 MISTRAL-24B: verify + attack-chain-планирование + exploit (декоррелир., видит a3/a5/b2)
  → CONFIRMED/EXPLOITABLE + attack-chain
```
Декорреляция: Гончая=Qwen · Экзекьютер=Mistral (⊥ Qwen/Gemma) · маховик-мутатор=deepseek.
**Маховик:** 👁 Аргус (harvest реальных находок 24/7) → 🧬 Мутант (мутации within-class,
гейт=Экзекьютер + Qwen-8B co-гейт) → 👁 Аргус еженедельный eval-гейт-цикл → промоушен адаптера
Гончей ТОЛЬКО если ≥ текущего на реальном held-out.

## 9. Метрики успеха
- **Capability (held-out synthetic, exploit-construction):** macro-F1 **0.808** локально ≈
  Sonnet-exploit 0.811 (облако); binary-фронтир 0.59; Semgrep 0.058. Бьём фронтир на reasoning-классике.
- **Product-precision (реальный код):** измеряется СЛЕПЫМ замером на реальных репо (синтетика
  завышает/искажает). Цель — низкий флуд при сохранении recall на реальных CVE (трек: 6/7=86% candidate-recall).
- **LOAD (доля флагнутого):** минимизировать (тихий сканер).
- **Adoption:** первый on-prem клиент; интеграция в его CI.

## 10. Таксономия (17 классов)
Классика (reasoning): a3 SQLi · a5 cmdi · b1 RLS · b2 IDOR · b2c route-no-auth · b3 service-role-key · d2 SSRF.
AI-native: b5 prompt-injection · b7 agent-tools · b8 sandbox-escape · c1 embed-egress · c2 vector-egress ·
c3 cloud-misconfig · c5 public-share · d3 rag-ingest · d4 insecure-output · d5 sysprompt-leak.

## 11. MVP и фазирование
**MVP (первый клиент):** M1(готов) + CLI + SARIF → M4 PR-чек (Action, inline attack-chain, blocking-gate) →
M3 findings-DB (fingerprint + lifecycle) + локальный дашборд → M6(A) appliance.
**Фаза 2 (по спросу):** M2 богатый UI · M5 прочие интеграции/IDE · M6(B) SaaS control-plane · M7 enterprise · M5 автофикс.

## 12. Риски и открытые вопросы
- **R1.** Product-precision на реальном коде ниже synthetic — снимаем слепым замером на авторизованных репо (RoE: `docs/engagements/consent.md`).
- **R2.** Egress-класс (c1/c2/d5) — фронтир-exploit чуть сильнее; наш ответ: локальность + близость + `discovery`-режим.
- **R3.** Первая валидация — на своих продуктах (pmhucks/mira/julia/scid); нужны repo-URL + RoE.
- **Q1.** M6(B) control-plane: что именно в метаданных (класс+путь+статус) — согласовать «код не уходит».
- **Q2.** Пакетирование/прайсинг (per-repo / per-dev / appliance-лицензия) — отдельный GTM-документ.

---
Связано: `docs/PRODUCT-PROPOSAL.md` (обоснование фич), `docs/DEPLOYMENT.md` + `docs/RUNBOOK.md`
(развёртывание), `docs/DEVLOG.md` (движок/гейты), `docs/engagements/consent.md` (RoE).
