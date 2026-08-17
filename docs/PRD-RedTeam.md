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

### M5 — Интеграции *(дистрибуция готовой детекции — фундамент CLI+fast-path ГОТОВ 08.2026)*
- **FR-M5-1.** CI/CD: GitHub Actions / GitLab CI / Jenkins — PR-чек и/или недельный полный скан. *(pending — на базе CLI)*
- **FR-M5-2.** Pre-commit hook (быстрый Гончая-гейт). *(pending — на базе CLI)*
- **FR-M5-3.** CLI `rt-scan <file|--diff>` с exit-code для гейта. *(✅ ГОТОВ: `tools/cli/rt_scan.py` + box `POST /scan-file` = детекторы fast-path ~2.75с; `--deep` судья; `--fail-on`.)*
- **FR-M5-4.** SARIF-экспорт (нативно в GitHub Security tab). *(✅ ГОТОВ: `rt-scan --sarif`.)* REST API + webhook на новые EXPLOITABLE *(pending)*.
- **FR-M5-5.** Claude Code hook / MCP-сервер (агент правит файл → хук зовёт скан → находки в сессии). *(pending — #2 роадмапа, дёшево+в moat)*
- **FR-M5-6.** IDE-плагин VSCode/JetBrains (inline Гончая + судья по клику; нужен fast-path). *(pending — фаза 2)*
- **FR-M5-7.** Другие VCS: GitLab self-hosted (КИИ) / Bitbucket. *(pending — реактивно под клиента)*
- ⚠ **Компут-гейт:** хук/CI/IDE = поток мелких сканов → конкуренция за судью; нужен fast-path без судьи (есть) ИЛИ авто-скейл (см. §8.1 / M10).

### M6 — Деплой (no-egress-first)
- **FR-M6-A.** Self-hosted appliance: весь каскад + локальный дашборд в Docker-compose на GPU клиента; air-gap-совместимо. *(deploy/ готов.)*
- **FR-M6-B.** On-prem data-plane + SaaS control-plane: модели/скан у клиента, наружу по outbound mTLS ТОЛЬКО findings-metadata (класс, файл:строка, статус — БЕЗ сырого кода).
- **FR-M6-C.** Air-gapped: полная изоляция, обновления моделей/правил оффлайн-пакетом.

### M7 — Enterprise / compliance
- **FR-M7-1.** SSO/SAML/SCIM · RBAC/команды · audit-log.
- **FR-M7-2.** Редакция секретов в находках (не логируем ключи/токены/PII).
- **FR-M7-3.** Compliance-репорты: OWASP LLM Top-10, CWE, PCI-маппинг; SOC2/ISO-трек.
- **FR-M7-4.** «Ноль стороннего LLM-egress» как аудируемое свойство (в отличие от конкурентов на OpenAI/Anthropic).

### M8 — Black-box / grey-box (DAST для AI-приложений) *(НОВОЕ — часто у клиента только URL, не репо)*
- **FR-M8-1 (moat).** **AI-native black-box red-team**: probe LLM/agent-эндпоинтов adversarial-пейлоадами
  (prompt-injection · sysprompt-extraction · CoT-forgery/B5b · tool-abuse · RAG-poison-via-upload ·
  insecure-output) → Экзекьютер *генерирует* пейлоад и *судит* ответ (attack+eval петля). Наша ниша
  (классический DAST — ZAP/Burp/nuclei — переполнен, туда не лезем ядром).
- **FR-M8-2.** Классика black-box — интеграция nuclei/ZAP как гейт → Экзекьютер-триаж (не свой фаззер).
- **FR-M8-3.** Recon/crawl: обнаружение эндпоинтов/форм/API/чат-поверхности (+ опц. креды для authenticated).
- **FR-M8-4.** Безопасность: consent-gated (RoE), non-destructive-first, canary-based proof, rate-limit,
  БЕЗ брутфорса/DoS живого прода. Грубость — по явному approved владельца, пропорционально.
- **FR-M8-5.** Стенд разработки — Tier-1 полигон `lab/` (HTTP-сервисы + ground-truth); `poc/runner.py`
  обобщается в универсальный black-box prober. Параллелится с CodeQL (разные дисциплины).

### M9 — Billing & Balance *(prepaid, объёмная тарификация — паттерн Selectel)*
Полная спека + юнит-экономика: `docs/ECONOMICS-AND-BILLING.md`.
- **FR-M9-1.** Prepaid-баланс; пополнение (карта) + автоплатёж по расписанию (порог+сумма, мин 100₽).
- **FR-M9-2.** **Pre-scan оценка ПО ОБЪЁМУ**: замер LOC (cloc/tokei) → квота (1₽/KLOC, мин 25₽) ДО запуска.
- **FR-M9-3.** Гейт баланса: скан не стартует при недостатке средств → предупреждение + сумма к пополнению.
- **FR-M9-4.** Списание по факту объёма; история транзакций; уведомления низкого баланса.
- **FR-M9-5.** Подписка = дневной KLOC-бюджет + overage + дневной кап (защита ёмкости).
- **FR-M9-6.** Black-box гейт: domain-ownership verify (DNS-TXT/RDAP) + 2FA-телефон vs регистратор.
- **Экономика:** L40 189₽/ч (4536₽/день); тариф 1₽/KLOC (маржа ~90%); безубыток ~18 подписок / ~10% ёмкости;
  масштаб = 3× L40 split (diff/black-box/full) по мере роста. Black-box ~52% маржа (LLM-heavy).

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

## 8.1 Performance & Scaling

**Цель (NFR-PERF).** Детектор переваривает **сотни запросов/мин** на скан и отрабатывает быстро.

**Где узкое место.** НЕ транспорт, а **GPU-инференс Экзекьютера**. Очередь/Kafka сами по себе не
ускоряют — управляют нагрузкой. Пропускная способность = `replicas × throughput_на_реплику`.
Замеры (эта сессия): recall-гейт (Гончая-3B + Semgrep + CodeQL) дёшев — сотни файлов/мин на CPU;
Экзекьютер (Mistral-24B) дорог — single-thread ~5-8с/вердикт (fast), ×3 self-consistency
(~15-24с, thorough) = ~3-10 вердиктов/мин/реплику.

**Воронка защищает throughput.** GPU видит хвост, не весь скан: 460 путей → path-prefilter −264 →
гейт → 196 кандидатов → Экзекьютер → 24 survivors. Чем сильнее гейт фильтрует, тем меньше нагрузки
на GPU.

**Два рычага (слоями, НЕ «либо-либо»):**
- **PERF-1 Вертикальный (главный): vLLM continuous batching** на Экзекьютере (`--max-num-seqs`) —
  одна GPU батчит десятки конкурентных запросов → ×10-50 к throughput. Текущий single-thread
  Flask = осознанный выбор под одиночный бенч; в прод — первая оптимизация. *(⚠️ параметр не
  трогать без разрешения — [[model-billing]]/session-state ops-правило.)*
- **PERF-2 Горизонтальный: реплики Экзекьютера.** serve_* — **stateless HTTP** (модель тёплая,
  без состояния между запросами) → реплицируются as-is; N GPU-нод за LB, автоскейл по глубине очереди.

**Прод-архитектура (Kafka И реплики вместе):**
```
API/ingest → Kafka (буфер + rate-limit + backpressure + retry/DLQ; топики по тиру fast/thorough)
   → Gate-воркеры (CPU-дёшево: Semgrep + Гончая + CodeQL) → фильтр, дальше только SURVIVORS
   → Экзекьютер-пул (vLLM, GPU-автоскейл; тир fast=1 gen / thorough=3 gen)
   → результаты → БД/вебхук
```
- **Kafka** = устойчивость на всплесках, воркеры тянут в своём темпе, retry/DLQ, изоляция скана
  заказчика по топикам/партициям. Не ускоряет — сглаживает.
- **Тиры = throughput-ручка:** fast (few-shot, 1 gen) для bulk/CI; thorough (self-consistency,
  3 gen) — только флагнутое/бизнес-критичное.

**Прикидка под сотни/мин:** запрос=файл → гейт держит сотни/мин на CPU, GPU видит хвост.
запрос=кандидат-до-Экзекьютера → одна vLLM-нода ~30-100 канд/мин (батч) ⇒ **2-5 GPU-реплик vLLM**
держат сотни кандидатов/мин с запасом.

**Прикидка на нашем железе (RTX PRO 6000 Blackwell 96 ГБ, 1 GPU).** Помечено: ✅ замерено (эта
сессия) / ⚙️ проекция под vLLM (померить боем — PERF-TODO).

| тир | ✅ latency/вердикт (single-thread) | ✅ throughput/реплику | ⚙️ throughput/GPU (vLLM ×5-8) | ⚙️ peak RPS (кандидаты) |
|---|---|---|---|---|
| FAST (few-shot, 1 gen) | ~4с | ~15/мин | **~60-100/мин** | **~1.0-1.7 канд/с** |
| THOROUGH (self-consistency, 3 gen) | ~12-13с | ~5/мин | **~20-35/мин** | **~0.3-0.6 канд/с** |

*(база: 196 кандидатов ≈ 13 мин; held-out 226×selfcons ≈ 50 мин. Single-thread = потолок одиночного
serve, в прод не идёт — только vLLM.)*

**Peak RPS.** Гейт-bound (файлы на входе): Semgrep+Гончая-3B = сотни файлов/мин на CPU, НЕ узкое
место. GPU-bound (survivors): 1 Blackwell-нода ≈ 1-1.7 FAST-вердикта/с пик ⇒ для «сотен
кандидатов/мин» нужно **2-4 GPU-реплики vLLM**. Воронка спасает: до Экзекьютера доходит ~5-15%
(в прогоне 196→24).

**SLA на скан (1 Blackwell 96 ГБ, vLLM-проекция):**

| размер репо | файлов | survivors ~ | FAST SLA | THOROUGH SLA |
|---|---|---|---|---|
| **PR-diff** (CI) | ~20 | 3-8 | **< 30с** | < 1 мин |
| малый | ~200 | 15-30 | ~1 мин | ~2-3 мин |
| средний | ~1000 | 50-150 | **~2-4 мин** | ~5-10 мин |
| крупный | ~5000 | 250-700 | ~10-15 мин | ~30-45 мин *(масштабировать реплики)* |

**+ CodeQL** (первый скан репо): сборка БД ~3-8 мин сверху → дальше кэш; **diff-скан** обходит.

**Выводы:** (1) для «сотен запросов/мин» ключ — **diff-скан PR-дельт** (< 30с/PR → сотни PR/мин на
1-2 GPU); (2) full-scan-heavy аудит → GPU-bound → 2-4 vLLM-ноды; (3) **vLLM обязателен** (×5-8);
(4) SLA-таргет: PR-гейт < 1 мин P95, средний репо < 5 мин FAST.

**CodeQL как отдельный throughput-фактор.** Сборка БД — минуты/репо (тяжелее гейта): кэш БД,
**diff-скан** (только изменённые файлы в PR), инкрементальная пересборка — заложить в дизайн скана.

**PERF-TODO (бэкенд-фаза, замерить на нашем железе):** (1) реальный per-node throughput
vLLM vs Flask; (2) Kafka-топики по тирам + gate-before-GPU воронка; (3) diff-скан CodeQL;
(4) async-потоки (клиентская + серверная параллель).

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

## 13. B2C SaaS — РЕАЛИЗОВАНО (2026-08, прод red-team.tech)

Развёрнут публичный SaaS: 2 сервера (app-tier Timeweb + GPU-бокс qudata через SSH-туннель). Инфра/env — `docs/DEPLOYMENT.md` §«B2C SaaS Production».

**Воронка:** Landing (скан публичного репо без регистрации) → **TierChoice** (глубина + оценка цены) → ScanProgress → Results → Report (PDF/HTML/MD/SARIF/CSV, маскировка секретов). Вход: GitHub OAuth / magic-link / Яндекс ID. Навигация — **стек истории** (Назад = реальный предыдущий экран).

**Скан-пайплайн в проде (не огрызок):** `serve_scan /scan` = **full_gate** (Semgrep-правила + **CodeQL**-taint + supply_gate + isolation_gate → Экзекьютер-Мистраль подтверждает эксплуатируемость) + **Секрет-вахта (gitleaks)**. CodeQL — на тире *thorough* (латентность DB-билда), *fast* = быстрые гейты. `GPU_WORKER_URL` пусто = mock; выставить → реальные сканы (после arq-очереди).

**Фичи-модули (включаемые аддоны):** (1) 🛡 Карта ПДн 152-ФЗ (СНИЛС/ИНН/карта/паспорт/+7 с чек-суммами + маскировка + Natasha RU-NER); (2) 🚦 PR-гейт · 🔧 Авто-PR · 🔔 Мониторинг — через **GitHub App** (webhook→check_run/PR; App ID 4554883); (3) ↩ Регресс-сторож (fingerprint без line); (4) 🔑 Секрет-вахта (gitleaks); (5) 📄 Брендированный отчёт (WeasyPrint). Каждый аддон: описание + «Нужен GitHub App»-плашка; не показываем/не биллим нерабочее.

**Поддержка:** ящик support@red-team.tech (Яндекс 360) + RAG-бот (Мистраль + эмбеддинги + 👍/👎-маховик + очередь). **Биллинг:** Robokassa (СБП/карты) + авточек НПД + возвраты (RefundOperation) + оферта §5. **Админка (2FA):** P&L, юзеры, затраты, новости, FAQ, возвраты. **GEO:** `bot.html` AI-краулерам + robots/sitemap/llms/FAQPage.

**Бенчмарк (held-out n=226, ТРИ ХАРНЕССА — не смешивать; обезличенный набор перезалит на HF, 53 dl):**
(1) голые детекторы холодно macro-F1 **0.44**; (2) **полный пайплайн** (Гончая+Codestral→контекст→Mistral-судья) **0.72**, ai-native **0.82**; (3) exploit-confirm **0.81**. Бьём фронтир в **12/17 классов**, precision **0.84 vs 0.44-0.51**. Слайды: `docs/MARKETING-BENCHMARK-SLIDES.md`.

**Масштаб (✅ сделано 08.2026):** Экзекьютер+детекторы на **vLLM** (continuous batching); сканы через **arq-очередь**; классик-детектор Гемма→**Codestral-22B-AWQ**; GPU-бокс = A40 46GB (переезд одной командой `deploy/new-box.sh`, тоннель параметризован). SLA: типичный репо ~150с (fast 114с), большие — `RECALL_MAX_CHUNKS=200` (616→310с), ETA на UI. **Осталось:** авто-скейл overflow-боксов под поток мелких сканов (§M10).

## 14. Roadmap реализации — оставшиеся фичи (определено 15-17.08.2026)

Moat = детекция, она ГОТОВА. Дальше строим ДИСТРИБУЦИЮ + автоматизацию + масштаб. Детали в `docs/BACKLOG-PRODUCT.md`.

### 14.1 Дистрибуция детекции (M5)
1. ✅ **CLI + fast-path** (`rt-scan` + `/scan-file`) — СДЕЛАНО. Сквозной фундамент под 2/3/4.
2. **Claude Code hook / MCP-сервер** — агент правит файл → хук зовёт скан → находки в сессии. Дёшево + точно в moat. *(#2, next)*
3. **CI/CD + SARIF + GitHub Action / GitLab CI** — командное внедрение (SARIF→GitHub code-scanning). *(на базе CLI)*
4. **VSCode/JetBrains плагин** — inline Гончая + судья по клику. *(фаза 2, нужен fast-path — есть)*
5. **Другие VCS** — GitLab self-hosted (КИИ) / Bitbucket. *(реактивно)*
- **Техдолг CLI:** пер-строчный маппинг находок (сейчас `line=1` — surface классифицирует файл целиком) → «большое обновление функционала».

### M10 — Маховик автоматизации (самоулучшение детектора)
- **FR-M10-1.** ✅ Durable-сток меток (postgres app-tier `POST /internal/harvest-seed`, дедуп, секрет-гейт) — падёж бокса не теряет метки.
- **FR-M10-2.** ✅ Ежедневный харвест-крон (02-06 MSK, `--cap-per-class` баланс, seen-репо, тайм-бокс).
- **FR-M10-3.** **Vast авто-аренда обучения** — `tools/train/auto_rent_train.py` + `vast_lib.py` готовы (6 правил денег, DRY-RUN ✅). Осталось: `train_remote.sh` (env+argus_cycle) + live-тест (~$1) + arq-cron Сб. Гейт-авто-промоут (бьёт чемпиона на held-out + нет коллапса). **226 held-out НЕ в трейне** (surface_train 13755/val 2046, anti-leak гард).
- **FR-M10-4.** argus_cycle retrain-prep баланс (Уровень-2 cap-per-class в GATHER).

### M11 — Модуль нагрузки / автоскейл (compute-gate)
Дизайн: memory `load-autoscale-design`. Три потока (fast-path CLI/IDE/CI · веб-сканы · обучение) на разном железе.
- **FR-M11-1.** Автоскейлер на app-tier: сигнал (arq-очередь + RPS/латентность + GPU-util из Prometheus) → авто-аренда дешёвого Vast-бокса (`vast_lib`) → пул → destroy при спаде. Те же 6 правил денег.
- **FR-M11-2.** Фазы: Ф1 метрики+**ручной** scale (валидировать пороги) → Ф2 авто scale-up/down → Ф3 пул+роутинг+дедик-боксы под поток.

### 14.2 Инфра-гигиена (P1/P2)
- **pg-бэкап app-tier** по крону → РФ-сервер *(#27, нас жгло потерей данных)*.
- **Rate-limiting** `/auth,/scans,/billing` (anti-abuse перед публичным трафиком).
- **Реальный мониторинг коммитов**: GitHub webhook (push/PR) → diff-скан → алерт (поля `repo.notify_*` есть, событий нет).
- **Alembic-миграции** вместо ручных ALTER (тех-долг).

**Порядок:** CLI ✅ → Claude Code hook/MCP → авто-обучение live (train_remote.sh) → модуль нагрузки Ф1 → инфра-гигиена.

---
Связано: `docs/BACKLOG-PRODUCT.md` (продуктовый бэклог + приоритеты), `docs/MARKETING-BENCHMARK-SLIDES.md` (цифры по классам),
`docs/PRODUCT-PROPOSAL.md` (обоснование фич), `docs/DEPLOYMENT.md` + `docs/RUNBOOK.md` + `docs/RUNBOOK-GPU-BOX.md`
(развёртывание), `docs/DEVLOG.md` (движок/гейты), `docs/engagements/consent.md` (RoE).
