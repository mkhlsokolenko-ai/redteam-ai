# Red Team AI — карта покрытия таксономии и план расширения датасета

**Назначение.** Эмпирический ответ на вопрос «покрывают ли собранные данные все
классы уязвимостей vibe-кода» и план, куда расширяться. Основано на прогоне
`tools/analysis/coverage_scan.py` по пилотному датасету (40 репо, 12 945 файлов).

**Дата:** 2026-07-22 · привязка к `Red-Team-AI_PRD_2.md` §2 (слепые зоны SAST).

---

## 1. Принцип приоритизации (из PRD v2 §2)

Классы, которые классический SAST/SCA уже ловит — **«практически решено», низкая
стратегическая ценность**: hardcoded secrets, SQLi/XSS/command injection, уязвимые
зависимости. Наш moat — **слепые зоны**, где нужен reasoning, а не сигнатура:

| # | Слепая зона (HIGH value) | Классы детекторов |
|---|---|---|
| 1 | Бизнес-логика / broken access control | B2 IDOR, B2c route-без-auth |
| 2 | Конфиг вне репо (RLS/Firebase) | B1 missing-RLS, B4 Firebase-rules, B3 service_role |
| 3 | Контекст (anon-key дыра ТОЛЬКО при RLS off) | B1 + B3 в связке |
| 4 | LLM / agent-атаки | B5 prompt-injection, B7 agent-tools |

Правило датасета: **mine to anchor, synthesize to balance** — каждый HIGH-класс
обязан иметь реальный якорь (иначе SLM учит артефакты синтетики); синтетика лишь
выравнивает объём групп.

---

## 2. Карта покрытия (99 репо / 23 166 файлов: Supabase + Firebase + B3-трек)

| Класс | Value | Файлов | Репо | Статус |
|---|---|---:|---:|---|
| A1 hardcoded secret | LOW | 381 | 52 | перепредставлен |
| A2 client-exposed key | LOW | 493 | 83 | перепредставлен |
| A3 SQLi (concat) | LOW | 25 | 10 | тонко (ORM) |
| A4 XSS sink | LOW | 171 | 51 | ок |
| A5 command injection | LOW | 19 | 8 | тонко |
| **B1 missing RLS** | HIGH | 116 | 22 | ✅ есть |
| B1b RLS present (safe) | SAFE | 316 | 41 | ✅ баланс |
| **B2 IDOR (id из запроса)** | HIGH | 138 | 34 | ✅ есть |
| B2b auth-check present (safe) | SAFE | 2307 | 86 | ✅ баланс |
| **B2c route без auth** | HIGH | 938 | 56 | ✅ много (шумно → триаж) |
| **B3 service_role в клиенте** | HIGH | 19 | 8 | ✅ заякорен (был 6/4), тонко → синтетика |
| **B4 Firebase open rules** | HIGH | 4 | 3 | ✅ заякорен (был 0), тонко → синтетика |
| **B5 prompt-injection surface** | HIGH | 73 | 23 | ✅ есть |
| **B7 agent tool defs** | HIGH | 82 | 19 | ✅ есть |
| **C1 embedding egress** | HIGH | 7 | 4 | ⚠️ заякорен, тонко → RAG-трек |
| C1b local embeddings (safe) | SAFE | 5 | 4 | тонко |
| **C2 vector-DB egress** | HIGH | 4 | 3 | ❌ почти пусто → RAG-трек |
| **C3 cloud misconfig** | HIGH | 2 | 2 | ❌ почти пусто → RAG-трек |
| C4 cloud/LLM key in code | LOW | 187 | 26 | обильно (table stakes) |

> Снимок живой (растёт с каждым треком сорсинга). B3-трек: +31 репо с клиентски-выставленным
> service_role (`NEXT_PUBLIC/VITE/REACT_APP_SUPABASE_SERVICE_ROLE`) → B3 6/4 → 19/8.

> Детекторы = СИГНАЛ (кандидат), не подтверждение. Итоговую метку ставит ИБ-эксперт.

**Ветка C (data/cloud/RAG egress) — суверенность v2.** Egress сырых данных/чанков во
внешние embedding/LLM-API и облачные vector-DB — главный AI-специфичный дифференциатор
для РФ («данные не покидают периметр»). Замер на текущем пуле: **почти не покрыта**
(C1=2, C2=4, C3=2) — Supabase/Firebase-сорсинг не ловит RAG-тяжёлые приложения. Реальный
якорь есть (`SymptomSync/agentic_ai`: `OpenAIEmbeddings(...)` над медданными — учебниковый
egress). **Нужен отдельный трек сорсинга RAG-стека** (LangChain/LlamaIndex + Pinecone/
Weaviate/Qdrant + embedding-провайдеры) — тот же паттерн, что закрыл Firebase (B4).
FP-источники в детекторах C убраны (каталог моделей `text-embedding-*`, `public-read`
в комментариях) — ужесточены до вызовов/ACL-контекста.

**Firebase-трек (закрыл пробел B4).** Отдельный сорсинг (`--firebase`) + скрапинг 32 репо
дал: 13 `.rules`-файлов (**3 OPEN** `allow: if true` = уязвимый якорь / 5 auth-gated safe /
5 custom) + **32 файла `firebaseConfig` в клиенте** (контекстный сигнал: config в бандле +
open rules = дыра, точный аналог `anon_key` + RLS-off). Класс из «пусто» стал заякорен
живьём; объём (3 open) добираем синтетикой.

---

## 3. Выводы

**Покрыто живьём (ось Supabase/Next):** missing-RLS, IDOR, route-без-auth,
prompt-injection, agent-tools + сбалансированные SAFE-негативы. Ядро moat не пустое.

**Структурные пробелы:**
1. **Firebase = 0** — сорсинг был Supabase-центричным. Firebase (firestore.rules,
   `allow read, write: if true`, firebaseConfig в клиенте) — целый HIGH-класс
   «конфиг вне репо» не покрыт. **Приоритет №1.**
2. **B3 service_role-в-клиенте — тонко** (6 файлов) → таргетный до-сорсинг.
3. **A3/A5 (SQLi/cmdi) почти пусты** — LOW-value + объективно редки в ORM-vibe;
   добираются синтетикой для баланса, не м/майнингом.

**Перекос:** утечки секретов (A1/A2) перепредставлены и низкоценны по v2 —
фингерпринтить дальше по `SERVICE_ROLE_KEY`/`ANON_KEY` смысла мало.

---

## 4. План расширения (треки)

1. **Firebase-сорсинг (№1, закрывает B4).** Отдельные code-search фингерпринты
   (`firestore.rules`, open-rules, `firebaseConfig`/`AIzaSy` в клиенте) + repo-search
   (`firebase firestore`, `created>2024`, звёзды 2–500). Требует также захвата
   `*.rules` / `database.rules.json` в скрапере.
2. **Таргетный до-сорсинг тонких HIGH-классов** (B3) — по паттернам самих классов,
   не по секретам.
3. **Синтетика для баланса** — SQLi/cmdi (полнота), edge-cases IDOR/RLS,
   prompt-injection по матрице Arcanum PI (скилл `prompt-injection-test(1)`).
   Контролируемые метки; реальные якоря уже есть.
4. **LLM-триаж шумного B2c** (684 route-без-auth) — отделить реальные от FP;
   заодно первый кирпич MVP-скана (PRD v2 §11 Фаза 1).
5. **RAG-трек сорсинга (ветка C).** Отдельный заход по RAG-стеку (LangChain/LlamaIndex +
   Pinecone/Weaviate/Qdrant + OpenAI/Voyage/Cohere embeddings) — закрыть пробел C1–C3
   (egress данных за периметр). Аналогично Firebase-треку. Топ-demo под РФ-суверенность.

**Порядок исполнения (согласовано):** ветка C на текущих репо (✅ сделано, показало
пробел) → до-сорсинг B3 → LLM-триаж B2c → синтетик-генератор. RAG-трек (п.5) — следом.

---

## 4.5. B2c LLM-триаж (первый срез — Wizard of Oz)

Инструмент `tools/analysis/b2c_triage_extract.py` готовит кандидатов B2c под триаж-слой.
Первая выборка — 15 файлов, диверсифицировано 1/репо, триаж вручную (ИИ-ассистент, как
в PRD v2 Фаза 1). Контракт вердикта: `REAL_BAC | FP | UNCERTAIN` + severity + fix_hint.

**Результаты выборки (15):**
- **~47% реальные (7/15):** 5 clear broken-access-control, из них **2 critical** —
  admin-эндпоинты с `service_role` **без auth** (любой дёргает → полный доступ мимо RLS);
  + 2 unauth LLM/RAG-эндпоинта (cost-abuse + выдача чанков).
- **40% (6/15) — легитимно-публичные** (OAuth-callbacks, logout, device-auth-start,
  публичный контент, отключённый cron). Эвристика их не отличит — **это и обосновывает
  LLM-слой** (нужен контекст «этот роут обязан быть публичным»).
- **13% (2/15) — FP самого детектора:** auth есть (`requireAdmin`, `getSessionUser`), но
  regex не знал паттерна.

**Действие → улучшение детектора.** `RX_AUTH_CHECK` расширен (`requireAdmin|requireUser|
getSessionUser|getSession|ensureAuth|withAuth|clerk|auth.protect|getToken`) →
**B2c 938 → 857** (−81 FP на дешёвом слое), B2b 2307 → 2526. Двухслойность (дешёвая
эвристика-пре-фильтр + LLM-триаж) подтверждена: heuristic снимает объём, LLM снимает
контекстные FP. Это первый кирпич MVP-скана.

## 5. Целевой баланс классов (ориентир)

Итоговый датасет (§12 PRD): 5–20k размеченных, сбалансированных. Ориентир на класс —
сопоставимые объёмы `vulnerable`/`safe` в каждом HIGH-классе; LOW-классы —
минимально необходимый объём (табличная ставка, не фокус метрики).
Метрика качества считается в первую очередь по HIGH-классам (главный дифференциал v2).
