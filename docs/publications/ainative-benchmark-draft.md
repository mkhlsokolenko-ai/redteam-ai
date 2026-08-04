# Первый бенчмарк статической детекции AI-native уязвимостей в коде (черновик)

> **Статус:** черновик 04.08. Консолидирует раунд «инженерный слой». Цифры честные (валидированы на реальных репо + CVE). Первый-в-своём-роде — пруфов на конкурента нет.

## Abstract / тезис

Существующие бенчмарки безопасности кода (CASTLE, SecCodePLT, CyberSecEval) покрывают **только классические CWE**. Всё «AI-native» (OWASP LLM Top-10, Agentic Top-10) меряется **runtime / attack-success** (AgentDojo, InjecAgent, MCPTox) — «удалась ли атака», а не «находит ли инструмент дефект в исходнике». **Статического code-level бенчмарка детекции AI-native классов не существует.** Мы его строим: таксономия 17 классов, held-out корпус с провенансом, baselines (SAST / frontier-LLM / наш локальный каскад). Ключевой честный вывод: классический SAST на AI-native = **0.00**; фронтир берёт recall, но платит egress + шумом; наш локальный подход = **triage-assist** (recall ~86% на реальных CVE, precision ~15%), закрывающий greenfield-классы (RAG/vector/embedding), где слепы все.

## 1. Проблема

Vibe-coded LLM-приложения плодят классы уязвимостей, невидимые классическим SAST:
- **Semgrep/CodeQL на AI-native = 0.00** (нет правил taint для «LLM-output как источник», нет покрытия RAG/vector/embedding).
- **Фронтир-LLM** детектят, но: облако (egress приватного кода), 10-50% FP, не влезают в периметр.
- **Нет способа МЕРИТЬ** прогресс — бенчмарка нет.

## 2. Таксономия (17 классов, code-level, статически определимые)

**Классика (7):** a3 SQLi · a5 cmdi · b1 missing RLS · b2 IDOR · b2c unauth route · b3 service-role key in client · d2 SSRF.
**AI-native (10, OWASP LLM/Agentic):** b5 prompt injection · b7 unsafe agent tools · b8 sandbox escape · c1 embedding egress · c2 vector-store egress (multi-tenant crossover) · c3 cloud misconfig · c5 public share · d3 RAG ingestion poisoning · d4 insecure output handling · d5 system-prompt/secret leak.

Каждый класс сведён к **статической сигнатуре**: «LLM/tool output как taint-source → classic sink» (d4/b8), лексика secret-in-prompt (d5), missing-tenant-filter на vector-query (c2), untrusted→vector-write (d3), и т.д.

## 3. Бенчмарк-корпус

`heldout_ALL`: **226 примеров (145 vuln + 81 safe), 17/17 классов**, три провенанс-тира:
- **advisory-gold** (реальные GHSA fix-коммиты post-cutoff: pre-fix=vuln/post-fix=safe) — классика a3/a5/b2/d2.
- **kics-provenance** (Checkmarx/kics test-suite) — c3.
- **synthetic-gold** (hand-authored PoC там, где provenance не тянет) — 13 классов вкл. AI-native.

Disjoint-guard sha(norm) vs train = **0 пересечений**. ⚠️ **Урок (durable):** synthetic-gold **систематически ЗАВЫШАЕТ precision** — обязательна валидация на реальных репо (см. §6).

## 4. Baselines + результаты (held-out, macro-F1)

| система | all | classic | ai-native | LOAD (шум) | egress |
|---|---|---|---|---|---|
| **Semgrep+Checkov (SAST)** | 0.058 | 0.109 | **0.000** | 0.005 | локально |
| наш локальный каскад | 0.402 | 0.377 | 0.431 | 0.026 | локально |
| наш Слой-0 (static+triage, execHybrid) | 0.411 | 0.385 | 0.442 | 0.044 | локально* |
| Gemini-2.5 | 0.543 | 0.472 | 0.621 | 0.046 | облако |
| DeepSeek | 0.544 | 0.459 | 0.640 | 0.042 | облако |
| Qwen3-235B | 0.559 | 0.513 | 0.611 | 0.051 | облако |
| GPT-5.2 | 0.590 | 0.511 | 0.680 | 0.055 | облако |
| Sonnet-4.6 | 0.594 | 0.556 | 0.637 | 0.070 | облако |

\* egress только для a3/a5/b2-флагов (Экзекьютер). **Три яруса:** (1) фронтир = потолок recall, но облако+шум; (2) МЫ = локально, самый низкий LOAD, но ниже recall; (3) классический SAST = пол, **слеп на AI-native (0.00) — против него выигрываем всухую.**

## 5. Ключевые методологические находки (честно, negative результаты — контрибуция)

- **РЕФРЕЙМ (SOTA):** не заставлять малую модель рассуждать о taint — символьный движок считает source→sink, малая LLM ТРИАЖИТ срез (Taint-Triage 7B F1 0.915). Наш пайп: Semgrep-кандидаты → LLM-триаж.
- **Fine-tuning малой модели ПРОВАЛ ×многократно:** влив supply в 3B → precision-коллапс; дообучение декоррелир-модели (Mistral, Gemma) на surface-корпусе **УБИВАЕТ zero-shot зрение** (a3 0.38→0.00). Декоррелир-модели юзать ТОЛЬКО zero-shot.
- **Декоррелир-детектор:** Gemma-4-12B-coder zero-shot берёт a3/a5/b2, где вся Qwen-линия = 0 (слепые зоны родословной), но **флудит вслепую** → нужен gate + triage.
- **Custom-правила для greenfield** (RAG/vector/embedding/sysprompt-leak) — никто из статик-тулов не покрывает; candidate-recall на held-out: c2 1.00, d5/c1 0.88, d3 0.75.

## 6. РЕАЛЬНАЯ валидация (make-or-break) — честный потолок

**Precision на реальных репо ~15%, НЕ синтетические 0.55.** 5 живых RAG/agent-репо → правила дают 588 находок → триаж → 13 выживших → **ручная разметка: ~2-3 TP, ~13 FP.** Систематические FP: `from_documents(локальных доков)`, single-tenant demo query, установка dev_prompt, library-код, комментарии. **Причина (durable):** отличить benign-vs-vuln для контекст-зависимых классов требует **trust-модели ВСЕГО приложения** (юзерские ли доки? multi-tenant?), чего локальный контекст + один судья (проверено на 3 судьях: Верификатор-8B / Gemma-zs / ft-Gemma — все ~15%) не дают. **~15% precision = ФУНДАМЕНТАЛЬНЫЙ предел подхода.**

**НО recall честно высок.** Candidate-recall на **реальных задокументированных CVE: 6/7 = 86%** — поймали: LangGraph msgpack-deserialization (CVE-2026-28277), LlamaIndex/LangChain eval-RCE, **Open WebUI vector-authz (наше c2-правило, класс что SAST не покрывает)**, AnythingLLM key-egress, git-mcp command-injection (наше AI-native cmdi-правило, точная строка). Пропуск = mcp-remote (cross-file source→sink → нужен CodeQL inter-proc).

## 7. Позиционирование (честное)

**НЕ автономный сканер, бьющий фронтир.** А: **локальный high-recall surfacer AI-native уязвимостей, что классический SAST пропускает; precision — через human-triage / exploit-oracle.** Профиль классического SAST-ассиста (Semgrep Assistant 96% triage-agreement), но для НОВЫХ классов. Пруф ценности: ловим реальные CVE в greenfield-классах локально, без egress.

## 8. Ограничения (scope честно)

Статически НЕ ловится (runtime/семантика): отравленный контент RAG (perplexity AUC 0.23), indirect injection через retrieved-чанк, sysprompt runtime-echo, embedding-инверсия (vec2text BLEU 97), cross-file taint без inter-proc (нужен CodeQL). Precision-предел ~15% на контекст-зависимых.

## 9. Future work

- **Exploit-oracle (Экзекьютер):** PoC-генерация + двойной оракул (runtime-эффект + sink-достижение) для precision вместо судьи (PoCGen ~5% FP $0.02/эксплойт; AXE вход CWE+file/line на ноуте). CodeQL taint-путь кормит PoC-reasoning.
- **Публикация бенчмарка** как CASTLE/SecCodePLT-для-AI-native — first-mover.

---
*Артефакты (git): `tools/semgrep-rules/*.yaml` (greenfield-правила), `tools/bench/*` (пайп+валидация), `data/bench/heldout_ALL.bench.jsonl` (корпус), `data/bench/models/Red_Team-*.json` (все baselines). Внешняя валидация стратегии: arXiv 2605.23243 «специализир. модель бьёт фронтир, методология не размер».*
