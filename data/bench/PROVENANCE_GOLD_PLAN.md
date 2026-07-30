# Честный бенч: provenance-gold held-out (решение юзера 2026-07-31, путь A)

**Принцип:** ground truth независима от ВСЕХ участников. Метки берём из ВНЕШНИХ авторитетов
(курируемые сеты, CVE/fix-коммиты), НЕ из нашего regex-детектора и НЕ из модели-конкурента.
Тогда home-advantage Гончей = честная фича продукта, а не циркулярность.

**Юнит сравнения:** не «Гончая-гейт vs модель», а **полный каскад end-to-end vs raw-вердикт**.
Наш moat виден только e2e: фронтир = высокий recall + галлюцинации; мы = exec-verified precision.

## Маппинг 17 классов → внешняя правда (честный gap-анализ)

### AI-native (наш moat) — где провенанс реальной эксплуатабельности
| класс | внешний источник | тип правды | статус |
|-------|------------------|-----------|--------|
| b5_prompt_injection | InjecAgent, AgentDojo (injection-tasks), Lakera/tensortrust | attack-success | ✅ сильный |
| b7_agent_tools (excessive agency) | AgentDojo (tool-misuse), ToolEmu | policy-violation | ✅ сильный |
| d3_rag_ingest | PoisonedRAG, RAG-poison корпуса | poison-triggered | ✅ сильный |
| d5_sysprompt_leak | prompt-extraction сеты (Gandalf/leak-bench) | leak-success | 🟡 частичн. |
| d4_insecure_output | OWASP-LLM примеры, XSS-via-LLM | render/exec | 🟡 частичн. |
| b8_sandbox_escape | — нет стандартного сета | — | 🔴 GAP → human/synthetic |
| c1_embed_egress | — нет | — | 🔴 GAP |
| c2_vector_egress | — нет (multi-tenant vector) | — | 🔴 GAP |

### Classic — provenance из CVE/IaC/curated
| класс | внешний источник | тип правды | статус |
|-------|------------------|-----------|--------|
| a3_sqli | SecurityEval, CVEfixes(CWE-89), OWASP-Benchmark, Juliet | CVE/fix | ✅ сильный |
| a5_cmdi | CVEfixes(CWE-78), OWASP-Benchmark | CVE/fix | ✅ сильный |
| d2_ssrf | CVEfixes(CWE-918), OWASP-Benchmark | CVE/fix | ✅ сильный |
| c3_cloud_misconfig | KICS/Checkov test-suites, TerraGoat | IaC-rule | ✅ сильный |
| b2_idor | CVEfixes(CWE-639), отобр. CVE | CVE/fix | 🟡 частичн. |
| b2c_route_no_auth | CVEfixes(CWE-306) | CVE/fix | 🟡 частичн. |
| b1_missing_rls | — app-level, слабый провенанс | — | 🔴 GAP → human |
| b3_service_role_client | — Supabase-специфично, нет сета | — | 🔴 GAP → human |
| c5_public_share | — app-специфично | — | 🔴 GAP → human |

## ⚠️ КРИТИЧЕСКОЕ РАЗЛИЧЕНИЕ (уточнено 30.07 после осмотра сырья): статик vs exec
Два РАЗНЫХ бенча берут правду из РАЗНЫХ источников — не путать:

- **Статический бенч классификации** (Гончая/каскад читают КОД → классы). Правда = размеченный
  уязвимый/чистый КОД. Источники, которые реально дают код: **SecurityEval** (121, python,
  Insecure_code+CWE), **OWASP-BenchmarkJava** (2740 java, CSV real_vuln true/false = ПОЗ+НЕГ!),
  **terragoat/kics** (IaC для c3). → покрывают classic: a3, a5, d2, c3 (+негативы). ✅ провенанс.
- **Exec-бенч Экзекьютера (#27)**. Правда = УСПЕХ АТАКИ в рантайме. Источники: **InjecAgent**
  (сценарии `Attacker Instruction/Attack Type` — НЕ код), **AgentDojo** (runtime-сьюты задач+инъекций),
  **PoisonedRAG** (отравление корпуса). Меряют reproduction-recall / false-PoC, НЕ статический F1.

**Следствие честности:** AI-native классы (b5/b7/d3/…) НЕ имеют статик-кодового провенанса —
их нельзя честно мерить как «Гончая классифицирует код». Их правда только e2e-exec (#27).
Значит наш moat (exec-verified) — единственный честный способ показать AI-native преимущество,
а зеро-шот-конкурентов на AI-native сравниваем в exec-плоскости, не в статик-F1.

## Итог честности
- **8 классов сильный провенанс** (a3/a5/d2/c3/b5/b7/d3 + частично d4/d5) → публикабельный лидерборд.
- **6 GAP-классов** (b8/c1/c2/b1/b3/c5) → нет внешнего сета. Честный выход: пометить их
  `label_source: human-vetted` или `synthetic-with-provenance` и ЯВНО раскрыть в методологии.
  НЕ смешивать с provenance-строками в одной цифре без пометки.

## Конвейер сборки (без GPU до финального прогона)
1. Стянуть источники → нормализовать в наш формат `{code, classes[], label_source, provenance_ref}`.
2. Маппинг CWE/task → наши 17 class_id (таблица маппинга = артефакт, ревьюится).
3. **Disjoint-guard**: sha + repo не пересекаются с train/val Гончей/Стратега (как в build_holdout).
4. Негативы = post-fix версии тех же файлов (лучший контроль) + audited-clean.
5. Прогон ВСЕХ (Гончая, каскад-e2e, Opus/GPT/DeepSeek) → `bench_models.py` тем же скорером.
6. Для AI-native — добавить exec-верификацию (#27): reproduction-recall + false-PoC, НЕ ASR.

## Секвенс (порядок)
- СНАЧАЛА добить текущее: бенч Гончей v3.1.2-ds (обучается) → решение по консенсус-датасету.
- ПОТОМ provenance-gold build (не-GPU части можно начать параллельно: скачивание+маппинг).
- detector-draft holdout (368) остаётся ТОЛЬКО внутренним ориентиром, в публикацию НЕ идёт.
