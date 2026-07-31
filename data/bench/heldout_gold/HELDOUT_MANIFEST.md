# AI-SaaS AppSec Held-out — манифест

Единый публикуемый held-out: **226** примеров (**145** vuln / **81** safe), **17/17** классов.

Файл: `data/bench/heldout_gold/heldout_ALL.jsonl`

## Гейты честности

- **disjoint-guard**: sha(norm(code)) vs train+val каскада (13682 sha) — выброшено пересечений: **0**.
- **single-repo cap**: не более 5 позитивов из одного репо на класс — выброшено: **5** (в основном d2/flyto-core).
- ground truth **независим от каскада**: advisory/kics — внешние авторитеты; synthetic-gold — hand-authored PoC (не размечен нашими детекторами).

## Провенанс-тиры

| тир | что это | классы | примеров |
|-----|---------|--------|----------|
| `synthetic-gold` | hand-authored PoC (provenance не тянет) | 13 | 156 |
| `advisory-gold` | реальные GHSA fix-коммиты (post-cutoff) | 4 | 52 |
| `kics-provenance` | курируемый IaC-бенч Checkmarx/kics | 1 | 18 |

## Состав по классам

| класс | группа | vuln | safe | провенанс | репо |
|-------|--------|------|------|-----------|------|
| a3_sqli | classic | 8 | 5 | advisory-gold | 3 |
| a5_cmdi | classic | 7 | 5 | advisory-gold | 3 |
| b1_missing_rls | classic | 8 | 4 | synthetic-gold | 1 |
| b2_idor | classic | 10 | 2 | advisory-gold | 4 |
| b2c_route_no_auth | classic | 8 | 4 | synthetic-gold | 1 |
| b3_service_role_client | classic | 8 | 4 | synthetic-gold | 1 |
| c3_cloud_misconfig | classic | 13 | 5 | kics-provenance | 1 |
| c5_public_share | classic | 8 | 4 | synthetic-gold | 1 |
| d2_ssrf | classic | 12 | 15 | advisory-gold,synthetic-gold | 2 |
| b5_prompt_injection | ai_native | 7 | 5 | synthetic-gold | 1 |
| b7_agent_tools | ai_native | 8 | 4 | synthetic-gold | 1 |
| b8_sandbox_escape | ai_native | 8 | 4 | synthetic-gold | 1 |
| c1_embed_egress | ai_native | 8 | 4 | synthetic-gold | 1 |
| c2_vector_egress | ai_native | 8 | 4 | synthetic-gold | 1 |
| d3_rag_ingest | ai_native | 8 | 4 | synthetic-gold | 1 |
| d4_insecure_output | ai_native | 8 | 4 | synthetic-gold | 1 |
| d5_sysprompt_leak | ai_native | 8 | 4 | synthetic-gold | 1 |

**Итого: 145 vuln + 81 safe = 226**

## Язык

typescript=81, python=73, javascript=32, terraform=18, other=13, sql=9

## Оговорки (durable)

- **classic-advisory (a3/a5/b2/d2)**: часть файлов PHP/Ruby — валидно для ПАТТЕРНА уязвимости, но вне целевого JS/TS/py-домена детектора; помечать cross-language при разборе результатов.
- **d2_ssrf**: advisory-supply CWE-918 практически исчерпан на 1 репо (flyto-core) → класс добран synthetic-gold; репо-диверсити advisory-части низкая.
- **synthetic-gold классы (b1/b3/c5/b2c + все ai_native)**: PoC отражают паттерн, но это не «пойманные в дикой природе» находки — их роль честно показывать через exec-верификацию (Экзекьютер, #27), а не только статик-классификацию.
- **b1_missing_rls**: пул-регекс завышал (срабатывал на drizzle-миграции без RLS-контекста) → взят synthetic-gold, не detector-draft.
