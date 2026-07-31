# Held-out тест-сет — манифест

- всего записей: **178** (позитивов 128 + негативов 50)
- уникальных репозиториев: **15**
- источник (pool): `C:\Users\Михаил Соколенко\Desktop\RedTeam\data\scraped\files*.jsonl`; ref-pool (guard): `C:\Users\Михаил Соколенко\Desktop\RedTeam\data\scraped\files*.jsonl`

## Guard (disjoint от обучения)
- отсканировано записей: 343193
- исключено по sha (точное совпадение с train/val): **19409**
- исключено по репозиторию (repo контрибутил в корпус): **0**  _(repo-guard ВЫКЛ)_
- дублей в held-out отброшено: 70; пустых: 28

## Позитивы по классам (цель 40/класс)

| класс | в held-out |
|---|---:|
| b2_idor | 0 |
| b3_service_role_client | 0 |
| b5_prompt_injection | 0 |
| c1_embed_egress | 0 |
| c2_vector_egress | 0 |
| c3_cloud_misconfig | 0 |
| c5_public_share | 0 |
| d2_ssrf | 0 |
| d4_insecure_output | 0 |
| d5_sysprompt_leak | 0 |
| a3_sqli | 0 |
| a5_cmdi | 0 |
| b8_sandbox_escape | 0 |
| d3_rag_ingest | 8 |
| b1_missing_rls | 40 |
| b7_agent_tools | 40 |
| b2c_route_no_auth | 41 |

## ⚠️ Статус меток

Метки — **черновые** (`label_source=detector-draft`, `needs_review=true`): это то, что
ловит coverage_scan (regex-поверхность). Для публикуемого gold нужна **НЕЗАВИСИМАЯ**
ревизия (человек), НЕ нашим Стратегом/Верификатором — иначе бенч циркулярен в нашу пользу.
Прогон bench_models.py на драфте = **смоук-тест пайплайна**, не финальные цифры.

**Недобор (пул беден):** a3_sqli, a5_cmdi, b2_idor, b3_service_role_client, b5_prompt_injection, b8_sandbox_escape, c1_embed_egress, c2_vector_egress, c3_cloud_misconfig, c5_public_share, d2_ssrf, d3_rag_ingest, d4_insecure_output, d5_sysprompt_leak — реальный supply-лимит, добираем скрапом/Мутантом или помечаем как rare в отчёте.
