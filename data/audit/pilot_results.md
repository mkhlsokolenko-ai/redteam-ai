# Пилот-аудит корпуса Opus-судьёй (20.08, n=130, 10/класс)

Строгий precision-рубрик (REAL только если attacker-input → dangerous sink → exploit-path И класс верен).
Судья = Opus (13 субагентов, по классу). Источник = Postgres harvest_seeds (confirmed Экзекьютером).

| класс | REAL | borderline | NOISE | чисто% | провенанс реальных |
|------|:---:|:---:|:---:|:---:|---|
| c3_cloud_misconfig | 8 | 1 | 1 | 80% | KICS terraform positive.tf (ground-truth) |
| a3_sqli | 4 | 0 | 6 | 40% | vuln-challenge (Juice Shop) |
| b2_idor | 2 | 0 | 8 | 20% | req.params без owner-check |
| a5_cmdi | 2 | 1 | 7 | 20% | exec(req.body) |
| b7_agent_tools | 1 | 1 | 8 | 10% | execSync/eval на LLM-args |
| d2_ssrf | 1 | 0 | 9 | 10% | req.query.url→needle.get |
| c5_public_share | 1 | 0 | 9 | 10% | attachments bucket public,no RLS |
| b1_missing_rls | 0 | 4 | 6 | 0% | (borderline: schema без RLS, нет пути) |
| c1_embed_egress | 0 | 1 | 9 | 0% | — |
| c2_vector_egress | 0 | 2 | 8 | 0% | — |
| b5b_cot_forgery | 0 | 0 | 10 | 0% | — |
| d3_rag_ingest | 0 | 0 | 10 | 0% | — |
| d4_insecure_output | 0 | 0 | 10 | 0% | — |
| **ИТОГО** | **19** | **10** | **101** | **~15%** | |

## Выводы
1. **Чистота ∝ провенанс, не Экзекьютер.** c3(KICS)=80%, a3(challenge)=40%; широкий скрап+суд = 0-20%.
2. **Экзекьютер МИСКЛАССИФИЦИРУЕТ** (в шуме class_ok=false): докстринги MCP, list-form subprocess, параметризованные SQL, `<think>`-стриппер (защита), синк спонсоров помечены как уязвимости.
3. **Сырые счётчики завышены ~6.5×.** 80-100/класс → ~15 чистых/класс (кроме c3/a3).
4. **b5b/d3/d4/c1/c2 = 0%** — coarse-Semgrep-правила ловят плюминг. Сломаны → ужесточать или переводить на провенанс.
5. **Opus-гейт работает** — субагенты поймали Juice-Shop guard-без-return, выброшенный `.replace()`, отсекли параметризованные негативы и KICS-secure-фикстуры.

## Реальные сиды (id) для справки
c3: 463,465,481,484,488,491,494,497 (+500 borderline) · a3: 214,227,233,236 · b2_idor: 216,230 · a5_cmdi: 213,218 · b7: 204 · d2_ssrf: 223 · c5: 131
