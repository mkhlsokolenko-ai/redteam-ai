# Red Team AI — маппинг таксономии на стандарты + новые классы атак

**Назначение.** Заземлить нашу таксономию (A/B/C из `Red-Team-AI_Coverage-and-Expansion.md`)
на индустриальные каталоги атак — **CAPEC, MITRE ATT&CK, MITRE ATLAS, OWASP Top-10 / OWASP
LLM Top-10 2025**. Две цели: (1) кредибилити и compliance-упаковка для enterprise/ИБ (v2
§compliance — отчёты со стандартными ID убедительнее «мы нашли баг»); (2) выявить пробелы
таксономии = новые классы (branch D).

**Дата:** 2026-07-22 · вход: CAPEC, ATT&CK, ATLAS, OWASP; репо `ValMor561/VectorScan`.

> ID даны по актуальным матрицам; ATLAS-идентификаторы эволюционируют между версиями —
> сверять при формировании боевого отчёта.

---

## 1. Маппинг существующих классов на стандарты

| Наш класс | CAPEC | MITRE ATT&CK | OWASP | ATLAS (AI) |
|---|---|---|---|---|
| A1 hardcoded secret | CAPEC-37 Retrieve Embedded Sensitive Data | T1552 Unsecured Credentials | A07/A02 | — |
| A2 client-exposed key | CAPEC-37 / CAPEC-116 Excavation | T1552 | A05 Misconfig | — |
| A3 SQLi | CAPEC-66 SQL Injection | T1190 Exploit Public-Facing App | A03 Injection | — |
| A4 XSS | CAPEC-63 Cross-Site Scripting | T1190 | A03 | — |
| A5 command injection | CAPEC-88 OS Command Injection | T1059 Command/Scripting | A03 | — |
| B1 missing RLS | CAPEC-1 Access Funcs w/o ACL | T1078 Valid Accounts | A01 Broken Access | — |
| B2 IDOR | CAPEC-180 Incorrect Access Control | T1190 / T1078 | A01 | — |
| B2c route без auth | CAPEC-1 / CAPEC-122 Privilege Abuse | T1190 | A01 | — |
| B3 service_role в клиенте | CAPEC-37 / CAPEC-122 | T1552 / T1078 | A01/A05 | — |
| B4 firebase open rules | CAPEC-1 | T1530 Data from Cloud Storage | A01/A05 | — |
| B5 prompt-injection | CAPEC-242 Code Injection (аналог) | — | **LLM01** | **AML.T0051** Prompt Injection |
| B7 agent tools | — | — | **LLM06** Excessive Agency | **AML.T0053** LLM Plugin Compromise |
| C1 embedding egress | CAPEC-117 Interception | T1567 Exfil Over Web Service | **LLM02/LLM08** | **AML.T0024** Exfil via Inference API |
| C2 vector-DB egress | CAPEC-117 / CAPEC-118 | T1567 / T1530 | **LLM08** Vector/Embedding Weakness | AML.T0024 |
| C3 cloud misconfig | CAPEC-180 | T1530 Data from Cloud Storage | A05 Misconfig | — |
| C4 cloud/LLM key | CAPEC-37 | T1552 | A07 | — |

**Ключевой вывод:** наша ветка C = **OWASP LLM08 «Vector and Embedding Weaknesses»** (2025) —
то есть egress-класс не выдуман нами, он в свежем OWASP LLM Top-10. Это сильный аргумент под
enterprise-нарратив суверенности.

---

## 2. Пробелы → новые классы (branch D)

Маппинг вскрыл классы, которых у нас нет, но которые релевантны стеку (AI-web + агенты):

| Класс | Стандарт | Что это на нашем стеке | Приоритет |
|---|---|---|---|
| **D1 SSTI** (template injection) | CAPEC-242 Code Injection; A03 | Пользовательский ввод в шаблон (Jinja2/EJS/Handlebars) → RCE | 🟠 |
| **D2 SSRF** | CAPEC-664 SSRF; A10 | Агент/бэкенд фетчит URL из ввода (частый в tool-use агентах) | 🔴 (AI-агенты) |
| **D3 RAG data poisoning** | CAPEC-548 Contaminate Resource; **LLM04**; **AML.T0020/T0070** | Неаутентифицированный/невалидируемый ingest документов в vector-store → отравленный контекст | 🔴 (наш RAG-пул) |
| **D4 insecure LLM output handling** | **LLM05** Improper Output Handling; ATLAS | Вывод LLM идёт в опасный sink (`eval`/SQL/HTML/HTTP) без санитизации | 🔴 |
| **D5 system-prompt extraction** | **LLM07** System Prompt Leakage; Arcanum INT-01 | System-промпт достижим/отражаем; секреты в system-промпте | 🟠 |
| **D6 open redirect** | CAPEC-194; A01 | `redirect(next)` без allowlist хоста (видели `isAllowedHost` как fix) | 🟡 |
| **D7 weak/none JWT** | CAPEC-593 Session Hijacking | `alg:none`, захардкоженный/пустой JWT-secret, генерация JWT без authz | 🟠 |

**Приоритет на детекторы (AI-специфика = moat v2):** D3 (RAG poisoning), D4 (insecure output),
D2 (SSRF в агентах), D5 (system-prompt leak). D1/D6/D7 — web-классы, добираются позже.

**Замер детекторов D на текущем пуле (134 репо / 31 551 файл):**

| Класс | Файлов | Репо | Статус |
|---|---:|---:|---|
| D3 RAG ingest (poisoning surface) | 635 | 59 | ✅ заякорено |
| D4 insecure LLM output → sink | 43 | 9 | ✅ есть |
| D5 secret в system-промпте | 45 | 17 | ✅ есть |
| D2 SSRF (URL из ввода) | 217 | — | ⚠️ reasoning-класс, см. ниже |

D-классы **сразу заякорены** на уже собранном пуле (без нового сорсинга) — RAG/agent-код их
содержит. Детекторы = сигнал; финальную метку ставит ИБ-эксперт.

**Триаж D2 (10 кандидатов) → вывод о reasoning-классах.** Первая версия D2 (co-occur
fetch+ввод) дала на выборке **~100% FP** (UI-компоненты с `searchParams`, тесты, хардкод-URL).
Ужесточение до «ввод в URL-аргументе»: 2572 → 1444 → **217**. Но и 217 — в основном `fetch`
к своему `/api/...` с query-параметром, а не SSRF (SSRF = юзер контролирует **хост
назначения**). **Вывод: SSRF/IDOR/broken-access — reasoning-классы, не signature-классы;
чистый regex их принципиально не берёт → нужен data-flow/LLM-слой.** Это подтверждает тезис
PRD v2 (SLM→LLM-архитектура, а не «ещё один сканер»). D2 оставляем как coarse pre-filter под
обязательный LLM-триаж. 10 вердиктов записаны как размеченные примеры (`data/labeled/`).

---

## 3. VectorScan (`ValMor561/VectorScan`) — оценка

**Что это:** generic сетевой/веб пентест-фреймворк на Python (2023, 0★). «Vector» = «векторы
атак», НЕ эмбеддинги. Содержит: порт/сервис-сканеры (FTP/RDP/SMB/SSH/SMTP/Telnet/VNC/Nmap),
web-скан (CMSScan/VulnScan/MetaScan), payload-словари `dict/{SQL,SSTI,XSS,CI}.json`.

**Ценность для нас (ограниченная, но точечная):**
- **SSTI как класс** (dict/SSTI.json) — навёл на D1, которого у нас не было.
- **Payload-словари** (SQL/SSTI/XSS/CI) — сырьё для **ноды exploit-generation / PoC** (не для
  static-детекта): готовые полезные нагрузки под проверку эксплуатируемости.
- Протокол-сканеры — для будущего **grey/black-box режима** по staging-URL (открытый вопрос PRD),
  не для white-box static-анализа репозиториев.

**Вердикт:** не AI-специфичен и не ядро, но `dict/*.json` заберём как payload-корпус для
exploit-node, а SSTI — в branch D.

---

## 4. Следующие шаги

1. Добавить детекторы D3/D4/D2/D5 в `coverage_scan.py` (RAG-ingest без authz; LLM-output→sink;
   URL-fetch из ввода в tools; system-prompt reachable) и замерить покрытие на RAG-пуле.
2. Проставить `capec`/`attack`/`atlas` поля в схему датасета (§6) — для стандартизированных
   отчётов (compliance-ценность).
3. Забрать `VectorScan/dict/*.json` как payload-корпус в отдельную папку под exploit-node.
