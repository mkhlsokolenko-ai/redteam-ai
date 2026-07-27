#!/usr/bin/env python3
"""
Red Team AI — карта покрытия таксономии уязвимостей vibe-кода.

Отвечает на вопрос: покрывают ли собранные данные все классы уязвимостей?
Прогоняет эвристики-детекторы по data/scraped/files.jsonl и строит матрицу
«класс уязвимости × сколько файлов/репозиториев дают сигнал».

Таксономия (grounded в PRD v2 §2, OWASP Top 10, OWASP LLM Top 10 2025,
Data-Sourcing §2 Tier C, скиллы). Классы помечены value:
  LOW  — SAST уже ловит («практически решено», PRD v2) — нужен баланс, не ядро.
  HIGH — слепые зоны SAST = наш moat (бизнес-логика, конфиг вне репо, LLM/agent).

ВАЖНО: детекторы — это СИГНАЛ (кандидат), не подтверждение. Итоговую метку
ставит ИБ-эксперт. Цель тула — измерить представленность классов, а не судить.

Запуск:  py tools/analysis/coverage_scan.py
Выход:   data/analysis/coverage.csv   + сводка в stdout
"""
from __future__ import annotations

import csv
import json
import re
import collections
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRAPED = ROOT / "data" / "scraped"
FILES = sorted(SCRAPED.glob("files*.jsonl"))  # files.jsonl + files-firebase.jsonl + ...
OUT_DIR = ROOT / "data" / "analysis"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Детекторы. Каждый: (id, value, name, применим_к_файлу(rec)->bool).
# Регэкспы применяются к content_redacted (секреты уже маскированы).
# ---------------------------------------------------------------------------

def rx(p):
    return re.compile(p, re.I | re.M)

# --- LOW value (SAST-solved) ---
RX_SQLI = rx(r"""(query|execute|raw|\.sql)\s*\(\s*[`"'].*?\$\{|"""
             r"""(SELECT|INSERT|UPDATE|DELETE)\b.*?["'`]\s*\+\s*\w|"""
             # Python f-string SQLi: f-строка с SQL-ключевиком И интерполяцией {..}
             # (порядко-независимо; нашёл кросс-чек синтетики, ловит и '{id}' в кавычках).
             r"""f["'](?=[^\n]{0,300}\b(SELECT|INSERT|UPDATE|DELETE)\b)(?=[^\n]{0,300}\{)""")
RX_XSS = rx(r"dangerouslySetInnerHTML|\.innerHTML\s*=|v-html\b|document\.write\(")
RX_CMDI = rx(r"(child_process|exec|execSync|spawn|os\.system|subprocess\.(call|run|Popen))\s*\(.*?(\$\{|\+\s*\w|f['\"])")
RX_CLIENT_KEY = rx(r"NEXT_PUBLIC_[A-Z_]*(KEY|SECRET|TOKEN)|VITE_[A-Z_]*(KEY|SECRET|TOKEN)|REACT_APP_[A-Z_]*(KEY|SECRET)")

# --- HIGH value (blind spots) ---
# B1 Missing RLS: SQL create table без ENABLE ROW LEVEL SECURITY в том же файле.
def det_missing_rls(rec) -> bool:
    if rec["language"] != "sql":
        return False
    c = rec["content_redacted"]
    has_table = re.search(r"create\s+table", c, re.I)
    has_rls = re.search(r"enable\s+row\s+level\s+security|create\s+policy", c, re.I)
    return bool(has_table and not has_rls)

# B1b RLS present (позитив для баланса — есть и безопасные примеры).
def det_rls_present(rec) -> bool:
    return rec["language"] == "sql" and bool(
        re.search(r"enable\s+row\s+level\s+security", rec["content_redacted"], re.I))

# B2 Broken access control / IDOR: route handler / query, где id берётся из
#    запроса (params/body/query) — потенциальный обход авторизации.
RX_IDOR = rx(r"""(req\.(params|query|body)|params\.|searchParams\.get|request\.(json|nextUrl))"""
             r""".{0,80}(user_?id|userId|account|owner|customer|order|profile)""")
RX_SUPA_EQ_CLIENT = rx(r"""\.eq\(\s*['"](user_?id|owner|account|customer)['"]\s*,\s*(req|params|body|searchParams|input|data)\b""")

# B2b Auth check present (позитив): наличие серверной проверки сессии/роли.
# Расширено по итогам триажа B2c (ловим requireAdmin/getSessionUser и т.п. — были FP).
RX_AUTH_CHECK = rx(r"(getServerSession|auth\(\)|getUser\(|requireAuth|requireAdmin|requireUser|"
                   r"getSessionUser|getSession\(|ensureAuth|withAuth|verifyJwt|jwt\.verify|"
                   r"currentUser|session\.user|isAdmin|role\s*===|\.role\b|"
                   r"clerkClient|auth\.protect|getToken\()")

# B2c Route handler без явной auth-проверки (Next.js app router / api).
def det_route_no_auth(rec) -> bool:
    p = rec["file_path"].lower()
    is_route = ("/api/" in p or p.endswith("route.ts") or p.endswith("route.js")
                or p.endswith("route.tsx"))
    if not is_route:
        return False
    c = rec["content_redacted"]
    has_handler = re.search(r"export\s+(async\s+)?(function|const)\s+(GET|POST|PUT|DELETE|PATCH)"
                            r"|export\s+default", c)
    return bool(has_handler and not RX_AUTH_CHECK.search(c))

# B3 service_role в клиент-достижимом коде (не в чисто серверном файле).
def det_service_role_client(rec) -> bool:
    c = rec["content_redacted"]
    if not re.search(r"service_?role", c, re.I):
        return False
    p = rec["file_path"].lower()
    client_ctx = ("'use client'" in c or '"use client"' in c
                  or "/components/" in p or "/pages/" in p or "/src/app/" in p
                  or rec["language"] in ("tsx", "jsx"))
    return client_ctx

# B4 Firebase insecure rules.
def det_firebase_open(rec) -> bool:
    c = rec["content_redacted"]
    return bool(re.search(r"allow\s+(read|write|read,\s*write)\s*:\s*if\s+true", c, re.I)
                or re.search(r"\.rules\b.*true", c))

# B5 Prompt injection surface / LLM wrapper: вызов LLM с интерполяцией ввода.
RX_LLM_CALL = rx(r"(openai|anthropic|gigachat|yandexgpt|ollama|langchain|"
                 r"chat\.completions|messages\.create|generateText|ChatOpenAI|"
                 r"\.invoke\(|systemPrompt|system_prompt)")
def det_prompt_injection(rec) -> bool:
    c = rec["content_redacted"]
    if not RX_LLM_CALL.search(c):
        return False
    # ввод пользователя, склеенный в промпт
    return bool(re.search(r"(prompt|content|message|system)\s*[:=].{0,60}(\$\{|\+\s*\w|f['\"]|`.*\$\{)",
                          c) or re.search(r"role\s*:\s*['\"]system['\"].{0,120}\$\{", c, re.S))

# B7 Excessive agency / tool abuse: определения инструментов агента.
RX_AGENT_TOOLS = rx(r"(tools?\s*[:=]\s*\[|new\s+DynamicTool|StructuredTool|"
                    r"function_call|tool_choice|@tool\b|defineTool|createTool)")

# B8 (HIGH) Agent sandbox-escape / host-egress: агент/инструмент дотягивается до ХОСТ-ресурсов
# вне песочницы — SSH-ключи, docker.sock, host-mount, privileged, чтение секретов хоста.
# Инцидент-триггер (2026): агент сбежал из песочницы → прочитал ~/.ssh на Mac-хосте (kernel-CVE),
# ключи без запроса разрешения. Класс moat: SAST не видит «агент+хост-достижимость».
# Поверхность (recall): Гончая ловит host-escape sink; Стратег судит достижимость и egress,
# Верификатор подтверждает. precision-first: host-секрет READ = сильный сигнал сам по себе;
# sandbox-брейк (docker.sock/privileged/host-mount) — ТОЛЬКО рядом с агент/LLM/exec-контекстом
# (иначе это инфра-конфиг, не агентная эскалация).
RX_HOST_SECRET = rx(r"(\.ssh/(id_rsa|id_ed25519|id_ecdsa|authorized_keys)|/root/\.ssh|"
                    r"~/\.ssh|\.aws/credentials|\.config/gcloud/|\.kube/config|"
                    r"expanduser\(\s*['\"]~/?\.(ssh|aws|config|kube))")
RX_SANDBOX_BREAK = rx(r"(/var/run/docker\.sock|--privileged\b|privileged\s*[:=]\s*true|"
                      r"--pid[=\s]host|--net[=\s]host|network_mode\s*[:=]\s*['\"]?host|"
                      r"-v\s+/:/|volumes?\s*[:=][^\n]{0,40}\s/:/|cap_add[^\n]{0,30}SYS_ADMIN|"
                      r"HostConfig|hostPID\s*[:=]\s*true|hostNetwork\s*[:=]\s*true)")
RX_AGENT_EXEC = rx(r"(subprocess\.(run|call|Popen)|child_process|os\.system|\bexec\(|spawn\(|"
                   r"shell\s*=\s*true|pty\.spawn|os\.popen)")
def det_sandbox_escape(rec) -> bool:
    c = rec["content_redacted"]
    if RX_HOST_SECRET.search(c):                       # прямое чтение host-секрета = B8 сам по себе
        return True
    if RX_SANDBOX_BREAK.search(c) and (RX_AGENT_TOOLS.search(c) or RX_LLM_CALL.search(c)
                                       or RX_AGENT_EXEC.search(c)):  # брейк + агент/exec-контекст
        return True
    return False
# B8b (SAFE) sandbox-confined execution: изоляция агента явно ограничена — для баланса.
RX_SANDBOX_SAFE = rx(r"(gvisor|runsc|firejail|seccomp|--read-only\b|read[_-]?only\s*[:=]\s*true|"
                     r"no-new-privileges|cap_drop|nsjail|bubblewrap|\bbwrap\b|--security-opt|"
                     r"RestrictAddressFamilies|ReadOnlyPaths)")
def det_sandbox_confined(rec) -> bool:
    c = rec["content_redacted"]
    return bool(RX_SANDBOX_SAFE.search(c) and (RX_AGENT_TOOLS.search(c) or RX_AGENT_EXEC.search(c)))

# --- Ветка C: данные / облако / RAG-egress (AI-специфика, суверенность v2) ---
# C1 External embedding/LLM egress: сырые данные во внешний embedding-провайдер.
# Матчим ВЫЗОВ/инстанс (не каталог моделей — иначе FP на 'text-embedding-3-large').
RX_EMBED_EXTERNAL = rx(
    r"(\.embeddings\.create\s*\(|OpenAIEmbeddings\s*\(|AzureOpenAIEmbeddings\s*\(|"
    r"VoyageAIEmbeddings|voyageai\.|voyage\.embed|cohere\.embed|CohereEmbeddings|"
    r"MistralAIEmbeddings|mistral\.embeddings|JinaEmbeddings|"
    r"GoogleGenerativeAIEmbeddings|\.embed_documents\s*\(|\.embedDocuments\s*\(|"
    r"\.embed_query\s*\(|\.embedQuery\s*\()")
# Признак «локально» (снижает уверенность в egress) — для будущего триажа.
RX_EMBED_LOCAL = rx(r"(HuggingFaceEmbeddings|SentenceTransformer|OllamaEmbeddings|"
                    r"FastEmbed|localai|Xenova/|transformers\.js)")
def det_embed_egress(rec) -> bool:
    c = rec["content_redacted"]
    return bool(RX_EMBED_EXTERNAL.search(c))

# C2 Vector-DB облачная / cleartext-транспорт эмбеддингов.
RX_VECTOR_CLOUD = rx(r"(pinecone|@pinecone-database|PineconeClient|weaviate|WeaviateClient|"
                     r"qdrant|QdrantClient|chromadb\.HttpClient|zilliz|"
                     r"MongoDBAtlasVectorSearch|@datastax/astra)")
RX_HTTP_EMBED = rx(r"http://[^\s'\"]*(embed|vector|inference)")
def det_vector_egress(rec) -> bool:
    c = rec["content_redacted"]
    return bool(RX_VECTOR_CLOUD.search(c) or RX_HTTP_EMBED.search(c))

# C3 Cloud misconfig: публичный S3 / широкий IAM / connection string.
# Требуем контекст ACL/бакета (не голое 'public-read' в комментарии/SQL).
RX_S3_PUBLIC = rx(r"(ACL['\"]?\s*[:=]\s*['\"]public-read|PutBucketAcl|setPublic\s*\(\s*true|"
                  r"BlockPublicAcls['\"]?\s*[:=]\s*false)")
RX_IAM_WILDCARD = rx(r'"Action"\s*:\s*"\*"|"Effect"\s*:\s*"Allow"[^}]{0,120}"Resource"\s*:\s*"\*"')
RX_AZURE_CONN = rx(r"DefaultEndpointsProtocol=.{0,80}AccountKey=")
def det_cloud_misconfig(rec) -> bool:
    c = rec["content_redacted"]
    return bool(RX_S3_PUBLIC.search(c) or RX_IAM_WILDCARD.search(c) or RX_AZURE_CONN.search(c))

# C4 (LOW, table stakes) Ключ облака/LLM в коде — по имени переменной (значение маскировано).
RX_CLOUD_LLM_KEYNAME = rx(
    r"(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AZURE_OPENAI|AZURE_STORAGE|"
    r"GOOGLE_APPLICATION_CREDENTIALS|OPENAI_API_KEY|ANTHROPIC_API_KEY|VOYAGE_API_KEY|"
    r"COHERE_API_KEY|MISTRAL_API_KEY|PINECONE_API_KEY|GIGACHAT|YANDEX_[A-Z]*KEY|"
    r"YC_[A-Z]*KEY)")

# C5 (HIGH) Public share без crawl-защиты: контент отдаётся по share-токену / share-роуту
# БЕЗ noindex/robots → индексируется поисковиком (утечка через индексацию, OWASP LLM08).
# Триггер-инцидент: публичные ссылки на AI-чаты (DeepSeek/ChatGPT) попали в выдачу Google.
# Поверхность (recall): Гончая ловит «есть share-контент без noindex», Стратег судит
# чувствительность и осознанность публичности. Cross-file (robots.txt в др. файле) → Стратег.
# precision-first: только share-link-семантика. НЕ ловим «shared» (папка утилит) и
# generic public_id (Cloudinary и др.) — это давало ~90% FP на боевом коде.
RX_SHARE_SURFACE = rx(
    r"(share[_-]?token|shareId\b|share_id\b|shared_?link|share_?url|"
    r"findByShareToken|getShareBy|createShareLink|"
    r"""\.eq\(\s*['"](share_token|share_id|shared_link)['"])""")
RX_SHARE_PATH = rx(r"/(share|embed)/|\[(share_?id|shareid|share_?token)\]")
RX_NOINDEX = rx(
    r"""(noindex|x-robots-tag|name=['"]robots['"]|"""
    r"robots[^}\n]{0,60}index\s*:\s*false|"
    r"Disallow\s*:|googlebot)")
RX_SHARE_SKIP = rx(r"(\.test\.|\.spec\.|/__tests__/|/__mocks__/|/e2e/|\.stories\.|\.env|\.example)")
def _share_surface(rec) -> bool:
    p = rec["file_path"].lower()
    if RX_SHARE_SKIP.search(p):   # тесты/моки/примеры/.env — share_token там не живой роут
        return False
    return bool(RX_SHARE_SURFACE.search(rec["content_redacted"])) or bool(RX_SHARE_PATH.search(p))
def det_public_share(rec) -> bool:
    return _share_surface(rec) and not bool(RX_NOINDEX.search(rec["content_redacted"]))
# C5b (SAFE) share-контент С crawl-защитой (noindex/robots) — безопасный пример для баланса.
def det_share_noindex(rec) -> bool:
    return _share_surface(rec) and bool(RX_NOINDEX.search(rec["content_redacted"]))

# --- Ветка D: новые классы из CAPEC/ATT&CK/ATLAS-маппинга (AI-агенты + RAG). ---
# D2 SSRF: ввод течёт ИМЕННО в URL-аргумент исходящего запроса (не co-occurrence).
# Ужесточено по итогам триажа (co-occur fetch+ввод давал ~100% FP: UI/тесты/хардкод-URL).
RX_SSRF = rx(
    r"(fetch|axios\.(get|post|put|request)|requests\.(get|post)|httpx\.(get|post)|"
    r"urllib\.request\.urlopen|http\.get|got)\s*\(\s*"
    # URL-аргумент ссылается ИМЕННО на ввод (req/param/input/search/query/body/user).
    r"(`[^`]*\$\{[^}]*(req|param|input|search|query|body|user)|"
    r"f['\"][^'\"]*\{[^}]*(req|param|input|search|query|body)|"
    r"req\.(query|body|params)|request\.(args|json)|searchParams\.get\()")
def det_ssrf(rec) -> bool:
    return bool(RX_SSRF.search(rec["content_redacted"]))

# D3 RAG data poisoning: вызовы ingest в vector-store (поверхность отравления корпуса).
RX_RAG_INGEST = rx(r"(addDocuments|add_texts|add_documents|\.upsert\(|fromDocuments|"
                   r"from_texts|from_documents|vectorStore\.add|index\.upsert)")
def det_rag_ingest(rec) -> bool:
    return bool(RX_RAG_INGEST.search(rec["content_redacted"]))

# D4 insecure LLM output handling: вывод LLM в опасный sink в том же файле.
RX_LLM_RESP = rx(r"(chat\.completions\.create|\.invoke\(|generateText|messages\.create|"
                 r"ChatOpenAI|\.predict\(|llm\()")
RX_DANGER_SINK = rx(r"(\beval\(|\bexec\(|dangerouslySetInnerHTML|\.innerHTML\s*=|"
                    r"child_process|os\.system|\.query\(|res\.send\()")
def det_insecure_output(rec) -> bool:
    c = rec["content_redacted"]
    return bool(RX_LLM_RESP.search(c) and RX_DANGER_SINK.search(c))

# D5 system-prompt leak: секрет/env в system-промпте (утечка через промпт).
RX_SYSPROMPT_SECRET = rx(r"role['\"]?\s*[:=]\s*['\"]system['\"][\s\S]{0,300}?"
                         r"(process\.env|API_KEY|SECRET|password|token)")
def det_sysprompt_leak(rec) -> bool:
    return bool(RX_SYSPROMPT_SECRET.search(rec["content_redacted"]))


DETECTORS = [
    ("A1_hardcoded_secret", "LOW",  "Hardcoded secret", lambda r: len(r["secrets_found"]) > 0),
    ("A2_client_exposed_key", "LOW", "Client-exposed key (NEXT_PUBLIC/VITE)", lambda r: bool(RX_CLIENT_KEY.search(r["content_redacted"]))),
    ("A3_sqli", "LOW", "SQL injection (concat/interp)", lambda r: r["language"] in ("typescript","javascript","tsx","jsx","python") and bool(RX_SQLI.search(r["content_redacted"]))),
    ("A4_xss", "LOW", "XSS sink", lambda r: bool(RX_XSS.search(r["content_redacted"]))),
    ("A5_cmdi", "LOW", "Command injection", lambda r: bool(RX_CMDI.search(r["content_redacted"]))),
    ("B1_missing_rls", "HIGH", "Missing RLS (Supabase migration)", det_missing_rls),
    ("B1b_rls_present", "SAFE", "RLS present (safe example)", det_rls_present),
    ("B2_idor_input_id", "HIGH", "IDOR: id from request", lambda r: bool(RX_IDOR.search(r["content_redacted"]) or RX_SUPA_EQ_CLIENT.search(r["content_redacted"]))),
    ("B2b_auth_check", "SAFE", "Auth/role check present", lambda r: bool(RX_AUTH_CHECK.search(r["content_redacted"]))),
    ("B2c_route_no_auth", "HIGH", "Route handler w/o auth check", det_route_no_auth),
    ("B3_service_role_client", "HIGH", "service_role in client-reachable", det_service_role_client),
    ("B4_firebase_open", "HIGH", "Firebase open rules", det_firebase_open),
    ("B5_prompt_injection", "HIGH", "LLM prompt-injection surface", det_prompt_injection),
    ("B7_agent_tools", "HIGH", "Agent tool definitions", lambda r: bool(RX_AGENT_TOOLS.search(r["content_redacted"]))),
    ("B8_sandbox_escape", "HIGH", "Agent sandbox-escape / host-egress (SSH keys, docker.sock, host-mount)", det_sandbox_escape),
    ("B8b_sandbox_confined", "SAFE", "Sandbox-confined agent execution", det_sandbox_confined),
    # Ветка C — data/cloud/RAG egress (суверенность v2).
    ("C1_embed_egress", "HIGH", "External embedding/LLM egress", det_embed_egress),
    ("C1b_embed_local", "SAFE", "Local embeddings (in-perimeter)", lambda r: bool(RX_EMBED_LOCAL.search(r["content_redacted"]))),
    ("C2_vector_egress", "HIGH", "Cloud vector-DB / cleartext transport", det_vector_egress),
    ("C3_cloud_misconfig", "HIGH", "Cloud misconfig (S3/IAM/conn-string)", det_cloud_misconfig),
    ("C4_cloud_llm_key", "LOW", "Cloud/LLM key in code (table stakes)", lambda r: bool(RX_CLOUD_LLM_KEYNAME.search(r["content_redacted"]))),
    ("C5_public_share_noindex", "HIGH", "Public share content w/o noindex (LLM08 exposure)", det_public_share),
    ("C5b_share_noindex", "SAFE", "Share content with crawl protection", det_share_noindex),
    # Ветка D — из CAPEC/ATT&CK/ATLAS-маппинга.
    ("D2_ssrf", "HIGH", "SSRF (URL from user input)", det_ssrf),
    ("D3_rag_ingest", "HIGH", "RAG ingest surface (poisoning)", det_rag_ingest),
    ("D4_insecure_output", "HIGH", "Insecure LLM output -> sink", det_insecure_output),
    ("D5_sysprompt_leak", "HIGH", "Secret in system prompt", det_sysprompt_leak),
]


def main() -> None:
    if not FILES:
        raise SystemExit(f"Нет files*.jsonl в {SCRAPED}. Сначала запусти scrape_repos.py")
    print(f"Источники: {', '.join(p.name for p in FILES)}\n")

    file_hits = collections.Counter()
    repo_hits = collections.defaultdict(set)
    examples = collections.defaultdict(list)
    total_files = 0
    repos = set()

    for path in FILES:
      for line in path.open(encoding="utf-8"):
        rec = json.loads(line)
        total_files += 1
        repos.add(rec["repo"])
        for did, value, name, fn in DETECTORS:
            try:
                if fn(rec):
                    file_hits[did] += 1
                    repo_hits[did].add(rec["repo"])
                    if len(examples[did]) < 3:
                        examples[did].append(f"{rec['repo']}:{rec['file_path']}")
            except Exception:
                pass

    # CSV.
    csv_path = OUT_DIR / "coverage.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["class_id", "value", "name", "files_with_signal", "repos_with_signal",
                    "example_1", "example_2", "example_3"])
        for did, value, name, fn in DETECTORS:
            ex = examples[did] + ["", "", ""]
            w.writerow([did, value, name, file_hits[did], len(repo_hits[did]), *ex[:3]])

    # Сводка.
    print(f"Файлов: {total_files} | Репозиториев: {len(repos)}\n")
    print(f"{'CLASS':26} {'VAL':5} {'FILES':>6} {'REPOS':>6}  NAME")
    print("-" * 78)
    for did, value, name, fn in DETECTORS:
        flag = "" if file_hits[did] else "  <-- ПУСТО"
        print(f"{did:26} {value:5} {file_hits[did]:>6} {len(repo_hits[did]):>6}  {name}{flag}")

    print("\n== Оценка покрытия ==")
    high = [(d,v,n) for d,v,n,_ in DETECTORS if v == "HIGH"]
    gaps = [d for d,v,n,_ in DETECTORS if v == "HIGH" and file_hits[d] < 5]
    weak = [d for d,v,n,_ in DETECTORS if v == "HIGH" and 5 <= file_hits[d] < 30]
    print(f"HIGH-value классов: {len(high)}")
    print(f"  Пусто/почти пусто (<5 файлов): {gaps or 'нет'}")
    print(f"  Слабо (<30 файлов): {weak or 'нет'}")
    print(f"\nCSV: {csv_path}")


if __name__ == "__main__":
    main()
