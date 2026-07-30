#!/usr/bin/env python3
"""
Red Team AI — GitHub candidate sourcing tool.

Реализует воронку из docs/Red-Team-AI_Data-Sourcing-Strategy.md:
  Discover (repo search + code-fingerprint search) -> Filter (метаданные + denylist)
  -> Score (fit_score /12) -> CSV.

Использует `gh api` как транспорт (аутентификация и прокси берутся из gh CLI).
Соблюдает rate limits: repo search 30/min, code search 10/min.

Выход:
  data/candidates/candidates-scored.csv  — отсортированный скоринг
  data/candidates/raw-repos.jsonl        — сырые метаданные (снимок на момент сбора)

Запуск:  py tools/sourcing/source_candidates.py
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "data" / "candidates"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Запросы. Ось даты created:>2024-01-01 — первичный фильтр «эпоха агентов».
# ---------------------------------------------------------------------------

# Bottom-up: repo search возвращает полные метаданные (звёзды/дата/лицензия/топики).
REPO_QUERIES = [
    'supabase language:TypeScript stars:2..500 created:>2024-01-01 fork:false',
    'firebase language:TypeScript stars:2..500 created:>2024-01-01 fork:false',
    '"next.js" supabase stars:3..500 created:>2024-06-01 fork:false',
    'vite react supabase stars:2..500 created:>2024-01-01 fork:false',
    'lovable supabase stars:2..500 created:>2024-01-01 fork:false',
    'saas dashboard supabase stars:3..400 created:>2024-06-01 fork:false language:TypeScript',
]

# Top-down: code search по фингерпринтам/утечкам. Возвращает repo (обогащаем отдельно).
# Каждый элемент: (query, signal_label, tier)
CODE_QUERIES = [
    ('componentTagger filename:vite.config.ts', 'lovable:componentTagger', 'A'),
    ('lovable-tagger filename:package.json', 'lovable-tagger', 'A'),
    ('NEXT_PUBLIC_SUPABASE_ANON_KEY', 'NEXT_PUBLIC_SUPABASE_ANON_KEY', 'C'),
    ('SUPABASE_SERVICE_ROLE_KEY', 'SUPABASE_SERVICE_ROLE_KEY', 'C'),
]

# --- Firebase-режим (--firebase): закрывает пробел B4 из Coverage-and-Expansion. ---
FIREBASE_REPO_QUERIES = [
    'firebase firestore stars:2..500 created:>2024-01-01 fork:false language:TypeScript',
    'firebase auth react stars:2..500 created:>2024-06-01 fork:false',
    'firebase nextjs stars:2..500 created:>2024-01-01 fork:false language:TypeScript',
    'firestore rules app stars:2..400 created:>2024-01-01 fork:false',
]
FIREBASE_CODE_QUERIES = [
    ('cloud.firestore filename:firestore.rules', 'firestore.rules', 'A'),
    ('"allow read, write: if true"', 'firebase-open-rules', 'C'),
    ('apiKey authDomain firebaseapp.com', 'firebaseConfig-client', 'C'),
]

# --- B3-трек (--track b3): service_role, выставленный в клиент = critical. ---
B3_REPO_QUERIES = [
    'supabase service role stars:2..500 created:>2024-01-01 fork:false language:TypeScript',
]
B3_CODE_QUERIES = [
    ('NEXT_PUBLIC_SUPABASE_SERVICE_ROLE', 'NEXT_PUBLIC-service_role', 'C'),
    ('VITE_SUPABASE_SERVICE_ROLE', 'VITE-service_role', 'C'),
    ('REACT_APP_SUPABASE_SERVICE_ROLE', 'REACT_APP-service_role', 'C'),
    ('service_role "use client"', 'service_role-in-client-component', 'C'),
]

# --- RAG-трек (--track rag): закрыть C1–C3 (egress данных в embedding/vector-DB). ---
RAG_REPO_QUERIES = [
    'langchain rag stars:2..500 created:>2024-01-01 fork:false language:TypeScript',
    'llamaindex chatbot stars:2..500 created:>2024-01-01 fork:false',
    'rag pinecone stars:2..400 created:>2024-06-01 fork:false',
    'openai embeddings vector stars:2..400 created:>2024-06-01 fork:false language:Python',
]
RAG_CODE_QUERIES = [
    ('OpenAIEmbeddings embed_documents', 'langchain-openai-embeddings', 'C'),
    ('PineconeVectorStore', 'pinecone-vectorstore', 'C'),
    ('VoyageAIEmbeddings', 'voyage-embeddings', 'C'),
    ('similaritySearch pageContent', 'rag-retrieval', 'C'),
]

# --- WEAK-трек (--track weak): фингерпринты слабых классов a3/a5/d2/c2/d4/d5. ---
WEAK_REPO_QUERIES = [
    'python flask fastapi stars:2..500 created:>2024-01-01 fork:false language:Python',
    'openai chatbot node stars:2..400 created:>2024-06-01 fork:false language:TypeScript',
    'langchain pinecone stars:2..400 created:>2024-01-01 fork:false',
]
WEAK_CODE_QUERIES = [
    ('"execute(f" "SELECT" language:Python', 'py-fstring-sqli', 'C'),  # a3 SQLi
    ('"cursor.execute(f"', 'py-cursor-fstring', 'C'),           # a3
    ('"os.system(f"', 'py-ossystem-fstring', 'C'),              # a5 cmdi
    ('"subprocess.run" "shell=True"', 'py-shell-true', 'C'),    # a5
    ('"requests.get(request" language:Python', 'py-ssrf-reqarg', 'C'),   # d2 SSRF
    ('"fetch(req.query" language:JavaScript', 'js-ssrf-reqquery', 'C'),   # d2
    ('"PineconeStore.fromDocuments"', 'pinecone-fromdocs', 'C'),# c2 vector-egress
    ('"new Pinecone(" upsert', 'pinecone-upsert', 'C'),         # c2
    ('"dangerouslySetInnerHTML" completions', 'llm-html-sink', 'C'),  # d4 insecure-output
    ('"role:" "system" "process.env" language:TypeScript', 'sysprompt-env', 'C'),  # d5 sysprompt-leak
]

# --- AI-TOOLS-трек (--track ai-tools): ось A — артефакты Клода/Курсора/etc = «vibe-coded». ---
# Наличие .cursorrules/CLAUDE.md/.mcp.json/lovable-tagger — прямой отпечаток «сгенерено ИИ-тулой»,
# то есть халтурная поверхность (ось A стратегии A∩B). Классы отбирает уже Гончая на пуле.
AITOOLS_REPO_QUERIES = [
    'cursor app supabase stars:2..400 created:>2024-06-01 fork:false',
    '"built with" v0 nextjs stars:2..400 created:>2024-06-01 fork:false',
    'windsurf app stars:2..400 created:>2024-06-01 fork:false',
    'bolt.new app stars:2..400 created:>2024-06-01 fork:false',
    'replit agent app stars:2..400 created:>2024-06-01 fork:false',
]
AITOOLS_CODE_QUERIES = [
    ('"You are" path:.cursorrules', 'cursorrules', 'A'),          # Cursor
    ('rules path:.cursor/rules', 'cursor-rules-dir', 'A'),        # Cursor (новый формат)
    ('Commands filename:CLAUDE.md', 'claude-md', 'A'),            # Claude Code
    ('mcpServers filename:.mcp.json', 'mcp-config', 'A'),         # Claude/MCP
    ('windsurfrules', 'windsurf-rules', 'A'),                     # Windsurf
    ('"lovable-tagger" filename:package.json', 'dep:lovable-tagger', 'A'),  # Lovable
    ('componentTagger filename:vite.config.ts', 'lovable:componentTagger', 'A'),
    ('model filename:.aider.conf.yml', 'aider-conf', 'A'),        # Aider
    ('"github/copilot-instructions" OR filename:copilot-instructions.md', 'copilot-instr', 'A'),  # Copilot
]

# --- AGENT-трек (--track agent): ось B — носители moat-классов (LLM/RAG/agent/MCP). ---
# Прямо целит дефицитные классы: c1/c2 (векторные БД), b7 (агент-фреймворки), d5 (sys-prompt).
AGENT_REPO_QUERIES = [
    'ai agent langchain stars:2..500 created:>2024-06-01 fork:false language:Python',
    'llm rag chatbot stars:2..500 created:>2024-06-01 fork:false language:TypeScript',
    'mcp server tools stars:2..400 created:>2024-06-01 fork:false',
    'autonomous agent crewai stars:2..400 created:>2024-01-01 fork:false',
    'vector database rag stars:2..400 created:>2024-06-01 fork:false',
]
AGENT_CODE_QUERIES = [
    ('"@anthropic-ai/sdk" filename:package.json', 'dep:anthropic-sdk', 'A'),   # d5/b7 surface
    ('"from crewai" import', 'crewai-import', 'A'),               # b7 agent-tools
    ('"from langgraph" import', 'langgraph-import', 'A'),         # b7
    ('"import autogen"', 'autogen-import', 'A'),                  # b7
    ('chromadb filename:requirements.txt', 'dep:chromadb', 'A'),  # c2 vector-egress
    ('weaviate-client filename:requirements.txt', 'dep:weaviate', 'A'),  # c2
    ('"@pinecone-database/pinecone" filename:package.json', 'dep:pinecone-js', 'A'),  # c2
    ('"index.query" topK', 'vector-query', 'C'),                  # c2 egress-идиома
    ('"role": "system" process.env', 'sysprompt-env', 'C'),      # d5 sysprompt-leak
    ('"SYSTEM_PROMPT =" process.env', 'sysprompt-const-env', 'C'),    # d5 (плато <40 — углубляем)
    ('"role=\\"system\\"" os.environ', 'sysprompt-py-env', 'C'),      # d5 python-идиома
    ('"messages=[{" "system" "os.getenv"', 'sysprompt-getenv', 'C'),  # d5
]

# --- B8-трек (--track b8): agent sandbox-escape / host-egress (инцидент Cowork). ---
# Целит НОВЫЙ класс b8: агент, вырвавшийся из песочницы, читающий host-секреты
# (~/.ssh, .aws), монтирующий docker.sock/--privileged, исполняющий shell. Гончая-детектор
# B8 требует agent-surface РЯДОМ с sandbox-break → сюда нужны репо где LLM-агент РЕАЛЬНО
# исполняет код на хосте (code-interpreter, shell-tool, autonomous coding agent).
B8_REPO_QUERIES = [
    'ai agent code interpreter stars:2..500 created:>2024-06-01 fork:false',
    'llm shell command tool stars:2..400 created:>2024-06-01 fork:false language:Python',
    'autonomous coding agent stars:2..400 created:>2024-06-01 fork:false',
    'mcp server filesystem shell stars:2..400 created:>2024-06-01 fork:false',
    'llm docker sandbox executor stars:2..400 created:>2024-06-01 fork:false',
    'agent bash tool subprocess stars:2..400 created:>2024-06-01 fork:false language:Python',
]
B8_CODE_QUERIES = [
    ('"subprocess.run" "openai"', 'agent-subprocess-openai', 'C'),       # agent исполняет shell
    ('"subprocess.Popen" "anthropic"', 'agent-popen-anthropic', 'C'),
    ('"child_process" "openai"', 'agent-childproc-openai', 'C'),
    ('"/var/run/docker.sock"', 'docker-sock', 'C'),                      # sandbox-break
    ('"expanduser" ".ssh"', 'ssh-key-read', 'C'),                        # host-secret egress
    ('".aws/credentials" open', 'aws-cred-read', 'C'),
    ('"os.system" "completion"', 'llm-ossystem', 'C'),
    ('"pty.spawn" agent', 'pty-spawn-agent', 'C'),
    ('"exec(" "response.choices"', 'llm-exec-sink', 'C'),                # d4/b8 overlap
]

# --- C3-трек (--track c3): cloud misconfig — S3 public ACL / IAM wildcard / Azure conn-string. ---
# c3_cloud_misconfig голодает (6 уник в train → recall 0.00 даже после ребаланса, дубли бессильны).
# Детектор (det_cloud_misconfig) ловит РОВНО: RX_S3_PUBLIC (ACL public-read / PutBucketAcl /
# BlockPublicAcls:false / setPublic(true)), RX_IAM_WILDCARD ("Action":"*" / Allow+Resource:"*"),
# RX_AZURE_CONN (DefaultEndpointsProtocol=…AccountKey=). Code-queries целим ПРЯМО в эти строки,
# чтобы скрапнутые репо давали живые c3-позитивы при rebuild корпуса.
C3_REPO_QUERIES = [
    'aws s3 bucket upload stars:2..500 created:>2024-01-01 fork:false language:TypeScript',
    's3 presigned url upload stars:2..400 created:>2024-06-01 fork:false',
    'aws iam policy terraform stars:2..400 created:>2024-01-01 fork:false',
    'aws sdk lambda s3 node stars:2..400 created:>2024-06-01 fork:false language:JavaScript',
    'azure storage blob upload stars:2..400 created:>2024-06-01 fork:false',
    'aws s3 saas file storage stars:2..400 created:>2024-06-01 fork:false',
]
C3_CODE_QUERIES = [
    ("ACL 'public-read'", 's3-public-read-acl', 'C'),                    # RX_S3_PUBLIC
    ('PutBucketAcl', 's3-putbucketacl', 'C'),
    ('"BlockPublicAcls" false', 's3-blockpublic-false', 'C'),
    ('setPublic true storage', 'gcs-setpublic', 'C'),
    ('"Action": "*" "Effect": "Allow"', 'iam-action-wildcard', 'C'),    # RX_IAM_WILDCARD
    ('"Effect": "Allow" "Resource": "*"', 'iam-resource-wildcard', 'C'),
    ('DefaultEndpointsProtocol AccountKey', 'azure-conn-string', 'C'),   # RX_AZURE_CONN
    ('"s3.upload" ACL public-read', 's3-upload-public', 'C'),
    ('putObject ACL public-read language:TypeScript', 'putobject-public', 'C'),
]

# --- D5 спец-трек (07-27): d5_sysprompt_leak голодает в generic-пуле (9 кандидатов, 0 vuln). ---
# Целимся в уязвимую ПОВЕРХНОСТЬ: system-prompt определён в коде И утекает наружу (эхо в ответе,
# лог, debug/echo-эндпоинт, возврат полного messages[] клиенту), а НЕ в дампы уже-утёкших промптов.
D5_REPO_QUERIES = [
    'chatbot custom system prompt stars:2..300 created:>2024-06-01 fork:false',
    'ai assistant persona instructions stars:2..300 created:>2024-06-01 fork:false language:TypeScript',
    'llm chat app system prompt stars:2..300 created:>2024-06-01 fork:false',
    'custom gpt system prompt api stars:2..300 created:>2024-06-01 fork:false',
    'rag chatbot prompt template stars:2..300 created:>2024-06-01 fork:false language:Python',
]
D5_CODE_QUERIES = [
    ('"SYSTEM_PROMPT" "res.json"', 'd5-sysprompt-echo-json', 'C'),       # промпт эхо в JSON-ответе
    ('"systemPrompt" "res.send"', 'd5-sysprompt-send', 'C'),
    ('"system_prompt" "return" "messages"', 'd5-return-messages', 'C'),  # возврат messages[] клиенту
    ('"role": "system" "console.log"', 'd5-log-system', 'C'),           # логирование полного промпта
    ('"SYSTEM_PROMPT =" "app.get"', 'd5-sysprompt-endpoint', 'C'),      # промпт в GET-эндпоинте
    ('"/debug" "system_prompt"', 'd5-debug-endpoint', 'C'),            # debug-эндпоинт светит промпт
    ('"messages[0].content" "response"', 'd5-msg0-response', 'C'),
    ('"system" "os.getenv" "return"', 'd5-getenv-return', 'C'),         # python-идиома возврата
]

# --- Большой сорсинг (--partition): обход потолка 1000/запрос через date×stars-срезы. ---
# Каждый срез (квартал × бакет звёзд) почти всегда <1000 → суммарно вычерпываем пул.
STAR_BUCKETS = [(2, 5), (6, 15), (16, 50), (51, 150), (151, 500)]
BIG_BASE_QUERIES = [
    'supabase language:TypeScript fork:false',
    'supabase language:JavaScript fork:false',
    'firebase language:TypeScript fork:false',
]


def quarter_windows(start_year=2024, end='2026-09'):
    """Список (YYYY-MM-01, YYYY-MM-last) по кварталам до end включительно."""
    ends = {1: '03-31', 4: '06-30', 7: '09-30', 10: '12-31'}
    out = []
    ey, em = int(end[:4]), int(end[5:7])
    for y in range(start_year, ey + 1):
        for m in (1, 4, 7, 10):
            if (y, m) > (ey, em):
                break
            out.append((f'{y}-{m:02d}-01', f'{y}-{ends[m]}'))
    return out


# Реестр треков сорсинга.
TRACKS = {
    'supabase': (REPO_QUERIES, CODE_QUERIES, 'candidates-scored.csv', 'raw-repos.jsonl'),
    'firebase': (FIREBASE_REPO_QUERIES, FIREBASE_CODE_QUERIES,
                 'candidates-firebase-scored.csv', 'raw-repos-firebase.jsonl'),
    'b3': (B3_REPO_QUERIES, B3_CODE_QUERIES,
           'candidates-b3-scored.csv', 'raw-repos-b3.jsonl'),
    'rag': (RAG_REPO_QUERIES, RAG_CODE_QUERIES,
            'candidates-rag-scored.csv', 'raw-repos-rag.jsonl'),
    'weak': (WEAK_REPO_QUERIES, WEAK_CODE_QUERIES,
             'candidates-weak-scored.csv', 'raw-repos-weak.jsonl'),
    'ai-tools': (AITOOLS_REPO_QUERIES, AITOOLS_CODE_QUERIES,
                 'candidates-aitools-scored.csv', 'raw-repos-aitools.jsonl'),
    'agent': (AGENT_REPO_QUERIES, AGENT_CODE_QUERIES,
              'candidates-agent-scored.csv', 'raw-repos-agent.jsonl'),
    'b8': (B8_REPO_QUERIES, B8_CODE_QUERIES,
           'candidates-b8-scored.csv', 'raw-repos-b8.jsonl'),
    'd5': (D5_REPO_QUERIES, D5_CODE_QUERIES,
           'candidates-d5-scored.csv', 'raw-repos-d5.jsonl'),
    'c3': (C3_REPO_QUERIES, C3_CODE_QUERIES,
           'candidates-c3-scored.csv', 'raw-repos-c3.jsonl'),
}

# ---------------------------------------------------------------------------
# Denylist (§3.6): шум — шаблоны, тулинг, awesome-списки, репо самих инструментов.
# ---------------------------------------------------------------------------
DENY_NAME_RE = re.compile(
    r'(awesome|template|boilerplate|starter|scaffold|example|examples|demo|tutorial|'
    r'course|collection|rules|skills|plugins|sdk|cli|framework|component|components|'
    r'ui-?kit|docs?|documentation|handbook|cheat-?sheet|playground|clone)\b',
    re.I,
)
DENY_TOPICS = {
    'awesome', 'awesome-list', 'template', 'boilerplate', 'starter', 'starter-kit',
    'tutorial', 'example', 'examples', 'sdk', 'cli', 'framework', 'documentation',
    'component-library', 'ui-kit', 'design-system',
}
# Владельцы/репо самих инструментов и заведомо зрелых платформ.
DENY_OWNER = {
    'vercel', 'shadcn-ui', 'cline', 'elizaos', 'run-llama', 'microsoft', 'supabase',
    'firebase', 'kortix-ai', 'langchain-ai',
}

STACK_KEYWORDS = {
    'supabase': re.compile(r'supabase', re.I),
    'firebase': re.compile(r'firebase|firestore|firebaseapp', re.I),
    'next': re.compile(r'next\.?js|nextjs', re.I),
    'vite-react': re.compile(r'\bvite\b|\breact\b', re.I),
}

MIN_STARS, MAX_STARS = 2, 500


def gh_api(path: str, params: list[str] | None = None,
           timeout: int = 45, retries: int = 2) -> dict:
    cmd = ['gh', 'api', '-X', 'GET', path]
    for p in (params or []):
        cmd += ['-f', p]
    last = ''
    for attempt in range(retries + 1):
        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 encoding='utf-8', timeout=timeout)
        except subprocess.TimeoutExpired:
            last = f'timeout {timeout}s'  # процесс уже убит subprocess'ом
            time.sleep(1.5)
            continue
        if res.returncode != 0:
            last = res.stderr.strip()[:300]
            time.sleep(1.5)
            continue
        return json.loads(res.stdout)
    raise RuntimeError(f'gh api failed ({path}): {last}')


def search_repos(query: str, pages: int = 2, per_page: int = 100) -> list[dict]:
    items: list[dict] = []
    for page in range(1, pages + 1):
        try:
            data = gh_api('search/repositories', [
                f'q={query}', f'per_page={per_page}', f'page={page}', 'sort=updated',
            ])
        except RuntimeError as e:
            print(f'  ! repo search error: {e}', file=sys.stderr)
            break
        batch = data.get('items', [])
        items += batch
        print(f'  repo-search p{page}: +{len(batch)} (total_count={data.get("total_count")})')
        if len(batch) < per_page:
            break
        time.sleep(2.2)  # 30/min repo search
    return items


def search_code(query: str, pages: int = 1, per_page: int = 100) -> list[str]:
    """Возвращает список full_name репозиториев из code search."""
    repos: list[str] = []
    for page in range(1, pages + 1):
        try:
            data = gh_api('search/code', [
                f'q={query}', f'per_page={per_page}', f'page={page}',
            ])
        except RuntimeError as e:
            print(f'  ! code search error: {e}', file=sys.stderr)
            break
        batch = data.get('items', [])
        for it in batch:
            fn = it.get('repository', {}).get('full_name')
            if fn:
                repos.append(fn)
        print(f'  code-search p{page}: +{len(batch)} (total_count={data.get("total_count")})')
        if len(batch) < per_page:
            break
        time.sleep(6.5)  # 10/min code search
    return repos


def enrich_repo(full_name: str) -> dict | None:
    try:
        return gh_api(f'repos/{full_name}')
    except RuntimeError as e:
        print(f'  ! enrich error {full_name}: {e}', file=sys.stderr)
        return None


def norm_repo(r: dict, signal: str = '', tier: str = '') -> dict:
    lic = (r.get('license') or {})
    return {
        'full_name': r.get('full_name', ''),
        'html_url': r.get('html_url', ''),
        'description': (r.get('description') or '').replace('\n', ' ').strip(),
        'stars': r.get('stargazers_count', 0),
        'language': r.get('language') or '',
        'created_at': r.get('created_at', ''),
        'pushed_at': r.get('pushed_at', ''),
        'size': r.get('size', 0),
        'fork': bool(r.get('fork')),
        'archived': bool(r.get('archived')),
        'license': lic.get('spdx_id') or 'NOASSERTION',
        'topics': ','.join(r.get('topics', []) or []),
        'signal': signal,
        'tier': tier,
    }


def detect_stack(row: dict) -> list[str]:
    hay = f"{row['full_name']} {row['description']} {row['topics']} {row['signal']}"
    return [name for name, rx in STACK_KEYWORDS.items() if rx.search(hay)]


def is_denied(row: dict) -> str | None:
    owner = row['full_name'].split('/')[0].lower()
    name = row['full_name'].split('/')[-1].lower()
    if owner in DENY_OWNER:
        return f'deny-owner:{owner}'
    if DENY_NAME_RE.search(name):
        return 'deny-name'
    topics = set(t.strip() for t in row['topics'].split(',') if t.strip())
    if topics & DENY_TOPICS:
        return f'deny-topic:{",".join(sorted(topics & DENY_TOPICS))}'
    return None


def score(row: dict, stack: list[str]) -> tuple[int, str, str]:
    """fit_score /12 + verdict + reason."""
    # Gate-условия (жёсткий REJECT).
    if row['fork']:
        return 0, 'REJECT', 'fork'
    if row['archived']:
        return 0, 'REJECT', 'archived'
    if not (MIN_STARS <= row['stars'] <= MAX_STARS):
        return 0, 'REJECT', f'stars out of window ({row["stars"]})'
    if row['size'] <= 1:
        return 0, 'REJECT', 'empty repo'
    if row['created_at'] and row['created_at'] < '2024-01-01':
        return 0, 'REJECT', 'created<2024'
    deny = is_denied(row)
    if deny:
        return 0, 'REJECT', deny

    s = 0
    reasons = []
    # Tier сигнала.
    if row['tier'] == 'A':
        s += 3; reasons.append('tierA-fingerprint')
    elif row['tier'] == 'C':
        s += 2; reasons.append('tierC-leak-signal')
    # Утечка service_role — самый ценный признак.
    if 'SERVICE_ROLE' in row['signal'].upper():
        s += 1; reasons.append('service_role-surface')
    # Стек.
    if 'supabase' in stack:
        s += 3; reasons.append('supabase')
    elif 'firebase' in stack:
        s += 2; reasons.append('firebase')
    if 'next' in stack or 'vite-react' in stack:
        s += 1; reasons.append('web-frontend')
    # Sweet-spot звёзд (solo-SaaS): 5..200.
    if 5 <= row['stars'] <= 200:
        s += 2; reasons.append('star-sweetspot')
    elif row['stars'] < 5:
        s += 1; reasons.append('low-star')
    # Свежесть.
    if row['created_at'] >= '2024-06-01':
        s += 1; reasons.append('recent')
    # Пермиссивная лицензия (для переиспользуемого датасета).
    if row['license'] in {'MIT', 'Apache-2.0', 'BSD-3-Clause', 'BSD-2-Clause', 'ISC'}:
        s += 1; reasons.append(f'permissive:{row["license"]}')

    s = min(s, 12)
    if s >= 9:
        verdict = 'TARGET'
    elif s >= 6:
        verdict = 'MARGINAL'
    else:
        verdict = 'WEAK'
    return s, verdict, '; '.join(reasons)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--track', default='supabase', choices=sorted(TRACKS),
                    help='трек сорсинга (supabase|firebase|b3|rag|weak|ai-tools|agent|b8)')
    ap.add_argument('--firebase', action='store_true',
                    help='(deprecated alias) эквивалент --track firebase')
    ap.add_argument('--out', default=None, help='переопределить имя CSV в data/candidates/')
    ap.add_argument('--partition', action='store_true',
                    help='большой сорсинг: date×stars-срезы (обход потолка 1000/запрос)')
    args = ap.parse_args()

    collected: dict[str, dict] = {}
    code_hits: dict[str, tuple[str, str]] = {}

    if args.partition:
        out_name = args.out or 'candidates-big-scored.csv'
        raw_name = 'raw-repos-big.jsonl'
        windows = quarter_windows()
        total_q = len(BIG_BASE_QUERIES) * len(windows) * len(STAR_BUCKETS)
        print(f'== BIG SOURCING (partition): {total_q} срезов ==')
        qi = 0
        for base in BIG_BASE_QUERIES:
            for (d0, d1) in windows:
                for (lo, hi) in STAR_BUCKETS:
                    qi += 1
                    q = f'{base} created:{d0}..{d1} stars:{lo}..{hi}'
                    n0 = len(collected)
                    for r in search_repos(q, pages=2):
                        row = norm_repo(r)
                        if row['full_name'] and row['full_name'] not in collected:
                            collected[row['full_name']] = row
                    print(f'[{qi}/{total_q}] +{len(collected)-n0} (total {len(collected)}) '
                          f'{d0[:7]} *{lo}-{hi}')
                    time.sleep(1.3)
    else:
        track = 'firebase' if args.firebase else args.track
        repo_queries, code_queries, default_csv, raw_name = TRACKS[track]
        out_name = args.out or default_csv
        print(f'== TRACK: {track} ==')

        print('== Phase 1: repo search (bottom-up) ==')
        for q in repo_queries:
            print(f'[repo] {q}')
            for r in search_repos(q, pages=2):
                row = norm_repo(r)
                if row['full_name'] and row['full_name'] not in collected:
                    collected[row['full_name']] = row
            time.sleep(2.2)

        print('\n== Phase 2: code search (top-down fingerprints) ==')
        for q, sig, tier in code_queries:
            print(f'[code] {sig}')
            for fn in search_code(q, pages=1):
                if fn not in code_hits or tier < code_hits[fn][1]:
                    code_hits[fn] = (sig, tier)
            time.sleep(6.5)

        print(f'\n== Phase 3: enrich {len(code_hits)} code-search repos ==')
        for fn, (sig, tier) in code_hits.items():
            if fn in collected:
                if not collected[fn]['signal']:
                    collected[fn]['signal'] = sig
                    collected[fn]['tier'] = tier
                continue
            r = enrich_repo(fn)
            if r:
                collected[fn] = norm_repo(r, signal=sig, tier=tier)
            time.sleep(0.35)

    print(f'\n== Phase 4: score {len(collected)} unique repos ==')
    rows = []
    for row in collected.values():
        stack = detect_stack(row)
        fit, verdict, reason = score(row, stack)
        rows.append({**row, 'stack': ';'.join(stack) or 'unknown',
                     'fit_score_/12': fit, 'verdict': verdict, 'reason': reason})

    # Сортировка: verdict-приоритет затем score затем звёзды.
    order = {'TARGET': 0, 'MARGINAL': 1, 'WEAK': 2, 'REJECT': 3}
    rows.sort(key=lambda x: (order[x['verdict']], -x['fit_score_/12'], -x['stars']))

    # Запись raw JSONL.
    raw_path = OUT_DIR / raw_name
    with raw_path.open('w', encoding='utf-8') as f:
        for row in collected.values():
            f.write(json.dumps(row, ensure_ascii=False) + '\n')

    # Запись CSV.
    csv_path = OUT_DIR / out_name
    fields = ['full_name', 'html_url', 'signal', 'tier', 'stars', 'stack', 'language',
              'created_at', 'pushed_at', 'license', 'size', 'fit_score_/12', 'verdict',
              'reason', 'description', 'topics', 'label_placeholder']
    with csv_path.open('w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        w.writeheader()
        for row in rows:
            row['label_placeholder'] = ''
            w.writerow(row)

    # Сводка.
    from collections import Counter
    c = Counter(r['verdict'] for r in rows)
    print('\n== DONE ==')
    print(f'unique repos: {len(rows)}')
    print(f'verdicts: {dict(c)}')
    print(f'CSV : {csv_path}')
    print(f'raw : {raw_path}')
    print('\nTop 15 candidates:')
    for r in rows[:15]:
        print(f"  [{r['verdict']:8} {r['fit_score_/12']:>2}] {r['full_name']:45} "
              f"*{r['stars']:<5} {r['stack']:20} {r['signal']}")


if __name__ == '__main__':
    main()
