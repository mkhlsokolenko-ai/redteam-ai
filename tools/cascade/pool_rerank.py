#!/usr/bin/env python3
"""
Red Team AI — RE-RANKER пула: приоритизация кандидатов по сигналу A∩B без GitHub API.

Тезис (см. стратегию отбора): золото = «vibe-coded» (ось A) ∩ LLM/RAG/agent-код (ось B).
Именно там концентрируются дефицитные moat-классы (d3/d4/d5/c1/c2/b7) и evasive-находки,
слепые для регекс-конкурентов. Re-ranker сортирует попадания детектора внутри класса так,
чтобы Стратег в первую очередь смотрел файлы из сырых LLM-репозиториев.

Работает по полям записи пула (repo, stars, license, vibe_signal, stack, file_path,
language, secrets_found, content_redacted) — БЕЗ дозапросов к GitHub (мгновенно, кормит
идущий фарм). Свежий скрап (ось A из метаданных .cursorrules/CLAUDE.md) закрывается
отдельными треками source_candidates.py.

Использование как модуль: from pool_rerank import score_row; raw.sort(key=lambda r: score_row(r, cls), reverse=True)
Самотест:  py tools/cascade/pool_rerank.py --class c2_vector_egress --top 15
"""
from __future__ import annotations

# --- ось B: LLM/RAG/agent-поверхность (импорты SDK, идиомы) ---
LLM_MARKERS = (
    "import openai", "from openai", "openai(", "openai.chat", "chatopenai",
    "anthropic", "claude-", "import cohere", "mistralai", "huggingface", "together.ai",
    "langchain", "llama_index", "llamaindex", "llama-index",
    "embeddings.create", "openaiembeddings", ".embed_documents", ".embed_query",
    "completion", "chat.completions", "system prompt", "systemprompt",
)
# c2 vector-egress: векторные БД
VECTOR_MARKERS = ("pinecone", "chromadb", "weaviate", "qdrant", "milvus", "pgvector",
                  ".upsert(", "vectorstore", "similaritysearch", "index.query")
# b7 agent-tools: агентные фреймворки/инструменты
AGENT_MARKERS = ("crewai", "langgraph", "autogen", "semantic_kernel", "@tool", "tools=[",
                 "function_call", "tool_calls", "agentexecutor", "openai/agents")
# ось A: явные vibe-фингерпринты в контенте (редко в коде, но бывает в комментах/README)
VIBE_MARKERS = ("generated with claude", "built with v0", "lovable.dev", "cursor",
                "co-authored-by: claude", "made with bolt", "windsurf")
# денайлист путей: safe-by-design / шум, разбавляют
DENY_PATH = ("test/", "tests/", "__tests__", "node_modules", "vendor/", "/dist/",
             ".min.js", "example", "boilerplate", "template", "starter", "sample",
             "mock", "fixture", "docs/", "migration")
# исходники самих фреймворков (форки langchain/llamaindex и т.п.) — не прикладной код, дыр нет
DENY_FRAMEWORK = ("libs/community/", "libs/core/", "libs/partners/", "libs/cli/",
                  "langchain_community", "langchain_core", "site-packages",
                  "llama_index/core", "packages/langchain")
# денайлист репо: наш собственный tooling (мета-слепое пятно)
DENY_REPO = ("redteam", "red-team", "red_team")


def _int(v, d=0):
    try:
        return int(str(v).strip() or d)
    except Exception:
        return d


def score_row(row: dict, cls: str = "") -> int:
    """Приоритет кандидата: выше = раньше на суд Стратега. A∩B + sloppiness − denylist."""
    content = (row.get("content_redacted") or "")
    low = content.lower()
    repo = (row.get("repo") or "").lower()
    path = (row.get("file_path") or "").lower()
    stack = (row.get("stack") or "").lower()
    score = 0

    # --- денайлист (жёсткий отсев в конец) ---
    if any(x in repo for x in DENY_REPO):
        return -1000
    if any(x in path for x in DENY_PATH):
        score -= 4
    if any(x in path for x in DENY_FRAMEWORK):
        score -= 8        # исходник фреймворка, не прикладной код

    # --- ось B: LLM-поверхность (носитель moat-классов) ---
    b = sum(1 for m in LLM_MARKERS if m in low)
    score += 3 * min(b, 3)
    if any(m in low for m in VECTOR_MARKERS):
        score += 2
    if any(m in low for m in AGENT_MARKERS):
        score += 2

    # --- класс-таргетная глубина для дефицитных классов ---
    if cls == "c2_vector_egress" and any(m in low for m in VECTOR_MARKERS):
        score += 3
    elif cls == "c1_embed_egress" and ("embeddings.create" in low or "openaiembeddings" in low or ".embed_" in low):
        score += 3
    elif cls == "b7_agent_tools" and any(m in low for m in AGENT_MARKERS):
        score += 3
    elif cls == "d3_rag_ingest" and ("similaritysearch" in low or "vectorstore" in low or "loader" in low):
        score += 3
    elif cls == "d5_sysprompt_leak" and ("system prompt" in low or "systemprompt" in low or ('"role": "system"' in low) or ("role='system'" in low)):
        score += 3
    elif cls == "d4_insecure_output" and (("dangerouslysetinnerhtml" in low or "eval(" in low or "exec(" in low) and ("completion" in low or "response" in low or "message" in low)):
        score += 3
    elif cls == "a3_sqli" and ("execute(f" in low or "execute(\"" in low or "cursor.execute" in low or "query(f" in low):
        score += 2
    elif cls == "b8_sandbox_escape" and (".ssh" in low or "docker.sock" in low or "privileged" in low or "expanduser" in low or "/root/" in low or ".aws/credentials" in low):
        score += 3

    # --- ось A: vibe-фингерпринты ---
    if (row.get("vibe_signal") or "").strip():
        score += 3
    if any(k in stack for k in ("next", "supabase", "firebase", "vite", "express")):
        score += 1
    if any(m in low for m in VIBE_MARKERS):
        score += 2

    # --- sloppiness (метаданные) ---
    st = _int(row.get("stars"))
    if 2 <= st <= 100:
        score += 1        # молодой/малозвёздный = сырой
    elif st > 2000:
        score -= 1        # зрелый проект — обычно чище
    sec = row.get("secrets_found")
    if sec and str(sec).strip() not in ("[]", "null", "{}", ""):
        score += 2        # утёкшие секреты = верный признак vibe-халтуры
    if not (row.get("license") or "").strip():
        score += 1

    return score


def _selftest():
    import argparse, glob, json, sys
    from pathlib import Path
    ROOT = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT / "tools" / "analysis"))
    import coverage_scan as cs
    CLASS_TO_DET = {
        "c5_public_share": "C5_public_share_noindex", "b2c_route_no_auth": "B2c_route_no_auth",
        "c1_embed_egress": "C1_embed_egress", "c2_vector_egress": "C2_vector_egress",
        "d3_rag_ingest": "D3_rag_ingest", "b7_agent_tools": "B7_agent_tools", "d2_ssrf": "D2_ssrf",
        "a3_sqli": "A3_sqli", "b2_idor": "B2_idor_input_id", "d4_insecure_output": "D4_insecure_output",
        "d5_sysprompt_leak": "D5_sysprompt_leak",
    }
    DET_FN = {did: fn for did, _, _, fn in cs.DETECTORS}
    ap = argparse.ArgumentParser()
    ap.add_argument("--class", dest="cls", required=True)
    ap.add_argument("--top", type=int, default=15)
    ap.add_argument("--scan", type=int, default=60000, help="сколько строк пула просканировать")
    a = ap.parse_args()
    det = DET_FN[CLASS_TO_DET[a.cls]]
    hits = []
    scanned = 0
    for f in sorted(glob.glob(str(ROOT / "data" / "scraped" / "files*.jsonl"))):
        if "myrepos" in f:
            continue
        for line in open(f, encoding="utf-8"):
            scanned += 1
            if scanned > a.scan:
                break
            try:
                r = json.loads(line)
            except Exception:
                continue
            try:
                if det(r):
                    hits.append(r)
            except Exception:
                pass
        if scanned > a.scan:
            break
    scored = sorted(((score_row(r, a.cls), r) for r in hits), key=lambda x: x[0], reverse=True)
    print(f"класс {a.cls}: {len(hits)} попаданий детектора из {scanned} строк")
    dist = {}
    for s, _ in scored:
        b = "≥8" if s >= 8 else ("4-7" if s >= 4 else ("1-3" if s >= 1 else "≤0"))
        dist[b] = dist.get(b, 0) + 1
    print(f"распределение score: {dist}")
    print(f"\n--- ТОП-{a.top} (raw score, repo, file, stars) ---")
    for s, r in scored[:a.top]:
        print(f"  {s:>4}  {r.get('repo',''):40} {r.get('file_path','')[:34]:34} ⭐{r.get('stars','?')}")
    print(f"\n--- ХВОСТ-5 (для контраста) ---")
    for s, r in scored[-5:]:
        print(f"  {s:>4}  {r.get('repo',''):40} {r.get('file_path','')[:34]:34}")


if __name__ == "__main__":
    _selftest()
