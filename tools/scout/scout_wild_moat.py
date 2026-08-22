#!/usr/bin/env python3
"""Таргет-сорсинг wild/train кандидатов для moat-классов: GitHub code-search по сигнатурам →
дикий код (дизъюнкт с train-пулом) → кандидаты на Opus-clean. Пагинация + кап на репо (разнообразие).

GH code-search лимит: 10 req/мин → sleep 7с между search. Append+dedup → 3 захода до 100/класс.
Выход: data/bench/wild_moat_candidates.jsonl {code, cls, repo, path, url}.
Запуск: GH_TOKEN=ghp_... python tools/scout/scout_wild_moat.py --classes c2_vector_egress,... --per 100
"""
import os, sys, json, time, re, urllib.request, urllib.parse, argparse, base64

sys.stdout.reconfigure(encoding="utf-8") if hasattr(sys.stdout, "reconfigure") else None
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
OUT = os.path.join(ROOT, "data", "bench", "wild_moat_candidates.jsonl")
PER_REPO = 3   # макс файлов с одного репо (разнообразие)

QUERIES = {
    "c2_vector_egress": ['"pinecone" ".query(" "top_k" language:Python', '"similarity_search(" language:Python',
                         '"qdrant" ".search(" language:Python', '"near_text" "weaviate" language:Python',
                         '".query(vector" language:Python'],
    "d3_rag_ingest": ['"vectorstore.add_documents" language:Python', '".add_texts(" "split" language:Python',
                      '"upsert(" "vectors" "pinecone" language:Python', '"from_documents(" "VectorStore" language:Python',
                      '"index.upsert(" language:Python'],
    "c1_embed_egress": ['"embeddings.create(" language:Python', '".embed_query(" language:Python',
                        '".embed_documents(" language:Python', '"OpenAIEmbeddings(" language:Python',
                        '"voyageai" "embed" language:Python'],
    "b8_sandbox_escape": ['"PythonREPL()" language:Python', '"PythonAstREPLTool" language:Python',
                          '"require(\'vm2\')" language:JavaScript', '"--privileged" "docker" language:Python',
                          '"exec(" "__builtins__" language:Python'],
    "b3_service_role_client": ['"SERVICE_ROLE_KEY" "createClient" language:TypeScript',
                               '"service_role" "createClient" language:JavaScript',
                               '"SUPABASE_SERVICE_ROLE" "createClient"'],
    "d5_sysprompt_leak": ['"return" "system_prompt" language:Python', '"SYSTEM_PROMPT" "jsonify" language:Python',
                          '"messages[0]" "content" "return" language:Python'],
    "d4_insecure_output": ['"chat.completions.create" "innerHTML"', '"llm.invoke(" "exec(" language:Python',
                           '"completion.choices" "eval(" language:Python', '"dangerouslySetInnerHTML" "completion"'],
    "b5_prompt_injection": ['"system" "+ user_input" language:Python', '"f\\"You are" "{user_input}" language:Python',
                            '"system_prompt +" language:Python', '"role" "system" "+ request" language:Python'],
    "c5_public_share": ['"public: true" "createBucket"', '"makePublic()" language:JavaScript',
                        '"public-read" "putObject"', '"ACL" "public" "bucket" language:Python'],
    "b2_idor": ['"findById(req.params.id)" language:JavaScript', '".eq(\'id\'," "req.params" language:TypeScript',
                '"findByPk(req.params" language:JavaScript', '"objects.get(id=" "request" language:Python'],
    "b5b_cot_forgery": ['"<|im_start|>" "user_input" language:Python', '"<thinking>" "split(" language:Python',
                        '"[INST]" "user" "prompt" language:Python', '"<|system|>" language:Python'],
    "b7_agent_tools": ['"Tool(" "func=" "os.system" language:Python', '"@tool" "subprocess" language:Python',
                       '"tool_call" "exec(" language:Python'],
}


def gh(url, token):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}",
                                               "Accept": "application/vnd.github+json", "User-Agent": "rt-scout"})
    return json.loads(urllib.request.urlopen(req, timeout=30).read())


def norm(v):
    v = str(v).split("harvest_clones/")[-1].replace("__", "/")
    m = re.search(r"([\w.-]+/[\w.-]+)", v)
    return m.group(1).lower() if m else v.lower()


def load_seen():
    repos, codes = set(), set()
    for rel in ("data/candidates/holdout_targets.jsonl", "data/bench/holdout.draft.jsonl", "data/audit/corpus.jsonl"):
        p = os.path.join(ROOT, rel)
        if os.path.exists(p):
            for l in open(p, encoding="utf-8"):
                try:
                    d = json.loads(l)
                    for k in ("repo", "full_name", "path"):
                        if d.get(k) and "/" in str(d[k]):
                            repos.add(norm(d[k]))
                except Exception:
                    pass
    # уже собранные кандидаты → дедуп (для 3-заходов)
    rc = {}
    if os.path.exists(OUT):
        for l in open(OUT, encoding="utf-8"):
            try:
                d = json.loads(l)
                codes.add(d["code"][:200])
                rc[d["cls"]] = rc.get(d["cls"], 0) + 1
            except Exception:
                pass
    return repos, codes, rc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--classes", required=True)
    ap.add_argument("--per", type=int, default=100)
    a = ap.parse_args()
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("нет GH_TOKEN")
    seen_repos, seen_code, have = load_seen()
    print(f"seen-репо {len(seen_repos)}, уже собрано: {have}")
    out = open(OUT, "a", encoding="utf-8")
    for cls in a.classes.split(","):
        got = have.get(cls, 0)
        repo_cnt = {}
        for q in QUERIES.get(cls, []):
            if got >= a.per:
                break
            for page in (1, 2, 3):
                if got >= a.per:
                    break
                try:
                    url = "https://api.github.com/search/code?" + urllib.parse.urlencode(
                        {"q": q, "per_page": 100, "page": page})
                    res = gh(url, token)
                except Exception as e:
                    print(f"  [{cls}] q упал: {str(e)[:50]}"); time.sleep(8); break
                items = res.get("items", [])
                if not items:
                    break
                for it in items:
                    if got >= a.per:
                        break
                    repo = it["repository"]["full_name"].lower()
                    if repo in seen_repos or repo_cnt.get(repo, 0) >= PER_REPO:
                        continue
                    try:
                        blob = gh(it["url"], token)
                        code = base64.b64decode(blob.get("content", "")).decode("utf-8", "ignore")
                    except Exception:
                        continue
                    if len(code.strip()) < 40 or code[:200] in seen_code:
                        continue
                    out.write(json.dumps({"code": code[:2500], "cls": cls, "repo": repo,
                                          "path": it.get("path"), "url": it.get("html_url")}, ensure_ascii=False) + "\n")
                    out.flush()
                    seen_code.add(code[:200]); repo_cnt[repo] = repo_cnt.get(repo, 0) + 1; got += 1
                    time.sleep(1.2)
                time.sleep(7)   # search rate-limit 10/мин
        print(f"  {cls}: всего {got}")
    out.close()
    print(f"→ {OUT}")


if __name__ == "__main__":
    main()
