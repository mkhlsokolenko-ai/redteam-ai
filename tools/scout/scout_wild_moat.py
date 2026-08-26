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
    "c2_vector_egress": ['"tenant_id" "similarity_search(" -"filter" language:Python', '"user_id" "index.query(" -"filter" language:Python',
                         '"as_retriever()" -"search_kwargs" language:Python', '".similarity_search(query)" language:Python',
                         # round-4 свежие углы: другие vector-БД + отсутствие namespace/фильтра
                         '"pinecone" "query(" -"namespace" language:Python', '"collection.query(" "chromadb" -"where" language:Python',
                         '"qdrant" ".search(" -"filter" language:Python', '"weaviate" ".with_near" -"where" language:Python',
                         '"milvus" ".search(" -"expr" language:Python', '".max_marginal_relevance_search(" language:Python',
                         '"pgvector" "ORDER BY embedding" language:Python'],
    "d3_rag_ingest": ['"feedparser" "add_documents" language:Python', '"requests.get" "add_texts" language:Python',
                      '"UploadFile" "add_documents" language:Python', '"rss" "vectorstore.add" language:Python',
                      '"crawl" "add_texts" language:Python',
                      # round-4: другие источники недоверенного контента в индекс
                      '"WebBaseLoader" "add_documents" language:Python', '"scrape" "upsert(" language:Python',
                      '"beautifulsoup" "add_texts" language:Python', '"email" "ingest" "vectorstore" language:Python',
                      '"webhook" "index.upsert" language:Python', '"SitemapLoader" language:Python'],
    # Добор c1 (wild-голод 16→60): PII во внешний embed-API — больше провайдеров + PII-полей.
    "c1_embed_egress": ['"embeddings.create" "email" language:Python', '"embeddings.create" "user.email" language:Python',
                        '"OpenAIEmbeddings" "email" language:Python', '"embed_documents" "user." language:Python',
                        '"CohereEmbeddings" "email" language:Python', '"embed_query" "profile" language:Python',
                        '"create_embedding" "ssn" language:Python', '"text-embedding" "phone" language:JavaScript',
                        '"add_texts" "email" language:Python', '"voyageai" "embed" "user" language:Python',
                        # round-4: другие PII-поля + провайдеры
                        '"embeddings.create" "address" language:Python', '"OpenAIEmbeddings" "phone" language:Python',
                        '"embed" "credit_card" language:Python', '"HuggingFaceEmbeddings" "user" language:Python',
                        '"encode(" "email" "sentence_transformers" language:Python', '"embed_content" "email" language:Python'],
    # Добор b8 (wild-голод 34→80): sandbox-escape диверсен — REPL/vm2/exec-builtins + десериализация/eval-ввода.
    "b8_sandbox_escape": ['"PythonREPL()" language:Python', '"PythonREPLTool()" language:Python',
                          '"require(\'vm2\')" language:JavaScript', '"exec(" "__builtins__" language:Python',
                          '"pickle.loads(" "request" language:Python', '"yaml.load(" -"SafeLoader" language:Python',
                          '"eval(" "req.body" language:JavaScript', '"new Function(" "req." language:JavaScript',
                          '"marshal.loads(" language:Python', '"exec(" "compile(" "input" language:Python'],
    "b3_service_role_client": ['"VITE_" "SERVICE_ROLE" language:JavaScript', '"REACT_APP_" "SERVICE_ROLE"',
                               '"NEXT_PUBLIC" "SERVICE_ROLE_KEY" "createClient"', '"import.meta.env" "SERVICE_ROLE"',
                               # round-4: другие клиентские префиксы + firebase/admin-ключи на клиенте
                               '"NEXT_PUBLIC" "supabaseServiceKey"', '"PUBLIC_" "SERVICE_ROLE" language:JavaScript',
                               '"VITE_" "supabaseKey" "service" language:TypeScript', '"firebase-admin" "import.meta.env"',
                               '"createClient" "process.env.SUPABASE_SERVICE" language:JavaScript', '"admin.initializeApp" "REACT_APP"'],
    # Раунд2: единственный давший REAL — JS res.json systemPrompt (1). Добиваем JS-семейством эндпоинтов, отдающих промпт.
    "d5_sysprompt_leak": ['"res.json({" "systemPrompt" language:JavaScript', '"res.send(" "systemPrompt" language:JavaScript',
                          '"res.json" "system_prompt" language:JavaScript', '"return res.json" "prompt:" language:JavaScript',
                          '"app.get" "systemPrompt" "res." language:JavaScript', '"reply.send" "systemPrompt" language:JavaScript',
                          '"res.json({" "prompt:" "system" language:JavaScript'],
    "d4_insecure_output": ['"chat.completions.create" "innerHTML"', '"llm.invoke(" "exec(" language:Python',
                           '"completion.choices" "eval(" language:Python', '"dangerouslySetInnerHTML" "completion"'],
    "b5_prompt_injection": ['"role" "system" "f\\"" "{user" language:Python', '"SYSTEM_PROMPT +" "input" language:Python',
                            '"role" "system" "content" "{user_input}" language:Python', '"system" "content" "+ req.body" language:JavaScript'],
    # Раунд3: раскрутка победителей через ДРУГИЕ фреймворки/облака (Supabase/Azure/Cloudinary/boto3-acl) + якоря.
    "c5_public_share": ['".makePublic()" "upload" language:JavaScript', '"blob.make_public()" language:Python',
                        '"public: true" "createBucket" language:TypeScript', '"getPublicUrl" "storage.from(" language:TypeScript',
                        '"put_object_acl" "public-read" language:Python', '"public_access" "ContainerClient" language:Python',
                        '"cloudinary.uploader.upload" "type" language:JavaScript', '"set_public_access" "container" language:Python'],
    "b2_idor": ['"findById(req.params.id)" language:JavaScript', '".eq(\'id\'," "req.params" language:TypeScript',
                '"findByPk(req.params" language:JavaScript', '"objects.get(id=" "request" language:Python'],
    # ДРУГИЕ углы (A/B 22.08 = 0 REAL): целим ИНТЕРПОЛЯЦИЮ юзер-ввода прямо в роль/CoT-разделитель (f-string/+).
    "b5b_cot_forgery": ['"f\\"<|im_start|>user" language:Python', '"\'<|im_start|>\' +" language:Python',
                        '"prompt +=" "<|im_start|>" language:Python', '"<|im_start|>user\\n{" language:Python',
                        '"f\'<|im_start|>{" language:Python', '"[INST] {user" language:Python',
                        '"<<SYS>>\\n" "+ user" language:Python'],
    # Раунд3: раскрутка через ДРУГИЕ agent-фреймворки (LlamaIndex/AutoGen/CrewAI/smolagents/SemanticKernel) + якоря LangChain.
    "b7_agent_tools": ['"@tool" "os.popen" language:Python', '"PythonREPLTool" language:Python',
                       '"FunctionTool.from_defaults" "os" language:Python', '"register_function" "subprocess" language:Python',
                       '"CodeAgent" "smolagents" language:Python', '"crewai" "tools=" "os.system" language:Python',
                       '"kernel_function" "subprocess" language:Python', '"QueryEngineTool" "exec(" language:Python'],
    "b1_missing_rls": ['"CREATE TABLE" "REFERENCES" "user_id" language:PLpgSQL', '"createClient" ".from(" "SUPABASE" language:TypeScript',
                       '"CREATE TABLE" "public." "auth.users" language:SQL', '"supabase.from(" ".select(" language:JavaScript',
                       '"prisma.$queryRawUnsafe" language:TypeScript',
                       # round-4: миграции/схемы без RLS-policy + drizzle/knex
                       '"create table" "tenant_id" -"enable row level" language:SQL', '"pgTable" "userId" language:TypeScript',
                       '"knex.schema.createTable" language:JavaScript', '"ALTER TABLE" -"ENABLE ROW LEVEL SECURITY" language:SQL',
                       '"drizzle" "pgTable" "organization" language:TypeScript'],
    "b2c_route_no_auth": ['"@app.route" "methods=[\'POST\']" -"login_required" -"current_user" language:Python',
                          '"router.post(" -"auth" -"authenticate" -"middleware" language:JavaScript',
                          '"@router.post" -"Depends" language:Python', '"app.delete(" -"auth" -"requireAuth" language:JavaScript',
                          '"router.put(" -"authorize" -"isAuthenticated" language:JavaScript',
                          # round-4: FastAPI/Express/Next-handlers без гейта + admin/delete-эндпоинты
                          '"@app.delete(" -"Depends" -"current_user" language:Python', '"app.post(\'/admin" -"auth" language:JavaScript',
                          '"export async function POST" -"auth" -"session" language:TypeScript', '"@blueprint.route" -"login_required" language:Python',
                          '"fastify.post(" -"preHandler" language:JavaScript', '"@Post(" -"@UseGuards" language:TypeScript'],
}


def gh(url, token):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}",
                                               "Accept": "application/vnd.github+json", "User-Agent": "rt-scout"})
    last = None
    for attempt in range(3):   # ретрай на IncompleteRead/сетевые обрывы (резали yield)
        try:
            return json.loads(urllib.request.urlopen(req, timeout=30).read())
        except Exception as e:
            last = e
            time.sleep(2 + 2 * attempt)
    raise last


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
    ap.add_argument("--per-query", type=int, default=0, help="A/B-режим: N на КАЖДЫЙ запрос (тег query в выходе)")
    ap.add_argument("--out", default=OUT)
    a = ap.parse_args()
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        sys.exit("нет GH_TOKEN")
    seen_repos, seen_code, have = load_seen()
    print(f"seen-репо {len(seen_repos)}, уже собрано: {have}")
    out = open(a.out, "a", encoding="utf-8")
    ab = a.per_query > 0   # A/B-режим: сэмпл на КАЖДЫЙ запрос
    for cls in a.classes.split(","):
        got = 0 if ab else have.get(cls, 0)
        repo_cnt = {}
        for qi, q in enumerate(QUERIES.get(cls, [])):
            if not ab and got >= a.per:
                break
            qgot = 0
            for page in (1, 2, 3):
                cap = a.per_query if ab else a.per
                if (qgot if ab else got) >= cap:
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
                    if (qgot >= a.per_query) if ab else (got >= a.per):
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
                    out.write(json.dumps({"code": code[:2500], "cls": cls, "query": qi, "qtext": q[:70],
                                          "repo": repo, "path": it.get("path"), "url": it.get("html_url")}, ensure_ascii=False) + "\n")
                    out.flush()
                    seen_code.add(code[:200]); repo_cnt[repo] = repo_cnt.get(repo, 0) + 1; got += 1; qgot += 1
                    time.sleep(1.2)
                time.sleep(7)   # search rate-limit 10/мин
            if ab:
                print(f"  {cls} q{qi}: {qgot}  [{q[:50]}]")
        print(f"  {cls}: всего {got}")
    out.close()
    print(f"→ {a.out}")


if __name__ == "__main__":
    main()
