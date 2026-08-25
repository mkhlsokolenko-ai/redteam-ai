#!/usr/bin/env python3
"""Прогон ПОЛНОГО прод-каскада (serve_scan /scan, thorough) на реальных публичных репо.
Полный путь клиента: клон → детекторы+сканеры → контекст → судья-Экзекьютер (verdict+PoC).
Выход: сводка по репо (находки/класс, confirmed/uncertain, время). Только публичные репо."""
import json, sys, time, urllib.request

SCAN = "http://127.0.0.1:8910/scan"

# 15 публичных репо. Микс: намеренно-уязвимые (ground-truth) + реальные AI/SaaS (честный precision).
REPOS = [
    # --- намеренно-уязвимые (ground-truth, разные классы) ---
    "https://github.com/we45/Vulnerable-Flask-App",          # a3/a5/ssrf classic
    "https://github.com/anxolerd/dvpwa",                      # sqli/idor flask
    "https://github.com/payloadbox/command-injection-app",   # a5 cmdi
    "https://github.com/appsecco/dvna",                       # node vuln (a3/a5/xss)
    "https://github.com/OWASP/railsgoat",                     # rails classic
    "https://github.com/snoopysecurity/dvws-node",           # node ssrf/idor
    "https://github.com/digininja/DVWA",                      # php classic (broad)
    # --- реальные AI/vibe-coded (наш moat: b7/b8/c1/d3/d4/d5) ---
    "https://github.com/langchain-ai/langchain",             # b7/b8 agent tools (крупный)
    "https://github.com/run-llama/llama_index",              # d3/c2 rag
    "https://github.com/imartinez/privateGPT",              # c1/d3 rag-egress
    "https://github.com/PromtEngineer/localGPT",            # d3/d4 rag
    "https://github.com/Significant-Gravitas/AutoGPT",      # b7/b8 agent
    "https://github.com/reworkd/AgentGPT",                  # b7 agent
    "https://github.com/mckaywrigley/chatbot-ui",           # d4/d5 output/sysprompt
    "https://github.com/danny-avila/LibreChat",            # d4/b5 chat
]


def scan(repo, tier="thorough", timeout=1500):
    body = json.dumps({"repo_url": repo, "tier": tier}).encode()
    req = urllib.request.Request(SCAN, data=body, headers={"Content-Type": "application/json"})
    t0 = time.time()
    try:
        r = json.loads(urllib.request.urlopen(req, timeout=timeout).read())
        return r, round(time.time() - t0, 1)
    except Exception as e:
        return {"error": str(e)[:200]}, round(time.time() - t0, 1)


def main():
    repos = sys.argv[1:] or REPOS
    out = []
    for repo in repos:
        name = repo.rstrip("/").split("/")[-1]
        print(f">>> скан {name} ...", flush=True)
        res, dt = scan(repo)
        if "error" in res:
            print(f"  [{name}] ОШИБКА: {res['error']} ({dt}с)", flush=True)
            out.append({"repo": name, "error": res["error"], "sec": dt})
            continue
        finds = res.get("findings", [])
        import collections
        by_conf = collections.Counter(f.get("confidence", "?") for f in finds)
        by_cls = collections.Counter(f.get("cls", "?") for f in finds if f.get("confidence") == "confirmed")
        rec = {"repo": name, "sec": dt, "total": len(finds),
               "confirmed": by_conf.get("confirmed", 0), "uncertain": by_conf.get("uncertain", 0),
               "static": by_conf.get("static", 0), "confirmed_by_cls": dict(by_cls)}
        out.append(rec)
        print(f"  [{name}] {len(finds)} находок: {by_conf.get('confirmed',0)} confirmed / "
              f"{by_conf.get('uncertain',0)} uncertain ({dt}с) classes={dict(by_cls)}", flush=True)
    with open("data/bench/real_repo_results2.json", "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    # сводка
    tot_conf = sum(r.get("confirmed", 0) for r in out)
    ok = [r for r in out if "error" not in r]
    print(f"\n=== ИТОГ: {len(ok)}/{len(out)} репо просканировано, {tot_conf} confirmed-находок всего ===", flush=True)
    print("→ data/bench/real_repo_results2.json", flush=True)


if __name__ == "__main__":
    main()
