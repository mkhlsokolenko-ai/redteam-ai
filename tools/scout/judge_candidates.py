#!/usr/bin/env python3
"""Судейство wild-кандидатов через каскад + ВСЕ FP-правила → real-примеры для трейна.
Кандидат {code,cls,repo} → детектор(:8902 подтверждает класс) → судья(:8904 триаж+rich exploitable)
→ FP-правила (is_noise, само-опровержение _NO_TAINT, sink↔payload, const-host) → REAL если всё прошло.
Yield низкий (норма для тонких классов). Выход: wild_clean_real.jsonl {code,cls,repo}."""
import json, sys, os, re, glob, urllib.request, collections

HOUND = "http://127.0.0.1:8902"
EXEC = "http://127.0.0.1:8904"
THRESH = 0.2

# — FP-правила (портированы из serve_scan) —
_NO_TAINT = ("нет внешнего ввода", "нет источник", "источник не найден", "не достигает", "недостижим",
             "не контролируется атакующим", "не принимает внешнего", "работает с локальными данными",
             "no external input", "no source", "no taint", "not reachable", "no attacker-controlled",
             "does not take external", "works with local")
_PAY_SQL = re.compile(r"(drop\s+table|union\s+select|'\s*or\s+'1'\s*=\s*'1|;\s*(drop|delete|insert)\b)", re.I)
_PAY_SHELL = re.compile(r"(;\s*(rm|cat|curl|wget|nc|bash|sh)\b|\|\s*(sh|bash)\b|`[^`]+`|\$\([^)]+\))")
_PAY_XSS = re.compile(r"(<script|onerror\s*=|<img\s+src|javascript:)", re.I)
_SINK_OK = {"a3_sqli": {"sql"}, "a5_cmdi": {"shell"}, "d2_ssrf": {"url"}, "d4_insecure_output": {"xss", "shell"},
            "b8_sandbox_escape": {"shell", "py"}, "b7_agent_tools": {"shell", "py"},
            "b5_prompt_injection": {"nl"}, "b5b_cot_forgery": {"nl"}, "d5_sysprompt_leak": {"nl"},
            "d3_rag_ingest": {"nl"}, "c1_embed_egress": {"nl"}, "c2_vector_egress": {"nl"}}
_CONST_HOST = re.compile(r"(github\.com|api\.openai\.com|api\.groq\.com|googleapis\.com|api\.anthropic\.com|huggingface\.co)", re.I)


def post(url, path, payload, timeout=120):
    req = urllib.request.Request(url + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    return json.loads(urllib.request.urlopen(req, timeout=timeout).read())


def chunks(lst, n):
    for i in range(0, len(lst), n): yield lst[i:i+n]


def fp_rules_pass(cls, code, verdict):
    """True = находка прошла FP-правила (real). False = отсеяна как FP."""
    blob = (str(verdict.get("attack_chain") or "") + " " + str(verdict.get("why") or "") +
            " " + str(verdict.get("poc") or "")).lower()
    if any(m in blob for m in _NO_TAINT):
        return False                                           # само-опровержение судьи
    ok = _SINK_OK.get(cls)
    if ok:
        pays = set()
        if _PAY_SQL.search(blob): pays.add("sql")
        if _PAY_SHELL.search(blob): pays.add("shell")
        if _PAY_XSS.search(blob): pays.add("xss")
        if pays and not (pays & ok):
            return False                                       # sink↔payload mismatch
    if cls == "d2_ssrf" and _CONST_HOST.search(code + " " + blob) and "169.254" not in blob:
        return False                                           # SSRF к константному хосту
    return True


def main():
    files = sys.argv[1:] or glob.glob("data/bench/wild_farm_w*.jsonl")
    cands = []
    seen = set()
    for f in files:
        for l in open(f, encoding="utf-8"):
            l = l.strip()
            if not l: continue
            d = json.loads(l)
            k = d["code"][:200]
            if k in seen: continue
            seen.add(k)
            cands.append(d)
    print(f"[judge] {len(cands)} уникальных кандидатов", flush=True)

    # 1) детектор подтверждает класс кандидата
    det_ok = []
    for ci, ch in enumerate(chunks(cands, 32)):
        res = post(HOUND, "/surface_batch", {"items": [{"code": c["code"]} for c in ch]}).get("results", [])
        for c, r in zip(ch, res):
            if c["cls"] in set(r.get("classes", [])):
                det_ok.append(c)
        print(f"  детектор {min((ci+1)*32,len(cands))}/{len(cands)} → класс-подтверждено {len(det_ok)}", flush=True)

    # 2) триаж (permissive) + 3) rich (exploitable) + 4) FP-правила
    real = []
    for ch in chunks(det_ok, 48):
        items = [{"class": c["cls"], "code": c["code"]} for c in ch]
        tri = post(EXEC, "/executor_triage_batch", {"items": items}).get("results", [])
        surv = [(c, i) for i, (c, tv) in enumerate(zip(ch, tri))
                if tv.get("exploitable") or (tv.get("confidence") or 0) >= THRESH]
        if not surv: continue
        rich = post(EXEC, "/executor_batch", {"items": [{"class": c["cls"], "code": c["code"]} for c, _ in surv]}).get("results", [])
        for (c, _), rv in zip(surv, rich):
            if rv.get("exploitable") and fp_rules_pass(c["cls"], c["code"], rv):
                real.append({"code": c["code"], "cls": c["cls"], "repo": c.get("repo", "?")})
        print(f"  суд+правила: real={len(real)}", flush=True)

    # запись + сводка
    out = "data/bench/wild_clean_real.jsonl"
    existing = set()
    if os.path.exists(out):
        for l in open(out, encoding="utf-8"):
            try: existing.add(json.loads(l)["code"][:200])
            except Exception: pass
    added = 0
    with open(out, "a", encoding="utf-8") as f:
        for r in real:
            if r["code"][:200] in existing: continue
            f.write(json.dumps(r, ensure_ascii=False) + "\n"); added += 1
    bycls = collections.Counter(r["cls"] for r in real)
    print(f"\n=== ИТОГ: {len(real)} REAL из {len(cands)} канд (yield {100*len(real)//max(1,len(cands))}%), "
          f"+{added} новых в {out} ===", flush=True)
    for c, n in bycls.most_common():
        print(f"  {c:24} {n}", flush=True)


if __name__ == "__main__":
    main()
