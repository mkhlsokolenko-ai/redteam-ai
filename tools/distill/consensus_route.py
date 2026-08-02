#!/usr/bin/env python3
"""
Red Team AI — СПЕЦИАЛИСТ-РОУТЕР консенсус-майнинга (per-class top-2 судьи).

Идея юзера (2026-08): судить каждый класс ДВУМЯ моделями, что реально в нём сильны
(top-2 по held-out F1), а не uniform DeepSeek+GPT. Порядок «дешёвый-первым → дорогой
подтверждает POS» = бюджет. Консенсус (оба POS) → в банк. Гибрид: классика/sysprompt,
где дешёвые слепы, судятся сразу дорогими специалистами (Sonnet/GPT).

Мотив: DeepSeek на классике = 0.00-0.29 (слеп) → DeepSeek-первым РЕЖЕТ дефицит-классы.
Роутинг направляет классику к Sonnet+GPT (кто умеет), AI-native — к дешёвым специалистам.

ROUTE[class] = (wide_model, confirm_model). wide = дешевле (широкий невод по всем),
confirm = дороже/точнее (только по wide-POS). Оба через RouterAI (sonnet_label subprocess,
resume по sha). Пересечение (оба vuln) дописывается в consensus_bank.jsonl (union-дедуп).

Запуск:
  bash: ROUTERAI_API_KEY=... py tools/distill/consensus_route.py \
        --candidates data/distill/broaden_target.jsonl --tag broaden --min-sim 0.5
"""
from __future__ import annotations
import argparse, json, os, subprocess, sys, collections
from pathlib import Path

# model-id RouterAI + порядок по цене ($/вызов): qwen2507 .0002 < deepseek .0008 <
# glm5 .0016 < gemini .0035 < gpt .0048 < sonnet .0080
QWEN="qwen/qwen3-235b-a22b-2507"; DS="deepseek/deepseek-chat"; GLM="z-ai/glm-5"
GEM="google/gemini-2.5-pro"; GPT="openai/gpt-5.2-chat"; SON="anthropic/claude-sonnet-4.6"

# class -> (wide=дешевле, confirm=дороже) из top-2 по held-out F1
ROUTE = {
    "a3_sqli":                (GPT, SON),   # классика: Sonnet 0.52 + GPT 0.31 (DeepSeek слеп)
    "a5_cmdi":                (GPT, SON),   # Sonnet 0.40 + GPT 0.31
    "b2_idor":                (GEM, SON),   # Gemini 0.48 + Sonnet 0.41
    "d5_sysprompt_leak":      (GPT, SON),   # GPT 0.88 + Sonnet 0.80
    "b1_missing_rls":         (QWEN, GLM),  # GLM 0.88 + Qwen 0.80
    "b2c_route_no_auth":      (QWEN, DS),   # DeepSeek 0.76 + Qwen 0.71
    "b3_service_role_client": (GPT, SON),   # GPT 0.88 + Sonnet 0.78
    "b5_prompt_injection":    (DS, GLM),    # DeepSeek 0.62 + GLM 0.60
    "b7_agent_tools":         (DS, GPT),    # GPT 0.78 + DeepSeek 0.71
    "b8_sandbox_escape":      (DS, GLM),    # GLM 0.75 + DeepSeek 0.67
    "c1_embed_egress":        (GPT, SON),   # Sonnet 0.80 + GPT 0.80
    "c2_vector_egress":       (GLM, GEM),   # Gemini 0.80 + GLM 0.80
    "c3_cloud_misconfig":     (QWEN, GEM),  # Gemini 0.79 + Qwen 0.76
    "c5_public_share":        (QWEN, SON),  # Qwen 0.63 + Sonnet 0.57
    "d2_ssrf":                (DS, GLM),    # DeepSeek 0.61 + GLM 0.58
    "d3_rag_ingest":          (QWEN, DS),   # DeepSeek 0.71 + Qwen 0.61
    "d4_insecure_output":     (GEM, GPT),   # Gemini 0.75 + GPT 0.57
}
BANK = "data/distill/consensus_bank.jsonl"


def run_judge(model, cand, out, workers):
    env = dict(os.environ, ROUTERAI_MODEL=model)
    r = subprocess.run([sys.executable, "tools/distill/sonnet_label.py",
                        "--candidates", cand, "--out", out, "--workers", str(workers)],
                       env=env)
    return r.returncode == 0


def load(f):
    d = {}
    if Path(f).exists():
        for l in open(f, encoding="utf-8"):
            l = l.strip()
            if l:
                r = json.loads(l); d[r["sha"]] = r
    return d


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--min-sim", type=float, default=0.0, help="фильтр gold_sim (0=все)")
    ap.add_argument("--workers", type=int, default=6)
    args = ap.parse_args()
    if not os.environ.get("ROUTERAI_API_KEY"):
        sys.exit("нет ROUTERAI_API_KEY")

    # группируем кандидатов по классу (+ порог sim)
    by_cls = collections.defaultdict(list)
    for l in open(args.candidates, encoding="utf-8"):
        l = l.strip()
        if not l:
            continue
        r = json.loads(l)
        if r.get("gold_sim", 1.0) < args.min_sim:
            continue
        if r.get("weak_class") in ROUTE and r.get("code"):
            by_cls[r["weak_class"]].append(r)
    print(f"[route] классов к судейству: {len(by_cls)}  всего кандидатов: "
          f"{sum(len(v) for v in by_cls.values())}", flush=True)

    tmp = Path(f"data/distill/_route_{args.tag}"); tmp.mkdir(exist_ok=True)
    consensus = []
    for cls, rows in sorted(by_cls.items(), key=lambda x: -len(x[1])):
        wide, conf = ROUTE[cls]
        cf = tmp / f"{cls}_cand.jsonl"
        cf.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
        wv = tmp / f"{cls}_wide.jsonl"; cv = tmp / f"{cls}_conf.jsonl"
        print(f"\n[route] {cls} ({len(rows)}): WIDE {wide}", flush=True)
        if not run_judge(wide, str(cf), str(wv), args.workers):
            print(f"  !! wide fail {cls}"); continue
        wpos = {s: r for s, r in load(str(wv)).items() if r.get("vuln")}
        if not wpos:
            print(f"  wide-POS: 0 → пропуск"); continue
        pf = tmp / f"{cls}_wpos.jsonl"
        pf.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in wpos.values()) + "\n", encoding="utf-8")
        print(f"  wide-POS {len(wpos)} → CONFIRM {conf}", flush=True)
        if not run_judge(conf, str(pf), str(cv), args.workers):
            print(f"  !! confirm fail {cls}"); continue
        cpos = {s for s, r in load(str(cv)).items() if r.get("vuln")}
        cons = [wpos[s] for s in cpos if s in wpos]
        for r in cons:
            r["judges"] = f"{wide.split('/')[-1]}+{conf.split('/')[-1]}"
            r["source_tag"] = args.tag
        consensus += cons
        print(f"  КОНСЕНСУС {cls}: {len(cons)} (wide {len(wpos)} → confirm {len(cons)})", flush=True)

    # union-дедуп в банк
    seen = set(load(BANK))
    new = [c for c in consensus if c["sha"] not in seen]
    with open(BANK, "a", encoding="utf-8") as w:
        for c in new:
            w.write(json.dumps(c, ensure_ascii=False) + "\n")
    by = collections.Counter(c["weak_class"] for c in new)
    print(f"\n[route:{args.tag}] КОНСЕНСУС всего: {len(consensus)}  НОВЫХ в банк: {len(new)}")
    for c, n in by.most_common():
        print(f"    {c:24s} {n}")
    print(f"[route:{args.tag}] БАНК ВСЕГО: {len(seen) + len(new)}")


if __name__ == "__main__":
    main()
