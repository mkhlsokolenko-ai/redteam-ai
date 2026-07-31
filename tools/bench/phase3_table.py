#!/usr/bin/env python3
"""
Red Team AI — свод Фазы 3: наш каскад vs фронтир zero-shot на ОДНОМ held-out.

Читает data/bench/models/*.json (score-вывод bench_models) для набора тегов и печатает:
  1) сводку по системам: exact / macro-F1(all/classic/ai) / macro-recall / load(FP на пример)
  2) ТАБЛИЦУ ПО 17 КЛАССАМ: recall (R) и precision (P) каждой системы; звёздочка у лидера recall.

Наш каскад — pred-file (precision-очищенный). Гончая-solo — recall-потолок ворот.
Фронтир-модели — zero-shot один проход (им дают весь код + все 17 определений → скорее проще).
"""
from __future__ import annotations
import json, sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
ROOT = Path(__file__).resolve().parents[2]
M = ROOT / "data/bench/models"

CLASSIC = ["a3_sqli","a5_cmdi","b1_missing_rls","b2_idor","b2c_route_no_auth",
           "b3_service_role_client","c3_cloud_misconfig","c5_public_share","d2_ssrf"]
AI = ["b5_prompt_injection","b7_agent_tools","b8_sandbox_escape","c1_embed_egress",
      "c2_vector_egress","d3_rag_ingest","d4_insecure_output","d5_sysprompt_leak"]
ALL = CLASSIC + AI

# порядок колонок: наши системы + фронтир
SYSTEMS = [
    ("Red_Team-v312ds",   "Гончая"),   # gate solo
    ("Red_Team-casc-v312ds","Каскад"), # наш продукт
    ("sonnet46",          "Sonnet4.6"),
    ("gpt52",             "GPT-5.2"),
    ("gemini25pro",       "Gemini2.5"),
    ("deepseek32",        "DeepSeek"),
    ("qwen3-235b",        "Qwen3-235B"),
    ("kimi26",            "Kimi2.6"),
    ("semgrep",           "Semgrep"),
]

def load(tag):
    p = M / f"{tag}.json"
    if not p.exists():
        return None
    return json.load(open(p, encoding="utf-8"))

def macro_recall(r, classes):
    per = r["per_class"]
    present = [c for c in classes if per.get(c,{}).get("tp",0)+per.get(c,{}).get("fn",0) > 0]
    if not present: return 0.0
    return round(sum(per[c]["R"] for c in present)/len(present), 3)

def main():
    runs = [(tag, name, load(tag)) for tag, name in SYSTEMS]
    have = [(t,n,r) for t,n,r in runs if r]
    missing = [t for t,n,r in runs if not r]
    if missing:
        print("[warn] нет json для:", ", ".join(missing))
    n = have[0][2]["n"]
    print(f"\n=== ФАЗА 3: наш каскад vs фронтир zero-shot (held-out n={n}) ===\n")

    # 1) сводка по системам
    hdr = f"{'система':<12} {'exact':>5} {'mF1all':>6} {'mF1cl':>6} {'mF1ai':>6}  {'mREC':>5} {'REC_cl':>6} {'REC_ai':>6}  {'LOAD':>5}"
    print(hdr); print("-"*len(hdr))
    for t,name,r in have:
        per=r["per_class"]; fp=sum(m["fp"] for m in per.values())
        print(f"{name:<12} {r['exact_match']:>5} {r['macro_F1_all']:>6} {r['macro_F1_classic']:>6} "
              f"{r['macro_F1_ai_native']:>6}  {macro_recall(r,ALL):>5} {macro_recall(r,CLASSIC):>6} "
              f"{macro_recall(r,AI):>6}  {round(fp/r['n'],3):>5}")

    # 2) таблица по классам — RECALL
    names=[n for _,n,_ in have]
    def tbl(metric, title):
        print(f"\n=== ПО КЛАССАМ: {title} (звёздочка = лидер среди всех систем) ===")
        head = f"{'class':<24}" + "".join(f"{nm:>11}" for nm in names)
        print(head); print("-"*len(head))
        for c in ALL:
            vals=[]
            for _,_,r in have:
                m=r["per_class"].get(c,{})
                pos = m.get("tp",0)+m.get("fn",0)
                vals.append(m.get(metric, 0.0) if pos>0 else None)
            best=max([v for v in vals if v is not None], default=None)
            grp = "C" if c in CLASSIC else "A"
            cells=""
            for v in vals:
                if v is None: cells+=f"{'—':>11}"
                else:
                    s=f"{v:.2f}"+("*" if best is not None and abs(v-best)<1e-9 and v>0 else "")
                    cells+=f"{s:>11}"
            print(f"[{grp}]{c:<21}{cells}")
    tbl("R","RECALL (доля пойманных)")
    tbl("P","PRECISION (доля верных срабатываний)")

if __name__ == "__main__":
    main()
