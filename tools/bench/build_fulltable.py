#!/usr/bin/env python3
"""Полная пер-класс таблица (все 17 классов) наш пайплайн vs фронтир — из data/bench/models/*.json."""
import json, os, sys

os.chdir(os.environ.get("RT_ROOT", "/root/RedTeam"))
M = "data/bench/models"
# (tag-файл, ярлык) — порядок вывода
WANT = [
    ("Red_Team-e2erouted",   "НАШ routed"),   # Гончая∪Mistral∪Yi→Верификатор (routed)
    ("Red_Team-e2eallverif", "всё→вериф"),
    ("Red_Team-e2euni",   "до-вериф"),
    ("Red_Team-v312ds",   "Гончая solo"),
    ("Red_Team-casc-v312ds", "старый каскад"),
    ("sonnet46", "Sonnet-4.6"),
    ("gpt52", "GPT-5.2"),
    ("qwen3-235b", "Qwen3-235B"),
    ("deepseek32", "DeepSeek"),
    ("gemini25pro", "Gemini-2.5"),
    ("semgrep", "Semgrep"),
]
AI = ["b5_prompt_injection","b7_agent_tools","b8_sandbox_escape","c1_embed_egress",
      "c2_vector_egress","c3_cloud_misconfig","c5_public_share","d3_rag_ingest",
      "d4_insecure_output","d5_sysprompt_leak"]
CLASSIC = ["a3_sqli","a5_cmdi","b1_missing_rls","b2_idor","b2c_route_no_auth",
           "b3_service_role_client","d2_ssrf"]
ALLC = CLASSIC + AI


def g(d, *ks, default=0.0):
    for k in ks:
        if k in d:
            return d[k]
    return default


def load(tag):
    p = os.path.join(M, f"{tag}.json")
    if not os.path.exists(p):
        return None
    return json.load(open(p, encoding="utf-8"))


def load_metric(d):
    pc = d.get("per_class", {})
    tp = sum(v.get("tp", 0) for v in pc.values())
    fp = sum(v.get("fp", 0) for v in pc.values())
    fn = sum(v.get("fn", 0) for v in pc.values())
    load = (tp + fp) / max(1, tp + fp + fn + (0))  # доля предсказанных поз среди всех gt+fp
    # LOAD как в phase3: доля (файл,класс)-пар помеченных положительно = (tp+fp)/(n*17); n≈226
    load2 = (tp + fp) / (226 * 17)
    mrec = sum(v.get("R", 0) for v in pc.values()) / max(1, len(pc))
    return {
        "mF1": g(d, "macro_F1_all", "macro_all"),
        "ai": g(d, "macro_F1_ai_native", "ai", "ai_native"),
        "classic": g(d, "macro_F1_classic", "classic"),
        "mREC": mrec, "LOAD": load2, "tp": tp, "fp": fp,
    }


def main():
    loaded = [(lab, tag, load(tag)) for tag, lab in WANT]
    ok = [(lab, tag, d) for lab, tag, d in loaded if d]
    miss = [tag for lab, tag, d in loaded if not d]
    if miss:
        print("[нет json]:", ", ".join(miss), file=sys.stderr)

    print("\n=== СВОД (held-out n=226) ===")
    print("%-16s %6s %6s %6s %6s %6s" % ("модель", "mF1", "mREC", "ai", "classic", "LOAD"))
    for lab, tag, d in ok:
        m = load_metric(d)
        print("%-16s %6.3f %6.3f %6.3f %6.3f %6.3f" % (lab, m["mF1"], m["mREC"], m["ai"], m["classic"], m["LOAD"]))

    print("\n=== ПЕР-КЛАСС F1 (строки=классы, колонки=модели) ===")
    hdr = "%-24s" % "class" + "".join("%8s" % lab[:7] for lab, _, _ in ok)
    print(hdr)
    for c in ALLC:
        row = "%-24s" % c
        for lab, tag, d in ok:
            f1 = d.get("per_class", {}).get(c, {}).get("F1", 0)
            row += "%8.2f" % f1
        marker = "  <ai" if c in AI else ""
        print(row + marker)

    print("\n=== ПЕР-КЛАСС RECALL (только НАШ полный vs лучший фронтир Sonnet) ===")
    ours = load("Red_Team-e2erouted"); son = load("sonnet46")
    if ours and son:
        print("%-24s %10s %10s" % ("class", "НАШ R/P", "Sonnet R/P"))
        for c in ALLC:
            o = ours["per_class"].get(c, {}); s = son["per_class"].get(c, {})
            print("%-24s  %.2f/%.2f    %.2f/%.2f" % (c, o.get("R", 0), o.get("P", 0), s.get("R", 0), s.get("P", 0)))


if __name__ == "__main__":
    main()
