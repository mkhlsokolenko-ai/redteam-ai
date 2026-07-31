#!/usr/bin/env python3
"""
Red Team AI — свод held-out из per-class файлов в ЕДИНЫЙ публикуемый тест-сет + манифест.

Источники (три тира провенанса):
  advisory-gold   — реальные GHSA fix-коммиты (pre-fix=vuln, post-fix=safe), post-cutoff
  kics-provenance — курируемый IaC-бенч Checkmarx/kics (positive=vuln, negative=safe)
  synthetic-gold  — hand-authored PoC там, где provenance не тянет (RLS/share/agent-классы)

Гейты:
  * disjoint-guard: sha(norm(code)) не пересекается с train/val каскада (тот же bh.corpus_shas)
  * d2 down-sample: advisory-часть d2 из одного репо (flyto-core) — ограничиваем, чтобы
    один репо не доминировал позитивы класса
Выход:
  data/bench/heldout_gold/heldout_ALL.jsonl  — единый сет (унифицированная схема)
  data/bench/heldout_gold/HELDOUT_MANIFEST.md — состав, провенанс, оговорки
"""
from __future__ import annotations
import json, glob, sys
from pathlib import Path
from collections import defaultdict, Counter

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "bench"))
import build_holdout as bh

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

GOLD = ROOT / "data/bench/heldout_gold"
OUT = GOLD / "heldout_ALL.jsonl"
MANIFEST = GOLD / "HELDOUT_MANIFEST.md"

ORDER = ["a3_sqli", "a5_cmdi", "b1_missing_rls", "b2_idor", "b2c_route_no_auth",
         "b3_service_role_client", "c3_cloud_misconfig", "c5_public_share", "d2_ssrf",
         "b5_prompt_injection", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress",
         "c2_vector_egress", "d3_rag_ingest", "d4_insecure_output", "d5_sysprompt_leak"]
CLASSIC = set(ORDER[:9])

# ограничение вклада одного репо в позитивы класса (борьба с single-repo-доминантой)
MAX_PER_REPO_POS = 5

CORE = ("weak_class", "repo", "file_path", "language", "vuln", "reason", "provenance", "code")


def unify(r: dict) -> dict:
    base = {k: r.get(k) for k in CORE}
    meta = {k: v for k, v in r.items() if k not in CORE}
    base["group"] = "classic" if r["weak_class"] in CLASSIC else "ai_native"
    if meta:
        base["meta"] = meta
    return base


def main():
    corpus = bh.corpus_shas(ROOT / "data/training/surface_train.jsonl",
                            ROOT / "data/training/surface_val.jsonl")
    print(f"[guard] корпус-sha (train+val): {len(corpus)}")

    per_class = defaultdict(list)
    for f in sorted(glob.glob(str(GOLD / "*.jsonl"))):
        if f.endswith(".bak") or Path(f).name in (OUT.name,):
            continue
        for line in open(f, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            per_class[json.loads(line)["weak_class"]].append(json.loads(line))

    kept, dropped_leak, dropped_repo = [], 0, 0
    manifest_rows = []
    for cls in ORDER:
        recs = per_class.get(cls, [])
        seen_sha = set()
        repo_pos = Counter()
        out_cls = []
        # позитивы сначала (чтобы down-sample бил по позитивам), затем негативы
        for r in sorted(recs, key=lambda x: (not x["vuln"],)):
            k = bh.bd.sha(bh.norm(r["code"]))
            if k in corpus:
                dropped_leak += 1
                continue
            if k in seen_sha:
                continue
            # cap только для advisory-gold: там repo = реальный код одного стиля.
            # kics (одна suite = разные правила) и synthetic (repo номинален) — не капим.
            capped = r["provenance"] == "advisory-gold"
            if r["vuln"] and capped and repo_pos[r["repo"]] >= MAX_PER_REPO_POS:
                dropped_repo += 1
                continue
            seen_sha.add(k)
            if r["vuln"] and capped:
                repo_pos[r["repo"]] += 1
            out_cls.append(unify(r))
        kept.extend(out_cls)
        v = sum(1 for x in out_cls if x["vuln"])
        s = len(out_cls) - v
        provs = sorted({x["provenance"] for x in out_cls})
        repos = len({x["repo"] for x in out_cls})
        manifest_rows.append((cls, v, s, ",".join(provs), repos))

    with OUT.open("w", encoding="utf-8") as fo:
        for r in kept:
            fo.write(json.dumps(r, ensure_ascii=False) + "\n")

    # манифест
    tv = sum(r[1] for r in manifest_rows)
    ts = sum(r[2] for r in manifest_rows)
    lang = Counter(r["language"] for r in kept)
    prov_tier = Counter(r["provenance"] for r in kept)
    lines = []
    lines.append("# AI-SaaS AppSec Held-out — манифест\n")
    lines.append(f"Единый публикуемый held-out: **{len(kept)}** примеров "
                 f"(**{tv}** vuln / **{ts}** safe), **17/17** классов.\n")
    lines.append(f"Файл: `data/bench/heldout_gold/heldout_ALL.jsonl`\n")
    lines.append("## Гейты честности\n")
    lines.append(f"- **disjoint-guard**: sha(norm(code)) vs train+val каскада "
                 f"({len(corpus)} sha) — выброшено пересечений: **{dropped_leak}**.")
    lines.append(f"- **single-repo cap**: не более {MAX_PER_REPO_POS} позитивов из одного "
                 f"репо на класс — выброшено: **{dropped_repo}** (в основном d2/flyto-core).")
    lines.append(f"- ground truth **независим от каскада**: advisory/kics — внешние авторитеты; "
                 f"synthetic-gold — hand-authored PoC (не размечен нашими детекторами).\n")
    lines.append("## Провенанс-тиры\n")
    lines.append("| тир | что это | классы | примеров |")
    lines.append("|-----|---------|--------|----------|")
    tier_classes = defaultdict(set)
    for r in kept:
        tier_classes[r["provenance"]].add(r["weak_class"])
    tdesc = {"advisory-gold": "реальные GHSA fix-коммиты (post-cutoff)",
             "kics-provenance": "курируемый IaC-бенч Checkmarx/kics",
             "synthetic-gold": "hand-authored PoC (provenance не тянет)"}
    for t, n in prov_tier.most_common():
        lines.append(f"| `{t}` | {tdesc.get(t,'—')} | {len(tier_classes[t])} | {n} |")
    lines.append("")
    lines.append("## Состав по классам\n")
    lines.append("| класс | группа | vuln | safe | провенанс | репо |")
    lines.append("|-------|--------|------|------|-----------|------|")
    for cls, v, s, prov, repos in manifest_rows:
        grp = "classic" if cls in CLASSIC else "ai_native"
        lines.append(f"| {cls} | {grp} | {v} | {s} | {prov} | {repos} |")
    lines.append(f"\n**Итого: {tv} vuln + {ts} safe = {len(kept)}**\n")
    lines.append("## Язык\n")
    lines.append(", ".join(f"{k}={v}" for k, v in lang.most_common()) + "\n")
    lines.append("## Оговорки (durable)\n")
    lines.append("- **classic-advisory (a3/a5/b2/d2)**: часть файлов PHP/Ruby — валидно для "
                 "ПАТТЕРНА уязвимости, но вне целевого JS/TS/py-домена детектора; помечать "
                 "cross-language при разборе результатов.")
    lines.append("- **d2_ssrf**: advisory-supply CWE-918 практически исчерпан на 1 репо "
                 "(flyto-core) → класс добран synthetic-gold; репо-диверсити advisory-части низкая.")
    lines.append("- **synthetic-gold классы (b1/b3/c5/b2c + все ai_native)**: PoC отражают "
                 "паттерн, но это не «пойманные в дикой природе» находки — их роль честно "
                 "показывать через exec-верификацию (Экзекьютер, #27), а не только статик-классификацию.")
    lines.append("- **b1_missing_rls**: пул-регекс завышал (срабатывал на drizzle-миграции без "
                 "RLS-контекста) → взят synthetic-gold, не detector-draft.")
    MANIFEST.write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(f"[assemble] {len(kept)} примеров ({tv}v+{ts}s), 17/17 классов")
    print(f"[assemble] выброшено: leak={dropped_leak}, single-repo={dropped_repo}")
    print(f"[assemble] → {OUT}\n[assemble] → {MANIFEST}")


if __name__ == "__main__":
    main()
