#!/usr/bin/env python3
"""
Red Team AI — H1: surface-датасет для Гончей (реフрейм таргета).

Вместо «vulnerable/safe» (LLM-вердикт, необучаемый для reasoning-классов) — метим каждый
файл набором surface-КЛАССОВ, которые в нём присутствуют (по детекторам). Задача Гончей:
recall по поверхности («здесь есть кандидат класса X»), а vuln-judgment отдаём Стратегу.

Данных на порядок больше (весь пул files*.jsonl, а не 2900 триаженных) и задача обучаема
(паттерн-матчинг). Мульти-лейбл: файл может содержать несколько поверхностей.

Вход:  data/scraped/files*.jsonl (кроме myrepos)
Выход: data/training/surface_train.jsonl, surface_val.jsonl (SFT messages)

Запуск:  py tools/training/build_surface_dataset.py
"""
from __future__ import annotations

import collections, glob, hashlib, json, random, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
import coverage_scan as cs  # noqa: E402

SCRAPED = ROOT / "data" / "scraped"
OUT = ROOT / "data" / "training"
OUT.mkdir(parents=True, exist_ok=True)
random.seed(42)
MAX_CODE = 4000
VAL_FRAC = 0.15
CAP_PER_CLASS = 1500     # чтобы b2c не доминировал
CLEAN_SAMPLE = 3000      # файлов без поверхности (негативы → [])

# HIGH-value surface-детекторы (класс → предикат на rec с content_redacted).
def _sql(r): return bool(cs.RX_SQLI.search(r["content_redacted"]))
def _cmd(r): return bool(cs.RX_CMDI.search(r["content_redacted"]))
def _idor(r): return bool(cs.RX_IDOR.search(r["content_redacted"]) or cs.RX_SUPA_EQ_CLIENT.search(r["content_redacted"]))
def _agent(r): return bool(cs.RX_AGENT_TOOLS.search(r["content_redacted"]))

SURFACE = {
    "b1_missing_rls": cs.det_missing_rls,
    "b2_idor": _idor,
    "b2c_route_no_auth": cs.det_route_no_auth,
    "b3_service_role_client": cs.det_service_role_client,
    "b5_prompt_injection": cs.det_prompt_injection,
    "b7_agent_tools": _agent,
    "c1_embed_egress": cs.det_embed_egress,
    "c2_vector_egress": cs.det_vector_egress,
    "c3_cloud_misconfig": cs.det_cloud_misconfig,
    "c5_public_share": cs.det_public_share,
    "d2_ssrf": cs.det_ssrf,
    "d3_rag_ingest": cs.det_rag_ingest,
    "d4_insecure_output": cs.det_insecure_output,
    "d5_sysprompt_leak": cs.det_sysprompt_leak,
    "a3_sqli": _sql,
    "a5_cmdi": _cmd,
    "b8_sandbox_escape": cs.det_sandbox_escape,   # новый класс (07-27) — surface Гончей после скрапа
}
SYSTEM = ("Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, "
          "какие классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые "
          "— это решит другой агент). Ответ строго JSON: {\"classes\": [<список class_id или пусто>]}.")


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


def stable_files():
    for f in sorted(glob.glob(str(SCRAPED / "files*.jsonl"))):
        if "myrepos" in f:
            continue
        yield f


def to_sft(code, classes):
    out = {"classes": classes}
    return {"messages": [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": code[:MAX_CODE]},
        {"role": "assistant", "content": json.dumps(out, ensure_ascii=False)},
    ], "meta": {"classes": classes}}


def main():
    per_class = collections.Counter()   # сколько взяли на класс (cap)
    seen = set()
    pos, clean = [], []
    scanned = 0
    for f in stable_files():
        for line in open(f, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            scanned += 1
            code = (r.get("content_redacted") or "")[:MAX_CODE].strip()
            if not code:
                continue
            h = sha(code)
            if h in seen:
                continue
            matched = [c for c, det in SURFACE.items() if _safe(det, r)]
            if matched:
                # берём, если хотя бы один класс ещё не добрал cap
                if any(per_class[c] < CAP_PER_CLASS for c in matched):
                    seen.add(h)
                    for c in matched:
                        per_class[c] += 1
                    pos.append((code, matched))
            elif len(clean) < CLEAN_SAMPLE * 3:
                clean.append((code, []))
    random.shuffle(clean)
    clean = clean[:CLEAN_SAMPLE]
    for code, _ in clean:
        seen.add(sha(code))

    data = pos + clean
    random.shuffle(data)
    # стратифицированный split по «первому классу или none»
    by = collections.defaultdict(list)
    for code, cls in data:
        by[cls[0] if cls else "none"].append((code, cls))
    train, val = [], []
    for grp in by.values():
        grp.sort(key=lambda x: sha(x[0]))
        nv = max(1, int(len(grp) * VAL_FRAC)) if len(grp) >= 4 else 0
        val += grp[:nv]; train += grp[nv:]
    random.shuffle(train)

    with (OUT / "surface_train.jsonl").open("w", encoding="utf-8") as f:
        for code, cls in train:
            f.write(json.dumps(to_sft(code, cls), ensure_ascii=False) + "\n")
    with (OUT / "surface_val.jsonl").open("w", encoding="utf-8") as f:
        for code, cls in val:
            f.write(json.dumps(to_sft(code, cls), ensure_ascii=False) + "\n")

    print(f"просканировано файлов: {scanned}")
    print(f"surface-позитивов: {len(pos)} | clean(none): {len(clean)}")
    print(f"TRAIN: {len(train)} | VAL: {len(val)}")
    print("\nповерхность по классам (в train+val):")
    for c in SURFACE:
        print(f"  {c:24} {per_class[c]}")


def _safe(det, r):
    try:
        return det(r)
    except Exception:
        return False


if __name__ == "__main__":
    main()
