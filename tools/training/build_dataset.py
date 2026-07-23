#!/usr/bin/env python3
"""
Red Team AI — сборка обучающего сета для Гончей (Hound).

Мерж: реальные метки (data/labeled/triaged.jsonl, код join'ится из data/scraped/files*.jsonl)
+ синтетика (data/synthetic/synthetic.jsonl). Нормализация меток (vuln_type→класс), дедуп по
хешу кода, стратифицированный train/val split (85/15 по классам), выход в SFT-формате (messages).

Таргет Гончей: по фрагменту кода → JSON {vulnerable, class, severity}. Recall-детектор.
uncertain-метки отбрасываются из train (не чистый сигнал).

Запуск:  py tools/training/build_dataset.py
Выход:   data/training/train.jsonl, val.jsonl  (+ сводка)
"""
from __future__ import annotations

import collections
import glob
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LABELED = ROOT / "data" / "labeled" / "triaged.jsonl"
SYNTH = ROOT / "data" / "synthetic" / "synthetic.jsonl"
SCRAPED = ROOT / "data" / "scraped"
OUT = ROOT / "data" / "training"
OUT.mkdir(parents=True, exist_ok=True)

MAX_CODE = 4000          # обрезка фрагмента под контекст 3B-модели
VAL_FRAC = 0.15          # доля val

SYN_MAP = {
    "sqli": "a3_sqli", "cmdi": "a5_cmdi", "service-role-client": "b3_service_role_client",
    "firebase-open-rules": "b4_firebase_open", "embed-egress": "c1_embed_egress",
    "vector-egress": "c2_vector_egress", "cloud-misconfig": "c3_cloud_misconfig",
    "prompt-injection": "b5_prompt_injection", "ssrf": "d2_ssrf",
    "insecure-output": "d4_insecure_output", "sysprompt-leak": "d5_sysprompt_leak",
}
SYSTEM = ("Ты — детектор уязвимостей в коде, написанном через vibe-coding (Supabase/Firebase/"
          "Next.js/RAG). По фрагменту определи: есть ли уязвимость, её класс и severity. "
          "Ответ строго JSON: {\"vulnerable\": bool, \"class\": <класс|null>, \"severity\": "
          "<critical|high|medium|low|none>}.")


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


def load_labeled_keys():
    """(repo,file_path) -> {class, label, severity}; uncertain отбрасываем."""
    need = {}
    for line in LABELED.open(encoding="utf-8"):
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("label") not in ("vulnerable", "safe"):
            continue
        need[(r["repo"], r["file_path"])] = {
            "class": r["class"], "label": r["label"],
            "severity": r.get("severity", "none"),
        }
    return need


def join_code(need: dict):
    """Достаёт content_redacted для нужных ключей из files*.jsonl (один проход)."""
    recs = []
    seen_keys = set()
    for f in glob.glob(str(SCRAPED / "files*.jsonl")):
        if "myrepos" in f:
            continue
        for line in open(f, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            key = (r.get("repo"), r.get("file_path"))
            if key in need and key not in seen_keys:
                seen_keys.add(key)
                code = (r.get("content_redacted") or "")[:MAX_CODE].strip()
                if code:
                    m = need[key]
                    recs.append({"code": code, "class": m["class"], "label": m["label"],
                                 "severity": m["severity"], "source": "real"})
    return recs, len(seen_keys)


def load_synth():
    recs = []
    if not SYNTH.exists():
        return recs
    for line in SYNTH.open(encoding="utf-8"):
        r = json.loads(line)
        cls = SYN_MAP.get(r["vuln_type"], r["vuln_type"])
        code = (r.get("code_snippet") or "")[:MAX_CODE].strip()
        if code:
            recs.append({"code": code, "class": cls, "label": r["label"],
                         "severity": r.get("severity", "none"), "source": "synthetic"})
    return recs


def to_sft(rec):
    if rec["label"] == "vulnerable":
        out = {"vulnerable": True, "class": rec["class"], "severity": rec["severity"]}
    else:
        out = {"vulnerable": False, "class": None, "severity": "none"}
    return {"messages": [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": rec["code"]},
        {"role": "assistant", "content": json.dumps(out, ensure_ascii=False)},
    ], "meta": {"class": rec["class"], "label": rec["label"], "source": rec["source"]}}


def main() -> None:
    need = load_labeled_keys()
    real, joined = join_code(need)
    synth = load_synth()
    print(f"метки (vuln/safe): {len(need)} | join'нуто код: {joined} | синтетика: {len(synth)}")

    all_recs = real + synth
    # дедуп по хешу кода
    seen, dedup = set(), []
    for r in all_recs:
        h = sha(r["code"])
        if h in seen:
            continue
        seen.add(h)
        r["_h"] = h
        dedup.append(r)
    print(f"после дедупа: {len(dedup)} (убрано {len(all_recs)-len(dedup)})")

    # стратифицированный split по (class,label), детерминированно по хешу
    by = collections.defaultdict(list)
    for r in dedup:
        by[(r["class"], r["label"])].append(r)
    train, val = [], []
    for grp in by.values():
        grp.sort(key=lambda x: x["_h"])
        n_val = max(1, int(len(grp) * VAL_FRAC)) if len(grp) >= 4 else 0
        val += grp[:n_val]
        train += grp[n_val:]

    with (OUT / "train.jsonl").open("w", encoding="utf-8") as f:
        for r in train:
            f.write(json.dumps(to_sft(r), ensure_ascii=False) + "\n")
    with (OUT / "val.jsonl").open("w", encoding="utf-8") as f:
        for r in val:
            f.write(json.dumps(to_sft(r), ensure_ascii=False) + "\n")

    # сводка
    def dist(recs):
        v = sum(1 for r in recs if r["label"] == "vulnerable")
        return v, len(recs) - v
    tv, ts = dist(train); vv, vs = dist(val)
    print(f"\nTRAIN: {len(train)} (vuln {tv} / safe {ts}) | VAL: {len(val)} (vuln {vv} / safe {vs})")
    print("\nПозитивы (vulnerable) по классам в train:")
    cls = collections.Counter(r["class"] for r in train if r["label"] == "vulnerable")
    for c, n in sorted(cls.items(), key=lambda x: -x[1]):
        print(f"  {c:24} {n}")
    print(f"\nФайлы: {OUT/'train.jsonl'} · {OUT/'val.jsonl'}")


if __name__ == "__main__":
    main()
