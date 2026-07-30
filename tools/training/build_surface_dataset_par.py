#!/usr/bin/env python3
"""
Red Team AI — параллельная сборка surface-датасета для Гончей-v3.

Точная копия логики build_surface_dataset.py (мульти-лейбл, cap, clean-семпл,
стратиф. split), но:
  (1) ProcessPoolExecutor по шардам (все ядра) — вместо однопоточного прохода;
  (2) ФИКС: детекторы гоняются по ТОМУ ЖЕ 4000-символьному окну, что уходит в
      обучающий пример (rec={"content_redacted": code[:MAX_CODE]}), а не по полному
      содержимому. Это убирает: (а) шумные метки, чей сигнал лежит за границей 4000
      (в примере его нет), (б) катастрофический бэктрекинг регексов на огромных
      минифицированных бандлах.

Схема выхода идентична: data/training/surface_{train,val}.jsonl

Запуск:  PYTHONUTF8=1 py tools/training/build_surface_dataset_par.py
"""
from __future__ import annotations

import collections, glob, hashlib, json, os, random, sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
import coverage_scan as cs  # noqa: E402

SCRAPED = ROOT / "data" / "scraped"
OUT = ROOT / "data" / "training"
MAX_CODE = 4000
VAL_FRAC = 0.15
CAP_PER_CLASS = 1500       # НЕ трогаем (val должен остаться идентичен baseline для честного before/after); ребаланс = ТОЛЬКО апсемпл рара в train
CLEAN_SAMPLE = 3000        # файлов без поверхности (негативы → [])
CLEAN_PER_WORKER = 600     # верхняя граница clean-кандидатов с одного шарда
SEED = 42
# --- v3.1 ребаланс (train-only апсемпл рара) ---
FLOOR = 500                # целевой пол по классу в train
MAX_UP = 10                # не раздувать класс более чем в 10x (иначе чистая память дублей)
WORKERS_CAP = 8            # 8 воркеров (просьба юзера: 8 из ядер, быстрее)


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
    "b8_sandbox_escape": cs.det_sandbox_escape,
}
SYSTEM = ("Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, "
          "какие классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые "
          "— это решит другой агент). Ответ строго JSON: {\"classes\": [<список class_id или пусто>]}.")


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()


def _safe(det, r):
    try:
        return det(r)
    except Exception:
        return False


def stable_files():
    out = []
    for f in sorted(glob.glob(str(SCRAPED / "files*.jsonl"))):
        if "myrepos" in f:
            continue
        out.append(f)
    return out


def to_sft(code, classes):
    out = {"classes": classes}
    return {"messages": [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": code[:MAX_CODE]},
        {"role": "assistant", "content": json.dumps(out, ensure_ascii=False)},
    ], "meta": {"classes": classes}}


def scan_shard(idx_path):
    """Воркер: сканирует один шард. Возвращает (positives, cleans, scanned).
    positives: [((idx,line), sha, code, matched)]  — с локальным cap по классу.
    cleans:    [(sha, code)]  — до CLEAN_PER_WORKER.
    Детекция по 4000-окну (rec), а не по полному содержимому — ФИКС.
    """
    idx, path = idx_path
    local_cap = collections.Counter()
    pos, clean = [], []
    scanned = 0
    ln = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            ln += 1
            try:
                r = json.loads(line)
            except Exception:
                continue
            scanned += 1
            code = (r.get("content_redacted") or "")[:MAX_CODE].strip()
            if not code:
                continue
            rec = dict(r); rec["content_redacted"] = code   # ФИКС: 4000-окно, но остальные поля (path/repo/имя) сохранены
            matched = [c for c, det in SURFACE.items() if _safe(det, rec)]
            if matched:
                # локальный cap: держим, пока хоть один класс на шарде не добрал CAP
                if any(local_cap[c] < CAP_PER_CLASS for c in matched):
                    for c in matched:
                        local_cap[c] += 1
                    pos.append(((idx, ln), sha(code), code, matched))
            elif len(clean) < CLEAN_PER_WORKER:
                clean.append((sha(code), code))
    return pos, clean, scanned


def rebalance_train(train):
    """v3.1: апсемпл рара ТОЛЬКО в train (после сплита — дубли не текут в val).
    target = min(FLOOR, uniq*MAX_UP): рара с достаточной базой тянем к FLOOR,
    сверх-редкие (c3=6 уник) не раздуваем 80x (кап 10x), иначе чистая память.
    Мультилейбл: дубль примера инкрементит ВСЕ его классы (учитываем при подсчёте)."""
    idx = collections.defaultdict(list)
    cnt = collections.Counter()
    for i, (code, cls) in enumerate(train):
        for c in cls:
            idx[c].append(i); cnt[c] += 1
    extra = []
    for c in sorted(SURFACE, key=lambda c: cnt[c]):   # от самых редких к частым
        uniq = len(idx[c])
        if uniq == 0:
            continue
        target = min(FLOOR, uniq * MAX_UP)
        while cnt[c] < target:
            code, cls = train[random.choice(idx[c])]
            extra.append((code, cls))
            for cc in cls:
                cnt[cc] += 1
    print(f"[ребаланс] train +{len(extra)} дублей рара; post-train по классам:")
    for c in sorted(SURFACE, key=lambda c: cnt[c]):
        print(f"    {c:24} {cnt[c]}")
    return train + extra


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    random.seed(SEED)
    files = stable_files()
    if not files:
        print("!! нет data/scraped/files*.jsonl", file=sys.stderr); sys.exit(1)
    workers = min(len(files), WORKERS_CAP, max(2, (os.cpu_count() or 4)))
    print(f"[par] шардов: {len(files)} | воркеров: {workers}")

    all_pos, all_clean, scanned = [], [], 0
    with ProcessPoolExecutor(max_workers=workers) as ex:
        for pos, clean, sc in ex.map(scan_shard, list(enumerate(files))):
            all_pos.extend(pos); all_clean.extend(clean); scanned += sc

    # --- глобальный, порядок-верный dedup + cap (эмулируем последовательный проход) ---
    all_pos.sort(key=lambda x: x[0])   # по (shard_idx, line) — как последовательный обход
    per_class = collections.Counter()
    seen = set()
    pos = []
    for _key, h, code, matched in all_pos:
        if h in seen:
            continue
        if any(per_class[c] < CAP_PER_CLASS for c in matched):
            seen.add(h)
            for c in matched:
                per_class[c] += 1
            pos.append((code, matched))

    # --- clean: dedup против позитивов и друг друга, семпл CLEAN_SAMPLE ---
    random.shuffle(all_clean)
    clean = []
    for h, code in all_clean:
        if h in seen:
            continue
        seen.add(h)
        clean.append((code, []))
        if len(clean) >= CLEAN_SAMPLE:
            break

    data = pos + clean
    random.shuffle(data)
    by = collections.defaultdict(list)
    for code, cls in data:
        by[cls[0] if cls else "none"].append((code, cls))
    train, val = [], []
    for grp in by.values():
        grp.sort(key=lambda x: sha(x[0]))
        nv = max(1, int(len(grp) * VAL_FRAC)) if len(grp) >= 4 else 0
        val += grp[:nv]; train += grp[nv:]
    train = rebalance_train(train)   # v3.1: апсемпл рара, train-only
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


if __name__ == "__main__":
    main()
