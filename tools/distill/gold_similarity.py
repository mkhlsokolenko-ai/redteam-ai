#!/usr/bin/env python3
"""
Red Team AI — gold-anchored префильтр 360к пула (концентрированное топливо для учителя-GPT).

Идея юзера (2026-08): не судить 360к вслепую (~$1.7-3.5к), а СНАЧАЛА на CPU отобрать
файлы, ПОХОЖИЕ на наши подтверждённые gold-позитивы. Похожесть = сигнал «тут вероятно
та же уязвимость» → концентрируем позитивы → GPT судит малый плотный срез.

Механизм: gold-якоря (consensus GOLD + Кольцо-1 POS, 450 с кодом) → per-class центроид
в TF-хэш-пространстве (HashingVectorizer, stateless, потоково, мало памяти). Стримим пул,
каждый файл → косинус к каждому классовому центроиду → best class + score. Exclude
уже-осуждённых. Топ-K на класс по score → gpt_target.jsonl.

ВАЖНО: ищем ПО ПОХОЖЕСТИ, не по детектору — ловим и то, что coverage_scan пропускает
(новые формы). b1_missing_rls БЕЗ якорей (нет подтверждённых поз) — его этот путь не берёт.

Запуск (CPU, локально):
  py tools/distill/gold_similarity.py --pool 'data/scraped/files*.jsonl' \
     --out data/distill/gpt_target.jsonl --topk 2000 --min-sim 0.15
"""
from __future__ import annotations
import argparse, glob, json, sys, collections, hashlib
from pathlib import Path
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.preprocessing import normalize

MAXC = 12000  # окно кода (паритет с судьями)


def load_gold(anchors_path=None):
    """gold-якоря {class: [code,...]}. По умолчанию consensus GOLD + Кольцо-1 POS.
    --anchors <файл>: любой jsonl {weak_class, code} (напр. consensus_bank = шире якорей,
    ловит новые формы = anchor-broadening)."""
    g = collections.defaultdict(list)
    if anchors_path:
        for r in _iter(anchors_path):
            if r.get("weak_class") and r.get("code"):
                g[r["weak_class"]].append(r["code"][:MAXC])
        return g
    for r in _iter("data/distill/consensus_clean.jsonl"):
        if r.get("tier") == "GOLD" and r.get("code"):
            g[r["weak_class"]].append(r["code"][:MAXC])
    for r in _iter("data/distill/verdicts_sonnet_ring1.jsonl"):
        if r.get("vuln") and r.get("code"):
            g[r["weak_class"]].append(r["code"][:MAXC])
    return g


def _iter(p):
    if not Path(p).exists():
        return
    for line in open(p, encoding="utf-8"):
        line = line.strip()
        if line:
            try:
                yield json.loads(line)
            except Exception:
                continue


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", default="data/scraped/files*.jsonl")
    ap.add_argument("--out", default="data/distill/gpt_target.jsonl")
    ap.add_argument("--topk", type=int, default=2000, help="макс кандидатов на класс")
    ap.add_argument("--min-sim", type=float, default=0.15, help="порог косинуса к центроиду")
    ap.add_argument("--anchors", default="", help="jsonl-якоря {weak_class,code} (broadening: "
                    "consensus_bank шире исходных → новые формы). Пусто=дефолт")
    ap.add_argument("--exclude", nargs="*", default=[
        "data/distill/verdicts_strateg.jsonl", "data/distill/verdicts_deepseek.jsonl",
        "data/distill/verdicts_sonnet.jsonl", "data/distill/verdicts_sonnet_ring1.jsonl"])
    args = ap.parse_args()

    vec = HashingVectorizer(n_features=2 ** 20, alternate_sign=False, norm="l2",
                            ngram_range=(1, 2), analyzer="word")

    gold = load_gold(args.anchors or None)
    classes = sorted(gold)
    rows = []
    for c in classes:
        M = vec.transform(gold[c])                 # sparse, L2-норм по строкам
        cent = normalize(np.asarray(M.mean(axis=0))).ravel()  # L2 центроида → косинус = dot
        rows.append(cent)
    C = np.vstack(rows).astype(np.float32)         # (n_classes × D) плотн. ~80МБ для D=2^20
    CT = C.T                                        # (D × n_classes) для sparse@dense
    print(f"[gold] классов с якорями: {len(classes)}  "
          f"{ {c: len(gold[c]) for c in classes} }", file=sys.stderr, flush=True)

    excluded = set()
    for p in args.exclude:
        for r in _iter(p):
            if r.get("sha"):
                excluded.add(r["sha"])
    print(f"[gold] исключаем осуждённых sha: {len(excluded)}", file=sys.stderr, flush=True)

    # потоково БАТЧАМИ: держим топ-K на класс (min-heap по score). Векторизуем пачками,
    # скоры = M(B×D) @ CT(D×классы) → (B×классы), argmax по строке. Кратно быстрее по-файлово.
    import heapq, itertools
    heaps = {c: [] for c in classes}
    ctr = itertools.count()   # уникальный тайбрейкер (дубли контента → одинаковый sha)
    scanned = 0
    BATCH = 1024
    buf = []  # (sha, meta, code)

    def flush():
        if not buf:
            return
        codes = [b[2] for b in buf]
        S = np.asarray(vec.transform(codes) @ CT)     # (B × классы) плотн.
        bi = S.argmax(axis=1)
        bs = S[np.arange(len(buf)), bi]
        for j, (sha, meta, code) in enumerate(buf):
            best_s = float(bs[j])
            if best_s <= args.min_sim:
                continue
            best_c = classes[int(bi[j])]
            rec = {"sha": sha, "file_path": meta[0], "weak_class": best_c,
                   "repo": meta[1], "language": meta[2],
                   "code": code, "gold_sim": round(best_s, 4)}
            h = heaps[best_c]
            if len(h) < args.topk:
                heapq.heappush(h, (best_s, next(ctr), rec))
            elif best_s > h[0][0]:
                heapq.heapreplace(h, (best_s, next(ctr), rec))
        buf.clear()

    for shard in sorted(glob.glob(args.pool)):
        for r in _iter(shard):
            scanned += 1
            code = r.get("content_redacted", "")
            sha = r.get("content_sha256", "")
            if not code or not sha or sha in excluded:
                continue
            buf.append((sha, (r.get("file_path", ""), r.get("repo", ""), r.get("language", "")),
                        code[:MAXC]))
            if len(buf) >= BATCH:
                flush()
            if scanned % 100000 == 0:
                print(f"[gold] скан {scanned}  в топах {sum(len(h) for h in heaps.values())}",
                      file=sys.stderr, flush=True)
    flush()

    out = []
    for c in classes:
        for _s, _c, rec in sorted(heaps[c], key=lambda x: -x[0]):
            out.append(rec)
    Path(args.out).write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in out) + ("\n" if out else ""),
        encoding="utf-8")
    by = collections.Counter(r["weak_class"] for r in out)
    print(f"[gold] СКАН {scanned}  → отобрано {len(out)}  (min-sim {args.min_sim}, кап {args.topk})",
          file=sys.stderr)
    for c, n in by.most_common():
        smin = min(r["gold_sim"] for r in out if r["weak_class"] == c)
        smax = max(r["gold_sim"] for r in out if r["weak_class"] == c)
        print(f"    {c:24s} {n:5d}  sim {smin:.2f}-{smax:.2f}", file=sys.stderr)
    print(f"[out] {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
