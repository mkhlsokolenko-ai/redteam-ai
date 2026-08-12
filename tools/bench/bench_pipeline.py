#!/usr/bin/env python3
"""Замер точности боевого пайплайна на held-out (226): детекторы Гончая(8902)+Gemma(8903) → Экзекьютер(8904).
precision/recall/F1 на уровне «правильно ли флагнули уязвимый сниппет нужным классом, не флагая безопасный».
Запуск на боксе: python3 tools/bench/bench_pipeline.py [--n 226]"""
import argparse, json, time, urllib.request, collections

BENCH = "/root/RedTeam/data/bench/heldout_ALL.bench.jsonl"
CLASSES = {"a3_sqli","a3_secret_leak","a5_cmdi","a5_ssrf","b1_missing_rls","b2_idor","b2c_route_no_auth",
           "b2_broken_authz","b3_service_role_client","c1_missing_authz","c1_embed_egress","c2_vector_egress",
           "c3_cloud_misconfig","c5_public_share","c5_path_traversal","d2_ssrf","d3_rag_ingest","d4_insecure_output",
           "d5_sysprompt_leak","b5_prompt_injection","b7_agent_tools","b8_sandbox_escape"}


def post(port, path, obj, to=1800):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=json.dumps(obj).encode(),
                               headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=to))


def norm(cs):
    out = set()
    for c in cs or []:
        c = str(c)
        if c in CLASSES:
            out.add(c)
        else:  # мягкий матч по префиксу класса
            for k in CLASSES:
                if c in k or k in c or c.split("_")[0] == k.split("_")[0]:
                    out.add(k); break
    return out


def per_class_recall(truth, pred):
    """recall по каждому классу: сколько поз-сниппетов класса поймали. Показывает, что теряет Гончая-only."""
    hit = collections.Counter(); tot = collections.Counter()
    for t, p in zip(truth, pred):
        for c in t:
            tot[c] += 1
            if c in p or (p & {c}):
                hit[c] += 1
    return {c: (hit[c], tot[c], round(hit[c] / tot[c], 2)) for c in sorted(tot)}


def metrics(truth, pred):
    TP = FP = FN = TN = 0
    for t, p in zip(truth, pred):
        if t:                       # позитив (есть истинный класс)
            if t & p: TP += 1
            else: FN += 1
        else:                       # негатив (безопасный код)
            if p: FP += 1
            else: TN += 1
    P = TP / (TP + FP) if TP + FP else 0.0
    R = TP / (TP + FN) if TP + FN else 0.0
    F1 = 2 * P * R / (P + R) if P + R else 0.0
    return dict(TP=TP, FP=FP, FN=FN, TN=TN, precision=round(P, 3), recall=round(R, 3), f1=round(F1, 3))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=0)
    ap.add_argument("--no-gemma", action="store_true", help="только Гончая (ai-native) — замер без классик-детектора")
    ap.add_argument("--classic-port", type=int, default=8903, help="порт классик-детектора (Gemma/StarCoder/…)")
    a = ap.parse_args()
    rows = [json.loads(l) for l in open(BENCH, encoding="utf-8") if l.strip()]
    if a.n: rows = rows[:a.n]
    codes = [r["code"][:4000] for r in rows]
    truth = [norm(r.get("classes") or []) for r in rows]   # негатив = пустой classes (weak_class = тестируемый класс, НЕ истина)
    npos = sum(1 for t in truth if t)
    cfg = "Гончая-only" if a.no_gemma else f"Гончая+классик(:{a.classic_port})"
    print(f"[bench] {len(rows)} сниппетов ({npos} поз / {len(rows)-npos} нег) | конфиг: {cfg}", flush=True)

    t0 = time.time()
    hres = post(8902, "/surface_batch", {"items": [{"code": c} for c in codes]})["results"]
    th = time.time() - t0; print(f"[Гончая] {th:.1f}с", flush=True)
    tg = 0.0
    if a.no_gemma:
        det = [norm(hres[i].get("classes", [])) for i in range(len(codes))]
        print("=== ДЕТЕКТОРЫ (Гончая-only, БЕЗ Gemma) ===")
    else:
        t0 = time.time()
        gres = post(a.classic_port, "/classic_batch", {"items": [{"code": c} for c in codes]})["results"]
        tg = time.time() - t0; print(f"[классик :{a.classic_port}] {tg:.1f}с", flush=True)
        det = [norm(hres[i].get("classes", [])) | norm(gres[i].get("classes", [])) for i in range(len(codes))]
        print("=== ДЕТЕКТОРЫ (Гончая+классик, recall-гейт) ===")
    print("  ", metrics(truth, det))
    print("  per-class recall:", per_class_recall(truth, det))

    # Экзекьютер: подтверждает (code, class) для каждого предсказанного класса
    pairs, idx = [], []
    for i, ps in enumerate(det):
        for c in ps:
            idx.append((i, c)); pairs.append({"class": c, "code": codes[i]})
    conf = [set() for _ in codes]
    t0 = time.time()
    if pairs:
        vres = post(8904, "/executor_batch", {"items": pairs})["results"]
        for (i, c), v in zip(idx, vres):
            if v.get("exploitable"): conf[i].add(c)
    te = time.time() - t0; print(f"[Экзекьютер] {len(pairs)} суждений за {te:.1f}с", flush=True)
    print("=== ПОЛНЫЙ ПАЙПЛАЙН (детекторы → Экзекьютер confirmed) ===")
    print("  ", metrics(truth, conf))
    print("  per-class recall:", per_class_recall(truth, conf))
    print(f"[итого] детекторы {th+tg:.0f}с + судья {te:.0f}с = {th+tg+te:.0f}с на {len(rows)} сниппетов")


if __name__ == "__main__":
    main()
