#!/usr/bin/env python3
"""Полный замер LLM-каскада на held-out сниппетах: Гончая(8902)+Gemma(8903) → Экзекьютер(8904).
В ОТЛИЧИЕ от bench_pipeline.py считает per-class precision/recall/F1 + macro-F1 (+ micro) на ДВУХ стадиях:
детекторы и полный пайплайн (после судьи). Плюс тайминги/throughput.

Ограничение: сканеры (Semgrep/CodeQL/supply/isolation) и слой Контекста — репо-уровневые
(нужны repo_root/path/line), на изолированных сниппетах не применимы → тут меряется ядро детекторы+судья.
Для замера со сканерами нужен репо-уровневый прогон serve_scan /scan на размеченных репозиториях.

Запуск на боксе: /root/RedTeam/.venv/bin/python tools/bench/bench_pipeline_full.py [--n N] [--no-gemma]
"""
import argparse, json, time, urllib.request, collections, os, subprocess, tempfile, shutil

BENCH = "/root/RedTeam/data/bench/heldout_ALL.bench.jsonl"
RULES_DIR = "/root/RedTeam/tools/semgrep-rules"
SEMGREP = "/root/RedTeam/.venv/bin/semgrep"
L0_RULES = ["ainative_moat.yaml", "d4b8c5.yaml", "d5_sysprompt_leak.yaml", "b5b_cot_forgery.yaml"]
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
        else:
            for k in CLASSES:
                if c in k or k in c or c.split("_")[0] == k.split("_")[0]:
                    out.add(k); break
    return out


def semgrep_layer0(rows):
    """Слой-0: кастом-правила Semgrep на сниппетах → per-index set классов (metadata.class).
    Semgrep по-файлово (в отличие от CodeQL) → применим к сниппетам."""
    tmp = tempfile.mkdtemp(prefix="l0_")
    fn2idx = {}
    try:
        for i, r in enumerate(rows):
            fp = r.get("file_path", "f.py")
            ext = "".join(c for c in (fp.rsplit(".", 1)[-1] if "." in fp else "py") if c.isalnum())[:5] or "py"
            name = f"f{i:04d}.{ext}"
            open(os.path.join(tmp, name), "w", encoding="utf-8").write(r["code"])
            fn2idx[name] = i
        cmd = [SEMGREP, "scan"]
        for rl in L0_RULES:
            cmd += ["--config", os.path.join(RULES_DIR, rl)]
        cmd += ["--json", "--quiet", "--no-git-ignore", "--timeout", "25",
                "--max-target-bytes", "3000000", tmp]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        out = [set() for _ in rows]
        if res.stdout.strip():
            for f in json.loads(res.stdout).get("results", []):
                cls = f.get("extra", {}).get("metadata", {}).get("class")
                fn = os.path.basename(f["path"])
                if cls and fn in fn2idx:
                    out[fn2idx[fn]] |= norm([cls])
        return out
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def micro(truth, pred):
    TP = FP = FN = TN = 0
    for t, p in zip(truth, pred):
        if t:
            if t & p: TP += 1
            else: FN += 1
        else:
            if p: FP += 1
            else: TN += 1
    P = TP / (TP + FP) if TP + FP else 0.0
    R = TP / (TP + FN) if TP + FN else 0.0
    F1 = 2 * P * R / (P + R) if P + R else 0.0
    return dict(TP=TP, FP=FP, FN=FN, TN=TN, precision=round(P, 3), recall=round(R, 3), f1=round(F1, 3))


def per_class(truth, pred):
    """Мультилейбл per-class: TP_c/FP_c/FN_c → P/R/F1 по каждому классу + macro-F1."""
    labels = sorted({c for t in truth for c in t})
    rows = {}
    f1s = []
    for c in labels:
        tp = sum(1 for t, p in zip(truth, pred) if c in t and c in p)
        fp = sum(1 for t, p in zip(truth, pred) if c not in t and c in p)
        fn = sum(1 for t, p in zip(truth, pred) if c in t and c not in p)
        P = tp / (tp + fp) if tp + fp else 0.0
        R = tp / (tp + fn) if tp + fn else 0.0
        F1 = 2 * P * R / (P + R) if P + R else 0.0
        rows[c] = dict(n=tp + fn, tp=tp, fp=fp, fn=fn, P=round(P, 3), R=round(R, 3), F1=round(F1, 3))
        f1s.append(F1)
    macro = round(sum(f1s) / len(f1s), 3) if f1s else 0.0
    return rows, macro


def show(name, truth, pred):
    print(f"\n=== {name} ===")
    print("  MICRO:", micro(truth, pred))
    rows, macro = per_class(truth, pred)
    print(f"  MACRO-F1: {macro}")
    print(f"  {'класс':<24}{'n':>3} {'P':>6} {'R':>6} {'F1':>6}")
    for c, m in rows.items():
        print(f"  {c:<24}{m['n']:>3} {m['P']:>6} {m['R']:>6} {m['F1']:>6}")
    return macro


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=0)
    ap.add_argument("--no-gemma", action="store_true")
    ap.add_argument("--layer0", action="store_true", help="+ Semgrep custom-правила как источник кандидатов")
    ap.add_argument("--classic-port", type=int, default=8903)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    rows = [json.loads(l) for l in open(BENCH, encoding="utf-8") if l.strip()]
    if a.n: rows = rows[:a.n]
    codes = [r["code"][:4000] for r in rows]
    truth = [norm(r.get("classes") or []) for r in rows]
    npos = sum(1 for t in truth if t)
    cfg = "Гончая-only" if a.no_gemma else f"Гончая+Гемма(:{a.classic_port})"
    print(f"[bench] {len(rows)} сниппетов ({npos} поз / {len(rows)-npos} нег) | {cfg}", flush=True)

    t0 = time.time()
    hres = post(8902, "/surface_batch", {"items": [{"code": c} for c in codes]})["results"]
    th = time.time() - t0
    tg = 0.0
    if a.no_gemma:
        det = [norm(hres[i].get("classes", [])) for i in range(len(codes))]
    else:
        t0 = time.time()
        gres = post(a.classic_port, "/classic_batch", {"items": [{"code": c} for c in codes]})["results"]
        tg = time.time() - t0
        det = [norm(hres[i].get("classes", [])) | norm(gres[i].get("classes", [])) for i in range(len(codes))]
    tl0 = 0.0
    if a.layer0:
        t0 = time.time(); l0 = semgrep_layer0(rows); tl0 = time.time() - t0
        det = [det[i] | l0[i] for i in range(len(codes))]
        print(f"[Layer-0 Semgrep] {tl0:.1f}с, +{sum(len(x) for x in l0)} кандидат-меток", flush=True)
    print(f"[детекторы] Гончая {th:.1f}с" + ("" if a.no_gemma else f" + Гемма {tg:.1f}с")
          + (f" + Semgrep {tl0:.1f}с" if a.layer0 else ""), flush=True)
    macro_det = show("ДЕТЕКТОРЫ" + (" + Layer-0 Semgrep" if a.layer0 else "") + " (union)", truth, det)

    pairs, idx = [], []
    for i, ps in enumerate(det):
        for c in ps:
            idx.append((i, c)); pairs.append({"class": c, "code": codes[i]})
    conf = [set() for _ in codes]
    CHUNK = int(__import__("os").environ.get("JUDGE_CHUNK", "16"))
    t0 = time.time()
    for s in range(0, len(pairs), CHUNK):
        sub = pairs[s:s + CHUNK]; subidx = idx[s:s + CHUNK]
        try:
            vres = post(8904, "/executor_batch", {"items": sub})["results"]
            for (i, c), v in zip(subidx, vres):
                if v.get("exploitable"): conf[i].add(c)
        except Exception as e:
            print(f"  [судья чанк {s}-{s+len(sub)} FAIL] {e}", flush=True)
    te = time.time() - t0
    print(f"\n[Экзекьютер] {len(pairs)} суждений за {te:.1f}с ({(len(pairs)/te if te else 0):.1f}/с)", flush=True)
    macro_full = show("ПОЛНЫЙ ПАЙПЛАЙН (детекторы → Экзекьютер confirmed)", truth, conf)

    tot = th + tg + te
    print(f"\n[СКОРОСТЬ] детекторы {th+tg:.0f}с + судья {te:.0f}с = {tot:.0f}с на {len(rows)} сниппетов "
          f"({len(rows)/tot:.1f} сниппетов/с сквозь весь каскад)")
    print(f"[ИТОГ] macro-F1: детекторы={macro_det}  полный={macro_full}")
    if a.out:
        json.dump({"cfg": cfg, "n": len(rows), "npos": npos,
                   "detectors": {"micro": micro(truth, det), "macro_f1": macro_det, "per_class": per_class(truth, det)[0]},
                   "full": {"micro": micro(truth, conf), "macro_f1": macro_full, "per_class": per_class(truth, conf)[0]},
                   "timing": {"hound_s": round(th, 1), "gemma_s": round(tg, 1), "judge_s": round(te, 1),
                              "throughput_snip_s": round(len(rows) / tot, 2)}},
                  open(a.out, "w"), ensure_ascii=False, indent=2)
        print(f"[out] {a.out}")


if __name__ == "__main__":
    main()
