#!/usr/bin/env python3
"""
Red Team AI — Слой 2 (РЕАЛИЗМ): фарм реальных K1/K2-bundle из GitHub-пула для корпуса верификатора.

Слой 1 (синтетик, execution-verified) = GOLD-спина, но игрушечное распределение. Слой 2 даёт
верификатору РЕАЛЬНУЮ структуру кода (как выглядят находки на живом GitHub), чтобы дообученный
Qwen-8B работал на боевом распределении, а не только на синтетике.

Пайплайн на каждый класс:
  1) выбрать кандидатов из пула (data/scraped/files*.jsonl) детектором класса, диверсити по репо;
  2) K1 (collect_env) + K2 (dataflow_bundle) через gh api -> реальный bundle (код+окружение+поток);
  3) ПРОВИЗОРНАЯ метка учителем = deepseek-chat (Стратег). НЕ qwen3-8b: ученик не должен размечать
     сам себе данные (анти-коллапс §0.5). Помечено triage=layer2-provisional (слабее execution-verified).

GitHub-репо НЕ запускаем -> gold только Слой 1; Слой 2 = реальное распределение входов.

Вход:  data/scraped/files*.jsonl (пул), детекторы coverage_scan
Выход: data/labeled/layer2_bundles.jsonl  {repo,file_path,class,label,verdict,bundle_text,triage}
Ключ:  env ROUTERAI_API_KEY (deepseek-chat)
Запуск: ROUTERAI_API_KEY=... py tools/analysis/build_layer2.py --per-class 40
"""
from __future__ import annotations
import argparse, glob, hashlib, json, os, random, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

_cache_lock = threading.Lock()  # защита кэша учителя при конкурентных воркерах

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
sys.path.insert(0, str(ROOT / "tools" / "context"))
import coverage_scan as cs
import collect_env as k1
import dataflow_bundle as k2

OUT = ROOT / "data" / "labeled" / "layer2_bundles.jsonl"
CACHE = ROOT / "data" / "ab_test" / "layer2_teacher_cache.json"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")  # учитель = Стратег
KEY = os.environ.get("ROUTERAI_API_KEY", "")

# класс -> id в таблице DETECTORS
CLASS_TO_DET = {
    "c5_public_share": "C5_public_share_noindex",
    "b2c_route_no_auth": "B2c_route_no_auth",
    "c1_embed_egress": "C1_embed_egress",
    "c2_vector_egress": "C2_vector_egress",
    "d3_rag_ingest": "D3_rag_ingest",
    "b7_agent_tools": "B7_agent_tools",
    "d2_ssrf": "D2_ssrf",
    "a3_sqli": "A3_sqli",
    "b2_idor": "B2_idor_input_id",
    "d4_insecure_output": "D4_insecure_output",
    "d5_sysprompt_leak": "D5_sysprompt_leak",
    # --- пробелы Верификатора (задача #28), Слой 2 real ---
    # classic-пробелы: a5/b1/b3/c3. b5 добавлен по правке юзера (supply богатый -> real + gold).
    # b8 сюда НЕ входит: только Слой 1 (gold PoC, песочница-побег синтезируется).
    "a5_cmdi": "A5_cmdi",
    "b1_missing_rls": "B1_missing_rls",
    "b3_service_role_client": "B3_service_role_client",
    "c3_cloud_misconfig": "C3_cloud_misconfig",
    "b5_prompt_injection": "B5_prompt_injection",
}
DET_FN = {did: fn for did, _, _, fn in cs.DETECTORS}

SYS = (
    "Ты — Стратег AppSec (учитель для разметки). Тебе дают bundle: целевой файл + звенья потока "
    "данных + окружение (собрано статически). Класс-кандидат: {cls}. Реально ли это уязвимость "
    "данного класса? Учитывай окружение и поток (cross-file защиты, auth, noindex, шифрование, "
    "проверку владельца). Ответ строго JSON: {{\"vuln\": true|false, \"severity\": "
    "\"critical|high|medium|low\", \"reason\": \"<кратко со ссылкой на код>\"}}."
)


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def teacher(cls, bundle, cache):
    h = sha(cls + "||" + bundle)
    with _cache_lock:                       # чтение кэша под локом
        if h in cache:
            return cache[h]
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS.format(cls=cls)},
                                    {"role": "user", "content": bundle[:12000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY,
                                          "Content-Type": "application/json"})
    last = None
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:  # API-вызов ВНЕ лока (конкурентно)
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            s, e = txt.find("{"), txt.rfind("}")
            v = json.loads(txt[s:e + 1])
            out = {"vuln": bool(v.get("vuln")), "severity": v.get("severity", ""),
                   "reason": v.get("reason", "")}
            with _cache_lock:               # запись кэша+файла под локом
                cache[h] = out
                CACHE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
            return out
        except Exception as ex:  # noqa
            last = ex; time.sleep(3 * (a + 1))
    return {"vuln": None, "severity": "", "reason": f"ERR {last}"}


def sample_candidates(per_class, classes, max_per_repo=2, seed=7):
    """{class: [rows]} из пула, диверсити по репо."""
    buckets = {c: [] for c in classes}
    seen_repo = {c: {} for c in classes}
    files = sorted(glob.glob(str(ROOT / "data" / "scraped" / "files*.jsonl")))
    rng = random.Random(seed)
    # первый проход — собрать кандидатов; ранняя остановка при насыщении всех классов
    raw = {c: [] for c in classes}
    cap = per_class * 8  # достаточно для диверсити-семплинга
    done = False
    scanned = 0
    for f in files:
        if done:
            break
        if "myrepos" in f:
            continue
        for line in open(f, encoding="utf-8"):
            scanned += 1
            if scanned % 20000 == 0:
                have = {c: len(raw[c]) for c in classes}
                print(f"  ...сканировано {scanned}, сырых: {have}", flush=True)
            try:
                r = json.loads(line)
            except Exception:
                continue
            for c in classes:
                if len(raw[c]) >= cap:
                    continue
                fn = DET_FN[CLASS_TO_DET[c]]
                try:
                    if fn(r):
                        raw[c].append(r)
                except Exception:
                    pass
            if all(len(raw[c]) >= cap for c in classes):
                done = True
                break
    for c in classes:
        rng.shuffle(raw[c])
        for r in raw[c]:
            repo = r.get("repo", "")
            if seen_repo[c].get(repo, 0) >= max_per_repo:
                continue
            seen_repo[c][repo] = seen_repo[c].get(repo, 0) + 1
            buckets[c].append(r)
            if len(buckets[c]) >= per_class:
                break
    return buckets


def process_one(cls, r, cache):
    """Один кандидат -> row (или None при ошибке). I/O-bound (gh api + deepseek)."""
    repo, fp = r.get("repo", ""), r.get("file_path", "")
    try:
        b = k2.build_bundle(repo, fp)
        env = k1.collect(repo, fp)
        if not b["target_code"]:
            b["target_code"] = r.get("content_redacted", "")
        bundle = k2.bundle_text(b) + "\n\n=== ОКРУЖЕНИЕ ===\n" + env.get("context_summary", "")
        v = teacher(cls, bundle, cache)
    except Exception as e:
        return None
    if v["vuln"] is None:
        return None
    label = "vulnerable" if v["vuln"] else "safe"
    return {"repo": repo, "file_path": fp, "class": cls, "label": label,
            "verdict": "REAL" if v["vuln"] else "FP", "severity": v["severity"],
            "justification": v["reason"], "bundle_text": bundle[:12000],
            "triage": "layer2-provisional"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-class", type=int, default=40)
    ap.add_argument("--classes", help="через запятую (default все 8)")
    ap.add_argument("--workers", type=int, default=5, help="конкурентных воркеров (лимит SLA)")
    ap.add_argument("--out", default=str(OUT), help="выходной jsonl (по умолч. layer2_bundles)")
    args = ap.parse_args()
    out_path = Path(args.out)
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")
    if "opus" in MODEL.lower() or "claude" in MODEL.lower() or "gpt" in MODEL.lower():
        sys.exit(f"ОТКАЗ: учитель={MODEL} не по биллингу (только deepseek/qwen)")
    classes = args.classes.split(",") if args.classes else list(CLASS_TO_DET)
    print(f">>> УЧИТЕЛЬ (teacher) = {MODEL}  (Стратег, независим от Qwen-8B-ученика)", flush=True)

    print("сэмплирую кандидатов из пула...", flush=True)
    buckets = sample_candidates(args.per_class, classes)
    for c in classes:
        print(f"  {c:22} {len(buckets[c])}", flush=True)

    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}
    tasks = [(c, r) for c in classes for r in buckets[c]]
    total = len(tasks)
    rows, done, vuln, safe, errs = [], 0, 0, 0, 0
    print(f">>> конкурентно: {args.workers} воркеров, задач {total}", flush=True)
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(process_one, c, r, cache): c for c, r in tasks}
        for fut in as_completed(futs):
            done += 1
            row = fut.result()
            if row is None:
                errs += 1
            else:
                rows.append(row)
                vuln += (row["label"] == "vulnerable"); safe += (row["label"] == "safe")
            if done % 20 == 0 or done == total:
                print(f"[{done}/{total}] vuln={vuln} safe={safe} err={errs}", flush=True)

    with out_path.open("w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"\n=== Слой 2 итог ===\nbundles: {len(rows)}  vuln={vuln}  safe={safe}  err={errs}")
    print(f"-> {out_path}")


if __name__ == "__main__":
    main()
