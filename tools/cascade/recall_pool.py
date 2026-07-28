#!/usr/bin/env python3
"""
Red Team AI — RECALL-POOL: полный каскад по СЫРОМУ гит-пулу (боевой фарм на сервере).

Гоняет весь пайплайн по сырому пулу data/scraped/files*.jsonl, чтобы clare не простаивал
и чтобы нафармить РЕАЛЬНЫЕ метки (главный рычаг против синтетик-потолка 0.73-0.77) +
attack-chain трейсы Стратега для его дообучения.

Цепочка (правовая граница §0 — read-only статика по публичному коду, легально):
  1) 🐕 ГОНЧАЯ (recall-гейт) — детекторы coverage_scan по строкам пула (HIGH-поверхность),
     диверсити по репо, лимит на класс. 0 VRAM, мгновенно. (3B-модель = evasive-апгрейд,
     сюда не нужна — гейт задаёт recall, а не режет нагрузку.)
  2) 🔭 КОНТЕКСТ (K1 collect_env + K2 dataflow_bundle) — окружение + поток данных (локальный gh).
  3) 🧠 СТРАТЕГ Qwen3-32B-FP8 (локальный эндпоинт /judge на clare) — судит связку, строит attack-chain.
  4) ⚔️ ВЕРИФИКАТОР Qwen-8B (локальный эндпоинт /verify на clare) — НЕЗАВИСИМЫЙ гейт (≠Стратег,
     анти-коллапс §0.5). Идёт только по тем, где Стратег сказал vuln.

Выход:
  data/labeled/recall_pool_labels.jsonl — новые метки {repo,file,class,strateg_*,verifier_verdict,agree}
  data/training/strateg_traces.jsonl    — attack-chain трейсы (ТОЛЬКО там где верификатор CONFIRMED =
                                          независимо подтверждено) -> корпус дообучения Стратега.

Резюмируемость: уже обработанные (repo,file,class) пропускаются (безопасно перезапускать).
Модели ЛОКАЛЬНЫЕ (не прокси) -> ключ RouterAI НЕ нужен. gh нужен для K1/K2 (дерево/файлы репо).

Запуск (туннели :8900 верификатор, :8901 стратег подняты):
  py tools/cascade/recall_pool.py --max-per-class 60 --max-per-repo 2 \
     --strateg-url http://127.0.0.1:8901 --verifier-url http://127.0.0.1:8900
"""
from __future__ import annotations
import argparse, glob, json, os, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
sys.path.insert(0, str(ROOT / "tools" / "context"))
import coverage_scan as cs
import collect_env as k1
import dataflow_bundle as k2
sys.path.insert(0, str(ROOT / "tools" / "cascade"))
from pool_rerank import score_row  # re-ranker A∩B: приоритет vibe∩LLM-кандидатов
sys.path.insert(0, str(ROOT / "tools" / "training"))
try:
    from build_strateg_corpus import is_noise  # тот же фильтр, что и сборщик корпуса
except Exception:
    def is_noise(repo, file_path):  # мягкая деградация
        return None

LABELS = ROOT / "data" / "labeled" / "recall_pool_labels.jsonl"
TRACES = ROOT / "data" / "training" / "strateg_traces.jsonl"
# Негативы для баланса QLoRA-корпуса: bundle REFUTED-кейсов (Верификатор опроверг Стратега) →
# таргет vuln=false. Имя НЕ матчит glob 'strateg_traces*.jsonl' сборщика — не слипнется с позитивами.
NEG_TRACES = ROOT / "data" / "training" / "strateg_neg_traces.jsonl"
LABELS.parent.mkdir(parents=True, exist_ok=True)
TRACES.parent.mkdir(parents=True, exist_ok=True)

# наши 11 классов -> id детектора в coverage_scan
CLASS_TO_DET = {
    "c5_public_share": "C5_public_share_noindex", "b2c_route_no_auth": "B2c_route_no_auth",
    "c1_embed_egress": "C1_embed_egress", "c2_vector_egress": "C2_vector_egress",
    "d3_rag_ingest": "D3_rag_ingest", "b7_agent_tools": "B7_agent_tools", "d2_ssrf": "D2_ssrf",
    "a3_sqli": "A3_sqli", "b2_idor": "B2_idor_input_id", "d4_insecure_output": "D4_insecure_output",
    "d5_sysprompt_leak": "D5_sysprompt_leak", "b8_sandbox_escape": "B8_sandbox_escape",
}
DET_FN = {did: fn for did, _, _, fn in cs.DETECTORS}


def post(url, path, payload, timeout=240):
    req = urllib.request.Request(url.rstrip("/") + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def load_done(extra_paths=()):
    """Множество уже обработанных (repo,file,class). Линия B передаёт сюда файл меток
    Линии A через extra_paths → не пере-судит то, что уже размечено первой линией."""
    done = set()
    paths = [LABELS] + [Path(p) for p in extra_paths if p]
    for pth in paths:
        if pth and pth.exists():
            for line in open(pth, encoding="utf-8"):
                try:
                    r = json.loads(line)
                    done.add((r["repo"], r["file_path"], r["class"]))
                except Exception:
                    pass
    return done


def stage_hound(per_class, classes, max_per_repo, done, seed=7, rank=False, drop_noise=False):
    """Гончая-recall-гейт: детекторы по строкам пула, диверсити по репо, лимит/класс.
    rank=True: вместо слепого shuffle сортируем хиты re-ranker'ом (A∩B) —
    сначала на суд Стратега идут vibe∩LLM-файлы из сырых репо (дефицитные классы наполняются
    из самых богатых репозиториев). Порядок сканирования детерминирован, ранк детерминирован."""
    import random
    rng = random.Random(seed)
    buckets = {c: [] for c in classes}
    seen_repo = {c: {} for c in classes}
    files = sorted(glob.glob(str(ROOT / "data" / "scraped" / "files*.jsonl")))
    raw = {c: [] for c in classes}
    cap = per_class * 10
    scanned = 0
    for f in files:
        if "myrepos" in f:
            continue
        for line in open(f, encoding="utf-8"):
            scanned += 1
            if scanned % 40000 == 0:
                print(f"  ...гончая сканировала {scanned} строк, сырых: "
                      f"{ {c: len(raw[c]) for c in classes} }", flush=True)
            if all(len(raw[c]) >= cap for c in classes):
                break
            try:
                r = json.loads(line)
            except Exception:
                continue
            for c in classes:
                if len(raw[c]) >= cap:
                    continue
                try:
                    if DET_FN[CLASS_TO_DET[c]](r):
                        raw[c].append(r)
                except Exception:
                    pass
        if all(len(raw[c]) >= cap for c in classes):
            break
    # диверсити по репо + отсев уже обработанных
    cands = []
    noise_drop = {c: 0 for c in classes}
    for c in classes:
        if rank:
            # детерминированный tie-break (rng), затем стабильная сортировка по score убыв.
            rng.shuffle(raw[c])
            raw[c].sort(key=lambda r: score_row(r, c), reverse=True)
        else:
            rng.shuffle(raw[c])
        for r in raw[c]:
            repo, fp = r.get("repo", ""), r.get("file_path", "")
            if (repo, fp, c) in done:
                continue
            # ПЕРЕОРИЕНТАЦИЯ: не тратим суд Стратега (13с/шт) на шум (фикстуры сканеров,
            # вендоренные либы, env-шаблоны) — они попадают в raw-CONFIRMED, но не в чистый
            # корпус. Отсекаем на гейте тем же фильтром, что и сборщик корпуса. Урок a3:
            # 34 из 47 сырых = SQLi-фикстуры сканеров → впустую судились.
            if drop_noise and is_noise(repo, fp):
                noise_drop[c] += 1
                continue
            if seen_repo[c].get(repo, 0) >= max_per_repo:
                continue
            seen_repo[c][repo] = seen_repo[c].get(repo, 0) + 1
            cands.append({"repo": repo, "file_path": fp, "class": c, "row": r})
            if sum(1 for x in cands if x["class"] == c) >= per_class:
                break
    print(f"  гончая: просканировано {scanned} строк -> {len(cands)} кандидатов "
          f"(по классам: { {c: sum(1 for x in cands if x['class']==c) for c in classes} })", flush=True)
    if drop_noise:
        print(f"  гейт-фильтр шума отсёк (до Стратега): { {c: n for c, n in noise_drop.items() if n} }",
              flush=True)
    return cands


def build_bundle(repo, fp, row):
    """K1+K2 контекст (локальный gh). Фолбэк на content пула, если gh пусто."""
    b = k2.build_bundle(repo, fp)
    env = k1.collect(repo, fp)
    if not b.get("target_code"):
        b["target_code"] = row.get("content_redacted", "")
    return k2.bundle_text(b) + "\n\n=== ОКРУЖЕНИЕ ===\n" + env.get("context_summary", "")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-per-class", type=int, default=60)
    ap.add_argument("--max-per-repo", type=int, default=2)
    ap.add_argument("--classes", help="через запятую (default все 11)")
    ap.add_argument("--strateg-url", default="http://127.0.0.1:8901")
    ap.add_argument("--verifier-url", default="http://127.0.0.1:8900")
    ap.add_argument("--rank", action="store_true",
                    help="re-ranker A∩B: приоритет vibe∩LLM-кандидатов вместо slepого shuffle")
    ap.add_argument("--drop-noise", action="store_true",
                    help="отсекать шум (фикстуры сканеров/вендор/env-шаблоны) на гейте, до суда Стратега")
    ap.add_argument("--judge-tag", default="strateg-32b",
                    help="линидж-маркер судьи в метках/трейсах (Линия B: 'deepseek')")
    ap.add_argument("--labels", default=None,
                    help="переопределить файл меток (Линия B: свой файл, чтобы не драться за один)")
    ap.add_argument("--traces", default=None, help="переопределить файл трейсов Стратега")
    ap.add_argument("--neg-traces", default=None,
                    help="переопределить файл негатив-трейсов (Линия B: свой, чтобы не драться)")
    ap.add_argument("--extra-done", default="",
                    help="доп. файлы меток через запятую в done-set (Линия B грузит метки Линии A)")
    args = ap.parse_args()
    classes = args.classes.split(",") if args.classes else list(CLASS_TO_DET)

    # Линия B: свои файлы вывода (раздельная запись) + учёт done-set другой линии.
    global LABELS, TRACES, NEG_TRACES
    if args.labels:
        LABELS = Path(args.labels); LABELS.parent.mkdir(parents=True, exist_ok=True)
    if args.traces:
        TRACES = Path(args.traces); TRACES.parent.mkdir(parents=True, exist_ok=True)
    if args.neg_traces:
        NEG_TRACES = Path(args.neg_traces); NEG_TRACES.parent.mkdir(parents=True, exist_ok=True)
    extra_done = [p.strip() for p in args.extra_done.split(",") if p.strip()]

    # health-чек эндпоинтов (локальные модели, не прокси)
    for name, url in (("Стратег-32B", args.strateg_url), ("Верификатор-8B", args.verifier_url)):
        try:
            urllib.request.urlopen(url.rstrip("/") + "/health", timeout=10).read()
            print(f"  {name}: {url} OK", flush=True)
        except Exception as e:
            sys.exit(f"НЕТ связи с {name} ({url}): {e}. Подними туннель/эндпоинт.")

    done = load_done(extra_done)
    print(f">>> RECALL-POOL: классы={len(classes)}, судья={args.judge_tag}, "
          f"уже обработано {len(done)} (+{len(extra_done)} внешних файлов done)", flush=True)
    print(">>> [1/4] 🐕 Гончая-recall-гейт по сырому пулу...", flush=True)
    cands = stage_hound(args.max_per_class, classes, args.max_per_repo, done,
                        rank=args.rank, drop_noise=args.drop_noise)
    if not cands:
        print("нет новых кандидатов (всё обработано).")
        return

    lf = open(LABELS, "a", encoding="utf-8")
    tf = open(TRACES, "a", encoding="utf-8")
    nf = open(NEG_TRACES, "a", encoding="utf-8")
    n = len(cands)
    conf = ref = unc = skip = err = traces = negs = 0
    t_start = time.time()
    for i, h in enumerate(cands, 1):
        repo, fp, cls, row = h["repo"], h["file_path"], h["class"], h["row"]
        try:
            bundle = build_bundle(repo, fp, row)                       # 2) Контекст (K1+K2)
            sj = post(args.strateg_url, "/judge", {"class": cls, "bundle": bundle})  # 3) Стратег
        except Exception as e:
            err += 1
            print(f"[{i}/{n}] {cls:20} ERR ctx/strateg: {str(e)[:60]}", flush=True)
            continue
        rec = {"repo": repo, "file_path": fp, "class": cls, "judge": args.judge_tag,
               "strateg_vuln": sj.get("vuln"), "strateg_sev": sj.get("severity", ""),
               "strateg_reason": sj.get("reason", ""), "attack_chain": sj.get("attack_chain", [])}
        if sj.get("vuln"):
            try:
                vj = post(args.verifier_url, "/verify", {"class": cls, "bundle": bundle})  # 4) Верификатор
            except Exception as e:
                vj = {"verdict": "UNCERTAIN", "reason": f"verifier ERR {str(e)[:40]}"}
            rec["verifier_verdict"] = vj.get("verdict", "UNCERTAIN")
            rec["verifier_reason"] = vj.get("reason", "")
            rec["agree"] = (vj.get("verdict") == "CONFIRMED")
            if vj.get("verdict") == "CONFIRMED":
                conf += 1
                # анти-коллапс: трейс Стратега в обучающий корпус ТОЛЬКО при независимом подтверждении
                if rec["attack_chain"]:
                    tf.write(json.dumps({"repo": repo, "file_path": fp, "class": cls,
                                         "bundle": bundle[:12000], "severity": rec["strateg_sev"],
                                         "reason": rec["strateg_reason"], "attack_chain": rec["attack_chain"],
                                         "judge": args.judge_tag,
                                         "confirmed_by": "verifier-8b"}, ensure_ascii=False) + "\n")
                    tf.flush(); traces += 1
            elif vj.get("verdict") == "REFUTED":
                ref += 1
                # баланс корпуса: bundle, что Стратег счёл vuln, а независимый Верификатор ОПРОВЕРГ →
                # чистый негатив vuln=false (reason Верификатора = почему не уязвимость). Против коллапса.
                nf.write(json.dumps({"repo": repo, "file_path": fp, "class": cls,
                                     "bundle": bundle[:12000], "vuln": False,
                                     "reason": rec["verifier_reason"], "judge": args.judge_tag,
                                     "refuted_by": "verifier-8b"}, ensure_ascii=False) + "\n")
                nf.flush(); negs += 1
            else:
                unc += 1
        else:
            rec["verifier_verdict"] = "SKIP(strateg=safe)"
            skip += 1
        lf.write(json.dumps(rec, ensure_ascii=False) + "\n"); lf.flush()
        if i % 10 == 0 or i == n:
            el = time.time() - t_start
            print(f"[{i}/{n}] {cls:20} S={'V' if sj.get('vuln') else '.'} -> "
                  f"{rec['verifier_verdict']:22} | CONF {conf} REF {ref} UNC {unc} SKIP {skip} ERR {err} "
                  f"| трейсов {traces} | {el/i:.1f}с/шт", flush=True)
    lf.close(); tf.close(); nf.close()
    print(f"\n=== RECALL-POOL ИТОГ ===")
    print(f"обработано {n} | CONFIRMED {conf} · REFUTED {ref} · UNCERTAIN {unc} · "
          f"SKIP(safe) {skip} · ERR {err}")
    print(f"attack-chain трейсов (независимо подтверждённых) -> {traces}")
    print(f"негатив-трейсов (REFUTED, vuln=false) -> {negs}")
    print(f"метки -> {LABELS}\nтрейсы Стратега -> {TRACES}\nнегативы -> {NEG_TRACES}")


if __name__ == "__main__":
    main()
