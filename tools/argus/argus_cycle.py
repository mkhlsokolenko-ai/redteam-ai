#!/usr/bin/env python3
"""
Red Team AI — 👁 АРГУС / CYCLE: ЕЖЕНЕДЕЛЬНЫЙ оркестратор маховика с EVAL-ГЕЙТОМ.

Каденс (решение пользователя): harvest копит находки НЕПРЕРЫВНО, а ретрейн-цикл — РАЗ В НЕДЕЛЮ.
Дневной срез слишком тонкий (не двигает реальную метрику — см. урок синтетик); за неделю
накапливается КОНКРЕТНЫЙ батч реальных находок → батч сытнее, выхлоп выше, ретрейн осмысленнее.
Порог `--min-new`: если за период накопилось мало позитивов — цикл пропускает ретрейн (ждёт).

Замыкает петлю ценности БЕЗОПАСНО. Стадии:
  1) GATHER   — собрать новые позитивы: Аргус-confirmed (argus_harvest) + Мутант-gold
                (mutant_exec) → конвертнуть в surface-формат (messages).
  2) MERGE    — влить в корпус поверх base-train (дедуп по code-hash; АНТИ-УТЕЧКА: код,
                попавший в val, НЕ идёт в train) → new_train.jsonl.
  3) RETRAIN  — train_hound_surface.py на new_train → КАНДИДАТ-адаптер (recipe v3.1.1:
                epochs 2, r16, α32 — точный ablation, меняются только данные).
  4) EVAL-ГЕЙТ — bench_hound.py КАНДИДАТА и ТЕКУЩЕГО прод-адаптера на РЕАЛЬНОМ held-out.
  5) PROMOTE/ROLLBACK — промоушен ТОЛЬКО если candidate.macro_F1 >= prod.macro_F1 (durable
                правило: синтетик завышает, реал-гейт ловит регресс). Иначе откат (прод не тронут).
                Любое решение — в лог. LoRA-своп дёшев → откат мгновенный.

БЕЗ eval-гейта адаптеры НЕ выкатываются (правило проверено: мутант-ретрейн 0.733<0.752 был бы
промоутнут вслепую). Запускать ночью (данные копятся днём Аргусом/Мутантом).

Запуск (на боксе, где лежит data/training):
  HOUND_BASE=Qwen/Qwen2.5-Coder-3B-Instruct \
  py tools/argus/argus_cycle.py \
     --confirmed data/argus/confirmed_seeds.jsonl --mutant data/mutant/mutant_gold.jsonl \
     --heldout data/bench/heldout_ALL.bench.jsonl \
     --prod-adapter data/models/hound-surface-adapter-v312ds \
     --base-train data/training/surface_train.jsonl --base-val data/training/surface_val.jsonl
"""
from __future__ import annotations
import argparse, hashlib, json, os, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable


def log(logf, msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    print(line, flush=True)
    with open(logf, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def code_hash(code):
    return hashlib.sha256((code or "").encode("utf-8", "replace")).hexdigest()[:16]


def read_jsonl(p):
    if not p or not os.path.exists(p):
        return []
    return [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]


def sniff_system(base_train):
    """взять system-промпт из base-train, чтобы новые записи были формат-идентичны."""
    for r in read_jsonl(base_train):
        for m in r.get("messages", []):
            if m.get("role") == "system":
                return m["content"]
    return ("Ты — детектор ПОВЕРХНОСТИ уязвимостей. По фрагменту определи классы уязвимой "
            "поверхности. Ответ строго JSON: {\"classes\": [<список или пусто>]}.")


def to_surface_record(system, code, classes):
    return {"messages": [
        {"role": "system", "content": system},
        {"role": "user", "content": code},
        {"role": "assistant", "content": json.dumps({"classes": classes}, ensure_ascii=False)}]}


def macro_f1(bench_out):
    try:
        return json.load(open(bench_out, encoding="utf-8")).get("macro_F1_all", 0.0)
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirmed", default="data/argus/confirmed_seeds.jsonl", help="Аргус real-seeds")
    ap.add_argument("--mutant", default="data/mutant/mutant_gold.jsonl", help="Мутант lineage-gold")
    ap.add_argument("--heldout", required=True, help="РЕАЛЬНЫЙ held-out для eval-гейта")
    ap.add_argument("--prod-adapter", required=True, help="текущий прод-адаптер (эталон гейта)")
    ap.add_argument("--base-train", default="data/training/surface_train.jsonl")
    ap.add_argument("--base-val", default="data/training/surface_val.jsonl")
    ap.add_argument("--workdir", default="data/argus/cycle")
    ap.add_argument("--epochs", type=float, default=2)
    ap.add_argument("--lora-r", type=int, default=16)
    ap.add_argument("--lora-alpha", type=int, default=32)
    ap.add_argument("--margin", type=float, default=0.0, help="candidate ≥ prod + margin для промоушена")
    ap.add_argument("--min-new", type=int, default=40, help="мин. новых позитивов за неделю для ретрейна "
                    "(меньше → пропуск: тонкий срез не двигает метрику, ждём следующей недели)")
    ap.add_argument("--promote", action="store_true", help="реально промоутить (иначе dry-run гейта)")
    a = ap.parse_args()

    wd = Path(a.workdir); wd.mkdir(parents=True, exist_ok=True)
    logf = wd / "argus_cycle.log"
    log(logf, f"=== ЦИКЛ СТАРТ (promote={a.promote}) ===")

    # 1) GATHER
    system = sniff_system(a.base_train)
    val_hashes = {code_hash(m["content"]) for r in read_jsonl(a.base_val)
                  for m in r.get("messages", []) if m.get("role") == "user"}
    base_train = read_jsonl(a.base_train)
    base_hashes = {code_hash(m["content"]) for r in base_train
                   for m in r.get("messages", []) if m.get("role") == "user"}
    new_recs, added, skip_leak, skip_dup = [], 0, 0, 0
    for src in (a.confirmed, a.mutant):
        for r in read_jsonl(src):
            code = r.get("code", "")
            classes = r.get("classes") or ([r["cls"]] if r.get("cls") else [r.get("weak_class")])
            classes = [c for c in classes if c]
            if not code or not classes:
                continue
            h = code_hash(code)
            if h in val_hashes:
                skip_leak += 1; continue          # АНТИ-УТЕЧКА: не тащить val-код в train
            if h in base_hashes:
                skip_dup += 1; continue
            base_hashes.add(h)
            new_recs.append(to_surface_record(system, code, classes)); added += 1
    log(logf, f"[1/5] GATHER: +{added} новых позитивов (утечка-скип {skip_leak}, дубль-скип {skip_dup})")
    if added < a.min_new:
        log(logf, f"накоплено {added} < порога --min-new {a.min_new}: тонкий срез не двигает метрику "
                  f"→ ретрейн ПРОПУЩЕН, ждём следующей недели (harvest продолжает копить)"); return

    # 2) MERGE
    new_train = wd / "surface_train.aug.jsonl"
    with open(new_train, "w", encoding="utf-8") as f:
        for r in base_train + new_recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    log(logf, f"[2/5] MERGE: корпус {len(base_train)}+{added}={len(base_train)+added} → {new_train.name}")

    # 3) RETRAIN
    cand = wd / "candidate-adapter"
    cmd = [PY, str(ROOT / "tools" / "training" / "train_hound_surface.py"),
           "--train", str(new_train), "--val", a.base_val, "--out", str(cand),
           "--eval-out", str(wd / "candidate-eval-surface.json"),
           "--epochs", str(a.epochs), "--lora-r", str(a.lora_r), "--lora-alpha", str(a.lora_alpha)]
    log(logf, f"[3/5] RETRAIN: {' '.join(cmd)}")
    if subprocess.run(cmd).returncode != 0:
        log(logf, "RETRAIN FAILED — откат (прод не тронут)"); sys.exit(1)

    # 4) EVAL-ГЕЙТ на РЕАЛЬНОМ held-out
    def bench(adapter, tag):
        out = wd / f"bench_{tag}.json"
        r = subprocess.run([PY, str(ROOT / "tools" / "bench" / "bench_hound.py"),
                            "--adapter", str(adapter), "--eval", a.heldout,
                            "--tag", tag, "--out", str(out)])
        return macro_f1(out) if r.returncode == 0 else None
    cand_f1 = bench(cand, "candidate")
    prod_f1 = bench(a.prod_adapter, "prod")
    log(logf, f"[4/5] EVAL-ГЕЙТ (held-out): candidate macroF1={cand_f1}  prod macroF1={prod_f1}")
    if cand_f1 is None or prod_f1 is None:
        log(logf, "бенч не дал цифру — откат"); sys.exit(1)

    # 5) PROMOTE / ROLLBACK
    if cand_f1 >= prod_f1 + a.margin:
        if a.promote:
            import shutil
            bak = Path(str(a.prod_adapter) + f".bak-{int(time.time())}")
            shutil.move(a.prod_adapter, bak)
            shutil.copytree(cand, a.prod_adapter)
            log(logf, f"[5/5] ✅ PROMOTE: candidate {cand_f1} ≥ prod {prod_f1} → выкачен. "
                      f"прежний прод → {bak.name} (откат: вернуть каталог назад)")
        else:
            log(logf, f"[5/5] ✅ ПРОШЁЛ ГЕЙТ (dry-run): candidate {cand_f1} ≥ prod {prod_f1}. "
                      f"Промоушен: перезапусти с --promote")
    else:
        log(logf, f"[5/5] ⛔ ROLLBACK: candidate {cand_f1} < prod {prod_f1}+{a.margin} → прод НЕ тронут "
                  f"(правило маховика сработало — регресс не выкачен)")
    log(logf, "=== ЦИКЛ КОНЕЦ ===")


if __name__ == "__main__":
    main()
