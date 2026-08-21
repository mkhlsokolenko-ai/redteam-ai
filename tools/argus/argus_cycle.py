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

# Слабые/целевые классы для накопления: низкий recall (по held-out) + supply-лимит (редки в природе).
# d3_rag_ingest/c2 исключены — они и так насыщены и доминируют harvest. Гейт --min-weak-new считает ТОЛЬКО эти.
WEAK_TARGET = {"a5_cmdi", "d5_sysprompt_leak", "b2_idor", "b1_missing_rls", "d2_ssrf", "b5_prompt_injection",
               "b7_agent_tools", "c1_embed_egress", "c5_public_share", "d4_insecure_output", "c3_cloud_misconfig",
               "b8_sandbox_escape", "a3_sqli"}

# КАНОНИЧНАЯ таксономия: 17 базовых + 2 РАСШИРЕНИЯ детектора (b5b_cot_forgery, openai-missing-moderation —
# реальные AI-native классы с harvest-покрытием 40/15). Остальной не-канон (rule-имена aws-*/iam-*/s3_*,
# опечатки r3_sqli/b6_*, mcp-*/gemini-*-generic) = ШУМ → дроп на входе GATHER + нормализация синонимов.
CANON = {"a3_sqli", "a5_cmdi", "b1_missing_rls", "b2_idor", "b2c_route_no_auth", "b3_service_role_client",
         "b5_prompt_injection", "b5b_cot_forgery", "b7_agent_tools", "b8_sandbox_escape", "c1_embed_egress",
         "c2_vector_egress", "c3_cloud_misconfig", "c5_public_share", "d2_ssrf", "d3_rag_ingest",
         "d4_insecure_output", "d5_sysprompt_leak", "openai-missing-moderation", "path_traversal"}
# нормализация синонимов/rule-id → канон (до фильтра): мусорные варианты сводим к классу
CANON_ALIAS = {"mcp-tool-poisoning-generic": "b7_agent_tools", "mistral-missing-moderation": "openai-missing-moderation",
               "gemini-missing-moderation": "openai-missing-moderation", "b6_service_role_client": "b3_service_role_client",
               "r3_sqli": "a3_sqli"}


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


def write_report(wd, **kw):
    """Машиночитаемый отчёт цикла — читает auto_rent_train (promoted/macro_before/macro_after/new_pos)."""
    kw.setdefault("ts", time.strftime("%Y-%m-%dT%H:%M:%S"))
    with open(Path(wd) / "last_report.json", "w", encoding="utf-8") as f:
        json.dump(kw, f, ensure_ascii=False, indent=2)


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
    ap.add_argument("--cap-per-class", type=int, default=0, help="Level-2 баланс: максимум новых позитивов "
                    "на класс (0=без капа). Против перекоса маховика (d3_rag_ingest доминирует, губит баланс).")
    ap.add_argument("--min-weak-new", type=int, default=0, help="НЕ ретрейнить, пока в СЛАБЫХ (supply-лимит/"
                    "низкий recall) классах не накоплено ≥N новых позитивов. Против размена на мелочь "
                    "(общий счёт врёт: d3 доминирует, а recall-пол — слабые классы). 0=выкл.")
    ap.add_argument("--cap-overrides", default="", help="Per-class кап-оверрайды 'cls=N,cls=N' поверх "
                    "--cap-per-class. Для КУРАЦИИ: жёстко режем вредные классы (по гейт-регрессии: d3/b8 "
                    "флудили и каннибализировали остальные), не трогая отзывчивые (b2_idor/d4).")
    ap.add_argument("--only-classes", default="", help="ДОЛИВ: учить ТОЛЬКО на harvest этих классов (whitelist), "
                    "остальное игнорировать. Для точечного долива выросших по гейту классов (d4/b2_idor/b1/b3).")
    ap.add_argument("--resume-adapter", default="", help="ДОЛИВ: дообучить СУЩЕСТВУЮЩИЙ адаптер (обычно прод) "
                    "вместо свежего LoRA — проброс в тренер. Пусто = свежий с базы.")
    ap.add_argument("--lr", type=float, default=2e-4, help="learning rate тренера (долив → ниже, напр. 5e-5).")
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
    import collections
    only_cls = {c.strip() for c in a.only_classes.split(",") if c.strip()}   # ДОЛИВ: whitelist (пусто=все)
    cap_ovr = {}                                  # 'cls=N,cls=N' → {cls:N} (курация: индивидуальный кап)
    for kv in (a.cap_overrides or "").split(","):
        if "=" in kv:
            k, v = kv.split("=", 1)
            try:
                cap_ovr[k.strip()] = int(v)
            except ValueError:
                pass
    new_recs, added, skip_leak, skip_dup, skip_cap, skip_noncanon = [], 0, 0, 0, 0, 0
    per_class = collections.Counter()
    for src in (a.confirmed, a.mutant):
        for r in read_jsonl(src):
            code = r.get("code", "")
            raw = r.get("classes") or ([r["cls"]] if r.get("cls") else [r.get("weak_class")])
            raw = [CANON_ALIAS.get(c, c) for c in (raw or [])]   # нормализация синонимов/rule-id → канон
            classes = [c for c in raw if c in CANON              # ЧИСТКА: только каноничные, мусор → дроп
                       and (not only_cls or c in only_cls)]      # ДОЛИВ: whitelist классов (если задан)
            if not code:
                continue
            if not classes:
                skip_noncanon += 1; continue      # был код, но класс(ы) вне таксономии → не учим
            h = code_hash(code)
            if h in val_hashes:
                skip_leak += 1; continue          # АНТИ-УТЕЧКА: не тащить val-код в train
            if h in base_hashes:
                skip_dup += 1; continue
            primary = classes[0]                  # Level-2 баланс: кап по основному классу
            cap = cap_ovr.get(primary, a.cap_per_class)   # КУРАЦИЯ: оверрайд вредного класса поверх общего капа
            if cap and per_class[primary] >= cap:
                skip_cap += 1; continue
            base_hashes.add(h); per_class[primary] += 1
            new_recs.append(to_surface_record(system, code, classes)); added += 1
    dist = dict(per_class.most_common())
    log(logf, f"[1/5] GATHER: +{added} новых (утечка {skip_leak}, дубль {skip_dup}, кап {skip_cap}, "
              f"не-канон {skip_noncanon} @cap={a.cap_per_class or '∞'} оверрайды={cap_ovr or '—'}) dist={dist}")
    if added < a.min_new:
        log(logf, f"накоплено {added} < порога --min-new {a.min_new}: тонкий срез не двигает метрику "
                  f"→ ретрейн ПРОПУЩЕН, ждём следующей недели (harvest продолжает копить)")
        write_report(wd, promoted=False, skipped=True, reason=f"added {added} < min_new {a.min_new}",
                     new_pos=added, dist=dist); return
    # WEAK-гейт: recall-пол = слабые классы (supply-лимит/низкий recall). Общий счёт врёт (d3 доминирует),
    # поэтому ждём накопления НЕ-d3 сигнала, а не размениваемся на инкремент из одного частого класса.
    weak_new = sum(v for c, v in per_class.items() if c in WEAK_TARGET)
    if a.min_weak_new and weak_new < a.min_weak_new:
        wk = {c: per_class.get(c, 0) for c in sorted(WEAK_TARGET)}
        log(logf, f"слабых-классов новых {weak_new} < порога --min-weak-new {a.min_weak_new} → ретрейн ПРОПУЩЕН "
                  f"(harvest/Мутант добивают дефицит). Покрытие слабых: {wk}")
        write_report(wd, promoted=False, skipped=True, reason=f"weak {weak_new} < min_weak_new {a.min_weak_new}",
                     new_pos=added, weak_new=weak_new, dist=dist, weak_cover=wk); return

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
           "--epochs", str(a.epochs), "--lora-r", str(a.lora_r), "--lora-alpha", str(a.lora_alpha),
           "--lr", str(a.lr)]
    if a.resume_adapter:                          # ДОЛИВ: продолжаем прод-адаптер (не свежий LoRA)
        cmd += ["--resume-adapter", a.resume_adapter]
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
        log(logf, "бенч не дал цифру — откат")
        write_report(wd, promoted=False, error="bench_failed", macro_before=prod_f1,
                     macro_after=cand_f1, new_pos=added, dist=dist); sys.exit(1)

    # 5) PROMOTE / ROLLBACK
    passed = cand_f1 >= prod_f1 + a.margin
    promoted = False
    if passed:
        if a.promote:
            import shutil
            bak = Path(str(a.prod_adapter) + f".bak-{int(time.time())}")
            shutil.move(a.prod_adapter, bak)
            shutil.copytree(cand, a.prod_adapter)
            promoted = True
            log(logf, f"[5/5] ✅ PROMOTE: candidate {cand_f1} ≥ prod {prod_f1} → выкачен. "
                      f"прежний прод → {bak.name} (откат: вернуть каталог назад)")
        else:
            log(logf, f"[5/5] ✅ ПРОШЁЛ ГЕЙТ (dry-run): candidate {cand_f1} ≥ prod {prod_f1}. "
                      f"Промоушен: перезапусти с --promote")
    else:
        log(logf, f"[5/5] ⛔ ROLLBACK: candidate {cand_f1} < prod {prod_f1}+{a.margin} → прод НЕ тронут "
                  f"(правило маховика сработало — регресс не выкачен)")
    write_report(wd, promoted=promoted, passed_gate=passed, macro_before=prod_f1, macro_after=cand_f1,
                 new_pos=added, cap_per_class=a.cap_per_class, dist=dist, dry_run=not a.promote)
    log(logf, "=== ЦИКЛ КОНЕЦ ===")


if __name__ == "__main__":
    main()
