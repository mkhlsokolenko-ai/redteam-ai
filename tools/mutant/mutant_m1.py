#!/usr/bin/env python3
"""
Red Team AI — 🧬 МУТАНТ M1+M2 (active-learning экспансия датасета).

Дизайн (Roadmap §Мутант, анти-коллапс §0.5):
  verified-сид (объективный) → deepseek генерит N ВАРИАНТ-сигнатур паттерна (evasive-формы,
  др. SDK/идиомы) → скан сэмпла пула: файлы, что базовый детектор ПРОПУСКАЕТ, но матчат
  вариант → кандидаты recall-gap → НЕЗАВИСИМАЯ проверка (deepseek+K1/K2, ≠ наш qwen-верификатор)
  → M2 yield-гейт (валидность %, НЕ число матчей) → confirmed в датасет (provisional, mutant).

Две мины (жёстко):
  1. Анти-коллапс: сид verified, проверка НЕЗАВИСИМОЙ моделью (deepseek != qwen-ученик).
  2. Валидность != распространённость: гейт по yield, не по числу совпадений.

Вход:  --class <cls> (сиды берём из layer2_bundles confirmed-vuln этого класса)
Выход: data/labeled/mutant_<cls>.jsonl (confirmed новые) + yield-отчёт
Ключ:  env ROUTERAI_API_KEY (deepseek)
Запуск: ROUTERAI_API_KEY=... py tools/mutant/mutant_m1.py --class c2_vector_egress --scan 1500
"""
from __future__ import annotations
import argparse, glob, hashlib, json, os, re, sys, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
sys.path.insert(0, str(ROOT / "tools" / "context"))
import coverage_scan as cs
import collect_env as k1
import dataflow_bundle as k2

L2 = ROOT / "data" / "labeled" / "layer2_bundles.jsonl"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")  # независимый верификатор
KEY = os.environ.get("ROUTERAI_API_KEY", "")
CACHE = ROOT / "data" / "ab_test" / "mutant_cache.json"

CLASS_TO_DET = {
    "c5_public_share": "C5_public_share_noindex", "b2c_route_no_auth": "B2c_route_no_auth",
    "c1_embed_egress": "C1_embed_egress", "c2_vector_egress": "C2_vector_egress",
    "d3_rag_ingest": "D3_rag_ingest", "b7_agent_tools": "B7_agent_tools",
    "d2_ssrf": "D2_ssrf", "a3_sqli": "A3_sqli", "b2_idor": "B2_idor_input_id",
    "d4_insecure_output": "D4_insecure_output", "d5_sysprompt_leak": "D5_sysprompt_leak",
}
DET_FN = {did: fn for did, _, _, fn in cs.DETECTORS}


def sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()[:16]


def llm(system, user, cache, timeout=90):
    h = sha(MODEL + "||" + system + "||" + user)
    if h in cache:
        return cache[h]
    body = json.dumps({"model": MODEL, "temperature": 0.2,
                       "messages": [{"role": "system", "content": system},
                                    {"role": "user", "content": user[:12000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY, "Content-Type": "application/json"})
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            cache[h] = txt
            CACHE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
            return txt
        except Exception:
            time.sleep(3 * (a + 1))
    return ""


MUT_SYS = (
    "Ты — эксперт по обнаружению уязвимостей класса {cls}. Дан verified-пример уязвимого кода. "
    "Сгенерируй 8 РАЗНЫХ ключевых сигнатур (идиомы/имена библиотек/вызовы), по которым та же "
    "уязвимость проявляется в ДРУГИХ формах, которые наивный регекс пропустит (другие SDK, "
    "обёртки, синонимы). Ответ строго JSON: {{\"signatures\": [\"<строка-идиома>\", ...]}}. "
    "Только конкретные подстроки кода (напр. имена функций/классов/импортов), не описания.")
VERIFY_SYS = (
    "Ты — независимый верификатор AppSec. Дан код + окружение. Проверяем КОНКРЕТНЫЙ класс: "
    "{cls}. Определи: (1) есть ли реальная уязвимость; (2) ОТНОСИТСЯ ли она ИМЕННО к классу "
    "{cls} (не к другому классу — секреты/SSRF/IDOR и т.п. НЕ считаются {cls}, если это не он). "
    "Засчитываем ТОЛЬКО если уязвимость реальна И именно класса {cls}. Ответ строго JSON: "
    "{{\"vuln\": true|false, \"is_this_class\": true|false, \"actual_class\": \"<что это на деле>\", "
    "\"reason\": \"<кратко>\"}}.")


def parse_json(txt):
    s, e = txt.find("{"), txt.rfind("}")
    try:
        return json.loads(txt[s:e + 1]) if s >= 0 else {}
    except Exception:
        return {}


def load_pool_sample(n):
    out = []
    for f in sorted(glob.glob(str(ROOT / "data" / "scraped" / "files*.jsonl"))):
        if "myrepos" in f:
            continue
        for line in open(f, encoding="utf-8"):
            try:
                out.append(json.loads(line))
            except Exception:
                pass
            if len(out) >= n:
                return out
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--class", dest="cls", required=True)
    ap.add_argument("--scan", type=int, default=1500, help="сэмпл пула для скана recall-gap")
    ap.add_argument("--max-cand", type=int, default=40, help="макс кандидатов на верификацию")
    ap.add_argument("--workers", type=int, default=5)
    args = ap.parse_args()
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")
    cls = args.cls
    det = DET_FN[CLASS_TO_DET[cls]]
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}

    # 1) verified-сиды: confirmed-vuln этого класса из Layer2
    seeds = [json.loads(l) for l in L2.open(encoding="utf-8")
             if l.strip() and json.loads(l)["class"] == cls and json.loads(l)["label"] == "vulnerable"]
    print(f">>> МУТАНТ M1 класс={cls}, verified-сидов={len(seeds)}, независ.верификатор={MODEL}", flush=True)
    if not seeds:
        sys.exit("нет verified-сидов")

    # 2) вариант-сигнатуры ПО КАЖДОМУ сиду отдельно (lineage: знаем родителя каждой сигнатуры)
    # маркер происхождения = seed_id (как маркированный белок в вакцине — прослеживаем родословную)
    def seed_id(s):
        return sha(s["repo"] + "::" + s["file_path"] + "::" + s["class"])
    sig2seed = {}  # сигнатура -> seed_id (родитель)
    for s in seeds[:3]:
        sid = seed_id(s)
        j = parse_json(llm(MUT_SYS.format(cls=cls), s.get("bundle_text", "")[:6000], cache))
        for x in j.get("signatures", []):
            x = x.strip()
            if 3 <= len(x) <= 60:
                sig2seed.setdefault(x, sid)  # первый сид-родитель сигнатуры
    sigs = list(sig2seed)
    print(f"    вариант-сигнатур: {len(sigs)} от {len(seeds[:3])} сидов -> {sigs[:8]}", flush=True)
    if not sigs:
        sys.exit("Мутант не сгенерил сигнатур")

    # 3) скан пула: файлы, что базовый детектор ПРОПУСКАЕТ, но матчат вариант (recall-gap)
    # для каждого кандидата фиксируем, КАКАЯ сигнатура и от КАКОГО сида его поймала (lineage)
    pool = load_pool_sample(args.scan)
    compiled = [(x, re.compile(re.escape(x), re.I), sig2seed[x]) for x in sigs]
    gap = []
    seen_repo = {}
    for r in pool:
        code = r.get("content_redacted", "")
        if not code:
            continue
        matched = next(((x, sid) for x, rx, sid in compiled if rx.search(code)), None)
        if not matched:
            continue
        try:
            if det(r):  # базовый детектор УЖЕ ловит -> не recall-gap
                continue
        except Exception:
            continue
        repo = r.get("repo", "")
        if seen_repo.get(repo, 0) >= 2:
            continue
        seen_repo[repo] = seen_repo.get(repo, 0) + 1
        r["_mut_sig"], r["_seed_id"] = matched  # маркер происхождения
        gap.append(r)
        if len(gap) >= args.max_cand:
            break
    print(f"    recall-gap кандидатов (детектор пропустил, вариант поймал): {len(gap)} из скана {len(pool)}", flush=True)
    if not gap:
        print("Мутант: recall-gap пуст (детектор уже покрывает варианты или их нет в сэмпле)")
        return

    # 4) НЕЗАВИСИМАЯ верификация (deepseek+K1/K2) — M2 yield-гейт
    def verify_one(r):
        repo, fp = r.get("repo", ""), r.get("file_path", "")
        try:
            b = k2.build_bundle(repo, fp)
            env = k1.collect(repo, fp)
            if not b["target_code"]:
                b["target_code"] = r.get("content_redacted", "")
            bundle = k2.bundle_text(b) + "\n\n=== ОКРУЖЕНИЕ ===\n" + env.get("context_summary", "")
            v = parse_json(llm(VERIFY_SYS.format(cls=cls), bundle, cache))
        except Exception:
            return None
        if not v:
            return None
        # class-consistency гейт: засчитываем vuln ТОЛЬКО если это ИМЕННО класс cls (не дрейф)
        is_class_vuln = bool(v.get("vuln")) and bool(v.get("is_this_class"))
        return {"repo": repo, "file_path": fp, "class": cls,
                "label": "vulnerable" if is_class_vuln else "safe",
                "verdict": "REAL" if is_class_vuln else "FP",
                "any_vuln": bool(v.get("vuln")), "actual_class": v.get("actual_class", ""),
                "justification": v.get("reason", ""), "bundle_text": bundle[:12000],
                "triage": "mutant-verified",
                # LINEAGE-метадата (маркер происхождения, как в вакцине): прослеживаем родословную
                "lineage": {"seed_id": r.get("_seed_id", ""), "mutation_sig": r.get("_mut_sig", ""),
                            "generation": 1, "seed_class": cls,
                            "drift": bool(v.get("vuln")) and not bool(v.get("is_this_class"))}}

    rows, vuln, anyv = [], 0, 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for fut in as_completed([ex.submit(verify_one, r) for r in gap]):
            row = fut.result()
            if row:
                rows.append(row)
                vuln += (row["label"] == "vulnerable")
                anyv += row.get("any_vuln", False)

    out = ROOT / "data" / "labeled" / f"mutant_{cls}.jsonl"
    out.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows), encoding="utf-8")
    yield_pct = (vuln / len(rows) * 100) if rows else 0
    drift = anyv - vuln  # уязвимо, но ДРУГОГО класса (дрейф сигнатур)
    # анализ дрейфа ПО сигнатурам (lineage): какие мутации ушли из класса -> в blocklist
    from collections import Counter
    drift_sigs = Counter(r["lineage"]["mutation_sig"] for r in rows
                         if r["lineage"]["drift"])
    good_sigs = Counter(r["lineage"]["mutation_sig"] for r in rows
                        if r["label"] == "vulnerable")
    print(f"\n=== МУТАНТ M2 yield-гейт (class-consistency + lineage) ===")
    print(f"recall-gap проверено: {len(rows)} | НОВЫХ {cls}-vuln: {vuln} | "
          f"дрейф (vuln но др.класс): {drift} | YIELD {yield_pct:.0f}% (валидность ПО КЛАССУ)")
    if good_sigs:
        print(f"продуктивные сигнатуры (within-class): {dict(good_sigs)}")
    if drift_sigs:
        print(f"дрейф-сигнатуры (в blocklist): {dict(drift_sigs.most_common(5))}")
    print(f"вывод: {'ВЫСОКИЙ class-yield -> M3 свип оправдан' if yield_pct >= 30 else 'низкий class-yield -> мутации дрейфуют из класса, не масштабировать'}")
    print(f"-> {out} (с lineage-метадатой: seed_id/mutation_sig/generation)")


if __name__ == "__main__":
    main()
