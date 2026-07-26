#!/usr/bin/env python3
"""
Red Team AI — БОЕВОЙ КАСКАД: Гончая → Контекст → Стратег → Верификатор.

Единая точка входа для прогона по репозиторию (по хиту → полный конвейер). Правовая
граница §0: read-only статика по публичному коду — легально. Живой PoC (E5) НЕ здесь.

Стадии:
  1) 🐕 ГОНЧАЯ (recall-поверхность). Прокси = детекторы coverage_scan (быстрый локальный
     recall-гейт). Боевой апгрейд — обученная surface-Гончая 3B (hound-surface-adapter).
  2) 🔭 КОНТЕКСТ (K1 collect_env + K2 dataflow_bundle) — окружение + поток данных по репо.
  3) 🧠 СТРАТЕГ (deepseek-chat, прокси Qwen-32B) — судит связку «поверхность+окружение».
  4) ⚔️ ВЕРИФИКАТОР (наш дообученный Qwen-8B; прокси qwen3-8b) — статический confirm/refute
     с цитатами. CONFIRMED/REFUTED идут в отчёт; UNCERTAIN → на E5 (живой PoC) / человека.

Вход:  --repo owner/name [--max-files N] [--classes c1,c5,...]
Выход: data/cascade/<repo>_findings.json + сводка
Ключ:  env ROUTERAI_API_KEY. gh (для дерева/файлов репо).
Запуск: ROUTERAI_API_KEY=... py tools/cascade/run_cascade.py --repo owner/name
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
sys.path.insert(0, str(ROOT / "tools" / "context"))
import coverage_scan as cs
import collect_env as k1
import dataflow_bundle as k2

OUTDIR = ROOT / "data" / "cascade"
BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
STRATEG_MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")
VERIFIER_MODEL = os.environ.get("VERIFIER_MODEL", "qwen/qwen3-8b")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

# расширения кода, которые сканируем (детекторы заточены под vibe-стек)
CODE_EXT = re.compile(r"\.(ts|tsx|js|jsx|mjs|py|sql|svelte|vue)$", re.I)
# id детектора -> класс каскада
DET_CLASS = {d[0]: d[0].split("_")[0].lower() + "_" + "_".join(d[0].split("_")[1:]).lower()
             for d in cs.DETECTORS}


def llm(model, system, user, cache, timeout=90):
    h = hashlib.sha256((model + "||" + system + "||" + user).encode("utf-8", "replace")).hexdigest()[:16]
    if h in cache:
        return cache[h]
    body = json.dumps({"model": model, "temperature": 0,
                       "messages": [{"role": "system", "content": system},
                                    {"role": "user", "content": user[:14000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY,
                                          "Content-Type": "application/json"})
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            cache[h] = txt
            return txt
        except Exception:
            time.sleep(3 * (a + 1))
    return ""


def verify_remote(url, cls, bundle, timeout=120):
    """Наш дообученный верификатор (POST /verify на clare через SSH-туннель)."""
    body = json.dumps({"class": cls, "bundle": bundle[:12000]}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/verify", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"verdict": "UNCERTAIN", "reason": f"verifier ERR {e}"}


def parse_json(txt):
    s, e = txt.find("{"), txt.rfind("}")
    if s < 0:
        return {}
    try:
        return json.loads(txt[s:e + 1])
    except Exception:
        return {}


STRATEG_SYS = (
    "Ты — Стратег AppSec. Дана связка: код + окружение (K1) + звенья потока (K2). Класс-"
    "кандидат: {cls}. Реально ли это уязвимость данного класса С УЧЁТОМ окружения (cross-file "
    "защиты, auth, noindex, шифрование, проверка владельца, egress)? Ответ строго JSON: "
    "{{\"vuln\": true|false, \"severity\": \"critical|high|medium|low\", \"reason\": \"<кратко>\"}}.")
VERIFIER_SYS = (
    "Ты — независимый верификатор. Дан код+поток+окружение. Класс: {cls}. Подтверди или "
    "опровергни уязвимость СТАТИЧЕСКИ, опираясь ТОЛЬКО на код. Ответ строго JSON: "
    "{{\"verdict\": \"CONFIRMED|REFUTED|UNCERTAIN\", \"reason\": \"<со ссылкой на код>\"}}.")


# эвристика security-tooling: файл САМ детектирует/генерит паттерны уязвимостей
# (наш скрапер/детектор/синтетик-генератор). Упоминание паттерна там ≠ уязвимость.
# Фикс FP из боевого прогона (source_candidates.py, generate_synthetic.py).
SECTOOL_RX = re.compile(
    r"re\.compile|RX_[A-Z]|def det_|DETECTORS|vuln_type|synthetic|payload|"
    r"security.?scan|vulnerab|GitHub Search|dataset|fingerprint", re.I)


def is_security_tooling(path, code):
    p = path.lower()
    if any(s in p for s in ("scan", "detect", "synthetic", "sourc", "/tools/", "coverage")):
        return True
    # плотность security-сигнатур как строк/regex (не боевой код, а мета-код)
    return len(SECTOOL_RX.findall(code or "")) >= 4


def stage_hound(repo, paths):
    """Гончая-прокси: детекторы coverage_scan по файлам репо -> кандидаты {file,class}."""
    hits = []
    for p in paths:
        if not CODE_EXT.search(p):
            continue
        code = k1.fetch(repo, p)
        if not code:
            continue
        rec = {"repo": repo, "file_path": p, "content_redacted": code,
               "language": "python" if p.endswith(".py") else "typescript"}
        for did, value, name, fn in cs.DETECTORS:
            if value in ("SAFE", "LOW"):
                continue  # recall-гейт только по HIGH-поверхности
            try:
                if fn(rec):
                    hits.append({"file_path": p, "det": did, "class": DET_CLASS[did]})
            except Exception:
                pass
    return hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True, help="owner/name")
    ap.add_argument("--max-files", type=int, default=400)
    ap.add_argument("--max-cand", type=int, default=40, help="сколько кандидатов вести до Стратега")
    ap.add_argument("--verifier-url", help="URL нашего дообученного верификатора (POST /verify). "
                    "Если задан — стадия 4 идёт туда, иначе базовый qwen через RouterAI.")
    args = ap.parse_args()
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")
    OUTDIR.mkdir(parents=True, exist_ok=True)
    repo = args.repo
    cache = {}

    print(f"=== БОЕВОЙ КАСКАД по {repo} ===", flush=True)
    tree = k1.repo_tree(repo)[:args.max_files]
    print(f"[1/4] 🐕 Гончая: скан {len(tree)} файлов...", flush=True)
    hits = stage_hound(repo, tree)
    print(f"      поверхность: {len(hits)} хитов", flush=True)
    hits = hits[:args.max_cand]

    findings = []
    for i, h in enumerate(hits, 1):
        fp, cls = h["file_path"], h["class"]
        # 2) Контекст
        b = k2.build_bundle(repo, fp)
        env = k1.collect(repo, fp)
        bundle = k2.bundle_text(b) + "\n\n=== ОКРУЖЕНИЕ ===\n" + env.get("context_summary", "")
        # фикс мета-код FP: пометить security-tooling, чтобы судьи не путали "упоминает" vs "уязвим"
        if is_security_tooling(fp, b.get("target_code", "")):
            bundle += ("\n\n=== ВНИМАНИЕ ===\nЭто похоже на security-ИНСТРУМЕНТ (детектор/"
                       "сканер/генератор паттернов уязвимостей). Паттерн здесь может быть "
                       "СТРОКОЙ-ЗАПРОСОМ или СИДОМ, а не эксплуатируемой уязвимостью. Считай "
                       "уязвимостью ТОЛЬКО реальный эксплуатируемый поток, не упоминание паттерна.")
            rec_sectool = True
        else:
            rec_sectool = False
        # 3) Стратег
        sj = parse_json(llm(STRATEG_MODEL, STRATEG_SYS.format(cls=cls), bundle, cache))
        strateg_vuln = bool(sj.get("vuln"))
        rec = {"file_path": fp, "class": cls, "det": h["det"], "security_tooling": rec_sectool,
               "strateg_vuln": strateg_vuln, "strateg_sev": sj.get("severity", ""),
               "strateg_reason": sj.get("reason", "")}
        # 4) Верификатор — только по тем, где Стратег сказал vuln
        if strateg_vuln:
            if args.verifier_url:  # НАШ дообученный верификатор (эндпоинт на clare)
                vj = verify_remote(args.verifier_url, cls, bundle)
                rec["verifier_model"] = "finetuned-qwen8b"
            else:                  # прокси: базовый qwen через RouterAI
                vj = parse_json(llm(VERIFIER_MODEL, VERIFIER_SYS.format(cls=cls), bundle, cache))
                rec["verifier_model"] = VERIFIER_MODEL
            rec["verdict"] = vj.get("verdict", "UNCERTAIN")
            rec["verifier_reason"] = vj.get("reason", "")
        else:
            rec["verdict"] = "SKIP(strateg=safe)"
        findings.append(rec)
        print(f"[{i}/{len(hits)}] {cls:20} strateg={'V' if strateg_vuln else '.'} "
              f"-> {rec['verdict']}  {fp.split('/')[-1]}", flush=True)

    out = OUTDIR / (repo.replace("/", "__") + "_findings.json")
    out.write_text(json.dumps({"repo": repo, "findings": findings}, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    conf = sum(1 for f in findings if f["verdict"] == "CONFIRMED")
    unc = sum(1 for f in findings if f["verdict"] == "UNCERTAIN")
    ref = sum(1 for f in findings if f["verdict"] == "REFUTED")
    print(f"\n=== ИТОГ {repo} ===")
    print(f"поверхность {len(hits)} → Стратег-vuln {sum(1 for f in findings if f['strateg_vuln'])} → "
          f"CONFIRMED {conf} · UNCERTAIN {unc} (на E5/человека) · REFUTED {ref}")
    print(f"-> {out}")


if __name__ == "__main__":
    main()
