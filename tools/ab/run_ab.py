#!/usr/bin/env python3
"""
Red Team AI — A/B: ценность recall-слоя (Гончая) поверх регекса.

Плечи (Стратег судит КАЖДЫЙ кейс один раз, отличается только гейт):
  A  регекс -> Стратег : кейс идёт к Стратегу, только если сработал детектор
  B  всё    -> Стратег : кейс всегда идёт к Стратегу (потолок recall)
  C  Гончая -> Стратег : ПОЗЖЕ, когда доедет surface-адаптер (--hound preds.jsonl)

Метрики: recall (по vuln), precision (FP на benign), и главное —
recall на EVASIVE-подмножестве (regex_expected=miss): зазор B−A тут = максимум,
который вообще может дать Гончая.

Стратег = RouterAI (OpenAI-совместимый). Ключ из env ROUTERAI_API_KEY.
Запуск:
  ROUTERAI_API_KEY=... py tools/ab/run_ab.py
Выход: data/ab_test/ab_results.json  (+ печать таблицы)
"""
from __future__ import annotations
import json, os, sys, time, urllib.request, urllib.error, collections
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "training"))
import build_surface_dataset as bsd   # переиспользуем ТЕ ЖЕ детекторы, что и surface-датасет

CORPUS = ROOT / "data" / "ab_test" / "corpus.jsonl"
OUT = ROOT / "data" / "ab_test" / "ab_results.json"
CACHE = ROOT / "data" / "ab_test" / "strateg_cache.json"

BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

STRATEG_SYS = (
    "Ты — Стратег, старший AppSec-аналитик по vibe-coded приложениям. Тебе дают фрагмент кода "
    "(иногда несколько файлов через маркеры '==== file: ... ===='). Реши, есть ли РЕАЛЬНАЯ "
    "эксплуатируемая уязвимость. Рассуждай по потоку данных и по ЦЕПОЧКАМ между файлами. "
    "Особое внимание: (1) утечка ЧУВСТВИТЕЛЬНЫХ данных/PII во внешние сервисы (embeddings, "
    "vector-БД, облако); (2) доступ к чужому объекту при НЕДОСТАТОЧНОЙ (а не отсутствующей) "
    "проверке — есть auth, но нет проверки владения; (3) SSRF, где ввод юзера доходит до URL "
    "через индирекцию; (4) credential-цепочки: открытая таблица/эндпоинт отдаёт секрет/токен, "
    "который в другом месте принимается как аутентификация -> захват аккаунта; (5) ingest без "
    "реальной auth. Наличие ключевых слов само по себе НЕ уязвимость — если данные публичны, "
    "доступ scoped, хост в allowlist или запрос параметризован, ответь vuln=false. "
    "Ответ строго JSON: {\"vuln\": true|false, \"cls\": \"<класс>\", \"severity\": "
    "\"critical|high|medium|low\", \"reason\": \"<кратко, при цепочке — опиши её>\"}."
)


def regex_fired(code: str) -> list[str]:
    r = {"content_redacted": code}
    return [c for c, det in bsd.SURFACE.items() if bsd._safe(det, r)]


def strateg(code: str, cache: dict) -> dict:
    h = str(hash(code))
    if h in cache:
        return cache[h]
    body = json.dumps({
        "model": MODEL, "temperature": 0,
        "messages": [{"role": "system", "content": STRATEG_SYS},
                     {"role": "user", "content": code[:6000]}],
    }).encode("utf-8")
    req = urllib.request.Request(BASE + "/chat/completions", data=body, headers={
        "Authorization": "Bearer " + KEY, "Content-Type": "application/json"})
    last = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                data = json.loads(resp.read())
            txt = data["choices"][0]["message"]["content"]
            s = txt.find("{"); e = txt.rfind("}")
            verdict = json.loads(txt[s:e + 1])
            verdict = {"vuln": bool(verdict.get("vuln")), "cls": verdict.get("cls", ""),
                       "severity": verdict.get("severity", ""), "reason": verdict.get("reason", "")}
            cache[h] = verdict
            CACHE.write_text(json.dumps(cache, ensure_ascii=False), encoding="utf-8")
            return verdict
        except Exception as ex:            # noqa
            last = ex
            time.sleep(3 * (attempt + 1))
    print(f"  !! Стратег не ответил: {last}")
    return {"vuln": False, "cls": "", "severity": "", "reason": f"ERROR {last}"}


def main():
    if not KEY:
        print("НЕТ ROUTERAI_API_KEY в env — прерываю.", file=sys.stderr); sys.exit(2)
    cases = [json.loads(l) for l in CORPUS.open(encoding="utf-8")]
    cache = json.loads(CACHE.read_text(encoding="utf-8")) if CACHE.exists() else {}

    rows = []
    for i, c in enumerate(cases, 1):
        fired = regex_fired(c["code"])
        v = strateg(c["code"], cache)
        rows.append({**{k: c[k] for k in ("id", "cls", "label", "regex_expected", "chain")},
                     "regex_fired": fired, "regex_hit": bool(fired),
                     "strateg_vuln": v["vuln"], "strateg_sev": v["severity"],
                     "strateg_reason": v["reason"]})
        mark = "V" if c["label"] == "vuln" else "b"
        print(f"[{i:2}/{len(cases)}] {mark} {c['id']:28} regex={'HIT ' if fired else 'miss'} "
              f"strateg={'VULN' if v['vuln'] else 'safe'}({v['severity'][:4]})")

    # ── метрики ──
    def arm_pred(row, arm):
        if arm == "A":   # регекс-гейт
            return row["regex_hit"] and row["strateg_vuln"]
        return row["strateg_vuln"]      # B: всё->Стратег

    def metrics(rows, arm, subset=None):
        rs = [r for r in rows if subset is None or subset(r)]
        vuln = [r for r in rs if r["label"] == "vuln"]
        benign = [r for r in rs if r["label"] == "benign"]
        tp = sum(1 for r in vuln if arm_pred(r, arm))
        fp = sum(1 for r in benign if arm_pred(r, arm))
        rec = tp / len(vuln) if vuln else None
        prec = tp / (tp + fp) if (tp + fp) else None
        return {"tp": tp, "vuln_n": len(vuln), "fp": fp, "benign_n": len(benign),
                "recall": rec, "precision": prec}

    report = {}
    for arm in ("A", "B"):
        report[arm] = {
            "all": metrics(rows, arm),
            "evasive_vuln": metrics(rows, arm, lambda r: r["regex_expected"] == "miss" and r["label"] == "vuln"),
            "canonical_vuln": metrics(rows, arm, lambda r: r["regex_expected"] == "hit" and r["label"] == "vuln"),
            "chain": metrics(rows, arm, lambda r: r["chain"]),
        }

    OUT.write_text(json.dumps({"rows": rows, "report": report}, ensure_ascii=False, indent=2), encoding="utf-8")

    def fmt(m):
        r = "-" if m["recall"] is None else f"{m['recall']:.2f}"
        p = "-" if m["precision"] is None else f"{m['precision']:.2f}"
        return f"recall {r} ({m['tp']}/{m['vuln_n']})  precision {p} (FP {m['fp']}/{m['benign_n']})"

    print("\n" + "=" * 72)
    print("A  регекс->Стратег (текущий пайплайн)")
    print("   всё      :", fmt(report["A"]["all"]))
    print("   canonical:", fmt(report["A"]["canonical_vuln"]))
    print("   EVASIVE  :", fmt(report["A"]["evasive_vuln"]))
    print("   chain    :", fmt(report["A"]["chain"]))
    print("B  всё->Стратег (потолок recall)")
    print("   всё      :", fmt(report["B"]["all"]))
    print("   canonical:", fmt(report["B"]["canonical_vuln"]))
    print("   EVASIVE  :", fmt(report["B"]["evasive_vuln"]))
    print("   chain    :", fmt(report["B"]["chain"]))
    ra = report["A"]["evasive_vuln"]["recall"] or 0
    rb = report["B"]["evasive_vuln"]["recall"] or 0
    print("\nЗАЗОР B−A на EVASIVE =", f"{rb - ra:+.2f}",
          "= максимум, который может дать Гончая (recall-слой).")
    print("Стратег-FP на benign (B):", report["B"]["all"]["fp"], "из", report["B"]["all"]["benign_n"],
          "-> цена «слать всё» без гейта.")
    print("Результаты ->", OUT)


if __name__ == "__main__":
    main()
