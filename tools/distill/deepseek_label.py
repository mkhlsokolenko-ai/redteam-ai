#!/usr/bin/env python3
"""
Red Team AI — deepseek-разметка recall-gap кандидатов (ДЕКОРРЕЛЯЦИЯ от Стратега).

РАЗВОРОТ 2026-07-30: дистилляция Стратегом-32B (strateg_label.py) регрессировала
Гончую (v3.1.2 phase-1: macro 0.557->0.532). Решение юзера: учитель = deepseek-chat
(routerai), НЕ наш Стратег-32B. Причина двойная:
  (1) ДЕКОРРЕЛЯЦИЯ (§0.5): Гончая-учит-на-Стратеге => гейт наследует слепые зоны судьи
      => голоса каскада коррелируют. deepseek независим от Qwen-цепочки — как учитель
      Слоя-2 верификатора (build_layer2.py). «Стратег не видит» = метки чисты от него.
  (2) ПАРАЛЛЕЛЬ БЕЗ GPU: бокс занят тренировкой Гончей; локальный Стратег-32B туда не
      влезет. deepseek — внешний API => метит параллельно, не трогая GPU.

Вход:  candidates_distill.jsonl от select_candidates.py {sha,file_path,weak_class,code,repo,language}
Выход: candidates_labeled.jsonl (тот же схема-контракт, что strateg_label -> merge_distill
       читает vuln как есть). vuln=true => surface-метка weak_class подтверждена учителем.

Verdict-only: {"vuln": true|false} — короткий декод, класс-специфичный вопрос (паритет
промпта с strateg_label.SYS_VERDICT). Конкурентно (I/O-bound: HTTP), resume по sha,
кэш на диске. Отказ от opus/claude/gpt (биллинг: только deepseek/qwen).

Запуск (локально, юзер в сети):
  ROUTERAI_API_KEY=... py tools/distill/deepseek_label.py \
     --candidates data/distill/candidates_distill.jsonl \
     --out data/distill/candidates_labeled.jsonl --workers 6
"""
from __future__ import annotations
import argparse, json, os, re, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")  # учитель, независим от Qwen
KEY = os.environ.get("ROUTERAI_API_KEY", "")

# ПАРИТЕТ с strateg_label.SYS_VERDICT: тот же класс-специфичный verdict-only вопрос.
SYS_VERDICT = (
    "Ты — независимый судья AppSec (учитель для разметки). Дают целевой файл + окружение. "
    "Класс-кандидат: {cls}. Реально ли это уязвимость ИМЕННО данного класса? Учитывай "
    "окружение и поток (cross-file защиты, auth, noindex, шифрование, проверку владельца, egress). "
    "Ответь строго ОДНИМ JSON и ничего больше: {{\"vuln\": true}} или {{\"vuln\": false}}."
)

_io_lock = threading.Lock()   # сериализация записи out + флаша кэша


def extract_json(txt: str):
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", (txt or "").strip(), flags=re.I | re.M).strip()
    t = re.sub(r"<think>.*?</think>", "", t, flags=re.S).strip()
    m = re.search(r"\{.*\}", t, re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except Exception:
        return None


def load_done(out_path: Path):
    done = set()
    if out_path.exists():
        with open(out_path, encoding="utf-8") as f:
            for line in f:
                try:
                    done.add(json.loads(line)["sha"])
                except Exception:
                    continue
    return done


def teacher(cls: str, code: str):
    """deepseek verdict-only. -> (vuln:bool|None, parsed:bool)."""
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS_VERDICT.format(cls=cls)},
                                    {"role": "user", "content": (code or "")[:12000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + KEY,
                                          "Content-Type": "application/json"})
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                txt = json.loads(r.read())["choices"][0]["message"]["content"]
            v = extract_json(txt)
            if isinstance(v, dict) and "vuln" in v:
                return bool(v["vuln"]), True
            return False, False
        except Exception:
            time.sleep(3 * (a + 1))
    return None, False   # 4 ретрая мимо -> не метим (позже resume добьёт)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=6, help="конкурентных воркеров (лимит SLA routerai)")
    args = ap.parse_args()

    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY (нужен gh auth + сеть; см. farm_deepseek.sh)")
    if any(b in MODEL.lower() for b in ("opus", "claude", "gpt")):
        sys.exit(f"ОТКАЗ: учитель={MODEL} не по биллингу (только deepseek/qwen)")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    done = load_done(out_path)
    print(f">>> УЧИТЕЛЬ = {MODEL} (независим от Стратега-32B/Qwen-цепочки)", flush=True)
    print(f"[ds-label] уже размечено: {len(done)}", file=sys.stderr, flush=True)

    cands = []
    with open(args.candidates, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("sha") and r["sha"] not in done:
                cands.append(r)
    print(f"[ds-label] к разметке: {len(cands)}  (воркеров {args.workers})", file=sys.stderr, flush=True)
    if not cands:
        return

    t0 = time.time()
    n, n_pos, n_err = 0, 0, 0
    w = open(out_path, "a", encoding="utf-8")

    def work(r):
        vuln, parsed = teacher(r["weak_class"], r.get("code", ""))
        return r, vuln, parsed

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(work, r) for r in cands]
        for fut in as_completed(futs):
            r, vuln, parsed = fut.result()
            n += 1
            if vuln is None:
                n_err += 1
                continue   # не пишем — resume добьёт при повторе
            rec = {"sha": r["sha"], "file_path": r["file_path"], "weak_class": r["weak_class"],
                   "repo": r.get("repo", ""), "language": r.get("language", ""),
                   "code": r["code"], "vuln": bool(vuln), "parsed": parsed,
                   "teacher": MODEL}
            with _io_lock:
                w.write(json.dumps(rec, ensure_ascii=False) + "\n")
                w.flush()
            n_pos += int(vuln)
            if n % 25 == 0 or n == len(cands):
                rate = n / max(1e-6, time.time() - t0)
                eta = int((len(cands) - n) / max(rate, 1e-6))
                print(f"[ds-label] {n}/{len(cands)}  pos={n_pos}  err={n_err}  "
                      f"{rate:.2f}/s  ETA {eta}s", file=sys.stderr, flush=True)
    w.close()
    print(f"[ds-label] ГОТОВО. vuln=true: {n_pos}  ошибок(не размечено): {n_err}  "
          f"файл: {out_path}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
