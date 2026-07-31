#!/usr/bin/env python3
"""
Red Team AI — Sonnet-4.6 разметка ЦЕЛИ (третий независимый судья, decorrelation §0.5).

РАЗВОРОТ 2026-07-31: дистилляция Стратегом-32B регрессировала (§deepseek_label). Учитель-2
= deepseek дал 22566 вердиктов, но на disagreement со Стратегом и на ds-only-POS нужен
АРБИТР. Юзер: арбитр = Sonnet-4.6. ВАЖНО (поправка юзера): звать через RouterAI
(routerai.ru/api/v1, model=anthropic/claude-sonnet-4.6), НЕ через api.anthropic.com —
прямой Anthropic-эндпоинт вернул policy-отказ на red-team контент. RouterAI этот маршрут
держит (phase3-бенч уже гонял sonnet46 через него успешно).

Форк deepseek_label.py байт-в-байт КРОМЕ:
  * MODEL по умолчанию = anthropic/claude-sonnet-4.6
  * СНЯТ биллинг-гард "только deepseek/qwen" — Sonnet явно одобрен юзером как арбитр
    на узкой цели (606: disagree+ds_only_pos), НЕ на сыром пуле.
  * teacher-поле в записи = модель Sonnet (провенанс для consensus_eval).
Тот же SYS_VERDICT (паритет со Стратегом/deepseek), resume по sha, кэш, конкурентность.

Запуск (локально, юзер в сети — ключ из приватного .env через gh; см. run_sonnet_label.sh):
  ROUTERAI_API_KEY=... py tools/distill/sonnet_label.py \
     --candidates data/distill/sonnet_target.jsonl \
     --out data/distill/verdicts_sonnet.jsonl --workers 4
"""
from __future__ import annotations
import argparse, json, os, re, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "anthropic/claude-sonnet-4.6")  # арбитр, независим от Qwen/deepseek
KEY = os.environ.get("ROUTERAI_API_KEY", "")

# ПРЯМОЙ Anthropic (кибербез-одобрен 2026-07-31): дешевле/выше rate-limit, кошелёк Anthropic.
# Включается --direct: ANTHROPIC_API_KEY, endpoint /v1/messages (иная схема, чем OpenAI-compat RouterAI).
DIRECT = False
ANTHROPIC_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
ANTHROPIC_MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-4-6")

# ПАРИТЕТ с strateg_label.SYS_VERDICT / deepseek_label.SYS_VERDICT — тот же вопрос.
SYS_VERDICT = (
    "Ты — независимый судья AppSec (арбитр для разметки). Дают целевой файл + окружение. "
    "Класс-кандидат: {cls}. Реально ли это уязвимость ИМЕННО данного класса? Учитывай "
    "окружение и поток (cross-file защиты, auth, noindex, шифрование, проверку владельца, egress). "
    "Ответь строго ОДНИМ JSON и ничего больше: {{\"vuln\": true}} или {{\"vuln\": false}}."
)

_io_lock = threading.Lock()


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


def _build_req(cls: str, code: str):
    """Готовит HTTP-запрос под текущий маршрут (DIRECT Anthropic vs RouterAI OpenAI-compat)."""
    user = (code or "")[:12000]
    if DIRECT:
        body = json.dumps({"model": ANTHROPIC_MODEL, "max_tokens": 20,
                           "system": SYS_VERDICT.format(cls=cls),
                           "messages": [{"role": "user", "content": user}]}).encode()
        return urllib.request.Request(
            "https://api.anthropic.com/v1/messages", data=body,
            headers={"x-api-key": ANTHROPIC_KEY, "anthropic-version": "2023-06-01",
                     "Content-Type": "application/json"})
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS_VERDICT.format(cls=cls)},
                                    {"role": "user", "content": user}]}).encode()
    return urllib.request.Request(BASE + "/chat/completions", data=body,
                                  headers={"Authorization": "Bearer " + KEY,
                                           "Content-Type": "application/json"})


def teacher(cls: str, code: str):
    """Sonnet verdict-only. -> (vuln:bool|None, parsed:bool)."""
    for a in range(4):
        try:
            with urllib.request.urlopen(_build_req(cls, code), timeout=90) as r:
                resp = json.loads(r.read())
            txt = resp["content"][0]["text"] if DIRECT else resp["choices"][0]["message"]["content"]
            v = extract_json(txt)
            if isinstance(v, dict) and "vuln" in v:
                return bool(v["vuln"]), True
            return False, False
        except Exception:
            time.sleep(3 * (a + 1))
    return None, False   # 4 ретрая мимо -> не метим (resume добьёт)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--workers", type=int, default=4, help="конкурентных воркеров (SLA routerai/Sonnet)")
    ap.add_argument("--direct", action="store_true",
                    help="прямой api.anthropic.com (ANTHROPIC_API_KEY, кибербез-одобрен) вместо RouterAI")
    args = ap.parse_args()
    global DIRECT
    DIRECT = args.direct
    if DIRECT and not ANTHROPIC_KEY:
        sys.exit("НЕТ ANTHROPIC_API_KEY (--direct)")
    if not DIRECT and not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY (нужен gh auth + сеть; см. run_sonnet_label.sh)")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    done = load_done(out_path)
    route = f"DIRECT {ANTHROPIC_MODEL} @ api.anthropic.com" if DIRECT else f"{MODEL} @ {BASE}"
    print(f">>> АРБИТР = {route} (независим от Стратега/deepseek)", flush=True)
    print(f"[sonnet-label] уже размечено: {len(done)}", file=sys.stderr, flush=True)

    cands = []
    with open(args.candidates, encoding="utf-8") as f:
        for line in f:
            try:
                r = json.loads(line)
            except Exception:
                continue
            if r.get("sha") and r["sha"] not in done:
                cands.append(r)
    print(f"[sonnet-label] к разметке: {len(cands)}  (воркеров {args.workers})", file=sys.stderr, flush=True)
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
                continue
            rec = {"sha": r["sha"], "file_path": r.get("file_path", ""),
                   "weak_class": r["weak_class"], "repo": r.get("repo", ""),
                   "language": r.get("language", ""), "code": r.get("code", ""),
                   "vuln": bool(vuln), "parsed": parsed, "src": r.get("src", ""),
                   "teacher": (ANTHROPIC_MODEL if DIRECT else MODEL)}
            with _io_lock:
                w.write(json.dumps(rec, ensure_ascii=False) + "\n")
                w.flush()
            n_pos += int(vuln)
            if n % 20 == 0 or n == len(cands):
                rate = n / max(1e-6, time.time() - t0)
                eta = int((len(cands) - n) / max(rate, 1e-6))
                print(f"[sonnet-label] {n}/{len(cands)}  pos={n_pos}  err={n_err}  "
                      f"{rate:.2f}/s  ETA {eta}s", file=sys.stderr, flush=True)
    w.close()
    print(f"[sonnet-label] ГОТОВО. vuln=true: {n_pos}  ошибок(не размечено): {n_err}  "
          f"файл: {out_path}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
