#!/usr/bin/env python3
"""
Red Team AI — RICH-разметка банка ДЕКОРРЕЛИРОВАННЫМ учителем для передистилляции Стратега.

Форк sonnet_label. Цель (§cascade-decorrelation): Стратег обучен на Qwen-32B+Верификатор =
коррелирует с каскадом (r=0.94). Передистиллируем из ЧУЖОГО учителя (deepseek, не-Qwen) →
рвём корреляцию. Плюс объём: банк 1338 vs 40/класс раньше.

Вход = consensus_bank.jsonl (sha, weak_class, code, file_path, repo) — консенсус-позитивы.
deepseek генерит RICH-вердикт {vuln, severity, reason, attack_chain} (не verdict-only —
Стратег в проде выдаёт attack_chain). Пишем ТОЛЬКО vuln=true (deepseek подтвердил +
дал reasoning = 3-й судья фильтрует; vuln=false = скип). Выход в схеме strateg_traces*:
{repo, file_path, class, bundle, sha, vuln, severity, reason, attack_chain, teacher}.

Запуск (RouterAI, deepseek декоррелир.):
  ROUTERAI_API_KEY=... ROUTERAI_MODEL=deepseek/deepseek-chat \
  py tools/distill/strateg_rich_label.py --candidates data/distill/consensus_bank.jsonl \
     --out data/training/strateg_traces_bank.jsonl --workers 14
"""
from __future__ import annotations
import argparse, json, os, re, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")  # декоррелир. от Qwen-каскада
KEY = os.environ.get("ROUTERAI_API_KEY", "")

# ПАРИТЕТ с build_strateg_corpus.SYS / serve_strateg_deepseek.SYS (rich, класс подставляется).
SYS = (
    "Ты — Стратег AppSec (второй независимый судья каскада). Тебе дают bundle: целевой файл + "
    "звенья потока данных + окружение (собрано статически). Класс-кандидат: {cls}. Реально ли "
    "это уязвимость данного класса? Учитывай окружение и поток (cross-file защиты, auth, noindex, "
    "шифрование, проверку владельца, egress данных). Если уязвимость РЕАЛЬНА — построй короткую "
    "attack_chain (2-5 шагов эксплуатации: точка входа -> поток -> сток -> воздействие).\n"
    "Ответ строго ОДИН JSON-объект и ничего больше: {{\"vuln\": true|false, \"severity\": "
    "\"critical|high|medium|low\", \"reason\": \"<кратко со ссылкой на код>\", "
    "\"attack_chain\": [\"шаг1\", \"шаг2\", ...]}}. Если vuln=false — attack_chain: []."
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
        for line in open(out_path, encoding="utf-8"):
            try:
                done.add(json.loads(line)["sha"])
            except Exception:
                continue
    return done


def teacher(cls: str, code: str):
    """deepseek RICH-вердикт. -> (dict|None, parsed:bool)."""
    body = json.dumps({"model": MODEL, "temperature": 0,
                       "messages": [{"role": "system", "content": SYS.format(cls=cls)},
                                    {"role": "user", "content": (code or "")[:12000]}]}).encode()
    for a in range(4):
        try:
            req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                         headers={"Authorization": "Bearer " + KEY,
                                                  "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=120) as r:
                resp = json.loads(r.read())
            txt = resp["choices"][0]["message"]["content"]
            v = extract_json(txt)
            if isinstance(v, dict) and "vuln" in v:
                return v, True
            return None, False
        except Exception:
            time.sleep(3 * (a + 1))
    return None, False   # resume добьёт


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--neg-out", default="", help="если задан — vuln=false писать сюда как "
                    "neg-трейс (декоррелир. GPT-негативы, закрывают per-class дыры судьи)")
    ap.add_argument("--workers", type=int, default=14)
    args = ap.parse_args()
    if not KEY:
        sys.exit("НЕТ ROUTERAI_API_KEY")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    done = load_done(out_path)
    print(f">>> RICH-учитель = {MODEL} @ {BASE} (декоррелир. от Qwen-Стратега)", flush=True)
    print(f"[rich] уже размечено: {len(done)}", file=sys.stderr, flush=True)

    cands = []
    for line in open(args.candidates, encoding="utf-8"):
        try:
            r = json.loads(line)
        except Exception:
            continue
        if r.get("sha") and r["sha"] not in done and r.get("code") and r.get("weak_class"):
            cands.append(r)
    print(f"[rich] к разметке: {len(cands)}  (воркеров {args.workers})", file=sys.stderr, flush=True)
    if not cands:
        return

    t0 = time.time()
    n, n_pos, n_skip, n_err = 0, 0, 0, 0
    w = open(out_path, "a", encoding="utf-8")
    wn = open(args.neg_out, "a", encoding="utf-8") if args.neg_out else None

    def work(r):
        v, parsed = teacher(r["weak_class"], r.get("code", ""))
        return r, v, parsed

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(work, r) for r in cands]
        for fut in as_completed(futs):
            r, v, parsed = fut.result()
            n += 1
            if v is None:
                n_err += 1
                continue
            if not bool(v.get("vuln")):
                n_skip += 1        # GPT не подтвердил консенсус-позитив (3-й судья)
                if wn is not None:  # → пишем как ДЕКОРРЕЛИР. НЕГАТИВ (закрывает per-class дыры судьи)
                    nrec = {"repo": r.get("repo", ""), "file_path": r.get("file_path", ""),
                            "class": r["weak_class"], "bundle": r.get("code", ""), "sha": r["sha"],
                            "vuln": False, "reason": v.get("reason", ""), "teacher": MODEL}
                    with _io_lock:
                        wn.write(json.dumps(nrec, ensure_ascii=False) + "\n")
                        wn.flush()
                continue
            rec = {"repo": r.get("repo", ""), "file_path": r.get("file_path", ""),
                   "class": r["weak_class"], "bundle": r.get("code", ""), "sha": r["sha"],
                   "vuln": True, "severity": v.get("severity", "medium"),
                   "reason": v.get("reason", ""), "attack_chain": v.get("attack_chain", []),
                   "teacher": MODEL}
            with _io_lock:
                w.write(json.dumps(rec, ensure_ascii=False) + "\n")
                w.flush()
            n_pos += 1
            if n % 20 == 0 or n == len(cands):
                rate = n / max(1e-6, time.time() - t0)
                eta = int((len(cands) - n) / max(rate, 1e-6))
                print(f"[rich] {n}/{len(cands)}  rich-pos={n_pos}  skip(ds-neg)={n_skip}  "
                      f"err={n_err}  {rate:.2f}/s  ETA {eta}s", file=sys.stderr, flush=True)
    w.close()
    if wn is not None:
        wn.close()
    print(f"[rich] ГОТОВО. rich-позитивов: {n_pos}  neg(GPT-отверг): {n_skip}  ошибок: {n_err}  "
          f"файл: {out_path}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
