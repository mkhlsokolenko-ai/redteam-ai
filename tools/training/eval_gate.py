#!/usr/bin/env python3
"""
Red Team AI — EVAL-ГЕЙТ промоушена адаптера верификатора (решение пользователя 2026-07-26).

Правило маховика: генерация данных днём НЕПРЕРЫВНО, обучение БАТЧ ночью (off-prod), и адаптер
промоутится в прод ТОЛЬКО если реальный held-out НЕ хуже текущего чемпиона. LoRA-свап дёшев (~МБ).

Гейт двухуровневый (иначе среднее спрячет коллапс класса — урок c2 0.75->0.33):
  1) OVERALL: held-out accuracy кандидата >= чемпиона (порог eps).
  2) ANTI-COLLAPSE per-class: НИ ОДИН класс (с n>=MIN_N) не проседает больше чем на FLOOR
     относительно чемпиона. Один обвал класса -> ROLLBACK, даже если среднее выросло.

Held-out: verifier_test.jsonl (build_verifier_corpus.py: 25% ТОЛЬКО реальных, seed=13,
никогда в train/val). Класс зашит в user как "// класс-кандидат: <class>".

Промоушен (при --promote): бэкап текущего -> перецелить симлинк live-адаптера на кандидата ->
записать champion_metric.json. Верификатор грузит адаптер на старте -> serve надо перезапустить
(это делает ночной wrapper, см. --print-restart-hint).

Baseline: если champion_metric.json нет — оценивается ТЕКУЩИЙ live-адаптер, метрика пишется как
чемпион, промоушен не нужен (он уже в проде). Так первый ночной прогон ставит планку.

Запуск на clare (GPU):
  # baseline (первый раз, ставит планку по live-адаптеру):
  ~/rt/bin/python eval_gate.py --candidate /root/verifier-8b-adapter
  # проверить+промоутить кандидата после ночного ретрейна:
  ~/rt/bin/python eval_gate.py --candidate /root/verifier-8b-adapter-cand --promote
"""
from __future__ import annotations
import argparse, collections, json, os, re, shutil, sys, time, urllib.request
from pathlib import Path

MODEL = "Qwen/Qwen3-8B"
LIVE_ADAPTER = "/root/verifier-8b-adapter"          # симлинк/путь, который грузит serve_verifier
CHAMP_METRIC = str(Path.home() / "champion_metric.json")
HELDOUT = "verifier_test.jsonl"
EPS = 0.0          # overall: кандидат должен быть >= чемпиона (без поблажки)
FLOOR = 0.08       # anti-collapse: макс. допустимая просадка per-class acc
MIN_N = 3          # классы мельче не гейтим по per-class (шум), но копим их в overall
# TAIL/формат синхронны с serve_verifier.py — via-serve воспроизводит тренировочный user байт-в-байт
TAIL = ("\n\n=== ЗАДАЧА ===\nНа основе кода выше ответь РОВНО одним JSON-объектом "
        "и ничем больше: {\"vuln\": true|false, \"reason\": \"<кратко>\"}")
PARSE_RX = (r'"vuln"\s*:\s*(true|false)', r'\bvuln\b["\']?\s*[:=]\s*(true|false)', r'\b(true|false)\b')


def _parse_pred(out: str):
    for rx in PARSE_RX:
        mm = re.search(rx, out, re.I)
        if mm:
            return mm.group(1).lower() == "true"
    return None


def _raw_bundle(user: str, cls: str) -> str:
    """Снять префикс-строку класса и хвост TAIL -> сырой bundle (serve re-добавит их идентично)."""
    s = re.sub(r"^//\s*класс-кандидат:\s*[a-z0-9_]+\n", "", user, count=1)
    if s.endswith(TAIL):
        s = s[: -len(TAIL)]
    return s


def _aggregate(triples) -> dict:
    """triples: iterable of (cls, gt:bool, pred:bool|None) -> метрика."""
    per = collections.defaultdict(lambda: {"tp": 0, "tn": 0, "fp": 0, "fn": 0, "bad": 0})
    for cls, gt, pred in triples:
        d = per[cls]
        if pred is None:
            d["bad"] += 1; continue
        if gt and pred: d["tp"] += 1
        elif gt and not pred: d["fn"] += 1
        elif not gt and pred: d["fp"] += 1
        else: d["tn"] += 1
    out_per = {}
    T = collections.Counter()
    for cls, d in per.items():
        n = d["tp"] + d["tn"] + d["fp"] + d["fn"]
        acc = (d["tp"] + d["tn"]) / n if n else 0.0
        p = d["tp"] / (d["tp"] + d["fp"]) if (d["tp"] + d["fp"]) else 0.0
        rec = d["tp"] / (d["tp"] + d["fn"]) if (d["tp"] + d["fn"]) else 0.0
        out_per[cls] = {"acc": round(acc, 4), "p": round(p, 4), "r": round(rec, 4), "n": n, "bad": d["bad"]}
        for k in ("tp", "tn", "fp", "fn", "bad"): T[k] += d[k]
    N = T["tp"] + T["tn"] + T["fp"] + T["fn"]
    overall = (T["tp"] + T["tn"]) / N if N else 0.0
    return {"overall": round(overall, 4), "n": N, "unparsed": T["bad"], "per": out_per}


def _rows(heldout: str):
    for l in open(heldout, encoding="utf-8"):
        if not l.strip():
            continue
        r = json.loads(l)
        user = r["messages"][1]["content"]
        mcls = re.search(r"класс-кандидат:\s*([a-z0-9_]+)", user)
        cls = mcls.group(1) if mcls else "?"
        gt = bool(json.loads(r["messages"][2]["content"])["vuln"])
        yield r, user, cls, gt


def eval_via_serve(serve_url: str, heldout: str) -> dict:
    """Прогон held-out через УЖЕ загруженный прод-serve /verify. Ноль лишнего VRAM,
    меряет ровно прод-путь. bundle восстанавливается сырым -> serve re-собирает user идентично train."""
    url = serve_url.rstrip("/") + "/verify"

    def triples():
        for _, user, cls, gt in _rows(heldout):
            payload = json.dumps({"class": cls, "bundle": _raw_bundle(user, cls)}).encode("utf-8")
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    v = json.loads(resp.read().decode("utf-8")).get("verdict")
            except Exception as e:
                print(f"   [via-serve] ошибка запроса ({cls}): {e}", file=sys.stderr)
                v = None
            pred = True if v == "CONFIRMED" else (False if v == "REFUTED" else None)
            yield cls, gt, pred

    return _aggregate(triples())


def eval_direct(adapter: str, heldout: str) -> dict:
    """Оффлайн-прогон: грузит base+adapter отдельно (нужен свободный VRAM). Для ночного гейта
    кандидата, когда прод-serve остановлен. Формат идентичен serve/train (messages[:2], max_length 3072)."""
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM, BitsAndBytesConfig
    from peft import PeftModel
    tok = AutoTokenizer.from_pretrained(MODEL)
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    bnb = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                             bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
    m = AutoModelForCausalLM.from_pretrained(MODEL, quantization_config=bnb, device_map="auto",
                                             attn_implementation="sdpa")
    m = PeftModel.from_pretrained(m, adapter)
    m.eval()

    def triples():
        for r, _user, cls, gt in _rows(heldout):
            prompt = tok.apply_chat_template(r["messages"][:2], tokenize=False, add_generation_prompt=True)
            ids = tok(prompt, return_tensors="pt", truncation=True, max_length=3072).to(m.device)
            with torch.no_grad():
                g = m.generate(**ids, max_new_tokens=128, do_sample=False, pad_token_id=tok.pad_token_id)
            out = tok.decode(g[0][ids.input_ids.shape[1]:], skip_special_tokens=True)
            yield cls, gt, _parse_pred(out)

    return _aggregate(triples())


def decide(cand: dict, champ: dict) -> tuple[bool, list[str]]:
    """(promote?, причины отказа). Промоушен ТОЛЬКО если overall не хуже И нет коллапса класса."""
    reasons = []
    if cand["overall"] < champ["overall"] - EPS:
        reasons.append(f"overall {cand['overall']:.4f} < чемпион {champ['overall']:.4f}")
    for cls, cm in champ.get("per", {}).items():
        if cm["n"] < MIN_N:
            continue
        cc = cand["per"].get(cls)
        if cc is None:
            reasons.append(f"класс {cls} исчез из оценки кандидата")
            continue
        if cc["acc"] < cm["acc"] - FLOOR:
            reasons.append(f"коллапс {cls}: {cc['acc']:.2f} < {cm['acc']:.2f}-{FLOOR}")
    return (len(reasons) == 0), reasons


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidate", help="путь к адаптеру-кандидату (оффлайн-загрузка, нужен VRAM)")
    ap.add_argument("--via-serve", help="URL прод-serve (напр. http://127.0.0.1:8900) — оценка без лишнего VRAM")
    ap.add_argument("--live-adapter", default=LIVE_ADAPTER, help="симлинк/путь прод-адаптера (что грузит serve)")
    ap.add_argument("--heldout", default=HELDOUT)
    ap.add_argument("--champion-metric", default=CHAMP_METRIC)
    ap.add_argument("--promote", action="store_true", help="при прохождении гейта перецелить live-адаптер на кандидата")
    ap.add_argument("--log", default=str(Path.home() / "eval_gate.log"))
    args = ap.parse_args()
    if not args.candidate and not args.via_serve:
        ap.error("нужно --candidate <path> ИЛИ --via-serve <url>")

    ts = time.strftime("%Y-%m-%d %H:%M:%S")
    if args.via_serve:
        src = f"via-serve {args.via_serve}"
        cand = eval_via_serve(args.via_serve, args.heldout)
    else:
        src = args.candidate
        cand = eval_direct(args.candidate, args.heldout)
    print(f"[{ts}] оценка [{src}]: overall={cand['overall']:.4f} n={cand['n']} unparsed={cand['unparsed']}")
    for cls in sorted(cand["per"]):
        d = cand["per"][cls]
        print(f"   {cls:22} acc={d['acc']:.2f} P={d['p']:.2f} R={d['r']:.2f} n={d['n']}")

    champ_path = Path(args.champion_metric)
    if not champ_path.exists():
        # первый прогон: ставим планку по текущему live-адаптеру (кандидат = он же)
        cand["_established"] = ts
        champ_path.write_text(json.dumps(cand, ensure_ascii=False, indent=2), encoding="utf-8")
        line = f"[{ts}] BASELINE установлен: overall={cand['overall']:.4f} (нет чемпиона -> кандидат стал планкой)"
        print(line); open(args.log, "a", encoding="utf-8").write(line + "\n")
        return

    champ = json.loads(champ_path.read_text(encoding="utf-8"))
    promote, reasons = decide(cand, champ)
    verdict = "PROMOTE" if promote else "ROLLBACK"
    line = (f"[{ts}] {verdict} cand_overall={cand['overall']:.4f} champ_overall={champ['overall']:.4f}"
            + ("" if promote else " | причины: " + "; ".join(reasons)))
    print(line); open(args.log, "a", encoding="utf-8").write(line + "\n")

    if promote and args.promote and not args.candidate:
        print(f"[{ts}] --promote с --via-serve не имеет смысла (оценивался уже-живой адаптер) — свап пропущен.")
    elif promote and args.promote:
        live = Path(args.live_adapter)
        bak = live.parent / (live.name + f".bak-{time.strftime('%Y%m%d-%H%M%S')}")
        if live.is_symlink():
            os.replace(str(live), str(live) + ".old"); Path(str(live) + ".old").unlink(missing_ok=True)
            live.symlink_to(Path(args.candidate).resolve())
        else:
            if live.exists():
                shutil.move(str(live), str(bak))
            live.symlink_to(Path(args.candidate).resolve())
        cand["_promoted"] = ts
        champ_path.write_text(json.dumps(cand, ensure_ascii=False, indent=2), encoding="utf-8")
        hint = (f"[{ts}] PROMOTED -> live-адаптер = {args.candidate}; бэкап {bak.name}. "
                f"ПЕРЕЗАПУСТИ serve_verifier (адаптер грузится на старте).")
        print(hint); open(args.log, "a", encoding="utf-8").write(hint + "\n")
    elif promote:
        print(f"[{ts}] гейт пройден, но --promote не задан (dry-run) — свап не сделан.")


if __name__ == "__main__":
    main()
