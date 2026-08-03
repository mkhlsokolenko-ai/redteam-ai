#!/usr/bin/env python3
"""
Red Team AI — Track 2: генерация SIGNATURE-кандидатов из свежего скрапа (weak2).

Signature-классы (a3 SQLi, a5 cmdi, b2c route-no-auth, b3 service_role) диагностика показала
🟢 ЧИСТЫМИ у слепого судьи → пересуд негативов даст 0. Production-метки берём из СВЕЖИХ
кандидатов: signature regex-детектится (в отличие от reasoning) → coverage_scan-детекторы
флагают паттерны в weak2 → код-судьи консенсусом фильтруют regex-шум в чистые позитивы.

Дедуп vs consensus_bank (уже-банкнутые не судим повторно). Формат = вход consensus_route.

Запуск (CPU):
  py tools/distill/gen_signature_candidates.py --pool data/scraped/files-weak2fresh.jsonl \
     --classes a3_sqli a5_cmdi b2c_route_no_auth b3_service_role_client \
     --cap 1500 --out data/distill/sig_candidates.jsonl
"""
from __future__ import annotations
import argparse, glob, json, sys, collections
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "training"))
import build_surface_dataset_par as bd  # SURFACE (signature-детекторы), _safe

MAXC = 12000
SIG_DEFAULT = ["a3_sqli", "a5_cmdi", "b2c_route_no_auth", "b3_service_role_client"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", default="data/scraped/files-weak2fresh.jsonl",
                    help="свежий скрап (glob поддерживается)")
    ap.add_argument("--classes", nargs="+", default=SIG_DEFAULT)
    ap.add_argument("--bank", default="data/distill/consensus_bank.jsonl")
    ap.add_argument("--cap", type=int, default=1500, help="макс кандидатов на класс")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    bank = set()
    if Path(args.bank).exists():
        for l in open(args.bank, encoding="utf-8"):
            l = l.strip()
            if l:
                bank.add(json.loads(l).get("sha"))
    dets = [(c, bd.SURFACE[c]) for c in args.classes if c in bd.SURFACE]
    print(f"[sig-gen] детекторов: {[c for c, _ in dets]}  исключаем банк-sha: {len(bank)}",
          flush=True)

    out, by, seen = [], collections.Counter(), set()
    scanned = 0
    for shard in sorted(glob.glob(args.pool)):
        for l in open(shard, encoding="utf-8"):
            l = l.strip()
            if not l:
                continue
            try:
                r = json.loads(l)
            except Exception:
                continue
            scanned += 1
            sha = r.get("content_sha256")
            code = r.get("content_redacted", "")
            if not sha or not code or sha in bank or sha in seen:
                continue
            for cls, det in dets:                 # первый сматчивший signature-детектор
                if by[cls] >= args.cap:
                    continue
                if bd._safe(det, r):
                    out.append({"sha": sha, "weak_class": cls, "code": code[:MAXC],
                                "file_path": r.get("file_path", ""), "repo": r.get("repo", ""),
                                "language": r.get("language", "")})
                    by[cls] += 1
                    seen.add(sha)
                    break
            if scanned % 10000 == 0:
                print(f"[sig-gen] скан {scanned}  кандидатов {len(out)}", flush=True)

    Path(args.out).write_text(
        "\n".join(json.dumps(x, ensure_ascii=False) for x in out) + ("\n" if out else ""),
        encoding="utf-8")
    print(f"[sig-gen] СКАН {scanned} weak2 → кандидатов {len(out)} (cap {args.cap}/класс)")
    for c, n in by.most_common():
        print(f"    {c:24s} {n}")
    print(f"[out] {args.out}  → далее: consensus_route.py --candidates {args.out} --tag track2_sig")


if __name__ == "__main__":
    main()
