#!/usr/bin/env python3
"""
Red Team AI — экстрактор выборки B2c (route-без-auth) под LLM-триаж.

B2c — шумный HIGH-класс (эвристика «route-handler без auth-проверки»): много FP
(легитимно-публичные эндпоинты, webhooks с подписью, health-checks, auth-проверка
вынесена в middleware). Этот тул готовит кандидатов под триаж-слой MVP-скана:
берёт файлы, помеченные B2c-детектором, диверсифицирует по репозиториям и выдаёт
компактные записи (path + обрезанный контент) для вердикта LLM.

Триаж-контракт (что решает LLM по каждому кандидату):
  verdict: REAL_BAC | FP | UNCERTAIN
  reason:  почему (broken access control реально / защита есть в другом месте / …)
  severity: critical | high | medium | low
  fix_hint: короткая подсказка к патчу (fix-orientation)

Вход:  data/scraped/files*.jsonl
Выход: data/analysis/b2c_sample.jsonl (+ печать для ручного/ИИ-триажа)

Запуск:  py tools/analysis/b2c_triage_extract.py --sample 18 --max-per-repo 2
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
# Переиспользуем ровно тот же B2c-детектор, что в карте покрытия (единый источник правды).
from coverage_scan import det_route_no_auth, RX_AUTH_CHECK  # noqa: E402

SCRAPED = ROOT / "data" / "scraped"
OUT = ROOT / "data" / "analysis" / "b2c_sample.jsonl"
MAX_CHARS = 2600  # обрезка контента под триаж-контекст


def iter_b2c():
    for path in sorted(SCRAPED.glob("files*.jsonl")):
        for line in path.open(encoding="utf-8"):
            rec = json.loads(line)
            if det_route_no_auth(rec):
                yield rec


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sample", type=int, default=18)
    ap.add_argument("--max-per-repo", type=int, default=2)
    args = ap.parse_args()

    per_repo: dict[str, int] = {}
    picked = []
    total = 0
    for rec in iter_b2c():
        total += 1
        r = rec["repo"]
        if per_repo.get(r, 0) >= args.max_per_repo:
            continue
        per_repo[r] = per_repo.get(r, 0) + 1
        picked.append(rec)
        if len(picked) >= args.sample:
            # не выходим сразу — досчитаем total для честной статистики
            pass

    # Обрезаем выборку до нужного размера (диверсифицированную по репо).
    sample = picked[: args.sample]

    with OUT.open("w", encoding="utf-8") as f:
        for rec in sample:
            out = {
                "repo": rec["repo"],
                "file_path": rec["file_path"],
                "language": rec["language"],
                "content": rec["content_redacted"][:MAX_CHARS],
                "truncated": len(rec["content_redacted"]) > MAX_CHARS,
            }
            f.write(json.dumps(out, ensure_ascii=False) + "\n")

    print(f"B2c кандидатов всего: {total} | в выборке: {len(sample)} "
          f"(из {len(per_repo)} репо, max {args.max_per_repo}/репо)")
    print(f"Выборка: {OUT}\n")
    for i, rec in enumerate(sample, 1):
        c = rec["content_redacted"]
        head = c[:MAX_CHARS]
        print(f"\n{'='*90}\n[{i}] {rec['repo']} :: {rec['file_path']} ({rec['language']})"
              f"{'  [TRUNCATED]' if len(c) > MAX_CHARS else ''}\n{'-'*90}")
        print(head)


if __name__ == "__main__":
    main()
