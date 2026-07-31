#!/usr/bin/env python3
"""
Red Team AI — c3_cloud_misconfig held-out из kics test-suite (provenance).

Почему provenance, а не synthetic: kics (Checkmarx) — курируемый бенч, каждый
query несёт помеченные positive*.tf (МИСКОНФИГ=vuln) и negative*.tf (ПРАВИЛЬНО=safe).
Правда независима от нашего каскада → честный ground truth для c3.

Отбор: whitelist high-signal категорий, релевантных AI-SaaS (публичный доступ к
storage/DB/ECR, wildcard-IAM, открытый ingress, no-encryption PII). По 1 vuln из
каждой категории + подмешиваем negative-версии. Дедуп vs train/val sha (тот же guard).

Запуск:  py tools/scout/kics_c3_gold.py --out data/bench/heldout_gold/c3_cloud_misconfig.jsonl
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "bench"))
import build_holdout as bh   # corpus_shas(), norm(), bd.sha

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

KICS = ROOT / "data/bench/provenance/sources/kics/assets/queries/terraform"

# high-signal категории c3 для AI-SaaS: публичная экспозиция + IAM + ingress + PII-encryption
WHITELIST = [
    # публичный storage — канонический c3 «приватный ресурс наружу»
    "aws/s3_bucket_acl_allows_read_or_write_to_all_users",
    "aws/s3_bucket_allows_get_action_from_all_principals",
    "aws/s3_bucket_without_restriction_of_public_bucket",
    "gcp/cloud_storage_bucket_is_publicly_accessible",
    "gcp/bigquery_dataset_is_public",
    # публичные БД / сервисы
    "aws/rds_db_instance_publicly_accessible",
    "aws/redshift_publicly_accessible",
    "aws/ecr_repository_is_publicly_accessible",
    "gcp/sql_db_instance_is_publicly_accessible",
    # over-permissive IAM
    "aws/iam_policy_grants_full_permissions",
    "aws/iam_role_allows_all_principals_to_assume",
    # открытый ingress
    "aws/db_security_group_open_to_large_scope",
    # незашифрованный чувствительный стор
    "aws/dynamodb_table_not_encrypted",
]

# сколько safe (negative) подмешать (берём из первых N категорий, где negative есть)
N_SAFE = 5


def read_first(cat: str, kind: str) -> tuple[str, str] | None:
    """Вернуть (filename, code) первого positive/negative .tf в категории kics."""
    d = KICS / cat / "test"
    if not d.is_dir():
        return None
    files = sorted(p for p in d.glob(f"{kind}*.tf"))
    if not files:
        return None
    p = files[0]
    try:
        return p.name, p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/bench/heldout_gold/c3_cloud_misconfig.jsonl")
    ap.add_argument("--train", default=str(bh.bd.OUT / "surface_train.jsonl"))
    ap.add_argument("--val", default=str(bh.bd.OUT / "surface_val.jsonl"))
    args = ap.parse_args()

    corpus = bh.corpus_shas(Path(args.train), Path(args.val))
    print(f"[guard] корпус-sha: {len(corpus)}")

    recs, seen = [], set()
    # vuln: по одному positive из каждой категории
    for cat in WHITELIST:
        got = read_first(cat, "positive")
        if not got:
            print(f"  [skip] нет positive в {cat}", file=sys.stderr)
            continue
        fn, code = got
        k = bh.bd.sha(bh.norm(code))
        if k in corpus or k in seen:
            continue
        seen.add(k)
        recs.append({
            "weak_class": "c3_cloud_misconfig",
            "repo": "Checkmarx/kics",
            "file_path": f"{cat}/{fn}",
            "language": "terraform",
            "vuln": True,
            "reason": f"kics rule positive: {cat.split('/')[-1]}",
            "provenance": "kics-provenance",
            "kics_query": cat,
            "cwe": "CWE-1032/CWE-732",
            "code": code,
        })

    # safe: negative-версии из первых N_SAFE категорий
    added = 0
    for cat in WHITELIST:
        if added >= N_SAFE:
            break
        got = read_first(cat, "negative")
        if not got:
            continue
        fn, code = got
        k = bh.bd.sha(bh.norm(code))
        if k in corpus or k in seen:
            continue
        seen.add(k)
        recs.append({
            "weak_class": "c3_cloud_misconfig",
            "repo": "Checkmarx/kics",
            "file_path": f"{cat}/{fn}",
            "language": "terraform",
            "vuln": False,
            "reason": f"kics rule negative (правильная конфигурация): {cat.split('/')[-1]}",
            "provenance": "kics-provenance",
            "kics_query": cat,
            "cwe": "CWE-1032/CWE-732",
            "code": code,
        })
        added += 1

    out = ROOT / args.out
    with out.open("w", encoding="utf-8") as f:
        for r in recs:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    pos = sum(1 for r in recs if r["vuln"])
    print(f"[c3] {pos} vuln + {len(recs)-pos} safe → {out}")


if __name__ == "__main__":
    main()
