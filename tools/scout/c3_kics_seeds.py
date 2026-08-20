#!/usr/bin/env python3
"""c3_cloud_misconfig ТРЕНИНГ-сиды из KICS terraform (provenance) → durable-сток.

Харвест c3 не берёт (.tf вне CODE_EXT харвеста). Берём ВСЕ positive .tf из whitelist-категорий
(публичная экспозиция storage/DB/ECR + wildcard-IAM + открытый ingress + no-encryption), дедуп vs
held-out (НЕ контаминировать гейт!), пушим в durable-сток как confirmed-сиды {code, cls}.

  HARVEST_SINK_SECRET=... python tools/scout/c3_kics_seeds.py [--dry]
"""
import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KICS = ROOT / "data/bench/provenance/sources/kics/assets/queries/terraform"
HELDOUT = ROOT / "data/bench/heldout_ALL.bench.jsonl"

# high-signal c3-категории для AI-SaaS (те же, что в kics_c3_gold held-out — берём ОСТАЛЬНЫЕ positive, дедуп)
WHITELIST = [
    "aws/s3_bucket_acl_allows_read_or_write_to_all_users",
    "aws/s3_bucket_allows_get_action_from_all_principals",
    "aws/s3_bucket_without_restriction_of_public_bucket",
    "gcp/cloud_storage_bucket_is_publicly_accessible",
    "gcp/bigquery_dataset_is_public",
    "aws/rds_db_instance_publicly_accessible",
    "aws/redshift_publicly_accessible",
    "aws/ecr_repository_is_publicly_accessible",
    "gcp/sql_db_instance_is_publicly_accessible",
    "aws/iam_policy_grants_full_permissions",
    "aws/iam_role_allows_all_principals_to_assume",
    "aws/db_security_group_open_to_large_scope",
    "aws/dynamodb_table_not_encrypted",
]


def norm(s):
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def h(s):
    return hashlib.sha256(norm(s).encode("utf-8", "ignore")).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry", action="store_true", help="не пушить, только показать")
    a = ap.parse_args()

    # held-out c3-коды → дедуп (не контаминировать гейт)
    held = set()
    try:
        for line in open(HELDOUT, encoding="utf-8"):
            if not line.strip():
                continue
            r = json.loads(line)
            cls = (r.get("classes") or []) + ([r.get("weak_class")] if r.get("weak_class") else [])
            if "c3_cloud_misconfig" in cls:
                held.add(h(r.get("code", "")))
    except Exception as e:
        print(f"[warn] held-out не прочитан: {e}", file=sys.stderr)

    # авто-дискавери c3-категорий по high-signal ключам (публич.экспозиция/IAM/шифрование/сеть) + whitelist
    kw = re.compile(r"(public|anonymous|_open_|open_to|unencrypt|not_encrypted|no_encryption|wildcard|"
                    r"all_principals|full_permission|grants_full|admin|0\.0\.0\.0|insecure|world|everyone|"
                    r"publicly)", re.I)
    cats = set(WHITELIST)
    for d in KICS.glob("*/*"):
        if d.is_dir() and (d / "test").is_dir() and kw.search(str(d.relative_to(KICS)).replace("\\", "/")):
            cats.add(str(d.relative_to(KICS)).replace("\\", "/"))
    print(f"[c3] категорий: {len(cats)} (whitelist {len(WHITELIST)} + авто)", file=sys.stderr)

    seeds, seen = [], set()
    for cat in sorted(cats):
        d = KICS / cat / "test"
        if not d.is_dir():
            continue
        for p in sorted(d.glob("positive*.tf")):
            try:
                code = p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            k = h(code)
            if not code.strip() or k in held or k in seen:
                continue
            seen.add(k)
            seeds.append({"code": code[:6000], "cls": "c3_cloud_misconfig", "repo": "Checkmarx/kics",
                          "path": f"{cat}/{p.name}", "line": 0, "src": "kics-provenance"})

    print(f"[c3] собрано {len(seeds)} positive (дедуп vs held-out c3: {len(held)})")
    if a.dry:
        for s in seeds[:3]:
            print("  ", s["path"])
        return

    url = os.environ.get("HARVEST_SINK_URL", "https://red-team.tech/internal/harvest-seed")
    sec = os.environ.get("HARVEST_SINK_SECRET", "")
    pushed = 0
    for s in seeds:
        try:
            req = urllib.request.Request(url, data=json.dumps(s).encode(),
                                         headers={"X-Sink-Secret": sec, "Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=10)
            pushed += 1
        except Exception as e:
            print(f"  push fail: {e}", file=sys.stderr)
    print(f"[c3] пушнуто в сток: {pushed}/{len(seeds)}")


if __name__ == "__main__":
    main()
