#!/usr/bin/env python3
"""
Red Team AI — provenance-gold сборщик held-out для HARD-КЛАССИКИ.

Зачем: regex-детекторы (build_holdout) почти не ловят классику (a3/a5/b2_idor/d2),
а размечать её нашим же каскадом — циркулярно. Честный источник gold для классики =
РЕАЛЬНЫЕ fix-коммиты из GitHub Advisory Database. Цепочка провенанса:

  advisory (по CWE) → reference на fix-коммит → файл ДО фикса (parent SHA) = УЯЗВИМЫЙ (vuln=true)
                                              → файл ПОСЛЕ фикса (fix SHA)  = ПОФИКШЕН (vuln=false)

Контаминация: --since фильтрует по дате публикации advisory. Строго contamination-free
срез = published после cutoff модели-конкурента; дату кладём в каждую запись, чтобы можно
было отфильтровать пост-cutoff подмножество для заголовочной цифры.

Дедуп: против train/val sha (тот же guard, что build_holdout) — held-out не пересекается с
обучением каскада. Секреты редактируются (переиспользуем scrape_repos.redact).

Токен: GITHUB_TOKEN из env (или `gh auth token`). Без токена — лимит 60/час, будет больно.

Запуск:
  export GITHUB_TOKEN=$(gh auth token)
  py tools/scout/advisory_gold.py --classes a3_sqli,a5_cmdi,b2_idor,d2_ssrf \
     --per-class 12 --since 2025-06-01 --out-dir data/bench/heldout_gold
"""
from __future__ import annotations
import argparse, base64, http.client, json, os, sys, time, urllib.request, urllib.parse, urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "scraping"))
sys.path.insert(0, str(ROOT / "tools" / "bench"))
import scrape_repos as sr          # redact(), LANG_BY_EXT, INCLUDE_EXT, MAX_FILE_BYTES
import build_holdout as bh         # corpus_shas(), norm()

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:
    pass

API = "https://api.github.com"
UA = "redteam-advisory-gold/0.1"

# --- класс → CWE(ы). Только классы с чётким CWE-маппингом. -------------------
# b3_service_role / c3_cloud_misconfig / c5_public_share — наши AI-SaaS-классы,
# в CVE DB почти не представлены → отдельный путь (hand-authored/config-scan).
CWE_MAP = {
    "a3_sqli":  ["CWE-89"],
    "a5_cmdi":  ["CWE-78", "CWE-77"],
    "b2_idor":  ["CWE-639", "CWE-566"],
    "d2_ssrf":  ["CWE-918"],
}

# язык held-out держим в нашем стеке (иначе распределение уедет в C/Go/Ruby)
KEEP_EXT = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".sql",
            ".prisma", ".php", ".rb"}  # php/rb допускаем — там классики много

# грубый предикат релевантности патча классу (чтобы не тащить нерелевантный файл коммита)
CLASS_HINT = {
    "a3_sqli":  ("select", "insert", "update", "delete", "query", "execute", "sql", "cursor"),
    "a5_cmdi":  ("exec", "system", "popen", "subprocess", "spawn", "shell", "child_process", "os.command"),
    "b2_idor":  ("id", "user", "owner", "account", "params", "findby", "where", "authorize", "permission"),
    "d2_ssrf":  ("request", "fetch", "urlopen", "http", "get(", "axios", "curl", "url"),
}


def gh_get(path: str, token: str, params: dict | None = None, retries: int = 4):
    url = API + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    hdr = {"User-Agent": UA, "Accept": "application/vnd.github+json",
           "X-GitHub-Api-Version": "2022-11-28", "Accept-Encoding": "identity"}
    if token:
        hdr["Authorization"] = f"Bearer {token}"
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=hdr)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                raw = r.read()
            return json.loads(raw.decode("utf-8", "replace"))
        except http.client.IncompleteRead as e:
            print(f"  [incomplete] {path}, ретрай {attempt+1}", file=sys.stderr)
            time.sleep(3)
            continue
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                reset = e.headers.get("X-RateLimit-Reset")
                wait = 20 * (attempt + 1)
                print(f"  [rate] {e.code} на {path}, сплю {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            if e.code == 404:
                return None
            print(f"  [http {e.code}] {path}", file=sys.stderr)
            return None
        except Exception as e:
            print(f"  [err] {path}: {e}", file=sys.stderr)
            time.sleep(5)
    return None


def find_fix_commits(adv: dict) -> list[tuple[str, str, str]]:
    """Из references advisory достаём (owner, repo, sha) fix-коммитов."""
    out = []
    for ref in adv.get("references", []) or []:
        u = ref if isinstance(ref, str) else ref.get("url", "")
        # github.com/{owner}/{repo}/commit/{sha}
        m = None
        parts = u.split("github.com/")
        if len(parts) == 2:
            seg = parts[1].split("/")
            if len(seg) >= 4 and seg[2] == "commit":
                owner, repo, sha = seg[0], seg[1], seg[3].split("#")[0].split("?")[0]
                if len(sha) >= 7:
                    out.append((owner, repo, sha))
    return out


def fetch_file(owner: str, repo: str, path: str, ref: str, token: str) -> str | None:
    data = gh_get(f"/repos/{owner}/{repo}/contents/{urllib.parse.quote(path)}",
                  token, {"ref": ref})
    if not data or data.get("encoding") != "base64" or "content" not in data:
        return None
    if data.get("size", 0) > sr.MAX_FILE_BYTES:
        return None
    try:
        return base64.b64decode(data["content"]).decode("utf-8", "replace")
    except Exception:
        return None


# не-исходник: тесты/фикстуры/примеры/доки/сборка — не берём как gold-позитив
_SKIP_PATH = ("/test", "test/", "tests/", "__tests__", ".test.", ".spec.", "/spec/",
              "spec/", "/mocks", "mock", "fixture", "/example", "examples/", "/docs/",
              "changelog", "/dist/", "/build/", ".min.", "/vendor/", "node_modules")


def relevant_file(cls: str, filename: str, patch: str) -> bool:
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext not in KEEP_EXT:
        return False
    low = filename.lower()
    if any(s in low for s in _SKIP_PATH):
        return False
    blob = (patch or "").lower()
    return any(h in blob for h in CLASS_HINT.get(cls, ()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--classes", default="a3_sqli,a5_cmdi,b2_idor,d2_ssrf")
    ap.add_argument("--per-class", type=int, default=12)
    ap.add_argument("--since", default="2025-06-01", help="advisory published после YYYY-MM-DD")
    ap.add_argument("--max-adv", type=int, default=120, help="макс advisory на CWE к просмотру")
    ap.add_argument("--out-dir", default="data/bench/heldout_gold")
    ap.add_argument("--train", default=str(bh.bd.OUT / "surface_train.jsonl"))
    ap.add_argument("--val", default=str(bh.bd.OUT / "surface_val.jsonl"))
    args = ap.parse_args()

    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        print("!! GITHUB_TOKEN не задан — лимит 60/час. Запусти: export GITHUB_TOKEN=$(gh auth token)",
              file=sys.stderr)

    corpus = bh.corpus_shas(Path(args.train), Path(args.val))
    print(f"[guard] корпус-sha (train+val): {len(corpus)}")

    out_dir = ROOT / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    classes = [c.strip() for c in args.classes.split(",") if c.strip()]

    summary = {}
    for cls in classes:
        cwes = CWE_MAP.get(cls)
        if not cwes:
            print(f"[{cls}] нет CWE-маппинга (кастомный класс) — пропуск, нужен др. путь")
            summary[cls] = "no-cwe"
            continue
        recs, seen_sha = [], set()
        for cwe in cwes:
            if len(recs) >= args.per_class:
                break
            page = 1
            scanned = 0
            while len(recs) < args.per_class and scanned < args.max_adv:
                advs = gh_get("/advisories", token, {
                    "cwes": cwe.replace("CWE-", ""), "type": "reviewed", "sort": "published",
                    "direction": "desc", "per_page": 30, "page": page,
                    "published": f">{args.since}",
                })
                if not advs:
                    break
                for adv in advs:
                    scanned += 1
                    if len(recs) >= args.per_class:
                        break
                    for owner, repo, sha in find_fix_commits(adv):
                        commit = gh_get(f"/repos/{owner}/{repo}/commits/{sha}", token)
                        if not commit or not commit.get("parents"):
                            continue
                        parent = commit["parents"][0]["sha"]
                        for f in commit.get("files", []):
                            if len(recs) >= args.per_class:
                                break
                            fn = f.get("filename", "")
                            if f.get("status") not in ("modified", "renamed"):
                                continue
                            if not relevant_file(cls, fn, f.get("patch", "")):
                                continue
                            prev = f.get("previous_filename", fn)
                            vuln_code = fetch_file(owner, repo, prev, parent, token)
                            if not vuln_code:
                                continue
                            code = bh.norm(vuln_code)
                            k = bh.bd.sha(code)
                            if k in corpus or k in seen_sha:
                                continue
                            seen_sha.add(k)
                            red, secrets = sr.redact(code)
                            ext = "." + fn.rsplit(".", 1)[-1].lower()
                            fix_code = fetch_file(owner, repo, fn, sha, token)
                            recs.append({
                                "weak_class": cls,
                                "repo": f"{owner}/{repo}",
                                "file_path": fn,
                                "language": sr.LANG_BY_EXT.get(ext, "other"),
                                "vuln": True,
                                "reason": f"pre-fix version of {adv.get('ghsa_id')} "
                                          f"({adv.get('cve_id') or 'no-cve'}, {cwe})",
                                "provenance": "advisory-gold",
                                "ghsa_id": adv.get("ghsa_id"),
                                "cve_id": adv.get("cve_id"),
                                "cwe": cwe,
                                "fix_commit": f"{owner}/{repo}@{sha[:10]}",
                                "published": adv.get("published_at"),
                                "secrets_redacted": len(secrets),
                                "code": red,
                            })
                            # пост-фикс = чистый негатив (если реально изменился)
                            if fix_code:
                                fred, _ = sr.redact(bh.norm(fix_code))
                                if bh.bd.sha(bh.norm(fix_code)) != k:
                                    recs.append({
                                        "weak_class": cls, "repo": f"{owner}/{repo}",
                                        "file_path": fn, "language": sr.LANG_BY_EXT.get(ext, "other"),
                                        "vuln": False,
                                        "reason": f"post-fix version of {adv.get('ghsa_id')}",
                                        "provenance": "advisory-gold",
                                        "ghsa_id": adv.get("ghsa_id"), "cve_id": adv.get("cve_id"),
                                        "cwe": cwe, "fix_commit": f"{owner}/{repo}@{sha[:10]}",
                                        "published": adv.get("published_at"),
                                        "secrets_redacted": 0, "code": fred,
                                    })
                if len(advs) < 30:
                    break
                page += 1

        out_path = out_dir / f"{cls}_advisory.jsonl"
        with out_path.open("w", encoding="utf-8") as fo:
            for r in recs:
                fo.write(json.dumps(r, ensure_ascii=False) + "\n")
        pos = sum(1 for r in recs if r["vuln"])
        neg = len(recs) - pos
        summary[cls] = f"{pos} vuln + {neg} safe → {out_path.name}"
        print(f"[{cls}] {summary[cls]}")

    print("\n=== ИТОГ ===")
    for c, s in summary.items():
        print(f"  {c}: {s}")


if __name__ == "__main__":
    main()
