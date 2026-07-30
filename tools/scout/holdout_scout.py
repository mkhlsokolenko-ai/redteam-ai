#!/usr/bin/env python3
"""
Red Team AI — Holdout-скаут: собирает СВЕЖИЕ ПУБЛИЧНЫЕ AI-SaaS репозитории как
непросмотренный holdout (вне нашего train/val), дедуплицирует против seen-set
(data/context_cache/*) и тегирует по таксономии (AI-native ↔ классический appsec).

Зачем: PrimeVul показал, что классические vuln-бенчи утекли в трейн LLM →
высокая точность = запоминание, не рассуждение. Нужен contamination-free holdout
на РЕАЛЬНОМ непросмотренном коде. Этот скаут его добывает.

Источники (публичный код, где «vibe-coding» AI-энтузиасты выкладывают SaaS):
  - Hugging Face Spaces  — AI-приложения, публичный код (api/spaces)
  - GitHub search        — свежие topic:llm/ai/saas репо (api/search/repositories)
  - Show HN (Algolia)    — извлекаем github-ссылки из постов

Выход: data/candidates/holdout_targets.jsonl  (по строке-кандидату)
Дедуп: owner/repo нормализуется → выкидываем всё, что уже в context_cache
       (наш train/val/скрап). Токены — из env/HF-файла; секреты НЕ логируются.

Запуск:  python tools/scout/holdout_scout.py --limit 50 --since 2026-01-01
"""
from __future__ import annotations
import argparse, json, os, re, sys, urllib.request, urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "data" / "context_cache"
OUT = ROOT / "data" / "candidates" / "holdout_targets.jsonl"
UA = "redteam-holdout-scout/0.1"

# Windows-консоль по умолчанию cp1251 — принудительно UTF-8, иначе '→' роняет print.
try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

# --- таксономия: наши классы ↔ (AI-native | классический appsec) --------------
# балансируем холдаут по обеим осям: показываем и AI-специфику, и классику.
TAXONOMY = {
    "ai_native": ["b5_prompt_injection", "b7_agent_tools", "d3_rag_ingest",
                  "c1_embed_egress", "c2_vector_egress", "d4_insecure_output",
                  "d5_sysprompt_leak", "b8_sandbox_escape"],
    "classic_appsec": ["a3_sqli", "a5_cmdi", "b2_idor", "d2_ssrf",
                       "b2c_secret_egress", "c3_cloud_misconfig"],
}


def http_json(url: str, headers: dict | None = None, timeout: int = 30):
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def read_hf_token() -> str | None:
    if os.environ.get("HF_TOKEN"):
        return os.environ["HF_TOKEN"]
    p = Path.home() / ".cache" / "huggingface" / "token"
    return p.read_text().strip() if p.exists() else None


# --- seen-set: репо, которые мы УЖЕ видели (train/val/скрап) ------------------
def load_seen() -> tuple[set[str], set[str]]:
    seen, names = set(), set()
    if not CACHE.exists():
        return seen, names
    for p in CACHE.iterdir():
        n = re.sub(r"\.(tree\.json|blob)$", "", p.name)
        parts = n.split("__")                    # owner__repo__path…
        if len(parts) >= 2:
            owner, repo = parts[0].lower(), parts[1].lower()
            seen.add(f"{owner}/{repo}")
            names.add(repo)                      # ловим тот же проект, зеркалом
    return seen, names


# --- источник 1: Hugging Face Spaces -----------------------------------------
def src_hf_spaces(limit: int, token: str | None) -> list[dict]:
    hdr = {"Authorization": f"Bearer {token}"} if token else {}
    url = "https://huggingface.co/api/spaces?" + urllib.parse.urlencode(
        {"sort": "likes7d", "direction": "-1", "limit": limit, "full": "true"})
    out = []
    for s in http_json(url, hdr):
        sid = s.get("id", "")
        if "/" not in sid:
            continue
        sdk = s.get("sdk")
        out.append({"source": "hf_space", "repo": sid,
                    "url": f"https://huggingface.co/spaces/{sid}",
                    "clone_url": f"https://huggingface.co/spaces/{sid}",
                    "sdk": sdk, "signal": s.get("likes"),
                    "why": f"HF Space (sdk={sdk}) — AI-приложение, публичный код"})
    return out


# --- источник 2: GitHub search (свежие AI/SaaS) ------------------------------
def src_github(limit: int, token: str | None, since: str) -> list[dict]:
    hdr = {"Accept": "application/vnd.github+json"}
    if token:
        hdr["Authorization"] = f"Bearer {token}"
    q = f"topic:llm topic:ai created:>{since} saas in:name,description"
    url = "https://api.github.com/search/repositories?" + urllib.parse.urlencode(
        {"q": q, "sort": "updated", "order": "desc", "per_page": min(limit, 100)})
    out = []
    try:
        data = http_json(url, hdr)
    except Exception as e:
        print(f"[github] пропуск ({e})", file=sys.stderr)
        return out
    for r in data.get("items", []):
        out.append({"source": "github", "repo": r["full_name"],
                    "url": r["html_url"], "clone_url": r["clone_url"],
                    "sdk": r.get("language"), "signal": r.get("stargazers_count"),
                    "why": f"GitHub topic:llm/ai/saas, создан после {since}"})
    return out


# --- источник 3: Show HN (Algolia) → github-ссылки ---------------------------
def src_show_hn(limit: int) -> list[dict]:
    url = "http://hn.algolia.com/api/v1/search_by_date?" + urllib.parse.urlencode(
        {"query": "Show HN", "tags": "story", "hitsPerPage": limit})
    out, local = [], set()
    try:
        data = http_json(url)
    except Exception as e:
        print(f"[showhn] пропуск ({e})", file=sys.stderr)
        return out
    gh = re.compile(r"github\.com/([\w.-]+)/([\w.-]+)")
    for h in data.get("hits", []):
        blob = " ".join(str(h.get(k, "")) for k in ("url", "title", "story_text"))
        m = gh.search(blob)
        if not m:
            continue
        owner, repo = m.group(1), re.sub(r"\.git$", "", m.group(2))
        key = f"{owner}/{repo}".lower()
        if key in local:
            continue
        local.add(key)
        out.append({"source": "show_hn", "repo": f"{owner}/{repo}",
                    "url": f"https://github.com/{owner}/{repo}",
                    "clone_url": f"https://github.com/{owner}/{repo}.git",
                    "sdk": None, "signal": h.get("points"),
                    "why": f"Show HN: {str(h.get('title',''))[:80]}"})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=50, help="кандидатов на источник")
    ap.add_argument("--since", default="2026-01-01", help="GitHub: репо созданы после YYYY-MM-DD")
    ap.add_argument("--out", default=str(OUT))
    ap.add_argument("--only", default="", help="через запятую: hf,github,showhn (пусто=все)")
    args = ap.parse_args()

    hf_tok, gh_tok = read_hf_token(), os.environ.get("GITHUB_TOKEN")
    seen, seen_names = load_seen()
    print(f"seen-set: {len(seen)} уникальных owner/repo из context_cache "
          f"(HF-токен: {'есть' if hf_tok else 'нет'}, GH-токен: {'есть' if gh_tok else 'нет'})")

    only = {s.strip() for s in args.only.split(",") if s.strip()}
    sources = []
    if not only or "hf" in only:
        sources.append(lambda: src_hf_spaces(args.limit, hf_tok))
    if not only or "github" in only:
        sources.append(lambda: src_github(args.limit, gh_tok, args.since))
    if not only or "showhn" in only:
        sources.append(lambda: src_show_hn(args.limit))

    cands = []
    for fn in sources:
        try:
            cands += fn()
        except Exception as e:
            print(f"[источник] ошибка: {e}", file=sys.stderr)

    # --- дедуп: против seen + внутри батча --------------------------------
    fresh, batch, dropped = [], set(), 0
    for c in cands:
        owner_repo = c["repo"].lower()
        repo_only = owner_repo.split("/")[-1]
        if owner_repo in seen or repo_only in seen_names:
            dropped += 1
            continue                        # уже в нашем train/val/скрапе
        if owner_repo in batch:
            continue
        batch.add(owner_repo)
        fresh.append(c)

    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        for c in fresh:
            f.write(json.dumps(c, ensure_ascii=False) + "\n")

    by_src: dict[str, int] = {}
    for c in fresh:
        by_src[c["source"]] = by_src.get(c["source"], 0) + 1
    print(f"собрано {len(cands)} | выкинуто как seen/дубли {dropped} | "
          f"свежий holdout: {len(fresh)} → {args.out}")
    print("  по источникам:", by_src)


if __name__ == "__main__":
    main()
