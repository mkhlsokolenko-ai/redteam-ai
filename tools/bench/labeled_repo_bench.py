#!/usr/bin/env python3
"""Labeled real-repo бенч: ПОЛНЫЙ пайплайн (thorough = Semgrep+CodeQL+supply+isolation+gitleaks →
Экзекьютер) на намеренно-уязвимых репо с задокументированными классами уязвимостей.

Ground truth = класс присутствует в репо (по документации приложения). Детекция = флагнули ≥1
находку этого класса. Наши-17 подтверждает Экзекьютер; нативные CWE — scanner-confirmed (flag-everything).
Запуск на боксе: .venv/bin/python tools/bench/labeled_repo_bench.py
"""
import collections
import json

import httpx

SCAN = "http://127.0.0.1:8910/scan"

# намеренно-уязвимые приложения + их известные классы (наши-17 и/или нативные CWE CodeQL)
REPOS = {
    "dvna":      ("https://github.com/appsecco/dvna",             # Damn Vulnerable NodeJS App
                  {"a3_sqli", "a5_cmdi", "d4_insecure_output", "d2_ssrf", "b2_idor", "js/xss", "js/xxe"}),
    "nodegoat":  ("https://github.com/OWASP/NodeGoat",            # OWASP NodeGoat
                  {"a3_sqli", "d2_ssrf", "js/xss", "b2_idor"}),
    "dvpwa":     ("https://github.com/anxolerd/dvpwa",            # Damn Vulnerable Python Web App
                  {"a3_sqli", "py/reflective-xss"}),
    "vulnflask": ("https://github.com/we45/Vulnerable-Flask-App",  # Vulnerable Flask App
                  {"a3_sqli", "a5_cmdi", "d2_ssrf"}),
    "juiceshop": ("https://github.com/juice-shop/juice-shop",     # OWASP Juice Shop
                  {"a3_sqli", "js/xss", "b2_idor"}),
}


def scan(url):
    try:
        r = httpx.post(SCAN, json={"repo_url": url, "tier": "thorough"}, timeout=1500)
        return r.json()
    except Exception as e:
        return {"error": str(e)}


def main():
    results = {}
    for name, (url, gt) in REPOS.items():
        d = scan(url)
        if "error" in d or "findings" not in d:
            print(f"{name}: ERR {d.get('error') or d}", flush=True)
            results[name] = {"gt": sorted(gt), "found": [], "caught": [], "err": d.get("error") or str(d)}
            continue
        fs = d.get("findings", [])
        found = set(f["cls"] for f in fs)
        caught = gt & found
        results[name] = {"gt": sorted(gt), "found": sorted(found), "caught": sorted(caught),
                         "n_findings": len(fs), "loc": d.get("loc")}
        print(f"{name}: findings={len(fs)} loc={d.get('loc')} | GT={len(gt)} поймано={len(caught)} → {sorted(caught)}", flush=True)
    json.dump(results, open("/root/labeled_bench.json", "w"), ensure_ascii=False, indent=1)

    print("\n=== ПО КЛАССАМ: детекция на labeled уязвимых репо ===")
    allcls = set()
    for r in results.values():
        allcls |= set(r["gt"])
    for c in sorted(allcls):
        exp = [n for n, r in results.items() if c in r["gt"]]
        det = [n for n, r in results.items() if c in r.get("caught", [])]
        rate = f"{len(det)}/{len(exp)}"
        print(f"  {c:34} детект {rate:>5}  ({'/'.join(det) or '—'})")
    tot_gt = sum(len(r["gt"]) for r in results.values())
    tot_ok = sum(len(r["caught"]) for r in results.values())
    print(f"\nИТОГО class-level recall: {tot_ok}/{tot_gt} = {tot_ok/max(1,tot_gt):.0%}")
    print("LABELED_DONE")


if __name__ == "__main__":
    main()
