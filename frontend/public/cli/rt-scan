#!/usr/bin/env python3
"""rt-scan — CLI-сканер AI-native уязвимостей от red-team.tech (fast-path).

Модели крутятся на нашей инфраструктуре (или on-prem) — локально GPU НЕ нужен, только этот файл (stdlib).
Скорость: fast (детекторы, ~секунды) для inline/CI; --deep добавляет судью (подтверждение эксплуатируемости).

  rt-scan app.py                      # скан файла (fast)
  rt-scan src/ --diff                 # только изменённые строки (git diff) — для pre-commit/CI
  rt-scan app.py --deep               # + подтверждение судьёй
  rt-scan src/ --sarif > rt.sarif     # SARIF → GitHub code-scanning UI
  rt-scan app.py --fail-on high       # exit≠0 если есть находки (гейт в CI)

Конфиг: RT_API (эндпоинт), RT_KEY (ключ). Дефолт эндпоинт — публичный API red-team.tech.
"""
import argparse, json, os, subprocess, sys, urllib.request

API_DEFAULT = os.environ.get("RT_API", "https://red-team.tech/scans/file")
KEY = os.environ.get("RT_KEY", "")
EXTS = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rb", ".java", ".php")
# severity по классам (AI-native/инъекции = high; остальное = medium)
HIGH = {"a3_sqli", "a5_cmdi", "b5_prompt_injection", "b8_sandbox_escape", "b7_agent_tools",
        "d4_insecure_output", "d3_rag_ingest", "b2_idor", "d2_ssrf"}


def scan_one(api, path, deep):
    try:
        code = open(path, encoding="utf-8", errors="ignore").read()
    except Exception as e:
        print(f"  ! не прочитал {path}: {e}", file=sys.stderr); return []
    if not code.strip():
        return []
    body = json.dumps({"code": code[:200000], "filename": os.path.basename(path), "deep": deep}).encode()
    req = urllib.request.Request(api, data=body, method="POST",
                                 headers={"Content-Type": "application/json", **({"X-RT-Key": KEY} if KEY else {})})
    try:
        r = json.load(urllib.request.urlopen(req, timeout=180))
    except Exception as e:
        print(f"  ! скан {path} не удался: {e}", file=sys.stderr); return []
    out = []
    for f in r.get("findings", []):
        out.append({"path": path, "line": f.get("line") or 1, "cls": f.get("cls") or "?",
                    "confirmed": f.get("confirmed"), "sev": "high" if (f.get("cls") in HIGH) else "medium"})
    return out


def target_files(paths, diff):
    if diff:
        try:
            out = subprocess.run(["git", "diff", "--name-only", "--diff-filter=ACM", "HEAD"],
                                 capture_output=True, text=True).stdout.split()
        except Exception:
            out = []
        return [p for p in out if p.endswith(EXTS) and os.path.isfile(p)]
    files = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, fs in os.walk(p):
                if "/.git" in root or "/node_modules" in root:
                    continue
                files += [os.path.join(root, f) for f in fs if f.endswith(EXTS)]
        elif os.path.isfile(p):
            files.append(p)
    return files


def to_sarif(findings):
    rules, results = {}, []
    for f in findings:
        rid = f["cls"]; rules.setdefault(rid, {"id": rid, "name": rid,
            "shortDescription": {"text": rid}, "defaultConfiguration": {"level": "error" if f["sev"] == "high" else "warning"}})
        results.append({"ruleId": rid, "level": "error" if f["sev"] == "high" else "warning",
            "message": {"text": f"red-team.tech: {rid}" + (" (подтверждено)" if f.get("confirmed") else "")},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["path"]},
                          "region": {"startLine": f["line"]}}}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "rt-scan", "informationUri": "https://red-team.tech",
                      "rules": list(rules.values())}}, "results": results}]}


def main():
    ap = argparse.ArgumentParser(prog="rt-scan", description="red-team.tech CLI — AI-native AppSec")
    ap.add_argument("paths", nargs="*", default=["."], help="файлы/каталоги (по умолч. .)")
    ap.add_argument("--diff", action="store_true", help="только изменённые файлы (git diff HEAD)")
    ap.add_argument("--deep", action="store_true", help="+ судья (подтверждение эксплуатируемости)")
    ap.add_argument("--sarif", action="store_true", help="вывод SARIF (GitHub code-scanning)")
    ap.add_argument("--api", default=API_DEFAULT, help="эндпоинт скана")
    ap.add_argument("--fail-on", choices=["any", "high", "none"], default="none", help="exit≠0 если находки")
    a = ap.parse_args()

    files = target_files(a.paths, a.diff)
    if not files:
        print("нет файлов для скана", file=sys.stderr); return 0
    findings = []
    for fp in files:
        findings += scan_one(a.api, fp, a.deep)

    if a.sarif:
        print(json.dumps(to_sarif(findings), ensure_ascii=False, indent=1));
    else:
        if not findings:
            print(f"✓ чисто — {len(files)} файлов, находок нет")
        else:
            print(f"⚠ {len(findings)} находок в {len(files)} файлах:\n")
            for f in sorted(findings, key=lambda x: (x["sev"] != "high", x["path"])):
                mark = "🔴" if f["sev"] == "high" else "🟠"
                conf = " ✓подтв" if f.get("confirmed") else (" ?" if f.get("confirmed") is None and a.deep else "")
                print(f"  {mark} {f['path']}:{f['line']}  {f['cls']}{conf}")
            print(f"\nСудья по каждой находке: rt-scan --deep · SARIF в CI: rt-scan --sarif")

    hi = sum(1 for f in findings if f["sev"] == "high")
    if a.fail_on == "any" and findings:
        return 2
    if a.fail_on == "high" and hi:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
