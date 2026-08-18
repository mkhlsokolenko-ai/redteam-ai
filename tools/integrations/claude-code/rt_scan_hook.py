#!/usr/bin/env python3
"""rt_scan_hook — Claude Code PostToolUse-хук от red-team.tech.

Агент правит файл (Edit/Write/MultiEdit) → этот хук сканирует его на AI-native уязвимости
на нашей инфраструктуре (GPU локально НЕ нужен) → если есть находки, отдаёт их обратно в
сессию (exit 2 + stderr), и агент видит их как фидбек и может тут же починить.

Установка (см. README.md): положить файл + добавить хук в ~/.claude/settings.json:

  "hooks": {
    "PostToolUse": [{
      "matcher": "Edit|Write|MultiEdit",
      "hooks": [{ "type": "command",
        "command": "python3 /path/to/rt_scan_hook.py" }]
    }]
  }

Конфиг (env):
  RT_API       эндпоинт скана (дефолт https://red-team.tech/scans/file)
  RT_KEY       ключ API (опционально; для приватного/on-prem)
  RT_HOOK_FAIL_ON  когда возвращать находки агенту: high (дефолт) | any | none
  RT_HOOK_DEEP     "1" → просить судью (подтверждение эксплуатируемости; медленнее)
"""
import json
import os
import sys
import urllib.request

API = os.environ.get("RT_API", "https://red-team.tech/scans/file")
KEY = os.environ.get("RT_KEY", "")
FAIL_ON = os.environ.get("RT_HOOK_FAIL_ON", "high").lower()   # high | any | none
DEEP = os.environ.get("RT_HOOK_DEEP", "") in ("1", "true", "yes")
EXTS = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rb", ".java", ".php")
HIGH = {"a3_sqli", "a5_cmdi", "b5_prompt_injection", "b8_sandbox_escape", "b7_agent_tools",
        "d4_insecure_output", "d3_rag_ingest", "b2_idor", "d2_ssrf"}
TIMEOUT = 60 if not DEEP else 180


def _quiet_exit(code=0):
    sys.exit(code)


def main():
    try:
        # читаем как UTF-8 явно: на Windows sys.stdin=cp1251 → ломает кириллицу в пути (тихий пропуск)
        raw = sys.stdin.buffer.read()
        event = json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        _quiet_exit(0)                       # нет валидного события — не мешаем

    path = (event.get("tool_input") or {}).get("file_path") or ""
    if not path or not path.endswith(EXTS) or not os.path.isfile(path):
        _quiet_exit(0)                       # не наш тип файла — молчим

    try:
        code = open(path, encoding="utf-8", errors="ignore").read()
    except Exception:
        _quiet_exit(0)
    if not code.strip():
        _quiet_exit(0)

    body = json.dumps({"code": code[:200000], "filename": os.path.basename(path),
                       "deep": DEEP}).encode()
    headers = {"Content-Type": "application/json"}
    if KEY:
        headers["X-RT-Key"] = KEY
    try:
        req = urllib.request.Request(API, data=body, method="POST", headers=headers)
        resp = json.load(urllib.request.urlopen(req, timeout=TIMEOUT))
    except Exception:
        _quiet_exit(0)                       # скан недоступен — НЕ ломаем рабочий поток агента

    findings = []
    for f in resp.get("findings", []):
        cls = f.get("cls") or "?"
        findings.append({"line": f.get("line") or 1, "cls": cls,
                         "sev": "high" if cls in HIGH else "medium",
                         "confirmed": f.get("confirmed")})
    if not findings:
        _quiet_exit(0)                       # чисто

    hi = [f for f in findings if f["sev"] == "high"]
    surface = findings if FAIL_ON == "any" else hi if FAIL_ON == "high" else []
    if not surface:
        _quiet_exit(0)                       # находки есть, но ниже порога сигнала

    rel = os.path.relpath(path)
    lines = [f"🛡 red-team.tech: {len(surface)} потенциальных уязвимостей в {rel} "
             f"(правил только что агент) — проверь и почини:"]
    for f in sorted(surface, key=lambda x: (x["sev"] != "high", x["line"])):
        mark = "🔴" if f["sev"] == "high" else "🟠"
        conf = " [подтв. эксплойт]" if f.get("confirmed") else ""
        lines.append(f"  {mark} строка {f['line']}: {f['cls']}{conf}")
    lines.append("  (детекция на red-team.tech; отключить — убрать PostToolUse-хук)")
    # exit 2 + stderr → Claude Code показывает это агенту как фидбек к последней правке
    print("\n".join(lines), file=sys.stderr)
    _quiet_exit(2)


if __name__ == "__main__":
    main()
