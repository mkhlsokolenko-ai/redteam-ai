#!/usr/bin/env python3
"""rt_mcp_server — MCP-сервер red-team.tech (stdio, stdlib-only).

Экспортит AI-native security-скан как MCP-инструмент для любого MCP-клиента (Cursor, Codex,
Claude Desktop, Claude Code, Continue). Агент вызывает tool `scan_code` → код уходит на нашу
инфраструктуру (или on-prem) → возвращаются находки (prompt injection, утечки в embeddings,
RAG-poisoning, sandbox-escape + классика). GPU локально не нужен, зависимостей нет.

Подключение (например, Cursor / Claude Desktop, ~/.cursor/mcp.json или claude_desktop_config.json):

  {
    "mcpServers": {
      "red-team-tech": {
        "command": "python3",
        "args": ["/ABS/PATH/tools/integrations/mcp/rt_mcp_server.py"]
      }
    }
  }

Конфиг (env): RT_API (дефолт https://red-team.tech/scans/file) · RT_KEY (on-prem/приватный).

Транспорт: newline-delimited JSON-RPC 2.0 по stdin/stdout (stdio-MCP). Логи — только в stderr.
"""
import json
import os
import sys
import urllib.request

API = os.environ.get("RT_API", "https://red-team.tech/scans/file")
KEY = os.environ.get("RT_KEY", "")
PROTO = "2024-11-05"
HIGH = {"a3_sqli", "a5_cmdi", "b5_prompt_injection", "b8_sandbox_escape", "b7_agent_tools",
        "d4_insecure_output", "d3_rag_ingest", "b2_idor", "d2_ssrf"}

TOOLS = [{
    "name": "scan_code",
    "description": ("Проверить фрагмент кода на AI-native и классические уязвимости через red-team.tech "
                    "(prompt injection, утечки в embeddings, RAG-poisoning, insecure output, sandbox-escape, "
                    "SQLi, command injection, IDOR, SSRF). Возвращает класс, строку и важность каждой находки. "
                    "Вызывай после генерации/правки кода, который работает с вводом, LLM, БД, файлами или сетью."),
    "inputSchema": {
        "type": "object",
        "properties": {
            "code": {"type": "string", "description": "Исходный код для проверки"},
            "filename": {"type": "string", "description": "Имя файла (для контекста языка), опционально"},
            "deep": {"type": "boolean", "description": "true → судья подтверждает эксплуатируемость (медленнее)"},
        },
        "required": ["code"],
    },
}]


def log(msg):
    print(f"[rt-mcp] {msg}", file=sys.stderr, flush=True)


def _send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _result(rid, result):
    _send({"jsonrpc": "2.0", "id": rid, "result": result})


def _error(rid, code, message):
    _send({"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}})


def _scan(code, filename="snippet", deep=False):
    body = json.dumps({"code": (code or "")[:200000], "filename": filename or "snippet",
                       "deep": bool(deep)}).encode()
    headers = {"Content-Type": "application/json"}
    if KEY:
        headers["X-RT-Key"] = KEY
    req = urllib.request.Request(API, data=body, method="POST", headers=headers)
    resp = json.load(urllib.request.urlopen(req, timeout=200 if deep else 60))
    findings = resp.get("findings", [])
    if not findings:
        return "✓ Чисто — уязвимостей не найдено."
    lines = [f"Найдено уязвимостей: {len(findings)}"]
    for f in findings:
        cls = f.get("cls") or "?"
        sev = "high" if cls in HIGH else "medium"
        conf = " [подтверждено эксплойтом]" if f.get("confirmed") else ""
        lines.append(f"  • строка {f.get('line') or 1}: {cls} ({sev}){conf}")
    lines.append("Почини их и перепроверь. Детали: https://red-team.tech/methodology")
    return "\n".join(lines)


def handle(msg):
    method = msg.get("method")
    rid = msg.get("id")
    is_notification = "id" not in msg

    if method == "initialize":
        _result(rid, {"protocolVersion": PROTO, "capabilities": {"tools": {}},
                      "serverInfo": {"name": "red-team-tech", "version": "1.0.0"}})
    elif method == "notifications/initialized" or is_notification:
        return                                   # уведомления — без ответа
    elif method == "ping":
        _result(rid, {})
    elif method == "tools/list":
        _result(rid, {"tools": TOOLS})
    elif method == "tools/call":
        params = msg.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name != "scan_code":
            _error(rid, -32602, f"неизвестный инструмент: {name}"); return
        try:
            text = _scan(args.get("code", ""), args.get("filename", "snippet"), args.get("deep", False))
            _result(rid, {"content": [{"type": "text", "text": text}], "isError": False})
        except Exception as e:
            log(f"scan fail: {e}")
            _result(rid, {"content": [{"type": "text", "text": f"Скан не удался: {e}"}], "isError": True})
    else:
        if not is_notification:
            _error(rid, -32601, f"метод не поддержан: {method}")


def main():
    log(f"старт, API={API}")
    for raw in sys.stdin.buffer:                 # stdin.buffer → сами декодируем UTF-8 (Windows-cp1251-safe)
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        try:
            handle(msg)
        except Exception as e:
            log(f"handle fail: {e}")


if __name__ == "__main__":
    main()
