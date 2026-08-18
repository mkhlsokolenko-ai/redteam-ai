# red-team.tech → MCP-сервер

AI-native security-скан как MCP-инструмент для любого MCP-клиента: **Cursor, Codex, Claude Desktop,
Claude Code, Continue**. Агент сам вызывает `scan_code` после генерации кода → получает находки
(prompt injection, утечки в embeddings, RAG-poisoning, sandbox-escape + классика) и чинит.

Один файл на stdlib Python, без зависимостей. GPU локально не нужен — модели на red-team.tech (или on-prem).

## Установка

1. Скачай сервер:
   ```bash
   curl -fsSL https://red-team.tech/cli/rt-mcp-server.py -o rt-mcp-server.py
   ```
2. Добавь в конфиг MCP-клиента:

   **Cursor** (`~/.cursor/mcp.json`) / **Claude Desktop** (`claude_desktop_config.json`):
   ```json
   {
     "mcpServers": {
       "red-team-tech": {
         "command": "python3",
         "args": ["/ABS/PATH/rt-mcp-server.py"]
       }
     }
   }
   ```

   **Claude Code** (`.mcp.json` в проекте или `claude mcp add`):
   ```bash
   claude mcp add red-team-tech -- python3 /ABS/PATH/rt-mcp-server.py
   ```
3. Перезапусти клиент. Появится инструмент `scan_code` — агент вызовет его сам, или попроси
   «проверь этот код через red-team.tech».

## Инструмент

`scan_code(code, filename?, deep?)` → список находок с классом, строкой и важностью.
`deep=true` — судья подтверждает эксплуатируемость (медленнее, точнее).

## On-prem / приватный контур

Задай env для процесса сервера:
- `RT_API=https://твой-хост/scans/file`
- `RT_KEY=…`

Код уходит только на твой воркер. (В конфиге MCP-клиента env задаётся в блоке `"env": {...}`.)

## Протокол

stdio-MCP, newline-delimited JSON-RPC 2.0, protocolVersion `2024-11-05`. Методы: `initialize`,
`tools/list`, `tools/call`, `ping`. Логи — только в stderr, stdout чистый под протокол.
