# Vendored: whitney (transilienceai/whitney)
Semgrep-правила prompt-injection + insecure-output. Вендорены 2026-08-05.
- prompt_injection_taint.yaml — taint-mode (нужен Semgrep PRO для cross-function; на CE не считает)
- prompt_injection_critical_sinks.yaml — presence: PALChain/SQLDatabaseChain/PythonAstREPLTool (b5/d4)
- prompt_injection_structural.yaml — structural: code-prompt-injection-risk (b5) — на CE это основной рабочий
Маппинг на наши классы — через argus_harvest._map_check_id (prompt-injection→b5). Prodrepo: 88 b5-кандидатов
(после prefilter). Критик-синки=0 на prodrepo (нет LangChain-chains), сработают на LangChain-репо.
