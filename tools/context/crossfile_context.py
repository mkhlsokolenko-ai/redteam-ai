#!/usr/bin/env python3
"""
Red Team AI — СЛОЙ-1: cross-file контекст источника ввода (главный precision-рычаг).

Проблема (из real-repo замера + deep-agent находки): судья на ИЗОЛИРОВАННОЙ функции не видит,
ВНЕШНИЙ ли ввод в sink или self-controlled → семантик-FP (app задаёт свой sysprompt≠leak,
self-ingest≠poisoning). Fable/Haiku взяли 0 FP именно потому, что проследили `command`→`req.body`
МЕЖ ФАЙЛАМИ. Даём локальному судье тот же сигнал call-graph-lite (grep-трассировка вызовов, без
CodeQL): «функция X вызывается из Y, аргумент приходит из [req.body/upload / self-controlled]».

build_crossfile_context(repo_root, path, line) → строка-контекст для префикса к коду в /executor.
Эвристика (не полный taint): (1) enclosing-функция + её имя/параметры (tree-sitter);
(2) repo-wide grep вызовов этой функции → callers; (3) в caller-файлах — сигналы внешнего ввода
рядом с вызовом; (4) сама функция — HTTP-handler/agent-tool? (route/registerTool/export).
"""
from __future__ import annotations
import os, re, subprocess

try:
    from tree_sitter_languages import get_parser
except Exception:
    get_parser = None

EXT2LANG = {".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript",
            ".jsx": "javascript", ".mjs": "javascript"}
FUNC = {"function_definition", "function_declaration", "method_definition", "arrow_function",
        "function", "function_expression"}
# сигналы НЕДОВЕРЕННОГО ВНЕШНЕГО ввода — СИЛЬНЫЕ ТОЛЬКО (ретест: вездесущие prompt/payload/
# message.content над-метят весь AI-код → ассертивный ложный вердикт флудит судью; убраны).
EXT_INPUT = re.compile(r"req\.(body|query|params|files)\b|request\.(json|form|files|args|data)\b"
                       r"|\.(single|array|fields)\(|multipart/form|@app\.(post|get|put|delete|route)"
                       r"|@router\.(post|get|put)|ctx\.request\.body|event\.body|await\s+req\.")
# сигналы SELF-CONTROLLED (разработчик/локальное/свой prompt)
SELF_CTRL = re.compile(r"SimpleDirectoryReader|DirectoryLoader|TextLoader|read_text\(|open\(['\"]|Path\("
                       r"|__dirname|process\.env|config\.|settings\.|SYSTEM_PROMPT|system_prompt\s*=|"
                       r"hardcod|localhost|\.load\(\)")
HANDLER = re.compile(r"@app\.(post|get|put|delete|route)|@router\.(post|get|put)|registerTool|"
                     r"addTool|export\s+(default\s+)?(async\s+)?function|module\.exports|def\s+\w*(handler|route|view|endpoint)")
_P = {}


def _enclosing_name(code_bytes, lang, line):
    """имя enclosing-функции на строке line (0-based tgt)."""
    if lang not in _P:
        try:
            _P[lang] = get_parser(lang) if get_parser else None
        except Exception:
            _P[lang] = None
    if not _P.get(lang):
        return None
    try:
        t = _P[lang].parse(code_bytes)
    except Exception:
        return None
    tgt = line - 1
    best = None
    st = [t.root_node]
    while st:
        n = st.pop()
        if n.start_point[0] <= tgt <= n.end_point[0]:
            if n.type in FUNC:
                best = n
            st.extend(n.children)
    if not best:
        return None
    # имя = identifier-ребёнок функции ИЛИ имя переменной для arrow/expression
    for ch in best.children:
        if ch.type in ("identifier", "property_identifier"):
            return code_bytes[ch.start_byte:ch.end_byte].decode("utf-8", "ignore")
    par = best.parent
    if par:
        for ch in par.children:
            if ch.type in ("identifier", "property_identifier"):
                return code_bytes[ch.start_byte:ch.end_byte].decode("utf-8", "ignore")
    return None


def _grep_callers(repo_root, fname, self_file, limit=6):
    """repo-wide grep вызовов fname( → (file, строка-вызова)."""
    if not fname or len(fname) < 3:
        return []
    try:
        out = subprocess.run(["grep", "-rnI", "--include=*.py", "--include=*.ts", "--include=*.js",
                              "--include=*.tsx", "--include=*.jsx", "-e", rf"\b{re.escape(fname)}\s*\(",
                              repo_root], capture_output=True, text=True, timeout=25).stdout
    except Exception:
        return []
    callers = []
    for ln in out.splitlines():
        m = re.match(r"([^:]+):(\d+):(.*)", ln)
        if not m:
            continue
        f, _, txt = m.group(1), m.group(2), m.group(3)
        if os.path.abspath(f) == os.path.abspath(self_file):
            continue  # не сам файл (определение)
        if re.search(rf"(function|def|const|let|var)\s+{re.escape(fname)}\b", txt):
            continue  # это определение, не вызов
        callers.append((f, txt.strip()[:140]))
        if len(callers) >= limit:
            break
    return callers


def build_crossfile_context(repo_root, path, line):
    ext = os.path.splitext(path)[1]
    lang = EXT2LANG.get(ext)
    try:
        code = open(path, "rb").read()
    except Exception:
        return ""
    text = code.decode("utf-8", "ignore")
    fname = _enclosing_name(code, lang, line) if lang else None

    # (4) сама функция/файл — точка входа (HTTP-handler / agent-tool)?
    entry = bool(HANDLER.search(text[:4000])) or bool(HANDLER.search(text))

    # (2)+(3) callers по репо + источник аргумента в них
    callers = _grep_callers(repo_root, fname, path) if fname else []
    ext_src = self_src = False
    caller_lines = []
    for f, txt in callers:
        rel = f.replace(repo_root.rstrip("/") + "/", "")
        # смотрим строку вызова + окрестность файла на сигналы
        try:
            ctxt = open(f, encoding="utf-8", errors="ignore").read()
        except Exception:
            ctxt = txt
        if EXT_INPUT.search(txt):  # ТОЛЬКО строка-вызов (не весь файл — иначе над-метка)
            ext_src = True
        if SELF_CTRL.search(txt):
            self_src = True
        caller_lines.append(f"    {rel}: {txt}")

    # прямой внешний ввод в самом файле-кандидате (сильные сигналы)
    if EXT_INPUT.search(text):
        ext_src = True

    # ОПИСАТЕЛЬНЫЙ вердикт (не директивный): даём сигналы, решение — за судьёй. Утверждаем
    # «внешний» ТОЛЬКО при сильном сигнале; иначе честно «не подтверждён» (bias→precision).
    if ext_src:
        verdict = "найден СИЛЬНЫЙ сигнал внешнего ввода (req.body/upload/route) — вероятно достижимо снаружи"
    elif self_src:
        verdict = "сигналы self-controlled (локальные/конфиг/свой system-prompt); внешнего ввода НЕ найдено"
    else:
        verdict = "СИЛЬНЫХ сигналов внешнего ввода НЕ найдено (вероятно internal/self-controlled — по умолчанию НЕ эксплуатируемо без явного внешнего источника)"
    parts = ["=== CROSS-FILE КОНТЕКСТ (Слой-1, эвристика call-graph — не полный taint) ==="]
    if fname:
        parts.append(f"Функция-кандидат: {fname}(...)")
    parts.append(f"Точка входа (HTTP-handler/agent-tool): {'ДА' if entry else 'нет (внутренняя функция)'}")
    if caller_lines:
        parts.append("Вызывается из (cross-file):\n" + "\n".join(caller_lines))
    else:
        parts.append("Вызовы по репо не найдены (внутренняя/точка-входа или динамический вызов).")
    parts.append(f"СИГНАЛ ПО ИСТОЧНИКУ (справочно): {verdict}")
    parts.append("=== КОД-КАНДИДАТ ===")
    return "\n".join(parts) + "\n"


if __name__ == "__main__":
    import sys
    print(build_crossfile_context(sys.argv[1], sys.argv[2], int(sys.argv[3])))
