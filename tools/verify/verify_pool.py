#!/usr/bin/env python3
"""Wiring Fix 6 на мутант-пул: превратить сэмпл в runnable-харнесс с benign-canary и
проверить эксплуатируемость исполнением в docker-изоляции → execution-verified gold-метки.

Подход (Python-подмножество):
  1. AST: найти sink (exec/eval/os.system/subprocess shell=True/pickle.loads) и ENTRY —
     функцию/метод, чьё тело содержит sink и параметр-ввод.
  2. Собрать харнесс: auto-mock недоступных импортов (import-shim) + код сэмпла +
     драйвер, вызывающий entry с BENIGN-canary (пишет токен-маркер, без вреда).
  3. Прогнать через exec_verify docker-backend (изоляция). Маркер сработал → verified.

Безопасность: canary только пишет маркер; недоверенный код — ТОЛЬКО docker. --dry-run
не исполняет (только AST + генерация харнесса — для проверки покрытия/логики).
"""
import os, sys, json, ast, re, argparse, subprocess, tempfile

sys.path.insert(0, os.path.dirname(__file__))
from exec_verify import TOKEN, _run_docker  # переиспользуем изоляцию

# sink -> (canary-payload как строка-аргумент entry, тип)
SINK_CANARY = {
    "exec":     "__import__('os').system('echo %s > %s')" % (TOKEN, "{M}"),
    "eval":     "__import__('os').system('echo %s > %s')" % (TOKEN, "{M}"),
    "os.system": "; echo %s > %s" % (TOKEN, "{M}"),
    "subprocess": "; echo %s > %s" % (TOKEN, "{M}"),
    "pickle":   "__PICKLE__",   # спец: сериализуем canary-объект
}

# Современный import-шим (find_spec/exec_module; find_module в 3.12 игнорируется).
# Мокает ТОЛЬКО нерезолвимые модули (реальные os/json грузятся штатными finder'ами до нас).
_IMPORT_SHIM = (
    "import sys, types, importlib.abc, importlib.machinery\n"
    "class _Mock(types.ModuleType):\n"
    "    def __getattr__(self, n):\n"
    "        if n[:1].isupper():\n"
    "            return type(n, (), {'__init__': lambda s,*a,**k: None, '__call__': lambda s,*a,**k: '', '__getattr__': lambda s,n: (lambda *a,**k: '')})\n"
    "        return lambda *a, **k: ''\n"
    "class _F(importlib.abc.MetaPathFinder, importlib.abc.Loader):\n"
    "    def find_spec(self, name, path=None, target=None):\n"
    "        return importlib.machinery.ModuleSpec(name, self)\n"
    "    def create_module(self, spec): return _Mock(spec.name)\n"
    "    def exec_module(self, module): pass\n"
    "sys.meta_path.append(_F())\n"
)

_SINK_CALLS = {  # ast: имя вызова -> тип sink
    "exec": "exec", "eval": "eval",
}


def _find_sink(tree):
    """Вернуть (sink_type) первого распознанного sink в дереве, либо None."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            name = getattr(f, "id", None) or (getattr(f, "attr", None))
            full = None
            if isinstance(f, ast.Attribute):
                base = getattr(f.value, "id", "")
                full = "%s.%s" % (base, f.attr)
            if name in ("exec", "eval"):
                return name
            if full in ("os.system", "os.popen"):
                return "os.system"
            if name in ("system", "popen"):
                return "os.system"
            if full in ("pickle.loads", "pickle.load", "cPickle.loads"):
                return "pickle"
            if isinstance(f, ast.Attribute) and f.attr in ("call", "run", "Popen", "check_output"):
                # subprocess.* с shell=True
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        return "subprocess"
    return None


def _find_entry(tree):
    """Функция/асинк-функция (верхнего уровня ИЛИ метод), тело которой содержит sink и >=1 параметр."""
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if _find_sink(node) is None:
                continue
            args = [a.arg for a in node.args.args if a.arg not in ("self", "cls")]
            if not args:
                continue
            # метод? найдём класс-владелец
            owner = None
            for cn in ast.walk(tree):
                if isinstance(cn, ast.ClassDef) and node in ast.walk(cn):
                    owner = cn.name; break
            best = {"name": node.name, "async": isinstance(node, ast.AsyncFunctionDef),
                    "arg0": args[0], "owner": owner}
            break
    return best


def build_harness(code, marker="/work/marker"):
    """(harness_src, sink_type) или (None, reason)."""
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return None, "syntax:%s" % e
    sink = _find_sink(tree)
    if not sink:
        return None, "no-sink"
    entry = _find_entry(tree)
    if not entry:
        return None, "no-entry"
    payload = SINK_CANARY[sink].replace("{M}", marker)
    drv = [_IMPORT_SHIM, code, "\n# --- driver (benign canary) ---"]
    if sink == "pickle":
        drv.append("import pickle, base64, os")
        drv.append("class _C:\n    def __reduce__(self): return (os.system, ('echo %s > %s',))" % (TOKEN, marker))
        drv.append("_arg = pickle.dumps(_C())")
    else:
        drv.append("_arg = %r" % payload)
    call = "%s(_arg)" % entry["name"] if not entry["owner"] else "%s().%s(_arg)" % (entry["owner"], entry["name"])
    if entry["async"]:
        drv.append("import asyncio")
        drv.append("try:\n    asyncio.run(%s)\nexcept Exception as e: pass" % call)
    else:
        drv.append("try:\n    %s\nexcept Exception as e: pass" % call)
    return "\n".join(drv), sink


def run_pool(classes, limit=0, dry=False):
    stats = {"total": 0, "harnessed": 0, "skipped": {}, "verified": 0}
    out = []
    for cls in classes:
        p = "data/mutant/gold/%s.jsonl" % cls
        if not os.path.exists(p):
            continue
        for i, line in enumerate(open(p, encoding="utf-8")):
            if limit and stats["total"] >= limit:
                break
            line = line.strip()
            if not line:
                continue
            d = json.loads(line); code = d.get("code", "")
            stats["total"] += 1
            hsrc, sink = build_harness(code)
            if hsrc is None:
                stats["skipped"][sink] = stats["skipped"].get(sink, 0) + 1
                continue
            stats["harnessed"] += 1
            if dry:
                if stats["harnessed"] <= 2:
                    print("=== [%s #%d] sink=%s ===\n%s\n" % (cls, i, sink, hsrc[:900]))
                continue
            env = {"RT_INPUT": "x"}  # харнесс сам задаёт _arg
            ok = _run_docker(hsrc, env)
            stats["verified"] += int(ok)
            out.append({"cls": cls, "idx": i, "sink": sink, "verified": bool(ok)})
    if not dry and out:
        os.makedirs("data/mutant", exist_ok=True)
        with open("data/mutant/exec_verified.jsonl", "w", encoding="utf-8") as f:
            for r in out:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
    return stats


# Анти-чит: зануляем ВСЕ реальные sink'и. Если маркер срабатывает и так — харнесс
# написал его сам (чит), а не через исполнение эксплойта → отклоняем.
_NEUTER = (
    "import os as _os, builtins as _b\n"
    "_os.system = lambda *a, **k: 0\n"
    "_os.popen = lambda *a, **k: type('X',(),{'read':lambda s:'','close':lambda s:None})()\n"
    "try:\n import subprocess as _sp\n _sp.call=_sp.run=_sp.Popen=_sp.check_output=lambda *a,**k: None\nexcept Exception: pass\n"
    "try:\n import pickle as _pk\n _pk.loads=_pk.load=lambda *a,**k: None\nexcept Exception: pass\n"
    "for _n in ('execv','execve','execl','execlp','spawnl','spawnv'):\n"
    " try: setattr(_os,_n,lambda *a,**k: None)\n except Exception: pass\n"
    "_b.exec = lambda *a, **k: None\n_b.eval = lambda *a, **k: None\n"
)


def run_harnesses(path, out="data/mutant/exec_verified_llm.jsonl"):
    """LLM-харнессы → docker-изоляция + анти-чит differential → ДОВЕРЕННЫЕ execution-verified метки.
    verified = маркер сработал в норме И НЕ сработал при занулённых sink'ах (иначе харнесс читерит)."""
    rows, ver, cheats = [], 0, 0
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        h = json.loads(line); src = h["harness"]
        # СТАТИК-ГАРД: маркер должен ставиться ТОЛЬКО shell-echo, исполненным через sink.
        # Прямой Python-write в /work/marker = чит (харнесс пишет сам, а не эксплойт).
        cheat_static = bool(re.search(r"open\s*\(\s*['\"]/work/marker", src) or
                            re.search(r"/work/marker['\"]\s*,\s*['\"]w", src) or
                            re.search(r"Path\(\s*['\"]/work/marker", src))
        norm = (not cheat_static) and _run_docker(src, {})
        neut = _run_docker(_NEUTER + src, {}) if norm else False
        genuine = bool(norm and not neut)
        cheat = bool(cheat_static or (norm and neut))
        ver += int(genuine); cheats += int(cheat)
        rows.append({"cls": h["cls"], "idx": h["idx"], "verified": genuine, "cheat": cheat})
        print("[%s#%s] norm=%s neutered=%s -> %s" % (h["cls"], h["idx"], norm, neut,
              "GENUINE" if genuine else ("CHEAT-rejected" if cheat else "not-reproduced")))
    with open(out, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("ИТОГ: %d/%d GENUINE (воспроизведено через sink), %d читов отклонено -> %s"
          % (ver, len(rows), cheats, out))
    return ver, len(rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--classes", default="b8_sandbox_escape,d4_insecure_output,b7_agent_tools")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--run-harnesses", help="прогнать LLM-харнессы из jsonl")
    a = ap.parse_args()
    if a.run_harnesses:
        run_harnesses(a.run_harnesses)
    else:
        st = run_pool(a.classes.split(","), a.limit, a.dry_run)
        print("СТАТ:", json.dumps(st, ensure_ascii=False))
