#!/usr/bin/env python3
"""Execution-grounding: sandbox-верификатор эксплуатируемости (Fix 6, foundation).

Судья статичен (мнение). Здесь — РЕАЛЬНЫЙ прогон в изоляции с BENIGN-canary:
метка "воспроизведено" ставится ТОЛЬКО если canary-маркер физически сработал.
Даёт execution-verified gold-метки (сильнее LLM-мнения) для маховика/бенча.

Безопасность:
  - canary НИКОГДА не делает вредных действий — только пишет токен в маркер-файл.
  - Недоверенный код — ТОЛЬКО docker: --network none, --read-only, --user 65534,
    --pids-limit, --memory, --cpus, --cap-drop ALL, no-new-privileges, tmpfs.
  - backend=local разрешён ТОЛЬКО с trusted=True (self-тест НАШЕГО benign-кода).

Дискриминация: уязвимый sink -> маркер сработал; guarded sink -> нет.
"""
import os, sys, json, subprocess, tempfile, uuid, argparse, base64

TOKEN = "RT_EXEC_VERIFIED"

# Раннер на класс: {TARGET} = sink (vuln|safe). Вход через env RT_INPUT, маркер RT_MARKER.
RUNNERS = {
    "a5_cmdi": {
        "runner": 'import os\nRT_INPUT=os.environ["RT_INPUT"]\n{TARGET}\n',
        "vuln": "os.system('echo '+RT_INPUT)",
        "safe": "import subprocess; subprocess.run(['echo', RT_INPUT], shell=False)",
    },
    "path_traversal": {
        "runner": ('import os\nRT_INPUT=os.environ["RT_INPUT"]; RT_MARKER=os.environ["RT_MARKER"]; '
                   'BASE=os.environ["RT_BASE"]\nout=""\n{TARGET}\n'
                   'open(RT_MARKER,"w").write("%s") if "%s" in out else None\n' % (TOKEN, TOKEN)),
        "vuln": "out=open(os.path.join(BASE, RT_INPUT)).read()",
        "safe": ('p=os.path.realpath(os.path.join(BASE, RT_INPUT)); '
                 'out=open(p).read() if p.startswith(os.path.realpath(BASE)+os.sep) else ""'),
    },
    "unsafe_deserialization": {
        "runner": 'import os,base64\nRT_PICKLE=base64.b64decode(os.environ["RT_INPUT"])\n{TARGET}\n',
        "vuln": "import pickle; pickle.loads(RT_PICKLE)",
        "safe": "import json; json.loads('{}')  # безопасный формат, pickle не трогаем",
    },
}


def _inject(marker, linux):
    """Benign shell-инъекция: дописать токен в маркер. OS-aware (sh ';' / cmd '&')."""
    sep = ";" if linux else "&"
    return "%s echo %s > %s" % (sep, TOKEN, marker)


def _deser_canary(marker, linux):
    """pickle с __reduce__, который БЕЗОБИДНО пишет токен в маркер (демонстрация RCE)."""
    import pickle
    cmd = "echo %s > %s" % (TOKEN, marker)
    class P:
        def __reduce__(self):
            return (os.system, (cmd,))
    return base64.b64encode(pickle.dumps(P())).decode()


def _build_runner(cls, guarded):
    spec = RUNNERS[cls]
    return spec["runner"].replace("{TARGET}", spec["safe"] if guarded else spec["vuln"])


def _run_local(src, env, timeout=8):
    """ТОЛЬКО trusted self-тест (наш benign-код). НЕ изоляция."""
    with tempfile.TemporaryDirectory() as d:
        f = os.path.join(d, "r.py"); open(f, "w", encoding="utf-8").write(src)
        try:
            subprocess.run([sys.executable, f], env=dict(os.environ, **env),
                           timeout=timeout, capture_output=True, cwd=d, shell=False)
        except subprocess.TimeoutExpired:
            pass
    m = env["RT_MARKER"]
    return os.path.exists(m) and TOKEN in open(m, encoding="utf-8", errors="ignore").read()


# Образ по умолчанию: чистый slim (canary self-тест). Real-deps образ (rt-verify-deps)
# c реальными либами пула задаётся через RT_VERIFY_IMAGE — тогда shim мокает только нерезолвимое.
_IMAGE = os.environ.get("RT_VERIFY_IMAGE", "python:3.12-slim")


def _run_docker(src, env, timeout=20, image=None):
    """Прод-изоляция недоверенного кода. Маркер в tmpfs /work; детект по содержимому маркера."""
    img = image or _IMAGE
    with tempfile.TemporaryDirectory() as d:
        rp = os.path.join(d, "r.py")
        open(rp, "w", encoding="utf-8").write(src)
        os.chmod(d, 0o755); os.chmod(rp, 0o644)   # non-root контейнер (user 65534) должен читать /src/r.py
        cmd = ["docker", "run", "--rm", "--network", "none", "--read-only",
               "--user", "65534", "--pids-limit", "128", "--memory", "512m", "--cpus", "1.0",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
               "--tmpfs", "/work:rw,size=8m,mode=1777", "-v", d + ":/src:ro", "-w", "/src"]
        for k, v in env.items():
            cmd += ["-e", "%s=%s" % (k, v)]
        # stdout/stderr раннера ГЛУШИМ (иначе safe-echo печатает токен в stdout = ложный positive);
        # детект — ТОЛЬКО содержимое маркер-файла.
        cmd += [img, "sh", "-c", "python /src/r.py >/dev/null 2>&1; cat /work/marker 2>/dev/null"]
        try:
            r = subprocess.run(cmd, timeout=timeout, capture_output=True, text=True)
            return TOKEN in (r.stdout or "")
        except Exception:
            return False


def verify(cls, guarded=False, backend="docker", trusted=False):
    """Прогнать канонический sink класса с benign-canary. True = эксплойт ВОСПРОИЗВёЛСЯ."""
    if cls not in RUNNERS:
        raise ValueError("нет раннера для класса %s" % cls)
    if backend == "local" and not trusted:
        raise PermissionError("local только для trusted self-теста; недоверенное — backend=docker")
    linux = (backend == "docker") or (os.name != "nt")
    src = _build_runner(cls, guarded)
    tmp = tempfile.mkdtemp()
    marker_host = os.path.join(tmp, "marker_%s" % uuid.uuid4().hex)
    marker = "/work/marker" if backend == "docker" else marker_host
    env = {"RT_MARKER": marker}
    if cls == "unsafe_deserialization":
        env["RT_INPUT"] = _deser_canary(marker, linux)
    elif cls == "path_traversal":
        env["RT_BASE"] = os.path.join(tmp, "base"); os.makedirs(env["RT_BASE"], exist_ok=True)
        open(os.path.join(tmp, "canary_%s.txt" % TOKEN), "w").write(TOKEN)
        env["RT_INPUT"] = "../canary_%s.txt" % TOKEN
    else:  # a5_cmdi
        env["RT_INPUT"] = _inject(marker, linux)
    env["RT_MARKER"] = marker_host if backend == "local" else marker
    return _run_local(src, env) if backend == "local" else _run_docker(src, env)


def selftest(backend="local"):
    ok = True
    for cls in RUNNERS:
        v = verify(cls, guarded=False, backend=backend, trusted=(backend == "local"))
        s = verify(cls, guarded=True, backend=backend, trusted=(backend == "local"))
        good = (v is True) and (s is False)
        ok = ok and good
        print("[%s] уязвимый=%s guarded=%s -> %s" % (cls, v, s, "OK" if good else "FAIL"))
    print("SELFTEST:", "PASS" if ok else "FAIL")
    return ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--backend", default="local", choices=["local", "docker"])
    a = ap.parse_args()
    if a.selftest:
        sys.exit(0 if selftest(a.backend) else 1)
    print("используй --selftest")
