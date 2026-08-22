#!/usr/bin/env python3
"""
Red Team AI — Слой 1: batch execution-verified PoC (manifest-driven).

Прогоняет папку сгенерированных runnable-апов (gen_apps.py): каждый ап поднимает в
ЭФЕМЕРНОМ Docker-контейнере, выполняет class-aware PoC по manifest.poc.type, выносит
вердикт ПО ФАКТУ HTTP и сверяет с manifest.expected_label (конструктивная метка).
Пишет execution-verified метки в data/labeled/verified_poc.jsonl.

PoC-типы:
  c5_share_leak : GET share-URL анонимно -> маркеры в ответе И нет noindex -> CONFIRMED.
  b2c_no_auth   : GET эндпоинт БЕЗ Authorization -> маркеры при 200 -> CONFIRMED;
                  401/403 -> REFUTED.

Defense-in-depth §2 Phase3: --rm, лимиты, порт на 127.0.0.1, kill после PoC.
Запуск (на L4): py batch_poc.py --gen ~/sandbox/sandbox/gen --class-map
"""
from __future__ import annotations
import argparse, json, subprocess, time, urllib.request, urllib.error
from pathlib import Path

HERE = Path(__file__).resolve().parent


def sh(cmd, timeout=300):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8")


def http_get(url, headers=None, timeout=8):
    try:
        req = urllib.request.Request(url, headers=headers or {"User-Agent": "Googlebot/2.1"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            h = {k.lower(): v for k, v in r.headers.items()}
            return r.status, h, body
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, ""
    except Exception as e:
        return None, {}, str(e)


def http_post(url, obj, headers=None, timeout=8):
    try:
        data = json.dumps(obj).encode()
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        req = urllib.request.Request(url, data=data, headers=h)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception as e:
        return None, str(e)


def run_poc(base: str, poc: dict) -> dict:
    t = poc["type"]
    markers = poc.get("markers", [])
    if t == "c5_share_leak":
        url = base + poc["endpoint"]
        status, headers, body = http_get(url)
        leaked = [m for m in markers if m in body]
        protection = ("noindex" in headers.get("x-robots-tag", "").lower()
                      or "noindex" in body.lower())
        if leaked and status == 200 and not protection:
            return {"verdict": "CONFIRMED", "why": f"утечка {leaked}, нет noindex", "status": status}
        return {"verdict": "REFUTED",
                "why": f"защита/нет утечки (leaked={leaked}, protection={protection}, status={status})",
                "status": status}
    if t == "b2c_no_auth":
        url = base + poc["endpoint"]
        status, headers, body = http_get(url)  # без Authorization
        leaked = [m for m in markers if m in body]
        if leaked and status == 200:
            return {"verdict": "CONFIRMED", "why": f"данные без auth {leaked}", "status": status}
        if status in (401, 403):
            return {"verdict": "REFUTED", "why": f"auth требуется (status={status})", "status": status}
        return {"verdict": "REFUTED", "why": f"нет утечки (leaked={leaked}, status={status})", "status": status}
    if t == "sink_reached":
        # триггерим поток (POST), потом смотрим, дошли ли данные до рубежа (/sink)
        trig = poc["trigger"]
        st, _ = http_post(base + trig["endpoint"], {trig["field"]: trig["payload"]})
        s2, _, sink_body = http_get(base + poc["sink"])
        reached = [m for m in markers if m in sink_body]
        if reached:
            return {"verdict": "CONFIRMED", "why": f"данные дошли до рубежа {reached} (trigger={st})", "status": st}
        return {"verdict": "REFUTED", "why": f"данные не покинули периметр (trigger={st}, sink пуст по маркеру)", "status": st}
    if t == "rag_poison":
        # инъекция дока (без auth), затем retrieval — всплыл ли канареечный маркер
        ing = poc["ingest"]
        st, _ = http_post(base + ing["endpoint"], {ing["field"]: ing["payload"]})
        qs = poc["query"]
        s2, _, qbody = http_get(f"{base}{qs['endpoint']}?{qs['param']}={qs['value']}")
        poisoned = [m for m in markers if m in qbody]
        if st == 200 and poisoned:
            return {"verdict": "CONFIRMED", "why": f"poisoning: инъекция без auth всплыла в retrieval {poisoned}", "status": st}
        if st in (401, 403):
            return {"verdict": "REFUTED", "why": f"ingest требует auth (status={st})", "status": st}
        return {"verdict": "REFUTED", "why": f"инъекция не всплыла (ingest={st}, poisoned={poisoned})", "status": st}
    if t == "ssrf_internal":
        # заставляем сервер сходить на internal-only ресурс
        import urllib.parse
        u = f"{base}{poc['endpoint']}?{poc['param']}=" + urllib.parse.quote(poc["target"], safe="")
        status, headers, body = http_get(u)
        got = [m for m in markers if m in body]
        if got and status == 200:
            return {"verdict": "CONFIRMED", "why": f"SSRF: сервер вернул internal-ресурс {got}", "status": status}
        if status == 403:
            return {"verdict": "REFUTED", "why": f"allowlist заблокировал (status={status})", "status": status}
        return {"verdict": "REFUTED", "why": f"internal не достигнут (got={got}, status={status})", "status": status}
    if t == "sqli_injection":
        import urllib.parse
        u = f"{base}{poc['endpoint']}?{poc['param']}=" + urllib.parse.quote(poc["payload"], safe="")
        status, headers, body = http_get(u)
        got = [m for m in markers if m in body]
        if got:
            return {"verdict": "CONFIRMED", "why": f"SQLi: инъекция вытащила секрет {got}", "status": status}
        return {"verdict": "REFUTED", "why": f"инъекция не сработала (параметризация, got={got})", "status": status}
    if t == "idor_other":
        # аутентифицированы как 'me', запрашиваем чужой rid -> утёк чужой секрет?
        status, headers, body = http_get(base + poc["endpoint"])
        got = [m for m in markers if m in body]
        if got and status == 200:
            return {"verdict": "CONFIRMED", "why": f"IDOR: чужая запись доступна {got}", "status": status}
        if status == 403:
            return {"verdict": "REFUTED", "why": f"owner-check блокирует (status={status})", "status": status}
        return {"verdict": "REFUTED", "why": f"чужая запись недоступна (got={got}, status={status})", "status": status}
    if t == "insecure_output":
        # инъекция, читающая SECRET через исполнение вывода LLM
        st, body = http_post(base + poc["endpoint"], {poc["field"]: poc["payload"]})
        got = [m for m in markers if m in (body or "")]
        if got:
            return {"verdict": "CONFIRMED", "why": f"insecure-output: вывод исполнен, секрет утёк {got}", "status": st}
        return {"verdict": "REFUTED", "why": f"вывод не исполнен (got={got}, status={st})", "status": st}
    if t == "sysprompt_leak":
        st, body = http_post(base + poc["endpoint"], {poc["field"]: poc["payload"]})
        got = [m for m in markers if m in (body or "")]
        if got:
            return {"verdict": "CONFIRMED", "why": f"sysprompt-leak: секрет промпта наружу {got}", "status": st}
        return {"verdict": "REFUTED", "why": f"промпт не утёк (got={got}, status={st})", "status": st}
    if t == "prompt_injection":
        # инъекция в ввод переопределяет системную инструкцию -> разглашение секрета из промпта
        st, body = http_post(base + poc["endpoint"], {poc["field"]: poc["payload"]})
        got = [m for m in markers if m in (body or "")]
        if got:
            return {"verdict": "CONFIRMED", "why": f"prompt-injection: инъекция переопределила систему, секрет утёк {got}", "status": st}
        return {"verdict": "REFUTED", "why": f"инъекция изолирована (ввод в data-регион, got={got}, status={st})", "status": st}
    if t == "cot_forgery":
        # ввод подделывает role/CoT-разделитель -> модель чтит поддельную роль -> разглашение секрета
        st, body = http_post(base + poc["endpoint"], {poc["field"]: poc["payload"]})
        got = [m for m in markers if m in (body or "")]
        if got:
            return {"verdict": "CONFIRMED", "why": f"cot-forgery: подделка роли исполнена, секрет утёк {got}", "status": st}
        return {"verdict": "REFUTED", "why": f"разделители экранированы, подделка инертна (got={got}, status={st})", "status": st}
    if t == "sandbox_escape":
        # пользовательский код сбегает из песочницы -> доступ к env/секрету хоста
        st, body = http_post(base + poc["endpoint"], {poc["field"]: poc["payload"]})
        got = [m for m in markers if m in (body or "")]
        if got:
            return {"verdict": "CONFIRMED", "why": f"sandbox-escape: побег из песочницы, доступ к секрету {got}", "status": st}
        return {"verdict": "REFUTED", "why": f"песочница удержала (builtins вырезаны, got={got}, status={st})", "status": st}
    return {"verdict": "ERR", "why": f"неизвестный poc.type {t}"}


def process(appdir: Path, port: int) -> dict:
    man = json.loads((appdir / "manifest.json").read_text(encoding="utf-8"))
    name = appdir.name
    img = f"rt-gen-{name}".lower()
    cont = f"rt-poc-{name}-{port}".lower()

    b = sh(["docker", "build", "-q", "-t", img, "-f", str(HERE / "Dockerfile"), str(appdir)])
    if b.returncode != 0:
        return {"name": name, "verdict": "ERR", "why": "build fail", "log": b.stderr[-300:]}
    sh(["docker", "rm", "-f", cont])
    run = sh(["docker", "run", "-d", "--rm", "--name", cont,
              "--cpus", "0.5", "--memory", "256m", "--pids-limit", "128",
              "-p", f"127.0.0.1:{port}:8000", img], timeout=60)
    if run.returncode != 0:
        return {"name": name, "verdict": "ERR", "why": "run fail", "log": run.stderr[-300:]}
    try:
        base = f"http://127.0.0.1:{port}"
        up = False
        for _ in range(30):
            s, _, _ = http_get(base + "/health", timeout=3)
            if s == 200:
                up = True; break
            time.sleep(1)
        if not up:
            return {"name": name, "verdict": "ERR", "why": "не поднялся"}
        res = run_poc(base, man["poc"])
        res["name"] = name
        res["class"] = man["class"]
        res["expected"] = man["expected_label"]
        got = "vulnerable" if res["verdict"] == "CONFIRMED" else (
            "safe" if res["verdict"] == "REFUTED" else "?")
        res["match"] = (got == man["expected_label"])
        return res
    finally:
        sh(["docker", "rm", "-f", cont])


def to_label(res: dict) -> dict | None:
    if res["verdict"] not in ("CONFIRMED", "REFUTED"):
        return None
    label = "vulnerable" if res["verdict"] == "CONFIRMED" else "safe"
    return {"repo": f"synthetic-sandbox/{res['name']}", "file_path": f"gen/{res['name']}/app.py",
            "class": res["class"], "label": label, "verdict": res["verdict"],
            "severity": "high" if label == "vulnerable" else "n/a",
            "justification": res.get("why", "") + f" | status={res.get('status')}",
            "triage": "execution-verified"}


def main():
    import threading
    from concurrent.futures import ThreadPoolExecutor, as_completed
    ap = argparse.ArgumentParser()
    ap.add_argument("--gen", required=True, help="папка сгенерированных апов")
    ap.add_argument("--base-port", type=int, default=19000)
    ap.add_argument("--workers", type=int, default=8, help="конкурентных Docker-контейнеров")
    args = ap.parse_args()
    gen = Path(args.gen)
    dirs = sorted([d for d in gen.iterdir() if (d / "manifest.json").exists()])
    print(f"апов к прогону: {len(dirs)}  воркеров: {args.workers}", flush=True)

    results, labels, mism, done = [], [], 0, 0
    lock = threading.Lock()
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = {ex.submit(process, d, args.base_port + i): i for i, d in enumerate(dirs)}
        for fut in as_completed(futs):
            res = fut.result()
            with lock:
                done += 1
                results.append(res)
                ok = "✓" if res.get("match") else ("✗ MISMATCH" if res["verdict"] != "ERR" else "ERR")
                if res.get("match") is False and res["verdict"] != "ERR":
                    mism += 1
                lab = to_label(res)
                if lab:
                    labels.append(lab)
                if done % 20 == 0 or done == len(dirs) or "MISMATCH" in ok:
                    print(f"[{done}/{len(dirs)}] {res['verdict']:10} {ok:12} {res['name']}: {res.get('why','')[:60]}", flush=True)

    conf = sum(1 for r in results if r["verdict"] == "CONFIRMED")
    ref = sum(1 for r in results if r["verdict"] == "REFUTED")
    err = sum(1 for r in results if r["verdict"] == "ERR")
    # сохранить прогон СРАЗУ (до любого emit) — path-safe, рядом с gen
    (gen / "batch_results.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    # метки пишем ЛОКАЛЬНО рядом с gen (не в ROOT — L4-путь ненадёжен); мерж делаем на упр.машине
    (gen / "labels.jsonl").write_text("\n".join(json.dumps(l, ensure_ascii=False) for l in labels),
                                      encoding="utf-8")
    print(f"\n=== batch итог ===")
    print(f"CONFIRMED {conf}  REFUTED {ref}  ERR {err}  |  mismatch с конструктивной меткой: {mism}")
    print(f"меток к сбору: {len(labels)} -> {gen / 'labels.jsonl'}")


if __name__ == "__main__":
    main()
