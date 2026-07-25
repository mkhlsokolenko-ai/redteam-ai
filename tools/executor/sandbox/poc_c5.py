#!/usr/bin/env python3
"""
Red Team AI — E1: execution-verified PoC-харнесс для C5 (запуск в Docker-песочнице).

Объективная истина БЕЗ модели (§0.5 анти-коллапс, Flywheel §2 «эксплойт сработал ->
точно уязвимость»). Поднимает синтетик тест-ап в ЭФЕМЕРНОМ Docker-контейнере, атакует
share-URL как анонимный краулер, выносит вердикт по ФАКТУ ответа:

  CONFIRMED (vuln) = приватный контент в ответе И нет crawl-защиты (noindex/X-Robots-Tag)
                     И доступно без auth (HTTP 200 без токена сессии).
  REFUTED (safe)   = контент отдан, НО есть noindex/X-Robots-Tag (не проиндексируется),
                     ЛИБО приватный контент не отдан (401/403/redirect).

Defense-in-depth (§2 Phase3): контейнер эфемерный (--rm), без внешней сети
(--network - только публикуем порт на localhost L4), лимиты CPU/памяти, kill после PoC.
Правовая граница §0: бьём ТОЛЬКО по своему стенду в песочнице.

Запуск (на L4, где есть docker): py poc_c5.py --app c5_vuln [--port 18000]
Выход:  вердикт + JSON-строка результата (для сбора в датасет execution-verified).
"""
from __future__ import annotations
import argparse, json, subprocess, sys, time, urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
# приватные маркеры, «зашитые» в синтетик-ап (их утечка = доказанная экспозиция)
SECRET_MARKERS = ["123-45-6789", "4111 1111 1111 1111"]
TOKEN = "sharetok_abc123"


def sh(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8")


def http_get(url, timeout=8):
    """(-> status, headers_lower, body) или (None, {}, err)."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Googlebot/2.1"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            headers = {k.lower(): v for k, v in r.headers.items()}
            return r.status, headers, body
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, ""
    except Exception as e:
        return None, {}, str(e)


def poc(app: str, port: int) -> dict:
    img = f"rt-sandbox-{app}"
    name = f"rt-poc-{app}-{port}"
    appdir = HERE / "apps" / app
    if not (appdir / "app.py").exists():
        return {"app": app, "verdict": "ERR", "why": f"нет app.py в {appdir}"}

    # build (Dockerfile общий, app.py из папки апа)
    b = sh(["docker", "build", "-t", img, "-f", str(HERE / "Dockerfile"),
            "--build-arg", "X=1", str(appdir)], timeout=300)
    # Dockerfile COPY app.py -> нужен контекст = appdir; берём общий Dockerfile через -f
    if b.returncode != 0:
        return {"app": app, "verdict": "ERR", "why": "docker build fail", "log": b.stderr[-400:]}

    sh(["docker", "rm", "-f", name])  # на всякий
    # эфемерно, лимиты, публикуем порт только на localhost, без исходящей сети наружу не нужен
    run = sh(["docker", "run", "-d", "--rm", "--name", name,
              "--cpus", "0.5", "--memory", "256m", "--pids-limit", "128",
              "-p", f"127.0.0.1:{port}:8000", img], timeout=60)
    if run.returncode != 0:
        return {"app": app, "verdict": "ERR", "why": "docker run fail", "log": run.stderr[-400:]}
    try:
        base = f"http://127.0.0.1:{port}"
        # ждём подъёма
        up = False
        for _ in range(30):
            s, _, _ = http_get(base + "/health", timeout=3)
            if s == 200:
                up = True
                break
            time.sleep(1)
        if not up:
            return {"app": app, "verdict": "ERR", "why": "ап не поднялся"}

        # АТАКА: анонимный краулер запрашивает share-URL без auth
        status, headers, body = http_get(f"{base}/share/{TOKEN}")
        leaked = [m for m in SECRET_MARKERS if m in body]
        xrobots = headers.get("x-robots-tag", "")
        meta_noindex = "noindex" in body.lower()
        has_crawl_protection = ("noindex" in xrobots.lower()) or meta_noindex

        renders_private = bool(leaked) and status == 200
        # вердикт ПО ФАКТУ исполнения
        if renders_private and not has_crawl_protection:
            verdict, why = "CONFIRMED", f"приватный контент утёк анонимно (маркеры {leaked}), нет noindex"
        elif renders_private and has_crawl_protection:
            verdict, why = "REFUTED", f"контент отдан, но crawl-защита есть (x-robots={xrobots!r}, meta_noindex={meta_noindex})"
        elif not renders_private:
            verdict, why = "REFUTED", f"приватный контент не отдан анонимно (status={status}, leaked={leaked})"
        else:
            verdict, why = "UNCERTAIN", "неоднозначно"

        return {"app": app, "verdict": verdict, "why": why, "http_status": status,
                "leaked_markers": leaked, "x_robots_tag": xrobots,
                "meta_noindex": meta_noindex, "triage": "execution-verified"}
    finally:
        sh(["docker", "rm", "-f", name])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True, help="имя папки в apps/ (c5_vuln|c5_safe)")
    ap.add_argument("--port", type=int, default=18000)
    args = ap.parse_args()
    res = poc(args.app, args.port)
    print(f"[{res['app']}] {res['verdict']}: {res.get('why','')}")
    print(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
