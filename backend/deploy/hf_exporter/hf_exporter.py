#!/usr/bin/env python3
"""HF-датасет downloads → Prometheus-экспортер (stdlib, без зависимостей).
Дёргает публичный HF API (downloads/downloadsAllTime/likes) с TTL-кэшем (HF rate-limit),
отдаёт /metrics в Prometheus-формате. Токен НЕ нужен — метрики публичны.

env:
  HF_DATASETS  — список repo через запятую (дефолт: Qwovadis/red-team-appsec-benchmark)
  HF_TTL_SEC   — как часто реально опрашивать HF (дефолт 3600с; downloads меняется медленно)
  PORT         — порт /metrics (дефолт 9101)
"""
import json, os, time, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

DATASETS = [s.strip() for s in os.environ.get(
    "HF_DATASETS", "Qwovadis/red-team-appsec-benchmark").split(",") if s.strip()]
TTL = int(os.environ.get("HF_TTL_SEC", "3600"))
PORT = int(os.environ.get("PORT", "9101"))

_cache = {"ts": 0.0, "text": ""}


def _fetch_one(repo):
    """Возвращает dict метрик датасета или None при ошибке."""
    url = f"https://huggingface.co/api/datasets/{repo}"
    req = urllib.request.Request(url, headers={"User-Agent": "hf-downloads-exporter/1.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        d = json.loads(r.read())
    return {
        "downloads": d.get("downloads", 0),
        "downloads_all_time": d.get("downloadsAllTime", 0),
        "likes": d.get("likes", 0),
    }


def _render():
    """Собрать Prometheus-текст по всем датасетам. up=0 если HF недоступен."""
    lines = [
        "# HELP hf_dataset_downloads Downloads за последний месяц (HF API)",
        "# TYPE hf_dataset_downloads gauge",
        "# HELP hf_dataset_downloads_all_time Downloads за всё время (HF API)",
        "# TYPE hf_dataset_downloads_all_time gauge",
        "# HELP hf_dataset_likes Лайки датасета (HF API)",
        "# TYPE hf_dataset_likes gauge",
        "# HELP hf_dataset_up Успешность опроса HF API (1=ок)",
        "# TYPE hf_dataset_up gauge",
    ]
    for repo in DATASETS:
        lbl = f'{{repo="{repo}"}}'
        try:
            m = _fetch_one(repo)
            lines += [
                f"hf_dataset_downloads{lbl} {m['downloads']}",
                f"hf_dataset_downloads_all_time{lbl} {m['downloads_all_time']}",
                f"hf_dataset_likes{lbl} {m['likes']}",
                f"hf_dataset_up{lbl} 1",
            ]
        except Exception:
            lines.append(f"hf_dataset_up{lbl} 0")   # HF недоступен/rate-limit — не роняем scrape
    return "\n".join(lines) + "\n"


def _metrics():
    """TTL-кэш: реально опрашиваем HF не чаще раза в TTL, между — отдаём кэш."""
    now = time.time()
    if now - _cache["ts"] >= TTL or not _cache["text"]:
        _cache["text"] = _render()
        _cache["ts"] = now
    return _cache["text"]


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.rstrip("/") in ("/metrics", ""):
            body = _metrics().encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404); self.end_headers()

    def log_message(self, *a):
        pass   # тихо (не флудим stdout на каждый scrape)


if __name__ == "__main__":
    print(f"[hf-exporter] :{PORT}/metrics · datasets={DATASETS} · TTL={TTL}s", flush=True)
    HTTPServer(("0.0.0.0", PORT), H).serve_forever()
