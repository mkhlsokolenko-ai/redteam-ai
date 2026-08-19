#!/usr/bin/env python3
"""vast_lib — общий модуль аренды Vast.ai (фундамент для авто-обучения И авто-скейла нагрузки).

Параметризован (ключ/пороги передаются в функции — без глобального состояния), чтобы одинаково
использовать из auto_rent_train.py (недельное обучение) и из будущего автоскейлера (overflow-боксы).

Vast API (проверено 17.08.2026): офферы = /v0/bundles, инстансы = /v1/instances (v0 устарел, 410).
Правила денег — В ВЫЗЫВАЮЩЕМ коде (кэпы/таймауты/teardown): тут только механика, политику не зашиваем.
"""
import json, subprocess, time, urllib.parse, urllib.request

API = "https://console.vast.ai/api"


def log(m):
    print(f"[vast {time.strftime('%H:%M:%S')}] {m}", flush=True)


def vast(key, method, path, body=None):
    """Сырой вызов Vast API. path включает версию: '/v0/bundles/...' или '/v1/instances/...'."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method=method,
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=40) as r:
        return json.loads(r.read() or "{}")


# ── ПОИСК ОФФЕРА ─────────────────────────────────────────────────────────────
def geo_code(o):
    """2-буквенный код страны оффера (Vast `geolocation` = 'City, XX' либо 'XX')."""
    g = (o.get("geolocation") or "").strip()
    return (g.split(",")[-1].strip().upper()[:2]) if g else ""


# Пре-Ampere карты БЕЗ нативного bf16 (тренер учит в bf16 → на них падёж/медленный fp32). Отсекаем.
NO_BF16 = ("V100", "T4", "P100", "P40", "P4", "M60", "M40", "TITAN V", "TITAN X",
           "1080", "1070", "1060", "2080", "2070", "2060", "TITAN RTX", "QUADRO RTX")


def find_offers(key, vram_floor_mb, max_dph, min_cuda=12.4, min_rel=0.97, limit=5,
                order="dlperf_per_dphtotal", min_duration_sec=0, geo_allow=None, bf16_only=True,
                min_disk_gb=0, verified_only=False, min_dlperf=0):
    """Кандидаты: VRAM≥флор, цена≤кэп, cuda ok, надёжные, on-demand, 1 GPU; ранжир по `order`.
    `min_duration_sec` — жизненный цикл пода (Vast `duration`): для ПРОДА берём долгоживущие (не умрёт
    через 10ч), для ОБУЧЕНИЯ хватает короткоживущих (дешевле).
    `geo_allow` — список кодов стран (напр. ['US','JP']): фильтр по egress (CN за GFW не тянет HF).
    Возвращает до `limit` офферов."""
    direction = "asc" if order == "dph_total" else "desc"    # цена: дешевле=лучше (asc); perf-метрики: desc
    q = {"gpu_ram": {"gte": vram_floor_mb}, "num_gpus": {"eq": 1}, "rentable": {"eq": True},
         "dph_total": {"lte": max_dph}, "cuda_max_good": {"gte": min_cuda},
         "reliability2": {"gte": min_rel}, "type": "on-demand",
         "order": [[order, direction]], "limit": 60}
    if min_duration_sec:
        q["duration"] = {"gte": min_duration_sec}
    if min_disk_gb:
        q["disk_space"] = {"gte": min_disk_gb}                # физич. диск оффера (мелкодисковые не берём)
    if verified_only:
        q["verified"] = {"eq": True}                          # датацентр-хосты (не хоббийные) → надёжный boot
    offs = vast(key, "GET", "/v0/bundles/?q=" + urllib.parse.quote(json.dumps(q))).get("offers", [])
    allow = {c.strip().upper() for c in geo_allow} if geo_allow else None
    def bf16_ok(o):
        gn = (o.get("gpu_name") or "").upper()
        return not (bf16_only and any(bad in gn for bad in NO_BF16))
    return [o for o in offs if (o.get("dph_total") or 99) <= max_dph
            and (o.get("duration") or 0) >= min_duration_sec
            and (o.get("disk_space") or 0) >= min_disk_gb
            and (o.get("dlperf") or 0) >= min_dlperf              # отсечь слабые GPU (3090 dlperf~44)
            and (allow is None or geo_code(o) in allow)
            and bf16_ok(o)][:limit]


def offer_line(o):
    return (f"{(o.get('gpu_name') or '')[:14]:14} {(o.get('gpu_ram',0)/1024):4.0f}G "
            f"${o.get('dph_total',0):.3f}/ч dlperf={o.get('dlperf',0) or 0:.0f} "
            f"cuda={o.get('cuda_max_good')} rel={o.get('reliability2',0):.2f} {o.get('geolocation')}")


# ── ЖИЗНЕННЫЙ ЦИКЛ ИНСТАНСА ──────────────────────────────────────────────────
def our_instances(key, label):
    ins = vast(key, "GET", "/v1/instances/").get("instances", [])
    return [i for i in ins if (i.get("label") or "") == label]


def rent(key, offer_id, label, image="nvidia/cuda:12.8.0-devel-ubuntu22.04", disk=60):
    """Арендовать оффер. label — метка НАШИХ инстансов (для рипера/скейлера). runtype=ssh."""
    r = vast(key, "PUT", f"/v0/asks/{offer_id}/",
             {"client_id": "me", "image": image, "label": label, "disk": disk, "runtype": "ssh"})
    if not r.get("success"):
        raise RuntimeError(f"аренда не удалась: {r}")
    return r.get("new_contract")


def destroy(key, instance_id):
    """Уничтожить инстанс (идемпотентно, 3 попытки). Провал → громкий лог (тратит деньги)."""
    for attempt in range(3):
        try:
            vast(key, "DELETE", f"/v0/instances/{instance_id}/")   # снос = v0 (v1 даёт 404!)
            log(f"инстанс {instance_id} УНИЧТОЖЕН"); return True
        except Exception as e:
            log(f"destroy {instance_id} попытка {attempt+1}: {e}"); time.sleep(5)
    log(f"!!! НЕ СМОГ уничтожить {instance_id} — ПРОВЕРЬ ВРУЧНУЮ в панели Vast (капает биллинг)")
    return False


def reaper(key, label, max_hours):
    """Backstop денег: снести ЛЮБОЙ наш инстанс (по label) старше max_hours (утечка упавшего прогона)."""
    now = time.time(); killed = 0
    for i in our_instances(key, label):
        age_h = (now - (i.get("start_date") or now)) / 3600
        if age_h >= max_hours:
            log(f"РИПЕР: {i.get('id')} возраст {age_h:.1f}ч ≥ {max_hours}ч → снос")
            destroy(key, i.get("id")); killed += 1
    return killed


def wait_ssh(key, instance_id, timeout=None):
    """Ждём running + ssh_host/port. Возвращает (host, port). timeout из VAST_WAIT_SSH_SEC (дефолт 600)."""
    import os
    if timeout is None:
        timeout = int(os.environ.get("VAST_WAIT_SSH_SEC", "600"))
    t0 = time.time()
    while time.time() - t0 < timeout:
        for i in vast(key, "GET", "/v1/instances/").get("instances", []):
            if i.get("id") == instance_id and i.get("actual_status") == "running" and i.get("ssh_host"):
                return i.get("ssh_host"), int(i.get("ssh_port"))
        time.sleep(15)
    raise TimeoutError("инстанс не поднялся за отведённое время")


# ── SSH + VERIFY ─────────────────────────────────────────────────────────────
def ssh_run(box_key, host, port, cmd, timeout=1800):
    full = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "IdentitiesOnly=yes", "-i", box_key, "-p", str(port), f"root@{host}", cmd]
    # encoding+errors ОБЯЗАТЕЛЬНЫ: бокс шлёт UTF-8 (рус. логи argus_cycle), а Windows-дефолт cp1251
    # роняет reader-поток UnicodeDecodeError → теряем весь вывод бокса. utf-8/replace = не слепнем.
    return subprocess.run(full, capture_output=True, text=True, timeout=timeout,
                          encoding="utf-8", errors="replace")


def smoke_verify(box_key, host, port, vram_floor_mb, disk_floor_gb=55, tries=8):
    """Оффер может врать (ghost/shared VRAM, мелкий диск) ИЛИ ssh/nvidia не готовы сразу после `running`
    (→ ложный 0). РЕТРАИМ: отличаем «не готов» (пусто/ошибка → ждём) от реальных цифр. Проверяем VRAM И диск."""
    for i in range(tries):
        r = ssh_run(box_key, host, port,
                    "nvidia-smi --query-gpu=memory.free --format=csv,noheader,nounits; echo '|'; "
                    "df -BG --output=avail / | tail -1 | tr -dc '0-9'")
        out = (r.stdout or "").strip()
        if r.returncode == 0 and "|" in out:
            try:
                vram_s, disk_s = out.split("|")
                free_mb = int(vram_s.strip().split()[0]); free_gb = int(disk_s.strip() or 0)
            except Exception:
                free_mb = free_gb = 0
            if free_mb > 0:                                   # ssh+nvidia реально ответили
                ok_v = free_mb >= vram_floor_mb; ok_d = free_gb >= disk_floor_gb
                log(f"verify: VRAM free {free_mb}MiB (нужно {vram_floor_mb}), диск free {free_gb}GB "
                    f"(нужно {disk_floor_gb}) → {'✅ ГОДЕН' if ok_v and ok_d else '⚠ НЕ годен'}")
                return ok_v and ok_d
        log(f"verify попытка {i+1}/{tries}: ssh/nvidia не готовы ({(r.stderr or '')[:50].strip()}) — жду 15с")
        time.sleep(15)
    log("verify: бокс так и не ответил валидно — отвергаем"); return False
