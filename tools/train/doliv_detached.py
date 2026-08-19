#!/usr/bin/env python3
"""НОЧНОЙ ДЕТАЧ-запуск долива/курации Гончей — переживает обрыв ssh, закрытие ноута, сон, ребут бокса.

Аренда verified-бокса → ship (код+база+прод-адаптер+7B-адаптер+heldout+метки) → train_remote DETACHED
(setsid) → бокс ОСТАЁТСЯ жив (результаты на диске до утра). Teardown НЕ делаем: снимаем вручную при
сборе. @reboot-крон на боксе перезапускает train_remote, если хост ребутнулся и отчёта ещё нет.

Ноут активен только ~аренда+ship (~5 мин), дальше всё на боксе. Деньги: рипер добьёт по возрасту при
следующем запуске с LABEL. Запуск (env задаёт конфиг долива):
    ONLY_CLASSES=... RESUME_ADAPTER=... EPOCHS=1 LR=5e-5 PROMOTE=0 REBENCH_7B=1 python doliv_detached.py
"""
import os
import shlex
import subprocess
import sys
import time

# stdout фонового процесса на Windows = cp1251 → Unicode-логи (→/✅ из vast_lib) роняют UnicodeEncodeError.
# Переключаем на utf-8, иначе smoke-лог валит КАЖДЫЙ оффер (аренда→краш→снос по кругу).
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vast_lib as V  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
KEY = os.environ["VAST_API_KEY"]
BOX_KEY = os.environ.get("BOX_KEY", "/tmp/rtkey/id")
LABEL = "redteam-doliv"
SSHO = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=15"]


def log(m):
    print(f"[doliv {time.strftime('%H:%M:%S')}] {m}", flush=True)


def ssh(host, port, cmd, stdin=None, timeout=180):
    p = subprocess.Popen(["ssh"] + SSHO + ["-i", BOX_KEY, "-p", str(port), f"root@{host}", cmd],
                         stdin=(subprocess.PIPE if stdin is not None else None),
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    out, _ = p.communicate(stdin, timeout=timeout)
    return out or ""


def main():
    V.reaper(KEY, LABEL, 0.02)   # снести прошлый redteam-doliv (если висит)

    offers = V.find_offers(KEY, vram_floor_mb=22000, max_dph=0.90, min_cuda=12.8, min_rel=0.97,
                           limit=16, order="dph_total", min_disk_gb=55, verified_only=True, min_dlperf=50)
    offers = [o for o in offers if V.geo_code(o) not in ("CN", "HK")]   # GFW → HuggingFace недоступен, база не скачается
    if not offers:
        log("нет офферов под критерии (verified, cuda≥12.8, dlperf≥50, disk≥80, не-CN/HK) — расширь и повтори")
        sys.exit(1)
    host = port = inst = None
    for o in offers[:6]:
        log("пробую: " + V.offer_line(o))
        try:
            inst = V.rent(KEY, o["id"], LABEL)
            host, port = V.wait_ssh(KEY, inst, timeout=600)
            if V.smoke_verify(BOX_KEY, host, port, 22000, disk_floor_gb=48):
                break
            log("smoke не прошёл — снос, следующий оффер")
            V.destroy(KEY, inst); inst = host = port = None
        except Exception as e:
            log(f"оффер не встал ({e}) — следующий")
            if inst:
                V.destroy(KEY, inst)
            inst = host = port = None
    if not (inst and host):
        log("ни один бокс не поднялся — стоп")
        sys.exit(1)
    log(f"БОКС ГОТОВ: {host}:{port} (id {inst})")

    # метки локально (у бокса egress может не быть) → в тарбол
    sink_url = os.environ.get("HARVEST_SINK_URL", "https://red-team.tech/internal/harvest-seed")
    sink_sec = os.environ.get("HARVEST_SINK_SECRET", "")
    conf_arg = []
    try:
        import urllib.request
        data = urllib.request.urlopen(urllib.request.Request(
            f"{sink_url}/export", headers={"X-Sink-Secret": sink_sec}), timeout=60).read()
        os.makedirs(os.path.join(ROOT, "data", "argus"), exist_ok=True)
        with open(os.path.join(ROOT, "data", "argus", "confirmed_seeds.jsonl"), "wb") as f:
            f.write(data)
        conf_arg = ["data/argus/confirmed_seeds.jsonl"]
        log(f"метки стянуты локально: {data.count(chr(10).encode()) + 1}")
    except Exception as e:
        log(f"⚠ метки локально не стянулись ({e}) — train_remote попробует с бокса")

    log("заливаю код+базу+прод-адаптер+7B-адаптер+heldout+метки (~0.5ГБ)...")
    tar = subprocess.Popen(["tar", "czf", "-", "--exclude=__pycache__", "tools",
                            "data/training/surface_train.jsonl", "data/training/surface_val.jsonl",
                            "data/models/hound-surface-adapter-v312ds", "data/models/hound-surface-adapter-7b",
                            "data/bench/heldout_ALL.bench.jsonl"] + conf_arg, cwd=ROOT, stdout=subprocess.PIPE)
    p = subprocess.Popen(["ssh"] + SSHO + ["-i", BOX_KEY, "-p", str(port), f"root@{host}",
                          "mkdir -p /root/RedTeam && tar xzf - -C /root/RedTeam"], stdin=tar.stdout)
    tar.stdout.close(); p.communicate()

    # конфиг долива (env-дефолты; переопределяются реальным env запуска)
    denv = dict(EPOCHS="1", LR="5e-5", PROMOTE="0", MIN_NEW="1", MIN_WEAK_NEW="0", REBENCH_7B="1",
                ONLY_CLASSES="d4_insecure_output,b2_idor,b1_missing_rls,b3_service_role_client",
                RESUME_ADAPTER="/root/RedTeam/data/models/hound-surface-adapter-v312ds",
                CAP_OVERRIDES="", HARVEST_SINK_URL=sink_url, HARVEST_SINK_SECRET=sink_sec)
    for k in list(denv):
        if k in os.environ and os.environ[k] != "":
            denv[k] = os.environ[k]
    env_sh = "\n".join(f"export {k}={shlex.quote(v)}" for k, v in denv.items()) + "\n"
    ssh(host, port, "cat > /root/RedTeam/doliv_env.sh", stdin=env_sh)   # env-файл на боксе (без quoting-ада)
    log(f"конфиг долива: only={denv['ONLY_CLASSES']} resume=v312ds epochs={denv['EPOCHS']} lr={denv['LR']} "
        f"promote={denv['PROMOTE']} rebench7B={denv['REBENCH_7B']}")

    # DETACHED запуск (setsid переживёт обрыв ssh/закрытие ноута)
    launch = ("cd /root/RedTeam && mkdir -p logs && . doliv_env.sh && "
              "setsid bash tools/train/train_remote.sh </dev/null >logs/doliv_run.log 2>&1 & "
              "sleep 5; echo PID=$(pgrep -f '[t]rain_remote.sh' | head -1)")
    log("detached-запуск: " + ssh(host, port, launch, timeout=120).strip()[-120:])

    # @reboot самолечение: если хост ребутнулся и отчёта нет — перезапуск
    cron = ("apt-get install -y -qq cron >/dev/null 2>&1; service cron start 2>/dev/null; "
            "( crontab -l 2>/dev/null | grep -v doliv_env; echo '@reboot cd /root/RedTeam && "
            "[ ! -f data/argus/cycle/last_report.json ] && . doliv_env.sh && setsid bash "
            "tools/train/train_remote.sh </dev/null >>logs/doliv_run.log 2>&1' ) | crontab -; echo cron-ok")
    log("самолечение: " + ssh(host, port, cron, timeout=90).strip()[-60:])

    with open(os.path.join(ROOT, "data", "bench", "doliv_box.txt"), "w") as f:
        f.write(f"{host} {port} {inst}\n")
    log(f"✅ ДЕТАЧ ЗАПУЩЕН. Бокс {host}:{port} (id {inst}) работает сам. Координаты → data/bench/doliv_box.txt")
    log("НОУТ МОЖНО ЗАКРЫВАТЬ. Утром собрать: last_report.json (долив-вердикт) + "
        "compare_7b_vs_prod.txt (7B↔прод) + candidate-adapter.")


if __name__ == "__main__":
    main()
