#!/usr/bin/env python3
"""Аренда verified-бокса → ship (tools + ЧИСТЫЙ surface-корпус) → train_remote_surface DETACHED (setsid).
From-base свежий LoRA на чистом корпусе (не долив). Бокс остаётся жив; снять вручную/рипером.
env: VAST_API_KEY (обяз.), HOUND_BASE(3B/7B), EPOCHS, LORA_R, LORA_ALPHA, OUT, MAX_DPH.
Запуск: VAST_API_KEY=... python tools/train/rent_train_surface.py
"""
import os, sys, subprocess, time
for _s in (sys.stdout, sys.stderr):
    try: _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception: pass
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vast_lib as V  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
KEY = os.environ["VAST_API_KEY"]
BOX_KEY = os.environ.get("BOX_KEY", "/tmp/rtkey/id")
LABEL = os.environ.get("TRAIN_LABEL", "redteam-train")
SSHO = ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "IdentitiesOnly=yes",
        "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=15"]
CFG = dict(HOUND_BASE=os.environ.get("HOUND_BASE", "Qwen/Qwen2.5-Coder-3B-Instruct"),
           EPOCHS=os.environ.get("EPOCHS", "3"), LORA_R=os.environ.get("LORA_R", "16"),
           LORA_ALPHA=os.environ.get("LORA_ALPHA", "32"),
           OUT=os.environ.get("OUT", "data/models/hound-clean-3b"),
           TRAIN_FILE=os.environ.get("TRAIN_FILE", "data/training/surface_clean_train.jsonl"),
           VAL_FILE=os.environ.get("VAL_FILE", "data/training/surface_clean_val.jsonl"))


def log(m): print(f"[rent {time.strftime('%H:%M:%S')}] {m}", flush=True)


def ssh(host, port, cmd, stdin=None, timeout=180):
    p = subprocess.Popen(["ssh"] + SSHO + ["-i", BOX_KEY, "-p", str(port), f"root@{host}", cmd],
                         stdin=(subprocess.PIPE if stdin is not None else None),
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    out, _ = p.communicate(stdin, timeout=timeout)
    return out or ""


def main():
    V.reaper(KEY, LABEL, 0.02)
    offers = V.find_offers(KEY, vram_floor_mb=22000, max_dph=float(os.environ.get("MAX_DPH", "0.55")),
                           min_cuda=12.8, min_rel=0.97, limit=16, order="dph_total",
                           min_disk_gb=55, verified_only=True, min_dlperf=50)
    offers = [o for o in offers if V.geo_code(o) not in ("CN", "HK")]
    if not offers:
        log("нет офферов — расширь критерии"); sys.exit(1)
    host = port = inst = None
    for o in offers[:6]:
        log("пробую: " + V.offer_line(o))
        try:
            inst = V.rent(KEY, o["id"], LABEL)
            host, port = V.wait_ssh(KEY, inst, timeout=600)
            if V.smoke_verify(BOX_KEY, host, port, 22000, disk_floor_gb=48):
                break
            log("smoke не прошёл — снос"); V.destroy(KEY, inst); inst = host = port = None
        except Exception as e:
            log(f"оффер не встал ({e})");
            if inst: V.destroy(KEY, inst)
            inst = host = port = None
    if not (inst and host):
        log("ни один бокс не встал"); sys.exit(1)
    log(f"БОКС ГОТОВ: {host}:{port} (id {inst})")

    log("ship: tools + чистый surface-корпус...")
    ship = ["tools", "data/training/surface_clean_train.jsonl", "data/training/surface_clean_val.jsonl"]
    for f in (CFG["TRAIN_FILE"], CFG["VAL_FILE"]):
        if f not in ship and os.path.exists(os.path.join(ROOT, f)):
            ship.append(f)
    tar = subprocess.Popen(["tar", "czf", "-", "--exclude=__pycache__"] + ship,
                           cwd=ROOT, stdout=subprocess.PIPE)
    p = subprocess.Popen(["ssh"] + SSHO + ["-i", BOX_KEY, "-p", str(port), f"root@{host}",
                          "mkdir -p /root/RedTeam && tar xzf - -C /root/RedTeam"], stdin=tar.stdout)
    tar.stdout.close(); p.communicate()

    env_sh = "\n".join(f"export {k}={v}" for k, v in CFG.items()) + "\n"
    ssh(host, port, "cat > /root/RedTeam/train_env.sh", stdin=env_sh)
    log(f"конфиг: base={CFG['HOUND_BASE']} epochs={CFG['EPOCHS']} r={CFG['LORA_R']} out={CFG['OUT']}")

    launch = ("cd /root/RedTeam && mkdir -p logs && . train_env.sh && chmod +x tools/train/train_remote_surface.sh && "
              "setsid bash tools/train/train_remote_surface.sh </dev/null >logs/train_run.log 2>&1 & "
              "sleep 5; echo PID=$(pgrep -f '[t]rain_remote_surface' | head -1)")
    log("detached: " + ssh(host, port, launch, timeout=120).strip()[-160:])
    log(f"БОКС {host}:{port} id={inst} — трейн идёт детачем. Лог: logs/train_run.log, маркер: {CFG['OUT']}.DONE")
    # координаты для сбора
    with open(os.path.join(ROOT, "data", "train_box.txt"), "w", encoding="utf-8") as f:
        f.write(f"{host} {port} {inst} {CFG['OUT']}\n")


if __name__ == "__main__":
    main()
