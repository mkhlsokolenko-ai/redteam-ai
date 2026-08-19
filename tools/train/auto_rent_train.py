#!/usr/bin/env python3
"""Авто-аренда GPU на Vast.ai → дообучение Гончей → гейт-авто-промоут → ГАРАНТИРОВАННЫЙ снос.

Тонкий оркестратор: механика аренды — в vast_lib (общий с автоскейлером), здесь ТОЛЬКО политика
(правила денег) и флоу обучения.

╔═══════════════════════════════════════════════════════════════════════════════════╗
║ ЖЁСТКИЕ ПРАВИЛА ДЕНЕГ (нельзя обойти):                                             ║
║  1. MAX_DPH — не арендуем дороже.  2. MAX_SESSION_USD — хард-таймаут по нему.       ║
║  3. try/finally — teardown ВСЕГДА.  4. signal.alarm — стенной киллсвитч.            ║
║  5. РИПЕР на старте — сносит наш инстанс старше MAX_HOURS (backstop утечки).        ║
║  6. DRY-RUN по умолчанию — боевое только --live.                                   ║
╚═══════════════════════════════════════════════════════════════════════════════════╝

  python tools/train/auto_rent_train.py            # DRY-RUN (ноль трат)
  python tools/train/auto_rent_train.py --live      # боевой
"""
import argparse, json, os, signal, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vast_lib as V

# ── ПОЛИТИКА (env переопределяет) ────────────────────────────────────────────
KEY            = os.environ.get("VAST_API_KEY", "")
VRAM_FLOOR_MB  = int(os.environ.get("TRAIN_VRAM_FLOOR_MB", "24000"))
MAX_DPH        = float(os.environ.get("TRAIN_MAX_DPH", "0.40"))
MAX_SESSION_USD= float(os.environ.get("TRAIN_MAX_SESSION_USD", "4.0"))
MAX_HOURS      = float(os.environ.get("TRAIN_MAX_HOURS", "8"))
N_OFFER_TRIES  = int(os.environ.get("TRAIN_N_OFFER_TRIES", "5"))
# egress-гео: HF/red-team.tech должны быть доступны (CN за GFW не тянет huggingface.co → сбой скачки базы).
# Дефолт — надёжные страны; пусто (TRAIN_GEO=any) → без фильтра.
_geo_raw       = os.environ.get("TRAIN_GEO", "US,CA,JP,GB,DE,NL,SE,FR,FI,NO")
GEO_ALLOW      = None if _geo_raw.strip().lower() in ("", "any") else [c for c in _geo_raw.split(",") if c.strip()]
LABEL          = "redteam-train"
BOX_KEY        = os.environ.get("BOX_KEY", "/tmp/rtkey/id")
log = V.log
def die(m): log("ОШИБКА: " + m); sys.exit(1)


def provision_and_train(host, port):
    """Залить код+данные+адаптер+held-out (эталон гейта) → env → argus_cycle (train→gate→promote)."""
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    log("заливаю код + тренировочные данные + прод-адаптер...")
    # секрет стока: env или deploy/.box-secrets (на голом трейн-боксе .easm_secret нет → прокидываем)
    sink_url = os.environ.get("HARVEST_SINK_URL", "https://red-team.tech/internal/harvest-seed")
    sink_sec = os.environ.get("HARVEST_SINK_SECRET", "")
    if not sink_sec:
        bs = os.path.join(root, "deploy", ".box-secrets")
        if os.path.exists(bs):
            for ln in open(bs, encoding="utf-8"):
                if "HARVEST_SINK_SECRET" in ln and "=" in ln:
                    sink_sec = ln.split("=", 1)[1].strip().strip("'\"")
    # тянем метки ЛОКАЛЬНО (моя машина достаёт red-team.tech; у трейн-бокса egress может не быть)
    # → шлём confirmed_seeds.jsonl в тарболе, боксу в сеть ходить НЕ надо (снимает «export не удался»)
    conf_arg = []
    try:
        import urllib.request
        data = urllib.request.urlopen(urllib.request.Request(
            f"{sink_url}/export", headers={"X-Sink-Secret": sink_sec}), timeout=60).read()
        os.makedirs(os.path.join(root, "data", "argus"), exist_ok=True)
        with open(os.path.join(root, "data", "argus", "confirmed_seeds.jsonl"), "wb") as f:
            f.write(data)
        log(f"метки стянуты ЛОКАЛЬНО: {data.count(chr(10).encode()) + 1} → шлём в тарболе")
        conf_arg = ["data/argus/confirmed_seeds.jsonl"]
    except Exception as e:
        log(f"⚠ локальный pull меток не удался ({e}) — train_remote попробует с бокса")
    tar = subprocess.Popen(["tar", "czf", "-", "--exclude=__pycache__", "tools",
                            "data/training/surface_train.jsonl", "data/training/surface_val.jsonl",
                            "data/models/hound-surface-adapter-v312ds",
                            "data/bench/heldout_ALL.bench.jsonl"] + conf_arg, cwd=root, stdout=subprocess.PIPE)
    ssh = subprocess.Popen(["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                            "-o", "IdentitiesOnly=yes", "-i", BOX_KEY, "-p", str(port), f"root@{host}",
                            "mkdir -p /root/RedTeam && tar xzf - -C /root/RedTeam"], stdin=tar.stdout)
    tar.stdout.close(); ssh.communicate()
    env_prefix = (f"export HARVEST_SINK_URL='{sink_url}' HARVEST_SINK_SECRET='{sink_sec}' "
                  f"CAP_PER_CLASS='{os.environ.get('CAP_PER_CLASS','40')}' "
                  f"MIN_NEW='{os.environ.get('MIN_NEW','40')}'; ")
    log("env + argus_cycle (train→gate→promote) на боксе...")
    r = V.ssh_run(BOX_KEY, host, port,
                  env_prefix + "bash /root/RedTeam/tools/train/train_remote.sh 2>&1 | tail -40",
                  timeout=int(MAX_HOURS * 3600 * 0.9))
    log("хвост:\n" + (r.stdout or r.stderr)[-1200:])
    # ЗАБРАТЬ обученный кандидат-адаптер НАЗАД (иначе снос бокса потеряет веса)
    local_dir = os.path.join(root, "data", "models", "hound-candidate-latest")
    try:
        os.makedirs(os.path.join(root, "data", "models"), exist_ok=True)
        pull = subprocess.run(["scp", "-r", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                               "-o", "IdentitiesOnly=yes", "-i", BOX_KEY, "-P", str(port),
                               f"root@{host}:/root/RedTeam/data/argus/cycle/candidate-adapter", local_dir],
                              capture_output=True, text=True, timeout=600)
        log(f"кандидат-адаптер забран → {local_dir}" if pull.returncode == 0
            else f"⚠ адаптер не забран (rc={pull.returncode}): {(pull.stderr or '')[:200]}")
    except Exception as e:
        log(f"⚠ pull адаптера упал: {e}")
    rep = V.ssh_run(BOX_KEY, host, port, "cat /root/RedTeam/data/argus/cycle/last_report.json 2>/dev/null || echo '{}'")
    try:
        return json.loads(rep.stdout.strip() or "{}")
    except Exception:
        return {"raw": (r.stdout or "")[-400:]}


def notify(text):
    tok = os.environ.get("TELEGRAM_BOT_TOKEN", ""); chat = os.environ.get("ADMIN_CHAT_ID", "")
    if not (tok and chat):
        log("Telegram не сконфигурен — отчёт только в лог"); return
    import urllib.request
    try:
        urllib.request.urlopen(urllib.request.Request(
            f"https://api.telegram.org/bot{tok}/sendMessage",
            data=json.dumps({"chat_id": chat, "text": text, "parse_mode": "HTML"}).encode(),
            headers={"Content-Type": "application/json"}), timeout=15)
    except Exception as e:
        log(f"Telegram fail: {e}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true", help="боевой (иначе DRY-RUN)")
    ap.add_argument("--smoke", action="store_true", help="live lifecycle-тест: аренда→verify→СНОС (без обучения, ~копейки)")
    a = ap.parse_args()
    if not KEY:
        die("нет VAST_API_KEY")

    V.reaper(KEY, LABEL, MAX_HOURS)                         # правило #5
    # ОБУЧЕНИЕ: дешёвые (часто короткоживущие — ок), но ≥12ч чтоб не умер посреди 7ч-трейна
    offers = V.find_offers(KEY, VRAM_FLOOR_MB, MAX_DPH, limit=N_OFFER_TRIES,
                           min_duration_sec=43200, geo_allow=GEO_ALLOW,
                           min_cuda=float(os.environ.get("TRAIN_MIN_CUDA", "12.8")),  # драйвер под torch cu128 (иначе Error 804)
                           min_disk_gb=int(os.environ.get("TRAIN_MIN_DISK_GB", "80")),  # не брать мелкодисковые
                           verified_only=(os.environ.get("TRAIN_VERIFIED", "1") != "0"),  # только датацентр
                           min_dlperf=float(os.environ.get("TRAIN_MIN_DLPERF", "0")),  # отсечь слабые GPU
                           order=os.environ.get("TRAIN_ORDER", "dph_total"))  # дефолт: дешевле; TRAIN_ORDER=dlperf → лучший GPU
    if not offers:
        die(f"нет офферов ≥{VRAM_FLOOR_MB//1024}GB ≤${MAX_DPH}/ч гео={GEO_ALLOW or 'any'} — подними кэп/сними гео")
    log(f"кандидаты (цена/скорость), пробуем до {len(offers)}:")
    for o in offers: log("  " + V.offer_line(o))
    if not a.live:
        log("DRY-RUN: аренду НЕ запускаю. Взял бы первый прошедший verify. Боевое: --live.")
        return

    max_runtime = min(MAX_HOURS, MAX_SESSION_USD / max(offers[0].get("dph_total", 0.01), 0.01)) * 3600
    _has_alarm = hasattr(signal, "SIGALRM")                 # правило #4: стенной киллсвитч (Unix; на app-tier есть)
    if _has_alarm:
        signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("хард-таймаут сессии")))
        signal.alarm(int(max_runtime))
    else:
        log("⚠ SIGALRM недоступен (Windows) — хард-таймаут off; держимся на try/finally+рипере")

    inst = None
    try:
        picked = None
        for o in offers:                                   # любой сбой оффера → снос + следующий
            log("аренда: " + V.offer_line(o))
            try:
                inst = V.rent(KEY, o["id"], LABEL)
                host, port = V.wait_ssh(KEY, inst)
                if V.smoke_verify(BOX_KEY, host, port, VRAM_FLOOR_MB):
                    picked = (host, port); log("verify OK → провижн + обучение"); break
                log("verify провален → снос, следующий")
            except Exception as e:
                log(f"оффер не годится ({e}) → снос, следующий")
            if inst:
                V.destroy(KEY, inst); inst = None
        if not picked:
            die("ни один оффер не поднялся/прошёл verify")
        host, port = picked

        if a.smoke:
            log("SMOKE: аренда+verify прошли — сношу (проверка teardown, без обучения)")
        else:
            report = provision_and_train(host, port)
            promoted = report.get("promoted")
            notify(f"🧠 <b>Обучение Гончей</b>\nПромоут: <b>{'ДА ✅' if promoted else 'нет (≤ чемпиона)'}</b>\n"
                   f"{json.dumps({k: report.get(k) for k in ('macro_before','macro_after','new_pos') if k in report}, ensure_ascii=False)}\nИнстанс уничтожен.")
    except Exception as e:
        log(f"СБОЙ: {e}"); notify(f"⚠️ Авто-обучение упало: {str(e)[:200]}. Инстанс сношу.")
    finally:
        if _has_alarm:
            signal.alarm(0)
        if inst:
            V.destroy(KEY, inst)                           # правило #3
        V.reaper(KEY, LABEL, MAX_HOURS)                    # добить остатки


if __name__ == "__main__":
    main()
