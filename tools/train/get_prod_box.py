#!/usr/bin/env python3
"""Найти ГОДНЫЙ прод-бокс на Vast (dedicated GPU + свободная VRAM + диск), с ретрай-verify.
Сначала переиспользует уже арендованные redteam-prod (не рвём зря), иначе арендует по офферам.
Пишет годный в /tmp/rt_prodbox.txt как '<host> <port> <inst>'. Плохие — сносит."""
import os, sys, time, json, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import vast_lib as V
KEY = os.environ["VAST_API_KEY"]; BOX_KEY = os.environ.get("BOX_KEY", "/tmp/rtkey/id")
VRAM, DISK, LABEL = 40000, 60, "redteam-prod"


def q(query):
    url = "https://console.vast.ai/api/v0/bundles/?q=" + urllib.parse.quote(json.dumps(query))
    return json.load(urllib.request.urlopen(urllib.request.Request(url, headers={"Authorization": "Bearer " + KEY}), timeout=30)).get("offers", [])


def try_box(inst):
    try:
        host, port = V.wait_ssh(KEY, inst, timeout=240)      # 4 мин: годный datacenter-бокс встаёт ~3мин; застрявшие отсеиваем быстро
    except Exception as e:
        V.log(f"не поднялся за 4мин (застрял на буте) → снос"); V.destroy(KEY, inst); return None
    if V.smoke_verify(BOX_KEY, host, port, VRAM, disk_floor_gb=DISK):
        open("/tmp/rt_prodbox.txt", "w").write(f"{host} {port} {inst}")
        V.log(f"✅ ГОДНЫЙ ПРОД-БОКС: ssh -p {port} root@{host} (inst {inst})"); return (host, port, inst)
    V.log("не прошёл verify → снос"); V.destroy(KEY, inst); return None


def main():
    # 1) переиспользовать уже арендованные redteam-prod
    for i in V.our_instances(KEY, LABEL):
        V.log(f"проверяю уже арендованный {i.get('id')} ({i.get('gpu_name')})...")
        if try_box(i.get("id")):
            return
    # 2) арендовать по офферам: dedicated + диск ≥70GB + VRAM ≥40 + надёжные
    # ПРОД: долгоживущие (duration ≥ 7 дней — не умрёт через 10ч) + dedicated + быстрая сеть + надёжные
    offs = q({"gpu_ram": {"gte": VRAM}, "num_gpus": {"eq": 1}, "gpu_frac": {"eq": 1},
              "disk_space": {"gte": 75}, "inet_down": {"gte": 400}, "rentable": {"eq": True},
              "cuda_max_good": {"gte": 12.4}, "reliability2": {"gte": 0.995}, "dph_total": {"lte": 0.60},
              "duration": {"gte": 604800}, "order": [["dph_total", "asc"]], "limit": 12})
    offs = [o for o in offs if (o.get("duration") or 0) >= 604800]     # прод не берёт короткоживущие
    V.log(f"dedicated ≥40GB + диск≥75GB + жизнь≥7дней офферов: {len(offs)}")
    for o in offs:
        V.log(f"  {V.offer_line(o)} disk={o.get('disk_space',0):.0f}G жизнь={(o.get('duration') or 0)/86400:.0f}дн")
    for o in offs[:6]:
        V.log("аренда: " + V.offer_line(o))
        inst = V.rent(KEY, o["id"], LABEL, image="nvidia/cuda:12.8.0-devel-ubuntu22.04", disk=70)
        if try_box(inst):
            return
    V.log("нет годного оффера сейчас — ретрай позже")


if __name__ == "__main__":
    main()
