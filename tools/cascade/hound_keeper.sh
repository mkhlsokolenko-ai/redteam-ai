#!/bin/bash
# Самолечащийся лаунчер Гончей-3B на L4 через нестабильный ssh.
# Держит ControlMaster-канал; когда ловит стабильное окно — идемпотентно
# поднимает serve_hound (только если health != ok). Не плодит python.
export HOME="/c/Users/Михаил Соколенко"
KEY="$HOME/.ssh/redteam_cloud"
CTL=/tmp/l4_keeper_ctl
L4=root@161.104.56.93
OPTS=(-i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
      -o IdentitiesOnly=yes -o ConnectTimeout=15 -o ServerAliveInterval=8
      -o ServerAliveCountMax=6 -o ControlMaster=auto -o ControlPath="$CTL"
      -o ControlPersist=300)

while true; do
  # health-проба + запуск при простое, всё в ОДНОМ ssh (короткий вызов по мастеру)
  timeout 40 ssh "${OPTS[@]}" "$L4" '
    if curl -s -m4 http://127.0.0.1:8902/health 2>/dev/null | grep -q ok; then
      echo "HOUND_HEALTHY $(nvidia-smi --query-gpu=memory.used --format=csv,noheader)"
    else
      echo "HOUND_DOWN -> старт"
      pkill -9 -f "[s]erve_hound" 2>/dev/null; sleep 1
      rm -f /root/serve_hound.log
      setsid /root/rt/bin/python /root/serve_hound.py --port 8902 \
        >/root/serve_hound.log 2>&1 </dev/null &
      sleep 1; echo "STARTED pid=$(pgrep -f [s]erve_hound | head -1)"
    fi
  ' 2>&1 | sed "s/^/[keeper $(date +%H:%M:%S)] /"
  sleep 20
done
