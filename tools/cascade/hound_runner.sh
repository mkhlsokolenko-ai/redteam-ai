#!/bin/bash
# Раннер Гончей-3B на L4: держит ОДНУ ssh-сессию, где python работает foreground,
# и одновременно форвардит :8902 на localhost. Пока ssh жив — жива Гончая и туннель к ней.
# Обрыв флапающего линка -> реконнект. Один поток к L4 (clare-туннель простаивает).
export HOME="/c/Users/Михаил Соколенко"
KEY="$HOME/.ssh/redteam_cloud"
L4=root@161.104.56.93
while true; do
  ssh -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o IdentitiesOnly=yes -o ConnectTimeout=15 -o ServerAliveInterval=10 \
      -o ServerAliveCountMax=6 -o ExitOnForwardFailure=yes \
      -L 8902:127.0.0.1:8902 "$L4" \
      'pkill -9 -f "python /root/serve_hound.py" 2>/dev/null; sleep 1; exec /root/rt/bin/python /root/serve_hound.py --port 8902'
  echo "[hound-runner] ssh/python упал, реконнект через 4с $(date +%H:%M:%S)" >&2
  sleep 4
done
