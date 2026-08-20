#!/bin/bash
# Полный свип пула (все 6235, без капа). DONE-маркер = штатно завершён (не перезапускать).
# Нет маркера + не бежит → крах/ребут → возобновить (idempotent, дедуп в стоке).
cd /root/RedTeam
[ -f data/argus/fullsweep.DONE ] && exit 0
pgrep -f "harvest_loop.sh" >/dev/null && exit 0
setsid nohup bash -c "CAP=9999 TARGET=99999 WORKERS=2 WINDOW_SEC=0 VERDICT_RE=\"^(TARGET|MARGINAL|WEAK)\$\" bash tools/argus/harvest_loop.sh >>logs/harvest_fullsweep.log 2>&1; touch data/argus/fullsweep.DONE" </dev/null >/dev/null 2>&1 &
