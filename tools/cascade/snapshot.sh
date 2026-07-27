#!/bin/bash
# Снимок метрик фарма: считает метки/вердикты, дописывает строку в доки на комп,
# синкит свежие датасеты+веса в бэкап. Запускается вручную и по крону каждые 30 мин.
export HOME="/c/Users/Михаил Соколенко"
cd "$HOME/Desktop/RedTeam" || exit 1
DEST="$HOME/Documents/RedTeam-backup"
DOC="$DEST/farm-metrics.md"
mkdir -p "$DEST/labeled" "$DEST/training"
TS=$(date '+%Y-%m-%d %H:%M:%S')

LABELS=$(wc -l < data/labeled/recall_pool_labels.jsonl 2>/dev/null | tr -d ' ')
TRACES=$(wc -l < data/training/strateg_traces.jsonl 2>/dev/null | tr -d ' ')
# вердикты из меток (поле verdict/label — считаем по подстрокам, устойчиво к формату)
CONF=$(grep -c '"CONFIRMED"' data/labeled/recall_pool_labels.jsonl 2>/dev/null)
REF=$(grep -c '"REFUTED"' data/labeled/recall_pool_labels.jsonl 2>/dev/null)
SKIP=$(grep -c 'SKIP(strateg' data/labeled/recall_pool_labels.jsonl 2>/dev/null)

# жив ли фарм-процесс
if ps -ef 2>/dev/null | grep -q "[r]ecall_pool.py"; then FARM="RUN"; else FARM="STOP"; fi
# жив ли туннель
if curl -s -m4 http://127.0.0.1:8901/health 2>/dev/null | grep -q ok; then S8901="ok"; else S8901="DOWN"; fi
if curl -s -m4 http://127.0.0.1:8900/health 2>/dev/null | grep -q ok; then S8900="ok"; else S8900="DOWN"; fi

if [ ! -f "$DOC" ]; then
  echo "# Red Team AI — метрики фарма (цель: 200-300 подтверждённых меток для Стратега-32B)" > "$DOC"
  echo "" >> "$DOC"
  echo "| время | метки | CONFIRMED | REFUTED | SKIP | трейсы | фарм | :8901 | :8900 |" >> "$DOC"
  echo "|---|---|---|---|---|---|---|---|---|" >> "$DOC"
fi
echo "| $TS | $LABELS | $CONF | $REF | $SKIP | $TRACES | $FARM | $S8901 | $S8900 |" >> "$DOC"

# синк свежих датасетов в бэкап (веса меняются редко — синким при обучении отдельно)
cp -f data/labeled/recall_pool_labels.jsonl "$DEST/labeled/" 2>/dev/null
cp -f data/training/strateg_traces.jsonl "$DEST/training/" 2>/dev/null

echo "SNAPSHOT $TS | метки=$LABELS CONF=$CONF REF=$REF SKIP=$SKIP трейсы=$TRACES фарм=$FARM :8901=$S8901 :8900=$S8900"
echo "-> дописано в $DOC ; датасеты синканы в бэкап"