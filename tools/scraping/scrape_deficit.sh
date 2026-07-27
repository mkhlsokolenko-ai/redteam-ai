#!/bin/bash
# Свежий скрап дефицитных moat-классов (после исчерпания пула 216к).
# Треки: b8 (новый sandbox-escape) + agent (c1/c2/b7/d5) + weak (a3/d2/d4/d5) + rag (c1/c2/d3).
# b2c/supabase/firebase ИСКЛЮЧЕНЫ — b2c укомплектован. Search API != core API фарма (не мешают).
# Фаза 1: source_candidates -> candidates-<track>-scored.csv (репо+скоринг, gh search).
# Фаза 2: scrape_repos -> data/scraped/files-<track>fresh.jsonl (клоны, редакция) = пул.
# Для moat-треков берём и WEAK (score() заточен под supabase, недооценивает agent/rag; класс режет Гончая).
export HOME="/c/Users/Михаил Соколенко"
export PYTHONIOENCODING=utf-8 PYTHONUTF8=1
cd "$HOME/Desktop/RedTeam" || exit 1
# Фокус на ЧИСТЫЙ дефицит (07-27): d4/b8/a3/d5. weak=a3/d4/d5, d5=спец-трек, b8=sandbox.
# agent/rag убраны — кормят c1/c2/d3/b7 (уже околонормовые), не тратим gh-search бюджет.
TRACKS="b8 weak d5"

echo "########## ФАЗА 1: СОРСИНГ (gh search) $(date +%H:%M:%S) ##########"
for t in $TRACKS; do
  echo "===== source_candidates --track $t ====="
  py tools/sourcing/source_candidates.py --track "$t" || echo "!! сорсинг $t rc=$?"
done

echo "########## ФАЗА 2: СКРАП КОНТЕНТА (git clone) $(date +%H:%M:%S) ##########"
declare -A CSV=( [b8]=candidates-b8-scored.csv [weak]=candidates-weak-scored.csv \
                 [d5]=candidates-d5-scored.csv )
for t in $TRACKS; do
  echo "===== scrape_repos $t ====="
  py tools/scraping/scrape_repos.py \
     --candidates "data/candidates/${CSV[$t]}" \
     --label "${t}fresh" --limit 70 --verdicts TARGET,MARGINAL,WEAK \
     || echo "!! скрап $t rc=$?"
done

echo "########## ГОТОВО $(date +%H:%M:%S) ##########"
echo "новые пул-шарды:"
ls -la data/scraped/files-*fresh.jsonl 2>/dev/null
wc -l data/scraped/files-*fresh.jsonl 2>/dev/null
