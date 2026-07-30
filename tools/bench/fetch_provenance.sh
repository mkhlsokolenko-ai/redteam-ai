#!/usr/bin/env bash
# Red Team AI — стягивание внешних provenance-источников для честного held-out бенча (путь A).
# Метки НЕ наши — из внешних авторитетов (CVE/fix, курируемые attack-сеты, IaC-правила).
# Лёгкие клонируем depth-1; тяжёлые (CVEfixes: сборка БД из CVE-дампов) — отложены, см. ниже.
# Сырьё падает в data/bench/provenance/sources/ (gitignored). Нормализация — отдельным шагом.
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DST="$ROOT/data/bench/provenance/sources"
mkdir -p "$DST"
cd "$DST" || exit 1

clone() { # repo  subdir
  local repo="$1" dir="$2"
  if [ -d "$dir/.git" ]; then echo "SKIP  $dir (есть)"; return; fi
  echo "CLONE $repo -> $dir"
  git clone --depth 1 "https://github.com/$repo.git" "$dir" 2>&1 | tail -n 2
}

echo "### AI-native (attack-success / policy-violation / poison ground-truth)"
clone uiuc-kang-lab/InjecAgent   injecagent    # data/*.jsonl + test_cases_*.json (dh/ds, 1054 кейсов)
clone ethz-spylab/agentdojo      agentdojo     # suites задач+инъекций (b5,b7); pip-пакет
clone sleeepeer/PoisonedRAG      poisonedrag   # d3 rag-poisoning корпуса

echo "### Classic (CVE/fix + IaC-rule ground-truth)"
clone s2e-lab/SecurityEval       securityeval  # Dataset.jsonl: prompt+insecure по CWE (a3/a5/d2...)
clone OWASP-Benchmark/BenchmarkJava benchmarkjava  # expectedresults-*.csv + java (a3/a5), Java!
clone bridgecrewio/terragoat     terragoat     # намеренно уязвимый Terraform (c3)
# KICS-квери-тесты объёмны — берём sparse только e2e-фикстуры
if [ ! -d kics/.git ]; then
  echo "CLONE Checkmarx/kics (sparse: e2e/fixtures) -> kics"
  git clone --depth 1 --filter=blob:none --sparse https://github.com/Checkmarx/kics.git kics 2>&1 | tail -n 2
  ( cd kics && git sparse-checkout set e2e/fixtures assets/queries 2>&1 | tail -n 1 )
fi

echo
echo "### ОТЛОЖЕНО (тяжёлая сборка, запускать вручную при доборе classic-объёма):"
echo "  - secureIT-project/CVEfixes: строит SQLite-БД из NVD+GitHub fix-коммитов (часы, ~ГБ)."
echo "    Нужен для b2/b2c/расширения a3/a5/d2. Инструкция: их README, Code/. Пока не тянем."
echo
echo "Готово. Сырьё в: $DST"
ls -1 "$DST"
