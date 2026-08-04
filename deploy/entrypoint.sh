#!/bin/bash
# Red Team AI — единый entrypoint образа. Роль = $RT_ROLE.
# Стадии-сервисы держат модель тёплой (bind 127.0.0.1). Оркестратор гоняет каскад.
set -euo pipefail
ROLE="${RT_ROLE:-help}"

case "$ROLE" in
  hound)      # 🐕 Гончая-3B surface-гейт (:8903)
    exec python3 tools/cascade/serve_hound.py --port "${PORT:-8903}" ;;
  verifier)   # ⚔️ Верификатор-8B confirm/refute (:8900)
    exec python3 tools/executor/serve_verifier.py --port "${PORT:-8900}" ;;
  executor)   # 🎯 Экзекьютер exploit-construction (:8904)
    exec python3 tools/executor/serve_executor.py --port "${PORT:-8904}" ;;
  orchestrator) # прогон каскада по репо: docker compose run orchestrator --repo owner/name
    exec python3 tools/cascade/run_cascade.py "$@" ;;
  scan)       # произвольная команда внутри образа (Semgrep Layer-0 и т.п.)
    exec "$@" ;;
  *)
    echo "RT_ROLE не задан. Допустимо: hound | verifier | executor | orchestrator | scan"
    echo "  сервисы стартуют через deploy/docker-compose.yml (deploy/deploy.sh)"
    exit 1 ;;
esac
