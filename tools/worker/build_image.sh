#!/usr/bin/env bash
# ==========================================================================
# Сборка+пуш образа redteam-cascade. Запускать НА ДОКЕР-ХОСТЕ (не на Vast-боксе —
# он внутри контейнера; не на Windows-локали без Docker Desktop).
# Контекст сборки = КОРЕНЬ репо (Dockerfile COPY тянет tools/ + data/models/<adapter>).
#
# Требования хоста: docker + ~70ГБ свободного диска + сеть до HF (пекутся веса ~26ГБ).
# Драйвер на боксе-РАНТАЙМЕ должен держать CUDA>=12.8 (cu129-колесо, minor-compat).
#
#   REGISTRY=ghcr.io/USER TAG=a40 bash tools/worker/build_image.sh
#   REGISTRY=docker.io/USER            bash tools/worker/build_image.sh          # TAG=latest
#   NO_PUSH=1 ...                                                                # только build
# Затем на Vast: «Docker image» = $REGISTRY/redteam-cascade:$TAG, run `--gpus all -p 8910:8910`.
# ==========================================================================
set -euo pipefail
cd "$(dirname "$0")/../.."                       # → корень репо (контекст сборки)

REGISTRY="${REGISTRY:?задай REGISTRY, напр. ghcr.io/yourname}"
TAG="${TAG:-latest}"
IMG="$REGISTRY/redteam-cascade:$TAG"

# LFS-веса адаптера должны быть материализованы (не pointer-файлы)
if [ ! -s data/models/hound-surface-adapter-v312ds/adapter_model.safetensors ] || \
   head -c 40 data/models/hound-surface-adapter-v312ds/adapter_model.safetensors | grep -q "git-lfs"; then
  echo "!! адаптер = LFS-указатель. Сначала: git lfs pull"; exit 1
fi

echo ">>> build $IMG (контекст: $(pwd))"
docker build -f tools/worker/Dockerfile -t "$IMG" .

if [ "${NO_PUSH:-0}" != "1" ]; then
  echo ">>> push $IMG"
  docker push "$IMG"
fi
echo ">>> готово: $IMG"
echo ">>> Vast run:  docker run --gpus all -p 8910:8910 $IMG"
