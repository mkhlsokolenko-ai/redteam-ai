# Red Team AI — production inference image (каскад локальных моделей, без egress).
# Один образ, роль выбирается через RT_ROLE (hound|verifier|executor|orchestrator).
# Базы моделей качаются в том hf-cache при первом старте; LoRA-адаптеры монтируются из data/models.
FROM nvidia/cuda:12.8.0-cudnn-runtime-ubuntu22.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 PYTHONUTF8=1 PYTHONIOENCODING=utf-8 \
    HF_HOME=/models/hf TRANSFORMERS_CACHE=/models/hf HF_HUB_ENABLE_HF_TRANSFER=0 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
      python3.10 python3.10-venv python3-pip git git-lfs curl ca-certificates build-essential \
 && git lfs install \
 && ln -sf /usr/bin/python3.10 /usr/local/bin/python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# torch отдельным слоём (крупный, редко меняется → кэшируется). CUDA 12.8 колёса.
RUN pip3 install --upgrade pip wheel \
 && pip3 install torch --index-url https://download.pytorch.org/whl/cu128

COPY requirements.txt .
RUN pip3 install -r requirements.txt

# код каскада, правила, инструменты (адаптеры/веса — тома, НЕ в образе)
COPY tools/ tools/
COPY deploy/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# 8903 Гончая · 8900 Верификатор · 8904 Экзекьютер
EXPOSE 8900 8903 8904
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
