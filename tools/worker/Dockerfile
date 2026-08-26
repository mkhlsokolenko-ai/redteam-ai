# syntax=docker/dockerfile:1
# ==========================================================================
# Red-Team GPU-каскад — образ для МГНОВЕННОГО подъёма (env+код+веса запечены).
# Сборка НА ВНЕШНЕМ docker-хосте (на самом Vast-боксе нельзя — он внутри контейнера).
#   docker build -f tools/worker/Dockerfile -t <registry>/redteam-cascade:a40 .
#   docker push  <registry>/redteam-cascade:a40
# Запуск на арендованном A40 (Vast «Docker image» = этот тег):
#   docker run --gpus all -p 8910:8910 <registry>/redteam-cascade:a40
# Драйвер хоста должен поддерживать CUDA >=12.8 (cu129-колесо, minor-compat).
#
# Контекст сборки = корень репо (нужны tools/ и data/models/hound-surface-adapter-v312ds).
# Образ ~36ГБ: Мистраль-24B-AWQ 14G + Qwen-3B 6G + env ~15G (Codestral-классик УБРАН — v3 покрывает классику).
# Лёгкая альтернатива — не пекти веса (убрать RUN snapshot_download): образ ~15G,
#   веса тянутся при первом старте (+~8 мин). См. docs/RUNBOOK-GPU-BOX.md.
# ==========================================================================
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive HOME=/root PATH=/root/.local/bin:/usr/local/bin:$PATH
ENV ROOT=/root/RedTeam HF_HOME=/root/.cache/huggingface
WORKDIR /root/RedTeam

# --- 1. система ---
RUN apt-get update -qq && apt-get install -y -qq \
      git git-lfs build-essential curl unzip nodejs npm ca-certificates iproute2 \
    && git lfs install && rm -rf /var/lib/apt/lists/*
# gitleaks + CodeQL
RUN curl -sL https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz -o /tmp/gl.tgz \
    && tar xzf /tmp/gl.tgz -C /tmp gitleaks && install -m755 /tmp/gitleaks /usr/local/bin/gitleaks && rm /tmp/gl.tgz
# 👁 Аргус/EASM: nuclei + httpx + subfinder (ProjectDiscovery, MIT) + шаблоны
RUN for t in "nuclei/releases/download/v3.3.7/nuclei_3.3.7_linux_amd64.zip:nuclei" \
             "httpx/releases/download/v1.6.9/httpx_1.6.9_linux_amd64.zip:httpx" \
             "subfinder/releases/download/v2.6.8/subfinder_2.6.8_linux_amd64.zip:subfinder"; do \
      url="https://github.com/projectdiscovery/${t%%:*}"; bin="${t##*:}"; \
      curl -sL "$url" -o /tmp/pd.zip && unzip -oq /tmp/pd.zip "$bin" -d /usr/local/bin/ && chmod +x /usr/local/bin/"$bin" && rm /tmp/pd.zip; \
    done && nuclei -update-templates -silent || true
# Amass v3.23.3 — глубокий discovery (ASN/netblock/активка, Apache-2.0)
RUN curl -sL https://github.com/owasp-amass/amass/releases/download/v3.23.3/amass_Linux_amd64.zip -o /tmp/am.zip \
    && unzip -oq /tmp/am.zip -d /tmp/am && install -m755 /tmp/am/amass_Linux_amd64/amass /usr/local/bin/amass && rm -rf /tmp/am.zip /tmp/am
RUN curl -sL https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.20.3/codeql-bundle-linux64.tar.gz -o /tmp/cql.tgz \
    && tar xzf /tmp/cql.tgz -C /opt && rm /tmp/cql.tgz

# --- 2. uv + Python 3.12 ---
RUN curl -LsSf https://astral.sh/uv/install.sh | sh && uv python install 3.12

# --- 3. vllm-env (cu129) ---
RUN uv venv --python 3.12 /root/vllm-env && \
    VIRTUAL_ENV=/root/vllm-env uv pip install \
      "https://github.com/vllm-project/vllm/releases/download/v0.27.1/vllm-0.27.1+cu129-cp38-abi3-manylinux_2_28_x86_64.whl" \
      flask==3.1.3 httpx==0.28.1 --torch-backend=cu129

# --- 4. основной .venv ---
RUN uv venv --python 3.12 /root/RedTeam/.venv && \
    VIRTUAL_ENV=/root/RedTeam/.venv uv pip install torch==2.11.0 --torch-backend=cu128 && \
    VIRTUAL_ENV=/root/RedTeam/.venv uv pip install \
      transformers==5.15.0 accelerate==1.14.0 bitsandbytes==0.50.0 peft==0.20.0 \
      sentencepiece==0.2.2 protobuf==7.35.1 tree-sitter==0.21.3 tree_sitter_languages==1.10.2 \
      flask==3.1.3 httpx==0.28.1 sentence-transformers==5.7.0 semgrep==1.79.0

# --- 5. код + адаптер ---
COPY tools/ /root/RedTeam/tools/
COPY data/models/hound-v3final-3b/ /root/RedTeam/data/models/hound-v3final-3b/   # прод v3final (мержится в hound-merged-v3 на старте)
RUN chmod +x /root/RedTeam/tools/worker/*.sh

# --- 6. веса (без GPU: снапшоты HF + база Qwen для мержа/токенайзера) ---
RUN /root/RedTeam/.venv/bin/python - <<'PY'
from huggingface_hub import snapshot_download
for r in ["stelterlab/Mistral-Small-24B-Instruct-2501-AWQ",
          "Qwen/Qwen2.5-Coder-3B-Instruct"]:
    print(">>", r, flush=True); snapshot_download(r, ignore_patterns=["*.pth","*.gguf","original/*"])
PY

# --- 7. entrypoint: мерж Гончей (нужен GPU → рантайм) + старт каскада ---
COPY tools/worker/docker-entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh
EXPOSE 8910
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
