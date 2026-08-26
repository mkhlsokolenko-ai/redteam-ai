#!/usr/bin/env bash
# ==========================================================================
# Red-Team GPU-бокс: детерминированный бутстрап полного каскада с НУЛЯ.
# Цель: свежий Vast A40 (драйвер CUDA >=12.8) → рабочий каскад за ~15-20 мин
#       БЕЗ ручной отладки. Все фиксы сессии 13.08 зашиты (см. рунбук).
#
# Пред-условие: код проекта уже лежит в $ROOT (tools/ + data/models/<adapter>).
#   Оператор заливает их перед запуском (из локали):
#     tar czf - --exclude=__pycache__ tools | ssh BOX 'mkdir -p /root/RedTeam && tar xzf - -C /root/RedTeam'
#     tar czf - data/models/hound-v3final-3b | ssh BOX 'tar xzf - -C /root/RedTeam'
#   (либо GIT_URL=... GITHUB_TOKEN=... — тогда склонирует сам).
#
# Запуск:  bash /root/RedTeam/tools/worker/provision.sh
# ==========================================================================
set -euo pipefail
export HOME=/root
export DEBIAN_FRONTEND=noninteractive
export PATH="/root/.local/bin:/usr/local/bin:$PATH"
export HF_HUB_DISABLE_XET=1 HF_HUB_ENABLE_HF_TRANSFER=0   # Xet-протокол HF флакает («File reconstruction error») → классическая надёжная скачка
ROOT="${ROOT:-/root/RedTeam}"
HOUND_ADAPTER="${HOUND_ADAPTER:-$ROOT/data/models/hound-v3final-3b}"   # прод v3final (промоут 26.08)

# --- пины (сняты с рабочего A40 13.08.2026) ---
VLLM_WHL="https://github.com/vllm-project/vllm/releases/download/v0.27.1/vllm-0.27.1+cu129-cp38-abi3-manylinux_2_28_x86_64.whl"
CODEQL_URL="https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.20.3/codeql-bundle-linux64.tar.gz"
GITLEAKS_URL="https://github.com/gitleaks/gitleaks/releases/download/v8.18.4/gitleaks_8.18.4_linux_x64.tar.gz"

say(){ echo -e "\n=== $* ==="; }

# ---------- 0. код (если нет — опц. git clone) ----------
if [ ! -d "$ROOT/tools" ]; then
  if [ -n "${GIT_URL:-}" ]; then
    say "clone $GIT_URL"
    auth="${GITHUB_TOKEN:+$GITHUB_TOKEN@}"
    GIT_LFS_SKIP_SMUDGE=1 git clone "https://${auth}${GIT_URL#https://}" "$ROOT"
  else
    echo "!! $ROOT/tools отсутствует и GIT_URL не задан — залей код (см. шапку)"; exit 1
  fi
fi

# ---------- 1. система ----------
say "apt пакеты"
apt-get update -qq
apt-get install -y -qq git-lfs build-essential curl unzip nodejs npm ca-certificates iproute2
git lfs install || true
say "gitleaks 8.18.4"
curl -sL "$GITLEAKS_URL" -o /tmp/gl.tgz && tar xzf /tmp/gl.tgz -C /tmp gitleaks && install -m755 /tmp/gitleaks /usr/local/bin/gitleaks
say "👁 Аргус/EASM: nuclei + httpx + subfinder (ProjectDiscovery, MIT)"
pd_dl(){ curl -sL "$1" -o /tmp/pd.zip && unzip -oq /tmp/pd.zip "$2" -d /usr/local/bin/ && chmod +x /usr/local/bin/"$2" && rm -f /tmp/pd.zip; }
[ -x /usr/local/bin/nuclei ]    || pd_dl "https://github.com/projectdiscovery/nuclei/releases/download/v3.3.7/nuclei_3.3.7_linux_amd64.zip" nuclei
[ -x /usr/local/bin/httpx ]     || pd_dl "https://github.com/projectdiscovery/httpx/releases/download/v1.6.9/httpx_1.6.9_linux_amd64.zip" httpx
[ -x /usr/local/bin/subfinder ] || pd_dl "https://github.com/projectdiscovery/subfinder/releases/download/v2.6.8/subfinder_2.6.8_linux_amd64.zip" subfinder
/usr/local/bin/nuclei -update-templates -silent 2>/dev/null || true
say "Amass v3.23.3 (глубокий discovery — ASN/netblock/активка, Apache-2.0)"
[ -x /usr/local/bin/amass ] || { curl -sL "https://github.com/owasp-amass/amass/releases/download/v3.23.3/amass_Linux_amd64.zip" -o /tmp/am.zip && unzip -oq /tmp/am.zip -d /tmp/am && install -m755 /tmp/am/amass_Linux_amd64/amass /usr/local/bin/amass && rm -rf /tmp/am.zip /tmp/am; }
say "CodeQL bundle"
[ -x /opt/codeql/codeql ] || { curl -sL "$CODEQL_URL" -o /tmp/cql.tgz && tar xzf /tmp/cql.tgz -C /opt; }
/opt/codeql/codeql version | head -1

# ---------- 2. uv + Python 3.12 (база py3.14 негодна для vLLM/torch) ----------
say "uv + Python 3.12"
[ -x /root/.local/bin/uv ] || curl -LsSf https://astral.sh/uv/install.sh | sh
uv python install 3.12

# ---------- 3. vllm-env (cu129-колесо — критично под драйвер 12.8; cu130 НЕ работает) ----------
say "vllm-env (vLLM +cu129 + torch cu129 + flask/httpx)"
uv venv --python 3.12 /root/vllm-env
VIRTUAL_ENV=/root/vllm-env uv pip install "$VLLM_WHL" flask httpx --torch-backend=cu129
/root/vllm-env/bin/python -c "import torch,vllm;assert torch.cuda.is_available();print('vllm-env OK',vllm.__version__,torch.__version__)"

# ---------- 4. основной .venv (Гемма bnb + serve_scan + мерж) ----------
say ".venv (torch cu128 + transformers/bnb/semgrep/...)"
uv venv --python 3.12 "$ROOT/.venv"
VIRTUAL_ENV="$ROOT/.venv" uv pip install torch==2.11.0 --torch-backend=cu128
VIRTUAL_ENV="$ROOT/.venv" uv pip install \
  transformers==5.15.0 accelerate==1.14.0 bitsandbytes==0.50.0 peft==0.20.0 \
  sentencepiece==0.2.2 protobuf==7.35.1 tree-sitter==0.21.3 tree_sitter_languages==1.10.2 \
  flask==3.1.3 httpx==0.28.1 sentence-transformers==5.7.0 semgrep==1.79.0
"$ROOT/.venv/bin/python" -c "import torch,transformers,bitsandbytes;assert torch.cuda.is_available();print('.venv OK',transformers.__version__)"

# ---------- 5. веса ----------
say "мерж Гончей (прод v3final: hound-v3final-3b → Qwen-3B → hound-merged-v3)"
[ -d "$ROOT/data/models/hound-merged-v3" ] || HOUND_ADAPTER="$HOUND_ADAPTER" "$ROOT/.venv/bin/python" "$ROOT/tools/cascade/merge_hound.py"
say "HF-даунлоад Мистраль-24B-AWQ (~14ГБ; Codestral-классик УБРАН — v3 покрывает классику)"
"$ROOT/.venv/bin/python" - <<'PY'
from huggingface_hub import snapshot_download
for r in ["stelterlab/Mistral-Small-24B-Instruct-2501-AWQ"]:
    print(">> ", r, flush=True); snapshot_download(r, ignore_patterns=["*.pth","*.gguf","original/*"])
print(">> HF done", flush=True)
PY

# ---------- 6. подъём ----------
say "старт каскада"
chmod +x "$ROOT/tools/worker/start_all.sh"
setsid nohup bash "$ROOT/tools/worker/start_all.sh" >"$ROOT/logs/launcher.log" 2>&1 </dev/null &
echo ">>> provision завершён. Каскад поднимается в фоне (~2-3 мин). Логи: $ROOT/logs/"
echo ">>> Проверка: for p in 8902 8904 8910; do curl -sf 127.0.0.1:\$p/health && echo \" :\$p ok\"; done"
