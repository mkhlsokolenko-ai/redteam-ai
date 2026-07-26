# Red Team AI — установка

## Требования
- Python 3.10+, Git, Git LFS (для весов адаптеров), Docker (для execution-verify песочницы).
- GPU-сервер (обучение/инференс): RTX 4090 48GB / A100 или аналог. CPU-машина для оркестрации/фарма.
- `gh` CLI (авторизованный) — доступ к GitHub API (дерево репо, файлы, приватный .env с ключами).

## Локальная машина (оркестрация, фарм датасета)
```bash
git clone https://github.com/mkhlsokolenko-ai/redteam-ai.git
cd redteam-ai
git lfs install && git lfs pull        # веса адаптеров (data/models/*-adapter)
py -m pip install requests             # оркестрация лёгкая; тяжёлое — на сервере
gh auth login                          # нужен для K1/K2 (дерево репо) и ключей
```

Ключ LLM (Стратег/верификатор-teacher) берётся из приватного репо (env-only, НЕ в git):
```bash
export ROUTERAI_API_KEY="$(gh api repos/<owner>/<privcfg>/contents/.env --jq '.content' \
  | base64 -d | grep -iE '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r\"')"
```

## GPU-сервер (обучение + инференс верификатора)
```bash
apt-get install -y python3.10-venv python3.10-dev build-essential   # Debian/Ubuntu
python3 -m venv ~/rt
~/rt/bin/pip install -U pip wheel
~/rt/bin/pip install torch --index-url https://download.pytorch.org/whl/cu130
~/rt/bin/pip install transformers peft trl bitsandbytes datasets accelerate flask
```

## Поднять верификатор как сервис (на сервере)
```bash
# на сервере (foreground, держать в фон-задаче):
cd ~ && ~/rt/bin/python serve_verifier.py --port 8900     # bind 127.0.0.1, GPU ~6.6GB (4bit)
# убить старый: pkill -f '[s]erve_verifier'   (bracket-трюк, иначе self-kill)
```
```bash
# с локальной машины — SSH-туннель (верификатор наружу не торчит):
ssh -N -L 8900:127.0.0.1:8900 root@<SERVER>
curl -s http://127.0.0.1:8900/health   # -> ok
```

## Боевой прогон каскада по репо (read-only статика, легально)
```bash
py tools/cascade/run_cascade.py --repo owner/name --verifier-url http://127.0.0.1:8900
# без --verifier-url стадия-4 использует базовую модель через RouterAI
```

Дообучение — см. [FINETUNE.md](FINETUNE.md).
