# Red Team AI — установка и развёртывание

> **⚡ Production-разворачивание (рекомендуется):** одна команда из Docker-образа —
> см. **[DEPLOYMENT.md](DEPLOYMENT.md)** (пошагово, со ссылками) и **[RUNBOOK.md](RUNBOOK.md)**
> (автоматический рунбук). Текущая боевая топология: **Гончая → Контекст → Верификатор →
> 🎯 Экзекьютер** (exploit-construction). Стратег-32B **выведен** — его роль закрыли
> Верификатор + Экзекьютер.
>
> Документ ниже описывает **исторический ферма/трейн-стенд** (две линии суда, clare, сбор
> датасета). Он валиден для дообучения/фарма, но для *развёртывания продукта* используй
> DEPLOYMENT.md/RUNBOOK.md.

Полный гайд: от нуля до работающей боевой цепочки (Гончая → Стратег → Верификатор) и фарма
датасета в две линии суда. Дообучение адаптеров — см. [FINETUNE.md](FINETUNE.md).

---

## 0. Топология

```
 ЛОКАЛЬНАЯ машина (оркестрация, фарм)          GPU-сервер clare (инференс+обучение)
 ┌───────────────────────────────┐            ┌──────────────────────────────────┐
 │ recall_pool.py (Линия A)  ─────┼─ SSH ─────►│ :8901  Стратег Qwen3-32B-FP8 (vLLM)│
 │ farm_forever.sh                │  туннель   │ :8900  Верификатор-8B (serve+LoRA) │
 │ farm_deepseek.sh (Линия B)     │            │ :8903  Гончая-3B (serve+LoRA)      │
 │   └► serve_strateg_deepseek    │            │ (обучение QLoRA — ~/rt venv)       │
 │      :8902  DeepSeek-шим        │            └──────────────────────────────────┘
 │ source_candidates.py / scrape  │
 └───────────────────────────────┘
```
Верификатор/Стратег/Гончая наружу НЕ торчат — только через SSH-туннель на localhost.
Одна тяжёлая SSH-сессия за раз (урок L4): форварды мультиплексируются на ОДНОМ соединении.

---

## 1. Требования

- **Локально:** Python 3.10+, Git, `gh` CLI (авторизованный — нужен и для K1/K2-дерева репо, и
  для ключей из приватного .env), Docker (для execution-verify песочницы Слоя 1).
- **Сервер:** GPU. Для боевой цепочки в одну трубу — **80GB** (A100-80G / H100), см. §6 VRAM.
  Инференс-only без обучения влезает и в ~49GB. Обучение Верификатора-8B — от 23GB (L4-класс).
- Git LFS — если тянуть веса адаптеров (`data/models/*-adapter`) из репо.

---

## 2. Локальная машина (оркестрация + фарм)

```bash
git clone https://github.com/mkhlsokolenko-ai/redteam-ai.git
cd redteam-ai
git lfs install && git lfs pull        # веса адаптеров, если нужны локально
py -m pip install requests flask       # оркестрация лёгкая; тяжёлое (torch/peft) — на сервере
gh auth login                          # K1/K2 (дерево репо) + ключи из приватного .env
```

Ключ RouterAI (нужен ТОЛЬКО Линии B — DeepSeek-судья; боевой Линии A не нужен) берётся из
приватного репо, env-only, НЕ в git:
```bash
export ROUTERAI_API_KEY="$(gh api repos/mkhlsokolenko-ai/pmhucks/contents/.env --jq '.content' \
  | base64 -d | grep '^VITE_ROUTER_AI_KEY=' | cut -d= -f2- | tr -d '\r')"
```
`farm_deepseek.sh` подтягивает его этим же паттерном автоматически, если переменная пуста.

---

## 3. GPU-сервер — окружение

```bash
apt-get install -y python3.10-venv python3.10-dev build-essential   # Debian/Ubuntu
python3 -m venv ~/rt && ~/rt/bin/pip install -U pip wheel
~/rt/bin/pip install torch --index-url https://download.pytorch.org/whl/cu130
~/rt/bin/pip install transformers peft trl bitsandbytes datasets accelerate flask
~/rt/bin/pip install vllm            # для serve 32B-FP8 (Стратег-судья :8901)
```

---

## 4. Поднять боевую цепочку (на сервере)

Три эндпоинта, каждый bind на `127.0.0.1`, держать в фон-задачах. Убивать bracket-трюком
(`pkill -f '[s]erve_verifier'`, иначе self-kill паттерна).

**Стратег-32B-FP8 (судья :8901) — через vLLM (OpenAI-совместимо):**
```bash
~/rt/bin/python -m vllm.entrypoints.openai.api_server \
  --model Qwen/Qwen3-32B-FP8 --quantization fp8 \
  --port 8901 --host 127.0.0.1 --max-model-len 8192 --gpu-memory-utilization 0.55
# recall_pool.py шлёт POST /judge {"class","bundle"} -> {"vuln","severity","reason","attack_chain"}
# (адаптер обёртки /judge поверх vLLM — либо шим, либо прямой chat/completions с нашим system).
```

**Верификатор-8B (гейт :8900) — грузит LoRA-адаптер на старте:**
```bash
cd ~ && ~/rt/bin/python serve_verifier.py --port 8900   # 4bit, GPU ~6.6GB; адаптер = LIVE_ADAPTER
# POST /verify {"class","bundle"} -> {"verdict":"CONFIRMED|REFUTED", "reason":...}
```

**Гончая-3B (surface-recall :8903) — опционально, если гоним не regex-гейт:**
```bash
cd ~ && ~/rt/bin/python serve_hound.py --port 8903      # Qwen2.5-Coder-3B + hound-surface-adapter
# POST /surface {"code":...} -> {"classes":[...]}; пусто = не пропускать к Стратегу
```

**Туннель с локальной машины (самолечащийся) — форварды на одном SSH:**
```bash
ssh -N -L 8900:127.0.0.1:8900 -L 8901:127.0.0.1:8901 -L 8903:127.0.0.1:8903 root@<CLARE>
curl -s http://127.0.0.1:8900/health && curl -s http://127.0.0.1:8901/health   # -> ok/ok
```
Автоперезапуск туннеля при обрыве — обёртка-кипер (snapshot.sh/фон-задача восстанавливает форвард).

---

## 5. Запустить фарм в ДВЕ линии (локально)

Обе линии судят по сырому пулу и пишут CONFIRMED только через независимый Верификатор-8B (:8900).

```bash
# Линия A (боевая): судья = локальный 32B :8901 -> гейт 8B :8900. 11 классов.
bash tools/cascade/farm_forever.sh        # нонстоп, рестарт каждые 15с

# Линия B (ускоритель): судья = DeepSeek-шим :8902 -> тот же гейт 8B :8900. Только d5/d4/b8.
ROUTERAI_API_KEY=... py tools/executor/serve_strateg_deepseek.py --port 8902 &   # шим
bash tools/cascade/farm_deepseek.sh       # нонстоп, рестарт каждые 30с (троттлинг платного API)
```
Раздельные файлы меток/трейсов (`*_deepseek.jsonl`, тег `judge=deepseek`) + `--extra-done` Линии A =
линии не дерутся за файл и не пере-судят одно и то же. Дедуп по `(repo,file,class)` — на сборке корпуса.

**Мониторинг наполнения:** `PYTHONUTF8=1 py tools/cascade/farm_stats.py` — дедуп-CONFIRMED/класс,
до floor40, размер пула, число кандидатов.

**Свежий скрап дефицитных классов (отдельный rate-bucket от фарма — не конкурируют):**
```bash
py tools/sourcing/source_candidates.py --track b8   # -> data/candidates/candidates-b8-scored.csv
py tools/scraping/scrape_repos.py --candidates data/candidates/candidates-b8-scored.csv --label b8fresh
# затем recall_pool сам подхватит новые files-*.jsonl из пула
```

---

## 6. VRAM-раскладка (почему 80GB для полного пайпа)

| Компонент | VRAM (4-bit/FP8) | Режим |
|---|---:|---|
| Стратег-32B-FP8 (инференс) | ~40 GB | судья :8901 |
| Верификатор-8B (4-bit инференс) | ~7 GB | гейт :8900 |
| Гончая-3B (bf16 инференс) | ~6 GB | :8903 |
| **инференс-цепочка итого** | **~53 GB** | влезает в 80G с запасом |
| + одновременный QLoRA-ретрейн 32B | +35–40 GB | **требует 80GB** |

На текущих 49GB инференс 32B+8B (45.8) уже почти заполняет карту → дообучение Стратега идёт
БАТЧ-ночью (инференс-цепочку останавливаем на окно ретрейна). **80GB = полный ко-резидентный пайп
в одну трубу**: вся цепочка инференса + QLoRA-ретрейн Стратега одновременно, без остановки фарма.

---

## 7. Боевой прогон каскада по репо (read-only статика, легально)

```bash
py tools/cascade/run_cascade.py --repo owner/name --verifier-url http://127.0.0.1:8900
# без --verifier-url стадия-4 использует базовую модель через RouterAI
```
Живой PoC (E5) — ТОЛЬКО на sandbox-копиях своих/авторизованных репо (правовая граница).

Дообучение адаптеров, eval-гейт, маховик — [FINETUNE.md](FINETUNE.md).
