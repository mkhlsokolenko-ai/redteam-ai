# Red Team AI — Production Deployment Guide

Пошаговое руководство: развернуть **production-ready каскад** локальных моделей для поиска
AI-native + reasoning-уязвимостей. Полностью **on-prem, без egress** — код не покидает периметр.

Два пути:
- **[A] Docker (рекомендуется)** — одна команда, из образа. См. также [RUNBOOK.md](./RUNBOOK.md).
- **[B] Bare-metal** — venv + сервисы вручную (для отладки/кастомизации).

---

## 0. Архитектура каскада (что разворачиваем)

```
код-кандидат
   │
   ▼  🐕 Гончая-3B (surface-гейт, Qwen2.5-Coder-3B + LoRA)     :8903  /surface
   │      recall-поверхность: какие классы уязвимости ЕСТЬ (не факт что эксплуатируемы)
   ▼  🔭 Контекст (K1 окружение + K2 поток данных)             — статика, CPU
   ▼  ⚔️ Верификатор-8B (Qwen3-8B + QLoRA, confirm/refute)      :8900  /verify
   ▼  🎯 Экзекьютер (dense-24/36B, exploit-construction)        :8904  /executor
          «ПОСТРОЙ атаку» — финальный precision-гейт (0.59→0.81 vs binary-судья)
   ▼
отчёт: CONFIRMED / EXPLOITABLE + attack-chain
```

Опционально спереди — **Layer-0**: кастомные Semgrep-правила (`tools/semgrep-rules/*.yaml`) дают
дешёвые кандидаты для greenfield AI-native классов (RAG/vector/embedding/sysprompt), которых нет
у стокового SAST.

Стратег-32B (старая стадия-судья) **выведен** — его роль закрыли Верификатор + Экзекьютер.

### VRAM (одна карта)

| Стадия | Модель | Квант | VRAM |
|---|---|---:|---:|
| 🐕 Гончая | Qwen2.5-Coder-3B + LoRA | bf16 | ~6 ГБ |
| ⚔️ Верификатор | Qwen3-8B + QLoRA | nf4 4-bit | ~7 ГБ |
| 🎯 Экзекьютер | Mistral-Small-24B (или Seed-OSS-36B) | nf4 4-bit | ~14–20 ГБ |
| **Итого** | | | **~27–33 ГБ** → одна 32–48 ГБ карта (A6000 / L40S / RTX 6000 / RTX PRO 6000) |

Экзекьютер в bf16 (без кванта) — прибавь ~+34 ГБ (нужна 80–96 ГБ карта).

---

## 1. Требования

- **GPU** NVIDIA, ≥32 ГБ VRAM (для 4-bit Экзекьютера), драйвер + CUDA 12.x.
- **Docker** ≥ 24 + [nvidia-container-toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html) (путь A).
- Или **Python 3.10+** + venv (путь B).
- **[git-lfs](https://git-lfs.com)** — тянет LoRA-адаптеры (`data/models/**/*.safetensors`).
- Диск: ~30 ГБ под образ + базы моделей (кэшируются в томе).
- Egress к [huggingface.co](https://huggingface.co) — **только на первую загрузку баз**; далее работает офлайн.

---

## 2. Путь A — Docker (рекомендуется)

```bash
git clone <repo> RedTeam && cd RedTeam
git lfs install && git lfs pull          # LoRA-адаптеры
cd deploy
cp .env.example .env                     # проверь EXECUTOR_MODEL (см. §5)
./deploy.sh                              # preflight → build → up → health → smoke-test
```

`deploy.sh` идемпотентен и делает всё сам: проверяет GPU-доступ Docker, тянет адаптеры,
собирает образ, поднимает 3 стадии (общая GPU), ждёт `/health`, гоняет smoke-тест.
Полное описание — [RUNBOOK.md](./RUNBOOK.md).

Прогон каскада по репозиторию:
```bash
docker compose run --rm orchestrator --repo owner/name --verifier-url http://verifier:8900
```

Остановить: `docker compose down` · логи: `docker compose logs -f executor`.

---

## 3. Путь B — Bare-metal

```bash
# venv + torch под свою CUDA (см. https://pytorch.org)
python3 -m venv ~/rt && ~/rt/bin/pip install -U pip wheel
~/rt/bin/pip install torch --index-url https://download.pytorch.org/whl/cu128
~/rt/bin/pip install -r requirements.txt
git lfs pull                              # адаптеры

# пути адаптеров (или через env HOUND_ADAPTER / VERIFIER_ADAPTER)
ln -s "$PWD/data/models/hound-surface-adapter-v312ds" /root/hound-surface-adapter
ln -s "$PWD/data/models/verifier-8b-adapter"          /root/verifier-8b-adapter

# три стадии (каждая держит модель тёплой; bind 127.0.0.1)
~/rt/bin/python tools/cascade/serve_hound.py     --port 8903 &
~/rt/bin/python tools/executor/serve_verifier.py --port 8900 &
EXECUTOR_MODEL=unsloth/Mistral-Small-24B-Instruct-2501 EXECUTOR_BITS=4 \
  ~/rt/bin/python tools/executor/serve_executor.py --port 8904 &

# прогон каскада
~/rt/bin/python tools/cascade/run_cascade.py --repo owner/name --verifier-url http://127.0.0.1:8900
```

---

## 4. Модели и адаптеры

| Стадия | База (HF) | Адаптер (в репо, LFS) |
|---|---|---|
| Гончая | [Qwen/Qwen2.5-Coder-3B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-3B-Instruct) | `data/models/hound-surface-adapter-v312ds/` |
| Верификатор | [Qwen/Qwen3-8B](https://huggingface.co/Qwen/Qwen3-8B) | `data/models/verifier-8b-adapter/` |
| Экзекьютер | [unsloth/Mistral-Small-24B-Instruct-2501](https://huggingface.co/unsloth/Mistral-Small-24B-Instruct-2501) *(или* [ByteDance-Seed/Seed-OSS-36B-Instruct](https://huggingface.co/ByteDance-Seed/Seed-OSS-36B-Instruct)*)* | zero-shot, без адаптера |

Базы качаются в том `hf-cache` при первом старте. Адаптеры — из `data/models/` (**обязателен
`git lfs pull`**, иначе `.safetensors` = указатели-заглушки).

---

## 5. Конфигурация (`deploy/.env`)

| Переменная | Назначение | Дефолт |
|---|---|---|
| `EXECUTOR_MODEL` | модель Экзекьютера (dense-reasoner, декоррелир. от Qwen+Gemma) | `unsloth/Mistral-Small-24B-Instruct-2501` |
| `EXECUTOR_BITS` | квант Экзекьютера: `4`(nf4) / `8` / `16`(bf16) | `4` |
| `EXECUTOR_MAXNEW` | токен-бюджет вердикта (thinking-модели типа Seed: `512+`) | `512` |
| `HOUND_ADAPTER_DIR` / `VERIFIER_ADAPTER_DIR` | каталоги адаптеров в `data/models/` | v312ds / verifier-8b-adapter |
| `ROUTERAI_API_KEY` | **пусто = no-egress**; заполнить только для облачного судьи в `run_cascade` | пусто |

**Выбор Экзекьютера** (бенч этой сессии, exploit-construction на живых prod-репо):
- **Mistral-Small-24B** — проверен, сфокусирован (на prod дал точечные попадания в реально
  опасную агентную подсистему, не флудит), dense, декоррелир. от Qwen+Gemma. **Дефолт.**
- **Seed-OSS-36B** — dense, ByteDance (макс-декорреляция), Apache-2.0, 512K контекст,
  сильнее по reasoning-бенчам; thinking-модель (нужен `EXECUTOR_MAXNEW=512+`). Альтернатива.
- **НЕ брать:** Qwen-30B/DeepSeek (слепы к a3/a5/b2 по происхождению), любые MoE.

---

## 6. Запуск скана

**По одному репозиторию (каскад целиком):**
```bash
docker compose run --rm orchestrator --repo owner/name --verifier-url http://verifier:8900
# → data/cascade/<repo>_findings.json  (CONFIRMED / UNCERTAIN / REFUTED)
```

**Layer-0 (Semgrep-кандидаты, greenfield AI-native):**
```bash
docker compose run --rm scan \
  semgrep scan --config tools/semgrep-rules/ --json /path/to/code > candidates.json
```

---

## 7. Fine-tuning и маховик

- Дообучение адаптеров (Гончая surface / Верификатор QLoRA), формат корпуса, eval-гейт:
  **см. [FINETUNE.md](./FINETUNE.md)**.
- **Flywheel** (самоусиление на РЕАЛЬНЫХ данных):
  1. **👁 Аргус / harvest** (`tools/argus/argus_harvest.py`) непрерывно гоняет поток реальных
     репо через Semgrep Layer-0 → развёрнутый Экзекьютер (`/executor`) → собирает
     **confirmed real-seeds** с lineage (широта классов для Мутанта).
  2. **🧬 Мутант** (`tools/mutant/mutant_exec.py`) мутирует сиды within-class (deepseek,
     декоррелир.), **анти-дрейф гейт = локальный Экзекьютер** → lineage-мечёный gold.
  3. **👁 Аргус / cycle** (`tools/argus/argus_cycle.py`) — **ЕЖЕНЕДЕЛЬНЫЙ** оркестратор
     (harvest копит непрерывно, ретрейн — раз в неделю: дневной срез тонкий, за неделю
     накапливается конкретный батч → выхлоп выше; порог `--min-new` пропускает тощую неделю):
     собрать (Аргус-сиды + Мутант-gold) → влить в корпус (дедуп + анти-утечка val) → ретрейн →
  4. **EVAL-ГЕЙТ на РЕАЛЬНОМ held-out**: промоушен адаптера ТОЛЬКО если `macro_F1 ≥` текущего,
     иначе откат (прод не тронут). LoRA-своп дёшев → откат мгновенный.
  - Правило (durable): **никогда не выкатывать адаптер без eval-гейта на реальных** — синтетик
    завышает; гейт ловил регрессию мутант-ретрейна (0.733 < 0.752 был бы отклонён).
  - Запуск цикла: `py tools/argus/argus_cycle.py --heldout <real> --prod-adapter <dir> [--promote]`
    (без `--promote` — dry-run гейта). Ставить в cron **раз в неделю** (harvest — демоном 24/7).

---

## 8. Проверка (smoke-test)

```bash
curl -s localhost:8903/health && curl -s localhost:8900/health && curl -s localhost:8904/health
# каждый → ok

curl -s -X POST localhost:8904/executor -H 'Content-Type: application/json' -d '{
  "class":"b8_sandbox_escape",
  "code":"registerTool(\"bash\", ({command}) => spawn(command))  // command из чата пользователя"
}'
# → {"exploitable": true, "verdict": "EXPLOITABLE", "chain": "..."}
```

---

## 9. Troubleshooting

| Симптом | Причина / фикс |
|---|---|
| `adapter_model.safetensors` ~130 байт | LFS-указатель не раскрыт → `git lfs pull` |
| Экзекьютер health не поднимается 10+ мин | первая загрузка базы (24–36B) долгая; смотри `docker compose logs executor` |
| `docker не видит GPU` | поставь [nvidia-container-toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html), перезапусти docker |
| Экзекьютер всё метит `not exploitable` | thinking-модель + малый `EXECUTOR_MAXNEW` → подними до 512+ |
| OOM на одной карте | `EXECUTOR_BITS=4`; для bf16 нужна 80–96 ГБ карта |
| gated-база (401 на HF) | задай `HF_TOKEN` в `.env`, либо возьми ungated-зеркало (unsloth) |

---

Технический разбор архитектуры и метрик — [DEVLOG.md](./DEVLOG.md) и
[publications/habr-draft.md](./publications/habr-draft.md).

---

## B2C SaaS Production (текущий, обновлено 2026-08-11)

Два сервера: **app-tier** (Timeweb 5.129.192.63) + **GPU-бокс** (SSH-туннель). Каскад = 2 модели ~26ГБ (Гемма убрана) → бюджетная **32ГБ карта достаточна** (целевая tier-1 RTX 5090 32ГБ; было A40/RTX 6000 48ГБ). Миграция живого бокса — отдельным шагом, см. RUNBOOK.

### App-tier — `backend/deploy/docker-compose.prod.yml` (проект `redteam`)
Сервисы: **postgres:16**, **redis**, **backend** (FastAPI), **caddy** (авто-TLS + раздаёт `frontend/dist` + прокси API + `bot.html` AI-краулерам по UA), **worker-tunnel** (SSH `-L 8910:127.0.0.1:8910 -D 1080` до qudata). Запуск: `cd backend/deploy && docker compose -f docker-compose.prod.yml up -d --build`.

**Backend-зависимости** (`backend/requirements.txt` + `Dockerfile`): fastapi/uvicorn(**2 воркера**)/sqlalchemy/psycopg/pydantic, httpx[socks], itsdangerous, dnspython, redis, arq, **fpdf2** + **weasyprint** (нативные: `libcairo2 libpango-1.0-0 libpangocairo-1.0-0 libgdk-pixbuf-2.0-0 libffi-dev shared-mime-info` + fonts-dejavu-core), **PyJWT[crypto]** (GitHub App), **natasha** (ПДн ML, модели пред-кэшатся в образ).

**Env (`backend/deploy/.env`, секреты НЕ в git):** `POSTGRES_PASSWORD`, `DATABASE_URL`, `SECRET_KEY`, `BASE_URL`, `SUPPORT_EMAIL=support@red-team.tech`, `UNIONE_API_KEY/URL/PROXY` (SOCKS через qudata), `ROBOKASSA_MERCHANT_LOGIN/PASSWORD1/PASSWORD2`, `GITHUB_CLIENT_ID/SECRET`, `YANDEX_CLIENT_ID/SECRET`, `GPU_CHAT_URL=http://worker-tunnel:8910` (бот-Мистраль; развязан с `GPU_WORKER_URL`=сканы), `GITHUB_APP_ID/WEBHOOK_SECRET/PRIVATE_KEY`(base64 PEM). `GPU_WORKER_URL` пусто = сканы mock; выставить =http://worker-tunnel:8910 → реальные сканы (лучше ПОСЛЕ arq-очереди).

### GPU-бокс — серв-стек (обновлено 2026-08-13, бокс A40 `ssh6.qudata.ai:16398`)

> **Полный подъём с нуля + все фиксы: `docs/RUNBOOK-GPU-BOX.md`** (provision.sh / Dockerfile / критичные фиксы cu129·flashinfer·py3.12·eager).

**MAX-ПРОВЕРЕННАЯ СВЯЗКА ПАЙПЛАЙНА** (обновлено 13.08, реальные /scan):
`репо → [Гончая-3B (ai-native + классик в одном) ‖ Semgrep-Layer0 ‖ CodeQL(thorough) ‖ supply/isolation/gitleaks] → union(+кап,сканеры-приоритет) → КОНТЕКСТ 2.0 (cross-file data-flow) → 2-СТАДИЙНЫЙ судья Мистраль-24B (triage binary+confidence → rich на прошедших порог, exploit-framing)`.
- **Контекст 2.0** (`build_crossfile_context`, ~1.8с): реальные cross-file цепочки + рабочие фиксы. Precision↑.
- **2-стадийный судья**: SLA 226с→152с; confidence_score в находках. `TRIAGE_THRESHOLD` (0.2), `TRIAGE_MAXNEW` (96).
- **Анти-шум**: gitleaks скипает датасеты (*.jsonl/data/bench), CodeQL — relpath без tmp-течи, кап class×file≤3.
- Валидация: mira-vuln-lab (private, 17 классов) → 14/14 confirmed, фиксы=рабочий код.
- Layer-0 Semgrep: сниппет-бенч macro-F1 0.35→0.434 (`bench_pipeline_full.py --layer0`).

Каскад-процессы (два venv: `/root/vllm-env` = vLLM cu129, `/root/RedTeam/.venv` = transformers; лаунчер `tools/worker/start_all.sh`, detached):
- **serve_hound_vllm.py :8902** — Гончая-3B, **ai-native + классик-детектор в одном** (merged LoRA v3, vLLM bf16, `VLLM_USE_FLASHINFER_SAMPLER=0`). Отдельного классик-сервиса (Gemma/Codestral :8903) больше нет — свёрнут сюда.
- **serve_executor_vllm.py :8904** — Мистраль-Small-24B-AWQ (vLLM, **enforce_eager=True** — AWQ marlin+cudagraph крашит на cu129), эндпоинты `/executor` (Верификатор-вердикт + PoC), `/chat`, `/generate`.
- **serve_scan.py :8910** — прод-сканер: `/scan` (полный `full_gate`: Semgrep+CodeQL+supply+isolation → Экзекьютер + gitleaks; **CodeQL только tier=thorough**), `/chat` passthrough, `/embed` (MiniLM CPU).

**⚠️ ПРОД-SLA (жёстко):** весь пайп ≤**150-200с**. Замер thorough (git-mcp 20k LOC, 13.08): **clone 1.4с + gates 121.7с + judge 34.8с + secrets 2.4с = 160с** (в бюджете). **Главный узел = gates 121с** (CodeQL ~35с/язык + recall-LLM hound по чанкам, `RECALL_MAX_CHUNKS`). Рычаги: чанк-кап (сделан 500→300), 2-стадийный судья (binary→rich, в план), async-thorough-тир (в план). **CodeQL-фикс (13.08):** сканеры не режутся капом `MAX_PER_REPO` (иначе hound вытеснял CodeQL-taint); нужен `CODEQL_BIN=/opt/codeql/codeql` в env serve_scan. Замер end-to-end — с сайта→инстанс после прод-туннеля.

**Требования на GPU-боксе:** semgrep (в venv), **CodeQL** `/opt/codeql/codeql` (2.26+), **Node.js 20** `/usr/local/bin/node` (обязателен для CodeQL TS/JS-extraction!), **gitleaks 8.18.4** `/usr/local/bin/gitleaks` (секрет-вахта), **`tree-sitter==0.21.3` + `tree_sitter_languages==1.10.2`** (Контекст 2.0 импортит `get_parser` из `tree_sitter_languages` — 0.26 несовместим!), sentence-transformers, `tools/semgrep-rules/*.yaml`. Правила гейтов: `tools/{codeql,supply,audit}/`.

**Финальный Docker-образ (14.08, #11):** `tools/worker/Dockerfile` + хелпер `tools/worker/build_image.sh` (build+push, гейт на LFS-материализацию адаптера) выровнены под ЖИВЫЕ пины бокса (сверка `importlib.metadata`); модели в образе = **Mistral-24B-AWQ + Qwen-3B** (классик свёрнут в Гончую-3B, отдельного Codestral/Gemma нет), `torch==2.11.0` (.venv), tree-sitter-пара как выше. Образ ~30ГБ. **Найден+пофикшен баг:** образ пинился `tree-sitter==0.26.0` без `tree_sitter_languages` → Контекст 2.0 молча отвалился бы. **Сборка — только на внешнем docker-хосте** (~70ГБ диска): `REGISTRY=ghcr.io/USER TAG=a40 bash tools/worker/build_image.sh` → Vast «Docker image» = `$REGISTRY/redteam-cascade:a40`, run `--gpus all -p 8910:8910`. На самом Vast-боксе не собрать (внутри контейнера, DinD нет) → проверенный фолбэк `provision.sh` (~15-20мин, им поднят живой бокс).

**Ops:** ssh флейки → команды через `docker exec -i redteam-worker-tunnel-1 ssh -i /tmp/k -p25202 root@ssh9.qudata.ai bash -s` (heredoc, не вложенные кавычки); serve-рестарт `setsid PATH=/usr/local/bin:$PATH .venv/bin/python -u tools/worker/serve_scan.py`.

**Масштаб (TODO):** Экзекьютер serial (transformers) → **vLLM** (10-30x); сканы синхронны → **arq-очередь**; app-tier RAM делится с twenty CRM → свой бокс.

### 👁 Аргус / EASM — клиентский скан внешней поверхности (14.08, MVP L1)

**Флоу:** BlackBox-экран (domain → verify DNS-TXT/file → RoE consent → `Domain.authorized`) → кнопка «Запустить Аргус»/«Глубокий» → `POST /domains/{id}/blackbox` (гейт на authorized) → arq `run_blackbox_task` → `domains._run_blackbox_job` → `gpu_client.run_easm` → worker-tunnel:8910 **`serve_scan /easm`** → `easm_scan.scan_domain` → находки в `blackbox_scans`/`blackbox_findings` → `GET /domains/{id}/blackbox` (поллинг фронта).

**Движок (на GPU-боксе, MIT/Apache-2):** `subfinder`→`httpx`→`nuclei` (tags exposure/misconfig/exposed-panel) + **редакция** `[REDACTED:secret:sha8]`; `deep=true` → **Amass** (ASN/netblock/активка). Бинари: `/usr/local/bin/{subfinder,httpx,nuclei,amass}` (ставятся provision.sh + Dockerfile + `nuclei -update-templates`).
- Проверено E2E на red-team.tech: 2 хоста, 7 находок (SSH SHA-1 HMAC, missing security headers, weak CSP — все low, критичных экспозиций нет).
- **Слои (roadmap):** L1 (готов) = классический активный EASM (commodity). L2 (moat) = AI-native: share/noindex-аудит + судья-классификатор LLM08 + доркинг. L3 = паттерны в C5-детектор Гончей. См. `docs/Red-Team-AI_Argus-EASM-Concept.md` + DEVLOG #25.
- **Enterprise:** вынести Аргус в отдельный контур (не на air-gapped-ядре) — суверенность.
- **Прайс (предложен):** первый срез бесплатно · разовый 490₽/домен · подписка Базовый L1 1490 / AI-native L2 3900 / Глубокий +2000 ₽/мес/домен (per-domain аддон, recurring-charger).

### 👁 Аргус/EASM L2 + инфра (14.08.2026)

**EASM-тулы на GPU-боксе** (`/usr/local/bin`, ставит provision.sh+Dockerfile): `nuclei` v3.3.7, `httpx` v1.6.9, `subfinder` v2.6.8, `amass` v3.23.3 + `nuclei -update-templates`.
**Секрет доркинга (L2b):** `/root/RedTeam/.easm_secret` (НЕ в git, chmod 600):
```
export SERPER_KEY=<serper.dev ключ>       # либо BRAVE_KEY, либо GOOGLE_CSE_KEY + GOOGLE_CSE_CX
```
`watchdog.sh` и `start_all.sh` сорсят его → serve_scan (и его респавны watchdog'ом) видят ключ. **Урок:** env для serve_scan класть в watchdog (постоянный родитель), не в разовый launch.
**Экзекьютер `/classify`** (L2c): судья классифицирует чувствительность публичного контента (moat). serve_scan `/easm` (L1+L2a+L2b) + `/metrics` (GPU+flywheel).

**Мониторинг (app-tier compose):** `prometheus` + `grafana` + `node-exporter`. backend `/metrics` (внутр., не через Caddy). Grafana под `/grafana` (Caddy, CSP снят), пароль `GRAFANA_ADMIN_PASSWORD` в `.env`. prometheus.yml скрейпит backend:8080 + node-exporter:9100 + worker-tunnel:8910 (GPU).

**Env app-tier (`.env`) — добавлено:** `GRAFANA_ADMIN_PASSWORD`. Домены-аддоны (`DomainAddon`) и blackbox-таблицы создаются `init_db` (create_all) при старте backend.

**Быстрый подъём инстанса с нуля:** `bash tools/worker/provision.sh` (все тулы+веса+сервисы, ~15-20мин) → создать `/root/RedTeam/.easm_secret` с ключом → готово. App-tier: `docker compose -f backend/deploy/docker-compose.prod.yml up -d --build` (всё, вкл. prometheus/grafana). См. `docs/RUNBOOK-GPU-BOX.md`.
