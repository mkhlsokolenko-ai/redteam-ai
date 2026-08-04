# Red Team AI — Docker Runbook (автоматическое разворачивание)

Операционный рунбук: развернуть весь каскад **одной командой** из Docker-образа, без ручной
возни с venv/портами/моделями. Полностью локально, без egress (кроме первой загрузки баз с HF).

---

## TL;DR

```bash
git clone <repo> RedTeam && cd RedTeam && git lfs pull
cd deploy && cp .env.example .env && ./deploy.sh
```

`deploy.sh` сам: проверит GPU-доступ Docker → подтянет LoRA-адаптеры → соберёт образ →
поднимет 3 стадии на общей GPU → дождётся health → прогонит smoke-тест. Идемпотентен.

---

## Что делает `deploy.sh` (6 фаз)

| Фаза | Действие | Падает если |
|---|---|---|
| 1 Preflight | `docker`, `docker compose`, `git`; **GPU виден Docker** (`--gpus all nvidia-smi`) | нет docker / GPU-toolkit |
| 2 Конфиг | создаёт `deploy/.env` из примера, если нет; читает переменные | — |
| 3 Адаптеры | `git lfs pull` для Гончей+Верификатора; проверяет, что `.safetensors` не указатели | адаптер = LFS-заглушка |
| 4 Build | `docker compose build` (torch+CUDA слой — долго только 1-й раз) | ошибка сборки |
| 5 Up+Health | `up -d`, поллит `/health` каждой стадии до ~20 мин (базы качаются) | стадия не поднялась → логи |
| 6 Smoke | реальный POST в Гончую и Экзекьютер | эндпоинт вернул ошибку |

---

## Топология образа

Один образ `redteam-ai:latest`, роль выбирается через `RT_ROLE` (в `entrypoint.sh`):

| Сервис | RT_ROLE | Порт (127.0.0.1) | Что поднимает |
|---|---|---|---|
| `hound` | hound | 8903 | `serve_hound.py` — Гончая-3B |
| `verifier` | verifier | 8900 | `serve_verifier.py` — Верификатор-8B |
| `executor` | executor | 8904 | `serve_executor.py` — Экзекьютер-24/36B |
| `orchestrator` | orchestrator | — | `run_cascade.py` (по требованию, `run --rm`) |
| `scan` | scan | — | произвольная команда (Semgrep Layer-0) |

Тома: `../data/models → /adapters` (адаптеры, ro) · `hf-cache` (базы HF, качаются 1 раз).
Все стадии делят одну GPU (`deploy.resources … devices: [gpu]`), суммарно ~27–33 ГБ (4-bit).

---

## Операции

```bash
# статус / здоровье
docker compose ps
for p in 8903 8900 8904; do curl -s localhost:$p/health; echo " :$p"; done

# логи стадии
docker compose logs -f executor

# прогон каскада по репо
docker compose run --rm orchestrator --repo owner/name --verifier-url http://verifier:8900

# Semgrep Layer-0 по каталогу кода
docker compose run --rm -v /path/to/code:/code scan \
  semgrep scan --config tools/semgrep-rules/ --json /code

# стоп / полный снос (тома с базами остаются)
docker compose down
docker compose down -v          # + удалить кэш баз
```

---

## Смена Экзекьютера (Mistral ↔ Seed ↔ другой dense-reasoner)

Правь `deploy/.env` и перезапускай только стадию executor:

```bash
# в .env:
#   EXECUTOR_MODEL=ByteDance-Seed/Seed-OSS-36B-Instruct
#   EXECUTOR_MAXNEW=512        # thinking-модель
docker compose up -d --force-recreate executor
docker compose logs -f executor        # дождись «Экзекьютер загружен»
```

Правило: судья должен быть **dense + декоррелир. от Qwen и Gemma** (Qwen/DeepSeek слепы к
a3/a5/b2; MoE исключены). Верификация precision — только на **реальных** репо, не synthetic.

---

## Обновление адаптера (после ночного ретрейна + eval-гейта)

Промоушен НОВОГО адаптера — только если прошёл eval-гейт на реальном held-out (см. FINETUNE.md).

```bash
git lfs pull                                        # новый data/models/<adapter>/
# в .env указать новый каталог, напр. HOUND_ADAPTER_DIR=hound-surface-adapter-v313
docker compose up -d --force-recreate hound
# ОТКАТ: вернуть прежний HOUND_ADAPTER_DIR + up -d --force-recreate hound
```

LoRA-своп дёшев (адаптер ~МБ, база не трогается) → откат мгновенный.

---

## Preflight-требования (если фаза 1 падает)

- Docker Engine: https://docs.docker.com/engine/install/
- NVIDIA Container Toolkit (GPU в контейнерах): https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html
- git-lfs: https://git-lfs.com
- Проверка GPU-доступа: `docker run --rm --gpus all nvidia/cuda:12.8.0-base-ubuntu22.04 nvidia-smi`

Полный контекст (пути B bare-metal, VRAM, fine-tune) — [DEPLOYMENT.md](./DEPLOYMENT.md).
