# Рунбук: GPU-бокс Red-Team (полный каскад)

Подъём полного каскада детекции на арендованном GPU-боксе (эталон — **A40 46ГБ**, драйвер CUDA ≥12.8).
Собран и выверен 13.08.2026 после падения qudata. Два пути: **provision.sh** (свежий бокс за ~15-20 мин)
и **Docker-образ** (мгновенный `docker run`).

## ⚡ Переезд ОДНОЙ КОМАНДОЙ (рекомендуется)

Бокс qudata эфемерный (падает с ошибкой → аренда нового). Скрипт делает весь переезд сам —
заливка кода+адаптера, provision, `.easm_secret`, **перецелка worker-tunnel** и smoke-тест:

```bash
./deploy/new-box.sh <ssh_host> <ssh_port>     # напр. ./deploy/new-box.sh ssh4.qudata.ai 17952
```
Секреты — в `deploy/.box-secrets` (не в git): `SERPER_KEY=…` (доркинг L2b), `HARVEST_SINK_SECRET=…`
(тот же, что в app-tier `.env`). Пути ключей/хоста переопределяются env (`BOX_KEY`/`APP_HOST`/`APP_KEY`).
Тоннель читает `BOX_SSH_HOST`/`BOX_SSH_PORT` из app-tier `.env` — **compose руками больше не правим**.

> **Durable-маховик:** confirmed-метки теперь льются в app-tier (postgres, `POST /internal/harvest-seed`,
> секрет-гейт), не только в файл на боксе → падёж бокса больше НЕ теряет накопленные метки.
> Мониторинг накопления: `GET /internal/harvest-seed/count` (с заголовком `X-Sink-Secret`).

Ниже — ручной путь (что скрипт делает по шагам) для отладки.

## Архитектура (что крутится)

| Порт | Сервис | Модель | venv | VRAM |
|------|--------|--------|------|------|
| 8902 | Гончая — ai-native **детектор** | Qwen2.5-Coder-3B + LoRA v312ds (merged) | vllm-env | ~7 ГБ |
| 8903 | Codestral — классик **детектор** | Codestral-22B-v0.1-AWQ | vllm-env | ~15 ГБ |
| 8904 | Экзекьютер — **Верификатор+судья** | Mistral-Small-24B-AWQ | vllm-env | ~19 ГБ |
| 8910 | **serve_scan** — оркестратор | — (Semgrep/CodeQL/supply/isolation/gitleaks → recall-гейт → Экзекьютер) | .venv | 0 |

Итого VRAM ~41/46 ГБ. Поток: `/scan` → `full_gate` (сканеры-фильтр + recall-гейт Гончая‖Codestral) → Экзекьютер (вердикт+PoC+fix).

> ⚠️ **VRAM ПЛОТНО (3 модели на 46ГБ).** Гончая util = **0.16** (`HOUND_UTIL`, было 0.18 — при рестарте
> не хватало ~0.12ГБ из-за фрагментации: остальные грузятся первыми и съедают чуть больше). При частичных
> рестартах возможна гонка за память → **чистый путь: погасить весь vLLM и `start_all.sh` с нуля** (Гончая
> стартует первой и берёт свою долю до остальных). `pkill -9 -f "serve_.*_vllm|VLLM::EngineCore"` → start_all.

> ⚠️ Слой **Контекста** (`tools/context/crossfile_context.py`) на входе Мистраля пока НЕ подключён (задача #7 / Контекст 2.0).

## Путь A — provision.sh (свежий бокс, ~15-20 мин, без отладки)

```bash
BOX="ssh -p <PORT> -i <key> root@<host>"           # напр. ssh6.qudata.ai:16398
# 1) залить код + адаптер Гончей (из корня репо локально):
tar czf - --exclude=__pycache__ --exclude='sandbox/gen' tools | $BOX 'mkdir -p /root/RedTeam && tar xzf - -C /root/RedTeam'
tar czf - data/models/hound-surface-adapter-v312ds       | $BOX 'tar xzf - -C /root/RedTeam'
# 2) запустить бутстрап:
$BOX 'bash /root/RedTeam/tools/worker/provision.sh'
# 3) проверка:
$BOX 'for p in 8902 8903 8904 8910; do curl -sf 127.0.0.1:$p/health && echo " :$p ok"; done'
```

## Путь B — Docker-образ (мгновенный подъём)

Собирать **на внешнем docker-хосте** (Vast-бокс сам внутри контейнера — DinD недоступен):
```bash
docker build -f tools/worker/Dockerfile -t <registry>/redteam-cascade:a40 .   # контекст = корень репо
docker push <registry>/redteam-cascade:a40
```
Запуск на арендованном A40 (в Vast указать этот образ, либо):
```bash
docker run --gpus all -p 8910:8910 <registry>/redteam-cascade:a40
```
Образ ~65 ГБ (веса запечены → instant). Лёгкая альтернатива: убрать `RUN snapshot_download` из Dockerfile
→ образ ~15 ГБ, веса тянутся на первом старте (+~8 мин).

## Критичные фиксы (почему именно так — НЕ откатывать)

1. **Python 3.12 через uv.** База Ubuntu 26.04 идёт с py3.14 — под неё нет колёс vLLM/torch. `uv python install 3.12`.
2. **vLLM = cu129-колесо.** Драйвер даёт CUDA 12.8; дефолтный PyPI-vLLM тянет torch **cu130** → `RuntimeError: driver too old`. Ставим `vllm-0.27.1+cu129` с GitHub-релиза + `--torch-backend=cu129` (cu129 = мажор 12 → работает на 12.8 через minor-compat). **cu130 (мажор 13) не заведётся.**
3. **flashinfer off.** vLLM-сэмплер JIT-компилит кернел → нужен `nvcc` (его нет). `VLLM_USE_FLASHINFER_SAMPLER=0` (детекторы greedy, нативный сэмплер). Зашито в `start_all.sh`.
4. **Два venv.** `/root/vllm-env` (vLLM: Гончая+Экзекьютер) и `/root/RedTeam/.venv` (transformers: Гемма+serve_scan). vllm-env дополнительно нужны `flask httpx`.

## Эксплуатация

- **Рестарт каскада:** `setsid nohup bash /root/RedTeam/tools/worker/start_all.sh >/root/RedTeam/logs/launcher.log 2>&1 </dev/null &` (лаунчер идемпотентен: убивает порты, ждёт /health). ВСЕГДА detached — обрыв ssh рвёт не-detached процесс.
- **Логи:** `/root/RedTeam/logs/{hound,gemma,executor,scan,launcher}.log`
- **Здоровье:** `for p in 8902 8903 8904 8910; do curl -sf 127.0.0.1:$p/health; done`
- **VRAM:** `nvidia-smi`. При OOM на пике — снизить `VLLM_GPU_UTIL` Экзекьютера (в start_all.sh, сейчас 0.42).

## Прод-связка (app-tier red-team.tech, Фаза 4)

На `5.129.192.63` в `backend/deploy/docker-compose.prod.yml` (сервис `worker-tunnel`) заменить хост/порт
`-p 25202 … root@ssh9.qudata.ai` → `-p <PORT> … root@<host>`, затем
`cd backend/deploy && docker compose -f docker-compose.prod.yml up -d worker-tunnel`.
Ключ бокса монтируется как `./qkey`.

## 👁 Аргус / EASM (14.08.2026) — обязательно после provision

provision.sh + Dockerfile уже ставят EASM-тулы: `/usr/local/bin/{nuclei,httpx,subfinder,amass}` + `nuclei -update-templates`. После подъёма **создать секрет доркинга** (L2b), иначе доркинг = no-op:
```bash
echo 'export SERPER_KEY=<ключ serper.dev>' > /root/RedTeam/.easm_secret   # или BRAVE_KEY / GOOGLE_CSE_KEY+GOOGLE_CSE_CX
chmod 600 /root/RedTeam/.easm_secret
```
`watchdog.sh` и `start_all.sh` сорсят `.easm_secret` → serve_scan и его respawn'ы watchdog'ом видят ключ.
**Проверка:** `curl -sf 127.0.0.1:8910/metrics | grep flywheel` (serve_scan) · `/easm` POST `{domain}` → находки. Экзекьютер `/classify` = L2c судья чувствительности.
**Тулы-версии** (провера): `nuclei -version` v3.3.7 · `httpx -version` v1.6.9 · `subfinder -version` v2.6.8 · `amass -version` v3.23.3.
**Урок:** env-переменные для serve_scan (SERPER_KEY, ключи) класть в **watchdog** (постоянный родитель serve_scan), не в разовый launch — иначе watchdog респавнит serve_scan без них.
