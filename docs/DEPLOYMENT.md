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
