# RedTeam — ПОЛНЫЙ МАНИФЕСТ ПАЙПА (для реконструкции)

> **Назначение:** авторитетная, полная спецификация production-пайпа — все компоненты, модели,
> адаптеры, сканеры, библиотеки с ТОЧНЫМИ версиями, порты, env, где что хранится. Снято с бокса
> arianne перед гашением (2026-08-06). По этому доку пайп восстанавливается на новом L40 с нуля.

---

## 0. ПРОД-ВЕРСИЯ Гончей (разрешено по фактам 2026-08-06)

**ПРОД = Гончая v3.1.1** = `data/models/hound-surface-adapter-v311/`.
- eval: macro-F1 **0.557** (ai-native 0.574 / classic 0.497 / exact 0.599) — ЛУЧШИЙ из адаптеров.
- Подтверждено DEVLOG: «v3.1.1 = прод; не промоутить регресс»; v313-дистилляция регрессировала (−0.109 mF1).
- ⚠️ `data/models/HOUND-VERSIONS.md` УСТАРЕЛ (писан до 28.07, говорит «surface») — исправлен.

---

## 1. Production inference-каскад (v-next, 2 тира)

```
репозиторий (LOC)
  → RECALL-ГЕЙТ (union):
      • Semgrep 1.172.0 + tools/semgrep-rules/ (ainative_moat, d5, d4b8c5, b5b, vendor/whitney)   [CPU]
      • CodeQL 2.26.2 + tools/codeql/codeql_gate.py (python/js-security-extended, taint source→sink) [CPU]
      • Гончая-3B (surface multi-label)                                                              [GPU]
  → КОНТЕКСТ: tree-sitter enclosing-функция + CodeQL taint-путь (cross-file)
  → 🎯 ЭКЗЕКЬЮТЕР (Mistral-24B, exploit-construction «построй атаку»)                                [GPU]
      · FAST-тир:     EXECUTOR_MODE=fewshot                     (1 gen, ~4с/вердикт)
      · THOROUGH-тир: EXECUTOR_MODE=fewshot + EXECUTOR_SELFCONS=3 (3 sample-голоса)
  → CO-GATE (thorough, декоррелир.): Gemma-12B zero-shot, EXECUTOR_MODE=refute                       [GPU]
  → CONFIRMED / EXPLOITABLE + attack-chain + taint-путь
```

**Декорреляция судей:** Гончая=Qwen · Экзекьютер=Mistral (⊥Qwen/Gemma) · co-gate=Gemma · мутатор=deepseek.

---

## 2. Модели и адаптеры (полная таблица)

| Компонент | Базовая модель (HF) | Адаптер | VRAM 4bit | Где хранится |
|---|---|---|---|---|
| **Гончая-3B** (recall-gate) | `Qwen/Qwen2.5-Coder-3B-Instruct` | `hound-surface-adapter-v311` (LoRA **r16/α32**) | ~2 ГБ | **git LFS** (адаптер) + HF (база) |
| **Экзекьютер** (moat) | `unsloth/Mistral-Small-24B-Instruct-2501` | — (zero-shot) | ~15 ГБ | HF (re-download) |
| **Co-gate** (thorough) | `yuxinlu1/gemma-4-12B-coder-fable5-composer2.5-v1` | — (zero-shot refute) | ~9 ГБ | HF (re-download) |
| Verifier (flywheel/Мутант) | `Qwen/Qwen3-8B` | `verifier-8b-adapter-17cls` (95М) | ~5 ГБ | **локальный диск** (не git) + `verifier-8b-adapter` в git |
| Strateg (flywheel-судья) | `Qwen/Qwen3-32B` | `strateg-32b-adapter` / `-v2gpt` | ~18 ГБ | **git LFS** |
| Мутатор (flywheel) | deepseek (декоррелятор) | — | — | API/локально |

**Полный resident-каскад (thorough):** Гончая + Mistral + Gemma-co-gate = **~26-32 ГБ** (4bit + KV) → **L40 48 ГБ**.
CodeQL/Semgrep — CPU (0 VRAM), нужно **8-16 CPU-ядер** под сборку CodeQL-БД.

---

## 3. Символьные сканеры (CPU-гейт)

| Сканер | Версия | Где | Правила/конфиг |
|---|---|---|---|
| **CodeQL** | 2.26.2 | `/opt/codeql` (re-download: github/codeql-action/releases → codeql-bundle-linux64) | python/js-security-extended.qls |
| **Semgrep** | 1.172.0 | venv (`pip install semgrep`) | `tools/semgrep-rules/` (свои: ainative_moat/d5/d4b8c5/**b5b**) + `vendor/whitney/` (b5/d4) + `SEMGREP_EXTRA_CONFIG=p/ai-best-practices` (registry) |

---

## 4. Serving-код + порты + ENV

| Сервис | Файл | Порт | ENV |
|---|---|---|---|
| Экзекьютер | `tools/executor/serve_executor.py` | **8904** | `EXECUTOR_MODEL` (deff Mistral) · `EXECUTOR_MODE` (fewshot/reasoning/refute/balanced/strict/discovery) · `EXECUTOR_BITS` (4) · `EXECUTOR_MAXNEW` (512) · `EXECUTOR_SELFCONS` (N) · `EXECUTOR_SELFCRIT` (0/1). Эндпоинты: `/executor`, `/generate` (M8 payload-gen), `/health` |
| Co-gate Gemma | тот же `serve_executor.py` | **8905** | `EXECUTOR_MODEL=yuxinlu1/gemma-4-12B-coder-fable5-composer2.5-v1 EXECUTOR_MODE=refute` |
| Гончая | `tools/cascade/serve_hound.py` | — | `HOUND_ADAPTER` (deff v311) |
| Verifier | `tools/executor/serve_verifier.py` | 8900 | `VERIFIER_BASE=Qwen/Qwen3-8B` · `VERIFIER_ADAPTER` |
| Гейт (harvest) | `tools/argus/argus_harvest.py` | — | `SEMGREP_BIN` · `CODEQL_BIN` · `SEMGREP_EXTRA_CONFIG`. Флаги `--codeql --lang`, `--context`, `--crossfile` |
| CodeQL-гейт | `tools/codeql/codeql_gate.py` | — | `CODEQL_BIN=/opt/codeql/codeql` |

---

## 5. Библиотеки — ТОЧНЫЕ версии (venv arianne, Python **3.10.12**)

```
torch==2.11.0+cu128        transformers==5.14.1     peft==0.20.0        bitsandbytes==0.50.0
accelerate==1.14.0         tokenizers==0.22.2       safetensors==0.8.0  sentencepiece (см. freeze)
Flask==3.1.3               requests==2.34.2         numpy==2.2.6
semgrep==1.172.0           tree-sitter==0.21.3      (vLLM — доставить в прод под батчинг)
```
⚠️ Гончая ТРЕНИРОВАНА на **peft 0.19.1** (HOUND-VERSIONS), сервинг-venv = 0.20.0 — LoRA-адаптеры
совместимы. tree-sitter 0.21.3 (для enclosing; есть tree_sitter_languages).

---

## 6. Flywheel (Мутант + Аргус) — не resident, периодический

- **Аргус** `tools/argus/argus_harvest.py` — живые репо → Semgrep∪CodeQL-гейт → Экзекьютер → confirmed-сиды.
- **Мутант** `tools/mutant/mutant_exec.py` — real-сиды → deepseek within-class мутация → Экзекьютер-гейт + Qwen-8B co-гейт → lineage-gold.
- **Аргус-цикл** `tools/argus/argus_cycle.py` — недельный eval-гейт → промоут адаптера Гончей ТОЛЬКО если ≥ текущего.

## 7. M8 black-box модуль

`tools/m8/`: `blackbox_prober.py` (recon+content-analysis+crawl+AI-native+adaptive+judge), `port_scan.py`
(socket+banner), `payloads/vectorscan_*.json` (корпус). Использует Экзекьютер `/generate` (payload-gen)
+ `/executor` (эхо-judge).

---

## 8. Карта хранения (что где — SPOF-контроль)

| Артефакт | Статус | Действие при гашении arianne |
|---|---|---|
| **Весь код** (tools/, docs/, lab/) | ✅ git | безопасно |
| **Гончая v3.1.1 + strateg + verifier-8b** адаптеры | ✅ **git LFS (локально на компе)** | безопасно |
| verifier-8b-adapter-17cls (95М) | ✅ локальный диск (не git) | безопасно (на компе) |
| Корпуса data/{training 656М, distill 1.4Г, scraped 7Г} | ✅ локальный диск (training в git) | безопасно (на компе) |
| Базовые модели (Mistral/Gemma/Qwen) | HF-кэш | **re-download** на новом боксе (~40 ГБ) |
| CodeQL 2.26.2 | /opt/codeql | **re-download** (github/codeql-action) |
| venv + semgrep | .venv-train | **пересоздать** по §5 версиям |
| Экспериментальные адаптеры (v312*/v313*/gemma-trained) | только бокс, ДЕДЫ | **не нужны** (регресс/PATH-3-dead) — НЕ качать |

**Вывод: ничего критичного НЕ на компе — всё продовое в git/локальном диске. arianne можно гасить.**

---

## 9. Реконструкция на новом L40 (шаги)

```bash
# 1. код
git clone <repo> && cd RedTeam && git lfs pull        # адаптеры v311/strateg/verifier

# 2. venv (Python 3.10, версии §5)
python3.10 -m venv .venv && . .venv/bin/activate
pip install torch==2.11.0 transformers==5.14.1 peft==0.20.0 bitsandbytes==0.50.0 \
            accelerate flask requests tree-sitter==0.21.3 semgrep==1.172.0 vllm

# 3. базовые модели (HF)
huggingface-cli download Qwen/Qwen2.5-Coder-3B-Instruct
huggingface-cli download unsloth/Mistral-Small-24B-Instruct-2501
huggingface-cli download yuxinlu1/gemma-4-12B-coder-fable5-composer2.5-v1

# 4. CodeQL
curl -sL https://github.com/github/codeql-action/releases/latest/download/codeql-bundle-linux64.tar.gz \
  | tar -xz -C /opt

# 5. поднять сервисы (см. §4): Экзекьютер :8904, Gemma co-gate :8905
# прод: заменить single-thread Flask на vLLM (--max-num-seqs) — ×5-8 throughput
```

**Готово.** Пайп воспроизводим с нуля; веса — не SPOF; данные — на компе.
