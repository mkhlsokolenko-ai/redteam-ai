# Гончая — ПОЛНАЯ история версий (авторитетная)

> Все адаптеры — `data/models/`. База: `Qwen/Qwen2.5-Coder-3B-Instruct`, LoRA **r=16/α=32**, тренинг на
> peft 0.19.1 (сервинг 0.20.0 — совместимо). eval = held-out 226 (exact / macro-F1). Восстановлено
> 2026-08-06 из DEVLOG + eval-jsonов + инвентаря бокса перед гашением arianne.
> **`data/models/HOUND-VERSIONS.md` УСТАРЕЛ** (до 28.07) — этот файл заменяет.

## ⭐ ПРОД = v3.1.1 (`hound-surface-adapter-v311`) — macro-F1 **0.557**

Всё после v3.1.1 (дистилляция v3.1.2/v3.1.3, 7B, PATH-3-тренинг) **регрессировало** → прод не тронут.

## Полная линейка

| Версия | Директория | Дата | Задача | eval (exact / macro) | Судьба |
|---|---|---|---|---|---|
| v1 | `hound-v1-adapter` | 07-24 | бинарь vuln/safe (первый LoRA) | — | историч. |
| v2 | `hound-v2-adapter` | 07-24 | бинарь vuln/safe (предок) | `eval-v2` P0.59/R0.61/**F1 0.60** | историч. |
| **surface** | `hound-surface-adapter` | 07-25 | surface multi-label рефрейм (17 детекторов→классы), 8/12 | — | ex-прод (git LFS) |
| soup | `hound-surface-adapter-soup` | 08-03 | model-soup (усреднение весов) | — | эксперимент |
| v3 | `hound-surface-adapter-v3` | 07-31 | surface 12/12 (добить a3/d5/d4/b8) | — | эксперимент |
| v3.1 | *(v31.json)* | 07-29 | baseline surface-scrap | exact 0.637 / **macro 0.534** (ai 0.56/cl 0.382) | superseded |
| **v3.1.1 ⭐** | `hound-surface-adapter-v311` | 07-30 | **таргет-скрап c3/b8/d4** (macro +0.100, c3 0→0.40) | exact 0.599 / **macro 0.557** (ai 0.574/cl 0.497) | **ПРОД** |
| v3.1.2 | *(v312.json)* | 07-31 | дистилляция | macro 0.532 | регресс |
| v3.1.2-p1 | `-v312p1` | 07-31 | дистилл фаза-1 | — | регресс |
| v3.1.2-p2 | `-v312p2` | 07-31 | дистилл фаза-2 | macro 0.508 (cl 0.408) | регресс |
| v3.1.2-ds | `-v312ds` | 07-31 | deepseek-дистилл (декорр. учитель) | macro **0.501** | регресс |
| v3.1.2-ds-sonnet(+r1/r2) | `-v312ds-sonnet*` | 07-31 | sonnet-арбитр консенсус | — | регресс |
| v3.1.3 | `-v313` | 08-02 | дистилл union-метка | exact 0.579 | регресс (macro) |
| v3.1.3-2ep | `-v313-2ep` | 08-02 | валид epoch-матч к v3.1.1=2ep (epoch-конфаунд §8) | exact 0.538 | регресс |
| v3.1.3-clean | `-v313-clean` | 08-03 | чищенный дистилл | exact 0.536 | регресс |
| v3.1.3-div | `-v313div` | 08-03 | diversity-only cap-300 (точный матч v3.1.1) | exact 0.532 | регресс |
| **v3.1.3-clean-mistral** | `-v313clean-mistral` | 08-03 | **PATH-3: тренинг адаптера на Mistral-базе** | exact 0.355 (a3/a5/b2 зрение УБИТО) | 💀 PATH-3 dead |
| **v3.1.3-clean-gemma** | `-v313clean-gemma` | 08-03 | **PATH-3: тренинг на Gemma-12B-базе** | exact 0.402 (a3/a5/b2 R→0.00) | 💀 PATH-3 dead (4-е подтв.) |
| 7B-ablation | `hound-surface-adapter-7b` | 07-31 | Qwen2.5-Coder-**7B** (тест ёмкости) | macro 0.503 (ai 0.475) | регресс vs 3B |

## Strateg (flywheel-судья, Qwen3-32B)
| Версия | Дир | Задача | Судьба |
|---|---|---|---|
| baseline | `strateg-32b-adapter` | Qwen-учитель, 1163/201 нег42% | git LFS |
| v2gpt | `strateg-32b-adapter-v2gpt` | GPT-декоррелир. (871/143) — E2E-декорр +0.006 маргинально | box→комп |

## Verifier (flywheel/Мутант co-gate, Qwen3-8B)
| Версия | Дир | Покрытие | Судьба |
|---|---|---|---|
| base | `verifier-8b-adapter` | val 0.923; held-out 0.745→0.897 | git LFS |
| 17cls | `verifier-8b-adapter-17cls` | 16/17 классов (закрыл a5/b3/c3/b5/b8); дыра b1=0 примеров | локаль диск |

## Durable-уроки из линейки
1. **v3.1.1 = потолок (0.557).** Дистилляция в 3B-Гончую регрессирует (precision-коллапс — 3B без ёмкости под reasoning, переугадывает). Скрап (v3.1.1) — единственное, что подняло recall.
2. **PATH-3 (подтверждён 4×):** тренинг декоррелир. модели (Mistral/Gemma) на surface-корпусе **УБИВАЕТ zero-shot ризонинг-зрение** (a3/a5/b2 → 0). Декоррелир. модели — ТОЛЬКО zero-shot.
3. **Узкое место = recall ВОРОТ, не судья.** Каскад ≤ гейт → рычаг = гейт (CodeQL/Semgrep/whitney), не дообучение Гончей.
4. Учитель декоррелировать (deepseek/GPT vs Qwen), но E2E-выигрыш маргинален; абс. декоррелятор = Экзекьютер-Mistral zero-shot.

## Воспроизводимость
Тренер: `tools/training/train_hound_surface.py` (параметризован --epochs/--lora-r/--lora-alpha после
epoch-конфаунда). Корпус: `build_surface_dataset_par.py` из `data/scraped` (7Г, на компе). Детекторы:
`tools/analysis/coverage_scan.py` (17 surface-детекторов). Всё в git; пул на диске.
