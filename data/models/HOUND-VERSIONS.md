# Гончая — версионность адаптеров (surface-gate каскада)

Все адаптеры **на этом диске** (`data/models/`). База у всех — `Qwen/Qwen2.5-Coder-3B-Instruct`,
LoRA **r=16 / α=32**, PEFT 0.19.1. Пул для переобучения (`data/scraped`, 8.5G) хранится **только
здесь, без бэкапа** — осознанное решение (2026-07-28).

| версия | дир | дата | задача | покрытие | eval | git |
|---|---|---|---|---|---|---|
| v1 | `hound-v1-adapter/` | 2026-07-24 | бинарь vuln/safe (первый LoRA) | — | — | локально (не в git) |
| v2 | `hound-v2-adapter/` | 2026-07-24 | бинарь vuln/safe (продакшн-предок) | 15 классов (recall) | `eval-v2.json`: P0.59 / R0.61 / F1 0.60 | локально (не в git) |
| **surface** ⭐ | `hound-surface-adapter/` | 2026-07-25 | **surface multi-label** (рефрейм: 17 детекторов→классы; recall по поверхности, judgment отдан Стратегу) | **8/12** фармящихся классов | — | **в git (LFS)** — ПРОДАКШН |
| v3 (surface 12/12) | — | — | добить хвост a3/d5/d4/b8 | 12/12 (цель) | — | **НЕ обучена — ЗАМОРОЖЕНА** |

## Продакшн сейчас
`hound-surface-adapter` — единственная боевая Гончая (surface-рефрейм). v1/v2 — исторический
бинарь-lineage до рефрейма, держим на диске как артефакты, не версионируем в git.

## Как переобучить (v3 или пере-surface) — всё воспроизводимо
1. `PYTHONUTF8=1 py tools/training/build_surface_dataset_par.py` — surface-корпус из пула
   (параллельно, с фиксом 4000-окна детекции), ~8 мин локально → `data/training/surface_{train,val}.jsonl`.
2. `python tools/training/train_hound_surface.py` на GPU (bf16, 24GB+) → новый адаптер + `eval-surface.json`.
3. Сохранить как `hound-vN-adapter/`, дописать строку в эту таблицу.

Зависимости воспроизведения (все в git): `build_surface_dataset_par.py`, `train_hound_surface.py`,
`tools/analysis/coverage_scan.py` (17 surface-детекторов). Пул `data/scraped` — на диске.

## Заморозка v3 (2026-07-28)
Обучение v3 отложено: арендованный L4 `135.106.152.126` не держит >1 ssh-сессии (3 дня борьбы),
бокс выкинут. v3 обучим на A6000 тем же прогоном, что и Стратега. Продакшн держится на `surface`.


---
> ⚠️ УСТАРЕЛ (до 28.07). Авторитетная полная история → `docs/HOUND-VERSION-HISTORY.md`. ПРОД = v3.1.1.
