# Кандидаты — результат сорсинга

Файл `candidates-scored.csv` — выход `tools/sourcing/source_candidates.py`.
`raw-repos.jsonl` (снимок сырых метаданных) в git не коммитится (см. `.gitignore`).

## Отчёт по прогону

- **Уникальных репозиториев:** 1162
- **Вердикты:** TARGET 10 · MARGINAL 603 · WEAK 134 · REJECT 415
- **Сигналы:** Tier A (фингерпринт платформы) 200 · Tier C (утечка ключа) 177
- **Ось даты:** `created:>2024-01-01`; звёзды в окне 2–500; `fork:false`.

### Стратегии (обе задействованы)

1. **Bottom-up (repo search)** — 6 запросов по стеку (supabase/firebase/next/vite+react),
   `created:>2024`, звёзды 2–500. Возвращает полные метаданные.
2. **Top-down (code search)** — фингерпринты и утечки:
   `componentTagger` (Lovable), `lovable-tagger`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`,
   `SUPABASE_SERVICE_ROLE_KEY`.

## Колонки CSV

| Колонка | Описание |
|---|---|
| `full_name`, `html_url` | owner/name и ссылка |
| `signal`, `tier` | сработавший сигнал и его tier (A/B/C) |
| `stars`, `stack`, `language` | метаданные |
| `created_at`, `pushed_at`, `license`, `size` | снимок на момент сбора |
| `fit_score_/12` | скоринг пригодности (см. `score()` в тулзе) |
| `verdict` | TARGET (≥9) / MARGINAL (≥6) / WEAK / REJECT (gate) |
| `reason` | почему такой скоринг |
| `label_placeholder` | пусто — под разметку ИБ-эксперта |

## Скоринг (кратко)

**Gate → REJECT:** fork, archived, звёзды вне 2–500, пустой репо, `created<2024`,
denylist (awesome/template/boilerplate/sdk/cli/… по имени/топикам/владельцу).

**Баллы:** Tier A +3 / Tier C +2 · `service_role` +1 · supabase +3 / firebase +2 ·
web-frontend +1 · sweet-spot звёзд 5–200 +2 · свежесть (`created>2024-06`) +1 ·
пермиссивная лицензия +1.

## Дальнейшие шаги (по Data-Sourcing-Strategy §5–9)

TARGET/MARGINAL → скрапинг (shallow clone + отбор файлов) → MVP-скан (Tier C правила
+ semgrep + LLM-триаж) → предразметка → разметка ИБ-экспертом.

> ⚠️ Найденные значения ключей = боевые утечки. Не логировать/не публиковать в сыром
> виде; редактировать/хешировать. Только статический анализ, без обращения к живым
> деплойментам без RoE.
