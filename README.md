# Red Team AI — автономный пентест vibe-coded приложений

Автономный ИИ Red Team-агент, тестирующий безопасность приложений, написанных через
vibe-coding (Cursor, Lovable, Bolt, Replit и др.). Ниша — AI-стек (Supabase/Firebase
RLS, утечки ключей на клиент, IDOR, prompt injection), который классические сканеры
не покрывают.

Полное описание продукта, архитектуры (SLM + LLM + LangGraph) и дорожной карты —
в [`docs/Red-Team-AI_PRD.md`](docs/Red-Team-AI_PRD.md).

## Структура репозитория

```
docs/                              # PRD, стратегии, обзор скиллов, манифест разработки
  Manifest.md                      # правила разработки (Product-Min v2, атомарный PDCA)
  Red-Team-AI_PRD.md               # product requirements
  Red-Team-AI_Skills-Overview.md   # карта методологических скиллов
  Red-Team-AI_Data-Sourcing-Strategy.md   # стратегия сбора датасета
tools/
  sourcing/source_candidates.py    # сорсинг кандидатов через GitHub Search API
  scraping/scrape_repos.py         # скрапинг репо (shallow clone + отбор + редакция)
data/
  candidates/candidates-scored.csv # результат сорсинга (скоринг репо-кандидатов)
  scraped/                         # (gitignored) файлы репо для датасета
Skiils red team/                   # методологические скиллы (zip-пакеты)
```

## Сорсинг кандидатов

Инструмент [`tools/sourcing/source_candidates.py`](tools/sourcing/source_candidates.py)
реализует воронку из
[Data-Sourcing-Strategy](docs/Red-Team-AI_Data-Sourcing-Strategy.md):

> Discover (repo search + code-fingerprint) → Filter (метаданные + denylist)
> → Score (fit_score /12) → CSV.

Запуск (нужен авторизованный `gh` CLI):

```bash
py tools/sourcing/source_candidates.py
```

Соблюдает rate limits GitHub (repo search 30/min, code search 10/min). Ось даты
`created:>2024-01-01` — первичный фильтр «эпоха кодинг-агентов».

Отчёт по последнему прогону: [`data/candidates/README.md`](data/candidates/README.md).

## Скрапинг репозиториев

[`tools/scraping/scrape_repos.py`](tools/scraping/scrape_repos.py) — этап Scrape +
Normalize: `git clone --depth 1 --filter=blob:none` → отбор релевантных файлов
(`.ts/.tsx/.js/.py/.sql`, конфиги, миграции; игнор `node_modules/.next/dist`) →
дедуп по content-hash → JSONL.

```bash
py tools/scraping/scrape_repos.py --limit 40                # TARGET+MARGINAL
py tools/scraping/scrape_repos.py --verdicts TARGET --limit 10
```

> 🔒 **Редакция секретов (Data-Sourcing-Strategy §7).** Найденные значения ключей —
> боевые утечки. Скрапер НЕ сохраняет их в сыром виде: значение заменяется на
> `[REDACTED:<type>:<sha8>]`, но факт утечки фиксируется (`secrets_found`: тип+строка
> +хеш) — это и есть сигнал уязвимости. Вывод (`data/scraped/`) в git не попадает.

## Разработка

Проект ведётся по манифесту [`docs/Manifest.md`](docs/Manifest.md) — режим
Product-Min v2: атомарный PDCA, одна доработка = одна реализация, подтверждение
перед изменением core-логики.

> ⚠️ Файл `Skiils red team/prompt-injection-test.zip` (без `(1)`) — вредоносный
> payload (см. Skills-Overview §Уборка), исключён из git через `.gitignore`.
