# Тест-план фич репозитория (чек-лист + результаты)

**Грязный тест-репо:** `github.com/mkhlsokolenko-ai/mira-vuln-lab` (private, 17 классов + секреты + ПДн + supply).
**Искусственные деньги:** 10024₽ на `mkhlsokolenko@gmail.com` (аддоны включены на repo 4/5).
**Прогон:** 14.08.2026, прод (app-tier 5.129.192.63 + GPU-бокс ssh6).

## Матрица фич

| # | Фича | Аддон | Как проверено | Статус |
|---|---|---|---|:---:|
| 1 | Полный скан (17 классов) | — | full-pipeline на mira → 18/18 confirmed, реальные цепочки | ✅ |
| 2 | Секрет-вахта | `secrets` | скан mira → 2 `secret_leak` (`.env`, НЕ датасеты) | ✅ |
| 3 | Карта ПДн 152-ФЗ | `pdn` | скан mira → 4 ПДн (`customers.csv`, замаскированы `[SNILS:*******4595]`) | ✅ |
| 4 | Регресс-сторож | `regress` | 3 прогона `regress.reconcile`: new → closed → **reintroduced** — дельты верны | ✅ |
| 5 | Отчёт под клиента (брендинг) | `brand` | `_report_html_print(client_logo=…)`: лого ТОЛЬКО в brand-версии (`clogo`), не в plain | ✅ |
| 6 | Переклассификация судьёй | — | детектор `a3_sqli` на `db.js` → судья развёл на `cmdi + ssrf` по data-flow | ✅ |
| 7 | Блокирующий гейт в PR | `gate` | код-путь webhook: `"gate" in addons` → blocking `check_run` | ⚠️ код ✅, нужен живой PR |
| 8 | Авто-PR с фиксом | `autopr` | код-путь webhook: `"autopr" in addons` → `post_pr_comment(findings)` | ⚠️ код ✅, нужен живой PR |
| 9 | Webhook (push/PR → скан) | — | installation-token (приват-репо) + реальный loc + гейтинг | ⚠️ код ✅, нужен живой PR |
| 10 | Гейтинг аддонов (биллинг) | — | все фичи за `RepoAddon.addon_id`; без аддона — не исполняется (#19) | ✅ |
| 11 | Оплата (Robokassa LIVE) | — | 1₽-тесты (с/без фискализации) + чек НПД пришёл | ✅ |
| 12 | Возвраты в админке | — | `Refund` + `balance_credit`/`money_out` + Robokassa RefundOperation | ✅ код |
| 13 | Async-очередь сканов | — | arq durable + scan-worker; переживает рестарт backend | ✅ |

## Детали прогонов (14.08)

**Регресс-сторож** (`regress.reconcile(db, user_id, repo_url, findings)`):
```
Прогон 1 (idor + cmdi):        new=2  reintroduced=0  unchanged=0  closed=18
Прогон 2 (idor остался,        new=1  reintroduced=0  unchanged=1  closed=1   ← cmdi→closed, +ssrf
          cmdi ушёл, +ssrf)
Прогон 3 (cmdi вернулся):      new=0  reintroduced=1  unchanged=1  closed=1   ← детект ВОЗВРАТА
```
Fingerprint-трекинг персистится, возврат ранее закрытой дыры ловится → ядро фичи работает.

**Брендинг:** `plain` отчёт — лого нет; `brand` отчёт (`client_logo=data:image/png…`) — лого в шапке (класс `clogo`).

## Осталось до 100% (нужен живой GitHub-PR — outward-facing, с санкции юзера)

Фичи 7–9 (gate/autopr/webhook) код-верифицированы, но полный E2E требует реального PR в mira-vuln-lab:
запушить ветку с уязвимостью → webhook → проверить (а) блокирующий check_run, (б) авто-комментарий в PR.
Это создаёт реальные check-run/комментарии на гите — делать по отдельной команде.

## Заметка

Тест регресса записал fingerprint-трекинг для mira (repo 5) — при следующем реальном скане mira дельты
будут считаться от этого состояния (mira — выделенный грязный репо, это ок).
