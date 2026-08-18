# red-team.tech → GitHub Actions

AI-native AppSec-гейт в CI: скан изменённых файлов на каждый PR, SARIF в GitHub Security,
падение сборки на эксплуатируемой находке. Ловит prompt injection, утечки в embeddings,
RAG-poisoning, sandbox-escape + классику (SQLi, cmdi, IDOR, SSRF) — то, что SAST не видит.

## Установка

Скопируй `redteam.yml` в `.github/workflows/redteam.yml` своего репозитория. Всё — на PR
запускается скан. GPU не нужен: модели крутятся на red-team.tech.

## Что делает

1. `checkout` с полной историей (нужно для `--diff`).
2. Качает `rt-scan` (один stdlib-файл).
3. `rt-scan . --diff --sarif` → SARIF по изменённым файлам.
4. `upload-sarif` → находки на вкладке **Security** (с файлом и строкой).
5. `rt-scan . --diff --fail-on high` → **гейт**: PR падает на high-находке.

## Приватный / on-prem контур

Код не должен уходить на публичный `red-team.tech`? Задай в **Settings → Secrets**:
- `RT_API` — например `https://твой-хост/scans/file`
- `RT_KEY` — ключ доступа к твоему воркеру

и раскомментируй блок `env:` в шаге скана. Тогда код уходит только на твой воркер.

## Настройка порога

- `--fail-on high` (по умолчанию в гейте) — валит только на high.
- `--fail-on any` — валит на любой находке (строже).
- Убери шаг «Гейт», чтобы только репортить в Security без падения PR.
