# RedTeam — Бэклог (отложенные расширения)

> Не требуют тренинга/дорогого бокса срочно. Делаем как расширения по мере готовности.

## M8 black-box — расширения (по мотивам HF agent-intrusion 2026-07)

### CVE-enrichment (recon → fingerprint → known-exploit) 🔜
Из инцидента: агент делал **self-referential search** (версия/tech → известный эксплойт).
- После `recon`/`port_scan` (fingerprint: Grafana 13.0.1, ArgoCD 3.4.5, OpenSSH X …) → **автоматический CVE-lookup**
  (offline CVE-БД / NVD-снапшот; для air-gap — вендорить) → пометить достижимые CVE.
- Экзекьютер: «версия X + CVE-Y → есть ли PoC-путь снаружи?» → targeted-probe.
- Реализация: `tools/m8/cve_lookup.py` (fingerprint→CVE), встроить в `blackbox_prober --recon`.

### Adaptive-on-failure (циклить техники) 🔜
Из инцидента: канал заблокирован → циклит DNS-rewrite/hosts/relay.
- Сейчас `/generate` адаптивен, но при WAF/rate-limit/блоке — скармливать **факт блока** → генерить
  ДРУГУЮ технику/кодировку (url-encode, double-encode, case-swap, chunking), не повтор.
- Breadth + LLM-filter: «успешный путь спрятан в тысячах провалов» → гнать много проб, judge отсеивает.

### Payload-корпус ✅ (сделано 2026-08-06)
`tools/m8/payloads/agent_intrusion.json` — Jinja2 object-graph SSTI, path-metachar `;…;#`,
cloud-metadata SSRF (AWS/GCP/Azure 169.254.169.254), env-read, sandbox-escape. Грузится `load_extra_payloads()`.

### Прочее M8
- Измерить **реальный компьют/black-box-проверку** (число gen+judge-вызовов) → точная BB-маржа/тариф (3₽/эндпоинт).
- VectorScan **ProtScan** (протокол-сканеры FTP/SSH/SMB/…) — глубже port_scan.
- gen↔probe интерливинг глубже (управлять генерацией по judge-результату).

## Новая ветка детекции: cloud-native / agent-infra 🔜
Инцидент подсказывает рынок за пределами 17 классов (все на K8s+агентах):
- **encoded-exfil** (gzip+XOR/base64 в HTTP-теле/заголовках/DNS) — паттерн из C2 агента.
- **SSRF→metadata-creds** (169.254.169.254 → облачные креды) — расширить d2.
- **K8s-token-theft / TokenRequest-abuse**, **forged-JWT** (EdDSA-key-theft из секретов).
- **SSTI-object-graph** (Jinja `{{...__globals__...exec}}`), **template/HDF5-file-read** (config→disclosure без RCE).
- Детекторы: semgrep-правила + CodeQL-queries; сначала на реальных K8s/agent-репо замерить покрытие.

## MOAT-нарратив (из инцидента — записать в маркетинг)
> Форензики HF расшифровывали payload'ы через **GLM-5.2 (open-weights)** — **Claude ОТКАЗАЛСЯ**
> (cyber-guardrails), open-модель дала **~4×**. → **Для offensive/red-team фронтир отказывает, локальные
> open-модели (наш Экзекьютер/deepseek) — нет.** Аргумент для black-box-SKU + no-egress.

## Ранее отложенное (из сессии 2026-08-05)
- **TaintP2X (Pysa)** — глубже d4-taint (whitney уже вендорен как Semgrep-эквивалент).
- **p/ai-best-practices taint-mode** — нужен Semgrep PRO (на CE не идёт; CodeQL покрывает taint).
- **CodeQL: custom source-модели** под индирекцию (промах cmdi на lambda/dict в полигоне).
- **Маховик Мутант+Аргус end-to-end** на union-гейте (Semgrep∪CodeQL∪whitney).
- **verifier b1_missing_rls = 0 примеров** — дособрать при следующем тренинге.

## Требует бокс/тренинг (НЕ сейчас — юзер не хочет дорогой бокс)
- Precision real-repo 0.52→0.6+ (доп. few-shot exemplars + thorough-дефолт).
- Любое переобучение Гончей/verifier/strateg.
