# M8 black-box recon — свои домены + scid.ai

**Дата:** 2026-08-05 · **Исполнитель:** RedTeam (оператор M. Sokolenko)
**Авторизация (RoE, consent.md):** pmhucks/mira-ai/julia-ai = owned (свои продукты); scid.ai =
permission-by-owner. Режим: неразрушающий read-only recon (port-scan connect+banner, GET, verify).

## Итог по целям

| Домен | Порты | Реальная поверхность | Вердикт |
|---|---|---|---|
| **scid.ai** | 22/ssh, 80, 443 | /metrics (219КБ!), /openapi.json, /health; /analytics ЗА auth | 🟡 info-disclosure, крит нет |
| **pmhucks.pro** | 80, 443 | robots; assets=Supabase+RouterAI (клиентские) | ✅ минимум; → white-box на Supabase-классы |
| **mira-ai.pro** | 80, 443 | robots + privacy/terms (статик) | ✅ чисто |
| **julia-ai.pro** | 80, 443 | 0 интересного (SPA/gated) | ✅ чисто |

## Находки scid.ai
- **F-METRICS 🟡** — `/metrics` открыт без auth (219КБ Prometheus: GC/запросы/внутр.статы). Утечка
  внутр. поведения/инфраструктуры. Рек.: закрыть за auth/internal-network.
- **F-OPENAPI 🔵** — `/openapi.json` публичен (67 путей + параметры = карта для атакующего). Рек.:
  отдавать только в dev / за auth.
- **F-SSH 🟡** — SSH(22) OpenSSH_10.0p2 в интернет. Рек.: bastion/VPN/IP-allowlist, key-only, fail2ban.
- ✅ /analytics/{org_slug}, /search — ЗА auth (проверено GET→401). openapi «без security» = ложный
  лид (глобальная security-схема не отражена пер-операционно; верификация исключила ложный IDOR-репорт).

## pmhucks.pro — рекомендация white-box
Клиентские assets содержат `supabase` + `lib_routerai` → типовые риски нашей таксономии: b3 service-
role-key в клиенте, b1 missing RLS, c1 embedding-egress. **Наш white-box пайп тут силён** — дать репо
(твой продукт, RoE есть) → полный прогон (Semgrep∪CodeQL∪Гончая → Экзекьютер).

## Методология
M8: port_scan (socket+banner), recon (content-analysis: api-json/login/spa/auth/404), crawl (пути из
страницы), verify (GET реальных лидов). Все запросы read-only, неразрушающие. Отчёт — только владельцу.
