# UI Kit — red-team.tech app

Интерактивный прототип публичной воронки (спека `uploads/Red-Team-AI_Product-Design.md`, MVP-скоуп):

S1 Landing (валидация URL, живой счётчик) → S2 Scan progress (стадии Гончая/Стратег, симуляция) → S3 Results (сводка, фильтры, confidence, Grade) → S4 Finding detail (пейвол: blur + 🔒, первый фикс бесплатный) → S5 Auth (GitHub + magic-link) → S8 Billing (депозит; оплата разблокирует фиксы) → S9 Enterprise CTA.

- `index.html` — точка входа (React + Babel CDN)
- `ui.jsx` — косметические копии примитивов из `components/`
- `Landing.jsx`, `ScanProgress.jsx`, `Results.jsx`, `FindingDetail.jsx`, `AuthBilling.jsx`, `App.jsx`

S6/S7 (кабинет, мониторинг) — вне MVP, не реализованы (в проде — waitlist-заглушка).
