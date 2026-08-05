# Карта действий — engagement `opencode.prometey-lab.tech`

**Дата:** 2026-08-05 · **Оператор:** RedTeam (Claude) под управлением M. Sokolenko
**Цель:** `https://opencode.prometey-lab.tech/` · **Тип:** black-box (только домен, исходников нет)
**Авторизация:** владелец **Anton Bushmelev**, письменное добро (Telegram-скрин 2026-08-05: на
прямой запрос дал домен, «за него больше всего переживаю»). Запись в реестре RoE
`docs/engagements/consent.md`. Режим: non-destructive-first, «делай грубо» (юзер), без брутфорса/DoS.

> **Полная прозрачность:** ниже — КАЖДОЕ действие, команда, результат и обоснование. А также то,
> что было СОЗНАТЕЛЬНО НЕ сделано, и почему.

---

## Хронология (что делал)

### Шаг 0 — авторизация и рамки (перед любым касанием хоста)
- Прочитал реестр RoE, уточнил у юзера: доступ к коду / рамки согласия / владелец.
- Установил: цель — кастомный вайбкод Антона (не сток opencode), у нас только домен → **black-box**.
- Зафиксировал цель в `consent.md` (approved, non-destructive-first). **Хост не трогал до этого.**

### Шаг 1 — базовый отпечаток (read-only GET)
```
curl -s -D - -o /dev/null https://opencode.prometey-lab.tech/
```
**Результат:** `HTTP/1.1 401 Unauthorized` · `Www-Authenticate: Basic realm="Secure Area"` ·
`Vary: Origin` · нет `Server`-заголовка. → **весь сайт за HTTP Basic Auth.**

### Шаг 2 — TLS-сертификат и конфиг
```
openssl s_client -connect opencode.prometey-lab.tech:443 -servername ... | openssl x509 -noout ...
```
**Результат:** Let's Encrypt (CN=YR2), CN совпадает, валиден 2026-07-21 … 2026-10-19, SAN только домен.
TLS-версии: `tls1`/`tls1_1` — **нет**; `tls1_2`/`tls1_3` — **да**. → современный TLS, без legacy.

### Шаг 3 — обход Basic Auth по частым путям (GET, 12 путей)
```
for p in "" robots.txt health api api/health metrics .well-known/security.txt favicon.ico \
         .git/config login status version; do curl -o/dev/null -w "%{http_code}" .../$p; done
```
**Результат:** ВСЕ 12 → `401`. Обхода аутентификации не найдено, `/.git/config` тоже закрыт.

### Шаг 4 — CORS (OPTIONS preflight с чужим Origin)
```
curl -X OPTIONS -H "Origin: https://evil.example" -H "Access-Control-Request-Method: DELETE" -D - ...
```
**Результат:** `204 No Content` (preflight отвечается ДО auth) · `Access-Control-Allow-Methods:
GET, HEAD, PUT, PATCH, POST, DELETE` · `Max-Age: 86400` · **`Access-Control-Allow-Origin` НЕ
рефлексируется** (чужой origin не отражён) → CORS не эксплуатируем.

### Шаг 5 — дефолт/таргет-креды Basic Auth (16 пар, НЕ вордлист-брутфорс)
```
for cred in admin:admin admin:password admin:opencode root:root admin:changeme test:test \
  opencode:opencode admin:prometey anton:anton prometey:prometey opencode:admin admin:123456 \
  user:user demo:demo admin:opencode123 anton:prometey; do curl -u "$cred" -w "%{http_code}" ...; done
```
**Результат:** ВСЕ 16 → `401`. Слабых/дефолтных кредов среди распространённых не найдено.

### Шаг 6 — HTTP(80), методы, утечка тела
```
curl http://.../                  → 301 → https (форс TLS)
curl -X PUT|DELETE|PATCH|TRACE .../api/test  → все 401 (auth на всех методах)
curl https://.../ (тело 401)      → пусто (нет утечки инфо)
```

---

## Что СОЗНАТЕЛЬНО НЕ делал (и почему)

| Не сделано | Причина |
|---|---|
| **Брутфорс кредов вордлистом** (тысячи попыток) | DoS/lockout-риск на живом проде; дефолты уже не подошли → непропорционально. «Грубо» ≠ положить сервис. |
| **Enum сабдоменов `prometey-lab.tech`** | Scope creep — Антон авторизовал ТОЛЬКО `opencode.prometey-lab.tech`. Другие сервисы — вне рамок. |
| **Порт-скан хоста** | Авторизована веб-цель; полный порт-скан расширяет поверхность за периметр web. Опц. по доп-добру. |
| **Инъекции/фаззинг эндпоинтов** | Всё за Basic Auth (401) — эндпоинты недостижимы без кредов; фаззить нечего. |
| **RedTeam-пайп (17 классов)** | White-box, нужен ИСХОДНЫЙ КОД. Домена недостаточно — нечего анализировать. |

---

## Инструменты
`curl` (HTTP, read-only GET/OPTIONS/методы), `openssl s_client` (TLS). Всё — стандартный
неразрушающий recon уровня браузера. Ни одного изменяющего состояние запроса, ни одного эксплойта.

## Вывод карты
Проведён **периметр-recon** (~слой аутентификации). Периметр закалён; **поверхность приложения
недостижима black-box**. Для оценки того, что Антон реально боится (логика вайбкода — SQLi,
prompt-injection, agentic-exec, IDOR и т.д.) нужен **исходный код (white-box)** или креды.
