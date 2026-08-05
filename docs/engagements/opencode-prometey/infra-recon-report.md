# Отчёт — внешний recon инфраструктуры `prometey-lab`

| | |
|---|---|
| **Владелец / заказчик** | Anton Bushmelev |
| **Исполнитель** | RedTeam · оператор M. Sokolenko |
| **Дата** | 2026-08-05 |
| **Тип** | Внешний **black-box** неразрушающий recon (read-only) |
| **Авторизация** | Владелец предоставил список сабдоменов на тест (Telegram, 2026-08-05). Зафиксировано в RoE. |
| **Скоуп** | 11 хостов (ниже). **Вне скоупа:** `keycloak.prometey-lab.tech` (обнаружен в конфиге ArgoCD, в списке владельца ОТСУТСТВУЕТ — НЕ тестировался). |
| **Режим** | Только read-only HTTP/TLS. Без брутфорса, эксплойтов, изменяющих запросов, pull образов, регистрации. |

---

## 1. Резюме для владельца

**Периметр инфраструктуры — крепкий.** Все 11 сервисов закрыты аутентификацией (Keycloak SSO,
SAML, OIDC, GitLab-JWT, Basic Auth, app-login). **Критичных экспозиций не найдено** — ни открытого
Docker-registry, ни unauth-доступа к ArgoCD-приложениям, ни открытой регистрации в Infisical.

**Находки — низкий/средний приоритет:** несколько unauth-эндпоинтов раскрывают **версии и конфиг**
(в основном дефолтное поведение тулов), и **Grafana возможно не на security-патче**. Детали ниже.

**Общая оценка внешнего периметра: 🟢 Низкий риск** (с одним 🟡 Medium — Grafana patch-level).

---

## 2. Карта сервисов и статусов

| Хост | Приложение | Аутентификация | Статус |
|---|---|---|---|
| opencode.prometey-lab.tech | кастомный вайбкод | HTTP Basic Auth | закрыт ✅ (отд. отчёт `opencode-security-report.md`) |
| registry.prometey-lab.tech | Docker Registry 2.0 | Bearer/GitLab-JWT | закрыт ✅ (`/v2/_catalog`→401) |
| argocd.prometey-lab.tech | ArgoCD **v3.4.5** (GitOps) | Keycloak SSO (OIDC) | закрыт ✅ (`/api/v1/applications`→401) |
| mon.prometey-lab.tech | Grafana **13.0.1** | app-login | закрыт ✅ (см. F-1) |
| gitlab.prometey-lab.tech | GitLab | sign_in | закрыт ✅ |
| jira.prometey-lab.tech | Atlassian Jira | SAML SSO | закрыт ✅ |
| confluence.prometey-lab.tech | Atlassian Confluence | SAML SSO | закрыт ✅ |
| infisical.prometey-lab.tech | Infisical (secrets) | `allowSignUp:false` | закрыт ✅ (регистрация выкл.) |
| chat.prometey-lab.tech | Mattermost | app-login | закрыт ✅ |
| n8n.prometey-lab.tech | n8n (автоматизация) | OIDC | закрыт ✅ |
| pass.prometey-lab.ru | Passbolt (пароли) | app-login | закрыт ✅ |
| keycloak.prometey-lab.tech | **Keycloak** (IdP/SSO) | admin-login | закрыт ✅ (см. F-K1 — admin-поверхность в интернет) |

---

## 3. Находки

### F-1 — Grafana возможно НЕ на security-патче 🟡 Medium
`GET https://mon.prometey-lab.tech/api/health` (unauth) → `{"version":"13.0.1"}`.
Существует релиз **`13.0.1+security-01`**, закрывающий ~10 CVE, включая **CVE-2026-27876 (CVSS 9.1
Critical**, data-source sqlExpressions). Если развёрнут «голый» 13.0.1 без `+security-01` — сервис
уязвим. Grafana за логином, но часть CVE может быть pre-auth / повышать риск.
**Рек.:** подтвердить точный patch-level и обновить до `13.0.1+security-01` (или новее). Ограничить
`/api/health` при необходимости.

### F-2 — ArgoCD: unauth раскрытие версии/конфига 🔵 Low
`/api/version`→`{"Version":"v3.4.5"}`; `/api/v1/settings`→OIDC-конфиг (Keycloak issuer, clientID) +
косвенно внутр. домен `keycloak.prometey-lab.tech`. Доступ к приложениям закрыт (401). Раскрытие
версии/конфига — дефолт ArgoCD, но помогает атакующему.
**Позитив:** v3.4.5 **вне зоны** CVE-2026-43824 (ServerSideDiff secret-exposure бьёт 3.2/3.3).
**Рек.:** держать ветку 3.4.x актуальной; при желании — закрыть `/api/v1/settings` прокси-уровнем.

### F-3 — Infisical: unauth раскрытие конфига 🔵 Low
`/api/status` и `/api/v1/admin/config` (unauth) → `initialized`, `allowSignUp:false`, `redisConfigured`,
`emailConfigured`, `defaultAuthOrgId` и т.п. Регистрация **выключена** (хорошо).
**Рек.:** некритично; ограничить admin-config-эндпоинт для неаутентифицированных.

### F-4 — n8n: unauth `/rest/settings` 🔵 Low
Раскрывает `authenticationMethod:oidc` и параметры UI. Стандартное поведение n8n (frontend читает
настройки). Auth = OIDC (закрыт). **Рек.:** информационно.

### F-SSH — SSH (порт 22) экспонирован на публичном ингрессе 🟡 Low–Medium
Port-scan ингресса (opencode → IP): открыты **22/ssh** (`OpenSSH_10.0p2 Debian-7+deb13u4`), 80, 443.
SSH доступен из интернета. Версия свежая (без известных крит-CVE), НО публичный SSH = поверхность
для брутфорса/0-day. **Рек.:** SSH за bastion/VPN/IP-allowlist; только ключи (без паролей); fail2ban/
rate-limit; при возможности — сменить порт/скрыть за WireGuard. (Обнаружено M8 port_scan 2026-08-05.)

### F-K1 — Keycloak: admin-поверхность IdP торчит в интернет 🟡 Low–Medium
`keycloak.prometey-lab.tech` (обнаружен в конфиге ArgoCD, **добавлен владельцем в скоуп 2026-08-05**).
Проверка (read-only): **admin-консоль** `/admin/master/console/`→200 и **master-realm login**
`/realms/master/…/auth`→302 **достижимы из интернета**. Каждый — за аутентификацией, НО это **IdP
всей инфраструктуры** (SSO для ArgoCD/Jira/Confluence/n8n/…): компрометация admin = тотальный
SSO-захват (blast radius = все приложения).
**Позитив:** версия НЕ раскрыта (Quarkus-хэш `resources/1dd2g/`, не номер); саморегистрация юзеров
ВЫКЛючена (`/login-actions/registration`→400); анонимная client-registration не GET-доступна (404);
realm public-key/OIDC-discovery открыты — by design.
**Рек.:** закрыть admin-консоль + master-realm-login за VPN/IP-allowlist/reverse-proxy-ACL (не
выставлять админку IdP в интернет); подтвердить актуальный patch-level Keycloak (IdP = критичный,
исторически серьёзные CVE); rate-limit на admin-login.

### Положительное (хорошая гигиена)
- Единый **Keycloak SSO / SAML / OIDC** поверх ArgoCD/Jira/Confluence/n8n — централизованная авторизация.
- Registry закрыт GitLab-JWT (не анонимный pull).
- Infisical — регистрация выключена, Redis/почта настроены.
- TLS современный (проверен на opencode: 1.2/1.3, Let's Encrypt); HTTP→HTTPS.

---

## 4. Рекомендации (приоритет)
1. 🟡 **F-1 Grafana:** подтвердить/обновить до `13.0.1+security-01`+ (закрывает Critical CVE-2026-27876).
2. 🔵 Сузить unauth info-эндпоинты (ArgoCD `/api/v1/settings`, Infisical admin-config) на уровне reverse-proxy — снизить фингерпринт.
3. 🔵 Регулярно сверять версии (ArgoCD 3.4.x, Grafana, GitLab, Atlassian, Mattermost, Passbolt, n8n) с CVE-лентами; авто-обновления безопасности.
4. Рассмотреть добавление `keycloak.*` в авторизованный скоуп (IdP — критичный компонент, стоит проверить отдельно).

---

## 5. Ограничение (то же, что с opencode)
Это **внешний периметр**. Логика приложений (особенно вайбкод `opencode` + рабочие процессы n8n,
контент GitLab/Jira/Confluence) — **за аутентификацией** и требует **креды или исходники** для
реальной оценки (white-box RedTeam / authenticated-тест). Внешне периметр закрыт корректно.

---

## Приложение — методология
Инструменты: `curl`, `openssl`. Действия: HTTP-статус/редиректы/заголовки по каждому хосту;
проверка unauth-эндпоинтов (`/v2/_catalog`, `/api/version`, `/api/v1/applications`, `/api/v1/settings`,
`/api/status`, `/api/v1/admin/config`, `/rest/settings`, `/api/health`); идентификация приложений
(title/cookies/headers). Ни одного изменяющего/эксплуатирующего запроса. Полный лог — по запросу.
> Отчёт — только владельцу (Anton Bushmelev). Не публикуется.
