"""Модель данных RedTeam (см. docs/PRODUCTION-ARCHITECTURE.md §3).

ПДн (152-ФЗ): email+phone = персональные данные → хранение в РФ, согласие (pdn_consent_at).
Карты НЕ храним — только id платежа ЮKassa (PCI на стороне провайдера).
"""
from datetime import datetime, timezone

from sqlalchemy import (JSON, BigInteger, Boolean, DateTime, ForeignKey,
                        Integer, String, Text)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    """Naive UTC — консистентно для SQLite (dev) и Postgres (prod)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    phone: Mapped[str | None] = mapped_column(String(32), nullable=True)   # ПДн
    email_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    pdn_consent_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    role: Mapped[str] = mapped_column(String(16), default="user")          # user | admin
    balance_kopecks: Mapped[int] = mapped_column(BigInteger, default=0)    # денормализ. кэш леджера
    low_balance_kopecks: Mapped[int] = mapped_column(BigInteger, default=0)  # порог алерта «баланс на исходе» (0=выкл)
    low_balance_alerted: Mapped[bool] = mapped_column(Boolean, default=False)  # чтобы не спамить (сброс при пополнении выше порога)
    demo_used: Mapped[bool] = mapped_column(Boolean, default=False)        # бесплатный демо-скан (1 на аккаунт)
    report_logo: Mapped[str | None] = mapped_column(Text, nullable=True)   # co-branding: data:image/... URI для шапки PDF
    telegram_chat_id: Mapped[str | None] = mapped_column(String(32), nullable=True)    # привязан после /start бота
    telegram_bind_token: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)  # одноразовый для deep-link
    github_login: Mapped[str | None] = mapped_column(String(64), nullable=True)
    github_token: Mapped[str | None] = mapped_column(String(255), nullable=True)   # TODO шифровать
    gitlab_login: Mapped[str | None] = mapped_column(String(64), nullable=True)
    gitlab_token: Mapped[str | None] = mapped_column(String(255), nullable=True)   # TODO шифровать
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    ledger: Mapped[list["BillingLedger"]] = relationship(back_populates="user")
    scans: Mapped[list["Scan"]] = relationship(back_populates="user")


class MagicToken(Base):
    __tablename__ = "magic_tokens"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Session(Base):
    __tablename__ = "sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)          # opaque session id
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    ua: Mapped[str | None] = mapped_column(String(256), nullable=True)
    ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    admin_verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)     # 2FA админки пройдена
    admin_verified_email: Mapped[str | None] = mapped_column(String(320), nullable=True)    # какой admin-email подтверждён
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AdminEmail(Base):
    """Разрешённые почты администраторов (2FA-доступ к админке)."""
    __tablename__ = "admin_emails"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class AdminOtp(Base):
    """Одноразовый код на admin-email (2FA). Код хранится ХЭШЕМ, ограничен по времени и попыткам."""
    __tablename__ = "admin_otps"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(320), index=True)
    code_hash: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class BillingLedger(Base):
    """Prepaid-леджер: append-only. balance_after = баланс после операции."""
    __tablename__ = "billing_ledger"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    delta_kopecks: Mapped[int] = mapped_column(BigInteger)                 # + пополнение / − списание
    reason: Mapped[str] = mapped_column(String(32))                       # topup | scan | refund | adjust
    ref: Mapped[str | None] = mapped_column(String(64), nullable=True)    # payment_id / scan_id
    balance_after: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    user: Mapped["User"] = relationship(back_populates="ledger")


class Payment(Base):
    __tablename__ = "payments"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    yookassa_id: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    amount_kopecks: Mapped[int] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(16), default="pending")    # pending|succeeded|canceled
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    captured_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Domain(Base):
    """Подтверждённый домен для black-box (docs/DOMAIN-AUTH-FLOW.md).
    verified (контроль над доменом) + roe_consent (явное согласие) = авторизован для живого скана."""
    __tablename__ = "domains"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    domain: Mapped[str] = mapped_column(String(253), index=True)
    method: Mapped[str] = mapped_column(String(8), default="dns-txt")     # dns-txt | file
    token: Mapped[str] = mapped_column(String(48))                       # red-team-verify=<token>
    status: Mapped[str] = mapped_column(String(12), default="pending")   # pending|verified|failed|expired
    rdap_registrant: Mapped[str | None] = mapped_column(String(256), nullable=True)  # бонус-сигнал
    verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_reverify_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    roe_consent_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    roe_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    roe_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    @property
    def authorized(self) -> bool:
        return self.status == "verified" and self.roe_consent_at is not None


class Repo(Base):
    """Подключённый репозиторий пользователя (из GitHub)."""
    __tablename__ = "repos"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    provider: Mapped[str] = mapped_column(String(16), default="github")
    full_name: Mapped[str] = mapped_column(String(255))                   # owner/repo
    monitoring: Mapped[bool] = mapped_column(Boolean, default=False)
    notify_channel: Mapped[str] = mapped_column(String(16), default="email")   # email|telegram|webhook
    notify_contact: Mapped[str | None] = mapped_column(String(255), nullable=True)  # адрес/чат/URL
    scan_trigger: Mapped[str] = mapped_column(String(12), default="pr")    # pr|push|schedule
    connected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    addons: Mapped[list["RepoAddon"]] = relationship(back_populates="repo")


class RepoAddon(Base):
    """Функция, подключённая на конкретный репозиторий (см. каталог в repos.py)."""
    __tablename__ = "repo_addons"
    id: Mapped[int] = mapped_column(primary_key=True)
    repo_id: Mapped[int] = mapped_column(ForeignKey("repos.id"), index=True)
    addon_id: Mapped[str] = mapped_column(String(16))                     # pdn|gate|regress|secrets|...
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    next_charge_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # для помесячных

    repo: Mapped["Repo"] = relationship(back_populates="addons")


class CostItem(Base):
    """Статья затрат (задаётся из админки) — для P&L: доход − расход = профит."""
    __tablename__ = "cost_items"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))                        # напр. «Аренда GPU qudata»
    amount_kopecks: Mapped[int] = mapped_column(BigInteger)               # сумма
    period: Mapped[str] = mapped_column(String(8), default="month")       # month | once
    category: Mapped[str | None] = mapped_column(String(24), nullable=True)  # server|gpu|domain|email|payment|other
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class News(Base):
    """Новости/чейнджлог на главной (публикуются из админки)."""
    __tablename__ = "news"
    id: Mapped[int] = mapped_column(primary_key=True)
    title: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)                                # markdown/текст
    tag: Mapped[str | None] = mapped_column(String(24), nullable=True)     # напр. «обновление модели»
    published: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class HarvestSeed(Base):
    """👁 Маховик Аргус/Мутант: confirmed-находка из живого прод-скана → durable-пул для дообучения.
    ЖИВЁТ НА APP-TIER (не на эфемерном GPU-боксе), чтобы падёж бокса не терял накопленные метки.
    Дедуп по code_hash. Пополняется через POST /internal/harvest-seed (секрет-гейт с воркера)."""
    __tablename__ = "harvest_seeds"
    id: Mapped[int] = mapped_column(primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)   # sha256(code) — дедуп
    cls: Mapped[str] = mapped_column(String(64), index=True)
    code: Mapped[str] = mapped_column(Text)
    repo: Mapped[str | None] = mapped_column(String(512), nullable=True)          # без github-токена
    path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    line: Mapped[int | None] = mapped_column(Integer, nullable=True)
    src: Mapped[str] = mapped_column(String(32), default="prod-scan")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class EnterpriseLead(Base):
    """Заявка с корпоративной / on-prem страницы. Сохраняется ВСЕГДА (даже если почта лежит),
    чтобы не терять лид при падении почтового транспорта; уведомление на почту — best-effort."""
    __tablename__ = "enterprise_leads"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    company: Mapped[str | None] = mapped_column(String(160), nullable=True)
    email: Mapped[str] = mapped_column(String(160), index=True)
    phone: Mapped[str | None] = mapped_column(String(40), nullable=True)
    team: Mapped[str | None] = mapped_column(String(60), nullable=True)
    deployment: Mapped[str | None] = mapped_column(String(60), nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    emailed: Mapped[bool] = mapped_column(Boolean, default=False)           # ушло ли уведомление
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ApiKey(Base):
    """API-ключ для CLI/хука/CI/MCP: авторизует машинные сканы (X-RT-Key) и привязывает их к счёту
    юзера (списание с баланса). Храним sha256(ключ); плейнтекст показываем ОДИН раз при создании.
    prefix (rt_xxxx) — не секрет, для показа в списке ключей."""
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)   # sha256(ключ)
    prefix: Mapped[str] = mapped_column(String(16))                              # rt_xxxx… (для UI)
    label: Mapped[str | None] = mapped_column(String(80), nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class FindingHistory(Base):
    """Регресс-сторож: fingerprint находки (устойчив к рефакторингу — cls+file+нормализованный sink,
    БЕЗ номера строки) → отслеживаем New / Unchanged / Closed / Reintroduced между сканами репо.
    Reintroduced (та же дыра вернулась после закрытия) = сигнал тревоги."""
    __tablename__ = "finding_history"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    repo_url: Mapped[str] = mapped_column(String(512), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    cls: Mapped[str] = mapped_column(String(128))
    title: Mapped[str | None] = mapped_column(String(256), nullable=True)
    file: Mapped[str | None] = mapped_column(String(512), nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="open")        # open | closed
    times_seen: Mapped[int] = mapped_column(Integer, default=1)
    reintroduced: Mapped[bool] = mapped_column(Boolean, default=False)     # закрывалась и вернулась
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Refund(Base):
    """Возврат средств (админка). kind=balance_credit — зачисление на баланс (компенсация, авто);
    kind=money_out — возврат денег на карту/СБП (через Robokassa API или вручную в кабинете).
    Оферта §5: ст.32 ЗоЗПП / ст.782 ГК (неиспользованный остаток) и ст.29 (вина оператора)."""
    __tablename__ = "refunds"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    payment_id: Mapped[int | None] = mapped_column(ForeignKey("payments.id"), nullable=True)  # исходный InvId
    amount_kopecks: Mapped[int] = mapped_column(BigInteger)
    reason: Mapped[str] = mapped_column(String(20), default="unused_balance")  # unused_balance|our_fault|other
    kind: Mapped[str] = mapped_column(String(16), default="money_out")         # balance_credit|money_out
    status: Mapped[str] = mapped_column(String(12), default="manual")          # done|manual|processing|rejected
    op_key: Mapped[str | None] = mapped_column(String(64), nullable=True)      # OpKey Robokassa (для API-возврата)
    rk_result: Mapped[str | None] = mapped_column(Text, nullable=True)         # ответ API / причина ручного
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    admin_email: Mapped[str | None] = mapped_column(String(320), nullable=True)  # кто провёл
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    done_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class FaqEntry(Base):
    """База знаний саппорт-бота (RAG). votes± — самообучение на лайк/дизлайк.
    v1: лексический матч; далее drop-in pgvector-эмбеддинги (поле embedding)."""
    __tablename__ = "faq_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    question: Mapped[str] = mapped_column(Text)                            # канонический вопрос
    answer: Mapped[str] = mapped_column(Text)                              # канонический ответ
    keywords: Mapped[str | None] = mapped_column(Text, nullable=True)      # доп. синонимы для матчинга
    embedding: Mapped[list | None] = mapped_column(JSON, nullable=True)    # вектор (когда подключим эмбеддер)
    votes_up: Mapped[int] = mapped_column(Integer, default=0)
    votes_down: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String(16), default="manual")      # manual|unanswered|imported
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class ChatMessage(Base):
    """Реплика в чате поддержки. answered=False → бот не нашёл (в очередь). vote — 👍/👎."""
    __tablename__ = "chat_messages"
    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(String(64), index=True)        # анон-сессия чата (uuid с фронта)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    role: Mapped[str] = mapped_column(String(8))                           # user | bot
    text: Mapped[str] = mapped_column(Text)
    faq_ids: Mapped[list | None] = mapped_column(JSON, nullable=True)      # какие FAQ использованы
    answered: Mapped[bool] = mapped_column(Boolean, default=True)
    vote: Mapped[int] = mapped_column(Integer, default=0)                  # 0 нет | 1 👍 | -1 👎
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class UnansweredQuery(Base):
    """Вопрос без ответа / с 👎 → очередь на заполнение человеком или ЛЛМ → пополняет FAQ."""
    __tablename__ = "unanswered_queries"
    id: Mapped[int] = mapped_column(primary_key=True)
    question: Mapped[str] = mapped_column(Text)
    count: Mapped[int] = mapped_column(Integer, default=1)                 # сколько раз спрашивали
    status: Mapped[str] = mapped_column(String(12), default="new")         # new | answered | dismissed
    answer: Mapped[str | None] = mapped_column(Text, nullable=True)        # канон-ответ (→ в FAQ)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    repo_url: Mapped[str] = mapped_column(String(512))
    commit_sha: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)  # для кеша: рескан того же коммита → мгновенно
    pipeline_version: Mapped[str | None] = mapped_column(String(16), nullable=True)  # версия пайплайна — кеш не отдаёт результаты старого пайплайна
    loc: Mapped[int] = mapped_column(Integer, default=0)
    tier: Mapped[str] = mapped_column(String(16), default="fast")         # fast | thorough
    cost_kopecks: Mapped[int] = mapped_column(BigInteger, default=0)
    status: Mapped[str] = mapped_column(String(16), default="queued")     # queued|running|done|failed
    error: Mapped[str | None] = mapped_column(String(512), nullable=True)  # понятный текст при status=failed
    grade: Mapped[str | None] = mapped_column(String(2), nullable=True)   # A..F
    verified_fixed: Mapped[int] = mapped_column(Integer, default=0)       # Verify-петля: устранено с прошлого скана (рескан подтвердил)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    user: Mapped["User"] = relationship(back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship(back_populates="scan")


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    cls: Mapped[str] = mapped_column(String(128))                         # a3/b2/... (17 классов) ИЛИ нативный rule-id (флагаем всё)
    group: Mapped[str | None] = mapped_column(String(24), nullable=True)  # Access/Egress/Config/LLM-Agent
    severity: Mapped[str] = mapped_column(String(8))                     # low|med|high|crit
    confidence: Mapped[str] = mapped_column(String(16))                  # отдельная ось (design G2)
    title: Mapped[str | None] = mapped_column(String(256), nullable=True)
    teaser: Mapped[str | None] = mapped_column(Text, nullable=True)
    tags: Mapped[list | None] = mapped_column(JSON, nullable=True)        # ["OWASP A01","CWE-639"]
    file: Mapped[str] = mapped_column(String(512))
    line: Mapped[int] = mapped_column(Integer, default=0)
    attack_chain: Mapped[str | None] = mapped_column(Text, nullable=True)
    sink: Mapped[str | None] = mapped_column(Text, nullable=True)
    taint_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    why: Mapped[str | None] = mapped_column(Text, nullable=True)          # S4: почему это дыра
    poc: Mapped[str | None] = mapped_column(Text, nullable=True)          # S4: как эксплуатируется
    fixCode: Mapped[str | None] = mapped_column(Text, nullable=True)      # S4: код-diff фикса
    fixPrompt: Mapped[str | None] = mapped_column(Text, nullable=True)    # S4: промпт для Cursor
    paywalled: Mapped[bool] = mapped_column(Boolean, default=True)        # фикс за пейволом (S4)
    status: Mapped[str] = mapped_column(String(16), default="open")       # open|fixed|snoozed|false_positive
    status_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    scan: Mapped["Scan"] = relationship(back_populates="findings")


class BlackboxScan(Base):
    """👁 Аргус/EASM — скан внешней поверхности авторизованного домена (subfinder→httpx→nuclei)."""
    __tablename__ = "blackbox_scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), index=True)
    domain: Mapped[str] = mapped_column(String(253))
    deep: Mapped[bool] = mapped_column(Boolean, default=False)             # Amass глубокий discovery
    status: Mapped[str] = mapped_column(String(16), default="queued")     # queued|running|done|failed
    error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    n_hosts: Mapped[int] = mapped_column(Integer, default=0)
    n_findings: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DomainAddon(Base):
    """👁 Аргус — подключаемая на домен фича (тир мониторинга), помесячно. Зеркало RepoAddon."""
    __tablename__ = "domain_addons"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    addon_id: Mapped[str] = mapped_column(String(24))                     # argus_basic|argus_ai|argus_deep
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    enabled_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    next_charge_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class BlackboxFinding(Base):
    """Находка EASM-скана (экспозиция/мисконфиг/утечка), evidence уже отредактирован ([REDACTED])."""
    __tablename__ = "blackbox_findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("blackbox_scans.id"), index=True)
    kind: Mapped[str] = mapped_column(String(96))                         # nuclei template-id
    severity: Mapped[str] = mapped_column(String(8))                     # low|medium|high|critical
    title: Mapped[str | None] = mapped_column(String(256), nullable=True)
    url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)     # редактированный
    tags: Mapped[list | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
