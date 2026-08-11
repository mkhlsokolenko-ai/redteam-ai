"""Интеллектуальный саппорт-бот: RAG по базе FAQ (лексический матч v1 → pgvector drop-in)
+ переосмысление Мистралём-Экзекьютером (с фолбэком на чистый RAG, если GPU занят/недоступен).

Маховик: 👍 усиливает FAQ-запись, 👎 / «не найдено» → очередь UnansweredQuery на заполнение
человеком или ЛЛМ → канон-ответ пополняет базу знаний (закрываем хвост с двух сторон).
"""
import re

from fastapi import APIRouter, Cookie, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .config import settings
from .db import get_db
from .models import ChatMessage, FaqEntry, Session, UnansweredQuery, utcnow

router = APIRouter(prefix="/support", tags=["support-chat"])

# --- ретривер (лексический v1; интерфейс под замену на pgvector-эмбеддинги) -------------

_STOP = {
    "как", "что", "где", "или", "для", "это", "как", "мне", "при", "без", "под", "над",
    "если", "когда", "почему", "какой", "какая", "какие", "можно", "нужно", "надо", "есть",
    "быть", "буду", "вас", "нас", "они", "она", "оно", "мой", "моя", "мои", "мне", "ваш",
    "the", "and", "for", "you", "your", "can", "how", "what", "why", "with",
}


def _tokens(text: str) -> set[str]:
    """Значимые токены: слова длиной >=3, без стоп-слов (кириллица+латиница+цифры)."""
    words = re.findall(r"[a-zа-яё0-9]+", (text or "").lower())
    return {w for w in words if len(w) >= 3 and w not in _STOP}


def _seed_faq(db: DbSession) -> None:
    """Базовая база знаний. Идемпотентно: добавляет НЕДОСТАЮЩИЕ записи (по вопросу) при каждом
    старте — чтобы новые сид-вопросы появлялись и на уже наполненной базе."""
    seed = [
        ("Что такое red-team.tech и зачем он нужен?",
         "red-team.tech — сканер безопасности для кода, написанного с помощью ИИ (Cursor, Copilot, Claude Code). "
         "Находит уязвимости, которые пропускают обычные анализаторы: нарушение доступа (IDOR/RLS), prompt injection, "
         "утечки данных, SSRF, инъекции, небезопасный вывод LLM, цепочки поставок. Ключевое отличие — каждая находка "
         "сопровождается доказательством эксплуатируемости (цепочкой атаки), а не просто «возможно уязвимо». "
         "Первый скан публичного GitHub-репозитория — бесплатно, без регистрации.",
         "что делает зачем нужен что такое сервис для чего описание возможности назначение чем занимается о сервисе"),
        ("Чем вы отличаетесь от обычных сканеров и Semgrep?",
         "Классические SAST ищут известные синтаксические паттерны и почти не покрывают AI-native уязвимости "
         "(prompt injection, утечки через эмбеддинги, отравление RAG). Мы сочетаем символьный анализ с каскадом "
         "языковых моделей, которые подтверждают эксплуатируемость и строят цепочку атаки — выше точность, меньше шума.",
         "отличие semgrep sast обычные сканеры конкуренты чем лучше сравнение преимущества"),
        ("Как начать пользоваться и сделать первый скан?",
         "Вставьте ссылку на публичный GitHub-репозиторий на главной red-team.tech — первый скан бесплатно и без "
         "регистрации. Для приватных репозиториев и функций (мониторинг, PR-гейт) войдите через GitHub, почту или Яндекс ID.",
         "как начать первый скан попробовать старт использовать запустить проверить репозиторий"),
        ("Какие языки и стеки вы поддерживаете?",
         "Python, JavaScript/TypeScript (включая Next.js) и другие популярные веб-стеки. Особый фокус — приложения с "
         "LLM/AI (RAG, агенты, векторные хранилища), Supabase/Postgres (RLS), облачные конфигурации.",
         "языки стеки поддержка python javascript typescript какие технологии фреймворки next.js"),
        ("Что такое AI-native уязвимости?",
         "Классы уязвимостей, специфичные для приложений с ИИ: prompt injection, небезопасный вывод LLM, отравление "
         "RAG-индекса, утечки через эмбеддинги и векторные хранилища, утечка системного промпта, небезопасные инструменты "
         "агентов, побег из песочницы. Обычные сканеры их не видят — это наша специализация.",
         "ai-native уязвимости что это prompt injection rag llm классы новые типы специфичные ии"),
        ("Уходит ли мой код во внешние сервисы?",
         "Нет. Анализ выполняется на нашей инфраструктуре локальными моделями — код не отправляется в сторонние "
         "LLM-API (OpenAI и т.п.). Для корпоративного и КИИ-кода доступен on-prem вариант (по запросу).",
         "код уходит внешние сервисы egress приватность локально on-prem безопасность данных куда"),
        ("Как связаться с поддержкой?",
         "Напишите на support@red-team.tech или через виджет поддержки на сайте (кнопка с роботом) — ответим на почту.",
         "связаться контакт поддержка написать помощь связь email почта человек"),
        ("Как подключить репозиторий?",
         "Если вы вошли через GitHub — репозитории подтянутся автоматически в разделе «Мои репозитории». "
         "Если вход через почту или Яндекс ID — добавьте репозиторий вручную по ссылке (кнопка «Добавить репозиторий» в «Моих репозиториях»), вставив URL вида github.com/owner/repo.",
         "github репозиторий подключить добавить импорт ссылка url"),
        ("Сколько стоит сканирование?",
         "Оплата по факту: быстрый скан — 1₽ за 100 строк кода (минимум 50₽), тщательный — 3₽ за 100 строк "
         "(1,5₽ за строки свыше 100 000, минимум 150₽). Стоимость показывается до запуска скана. Баланс пополняется на любую сумму.",
         "цена стоимость тариф оплата сколько платить деньги баланс"),
        ("Обучаете ли вы модель на моём коде?",
         "Нет. Мы не используем ваш код для обучения моделей — это закреплено в оферте. Модели дообучаются строго на публичном коде. "
         "Ваш код анализируется только для формирования отчёта по вашему запросу.",
         "приватность конфиденциальность обучение код данные оферта безопасность"),
        ("Как вернуть деньги?",
         "Неиспользованный остаток баланса возвращается по заявлению на support@red-team.tech в течение 10 рабочих дней тем же способом оплаты "
         "(ст. 32 ЗоЗПП, ст. 782 ГК РФ). Если скан не выполнен по нашей вине — полный возврат его стоимости. Подробнее — раздел 5 оферты.",
         "возврат деньги вернуть рефанд refund баланс остаток"),
        ("Как оплатить?",
         "Пополнение баланса через Robokassa: Система быстрых платежей (СБП), банковские карты (Visa, Mastercard, МИР). "
         "На каждый платёж автоматически формируется чек НПД через «Мой налог». Реквизиты карт нам не передаются.",
         "оплата платёж пополнить баланс сбп карта робокасса чек"),
        ("Что такое black-box проверка домена?",
         "Это динамический анализ вашего сайта/домена. Доступен только после подтверждения владения доменом (DNS-запись) и согласия с правилами тестирования (RoE). "
         "Добавьте домен в разделе black-box и следуйте инструкции по подтверждению.",
         "black-box домен сайт динамический проверка dns подтверждение владение"),
        ("Какие уязвимости вы находите?",
         "Мы специализируемся на AI-native и классических уязвимостях веб-приложений: IDOR/нарушение доступа, утечки секретов и данных, "
         "SSRF, инъекции (SQL/командные), prompt injection, небезопасные конфигурации и цепочки поставок (supply-chain). Всего 17 классов.",
         "уязвимости классы что находите idor ssrf инъекции prompt injection supply-chain секреты"),
    ]
    have = set(db.scalars(select(FaqEntry.question)))
    added = 0
    for q, a, kw in seed:
        if q not in have:
            db.add(FaqEntry(question=q, answer=a, keywords=kw, source="manual"))
            added += 1
    if added:
        db.commit()


def _retrieve_lexical(faqs: list[FaqEntry], question: str, k: int) -> list[tuple[FaqEntry, float]]:
    """Фолбэк: top-K по пересечению значимых токенов + буст 👍/👎."""
    qt = _tokens(question)
    if not qt:
        return []
    scored: list[tuple[FaqEntry, float]] = []
    for f in faqs:
        overlap = len(qt & _tokens(f.question + " " + (f.keywords or "")))
        if overlap == 0:
            continue
        scored.append((f, overlap + 0.15 * f.votes_up - 0.25 * f.votes_down))
    scored.sort(key=lambda x: x[1], reverse=True)
    return scored[:k]


def _embed(texts: list[str]) -> list[list[float]] | None:
    """Эмбеддинги через /embed на GPU-боксе (L2-normalized). None → недоступно."""
    base = settings.gpu_chat_url or settings.gpu_worker_url
    if not base:
        return None
    import httpx
    try:
        r = httpx.post(f"{base}/embed", json={"texts": texts}, timeout=30)
        r.raise_for_status()
        embs = r.json().get("embeddings")
        return embs if embs and len(embs) == len(texts) else None
    except Exception:
        return None


_SEM_THRESHOLD = 0.45   # косинус ниже → «нерелевантно» (нормализованные векторы: dot = cosine)


def _retrieve(db: DbSession, question: str, k: int = 3) -> list[tuple[FaqEntry, float]]:
    """Гибрид: семантика (эмбеддинги) при доступности, иначе лексика. Эмбеддинги FAQ бэкфиллятся лениво."""
    faqs = list(db.scalars(select(FaqEntry).where(FaqEntry.active.is_(True))))
    if not faqs:
        return []
    # ленивый бэкфилл эмбеддингов для FAQ без вектора
    missing = [f for f in faqs if not f.embedding]
    if missing:
        embs = _embed([f.question + " " + (f.keywords or "") for f in missing])
        if embs:
            for f, e in zip(missing, embs):
                f.embedding = e
            db.commit()
    qv = _embed([question])
    if qv and all(f.embedding for f in faqs):
        q = qv[0]
        scored = [(f, sum(x * y for x, y in zip(q, f.embedding)) + 0.03 * f.votes_up - 0.05 * f.votes_down)
                  for f in faqs]
        scored.sort(key=lambda x: x[1], reverse=True)
        if scored and scored[0][1] >= _SEM_THRESHOLD:
            return scored[:k]
        # семантика ничего релевантного не нашла → добираем лексикой (не регрессируем)
    return _retrieve_lexical(faqs, question, k)


def _llm_rephrase(question: str, faqs: list[FaqEntry]) -> str | None:
    """Мистраль-Экзекьютер переосмысливает найденное строго по контексту. None → фолбэк на чистый RAG."""
    base = settings.gpu_chat_url or settings.gpu_worker_url
    if not base:
        return None
    import httpx
    ctx = "\n\n".join(f"[{i+1}] Вопрос: {f.question}\nОтвет: {f.answer}" for i, f in enumerate(faqs))
    prompt = (
        "Ты — ассистент поддержки сервиса red-team.tech. Ответь на вопрос пользователя СТРОГО на основе "
        "приведённых фрагментов базы знаний. Не выдумывай фактов, которых нет во фрагментах. "
        "Если фрагменты не отвечают на вопрос — верни ровно NOT_FOUND. Пиши кратко, по-русски, дружелюбно.\n\n"
        f"Фрагменты базы знаний:\n{ctx}\n\nВопрос пользователя: {question}\n\nОтвет:"
    )
    try:
        r = httpx.post(f"{settings.gpu_worker_url}/chat",
                       json={"prompt": prompt, "max_tokens": 400, "temperature": 0.2}, timeout=40)
        r.raise_for_status()
        ans = (r.json().get("answer") or "").strip()
        if not ans or "NOT_FOUND" in ans:
            return None
        return ans
    except Exception:
        return None                         # GPU занят/недоступен → чистый RAG


# --- API ------------------------------------------------------------------------------

class ChatIn(BaseModel):
    session_id: str = Field(min_length=8, max_length=64)
    message: str = Field(min_length=1, max_length=2000)


class VoteIn(BaseModel):
    message_id: int
    vote: int = Field(ge=-1, le=1)


def _user_id(rt_session: str | None, db: DbSession) -> int | None:
    if not rt_session:
        return None
    sess = db.get(Session, rt_session)
    if sess and sess.expires_at >= utcnow():
        return sess.user_id
    return None


@router.post("/chat")
def chat(body: ChatIn, rt_session: str | None = Cookie(default=None, alias="rt_session"),
         db: DbSession = Depends(get_db)):
    _seed_faq(db)
    uid = _user_id(rt_session, db)
    q = body.message.strip()
    db.add(ChatMessage(session_id=body.session_id, user_id=uid, role="user", text=q))

    hits = _retrieve(db, q)
    if hits:
        faqs = [f for f, _ in hits]
        answer = _llm_rephrase(q, faqs) or faqs[0].answer
        bot = ChatMessage(session_id=body.session_id, user_id=uid, role="bot", text=answer,
                          faq_ids=[f.id for f in faqs], answered=True)
        db.add(bot)
        db.commit()
        return {"message_id": bot.id, "answer": answer, "answered": True,
                "sources": [f.question for f in faqs]}

    # не нашли → эскалация + очередь на заполнение
    existing = db.scalar(select(UnansweredQuery).where(UnansweredQuery.question == q,
                                                       UnansweredQuery.status == "new"))
    if existing:
        existing.count += 1
        existing.updated_at = utcnow()
    else:
        db.add(UnansweredQuery(question=q))
    esc = ("Пока не нашёл точного ответа в базе знаний — передал вопрос команде. "
           "Можете написать нам напрямую на support@red-team.tech или через форму поддержки, ответим на почту.")
    bot = ChatMessage(session_id=body.session_id, user_id=uid, role="bot", text=esc, answered=False)
    db.add(bot)
    db.commit()
    return {"message_id": bot.id, "answer": esc, "answered": False, "sources": []}


@router.post("/chat/vote")
def vote(body: VoteIn, db: DbSession = Depends(get_db)):
    msg = db.get(ChatMessage, body.message_id)
    if not msg or msg.role != "bot":
        raise HTTPException(status_code=404, detail="Сообщение не найдено")
    prev = msg.vote
    msg.vote = body.vote
    # перенос голоса на FAQ-записи (самообучение базы)
    for fid in (msg.faq_ids or []):
        f = db.get(FaqEntry, fid)
        if not f:
            continue
        if prev == 1:
            f.votes_up = max(0, f.votes_up - 1)
        elif prev == -1:
            f.votes_down = max(0, f.votes_down - 1)
        if body.vote == 1:
            f.votes_up += 1
        elif body.vote == -1:
            f.votes_down += 1
    # 👎 → вопрос в очередь на улучшение (берём предшествующую реплику пользователя)
    if body.vote == -1:
        uq = db.scalar(
            select(ChatMessage).where(ChatMessage.session_id == msg.session_id,
                                      ChatMessage.role == "user",
                                      ChatMessage.id < msg.id).order_by(ChatMessage.id.desc()))
        if uq:
            dup = db.scalar(select(UnansweredQuery).where(UnansweredQuery.question == uq.text,
                                                          UnansweredQuery.status == "new"))
            if dup:
                dup.count += 1
                dup.updated_at = utcnow()
            else:
                db.add(UnansweredQuery(question=uq.text))
    db.commit()
    return {"ok": True}
