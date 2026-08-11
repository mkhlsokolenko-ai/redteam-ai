"""E2E-тест продуктового флоу: auth (magic-link) → billing-леджер → скан с гейтом баланса.
Запуск: cd backend && pip install pytest && DATABASE_URL=sqlite:///./_test.db pytest -q
"""
import os
import tempfile

os.environ.setdefault("ENV", "dev")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{tempfile.gettempdir()}/rt_test.db")

import pytest
from fastapi.testclient import TestClient

from app.db import Base, engine
from app.main import app


@pytest.fixture()
def client():
    # свежая схема на каждый тест (без удаления файла — на Windows он залочен движком)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with TestClient(app) as c:
        yield c


def _login(c, email="u@e.com"):
    link = c.post("/auth/request", json={"email": email}).json()["dev_link"]
    tok = link.split("token=")[1]
    assert c.get("/auth/verify", params={"token": tok}).status_code == 200


def test_health(client):
    assert client.get("/health").json()["status"] == "ok"


def test_auth_magic_link(client):
    assert client.get("/auth/me").status_code == 401
    _login(client)
    r = client.get("/auth/me")
    assert r.status_code == 200 and r.json()["email"] == "u@e.com"
    # одноразовость: повторный verify тем же токеном отвергается
    link = client.post("/auth/request", json={"email": "u@e.com"}).json()["dev_link"]
    tok = link.split("token=")[1]
    assert client.get("/auth/verify", params={"token": tok}).status_code == 200
    assert client.get("/auth/verify", params={"token": tok}).status_code == 400


def test_scan_requires_balance(client):
    _login(client)
    repo = "https://github.com/acme/app"
    est = client.post("/scans/estimate", json={"repo_url": repo}).json()
    assert est["cost_kopecks"] >= 2500 and est["enough"] is False
    assert client.post("/scans", json={"repo_url": repo}).status_code == 402


def test_full_scan_flow(client):
    _login(client)
    repo = "https://github.com/acme/app"
    client.post("/billing/dev/credit", json={"amount_kopecks": 300000})
    r = client.post("/scans", json={"repo_url": repo, "tier": "thorough"})
    assert r.status_code == 200
    sc = r.json()
    assert sc["status"] == "done" and len(sc["findings"]) >= 1
    # владелец оплатил → фиксы открыты
    assert sc["findings"][0]["paywalled"] is False and sc["findings"][0].get("fixCode")
    # списание
    assert sc["balance_kopecks"] == 300000 - sc["cost_kopecks"]
    assert client.get("/billing/balance").json()["balance_kopecks"] == sc["balance_kopecks"]
    # отчёт скачивается
    rep = client.get(f"/scans/{sc['id']}/report")
    assert rep.status_code == 200 and "attachment" in rep.headers.get("content-disposition", "")
    assert "Отчёт о сканировании" in rep.text


def test_admin_2fa_gate_and_news(client):
    # обычный юзер → 403 (не админ, не прошёл 2FA)
    _login(client, "u@e.com")
    assert client.get("/admin/metrics").status_code == 403
    assert client.get("/auth/me").json()["is_admin"] is False
    client.post("/auth/logout")
    # админ вошёл в приложение, но БЕЗ 2FA → всё ещё 403
    _login(client, "mkhlsokolenko@gmail.com")
    me = client.get("/auth/me").json()
    assert me["is_admin"] is True and me["admin_2fa"] is False
    assert client.get("/admin/metrics").status_code == 403
    # 2FA: запрос кода (dev_code в ответе) → неверный код отвергается → верный проходит
    code = client.post("/admin/2fa/request", json={"email": "mkhlsokolenko@gmail.com"}).json()["dev_code"]
    assert client.post("/admin/2fa/verify", json={"email": "mkhlsokolenko@gmail.com", "code": "000000"}).status_code == 400
    assert client.post("/admin/2fa/verify", json={"email": "mkhlsokolenko@gmail.com", "code": code}).status_code == 200
    assert client.get("/auth/me").json()["admin_2fa"] is True
    # теперь админка доступна
    mt = client.get("/admin/metrics")
    assert mt.status_code == 200 and "users" in mt.json() and "money" in mt.json()
    # не-админский email 2FA не даёт (нет dev_code) и verify → 403
    assert "dev_code" not in client.post("/admin/2fa/request", json={"email": "u@e.com"}).json()
    assert client.post("/admin/2fa/verify", json={"email": "u@e.com", "code": "123456"}).status_code == 403
    # управление админами: добавить/список; удалить последнего/себя нельзя
    assert client.post("/admin/admins", json={"email": "second@admin.com"}).status_code == 200
    assert any(a["email"] == "second@admin.com" for a in client.get("/admin/admins").json())
    # публикация новости → в публичном /news
    r = client.post("/admin/news", json={"title": "Дообучились на supply-chain", "body": "Ветка E.", "tag": "обновление"})
    assert r.status_code == 200
    assert any(n["title"] == "Дообучились на supply-chain" for n in client.get("/news").json()["items"])


def test_support_form(client):
    # форма поддержки публична (без auth); слишком короткое сообщение → 422
    assert client.post("/support", json={"email": "u@e.com", "message": "hi"}).status_code == 422
    r = client.post("/support", json={"email": "u@e.com", "name": "Иван", "message": "Не могу подключить репозиторий"})
    assert r.status_code == 200 and r.json()["ok"] is True


def test_support_chat_bot(client):
    # известный вопрос → бот отвечает из базы знаний (RAG-фолбэк без GPU = ответ FAQ дословно)
    r = client.post("/support/chat", json={"session_id": "testsess1", "message": "Сколько стоит скан?"})
    assert r.status_code == 200
    d = r.json()
    assert d["answered"] is True and d["message_id"] and len(d["answer"]) > 10
    # лайк на ответе бота
    assert client.post("/support/chat/vote", json={"message_id": d["message_id"], "vote": 1}).status_code == 200
    # бессмысленный вопрос → не найдено → эскалация
    r2 = client.post("/support/chat", json={"session_id": "testsess1", "message": "qwzxvbn asdfgh zzzql"})
    assert r2.json()["answered"] is False


def test_admin_refunds(client):
    _login(client, "u@e.com")                                    # целевой юзер (создаётся в БД)
    _login(client, "mkhlsokolenko@gmail.com")                    # переключаемся на админа
    code = client.post("/admin/2fa/request", json={"email": "mkhlsokolenko@gmail.com"}).json()["dev_code"]
    assert client.post("/admin/2fa/verify", json={"email": "mkhlsokolenko@gmail.com", "code": code}).status_code == 200
    # зачисление на баланс — мгновенно done
    r = client.post("/admin/refunds", json={"email": "u@e.com", "amount_kopecks": 10000, "kind": "balance_credit", "reason": "our_fault"})
    assert r.status_code == 200 and r.json()["status"] == "done"
    # money_out сверх баланса → 400 (остаток 100₽ < 200₽)
    assert client.post("/admin/refunds", json={"email": "u@e.com", "amount_kopecks": 20000, "kind": "money_out"}).status_code == 400
    # money_out в пределах баланса → manual (API выключен) + появляется в списке
    r2 = client.post("/admin/refunds", json={"email": "u@e.com", "amount_kopecks": 5000, "kind": "money_out"})
    assert r2.status_code == 200 and r2.json()["status"] == "manual"
    rid = r2.json()["id"]
    assert client.post(f"/admin/refunds/{rid}/complete").json()["status"] == "done"
    assert any(x["id"] == rid for x in client.get("/admin/refunds").json())


def test_regress_watch(client):
    # модуль регресс-сторожа: fingerprint устойчив к номеру строки; ловит возврат закрытой дыры
    from app.db import SessionLocal
    from app import regress
    fp1 = regress.fingerprint("a3_sqli", "src/db.py", sink="db.query(f'... {x}')", title="SQLi")
    fp2 = regress.fingerprint("a3_sqli", "other/path/src/db.py", sink="DB.QUERY(f'... {x}')  ", title="SQLi")
    assert fp1 == fp2                                   # basename + нормализация → одинаковый fp
    db = SessionLocal()
    try:
        f = [{"cls": "a3_sqli", "file": "src/db.py", "sink": "db.query(x)", "title": "SQLi"}]
        r1 = regress.reconcile(db, 1, "gh/r", f)
        assert r1["new"] == 1
        r2 = regress.reconcile(db, 1, "gh/r", [])       # исчезла → закрыта
        assert r2["closed"] == 1
        r3 = regress.reconcile(db, 1, "gh/r", f)         # вернулась → reintroduced
        assert len(r3["reintroduced"]) == 1 and r3["reintroduced"][0]["cls"] == "a3_sqli"
    finally:
        db.close()


def test_pdn_detector(client):
    from app import pdn
    # валидные (чек-сумма проходит) → детектятся
    assert pdn.summary("СНИЛС 112-233-445 95")["by_type"].get("snils") == 1
    assert pdn.summary("ИНН 7830002293")["by_type"].get("inn") == 1
    assert pdn.summary("карта 4111 1111 1111 1111")["by_type"].get("card") == 1
    assert pdn.summary("тел +7 999 123 45 67, почта a@b.com")["by_type"].get("phone_ru") == 1
    # невалидные чек-суммы → НЕ детектятся (режем ложные)
    assert "snils" not in pdn.summary("112-233-445 96")["by_type"]
    assert "inn" not in pdn.summary("ИНН 7830002294")["by_type"]
    assert "card" not in pdn.summary("4111 1111 1111 1112")["by_type"]
    # маскировка (последние 4)
    assert "1111" in pdn.mask_text("карта 4111111111111111") and "4111111111111111" not in pdn.mask_text("карта 4111111111111111")


def test_github_app_webhook(client):
    import hashlib, hmac
    from app import github_app
    from app.config import settings
    # не настроен → 503, прод не затронут
    assert client.post("/github/webhook", json={}).status_code == 503
    # проверка подписи HMAC-SHA256
    settings.github_app_webhook_secret = "s3cr3t"
    body = b'{"zen":"ok"}'
    good = "sha256=" + hmac.new(b"s3cr3t", body, hashlib.sha256).hexdigest()
    assert github_app.verify_signature(body, good) is True
    assert github_app.verify_signature(body, "sha256=deadbeef") is False
    settings.github_app_webhook_secret = ""


def test_repo_data_and_relations(client):
    """Проверка: данные уходят в БД и формируются связи (User→Repo→RepoAddon, monitoring)."""
    _login(client, "repo@e.com")
    rid = client.post("/repos/connect", json={"full_name": "owner/repo"}).json()["id"]
    # toggle event-аддона (без списания) → RepoAddon
    assert client.post(f"/repos/{rid}/addons/brand", json={"enable": True}).status_code == 200
    # связь Repo→addons видна в connected
    conn = client.get("/repos/connected").json()
    assert "brand" in next(x for x in conn if x["id"] == rid)["addons"]
    # мониторинг с телеграм-ником → в БД
    assert client.post(f"/repos/{rid}/monitoring",
                       json={"enabled": True, "channel": "telegram", "contact": "@myuser", "trigger": "pr"}).status_code == 200
    # прямая проверка БД + связей
    from app.db import SessionLocal
    from app.models import Repo, RepoAddon, User
    db = SessionLocal()
    try:
        repo = db.get(Repo, rid)
        assert repo.user_id and db.get(User, repo.user_id).email == "repo@e.com"   # User→Repo
        assert len(repo.addons) >= 1 and repo.addons[0].addon_id == "brand"        # Repo→RepoAddon (relation)
        ra = db.query(RepoAddon).filter(RepoAddon.repo_id == rid, RepoAddon.active.is_(True)).first()
        assert ra is not None
        assert repo.monitoring is True and repo.notify_contact == "@myuser" and repo.scan_trigger == "pr"
    finally:
        db.close()


def test_public_stats_no_auth(client):
    s = client.get("/stats").json()
    assert s["repos"] >= 1240 and s["files"] >= 343000 and s["vulns"] >= 512   # baseline + live
    f = client.get("/stats/feed").json()
    assert len(f["items"]) >= 10 and all("cls" in i and "text" in i for i in f["items"])
    assert all("file" not in i and "repo" not in i for i in f["items"])         # без репо/путей


def test_estimate_public_no_auth(client):
    # публичная оценка объёма/цены — без входа
    r = client.post("/scans/estimate-public", json={"repo_url": "https://github.com/acme/app"})
    assert r.status_code == 200
    d = r.json()
    assert d["loc"] > 0 and d["cost_fast_kopecks"] >= 5000 and d["cost_thorough_kopecks"] >= 15000


def test_finding_status_actions(client):
    _login(client)
    client.post("/billing/dev/credit", json={"amount_kopecks": 300000})
    sc = client.post("/scans", json={"repo_url": "https://github.com/acme/app", "tier": "thorough"}).json()
    fid = sc["findings"][0]["id"]
    # починил
    r = client.post(f"/scans/{sc['id']}/findings/{fid}/status", json={"action": "fixed"})
    assert r.status_code == 200 and r.json()["status"] == "fixed"
    # отражается в выдаче скана
    assert client.get(f"/scans/{sc['id']}").json()["findings"][0]["status"] == "fixed"
    # ложное → потом вернуть
    assert client.post(f"/scans/{sc['id']}/findings/{fid}/status", json={"action": "false_positive"}).json()["status"] == "false_positive"
    assert client.post(f"/scans/{sc['id']}/findings/{fid}/status", json={"action": "reopen"}).json()["status"] == "open"
    # неизвестное действие → 422; чужой скан → 404
    assert client.post(f"/scans/{sc['id']}/findings/{fid}/status", json={"action": "nope"}).status_code == 422
    assert client.post(f"/scans/999/findings/{fid}/status", json={"action": "fixed"}).status_code == 404


def test_demo_scan(client, monkeypatch):
    from app import gpu_client
    # без регистрации → 401
    assert client.post("/scans/demo", json={"repo_url": "https://github.com/acme/app"}).status_code == 401
    _login(client, "demo@e.com")
    # большой репо → 402 too_big (не даём бесплатно)
    monkeypatch.setattr(gpu_client, "estimate_loc", lambda u: 10000)     # 10000 loc → 400K символов > лимита
    rb = client.post("/scans/demo", json={"repo_url": "https://github.com/acme/big"})
    assert rb.status_code == 402 and rb.json()["detail"]["error"] == "too_big"
    # маленький репо → 200, демо израсходовано, первый фикс открыт
    monkeypatch.setattr(gpu_client, "estimate_loc", lambda u: 100)       # 100 loc → 4000 символов ≤ 5000
    r = client.post("/scans/demo", json={"repo_url": "https://github.com/acme/small"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["grade"] and len(d["findings"]) >= 3
    assert d["findings"][0]["paywalled"] is False and d["findings"][0].get("fixCode")
    assert client.get("/auth/me").json()["demo_used"] is True
    # второй демо на том же аккаунте → 402 demo_used
    r2 = client.post("/scans/demo", json={"repo_url": "https://github.com/acme/small2"})
    assert r2.status_code == 402 and r2.json()["detail"]["error"] == "demo_used"
    f1 = d["findings"][1]                                       # остальные — под пейволом
    # цепочка-улика (sink/taint/why) видна всем, но фикс (poc/diff) под пейволом
    assert f1["paywalled"] is True and "fixCode" not in f1 and "poc" not in f1
    assert f1.get("sink") and f1.get("taint_path") and f1.get("why")
    assert d["summary"]["total"] == len(d["findings"])


def test_domain_verify_flow(client):
    _login(client)
    # добавить домен → токен + инструкции
    r = client.post("/domains", json={"domain": "https://Example.COM/path", "method": "dns-txt"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["domain"] == "example.com" and d["status"] == "pending"
    assert d["dns_txt"]["value"].startswith("red-team-verify=") and d["authorized"] is False
    did = d["id"]
    # согласие до верификации → 400
    assert client.post(f"/domains/{did}/consent", json={"agree": True}).status_code == 400
    # верификация несуществующей записи → failed (реальный DNS не найдёт токен)
    v = client.post(f"/domains/{did}/verify")
    assert v.status_code == 200 and v.json()["status"] == "failed" and v.json()["authorized"] is False
    # невалидный домен → 422
    assert client.post("/domains", json={"domain": "not a domain"}).status_code == 422
    # список
    assert len(client.get("/domains").json()) == 1


def test_topup_requires_yookassa_keys(client):
    _login(client)
    r = client.post("/billing/topup", json={"amount_kopecks": 300000})
    assert r.status_code == 503                              # ключи ЮKassa не заданы в тесте
    assert client.post("/billing/topup", json={"amount_kopecks": 5000}).status_code == 422  # < мин 100₽


def test_robokassa_topup_and_result(client, monkeypatch):
    import hashlib
    from app.config import settings as st
    md5 = lambda s: hashlib.md5(s.encode()).hexdigest()
    monkeypatch.setattr(st, "robokassa_merchant_login", "rt_shop")
    monkeypatch.setattr(st, "robokassa_password1", "p1")
    monkeypatch.setattr(st, "robokassa_password2", "p2")
    monkeypatch.setattr(st, "robokassa_fiscalization", False)   # без Receipt — подпись проще
    assert st.payment_provider == "robokassa"
    _login(client)
    # /billing/topup диспетчеризует на Robokassa
    r = client.post("/billing/topup", json={"amount_kopecks": 300000})
    assert r.status_code == 200, r.text
    j = r.json()
    inv = j["payment_id"]
    url = j["confirmation_url"]
    assert "auth.robokassa.ru" in url and f"InvId={inv}" in url and "OutSum=3000.00" in url
    assert md5(f"rt_shop:3000.00:{inv}:p1") in url            # подпись запроса верна
    # ResultURL с верной подписью Password2 → зачисление, ответ OK{InvId}
    rsig = md5(f"3000.00:{inv}:p2")
    res = client.post("/billing/robokassa/result",
                      data={"OutSum": "3000.00", "InvId": str(inv), "SignatureValue": rsig})
    assert res.status_code == 200 and res.text == f"OK{inv}"
    assert client.get("/billing/balance").json()["balance_kopecks"] == 300000
    # идемпотентность: повторный ResultURL не задваивает баланс
    res2 = client.post("/billing/robokassa/result",
                       data={"OutSum": "3000.00", "InvId": str(inv), "SignatureValue": rsig})
    assert res2.text == f"OK{inv}"
    assert client.get("/billing/balance").json()["balance_kopecks"] == 300000
    # неверная подпись → 400, баланс не трогаем
    bad = client.post("/billing/robokassa/result",
                      data={"OutSum": "3000.00", "InvId": str(inv), "SignatureValue": "deadbeef"})
    assert bad.status_code == 400


def test_webhook_idempotent_unknown(client):
    r = client.post("/billing/webhook", json={"object": {"id": "pay_nonexistent"}})
    assert r.status_code == 200 and r.json()["ok"] is True   # неизвестный платёж — ok, без зачисления


def test_repo_connect_and_addons(client):
    _login(client)
    r = client.post("/repos/connect", json={"full_name": "acme/app"})
    assert r.status_code == 200 and r.json()["full_name"] == "acme/app"
    rid = r.json()["id"]
    assert len(client.get("/repos/connected").json()) == 1
    assert any(a["id"] == "pdn" for a in client.get("/repos/addons").json())
    # помесячная функция без денег → 402
    assert client.post(f"/repos/{rid}/addons/pdn", json={"enable": True}).status_code == 402
    # с балансом → списание 300₽
    client.post("/billing/dev/credit", json={"amount_kopecks": 100000})
    e = client.post(f"/repos/{rid}/addons/pdn", json={"enable": True})
    assert e.status_code == 200 and e.json()["charged_kopecks"] == 30000
    assert "pdn" in client.get("/repos/connected").json()[0]["addons"]
    # выключить
    assert client.post(f"/repos/{rid}/addons/pdn", json={"enable": False}).status_code == 200
    assert "pdn" not in client.get("/repos/connected").json()[0]["addons"]


def test_repo_monitoring(client):
    _login(client)
    rid = client.post("/repos/connect", json={"full_name": "acme/app"}).json()["id"]
    # включение без контакта → 422
    assert client.post(f"/repos/{rid}/monitoring", json={"enabled": True, "channel": "telegram"}).status_code == 422
    # валидная настройка
    r = client.post(f"/repos/{rid}/monitoring",
                    json={"enabled": True, "channel": "telegram", "contact": "@team", "trigger": "pr"})
    assert r.status_code == 200
    d = r.json()
    assert d["monitoring"] is True and d["notify_channel"] == "telegram" and d["notify_contact"] == "@team"
    # неизвестный канал → 422
    assert client.post(f"/repos/{rid}/monitoring",
                       json={"enabled": True, "channel": "carrier-pigeon", "contact": "x"}).status_code == 422
    # выключение — контакт не обязателен
    assert client.post(f"/repos/{rid}/monitoring", json={"enabled": False}).status_code == 200
    # отражается в /connected
    assert client.get("/repos/connected").json()[0]["scan_trigger"] == "pr"


def test_me_profile_fields(client):
    _login(client)
    d = client.get("/auth/me").json()
    assert d["email"] == "u@e.com" and "created_at" in d and "pdn_consent_at" in d and "github_login" in d


def test_domains_require_auth(client):
    assert client.get("/domains").status_code == 401
    assert client.post("/domains", json={"domain": "example.com"}).status_code == 401


def test_scan_isolation_between_users(client):
    _login(client, "a@e.com")
    client.post("/billing/dev/credit", json={"amount_kopecks": 300000})
    sid = client.post("/scans", json={"repo_url": "https://github.com/a/b"}).json()["id"]
    client.post("/auth/logout")
    _login(client, "b@e.com")
    # чужой скан не виден
    assert client.get(f"/scans/{sid}").status_code == 404
    assert client.get("/scans").json() == []
