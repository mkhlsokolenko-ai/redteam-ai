"""GitHub App: webhook pull_request → скан → блокирующий check_run; авто-PR с фиксом.

Разблокирует аддоны PR-гейт / авто-PR / мониторинг ОДНИМ куском. Активируется, когда в .env заданы
GITHUB_APP_ID / GITHUB_APP_PRIVATE_KEY / GITHUB_APP_WEBHOOK_SECRET (после регистрации App на github.com).
Без кредов POST /github/webhook отвечает 503 — прод не затронут.

Зависимости лёгкие: stdlib hmac (подпись) + PyJWT RS256 (app-JWT) + httpx (REST). Без githubkit.
Поток: webhook → verify sig → app-JWT → installation-token → check_run/PR.
"""
import hashlib
import hmac
import json
import logging
import time

import httpx
import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session as DbSession

from .config import settings
from .db import get_db

router = APIRouter(prefix="/github", tags=["github-app"])
GH = "https://api.github.com"
_H = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
_log = logging.getLogger("redteam.github")


def _repo_addons_by_name(db: DbSession, full_name: str) -> set:
    """Аддоны репо по full_name (owner/name) — вебхук не знает юзера, ищем по имени репо."""
    try:
        from .models import Repo, RepoAddon
        repo = db.scalar(select(Repo).where(Repo.full_name == full_name))
        if not repo:
            return set()
        return {a.addon_id for a in db.scalars(select(RepoAddon).where(RepoAddon.repo_id == repo.id)).all()}
    except Exception:
        _log.warning("[github addons] lookup FAIL %s", full_name, exc_info=True)
        return set()


def _notify_repo(db: DbSession, repo, findings: list, sha: str, full: str) -> None:
    """Диспатч результата push-скана в канал репо (email|telegram|webhook). Best-effort, вебхук не роняет."""
    from .models import User
    crit = sum(1 for f in findings if f.get("severity") == "critical")
    high = sum(1 for f in findings if f.get("severity") == "high")
    short = (sha or "")[:7]
    ch = repo.notify_channel or "email"
    contact = repo.notify_contact
    top = findings[:5]
    try:
        if ch == "telegram":
            u = db.get(User, repo.user_id)
            chat = contact or (u.telegram_chat_id if u else None)
            if chat:
                from . import telegram
                telegram.send(str(chat),
                              f"🛡 red-team.tech — push в {full} ({short})\n"
                              f"Находок: {len(findings)} · critical {crit} · high {high}\n"
                              + "\n".join(f"• {f.get('cls')} {f.get('file')}:{f.get('line')}" for f in top)
                              + "\nОтчёт: https://red-team.tech")
        elif ch == "webhook":
            if contact:
                httpx.post(contact, timeout=15, json={
                    "event": "push_scan", "repo": full, "commit": sha,
                    "total": len(findings), "critical": crit, "high": high,
                    "findings": [{"cls": f.get("cls"), "file": f.get("file"), "line": f.get("line"),
                                  "severity": f.get("severity")} for f in top]})
        else:                                            # email (дефолт)
            u = db.get(User, repo.user_id)
            to = contact or (u.email if u else None)
            if to:
                rows = "".join(f"<li><code>{f.get('cls')}</code> {f.get('file')}:{f.get('line')} — {f.get('severity')}</li>"
                               for f in top)
                html = (f"<p>Push в <b>{full}</b> (коммит <code>{short}</code>): найдено "
                        f"<b>{len(findings)}</b> уязвимостей — critical {crit}, high {high}.</p>"
                        f"<ul>{rows}</ul><p><a href='https://red-team.tech'>Полный отчёт →</a></p>")
                from . import emails
                emails.send(to, f"[red-team.tech] {len(findings)} находок в {full}", html)
    except Exception:
        _log.warning("[github push] notify FAIL repo=%s ch=%s", full, ch, exc_info=True)


def post_pr_comment(token: str, owner: str, repo: str, pr_number: int, body: str) -> None:
    """Комментарий к PR с находками/фиксами (аддон autopr — безопаснее авто-коммита в чужой код)."""
    httpx.post(f"{GH}/repos/{owner}/{repo}/issues/{pr_number}/comments",
               headers={**_H, "Authorization": f"token {token}"}, json={"body": body}, timeout=20)


def verify_signature(body: bytes, sig: str | None) -> bool:
    """X-Hub-Signature-256 = 'sha256=' + HMAC-SHA256(webhook_secret, body). Константное сравнение."""
    secret = settings.github_app_webhook_secret
    if not secret or not sig:
        return False
    mac = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + mac, sig)


def _pem() -> str:
    """PEM приватного ключа: принимаем и сырой PEM (с \\n или реальными переносами), и base64
    (одной строкой в .env — без проблем с многострочностью)."""
    raw = settings.github_app_private_key
    if "BEGIN" in raw:
        return raw.replace("\\n", "\n")
    try:
        import base64
        dec = base64.b64decode(raw).decode("utf-8", "ignore")
        if "BEGIN" in dec:
            return dec
    except Exception:
        pass
    return raw


def _app_jwt() -> str:
    now = int(time.time())
    return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": settings.github_app_id},
                      _pem(), algorithm="RS256")


def _installation_token(installation_id: int) -> str:
    r = httpx.post(f"{GH}/app/installations/{installation_id}/access_tokens",
                   headers={**_H, "Authorization": f"Bearer {_app_jwt()}"}, timeout=20)
    r.raise_for_status()
    return r.json()["token"]


def post_check_run(token: str, owner: str, repo: str, sha: str, conclusion: str,
                   title: str, summary: str) -> None:
    """Блокирующий статус на PR: conclusion=success|failure|neutral."""
    httpx.post(f"{GH}/repos/{owner}/{repo}/check-runs",
               headers={**_H, "Authorization": f"token {token}"},
               json={"name": "red-team.tech", "head_sha": sha, "status": "completed",
                     "conclusion": conclusion, "output": {"title": title, "summary": summary}}, timeout=20)


def open_fix_pr(token: str, owner: str, repo: str, base: str, head: str, title: str, body: str) -> dict:
    """Авто-PR с фиксом (ветка head → base). Ветку с патчем создаёт вызывающий."""
    r = httpx.post(f"{GH}/repos/{owner}/{repo}/pulls",
                   headers={**_H, "Authorization": f"token {token}"},
                   json={"title": title, "body": body, "head": head, "base": base}, timeout=20)
    return r.json()


def _build_sarif(findings: list) -> dict:
    """SARIF 2.1.0 из находок — для вкладки Security (code-scanning alerts) с файлом и строкой."""
    rules, results = {}, []
    for f in findings:
        rid = f.get("cls") or "issue"
        level = "error" if f.get("severity") in ("critical", "high") else "warning"
        rules.setdefault(rid, {"id": rid, "name": rid, "shortDescription": {"text": rid},
                               "defaultConfiguration": {"level": level}})
        results.append({"ruleId": rid, "level": level,
                        "message": {"text": "red-team.tech: " + rid + (" — " + f["teaser"][:160] if f.get("teaser") else "")},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": (f.get("file") or "").lstrip("/")},
                            "region": {"startLine": f.get("line") or 1}}}]})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "red-team.tech", "informationUri": "https://red-team.tech",
                      "rules": list(rules.values())}}, "results": results}]}


def post_sarif(token: str, owner: str, repo: str, sha: str, ref: str, sarif: dict) -> None:
    """Загрузить SARIF в code-scanning (вкладка Security). Требует permission App `security_events: write`."""
    import base64
    import gzip
    packed = base64.b64encode(gzip.compress(json.dumps(sarif).encode())).decode()
    r = httpx.post(f"{GH}/repos/{owner}/{repo}/code-scanning/sarifs",
                   headers={**_H, "Authorization": f"token {token}"},
                   json={"commit_sha": sha, "ref": ref, "sarif": packed}, timeout=30)
    r.raise_for_status()


@router.post("/webhook")
async def webhook(request: Request, x_github_event: str = Header(default=""),
                  x_hub_signature_256: str = Header(default=""), db: DbSession = Depends(get_db)):
    """Вебхук GitHub App: pull_request → скан head-PR → check_run (blocking по аддону gate) + autopr-комментарий."""
    if not settings.github_app_enabled:
        raise HTTPException(status_code=503, detail="GitHub App не настроен")
    body = await request.body()
    if not verify_signature(body, x_hub_signature_256):
        raise HTTPException(status_code=401, detail="Неверная подпись")
    payload = json.loads(body or b"{}")
    if x_github_event == "ping":
        return {"ok": True, "pong": True}
    if x_github_event == "pull_request" and payload.get("action") in ("opened", "synchronize", "reopened"):
        try:
            inst = payload["installation"]["id"]
            repo = payload["repository"]
            owner, name = repo["owner"]["login"], repo["name"]
            full = f"{owner}/{name}"
            sha = payload["pull_request"]["head"]["sha"]
            pr_num = payload["pull_request"]["number"]
            token = _installation_token(inst)
            addons = _repo_addons_by_name(db, full)
            from . import gpu_client
            # приват-репо клонируем с installation-токеном; loc — реальная оценка
            loc = gpu_client.estimate_loc(repo["clone_url"], token)
            res = gpu_client.run_scan(repo["clone_url"], "fast", loc, token,
                                      pii=("pdn" in addons), secrets=("secrets" in addons))
            findings = res.get("findings", [])
            crit = sum(1 for f in findings if f.get("severity") == "critical")
            # check_run: аддон gate → БЛОКИРУЮЩИЙ (failure на critical); без аддона → информационный (neutral)
            if "gate" in addons:
                concl = "failure" if crit else ("neutral" if findings else "success")
            else:
                concl = "neutral"
            post_check_run(token, owner, name, sha, concl,
                           f"Найдено уязвимостей: {len(findings)} (критичных: {crit})",
                           f"Оценка {res.get('grade', '?')}. Полный отчёт — на red-team.tech."
                           + ("" if "gate" in addons else " (информационно; включите аддон «gate» для блокировки PR)"))
            # findings-комментарий ПО УМОЛЧАНИЮ (не за аддоном); autopr добавляет фикс-промпты
            if findings:
                lines = [f"### 🛡 red-team.tech — {len(findings)} находок (critical: {crit})\n"]
                for f in findings[:15]:
                    mark = "🔴" if f.get("severity") in ("critical", "high") else "🟠"
                    lines.append(f"- {mark} **{f.get('cls')}** `{f.get('file')}:{f.get('line')}` — {f.get('teaser','')[:120]}")
                    if "autopr" in addons and f.get("fixPrompt"):
                        lines.append(f"  - 🔧 фикс-промпт: `{f['fixPrompt'][:200]}`")
                lines.append("\n_Находки также во вкладке **Security**. Полный отчёт с PoC — на [red-team.tech](https://red-team.tech)._")
                try:
                    post_pr_comment(token, owner, name, pr_num, "\n".join(lines))
                except Exception:
                    _log.warning("[github] PR-комментарий не отправлен", exc_info=True)
                # SARIF → вкладка Security (best-effort; нужен permission App security_events: write)
                try:
                    post_sarif(token, owner, name, sha, f"refs/pull/{pr_num}/head", _build_sarif(findings))
                except Exception:
                    _log.warning("[github] SARIF не загружен (нужен permission security_events)", exc_info=True)
            _log.info("[github webhook] PR %s#%s: %d находок, gate=%s autopr=%s",
                      full, pr_num, len(findings), "gate" in addons, "autopr" in addons)
        except Exception:
            _log.exception("[github webhook] FAIL event=%s", x_github_event)
    # push → мониторинг: скан HEAD дефолт-ветки трекаемого репо (scan_trigger=push) → уведомление в канал
    if x_github_event == "push":
        try:
            from .models import Repo
            repo = payload["repository"]
            full = repo["full_name"]
            if payload.get("ref") != "refs/heads/" + repo.get("default_branch", "main"):
                return {"ok": True, "skipped": "not-default-branch"}     # не дефолт-ветка → игнор
            rec = db.scalar(select(Repo).where(Repo.full_name == full,
                                               Repo.monitoring.is_(True), Repo.scan_trigger == "push"))
            if rec is None:
                return {"ok": True, "skipped": "not-monitored"}          # репо не на push-мониторинге
            token = _installation_token(payload["installation"]["id"])
            addons = _repo_addons_by_name(db, full)
            from . import gpu_client
            loc = gpu_client.estimate_loc(repo["clone_url"], token)
            res = gpu_client.run_scan(repo["clone_url"], "fast", loc, token,
                                      pii=("pdn" in addons), secrets=("secrets" in addons))
            findings = res.get("findings", [])
            sha = payload.get("after", "")
            if findings:
                _notify_repo(db, rec, findings, sha, full)
            _log.info("[github push] %s @%s: %d находок, notify=%s", full, sha[:7], len(findings), rec.notify_channel)
        except Exception:
            _log.exception("[github webhook] push FAIL")
    return {"ok": True}
