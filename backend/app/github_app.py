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
import time

import httpx
import jwt
from fastapi import APIRouter, Header, HTTPException, Request

from .config import settings

router = APIRouter(prefix="/github", tags=["github-app"])
GH = "https://api.github.com"
_H = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}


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


@router.post("/webhook")
async def webhook(request: Request, x_github_event: str = Header(default=""),
                  x_hub_signature_256: str = Header(default="")):
    """Вебхук GitHub App. Проверяет подпись; на pull_request → скан head → блокирующий check_run."""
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
            sha = payload["pull_request"]["head"]["sha"]
            token = _installation_token(inst)
            from . import gpu_client
            res = gpu_client.run_scan(repo["clone_url"], "fast", 0)
            findings = res.get("findings", [])
            crit = sum(1 for f in findings if f.get("severity") == "critical")
            concl = "failure" if crit else ("neutral" if findings else "success")
            post_check_run(token, owner, name, sha, concl,
                           f"Найдено уязвимостей: {len(findings)} (критичных: {crit})",
                           f"Оценка {res.get('grade', '?')}. Полный отчёт — на red-team.tech.")
        except Exception as e:
            print(f"[github-app webhook error] {e}")
    return {"ok": True}
