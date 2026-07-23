#!/usr/bin/env python3
"""
Red Team AI — автономный LLM-триаж-раннер (RouterAI / OpenAI-совместимый).

Путь B из плана: превращает кандидатов детектора в РАЗМЕЧЕННЫЕ примеры автономно,
без ходов ассистента. Читает ключ ИЗ ОКРУЖЕНИЯ (не из кода/скана), гоняет каждого
кандидата через LLM с триаж-контрактом, пишет вердикты в data/labeled/triaged.jsonl.

Ключ/эндпоинт (задать в окружении — PowerShell):
  $env:ROUTERAI_API_KEY  = "<твой ключ RouterAI>"
  $env:ROUTERAI_BASE_URL = "https://routerai.ru/api/v1"   # если иной — поправь
  $env:ROUTERAI_MODEL    = "openai/gpt-4o-mini"           # или доступная у RouterAI модель

Запуск:
  py tools/analysis/triage_runner.py --class b2c --limit 200 --max-per-repo 2
  py tools/analysis/triage_runner.py --class d2  --limit 100     # SSRF pre-filter

Резюмируемость: уже размеченные (repo, file, class) пропускаются. Безопасно
перезапускать после сна/обрыва.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "analysis"))
from triage_extract import CLASSES, stable_files  # noqa: E402  (единый источник детекторов)

LABELED = ROOT / "data" / "labeled" / "triaged.jsonl"
LABELED.parent.mkdir(parents=True, exist_ok=True)
MAX_CHARS = 2600

API_KEY = os.environ.get("ROUTERAI_API_KEY", "")
BASE_URL = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "openai/gpt-4o-mini")

SYSTEM = (
    "Ты — старший AppSec-инженер, триажируешь кандидатов уязвимостей из статического "
    "сканера vibe-coded приложений. Тебе дают класс-кандидат и фрагмент кода. Определи, "
    "реальная это уязвимость или false positive. Отвечай СТРОГО одним JSON-объектом без "
    "markdown: {\"verdict\":\"REAL|FP|UNCERTAIN\",\"severity\":\"critical|high|medium|low|na\","
    "\"justification\":\"<кратко на русском>\",\"fix_hint\":\"<кратко>\"}. "
    "REAL — только если из кода видно эксплуатируемую проблему данного класса; "
    "легитимно-публичные роуты (OAuth-callback, logout, публичный контент, RSS) = FP."
)

CLASS_DESC = {
    "b2c": "Broken access control: route handler без серверной проверки авторизации.",
    "d2": "SSRF: пользовательский ввод формирует URL/хост исходящего запроса.",
    "b3": "service_role-ключ достижим из клиентского кода (обход RLS).",
    "b2": "IDOR: доступ к объекту по id из запроса без проверки владельца.",
    "d3": "RAG data poisoning: неаутентифицированный ingest документов в vector-store.",
    "d4": "Insecure output handling: вывод LLM попадает в опасный sink.",
    # C-ветка: детектор ловит ЛЮБОЙ egress-вызов. Заострение — vuln ТОЛЬКО при утечке данных.
    "c1": ("Data egress через external embedding API. REAL — только если во внешний "
           "embedding-провайдер (OpenAI/Voyage/Cohere) уходят ЧУВСТВИТЕЛЬНЫЕ/пользовательские/"
           "PII/документные данные (нарушение периметра, ФЗ-152/КИИ). FP — если эмбеддится "
           "неконфиденциальный/публичный контент, или провайдер локальный/self-hosted."),
    "c2": ("Data egress в облачную vector-DB (Pinecone/Weaviate cloud). REAL — только если "
           "наружу уходят СЫРЫЕ чанки/текст/PII пользователей (данные покидают периметр). "
           "FP — публичный/неконфиденциальный контент или self-hosted vector-DB (pgvector)."),
    "c3": ("Cloud misconfig: публичный S3 ACL / широкий IAM (*:*) / connection-string в клиенте. "
           "REAL — если реально открывает доступ наружу к приватным данным. FP — public-read для "
           "заведомо публичных ассетов (картинки, статика)."),
    "d5": ("System-prompt leak: секрет/ключ/env в system-промпте LLM. REAL — если в system-роль "
           "вклеены реальные секреты/ключи. FP — плейсхолдеры или несекретные инструкции."),
    "b5": ("Prompt injection: недоверенный ввод вклеивается в промпт LLM. REAL — если "
           "пользовательский ввод попадает в system-промпт или склеивается с инструкциями без "
           "разделения/санитизации (перехват инструкций, кража system-промпта). FP — фиксированный "
           "system-промпт, ввод только в user-роли, или есть явное разделение/фильтрация."),
    "b7": ("Excessive agency / tool abuse: определения инструментов LLM-агента. REAL — если "
           "инструмент даёт опасную способность (выполнение кода/shell, произвольный HTTP/SSRF, "
           "доступ к файлам/БД) без allowlist/подтверждения/ограничений. FP — read-only или "
           "узко-ограниченные инструменты, безопасные утилиты."),
    "b1": ("Missing RLS: Supabase-миграция создаёт таблицу без ENABLE ROW LEVEL SECURITY / политик. "
           "REAL — таблица с пользовательскими/чувствительными данными доступна мимо авторизации "
           "(с anon-ключом на клиенте). FP — служебная/справочная/публичная таблица, либо RLS "
           "включён отдельным statement/файлом."),
    "a3": ("SQL injection: пользовательский ввод попадает в SQL-запрос без параметризации "
           "(конкатенация/f-string/шаблон). REAL — ввод из запроса/параметра склеивается в SQL. "
           "FP — параметризованный запрос ($1/?/prepared), константы, ORM."),
    "a5": ("Command injection: пользовательский ввод в shell-команду (exec/system/subprocess "
           "shell=True с интерполяцией). REAL — ввод интерполируется в команду. FP — execFile/"
           "subprocess со списком аргументов (shell=False), валидация, константы."),
}


def already_labeled() -> set[tuple]:
    seen = set()
    if LABELED.exists():
        for line in LABELED.open(encoding="utf-8"):
            try:
                r = json.loads(line)
                seen.add((r["repo"], r["file_path"], r["class"]))
            except Exception:
                pass
    return seen


def candidates(cls: str, limit: int, max_per_repo: int, seen: set):
    det, _ = CLASSES[cls]
    class_full = {"b2c": "b2c_route_no_auth", "d2": "d2_ssrf", "b3": "b3_service_role_client",
                  "b2": "b2_idor", "d3": "d3_rag_ingest", "d4": "d4_insecure_output",
                  "c1": "c1_embed_egress", "c2": "c2_vector_egress",
                  "c3": "c3_cloud_misconfig", "d5": "d5_sysprompt_leak",
                  "b5": "b5_prompt_injection", "b7": "b7_agent_tools",
                  "b1": "b1_missing_rls", "a3": "a3_sqli", "a5": "a5_cmdi"}[cls]
    per_repo, out = {}, []
    for f in stable_files():
        for line in open(f, encoding="utf-8"):
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if not det(rec):
                continue
            key = (rec["repo"], rec["file_path"], class_full)
            if key in seen or per_repo.get(rec["repo"], 0) >= max_per_repo:
                continue
            per_repo[rec["repo"]] = per_repo.get(rec["repo"], 0) + 1
            out.append((rec, class_full))
            if len(out) >= limit:
                return out
    return out


def call_llm(code: str, cls: str, retries: int = 3) -> dict | None:
    payload = json.dumps({
        "model": MODEL,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": f"Класс: {CLASS_DESC.get(cls, cls)}\n\nКод:\n{code[:MAX_CHARS]}"},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}/chat/completions", data=payload,
        headers={"Authorization": f"Bearer {API_KEY}", "Content-Type": "application/json"},
    )
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            content = data["choices"][0]["message"]["content"].strip()
            if content.startswith("```"):
                content = content.strip("`").split("\n", 1)[-1].rsplit("```", 1)[0]
            return json.loads(content[content.find("{"): content.rfind("}") + 1])
        except (urllib.error.URLError, KeyError, json.JSONDecodeError, TimeoutError) as e:
            print(f"  ! LLM error (try {attempt+1}): {str(e)[:120]}", file=sys.stderr)
            time.sleep(2.0 * (attempt + 1))
    return None


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--class", dest="cls", required=True, choices=sorted(CLASS_DESC))
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("--max-per-repo", type=int, default=2)
    ap.add_argument("--sleep", type=float, default=0.6)
    args = ap.parse_args()

    if not API_KEY:
        raise SystemExit("Нет ROUTERAI_API_KEY в окружении. Задай:  "
                         "$env:ROUTERAI_API_KEY = \"<ключ>\"")

    seen = already_labeled()
    cands = candidates(args.cls, args.limit, args.max_per_repo, seen)
    print(f"class={args.cls} model={MODEL} base={BASE_URL}\n"
          f"кандидатов к триажу: {len(cands)} (уже размечено: {len(seen)})")

    out = LABELED.open("a", encoding="utf-8")
    done = {"REAL": 0, "FP": 0, "UNCERTAIN": 0, "err": 0}
    for i, (rec, class_full) in enumerate(cands, 1):
        v = call_llm(rec["content_redacted"], args.cls)
        if not v:
            done["err"] += 1
            continue
        verdict = str(v.get("verdict", "UNCERTAIN")).upper()
        lab = "vulnerable" if verdict == "REAL" else ("safe" if verdict == "FP" else "uncertain")
        out.write(json.dumps({
            "repo": rec["repo"], "file_path": rec["file_path"], "class": class_full,
            "label": lab, "verdict": verdict, "severity": v.get("severity", "na"),
            "justification": v.get("justification", ""), "fix_hint": v.get("fix_hint", ""),
            "triage": f"routerai:{MODEL}",
        }, ensure_ascii=False) + "\n")
        out.flush()
        done[verdict if verdict in done else "UNCERTAIN"] = done.get(verdict, 0) + 1
        if i % 20 == 0:
            print(f"  [{i}/{len(cands)}] REAL={done['REAL']} FP={done['FP']} "
                  f"UNC={done['UNCERTAIN']} err={done['err']}")
        time.sleep(args.sleep)
    out.close()
    print(f"\n== DONE: {done} | labeled file: {LABELED} ==")


if __name__ == "__main__":
    main()
