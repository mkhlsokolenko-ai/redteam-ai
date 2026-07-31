#!/usr/bin/env python3
"""
Red Team AI — отбор кандидатов для ДИСТИЛЛЯЦИИ Стратегом-32B (recall-gap).

Задача (2026-07-30): recall Гончей v3.1.1 = потолок (precision 0.7-1.0, recall
0.23-0.46 на тонких). Скрап исчерпан. Рычаг = дистилляция: Стратег-32B (умнее
regex) размечает файлы, которые строгий детектор ПРОПУСКАЕТ, → больше+разнообразнее
положительных примеров → Гончая учит recall.

ЛОГИКА recall-gap: берём файл, где СЛАБЫЙ сигнал класса есть (широкий regex —
импорт/ключевое слово/API), НО строгий `coverage_scan.det_*` вернул False. Это
ровно то, что Гончая сейчас не видит. Стратег судит, реально ли класс присутствует.

Выход: data/distill/candidates_distill.jsonl — {sha, file_path, weak_class, code,
repo, language}. Дедуп по content_sha256 (между собой + против surface-корпуса).

Запуск: py tools/distill/select_candidates.py [--cap-hungry 800 --cap-mid 500 --cap-lo 400]
"""
from __future__ import annotations
import argparse, glob, json, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis"))
import coverage_scan as cs  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
POOL = str(ROOT / "data" / "scraped" / "files*.jsonl")
CORPUS = [ROOT / "data" / "training" / "surface_train.jsonl",
          ROOT / "data" / "training" / "surface_val.jsonl"]
OUT = ROOT / "data" / "distill" / "candidates_distill.jsonl"

def rx(p): return re.compile(p, re.I)

# СЛАБЫЕ сигнатуры (шире строгих det_): «класс где-то рядом». Ключ → (weak_rx, строгий det).
# Кандидат = weak.search(code) AND NOT strict(rec). Только целевые (recall<0.5) классы.
WEAK = {
    # c3: любой AWS/S3/IAM/Azure-storage контекст (строгий требует public-read ACL / wildcard IAM)
    "c3_cloud_misconfig": (rx(r"(boto3|aws-sdk|@aws-sdk|S3Client|PutObject|putObject|BucketPolicy|"
                              r"IamPolicy|iam\.|PolicyDocument|BlockPublicAccess|s3\.upload|createBucket|"
                              r"BlobServiceClient|azure-storage|StorageSharedKey|gcs|@google-cloud/storage)"),
                           cs.det_cloud_misconfig),
    # b8: агентный exec/tool ИЛИ sandbox-контекст (строгий требует break+agent)
    "b8_sandbox_escape": (rx(r"(vm2|isolated-vm|node:vm|\bvm\.runIn|child_process|subprocess|pyodide|"
                             r"docker\.|dockerode|nsjail|firejail|exec_code|code_interpreter|run_code|"
                             r"eval_python|PythonREPL|ShellTool|sandbox)"),
                          cs.det_sandbox_escape),
    # d4: LLM-вызов ИЛИ danger-sink (строгий требует ОБА в одном файле)
    "d4_insecure_output": (rx(r"(chat\.completions\.create|\.invoke\(|generateText|messages\.create|"
                              r"ChatOpenAI|llm\(|completion\()"),
                           cs.det_insecure_output),
    # d5: system-роль промпт рядом с любым env/secret (строгий — узкое окно 300)
    "d5_sysprompt_leak": (rx(r"(role['\"]?\s*[:=]\s*['\"]system|systemPrompt|system_prompt|"
                             r"SYSTEM_PROMPT|\.system\s*[:=])"),
                          cs.det_sysprompt_leak),
    # b5: промпт из шаблона с интерполяцией ввода
    "b5_prompt_injection": (rx(r"(PromptTemplate|ChatPromptTemplate|f['\"][^'\"]*\{[^}]*(input|query|"
                               r"user|message)[^}]*\}[^'\"]*(prompt|instruction)|`[^`]*\$\{[^}]*"
                               r"(input|user|query|message)[^}]*\}[^`]*(prompt|system))"),
                            cs.det_prompt_injection),
    # a5: exec/spawn/system (строгий требует ввод в аргументе)
    "a5_cmdi": (rx(r"(child_process|\bexec\(|execSync|spawn\(|os\.system|subprocess\.(run|call|Popen)|"
                   r"Runtime\.getRuntime|shell_exec|popen)"),
                cs.det_cmdi if hasattr(cs, "det_cmdi") else (lambda r: bool(cs.RX_CMDI.search(r["content_redacted"])))),
    # b2_idor: id из запроса + доступ к записи (строгий узкий)
    "b2_idor": (rx(r"(req\.(params|query|body)\.\w*id|request\.(args|json).{0,30}id|params\.id|"
                   r"\.findById\(|\.findOne\(|where.{0,40}(userId|user_id|ownerId))"),
                lambda r: bool(cs.RX_IDOR.search(r["content_redacted"]) or cs.RX_SUPA_EQ_CLIENT.search(r["content_redacted"]))),
    # a3: SQL с интерполяцией/конкатенацией
    "a3_sqli": (rx(r"(SELECT|INSERT|UPDATE|DELETE).{0,60}(\$\{|\+\s*\w+|%s|f['\"]|format\(|\|\|)|"
                   r"(query|execute)\s*\(\s*(`|f['\"]|['\"][^'\"]*['\"]\s*\+)"),
                lambda r: r["language"] in ("typescript","javascript","tsx","jsx","python") and bool(cs.RX_SQLI.search(r["content_redacted"]))),
    # c5: share-поверхность (строгий исключает noindex — берём обе, Стратег судит crawl-защиту)
    "c5_public_share": (rx(r"(share[_-]?token|shareId|share_id|shared_?link|share_?url|createShareLink|"
                           r"getShareBy|/share/|/embed/)"),
                        cs.det_public_share),
    # d2: исходящий запрос с вводом (строгий узкий)
    "d2_ssrf": (rx(r"(fetch\(|axios\.(get|post|request)|requests\.(get|post)|httpx\.|urlopen|http\.get)"
                   r"[\s\S]{0,60}(req\.|request\.|params|query|body|searchParams|url)"),
                cs.det_ssrf),
    # b3: service_role / admin-ключ в клиентском/фронт-контексте
    "b3_service_role_client": (rx(r"(service_role|SERVICE_ROLE|serviceRole|supabaseAdmin|createClient.{0,60}"
                                  r"(SERVICE_ROLE|service_role)|NEXT_PUBLIC.{0,30}SERVICE)"),
                               cs.det_service_role_client),
}

# приоритет капов: самые голодные по recall
HUNGRY = {"c3_cloud_misconfig", "b8_sandbox_escape", "d4_insecure_output", "d5_sysprompt_leak"}
MID = {"b5_prompt_injection", "a5_cmdi", "b3_service_role_client", "c5_public_share"}
# остальное (b2_idor, a3, d2) = LO


def load_seen():
    seen = set()
    for p in CORPUS:
        if not p.exists():
            continue
        with open(p, encoding="utf-8") as f:
            for line in f:
                try:
                    obj = json.loads(line)
                except Exception:
                    continue
                # код в user-сообщении; хэшируем нормализованный контент
                for m in obj.get("messages", []):
                    if m.get("role") == "user":
                        seen.add(hash(m.get("content", "")[:4000]))
    return seen


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cap-hungry", type=int, default=800)
    ap.add_argument("--cap-mid", type=int, default=500)
    ap.add_argument("--cap-lo", type=int, default=400)
    ap.add_argument("--max-size", type=int, default=12000, help="макс. размер файла (символов)")
    ap.add_argument("--out", default=str(OUT),
                    help="выходной jsonl (дефолт=candidates_distill; Кольцо-1 → candidates_ring1)")
    args = ap.parse_args()
    out_path = Path(args.out)

    def cap_for(cls):
        return args.cap_hungry if cls in HUNGRY else args.cap_mid if cls in MID else args.cap_lo

    seen = load_seen()
    print(f"[select] уже в корпусе (user-хэшей): {len(seen)}", file=sys.stderr)

    kept = {c: [] for c in WEAK}
    kept_sha = set()
    scanned = 0
    for shard in sorted(glob.glob(POOL)):
        with open(shard, encoding="utf-8") as f:
            for line in f:
                scanned += 1
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                code = rec.get("content_redacted", "")
                if not code or len(code) > args.max_size:
                    continue
                sha = rec.get("content_sha256", "")
                if sha in kept_sha:
                    continue
                if hash(code[:4000]) in seen:
                    continue
                for cls, (weak, strict) in WEAK.items():
                    if len(kept[cls]) >= cap_for(cls):
                        continue
                    if not weak.search(code):
                        continue
                    try:
                        if strict(rec):        # строгий уже ловит → НЕ recall-gap, пропуск
                            continue
                    except Exception:
                        continue
                    kept[cls].append({
                        "sha": sha, "file_path": rec.get("file_path", ""),
                        "weak_class": cls, "repo": rec.get("repo", ""),
                        "language": rec.get("language", ""), "code": code,
                    })
                    kept_sha.add(sha)
                    break   # один кандидат — один класс (по первому слабому сигналу)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    total = 0
    with open(out_path, "w", encoding="utf-8") as w:
        for cls in sorted(kept, key=lambda c: -len(kept[c])):
            for r in kept[cls]:
                w.write(json.dumps(r, ensure_ascii=False) + "\n")
                total += 1
    print(f"[select] просканировано {scanned}, отобрано {total} кандидатов → {out_path}", file=sys.stderr)
    for cls in sorted(kept, key=lambda c: -len(kept[c])):
        print(f"  {cls:28s} {len(kept[cls]):5d}", file=sys.stderr)


if __name__ == "__main__":
    main()
