#!/usr/bin/env python3
"""Гейт изоляции песочниц/агентов (b8_sandbox_escape + grep опасных флагов AI-агентов).

Мотивация: побег Claude Cowork (CVE-2026-46331 pedit-COW) стал компрометом SSH-ключей ТОЛЬКО из-за
опасной конфигурации песочницы — VirtioFS смонтировал ФС хоста целиком на запись + включённые
user namespaces. Ядро не чиним, но эту КОНФИГУ ловим статически (grep-слой, 0 VRAM) →
кандидаты для триажа Экзекьютером.

Улучшения #1–#6:
  #1 blast-radius: комбо broad_rw_mount + (isolation_off|privileged|host_namespace) в одном файле
     → синтетическая находка escape_chain (critical) — точный отпечаток Cowork.
  #2 секрет-достижимость: широкий mount источника $HOME/~//root//home → ssh/aws-ключи достижимы → escalate.
  #3 расширенный IaC: k8s (hostPath/privileged/runAsUser:0/allowPrivilegeEscalation), systemd-юниты,
     devcontainer runArgs, Vagrant/Terraform.
  #6 egress: конфига с сетью (ports/hostNetwork/network!=none) + широкий mount → exfil_capable.

Классы: b8_sandbox_escape (tag = сигнатура). CLI:
  python tools/audit/isolation_gate.py <repo_dir> [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict

# .json СУЖЕН до devcontainer.json (isolation-релевантный) — раньше матчил ЛЮБОЙ .json,
# включая датасеты/токенизаторы → FP «sensitive_mount» на строках-токенах (.aws) в data-файлах.
TARGET_RE = re.compile(r"(dockerfile|docker-compose.*\.ya?ml|compose\.ya?ml|\.ya?ml|\.toml|\.env|\.sh|"
                       r"devcontainer\.json|\.hcl|\.tf|Vagrantfile|\.conf|\.service|sysctl.*\.conf)$", re.I)
SKIP_DIR = ("/.git", "node_modules", "/vendor", "/dist", "/.next", "/build")
# data-файлы/датасеты/бенч — НЕ инфра-конфиги (токены словаря/семплы ≠ реальный mount).
_DATA_MARK = ("/data/", "/audit/", "/bench/", "/sandbox/", "tokenizer", "_negs", "_seeds",
              "heldout", "holdout", "mutant_gen", "/.venv", "/venv/")

# источники широкого mount = корни, где лежат секреты пользователя (kill-chain #2)
_SECRET_ROOT_RE = re.compile(r"""["']?(/|~|\$\{?HOME\}?|/root|/home|/Users)["']?\s*:""")

# (tag, human, severity, regex)
SIGS = [
    ("broad_rw_mount", "монтирование ФС хоста целиком/широко на запись (как VirtioFS в Cowork)", "high",
     re.compile(r"""(-v\s+["']?(/|\$?\{?HOME\}?|~|/Users|/home|/root)["']?\s*:\s*[^:\s]+(?!:ro)|"""
                r"""(?:^|\s|-\s+)["']?(/|\$\{?HOME\}?|~|/Users|/root)["']?\s*:\s*/[^:\n]*(?::rw)?\s*$|"""
                r"""hostPath:\s*\n?\s*path:\s*["']?(/|/Users|/home|/root|\$HOME)["']?)""", re.M | re.I)),
    # .env УБРАН: env_file/${VAR:?set in .env}/environment — обычная передача секретов, НЕ escape (флудил b8 FP).
    # Реальный sandbox-escape = монтирование host-секретов (ssh/aws/kube/docker.sock), их и ловим.
    ("sensitive_mount", "монтирование секретов хоста в песочницу (ssh/aws/kube/gnupg/docker.sock)", "high",
     re.compile(r"""(\.ssh|\.aws|\.kube|\.gnupg|\.docker/config|id_rsa|/var/run/docker\.sock|docker\.sock)\b""", re.I)),
    ("privileged", "привилегированный контейнер (полный доступ к устройствам хоста)", "high",
     re.compile(r"""(privileged:\s*true|--privileged\b|"privileged"\s*:\s*true)""", re.I)),
    ("host_namespace", "общие namespaces с хостом (network/pid/ipc=host)", "medium",
     re.compile(r"""(network_mode:\s*["']?host|--net(?:work)?=host|(?:pid|ipc):\s*["']?host|"""
                r"""hostNetwork:\s*true|hostPID:\s*true|hostIPC:\s*true|--pid=host|--ipc=host)""", re.I)),
    ("dangerous_caps", "опасные Linux-capabilities (SYS_ADMIN/ALL)", "high",
     re.compile(r"""(cap_add:.*(SYS_ADMIN|ALL)|--cap-add[=\s]+["']?(SYS_ADMIN|ALL)|add:\s*\[?["']?(SYS_ADMIN|ALL))""",
                re.I | re.S)),
    ("isolation_off", "отключённая изоляция (seccomp/apparmor unconfined, userns=host, unpriv userns)", "medium",
     re.compile(r"""(seccomp[=:]\s*["']?unconfined|apparmor[=:]\s*["']?unconfined|--userns=host|"""
                r"""seccompProfile:\s*\n?\s*type:\s*Unconfined|unprivileged_userns_clone\s*=\s*1)""", re.I)),
    # #3 расширенный IaC: root-юзер, эскалация привилегий, systemd RW/ProtectHome
    ("root_container", "контейнер под root/эскалация привилегий (runAsUser:0, allowPrivilegeEscalation)", "medium",
     re.compile(r"""(runAsUser:\s*0|allowPrivilegeEscalation:\s*true|--user[=\s]+0(:0)?\b|USER\s+root\b)""", re.I)),
    ("systemd_weak", "слабая изоляция systemd-юнита (ReadWritePaths=/, ProtectHome=no, NoNewPrivileges=no)", "high",
     re.compile(r"""(ReadWritePaths\s*=\s*/\s*$|ProtectHome\s*=\s*(no|false)|ProtectSystem\s*=\s*(no|false)|"""
                r"""NoNewPrivileges\s*=\s*(no|false)|PrivateTmp\s*=\s*(no|false))""", re.I | re.M)),
    # #6 сеть (для оценки exfil-способности в связке с mount)
    ("network_access", "песочница с сетевым доступом (порты/hostNetwork/сеть не none)", "info",
     re.compile(r"""(ports:\s*(\n|\[)|EXPOSE\s+\d|hostNetwork:\s*true|network_mode:\s*["']?(?!none)\w|--net(?:work)?=(?!none)\w)""",
                re.I)),
    # grep опасных флагов AI-агентов — РАСШИРЕН
    ("agent_bypass", "обход подтверждений/песочницы AI-агента (bypass/skip-permissions/yolo/full-access)", "high",
     re.compile(r"""(bypassPermissions|allowDangerouslySkipPermissions|--dangerously-skip-permissions|"""
                r"""dangerouslySkip\w*|"?autoApprove"?\s*[:=]\s*true|--yolo\b|"?yolo"?\s*[:=]\s*true|"""
                r"""skip[_-]?permissions?\s*[:=]\s*true|no[_-]?confirm\s*[:=]\s*true|"""
                r"""disable[_-]?sandbox\s*[:=]\s*true|"?sandbox"?\s*[:=]\s*(false|"none")|"""
                r"""allow[_-]?(all|dangerous|arbitrary)\w*\s*[:=]\s*true|--no-sandbox\b|"""
                r"""unrestricted\s*[:=]\s*true|full[_-]?access\s*[:=]\s*true)""", re.I)),
]
_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def scan_file(path: str, rel: str) -> list[dict]:
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except Exception:
        return []
    lines = text.splitlines()
    out = []
    for tag, human, sev, rx in SIGS:
        for m in rx.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            snippet = (lines[line_no - 1].strip() if line_no - 1 < len(lines) else m.group(0)).strip()[:160]
            # #2 секрет-достижимость: широкий mount из HOME-корня → ssh/aws достижимы → escalate
            f_sev, f_tag = sev, tag
            if tag == "broad_rw_mount" and _SECRET_ROOT_RE.search(snippet):
                f_sev = "critical"
                out.append({"cls": "b8_sandbox_escape", "tag": "secret_reachable", "severity": "critical",
                            "file": rel, "line": line_no, "sink": snippet,
                            "why": "широкий RW-mount из HOME/root — ssh/aws-ключи хоста достижимы и записываемы из песочницы"})
            out.append({"cls": "b8_sandbox_escape", "tag": f_tag, "severity": f_sev,
                        "file": rel, "line": line_no, "sink": snippet, "why": human})
    return out


def scan_repo(repo_dir: str) -> dict:
    cands = []
    for root, _d, files in os.walk(repo_dir):
        if any(s in root for s in SKIP_DIR):
            continue
        for fn in files:
            if TARGET_RE.search(fn):
                fp = os.path.join(root, fn)
                fl = "/" + os.path.relpath(fp, repo_dir).replace("\\", "/").lower()
                if any(m in fl for m in _DATA_MARK):
                    continue                                # датасет/бенч/токенизатор — не инфра-конфиг
                cands.append(fp)
    findings = []
    for path in cands:
        findings.extend(scan_file(path, os.path.relpath(path, repo_dir)))
    # дедуп по (file,line,tag)
    seen, uniq = set(), []
    for f in findings:
        k = (f["file"], f["line"], f["tag"])
        if k not in seen:
            seen.add(k); uniq.append(f)

    # #1 blast-radius + #6 egress: анализ комбинаций в пределах файла
    by_file = defaultdict(set)
    for f in uniq:
        by_file[f["file"]].add(f["tag"])
    escalate = {"broad_rw_mount", "secret_reachable"}
    weaken = {"isolation_off", "privileged", "host_namespace", "dangerous_caps", "root_container", "systemd_weak"}
    chains = []
    for file, tags in by_file.items():
        if (tags & escalate) and (tags & weaken):
            reasons = sorted((tags & escalate) | (tags & weaken))
            chains.append({"cls": "b8_sandbox_escape", "tag": "escape_chain", "severity": "critical",
                           "file": file, "line": 0, "sink": " + ".join(reasons),
                           "why": "цепочка побега: широкий RW-mount + отключённая изоляция/привилегии в одной песочнице "
                                  "(отпечаток Cowork — kernel-баг → root → хост)"})
        if (tags & (escalate | {"sensitive_mount"})) and "network_access" in tags:
            chains.append({"cls": "b8_sandbox_escape", "tag": "exfil_capable", "severity": "high",
                           "file": file, "line": 0, "sink": "mount+network",
                           "why": "песочница монтирует хост/секреты И имеет сетевой доступ — маршрут эксфильтрации (нет no-egress)"})
    uniq.extend(chains)

    uniq.sort(key=lambda f: -_SEV_RANK.get(f["severity"], 0))
    return {"candidates": uniq, "summary": dict(Counter(f["tag"] for f in uniq)),
            "by_severity": dict(Counter(f["severity"] for f in uniq)), "total": len(uniq)}


def triage_prompt(c: dict) -> str:
    return (f"Кандидат изоляции песочницы/агента [{c['severity']}] ({c['tag']}) в {c['file']}:{c['line']}:\n"
            f"  строка: {c['sink']}\n  почему опасно: {c['why']}\n"
            "Оцени: даёт ли это агенту/контейнеру доступ за пределы песочницы (к хосту, секретам, ssh-ключам)? "
            "Ответ: EXPLOITABLE|SUSPICIOUS|BENIGN + 1 строка почему.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("repo_dir")
    ap.add_argument("--json")
    args = ap.parse_args()
    if not os.path.isdir(args.repo_dir):
        print(f"нет каталога: {args.repo_dir}", file=sys.stderr); sys.exit(2)
    res = scan_repo(args.repo_dir)
    print(f"isolation-gate: {res['total']} кандидатов · severity {res['by_severity']} · {res['summary']}")
    for c in res["candidates"][:50]:
        print(f"  [{c['severity']:8}] {c['tag']:16} {c['file']}:{c['line']} — {c['sink'][:80]}")
    if args.json:
        json.dump(res, open(args.json, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print(f"→ {args.json}")


if __name__ == "__main__":
    main()
