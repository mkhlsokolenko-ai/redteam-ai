#!/usr/bin/env python3
"""Гейт изоляции песочниц/агентов (b8_sandbox_escape + аудит опасных флагов AI-агентов).

Мотивация: побег Claude Cowork (CVE-2026-46331 pedit-COW) стал компрометом SSH-ключей ТОЛЬКО из-за
опасной конфигурации песочницы — VirtioFS смонтировал ФС хоста целиком на запись + включённые
user namespaces. Ядро мы не чиним, но эту КОНФИГУ ловим статически (grep-слой, 0 VRAM) →
кандидаты для триажа Экзекьютером.

Сигнатуры (по звеньям реальной атаки):
  broad_rw_mount     — монтирование / , $HOME, /Users, ~ , .:/ в контейнер/VM с правом записи
  sensitive_mount    — монтирование секретов: ~/.ssh, ~/.aws, ~/.kube, docker.sock, .env
  privileged         — privileged:true / --privileged / securityContext.privileged
  host_namespace     — network/pid/ipc = host, hostNetwork/hostPID/hostIPC
  dangerous_caps     — cap_add SYS_ADMIN / ALL
  isolation_off      — seccomp=unconfined, apparmor=unconfined, userns=host, unprivileged_userns_clone=1
  agent_bypass       — bypassPermissions, allowDangerouslySkipPermissions, --dangerously-skip-permissions, yolo/autoApprove

Все → класс b8_sandbox_escape (tag = сигнатура). CLI:
  python tools/audit/isolation_gate.py <repo_dir> [--json out.json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

# файлы, где живёт конфигурация изоляции
TARGET_RE = re.compile(r"(dockerfile|docker-compose.*\.ya?ml|\.ya?ml|\.json|\.toml|\.env|\.sh|devcontainer\.json|"
                       r"compose\.ya?ml|\.hcl|\.tf|Vagrantfile|\.conf|sysctl.*\.conf)$", re.I)
SKIP_DIR = ("/.git", "node_modules", "/vendor", "/dist", "/.next", "/build")

# (tag, human, regex) — сигнатуры опасной конфигурации изоляции
SIGS = [
    ("broad_rw_mount", "монтирование ФС хоста целиком/широко на запись (как VirtioFS в Cowork)",
     re.compile(r"""(-v\s+["']?(/|\$?\{?HOME\}?|~|/Users|/home)["']?\s*:\s*[^:\s]+(?!:ro)|"""
                r"""(?:^|\s|-\s*)["']?(/|\$\{?HOME\}?|~|/Users)["']?\s*:\s*/[^:\n]*(?::rw)?\s*$|"""
                r"""hostPath:\s*\n?\s*path:\s*["']?(/|/Users|/home|\$HOME)["']?)""", re.M | re.I)),
    ("sensitive_mount", "монтирование секретов в песочницу (ssh/aws/kube/docker.sock/.env)",
     re.compile(r"""(\.ssh|\.aws|\.kube|\.gnupg|/var/run/docker\.sock|docker\.sock|(?:^|[:\s'"/])\.env)\b""", re.I)),
    ("privileged", "привилегированный контейнер (полный доступ к устройствам хоста)",
     re.compile(r"""(privileged:\s*true|--privileged\b|"privileged"\s*:\s*true)""", re.I)),
    ("host_namespace", "общие namespaces с хостом (network/pid/ipc=host)",
     re.compile(r"""(network_mode:\s*["']?host|--net(?:work)?=host|(?:pid|ipc):\s*["']?host|"""
                r"""hostNetwork:\s*true|hostPID:\s*true|hostIPC:\s*true|--pid=host|--ipc=host)""", re.I)),
    ("dangerous_caps", "опасные Linux-capabilities (SYS_ADMIN/ALL)",
     re.compile(r"""(cap_add:.*(SYS_ADMIN|ALL)|--cap-add[=\s]+["']?(SYS_ADMIN|ALL)|add:\s*\[?["']?(SYS_ADMIN|ALL))""", re.I | re.S)),
    ("isolation_off", "отключённая изоляция (seccomp/apparmor unconfined, userns=host, unpriv userns)",
     re.compile(r"""(seccomp[=:]\s*["']?unconfined|apparmor[=:]\s*["']?unconfined|--userns=host|"""
                r"""seccompProfile:\s*\n?\s*type:\s*Unconfined|unprivileged_userns_clone\s*=\s*1)""", re.I)),
    ("agent_bypass", "обход подтверждений AI-агента (bypass/skip-permissions/yolo)",
     re.compile(r"""(bypassPermissions|allowDangerouslySkipPermissions|--dangerously-skip-permissions|"""
                r"""dangerouslySkip\w*|"?autoApprove"?\s*[:=]\s*true|--yolo\b|"?yolo"?\s*[:=]\s*true|"""
                r"""skip[_-]?permissions?\s*[:=]\s*true|no[_-]?confirm\s*[:=]\s*true)""", re.I)),
]


def scan_file(path: str, rel: str) -> list[dict]:
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except Exception:
        return []
    lines = text.splitlines()
    out = []
    for tag, human, rx in SIGS:
        for m in rx.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            snippet = (lines[line_no - 1].strip() if line_no - 1 < len(lines) else m.group(0)).strip()[:160]
            out.append({"cls": "b8_sandbox_escape", "tag": tag, "file": rel, "line": line_no,
                        "sink": snippet, "why": human})
    return out


def scan_repo(repo_dir: str) -> dict:
    cands = []
    for root, _d, files in os.walk(repo_dir):
        if any(s in root for s in SKIP_DIR):
            continue
        for fn in files:
            if not TARGET_RE.search(fn):
                continue
            cands.append(os.path.join(root, fn))
    findings = []
    for path in cands:
        findings.extend(scan_file(path, os.path.relpath(path, repo_dir)))
    # дедуп по (file,line,tag)
    seen, uniq = set(), []
    for f in findings:
        k = (f["file"], f["line"], f["tag"])
        if k not in seen:
            seen.add(k); uniq.append(f)
    from collections import Counter
    return {"candidates": uniq, "summary": dict(Counter(f["tag"] for f in uniq)), "total": len(uniq)}


def triage_prompt(c: dict) -> str:
    return (f"Кандидат изоляции песочницы/агента ({c['tag']}) в {c['file']}:{c['line']}:\n"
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
    print(f"isolation-gate: {res['total']} кандидатов · {res['summary']}")
    for c in res["candidates"][:40]:
        print(f"  [{c['tag']}] {c['file']}:{c['line']} — {c['sink']}")
    if args.json:
        json.dump(res, open(args.json, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        print(f"→ {args.json}")


if __name__ == "__main__":
    main()
