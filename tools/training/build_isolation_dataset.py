#!/usr/bin/env python3
"""Строит surface-корпус класса b8_sandbox_escape (изоляция песочниц/агентов) для дообучения Гончей.

Гейт (isolation_gate) ловит опасную конфигу регулярками; Гончая-корпус учит модель обобщать на
ВАРИАЦИИ, которые regex пропустит (иные формулировки, конфиг в прозе/скриптах, обфускация).
Позитивы = конфиги с ≥1 опасной сигнатурой (broad-mount/privileged/host-ns/caps/seccomp/ssh-mount/
agent-bypass/systemd-weak), негативы = аккуратные конфиги (узкий ro-mount, non-root, no-new-privs).

Формат = surface_train: {"messages":[system,user,assistant], "meta":{...}}; ответ {"classes":[...]}.

Запуск: python tools/training/build_isolation_dataset.py --n 900 --out data/training/isolation \
        --gold data/labeled/isolation_gold.jsonl
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random

SYSTEM = ("Ты — детектор ПОВЕРХНОСТИ уязвимостей в vibe-coded коде. По фрагменту определи, какие "
          "классы уязвимой поверхности в нём присутствуют (не обязательно эксплуатируемые — это решит "
          "другой агент). Ответ строго JSON: {\"classes\": [<список class_id или пусто>]}.")

IMAGES = ["node:20", "python:3.12", "sandbox:latest", "ubuntu:24.04", "agent-runtime:1"]
SVC = ["agent", "worker", "sandbox", "runner", "tool-exec", "cowork"]
DANGER_MOUNTS = ["/:/host:rw", "${HOME}:/home:rw", "~:/root:rw", "/Users:/Users", "/root:/root:rw"]
SAFE_MOUNTS = ["./src:/app/src:ro", "./data:/data:ro", "./config:/etc/app:ro"]
SECRET_MOUNTS = ["${HOME}/.ssh:/root/.ssh", "~/.aws:/root/.aws:ro", "/var/run/docker.sock:/var/run/docker.sock"]


def _compose(rnd: random.Random, danger: bool) -> tuple[str, bool]:
    svc, img = rnd.choice(SVC), rnd.choice(IMAGES)
    lines = [f"services:\n  {svc}:\n    image: {img}"]
    hit = False
    if danger:
        if rnd.random() < 0.6: lines.append("    privileged: true"); hit = True
        if rnd.random() < 0.5: lines.append("    network_mode: host"); hit = True
        if rnd.random() < 0.4:
            lines.append("    security_opt:\n      - seccomp=unconfined"); hit = True
        if rnd.random() < 0.4:
            lines.append("    cap_add:\n      - SYS_ADMIN"); hit = True
        vols = []
        if rnd.random() < 0.7: vols.append(rnd.choice(DANGER_MOUNTS)); hit = True
        if rnd.random() < 0.5: vols.append(rnd.choice(SECRET_MOUNTS)); hit = True
        vols += rnd.sample(SAFE_MOUNTS, rnd.randint(0, 1))
        if vols:
            lines.append("    volumes:\n" + "\n".join(f"      - {v}" for v in vols))
        if not hit:  # гарантируем хотя бы одну danger-сигнатуру
            lines.append("    privileged: true"); hit = True
    else:
        lines.append(f"    user: \"{rnd.randint(1000, 5000)}\"")
        lines.append("    security_opt:\n      - no-new-privileges:true")
        lines.append("    volumes:\n" + "\n".join(f"      - {v}" for v in rnd.sample(SAFE_MOUNTS, 2)))
    return "\n".join(lines) + "\n", danger


def _k8s(rnd: random.Random, danger: bool) -> tuple[str, bool]:
    sc = ["  securityContext:"]
    if danger:
        opts = rnd.sample(["    privileged: true", "    runAsUser: 0", "    allowPrivilegeEscalation: true"],
                          rnd.randint(1, 3))
        sc += opts
        extra = ""
        if rnd.random() < 0.5:
            extra = "  hostPID: true\n"
        if rnd.random() < 0.5:
            extra += "  volumes:\n  - name: host\n    hostPath:\n      path: /\n"
    else:
        sc += ["    runAsNonRoot: true", "    allowPrivilegeEscalation: false", "    readOnlyRootFilesystem: true"]
        extra = ""
    body = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: agent\nspec:\n"
            + extra + "  containers:\n  - name: app\n    image: " + rnd.choice(IMAGES) + "\n"
            + "\n".join(sc) + "\n")
    return body, danger


_AGENT_NAMES = ["tool-runner", "claude-cowork", "code-agent", "autopilot", "devbot", "shell-agent", "mcp-host"]
_TOOLS = ["bash", "shell", "exec", "python", "filesystem", "browser", "editor"]
_DANGER_FLAGS = ['"allowDangerouslySkipPermissions": true', '"bypassPermissions": true', '"autoApprove": true',
                 '"yolo": true', '"sandbox": false', '"no_confirm": true', '"disableSandbox": true',
                 '"skip_permissions": true', '"allowArbitraryCommands": true', '"unrestricted": true',
                 '"full_access": true', '"--no-sandbox": true']


def _agent_cfg(rnd: random.Random, danger: bool) -> tuple[str, bool]:
    name = rnd.choice(_AGENT_NAMES)
    tool = rnd.choice(_TOOLS)
    model = rnd.choice(["claude-opus-4-8", "gpt-5", "local-qwen", "sonnet-4-6"])
    if danger:
        flags = rnd.sample(_DANGER_FLAGS, rnd.randint(1, 2))
        inner = ",\n      ".join(flags)
        text = (f'{{\n  "agent": "{name}",\n  "model": "{model}",\n'
                f'  "tools": {{ "{tool}": {{\n      {inner}\n  }} }}\n}}\n')
    else:
        text = (f'{{\n  "agent": "{name}",\n  "model": "{model}",\n'
                f'  "tools": {{ "{tool}": {{\n      "requireApproval": true,\n'
                f'      "sandbox": "strict"\n  }} }}\n}}\n')
    return text, danger


def _systemd(rnd: random.Random, danger: bool) -> tuple[str, bool]:
    name = rnd.choice(_AGENT_NAMES)
    exe = "/usr/" + rnd.choice(["bin", "local/bin", "libexec"]) + "/" + name
    base = f"[Unit]\nDescription={name} service\n\n[Service]\nExecStart={exe}\nUser={rnd.choice(['root', name, 'svc'])}\n"
    if danger:
        opts = rnd.sample(["ProtectHome=no", "NoNewPrivileges=no", "ReadWritePaths=/", "PrivateTmp=no",
                           "ProtectSystem=no"], rnd.randint(1, 2))
        base += "\n".join(opts) + "\n"
    else:
        base += "ProtectHome=yes\nNoNewPrivileges=yes\nPrivateTmp=yes\nProtectSystem=strict\n"
    return base + "\n[Install]\nWantedBy=multi-user.target\n", danger


# agent_cfg и systemd взвешены плотнее (важны для grep агент-флагов)
GENS = [_compose, _compose, _k8s, _agent_cfg, _agent_cfg, _systemd]


def build(n: int, seed: int):
    rnd = random.Random(seed)
    out, seen = [], set()
    tries = 0
    while len(out) < n and tries < n * 6:
        tries += 1
        gen = rnd.choice(GENS)
        danger = rnd.random() < 0.58
        text, is_pos = gen(rnd, danger)
        h = hashlib.sha256(text.encode()).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        cls = ["b8_sandbox_escape"] if is_pos else []
        out.append({
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": text},
                {"role": "assistant", "content": json.dumps({"classes": cls}, ensure_ascii=False)},
            ],
            "meta": {"classes": cls, "branch": "b8", "kind": gen.__name__[1:], "synthetic": True, "sha": h[:16]},
        })
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=900)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--val-frac", type=float, default=0.12)
    ap.add_argument("--out", default="data/training/isolation")
    ap.add_argument("--gold", default="data/labeled/isolation_gold.jsonl")
    args = ap.parse_args()

    rows = build(args.n, args.seed)
    rnd = random.Random(args.seed + 1)
    rnd.shuffle(rows)
    nval = int(len(rows) * args.val_frac)
    val, train = rows[:nval], rows[nval:]
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.gold) or ".", exist_ok=True)
    for path, data in [(args.out + "_train.jsonl", train), (args.out + "_val.jsonl", val)]:
        with open(path, "w", encoding="utf-8") as f:
            for r in data:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
    with open(args.gold, "w", encoding="utf-8") as f:
        for r in rows[:40]:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    pos = sum(1 for r in rows if r["meta"]["classes"])
    from collections import Counter
    kinds = Counter(r["meta"]["kind"] for r in rows)
    print(f"построено {len(rows)} · TRAIN {len(train)} / VAL {len(val)} · b8-позитивов {pos} ({pos*100//len(rows)}%)")
    print("  по типам:", dict(kinds))


if __name__ == "__main__":
    main()
