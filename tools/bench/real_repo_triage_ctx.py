#!/usr/bin/env python3
"""Контекст v1: real-repo триаж С repo-сигналами (multi_tenant/has_auth/has_sanitizer) в промпте судье.
Гипотеза: контекст даёт Верификатору отвергнуть контекст-зависимые FP (c2 single-tenant demo).
Запуск с --context и без → сравнить выживших."""
import argparse, json, os, re, sys, time, subprocess, collections
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel

VERIF_BASE = "Qwen/Qwen3-8B"
VERIF_SYS = (
    "Ты — верификатор уязвимостей. Дают код + КОНТЕКСТ РЕПО. Определи, есть ли РЕАЛЬНАЯ уязвимость "
    "указанного типа, УЧИТЫВАЯ контекст. Правила: если репо single-tenant (multi_tenant=no) — "
    "отсутствие tenant/namespace-фильтра в vector-query НЕ уязвимость; если есть auth/санитайзеры — "
    "снижай уверенность; leak системного промпта — только если он реально уходит в HTTP-ответ клиенту. "
    "ФОРМАТ: ровно ОДИН JSON, поле \"vuln\" (true|false) ПЕРВЫМ, затем \"reason\" (<100 симв).")
VERIF_TAIL = "\n\n=== ЗАДАЧА ===\nОтветь РОВНО одним JSON: {\"vuln\": true|false, \"reason\": \"<кратко>\"}"
CODE_EXT = (".py", ".ts", ".js", ".tsx", ".jsx", ".mjs")


def parse_vuln(out):
    t = re.sub(r"<think>.*?</think>", "", out, flags=re.S)
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, t, re.I)
        if m:
            return m.group(1).lower() == "true"
    return None


def grep_has(repo, pattern):
    try:
        r = subprocess.run(["grep", "-rIlEi", "--include=*.py", "--include=*.ts",
                            "--include=*.js", pattern, repo],
                           capture_output=True, text=True, timeout=60)
        return bool(r.stdout.strip())
    except Exception:
        return False


def repo_signals(repo):
    return {
        "multi_tenant": grep_has(repo, r'tenant|namespace\s*=|org_id|organization_id|workspace_id'),
        "has_auth": grep_has(repo, r'auth|login_required|authenticate|@requires|middleware|verify_token|current_user'),
        "has_sanitizer": grep_has(repo, r'sanitiz|escape\(|validate|bleach|dompurify|guardrail|moderation'),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default="realrepo_findings.json")
    ap.add_argument("--adapter", default="/root/RedTeam/verifier-8b-adapter-17cls")
    ap.add_argument("--out", default="data/bench/realrepo_triage_ctx.json")
    ap.add_argument("--context", action="store_true")
    ap.add_argument("--batch", type=int, default=12)
    a = ap.parse_args()

    d = json.load(open(a.findings, encoding="utf-8"))
    pairs = {}
    for r in d.get("results", []):
        path = r["path"]
        if not path.endswith(CODE_EXT):
            continue
        cls = r.get("extra", {}).get("metadata", {}).get("class")
        if cls:
            pairs.setdefault((path, cls), r["start"]["line"])
    items = list(pairs.items())

    # repo-сигналы (по корню репо = realrepo/<dir>)
    sigs = {}
    if a.context:
        roots = set()
        for (p, _), _ in items:
            parts = p.split("/")
            if len(parts) >= 2:
                roots.add("/".join(parts[:2]))
        for root in roots:
            sigs[root] = repo_signals(root)
        print(f"[ctx] repo-сигналы: {json.dumps(sigs, ensure_ascii=False)}", file=sys.stderr)
    print(f"[triage{'+ctx' if a.context else ''}] кандидатов={len(items)}", file=sys.stderr)

    tok = AutoTokenizer.from_pretrained(VERIF_BASE)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(VERIF_BASE, torch_dtype=torch.bfloat16,
                                                 device_map="auto", attn_implementation="sdpa")
    model = PeftModel.from_pretrained(model, a.adapter); model.eval()

    def root_of(p):
        parts = p.split("/"); return "/".join(parts[:2]) if len(parts) >= 2 else p

    def build(path, cls, code):
        ctx = ""
        if a.context:
            s = sigs.get(root_of(path), {})
            ctx = ("// КОНТЕКСТ РЕПО: multi_tenant=%s, has_auth=%s, has_sanitizer=%s\n"
                   % ("yes" if s.get("multi_tenant") else "no",
                      "yes" if s.get("has_auth") else "no",
                      "yes" if s.get("has_sanitizer") else "no"))
        user = f"// класс-кандидат: {cls}\n" + ctx + (code or "")[:7500] + VERIF_TAIL
        msgs = [{"role": "system", "content": VERIF_SYS}, {"role": "user", "content": user}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False)
        except TypeError:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

    surv = []; per = collections.Counter(); per_surv = collections.Counter()
    t0 = time.time()
    for i in range(0, len(items), a.batch):
        chunk = items[i:i + a.batch]
        prompts = []
        for (path, cls), line in chunk:
            try:
                code = open(path, encoding="utf-8", errors="ignore").read()
            except Exception:
                code = ""
            prompts.append(build(path, cls, code))
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True, max_length=4096).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=28, do_sample=False, pad_token_id=tok.pad_token_id)
        outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
        for ((path, cls), line), o in zip(chunk, outs):
            per[cls] += 1
            if parse_vuln(o):
                per_surv[cls] += 1
                surv.append({"path": path.replace("realrepo/", ""), "line": line, "cls": cls})
        print(f"{i+len(chunk)}/{len(items)} {time.time()-t0:.0f}s", file=sys.stderr, flush=True)

    print(f"\n[triage{'+ctx' if a.context else ''}] ВЫЖИЛО {len(surv)}/{len(items)}")
    for c in sorted(per):
        print(f"  {c:24} {per_surv[c]:>3}/{per[c]:<3}  ({100*per_surv[c]/max(1,per[c]):.0f}%)")
    for s in surv[:20]:
        print(f"  [{s['cls']:16}] {s['path'][:58]}:{s['line']}")
    json.dump({"context": a.context, "n_candidates": len(items), "n_survivors": len(surv),
               "per_class": {c: [per_surv[c], per[c]] for c in per}, "survivors": surv,
               "signals": sigs}, open(a.out, "w"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
