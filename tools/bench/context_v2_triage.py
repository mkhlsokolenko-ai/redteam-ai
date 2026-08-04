#!/usr/bin/env python3
"""Контекст v2 (lean tree-sitter): для каждого кандидата достаём ЛОКАЛЬНЫЙ поток —
enclosing-функцию (+декораторы), callers (grep), guards ВНУТРИ функции (auth/tenant/sanitizer/owner).
Судья получает call-path контекст, не repo-wide. Цель: отвергнуть контекст-FP (c2 single-tenant),
сохранив TP. Сравнение с не-контекстным (9 выживших)."""
import argparse, json, os, re, sys, time, subprocess, collections, warnings
warnings.filterwarnings("ignore")
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from peft import PeftModel
from tree_sitter_languages import get_parser

VERIF_BASE = "Qwen/Qwen3-8B"
VERIF_SYS = (
    "Ты — верификатор уязвимостей. Дают код + КОНТЕКСТ ПОТОКА (enclosing-функция, кто её вызывает, "
    "какие guard'ы есть НА ЭТОМ пути). Суди РЕАЛЬНУЮ уязвимость с учётом ЛОКАЛЬНОГО контекста: "
    "если на пути есть auth/ownership-check/tenant-фильтр/санитайзер — обычно НЕ уязвимость; "
    "если функция не получает пользовательскую/tenant-идентичность (демо, single-tenant) — "
    "отсутствие tenant-фильтра НЕ уязвимость; leak промпта — только если реально уходит в HTTP-ответ. "
    "ФОРМАТ: ровно ОДИН JSON, \"vuln\"(true|false) ПЕРВЫМ, затем \"reason\"(<100 симв).")
VERIF_TAIL = "\n\n=== ЗАДАЧА ===\nОтветь РОВНО одним JSON: {\"vuln\": true|false, \"reason\": \"<кратко>\"}"
CODE_EXT = (".py", ".ts", ".js", ".tsx", ".jsx", ".mjs")
EXT2LANG = {".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript",
            ".jsx": "javascript", ".mjs": "javascript"}
FUNC_TYPES = {"function_definition", "function_declaration", "method_definition",
              "arrow_function", "function", "function_expression"}
_parsers = {}


def parser_for(ext):
    lang = EXT2LANG.get(ext)
    if not lang:
        return None
    if lang not in _parsers:
        try:
            _parsers[lang] = get_parser(lang)
        except Exception:
            _parsers[lang] = None
    return _parsers[lang]


def enclosing_func(path, line):
    """Возвращает (src_текст_функции, имя) или (None,None)."""
    ext = os.path.splitext(path)[1]
    p = parser_for(ext)
    try:
        code = open(path, "rb").read()
    except Exception:
        return None, None
    if not p:
        return None, None
    try:
        tree = p.parse(code)
    except Exception:
        return None, None
    target = line - 1
    best = None
    stack = [tree.root_node]
    while stack:
        n = stack.pop()
        if n.start_point[0] <= target <= n.end_point[0]:
            if n.type in FUNC_TYPES:
                best = n
            stack.extend(n.children)
    if not best:
        return None, None
    # декораторы: подняться до родителя decorated_definition если есть
    start_byte = best.start_byte
    par = best.parent
    if par and "decorat" in par.type:
        start_byte = par.start_byte
    src = code[start_byte:best.end_byte].decode("utf-8", "ignore")
    # имя
    name = None
    for ch in best.children:
        if ch.type == "identifier":
            name = code[ch.start_byte:ch.end_byte].decode("utf-8", "ignore"); break
    if not name:
        m = re.search(r'(?:def|function)\s+([A-Za-z_]\w*)', src)
        name = m.group(1) if m else None
    return src, name


def find_callers(repo_root, name, self_path):
    if not name or len(name) < 3:
        return []
    try:
        r = subprocess.run(["grep", "-rInE", "--include=*.py", "--include=*.ts", "--include=*.js",
                            r'\b' + re.escape(name) + r'\s*\(', repo_root],
                           capture_output=True, text=True, timeout=30)
    except Exception:
        return []
    out = []
    for ln in r.stdout.splitlines():
        if "def " + name in ln or "function " + name in ln:
            continue
        out.append(ln.strip()[:120])
        if len(out) >= 3:
            break
    return out


def local_guards(src):
    s = src or ""
    return {
        "auth": bool(re.search(r'(?i)@\w*(auth|login_required|requires)|request\.user|current_user|verify_token|is_authenticated|getSession|requireAuth', s)),
        "tenant": bool(re.search(r'(?i)namespace\s*=|tenant|org_id|workspace_id|\.with_tenant|filter\s*=|query_filter|where\s*=', s)),
        "sanitizer": bool(re.search(r'(?i)sanitiz|escape\(|validate|bleach|dompurify|guardrail|moderation', s)),
        "owner": bool(re.search(r'(?i)owner|user_id\s*==|\.user_id|belongs_to|check_access|authorize', s)),
        "user_identity": bool(re.search(r'(?i)\buser\b|\btenant\b|request\.|session|current_user|req\.user|params\.', s)),
    }


def parse_vuln(out):
    t = re.sub(r"<think>.*?</think>", "", out, flags=re.S)
    for rx in (r'"vuln"\s*:\s*(true|false)', r'\b(true|false)\b'):
        m = re.search(rx, t, re.I)
        if m:
            return m.group(1).lower() == "true"
    return None


def root_of(p):
    parts = p.split("/"); return "/".join(parts[:2]) if len(parts) >= 2 else p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default="realrepo_findings.json")
    ap.add_argument("--base", default="Qwen/Qwen3-8B")
    ap.add_argument("--adapter", default="/root/RedTeam/verifier-8b-adapter-17cls",
                    help="LoRA-адаптер; пусто = zero-shot база (напр. Gemma)")
    ap.add_argument("--out", default="data/bench/realrepo_triage_v2.json")
    ap.add_argument("--batch", type=int, default=10)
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
    print(f"[v2] кандидатов={len(items)}", file=sys.stderr)

    tok = AutoTokenizer.from_pretrained(a.base, trust_remote_code=True)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    try:
        model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16,
                                                     device_map="auto", trust_remote_code=True,
                                                     attn_implementation="sdpa")
    except Exception:
        model = AutoModelForCausalLM.from_pretrained(a.base, torch_dtype=torch.bfloat16,
                                                     device_map="auto", trust_remote_code=True)
    if a.adapter:
        model = PeftModel.from_pretrained(model, a.adapter)
    model.eval()

    def build(path, cls, line):
        src, name = enclosing_func(path, line)
        if not src:
            try:
                src = open(path, encoding="utf-8", errors="ignore").read()[:5000]
            except Exception:
                src = ""
        callers = find_callers(root_of(path), name, path)
        g = local_guards(src)
        ctx = ("// КОНТЕКСТ ПОТОКА: функция=%s | guards НА ПУТИ: auth=%s tenant/filter=%s sanitizer=%s owner=%s | user/tenant-идентичность в функции=%s\n"
               "// callers (%d): %s\n"
               % (name or "?", g["auth"], g["tenant"], g["sanitizer"], g["owner"], g["user_identity"],
                  len(callers), " ;; ".join(callers[:2]) or "нет/внешний вход"))
        user = f"// класс-кандидат: {cls}\n" + ctx + "// --- код enclosing-функции ---\n" + src[:6500] + VERIF_TAIL
        msgs = [{"role": "system", "content": VERIF_SYS}, {"role": "user", "content": user}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True, enable_thinking=False)
        except TypeError:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)

    surv = []; per = collections.Counter(); per_surv = collections.Counter()
    t0 = time.time()
    for i in range(0, len(items), a.batch):
        chunk = items[i:i + a.batch]
        prompts = [build(path, cls, line) for (path, cls), line in chunk]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True, max_length=4096).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=32, do_sample=False, pad_token_id=tok.pad_token_id)
        outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
        for ((path, cls), line), o in zip(chunk, outs):
            per[cls] += 1
            if parse_vuln(o):
                per_surv[cls] += 1
                surv.append({"path": path.replace("realrepo/", ""), "line": line, "cls": cls})
        print(f"{i+len(chunk)}/{len(items)} {time.time()-t0:.0f}s", file=sys.stderr, flush=True)

    print(f"\n[v2] ВЫЖИЛО {len(surv)}/{len(items)}")
    for c in sorted(per):
        print(f"  {c:24} {per_surv[c]:>3}/{per[c]:<3}  ({100*per_surv[c]/max(1,per[c]):.0f}%)")
    for s in surv[:20]:
        print(f"  [{s['cls']:16}] {s['path'][:58]}:{s['line']}")
    json.dump({"n_candidates": len(items), "n_survivors": len(surv),
               "per_class": {c: [per_surv[c], per[c]] for c in per}, "survivors": surv},
              open(a.out, "w"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
