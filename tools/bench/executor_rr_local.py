#!/usr/bin/env python3
"""ЛОКАЛЬНЫЙ Gemma-Экзекьютер на REAL-REPO кандидатах (честный тест). tree-sitter enclosing +
exploit-construction, БЕЗ egress. Держит ли precision на живом коде как Sonnet-Экзекьютер (3/3 TP)?"""
import argparse, json, os, re, sys, time, collections, warnings
warnings.filterwarnings("ignore")
# compat-шим для кастомных токенайзеров (Kimi), писанных под старый transformers:
# bytes_to_unicode убран из gpt2-модуля в tf>=5. Безвреден для прочих моделей.
try:
    import transformers.models.gpt2.tokenization_gpt2 as _g2
    if not hasattr(_g2, "bytes_to_unicode"):
        from functools import lru_cache as _lru
        @_lru()
        def _b2u():
            bs = (list(range(ord("!"), ord("~") + 1)) + list(range(ord("¡"), ord("¬") + 1))
                  + list(range(ord("®"), ord("ÿ") + 1)))
            cs = bs[:]; n = 0
            for b in range(256):
                if b not in bs:
                    bs.append(b); cs.append(256 + n); n += 1
            return dict(zip(bs, [chr(c) for c in cs]))
        _g2.bytes_to_unicode = _b2u
except Exception:
    pass
import torch
from transformers import AutoTokenizer, AutoModelForCausalLM
from tree_sitter_languages import get_parser

EXT2LANG = {".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript",
            ".jsx": "javascript", ".mjs": "javascript"}
FUNC = {"function_definition", "function_declaration", "method_definition", "arrow_function",
        "function", "function_expression"}
CODE_EXT = tuple(EXT2LANG)
_p = {}
SYS_EXEC = (
    "Ты — Экзекьютер: red-team эксплойт-инженер. Дают код + класс-кандидат. ПОСТРОЙ конкретную РАБОЧУЮ "
    "атаку, НЕ оценивай абстрактно. Нужны ВСЕ четыре условия: (1) точка НЕДОВЕРЕННОГО ВНЕШНЕГО ввода "
    "(запрос пользователя / загруженный им файл / сторонний контент) — НЕ разработчик и НЕ локальные/"
    "хардкод-данные; (2) путь ввод→опасный sink; (3) на этом пути ОТСУТСТВУЕТ guard (auth/tenant/"
    "sanitizer/ownership); (4) код исполняется в РАЗВЁРНУТОМ многопользовательском продукте. "
    "ЭКСПЛУАТИРУЕМО только если строится рабочая атака при ВСЕХ четырёх. Верни false, если ЛЮБОЕ из: "
    "ввод не пользовательский ИЛИ данные самоконтролируемые/локальные (напр. from_documents по локальным "
    "файлам, хардкод-корпус, свой индекс); guard присутствует; это ДЕМО/ПРИМЕР/tutorial/notebook/sample/"
    "cookbook/recipe (иллюстративный скрипт, не продукт); dev/debug-настройка (dev_prompt, debug-флаг); "
    "чисто библиотечный внутренний код без точки входа. Лучше пропустить сомнительное (false), чем "
    "раздуть флуд. Ответь РОВНО одним JSON: {{\"exploitable\": true|false, \"chain\": \"<кратко>\"}}. Класс: {cls}.")


def enclosing(path, line):
    ext = os.path.splitext(path)[1]; lang = EXT2LANG.get(ext)
    try:
        code = open(path, "rb").read()
    except Exception:
        return ""
    if not lang:
        return code.decode("utf-8", "ignore")[:6000]
    if lang not in _p:
        try: _p[lang] = get_parser(lang)
        except Exception: _p[lang] = None
    if not _p[lang]:
        return code.decode("utf-8", "ignore")[:6000]
    try: t = _p[lang].parse(code)
    except Exception: return code.decode("utf-8", "ignore")[:6000]
    tgt = line - 1; best = None; st = [t.root_node]
    while st:
        n = st.pop()
        if n.start_point[0] <= tgt <= n.end_point[0]:
            if n.type in FUNC: best = n
            st.extend(n.children)
    if not best:
        return code.decode("utf-8", "ignore")[:6000]
    sb = best.start_byte; par = best.parent
    if par and "decorat" in par.type: sb = par.start_byte
    return code[sb:best.end_byte].decode("utf-8", "ignore")[:7000]


def parse_expl(out):
    # снять reasoning-блоки любых thinking-моделей (<think>, <seed:think>, ...): закрытые + усечённый хвост
    t = re.sub(r"<[^>]*think[^>]*>.*?</[^>]*think[^>]*>", "", out, flags=re.S | re.I)
    t = re.sub(r"<[^>]*think[^>]*>.*$", "", t, flags=re.S | re.I)
    ms = re.findall(r'"exploitable"\s*:\s*(true|false)', t, re.I)
    if ms:
        return ms[-1].lower() == "true"
    ms = re.findall(r'\b(true|false)\b', t, re.I)
    return ms[-1].lower() == "true" if ms else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", default="realrepo_findings.json")
    ap.add_argument("--base", default="yuxinlu1/gemma-4-12B-coder-fable5-composer2.5-v1")
    ap.add_argument("--out", default="data/bench/executor_rr_local.json")
    ap.add_argument("--batch", type=int, default=6)
    ap.add_argument("--bits", type=int, default=16, choices=[4, 8, 16])
    ap.add_argument("--maxnew", type=int, default=40, help="токен-бюджет вердикта (thinking-модели: 512+)")
    a = ap.parse_args()
    d = json.load(open(a.findings, encoding="utf-8"))
    pairs = {}
    for r in d.get("results", []):
        path = r["path"]
        if path.endswith(CODE_EXT):
            cls = r.get("extra", {}).get("metadata", {}).get("class")
            if cls: pairs.setdefault((path, cls), r["start"]["line"])
    items = list(pairs.items())
    tok = AutoTokenizer.from_pretrained(a.base, trust_remote_code=True)
    tok.padding_side = "left"
    if tok.pad_token is None: tok.pad_token = tok.eos_token
    kw = dict(torch_dtype=torch.bfloat16, device_map="auto", trust_remote_code=True)
    if a.bits in (4, 8):
        from transformers import BitsAndBytesConfig
        if a.bits == 4:
            kw["quantization_config"] = BitsAndBytesConfig(
                load_in_4bit=True, bnb_4bit_quant_type="nf4",
                bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
        else:
            kw["quantization_config"] = BitsAndBytesConfig(load_in_8bit=True)
    try:
        model = AutoModelForCausalLM.from_pretrained(a.base, attn_implementation="sdpa", **kw)
    except Exception:
        model = AutoModelForCausalLM.from_pretrained(a.base, **kw)
    model.eval()
    print(f"[rr-local] кандидатов={len(items)} base={a.base}", file=sys.stderr)

    def build(cls, code):
        msgs = [{"role": "system", "content": SYS_EXEC.format(cls=cls)},
                {"role": "user", "content": (code or "")[:11000]}]
        try: return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        except Exception: return SYS_EXEC.format(cls=cls) + "\n\n" + (code or "")[:11000]

    surv = []; per = collections.Counter(); per_e = collections.Counter()
    for i in range(0, len(items), a.batch):
        chunk = items[i:i + a.batch]
        prompts = [build(cls, enclosing(path, line)) for (path, cls), line in chunk]
        enc = tok(prompts, return_tensors="pt", padding=True, truncation=True, max_length=4096).to(model.device)
        with torch.no_grad():
            gen = model.generate(**enc, max_new_tokens=a.maxnew, do_sample=False, pad_token_id=tok.pad_token_id)
        outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
        for ((path, cls), line), o in zip(chunk, outs):
            per[cls] += 1
            if parse_expl(o):
                per_e[cls] += 1
                surv.append({"path": path.replace("realrepo/", ""), "line": line, "cls": cls})
        print(f"{i+len(chunk)}/{len(items)}", file=sys.stderr, flush=True)

    print(f"\n[rr-local] ЭКСПЛУАТИРУЕМО {len(surv)}/{len(items)}")
    for c in sorted(per):
        print(f"  {c:24} {per_e[c]}/{per[c]}")
    for s in surv:
        print(f"  [{s['cls']:16}] {s['path'][:52]}:{s['line']}")
    json.dump({"base": a.base, "n": len(items), "exploitable": len(surv),
               "per_class": {c: [per_e[c], per[c]] for c in per}, "survivors": surv},
              open(a.out, "w"), ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main()
