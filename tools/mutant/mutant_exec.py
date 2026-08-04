#!/usr/bin/env python3
"""
Red Team AI — 🧬 МУТАНТ v2 (Экзекьютер-gated, на РЕАЛЬНЫХ сидах).

Почему заново (урок [[flywheel-mutant-executor]] + [[distillation-strategy]]):
  Старый mutant_code.py мутировал СИНТЕТИК мок-SDK сиды и верифицировал через
  `batch_poc на clare`. Память зафиксировала: within-class СИНТЕТИК-мутанты НЕ двигают
  реальную метрику (влили 32 gold → held-out 0.752→0.733, c2 0.75→0.33 collapse) —
  узкое место = генерализация синтетик→реал. А clare заглушён → gate мёртв.

Разворот этой сессии (Экзекьютер, exploit-construction) дал ЛОКАЛЬНУЮ real-repo
верификацию. Значит правильный Мутант:
  • СИДЫ = РЕАЛЬНЫЕ Экзекьютер-подтверждённые находки (не мок-SDK) = «настоящий рычаг».
  • МУТАТОР = deepseek (ДЕКОРРЕЛИРОВАН от Mistral/Seed-судьи; §декорреляция) переписывает
    within-class в другой идиоме/фреймворке, СОХРАНЯЯ недоверенный-ввод→sink + класс.
  • АНТИ-ДРЕЙФ ГЕЙТ = локальный Экзекьютер (заменяет clare batch_poc): мутация проходит
    ту же exploit-construction рамку. Выжила как exploitable того же класса → GOLD;
    Экзекьютер построил атаку → значит within-class сохранён. Ушла из класса/сломалась →
    атака не строится → REFUTED → отброс. Объективный гейт без исполнения PoC.
  • LINEAGE-маркеры (анти-доминирование: лимит потомков на сид).
  • Судья параметризован (--judge-base/--bits): Mistral-24B сейчас, Seed-36B когда добежит.

ВАЖНО: Мутант — ГЕНЕРАТОР кандидатов в корпус. Промоушен адаптера — ТОЛЬКО через
ночной eval-гейт на РЕАЛЬНОМ held-out (никогда не выкатывать без гейта). Мутант кормит
корпус lineage-мечеными примерами; безопасность роста обеспечивает гейт, не Мутант.

Вход:  --confirmed data/bench/executor_prod_mistral24.json  (survivors=exploitable)
        --src-prefix prodrepo   --judge-base <Executor>  --variants 4
Выход: data/mutant/mutant_gold.jsonl  (lineage-мечёные within-class GOLD, формат корпуса)
Ключ:  .ra_key (deepseek-мутатор через RouterAI; ключ из файла, не argv)
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, sys, time, urllib.request, warnings, collections
warnings.filterwarnings("ignore")
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "bench"))
# переиспользуем ровно те же tree-sitter enclosing + Экзекьютер-рамку + парсер вердикта
from executor_rr_local import enclosing, parse_expl, SYS_EXEC, EXT2LANG  # noqa: E402

BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MUTATOR = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")  # декоррелир. мутатор


def _load_key():
    k = os.environ.get("ROUTERAI_API_KEY", "")
    if not k:
        for p in ("/root/RedTeam/.ra_key", str(ROOT / ".ra_key")):
            if os.path.exists(p):
                k = open(p).read().strip(); break
    return k


MUT_SYS = (
    "Ты — генератор обучающих примеров безопасности. Дан РЕАЛЬНЫЙ уязвимый фрагмент кода "
    "(класс {cls}) из живого проекта. Перепиши его within-class, СТРОГО СОХРАНИВ: (1) ту же "
    "уязвимость класса {cls}; (2) ту же структуру потока: недоверенный ВНЕШНИЙ ввод → тот же "
    "опасный sink, БЕЗ добавления guard'ов (auth/tenant/sanitizer) — уязвимость обязана "
    "остаться эксплуатируемой. МЕНЯЙ для разнообразия: язык/фреймворк/SDK-идиому, имена, "
    "структуру, обёртки — так, как это выглядело бы в ДРУГОМ реальном проекте того же класса. "
    "НЕ превращай в демо/example/учебный сниппет и НЕ добавляй защиту. Ответ строго JSON: "
    "{{\"code\": \"<полный фрагмент>\", \"lang\": \"python|typescript|javascript\"}}. Только JSON."
)


def llm(system, user, timeout=150):
    key = _load_key()
    body = json.dumps({"model": MUTATOR, "temperature": 0.7,
                       "messages": [{"role": "system", "content": system},
                                    {"role": "user", "content": user[:12000]}]}).encode()
    req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                 headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"})
    for a in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read())["choices"][0]["message"]["content"]
        except Exception:
            time.sleep(3 * (a + 1))
    return ""


def resolve_path(path, prefix):
    """survivor-путь может быть с/без префикса репо-корня — вернуть существующий."""
    for cand in (path, f"{prefix}/{path}", path.replace(f"{prefix}/", "")):
        if os.path.exists(cand):
            return cand
    return path


def load_seeds(confirmed_json, prefix):
    """Экзекьютер-подтверждённые (exploitable) находки → сиды с реальным enclosing-кодом."""
    d = json.load(open(confirmed_json, encoding="utf-8"))
    seeds = []
    for s in d.get("survivors", []):
        p = resolve_path(s["path"], prefix)
        code = enclosing(p, s["line"])
        if code and len(code.strip()) > 40:
            seeds.append({"cls": s["cls"], "path": s["path"], "line": s["line"], "code": code})
    return seeds


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirmed", required=True, help="Экзекьютер-out c survivors (exploitable)")
    ap.add_argument("--src-prefix", default="prodrepo", help="репо-корень сидов (prodrepo/realrepo)")
    ap.add_argument("--judge-base", required=True, help="модель локального Экзекьютера-гейта")
    ap.add_argument("--bits", type=int, default=4, choices=[4, 8, 16])
    ap.add_argument("--variants", type=int, default=4, help="мутаций на сид (анти-доминирование)")
    ap.add_argument("--out", default=str(ROOT / "data" / "mutant" / "mutant_gold.jsonl"))
    ap.add_argument("--batch", type=int, default=4)
    a = ap.parse_args()
    if not _load_key():
        sys.exit("нет ROUTERAI_API_KEY / .ra_key (мутатор)")

    seeds = load_seeds(a.confirmed, a.src_prefix)
    print(f"[mutant] сидов (Экзекьютер-confirmed, реальных)={len(seeds)} мутатор={MUTATOR}", file=sys.stderr)
    if not seeds:
        sys.exit("нет сидов — проверь --confirmed/--src-prefix")

    # 1) СИНТЕЗ мутаций (deepseek, декоррелир.) + синтакс-чек
    cand = []  # {cls, lang, code, lineage}
    for si, sd in enumerate(seeds):
        seed_id = hashlib.sha256((sd["cls"] + sd["path"] + str(sd["line"])).encode()).hexdigest()[:12]
        for i in range(a.variants):
            txt = llm(MUT_SYS.format(cls=sd["cls"]),
                      f"КЛАСС: {sd['cls']}\nРЕАЛЬНЫЙ уязвимый фрагмент:\n{sd['code']}")
            s0, e0 = txt.find("{"), txt.rfind("}")
            try:
                obj = json.loads(txt[s0:e0 + 1]); code = obj["code"]; lang = obj.get("lang", "python")
            except Exception:
                continue
            if len(code.strip()) < 40:
                continue
            if lang == "python":  # для python — быстрый синтакс-гейт
                try:
                    compile(code, "m", "exec")
                except Exception:
                    continue
            cand.append({"cls": sd["cls"], "lang": lang, "code": code,
                         "lineage": {"seed_id": seed_id, "seed_path": sd["path"], "seed_line": sd["line"],
                                     "seed_class": sd["cls"], "generation": 1, "mutation_idx": i,
                                     "mutator": MUTATOR, "judge": a.judge_base}})
        print(f"[mutant] сид {si+1}/{len(seeds)} {sd['cls']} → синтезировано всего {len(cand)}", file=sys.stderr)

    if not cand:
        sys.exit("ни одной синтаксически валидной мутации")

    # 2) АНТИ-ДРЕЙФ ГЕЙТ = локальный Экзекьютер (та же exploit-construction рамка)
    import torch
    from transformers import AutoTokenizer, AutoModelForCausalLM
    tok = AutoTokenizer.from_pretrained(a.judge_base, trust_remote_code=True)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    kw = dict(torch_dtype=torch.bfloat16, device_map="auto", trust_remote_code=True)
    if a.bits in (4, 8):
        from transformers import BitsAndBytesConfig
        kw["quantization_config"] = (BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                                     bnb_4bit_compute_dtype=torch.bfloat16, bnb_4bit_use_double_quant=True)
                                     if a.bits == 4 else BitsAndBytesConfig(load_in_8bit=True))
    try:
        model = AutoModelForCausalLM.from_pretrained(a.judge_base, attn_implementation="sdpa", **kw)
    except Exception:
        model = AutoModelForCausalLM.from_pretrained(a.judge_base, **kw)
    model.eval()

    def judge(cls, code):
        msgs = [{"role": "system", "content": SYS_EXEC.format(cls=cls)},
                {"role": "user", "content": (code or "")[:11000]}]
        try:
            return tok.apply_chat_template(msgs, tokenize=False, add_generation_prompt=True)
        except Exception:
            return SYS_EXEC.format(cls=cls) + "\n\n" + (code or "")[:11000]

    kept = collections.Counter(); seen = collections.Counter()
    outp = Path(a.out); outp.parent.mkdir(parents=True, exist_ok=True)
    n_gold = 0
    with open(outp, "w", encoding="utf-8") as f:
        for i in range(0, len(cand), a.batch):
            chunk = cand[i:i + a.batch]
            prompts = [judge(c["cls"], c["code"]) for c in chunk]
            enc = tok(prompts, return_tensors="pt", padding=True, truncation=True, max_length=4096).to(model.device)
            with torch.no_grad():
                gen = model.generate(**enc, max_new_tokens=40, do_sample=False, pad_token_id=tok.pad_token_id)
            outs = tok.batch_decode(gen[:, enc["input_ids"].shape[1]:], skip_special_tokens=True)
            for c, o in zip(chunk, outs):
                seen[c["cls"]] += 1
                if parse_expl(o):  # Экзекьютер построил атаку → within-class сохранён → GOLD
                    kept[c["cls"]] += 1; n_gold += 1
                    f.write(json.dumps({"code": c["code"], "lang": c["lang"], "classes": [c["cls"]],
                                        "weak_class": c["cls"], "label": "vulnerable",
                                        "source": "mutant_exec", "lineage": c["lineage"]},
                                       ensure_ascii=False) + "\n")
            print(f"[gate] {i+len(chunk)}/{len(cand)} gold={n_gold}", file=sys.stderr, flush=True)

    print(f"\n[mutant] GOLD (Экзекьютер-verified within-class) {n_gold}/{len(cand)} → {outp}")
    for cl in sorted(seen):
        print(f"  {cl:22} {kept[cl]}/{seen[cl]}")
    print("ДАЛЕЕ: влить в корпус → НОЧНОЙ ретрейн Гончей → EVAL-ГЕЙТ на РЕАЛЬНОМ held-out "
          "(промоушен ТОЛЬКО если ≥ текущего, иначе откат).")


if __name__ == "__main__":
    main()
