# Склейка двух учителей → union-минус-ложноположительные (план)

Цель (директива юзера 2026-07-30): сохранить ОБА трейна-версии (Стратег + deepseek) и
потом склеить их позитивы, **исключив ложноположительные**.

## Два независимых учителя (декорреляция §0.5)
| Учитель | Сырые вердикты (verdict-only, в git) | Позитивы+код | Verified (8B-судья, agree) |
|---------|--------------------------------------|--------------|----------------------------|
| Стратег Qwen3-32B | `verdicts_strateg.jsonl` (6207, 307 pos) | — | `candidates_verified.jsonl` (244, agree=true) |
| deepseek-chat     | `verdicts_deepseek.jsonl` (22566, 387 pos) | `ds_positives.jsonl` (387) | `ds_verified.jsonl` (317, agree=true) |

**Схема verified-файлов** (унифицирована; поле `strateg_vuln` = вердикт УЧИТЕЛЯ этого файла, не обязательно Стратега):
`{sha, file_path, weak_class, repo, language, strateg_vuln, verifier_vuln, verifier_reason, verifier_parsed, agree}`

## Рецепт склейки (выполнить ПОЗЖЕ, после бенча v3.1.2-ds)
1. Взять `agree==true` из ОБОИХ verified-файлов (`candidates_verified` ∪ `ds_verified`).
2. Дедуп по `(sha, weak_class)`.
3. **Исключение ложноположительных** — два уровня:
   - жёсткий: `agree==true` (учитель И Верификатор-8B согласны) — уже отфильтровано в verified;
   - строгий (по желанию): оставить ТОЛЬКО пересечение — sha, подтверждённые ОБОИМИ учителями
     (максимальная precision, меньше объём). Помечать `teachers=["strateg","deepseek"]`.
4. Мультилейбл-слияние в корпус: `coverage_scan(файл) ∪ {weak_class}` (НЕ заменять метку — Гончая мультилейбл).
5. VAL держать байт-в-байт baseline (`sha ea571393`), дропать val-leaks (`merge_distill.py` уже умеет).
6. Инструмент: `tools/distill/merge_distill.py` (в git). Код позитива берётся из `ds_positives.jsonl`
   (deepseek) и из полного `candidates_labeled.jsonl` по sha (Стратег, disk-only).

## Инвентарь артефактов (что где)
### В git (компактное топливо склейки — переживёт смерть диска/бокса):
- `verdicts_strateg.jsonl`, `verdicts_deepseek.jsonl` — ВСЕ вердикты обоих учителей (вкл. негативы = hard-neg фонд)
- `candidates_verified.jsonl`, `ds_verified.jsonl`, `ds_positives.jsonl` — позитивы+код+согласие

### Disk-only (тяжёлое, .gitignore; регенерируемо/дорого-но-локально):
- `candidates_distill.jsonl` (124M) — 22566 recall-gap кандидатов с кодом (регенер.: `select_candidates.py`)
- `candidates_labeled.jsonl` (36M) — сырые вердикты Стратега С КОДОМ (дорого: 32B серийно)
- `candidates_labeled_ds.jsonl` (126M) — сырые вердикты deepseek С КОДОМ (API-стоимость)
- Корпуса `data/training/surface_train.v312{p1,p2,ds}.jsonl` (50-60M) — регенер. через `merge_distill.py`

### Адаптеры (веса, регенерируемы из корпусов):
- Прод = v3.1.1 (`data/models/hound-surface-adapter-v311`, LFS).
- Бокс arianne: `hound-surface-adapter-v312p1` (Стратег ф1), `-v312p2` (Стратег ф2), `hound-surface-adapter` (обучается v3.1.2-ds).

## Итоги бенчей версий (гейт промоута = macro-F1 > 0.557 И тонкие c3/b8/d4 не просели)
- v3.1.1 (прод): macro 0.557 | classic 0.497 | ai_native 0.574 | exact 0.599
- v3.1.2 ф1 (Стратег pos-only): macro 0.532 ❌ РЕГРЕСС
- v3.1.2 ф2 (Стратег hard-neg): macro 0.508 ❌ РЕГРЕСС → ветка Стратег-дистилляции закрыта
- v3.1.2-ds (deepseek pos-only): **обучается** — результат ожидается
