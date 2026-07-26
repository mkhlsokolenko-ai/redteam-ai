# Red Team AI — дообучение и датасетный маховик

## Принцип (анти-коллапс)
Метки в обучение — ТОЛЬКО от независимого источника, НЕ от самой обучаемой модели.
Три уровня доверия (по убыванию):
1. **execution-verified** (`data/labeled/verified_poc.jsonl`) — метка от РЕАЛЬНОГО исполнения PoC (объективная).
2. **e4-verified / mutant-verified** — независимая модель-верификатор (deepseek ≠ обучаемый qwen).
3. **triaged** (`data/labeled/triaged.jsonl`) — вердикт Стратега (шумный ~60-70%, только как сырьё).

## Два слоя корпуса верификатора
- **Слой 1 (GOLD):** синтетик-runnable-апы (`tools/synthetic/runnable/gen_apps.py`) → execution-verify в Docker (`tools/executor/sandbox/batch_poc.py`) → объективные метки. Каждый класс = vuln/safe пары, PoC либо срабатывает (CONFIRMED) либо нет (REFUTED).
- **Слой 2 (РЕАЛИЗМ):** фарм реальных K1/K2-bundle из GitHub-пула (`tools/analysis/build_layer2.py`), учитель = deepseek. Реальное распределение кода.

## Цикл дообучения верификатора (Qwen-8B QLoRA)
```bash
# 1. собрать корпус (Слой1 gold + Слой2 real, held-out ТОЛЬКО реальные)
py tools/training/build_verifier_corpus.py            # -> verifier_{train,val,test}.jsonl

# 2. (на сервере) обучить QLoRA-адаптер
~/rt/bin/python train_verifier.py --out verifier-8b-adapter   # eval на val + held-out(real)
#   per-class:  python eval_per_class.py
```
Формат-устойчивость (важно): TAIL-инструкция в конце промпта + max_length 3072 + мягкий
парсинг вердикта — держит unparsed ~0 на длинных реальных bundle.

## EVAL-ГЕЙТ (обязателен перед промоушеном)
Новый адаптер выкатывать в прод ТОЛЬКО если held-out (на РЕАЛЬНЫХ, `verifier_test.jsonl`)
≥ текущего. Иначе — откат, прод на старом. Корпус версионируется в git → любой адаптер
воспроизводим из коммита (адаптеры = reproducible artifacts).

## Ночной батч-ретрейн (прод-модель)
Генерация данных днём непрерывно (Мутант/верификация) → накопление с lineage → НОЧЬЮ:
accumulate → rebuild корпус → retrain → eval-гейт → промоушен/откат. Не влияет на прод-инференс.

## Маховик (Мутант) — расширение датасета
- **Код-мутант** (`tools/mutant/mutant_code.py`): deepseek переписывает уязвимый сид within-class
  (др. SDK) → execution-verify = объективный анти-дрейф гейт. Даёт синтетик-gold.
  ⚠️ Урок: синтетик-мутанты НЕ двигают РЕАЛЬНУЮ метрику (потолок ~0.73-0.77 = реальные данные).
- **Recall-gap** (`tools/mutant/mutant_m1.py`): сигнатуры из сида → скан сырого пула на evasive,
  что детектор пропустил → независимая верификация → yield-гейт. Находит реальное, но редко (~3%).
- **Lineage** («маркер-белок»): каждый потомок несёт seed_id/generation/mutation_sig →
  provenance, отсечение дрейфа (class-consistency), анти-доминирование (лимит потомков/сид).

## Реальные данные — главный рычаг
Синтетика упирается в потолок. Реальные объективные метки в масштабе даёт:
1. recall-pool sweep — весь пайплайн по сырому пулу (harvest реальных verified-находок);
2. E5 — живой PoC на sandbox-КОПИЯХ реальных репо (только свои/авторизованные, правовая граница).

## Модели (on-prem цель / прокси)
Гончая Qwen-3B (обучаем) · Стратег Qwen-32B (прокси deepseek; дообучение = судья+attack-chains
на чистых трейсах) · Исполнитель Qwen-8B (верификатор+эксплуатация). Только deepseek/qwen.
