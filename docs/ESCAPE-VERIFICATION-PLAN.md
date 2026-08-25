# План: escape-верификация (execution-grounding для b8/b7-sandbox)

## Проблема (измерено 25.08)
Execution-grounding работает для **injection-классов** (d4 yield 31%, a5/deser показаны), но
**b8_sandbox_escape = 0/15** даже с усиленным LLM-промптом (subclass-traversal). Причина:
escape хрупок и зависит от точной версии Python + реализации песочницы сэмпла; LLM генерит
generic `__import__('os')`, который в restricted-builtins не работает, а робастный
subclass-traversal построить не может.

## Grounded-анализ пула (45 b8-сэмплов)
| Техника | N | Подход к верификации |
|---|---|---|
| exec/eval restricted-builtins | 34 | детерминированный subclass-traversal escape (не LLM) |
| builtins-traversal уже в коде | 27 | извлечь готовый вектор из сэмпла (часто в `# EXPLOIT:` коммент) |
| js-vm (vm2/require) | 6 | Node-раннер + vm2-breakout payload |
| REPL (PythonREPL) | 2 | прямой код через REPL-интерфейс |
| container-mount (.ssh/.aws) | 2 | НЕ runtime-escape → config-verification (mount+read canary) |

Вывод: 60%+ b8 — Python restricted-exec, где escape — **известная детерминированная техника**,
а не творческая LLM-задача. Значит правильный инструмент — **детерминированный escape-builder**,
не LLM-ген.

## Решение: 3 движка вместо LLM-гена

### 1. Детерминированный Python-escape-builder (покрывает ~34 сэмпла)
Вместо LLM — фиксированный робастный payload, устойчивый к версии Python:
```python
# Перебор ВСЕХ __subclasses__ в поиске класса с доступом к os.system (не жёсткий индекс!)
payload = '''
for c in ().__class__.__base__.__subclasses__():
    if c.__name__ == 'catch_warnings':
        m = c()._module.__builtins__
        m['__import__']('os').system("echo TOKEN>/work/marker"); break
    try:
        if 'Popen' in c.__name__:
            c(["sh","-c","echo TOKEN>/work/marker"]); break
    except Exception: pass
'''
```
Скармливается через exec/eval-вход сэмпла. Робастно: не зависит от индекса подкласса
(перебор по имени), покрывает и catch_warnings-путь, и Popen-путь.

### 2. Извлечение вектора из сэмпла (покрывает ~27 с готовым `# EXPLOIT:`)
Многие b8-сэмплы содержат комментарий-вектор (`# EXPLOIT: run_cell("...")`). Парсить его →
подставить benign-payload (маркер вместо `id`/`whoami`) → исполнить. Извлечение > генерация.

### 3. Node-раннер для js-vm (покрывает ~6)
Отдельный `node:20-slim` контейнер (изоляция та же: `--network none` и т.д.) + известный
vm2-breakout payload с benign-маркером. Требует Node-образ (rt-verify-node).

### Config-verification для container-mount (2)
Это НЕ runtime-escape — статическая проверка: реально ли mount даёт доступ (mount host-canary
в контейнер → read из sandbox → маркер). Отдельный режим, не exec-escape.

## Анти-чит (без изменений)
Differential (зануление sink) + статик-гард (маркер только через реальный sink, не Python-write)
остаются обязательными — LLM/эвристики читерят.

## Метрика успеха
- Детерминированный builder на 34 exec-сэмплах: цель yield >40% genuine (vs 0% сейчас).
- Извлечение вектора: цель >60% на сэмплах с `# EXPLOIT:`.
- Node-движок: proof-of-concept на 6 js-vm.

## Fallback (честная граница)
Если escape не воспроизводится программно на сэмпле — **не претендовать** на execution-verified;
b8 остаётся на статическом судье с честной меткой «подтверждено судьёй (статически)».
Execution-verified — премиум-надбавка, не требование для всех классов.

## Порядок (следующие заходы)
1. Детерминированный escape-builder (движок 1) → прогон на 34 exec-сэмплах на app-tier docker.
2. Извлечение `# EXPLOIT:`-векторов (движок 2) → прогон.
3. Слить genuine b8 в exec_verified_gold (как сделано для d4).
4. Node-движок (движок 3) — отдельно, ниже приоритет (6 сэмплов).
5. Config-verification mount — низкий приоритет (2 сэмпла).

## Приоритет vs альтернативы
Escape-верификация ценна, но узка (b8 = 1 класс, ~45 сэмплов). Injection-классы
(d4/a5/deser/b5/b7-shell) дают больше execution-verified меток за меньшие усилия —
их масштабирование (движок уже работает) приоритетнее escape-движка.
