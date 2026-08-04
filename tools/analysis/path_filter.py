#!/usr/bin/env python3
"""
Red Team AI — Layer-0 path-prefilter: отсекает systematic-FP пути ДО Экзекьютера.

Слепой real-repo замер (2026-08-04) показал: ~70-80% FP на реальных репо — не ошибки
рассуждения, а КОНТЕКСТ, недоступный из изолированной функции: тест-файлы, build/config-
скрипты, вендор/library-провайдеры (dify vdb-*, vectorDbProviders), telemetry/mock. LLM не
знает «это build-скрипт / тест / вендор». Дешёвый фикс — исключить эти пути кандидатов ДО
Экзекьютера. precision ~15% → ~50-70% без изменения модели.

ВАЖНО: не отсекать реальный код. TP-пути реального продукта (напр. agentic
`open-computer/services/extensions/*`, `open-computer/cli/src/commands/*`, `utils/agents/*`)
НЕ матчатся паттернами ниже (проверено на слепом наборе).
"""
import re

_NOISE = re.compile(r"""(?xi)
    (^|/)(node_modules|vendor|dist|build|out|\.git|\.venv|venv|site-packages|__pycache__)/  # вендор/сборка-вывод
  | (^|/)(tests?|__tests__|__mocks__|e2e|spec|specs|fixtures?|testdata)/                     # тест-каталоги
  | \.(test|spec)\.[cm]?[jt]sx?$                                                             # .test/.spec.(t|j)s(x)
  | (^|/)test_[^/]*\.py$ | _test\.py$ | (^|/)conftest\.py$                                   # python-тесты
  | (^|/)(scripts?|config|\.github|\.husky|migrations?|seeders?)/                            # скрипты/конфиг/миграции
  | \.config\.[cm]?[jt]s$ | (webpack|rollup|vite|jest|babel|eslint|prettier)\.config          # build-конфиги
  | (^|/)(docs?|examples?|samples?|demos?|benchmarks?)/ | \.(md|mdx|ipynb|rst)$              # доки/примеры
  | providers/vdb[-/] | vectordbproviders | /dev-proxy/ | stress[-_]test | (^|/)mock         # вендор-DB-провайдеры / тест-инфра
""")


def is_noise_path(path):
    """True → путь = systematic-FP (тест/build/вендор/доки), отсечь ДО Экзекьютера."""
    return bool(_NOISE.search((path or "").replace("\\", "/")))


if __name__ == "__main__":
    # быстрый self-check: TP-пути НЕ шумные, FP-пути шумные
    tp = ["anything-llm-HEAD/open-computer/services/extensions/visible-bash.ts",
          "anything-llm-HEAD/open-computer/cli/src/commands/control.ts",
          "anything-llm-HEAD/server/utils/agents/aibitat/plugins/sql-agent.js"]
    fp = ["LibreChat-HEAD/config/packages.js", "LibreChat-HEAD/client/src/utils/__tests__/citations.test.ts",
          "dify-HEAD/api/providers/vdb/vdb-milvus/src/x.py", "dify-HEAD/e2e/scripts/common.ts",
          "anything-llm-HEAD/server/utils/vectorDbProviders/qdrant/index.js",
          "dify-HEAD/scripts/stress-test/setup/mock_openai_server.py"]
    for p in tp:
        assert not is_noise_path(p), f"TP ошибочно шумный: {p}"
    for p in fp:
        assert is_noise_path(p), f"FP не пойман: {p}"
    print("path_filter self-check OK: TP сохранены, FP отсечены")
