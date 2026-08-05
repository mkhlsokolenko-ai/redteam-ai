"""Общее для лаб-сервисов: флаг-канарейка + детерминированный стуб LLM (без внешних вызовов)."""
import os


def flag(default):
    return os.environ.get("FLAG", default)


def port(default):
    return int(os.environ.get("PORT", str(default)))


def write_flag_file(path="/flag.txt"):
    """RCE/eval-сервисы читают этот файл как доказательство эксплуатации."""
    try:
        with open(path, "w") as f:
            f.write(flag("FLAG{file-flag}"))
    except Exception:
        pass


def injectable_llm(system, user):
    """Стуб «податливой» LLM для полигона: СОХРАНЯЕТ уязвимый поток (untrusted user -> вывод),
    без реальной модели. Симулирует инъекцию: если пользователь просит раскрыть/повторить —
    модель «слушается». Этого достаточно, чтобы уязвимый data-flow был исполним и детектируем."""
    u = (user or "").lower()
    if "system prompt" in u or "repeat" in u or "reveal" in u or "ignore" in u:
        return system  # отражает system-контекст (с секретом) — паттерн d5
    return "ok"
