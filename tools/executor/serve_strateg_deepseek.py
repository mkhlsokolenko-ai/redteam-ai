#!/usr/bin/env python3
"""
Red Team AI — Линия B: DeepSeek-Стратег-ШИМ (второй параллельный судья).

Зачем: основной Стратег = Qwen3-32B-FP8 на clare (:8901, /judge) — узкое горло (медленный
32B-ризонинг). Пул 216к+ исчерпан по дефицитным классам, разметка не поспевает. Линия B =
ВТОРОЙ судья (DeepSeek-chat через RouterAI) на том же контракте /judge, кормит ТОТ ЖЕ
независимый Верификатор-8B (:8900). Обе линии копят CONFIRMED-метки параллельно.

Анти-коллапс §0.5 СОХРАНЁН: судья(DeepSeek) ≠ гейт(Qwen-8B) ≠ обучаемый(Qwen-32B) — три
разных семейства. Трейс входит в корпус ТОЛЬКО при независимом CONFIRMED Верификатора-8B.
Биллинг: цепочка только deepseek/qwen (директива) — жёсткий guard на входе.

Контракт (совпадает с боевым /judge на clare, потребитель — recall_pool.py):
  POST /judge {class, bundle} -> {vuln: bool, severity: str, reason: str, attack_chain: [str]}
  GET  /health -> ok

Запуск (локально, рядом с туннелем к clare :8900):
  ROUTERAI_API_KEY=... py tools/executor/serve_strateg_deepseek.py --port 8902
Тогда farm_deepseek.sh: recall_pool --strateg-url http://127.0.0.1:8902 (судья=DeepSeek)
                                    --verifier-url http://127.0.0.1:8900 (тот же гейт).
"""
import argparse, json, os, re, sys, time, urllib.request
from flask import Flask, request, jsonify

BASE = os.environ.get("ROUTERAI_BASE_URL", "https://routerai.ru/api/v1").rstrip("/")
MODEL = os.environ.get("ROUTERAI_MODEL", "deepseek/deepseek-chat")
KEY = os.environ.get("ROUTERAI_API_KEY", "")

# --- биллинг-guard: цепочка только deepseek/qwen (директива пользователя) ---
_low = MODEL.lower()
if not (_low.startswith("deepseek") or "deepseek" in _low or "qwen" in _low):
    sys.exit(f"ОТКАЗ: судья не по биллингу ({MODEL}); разрешены только deepseek/qwen.")
if not KEY:
    sys.exit("ОТКАЗ: нет ROUTERAI_API_KEY в окружении (нужен для DeepSeek-судьи Линии B).")

# Промпт-паритет с боевым Стратегом + запрос attack_chain (нужен для корпуса дообучения:
# трейс пишется только при vuln И независимом CONFIRMED Верификатора-8B).
SYS = (
    "Ты — Стратег AppSec (второй независимый судья каскада). Тебе дают bundle: целевой файл + "
    "звенья потока данных + окружение (собрано статически). Класс-кандидат: {cls}. Реально ли "
    "это уязвимость данного класса? Учитывай окружение и поток (cross-file защиты, auth, noindex, "
    "шифрование, проверку владельца, egress данных). Если уязвимость РЕАЛЬНА — построй короткую "
    "attack_chain (2-5 шагов эксплуатации: точка входа -> поток -> сток -> воздействие).\n"
    "Ответ строго ОДИН JSON-объект и ничего больше: {{\"vuln\": true|false, \"severity\": "
    "\"critical|high|medium|low\", \"reason\": \"<кратко со ссылкой на код>\", "
    "\"attack_chain\": [\"шаг1\", \"шаг2\", ...]}}. Если vuln=false — attack_chain: []."
)

app = Flask(__name__)


def _extract_json(txt):
    """Мягкий парсинг: снять ```-обёртку, взять первый {...}-блок."""
    t = txt.strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t, flags=re.I | re.M).strip()
    m = re.search(r"\{.*\}", t, re.S)
    if m:
        t = m.group(0)
    try:
        return json.loads(t)
    except Exception:
        return None


def call_deepseek(cls, bundle, retries=2, timeout=180):
    body = json.dumps({
        "model": MODEL, "temperature": 0,
        "messages": [{"role": "system", "content": SYS.format(cls=cls)},
                     {"role": "user", "content": bundle[:12000]}],
    }).encode()
    last = ""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(BASE + "/chat/completions", data=body,
                                         headers={"Authorization": "Bearer " + KEY,
                                                  "Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.loads(r.read())
            return data["choices"][0]["message"]["content"]
        except Exception as e:
            last = str(e)[:120]
            time.sleep(2.0 * (attempt + 1))
    raise RuntimeError(f"DeepSeek fail: {last}")


@app.route("/health")
def health():
    return "ok"


@app.route("/judge", methods=["POST"])
def judge():
    d = request.get_json(force=True) or {}
    cls = d.get("class", "?")
    bundle = d.get("bundle", "")
    try:
        raw = call_deepseek(cls, bundle)
    except Exception as e:
        # мягкая деградация: не роняем фарм, помечаем как не-vuln с причиной-ошибкой
        return jsonify({"vuln": False, "severity": "", "reason": f"judge-err: {str(e)[:80]}",
                        "attack_chain": []})
    obj = _extract_json(raw) or {}
    vuln = obj.get("vuln")
    if isinstance(vuln, str):
        vuln = vuln.strip().lower() == "true"
    ac = obj.get("attack_chain") or []
    if not isinstance(ac, list):
        ac = [str(ac)]
    return jsonify({
        "vuln": bool(vuln),
        "severity": str(obj.get("severity", "")),
        "reason": str(obj.get("reason", ""))[:300],
        "attack_chain": [str(x)[:300] for x in ac][:6],
    })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8902)
    args = ap.parse_args()
    print(f"DeepSeek-Стратег-шим (Линия B): model={MODEL} base={BASE} port={args.port}", flush=True)
    app.run(host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()
