import json, urllib.request, time
M = "hf.co/yuxinlu1/gemma-4-12B-coder-fable5-composer2.5-v1-GGUF:latest"
sysp = 'Ты — детектор КЛАССИЧЕСКИХ уязвимостей. Классы: a3_sqli, a5_cmdi, b2_idor. Ответ строго JSON: {"classes": [...]}'
code = "def login(u): return db.query('select * from users where name=' + u)"
for think in (False, True):
    p = {"model": M, "stream": False, "think": think,
         "options": {"temperature": 0, "num_predict": 512},
         "messages": [{"role": "user", "content": sysp + "\n\n" + code}]}
    r = urllib.request.Request("http://127.0.0.1:11434/api/chat", data=json.dumps(p).encode(),
                               headers={"Content-Type": "application/json"})
    t = time.time()
    try:
        d = json.load(urllib.request.urlopen(r, timeout=180))
        m = d.get("message", {})
        dt = time.time() - t
        print("think=%s  %.1fs  content=%r  thinking_len=%d" % (think, dt, (m.get("content") or "")[:140], len(m.get("thinking") or "")))
    except Exception as e:
        print("think=%s ERROR %s" % (think, e))
