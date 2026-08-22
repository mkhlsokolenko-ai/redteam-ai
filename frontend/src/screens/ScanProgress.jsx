// S2 — Скан как конвейер каскада: стадии с ролями и мета-счётчиками + лента событий.
// Реальный скан (демо/авторизованный) идёт через run(); анимация ждёт готовности данных.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

export default function ScanProgress({ repo, run, onDone, onCancel, tier = "thorough" }) {
  const { Progress, TopNav, Button, Card, Caps, Live } = UI;
  const [t, setT] = React.useState(0);
  const [result, setResult] = React.useState(null);
  const [err, setErr] = React.useState("");

  React.useEffect(() => {
    let stop = false;
    const fail = e => {
      const d = e.data?.detail || {};
      if (d.message) setErr(d.message);                          // demo_used / too_big / scan_failed — понятный текст
      else if (e.status === 402) {
        setErr(`Не хватает средств: скан стоит ${((d.cost_kopecks || 0) / 100).toLocaleString("ru-RU")} ₽, пополни на ${((d.topup_needed_kopecks || 0) / 100).toLocaleString("ru-RU")} ₽.`);
      } else setErr(e.message || "Скан не удался");
    };
    // Скан в очереди: сервер сразу отдаёт status=running + id → поллим до done/failed
    // (крупные репо считаются минуты; вкладку можно не держать — результат появится в кабинете).
    const poll = async id => {
      while (!stop) {
        await new Promise(r => setTimeout(r, 3000));
        if (stop) return;
        let s;
        try { s = await api.getScan(id); } catch { continue; }   // сеть моргнула — повторим
        if (s.status === "done") { if (!stop) setResult(s); return; }
        if (s.status === "failed") { if (!stop) setErr(s.error || "Скан не удался — средства не списаны."); return; }
      }
    };
    run().then(r => {
      if (stop) return;
      if (r && r.status === "running" && r.id) poll(r.id);       // очередь → поллинг
      else if (r && r.status === "failed") setErr(r.error || "Скан не удался");
      else setResult(r);                                          // done (кеш) или демо — синхронно
    }).catch(fail);
    return () => { stop = true; };
  }, []);

  // до 92% крутимся, дальше — когда пришёл результат
  React.useEffect(() => {
    const iv = setInterval(() => setT(x => {
      const cap = result ? 100 : 92;
      return x >= cap ? cap : Math.min(cap, x + 1.3);
    }), 80);
    return () => clearInterval(iv);
  }, [result]);

  React.useEffect(() => {
    if (t >= 100 && result) { const to = setTimeout(() => onDone(result), 600); return () => clearTimeout(to); }
  }, [t, result]);

  const thorough = (result?.tier || tier) === "thorough";
  const found = result ? (result.findings || []).length : null;
  const target = repo.replace(/^https?:\/\//, "");

  const stages = [
    { name: "Скоуп кода", role: "собираем файлы и определяем стек", meta: result ? "стек определён" : "сканирую…", at: 14 },
    { name: "Гончая", role: "широко ловим кандидатов — лучше лишнее, чем пропуск", meta: found != null ? found + "+ кандидатов" : "поиск…", at: 40 },
    { name: "Контекст", role: "трассируем вызовы: откуда реально приходит ввод", meta: result ? "граф вызовов" : "строю граф…", at: 62 },
    { name: "Экзекьютер", role: "строит цепочку атаки и решает эксплуатируемость", meta: found != null ? found + " находок" : "проверяю…", at: thorough ? 84 : 100 },
    ...(thorough ? [{ name: "Второй судья", role: "независимо перепроверяет, отсеивает ложное", meta: found != null ? found + " подтв." : "суд…", at: 100 }] : []),
  ];

  const events = [
    "Клонирую репозиторий и определяю стек",
    "Гончая ищет кандидатов по 20 классам (A/B/C/D)",
    "Трассирую межфайловый контекст: откуда приходит ввод",
    "Экзекьютер строит цепочки атак и проверяет эксплуатируемость",
    ...(thorough ? ["Второй судья независимо перепроверяет спорное"] : []),
    ...(result ? [`Готово: ${found} ${found === 1 ? "находка" : found >= 2 && found <= 4 ? "находки" : "находок"} · оценка ${result.grade || "?"}`] : []),
  ];
  const shown = events.slice(0, Math.max(1, Math.ceil((t / 100) * events.length)));

  if (err) {
    return (
      <div>
        <TopNav right={<Button variant="ghost" size="sm" onClick={onCancel}>Отменить</Button>} />
        <div style={{ maxWidth: 640, margin: "0 auto", padding: "72px 24px", animation: "rt-up 0.4s ease-out" }}>
          <Card pad={24} style={{ color: "var(--sev-critical)", font: "14px/1.6 var(--font-ui)" }}>
            {err} <a href="#" onClick={e => { e.preventDefault(); onCancel(); }} style={{ color: "var(--accent)" }}>← назад</a>
          </Card>
        </div>
      </div>
    );
  }

  return (
    <div>
      <TopNav right={<Button variant="ghost" size="sm" onClick={onCancel}>Отменить</Button>} />
      <div style={{ maxWidth: 900, margin: "0 auto", padding: "48px 24px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 4 }}>
          <h2 style={{ font: "510 22px var(--font-ui)", margin: 0, color: "var(--text-1)" }}>Сканирую</h2>
          <Live label={(thorough ? "тщательный" : "быстрый") + " скан"} />
        </div>
        <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginBottom: 6 }}>{target}</div>
        {t >= 90 && !result ? (
          <div style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginBottom: 24 }}>
            Крупный репозиторий — тщательный проход может занять несколько минут. Вкладку можно не держать: результат появится в кабинете, а средства спишутся только при успешном скане.</div>
        ) : <div style={{ marginBottom: 24 }} />}

        <Card pad={0} style={{ overflowX: "auto" }}>
          <div style={{ display: "flex", minWidth: 720 }}>
            {stages.map((s, i) => {
              const done = t >= s.at;
              const active = !done && (i === 0 || t >= stages[i - 1].at);
              return (
                <div key={s.name} style={{ flex: 1, padding: "18px 16px",
                  borderLeft: i ? "1px solid var(--border-1)" : "none",
                  background: active ? "var(--bg-2)" : "transparent" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ width: 14, textAlign: "center", flex: "none", font: "510 12px var(--font-mono)",
                      color: done ? "var(--confirm)" : active ? "var(--accent)" : "var(--text-3)",
                      animation: active ? "rt-pulse 1.6s ease-in-out infinite" : "none" }}>
                      {done ? "✓" : active ? "●" : "○"}</span>
                    <span style={{ font: "510 12.5px var(--font-ui)", color: done || active ? "var(--text-1)" : "var(--text-3)" }}>{s.name}</span>
                  </div>
                  <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 8, minHeight: 34 }}>{s.role}</div>
                  <div style={{ font: "11.5px var(--font-mono)", marginTop: 6,
                    color: done || active ? "var(--text-2)" : "var(--text-3)" }}>{done || active ? s.meta : "ждёт"}</div>
                </div>
              );
            })}
          </div>
          <div style={{ padding: "16px 20px", borderTop: "1px solid var(--border-1)", display: "flex",
            alignItems: "center", gap: 16, flexWrap: "wrap", minWidth: 720 }}>
            <span style={{ flex: 1, minWidth: 220 }}>
              <Progress value={Math.min(100, t)} eta={t < 100 ? "идёт…" : "готово"} />
            </span>
            <span style={{ display: "flex", alignItems: "center", gap: 7, font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>
              <span style={{ width: 6, height: 6, borderRadius: 99, background: "var(--confirm)" }} />
              КОД НЕ УХОДИТ НАРУЖУ</span>
          </div>
        </Card>

        <Card pad={20} style={{ marginTop: 14 }}>
          <Caps style={{ marginBottom: 12 }}>Что происходит</Caps>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {shown.map((e, i) => (
              <div key={i} style={{ display: "flex", gap: 12, animation: i === shown.length - 1 ? "rt-up 0.3s ease-out" : "none" }}>
                <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", flex: "none" }}>
                  {String(Math.floor(i * 6 + 2)).padStart(2, "0")}с</span>
                <span style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-body)" }}>{e}</span>
              </div>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
