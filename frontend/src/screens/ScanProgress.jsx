// S2 — Прогресс скана: стадии Гончая/Стратег + реальный демо-скан. Прогресс ждёт готовности данных.
import React from "react";
import { UI } from "../ui.jsx";

export default function ScanProgress({ repo, run, onDone, onCancel }) {
  const { Stage, Progress, TopNav, Button, Card } = UI;
  const [t, setT] = React.useState(0);
  const [result, setResult] = React.useState(null);
  const [err, setErr] = React.useState("");

  // реальный скан (демо или авторизованный — через переданную функцию run)
  React.useEffect(() => {
    run().then(setResult).catch(e => {
      if (e.status === 402) {
        const d = e.data?.detail || {};
        setErr(`Не хватает средств: скан стоит ${((d.cost_kopecks || 0) / 100).toLocaleString("ru-RU")} ₽, пополни на ${((d.topup_needed_kopecks || 0) / 100).toLocaleString("ru-RU")} ₽.`);
      } else setErr(e.message || "Скан не удался");
    });
  }, []);

  // анимация: до 92% крутимся, дальше — только когда пришёл результат
  React.useEffect(() => {
    const iv = setInterval(() => setT(x => {
      const cap = result ? 100 : 92;
      if (x >= cap) return cap;
      return Math.min(cap, x + 1.4);
    }), 80);
    return () => clearInterval(iv);
  }, [result]);

  React.useEffect(() => {
    if (t >= 100 && result) { const to = setTimeout(() => onDone(result), 500); return () => clearTimeout(to); }
  }, [t, result]);

  const found = result ? result.findings.length : Math.round(t * 0.1);
  const stages = [
    { at: 8, label: "Клонирование", meta: result ? "готово" : "" },
    { at: 20, label: "Определение стека", meta: result ? "Next.js + Supabase" : "" },
    { at: 55, label: "Поиск кандидатов (Гончая)", meta: found ? found + " найдено" : "" },
    { at: 90, label: "Проверка эксплуатируемости (Стратег)", meta: result ? found + "/" + found : "" },
    { at: 101, label: "Формирование отчёта", meta: "" },
  ];

  return (
    <div>
      <TopNav right={<Button variant="ghost" size="sm" onClick={onCancel}>Отменить</Button>} />
      <div style={{ maxWidth: 640, margin: "0 auto", padding: "72px 24px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px/1.3 var(--font-ui)", margin: "0 0 4px" }}>Сканирую</h2>
        <div style={{ font: "14px var(--font-mono)", color: "var(--text-2)", marginBottom: 32 }}>
          {repo.replace(/^https?:\/\//, "")}</div>
        {err ? (
          <Card pad={24} style={{ color: "var(--accent)", font: "14px var(--font-ui)" }}>
            {err} <a href="#" onClick={e => { e.preventDefault(); onCancel(); }}>← назад</a>
          </Card>
        ) : (
          <Card pad={24} style={{ display: "flex", flexDirection: "column", gap: 2 }}>
            {stages.map((s, i) => (
              <Stage key={i} label={s.label} meta={t > s.at ? s.meta : ""}
                status={t > s.at ? "done" : (i === 0 || t > stages[i - 1].at) ? "active" : "pending"} />
            ))}
            <div style={{ marginTop: 20 }}>
              <Progress value={Math.min(100, t)} eta={t < 100 ? "идёт…" : "готово"} />
            </div>
          </Card>
        )}
      </div>
    </div>
  );
}
