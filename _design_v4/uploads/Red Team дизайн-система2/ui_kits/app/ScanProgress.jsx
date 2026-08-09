window.ScanProgress = function ScanProgress({ go, repo }) {
  const { Stage, Progress, TopNav, Button, Card } = UI;
  const [t, setT] = React.useState(0); // 0..100 симуляция
  React.useEffect(() => {
    const iv = setInterval(() => setT(x => {
      if (x >= 100) { clearInterval(iv); return 100; }
      return x + 1.2;
    }), 90);
    return () => clearInterval(iv);
  }, []);
  React.useEffect(() => { if (t >= 100) { const to = setTimeout(() => go("results"), 700); return () => clearTimeout(to); } }, [t]);
  const found = Math.min(84, Math.round(t * 1.15));
  const checked = Math.max(0, Math.min(84, Math.round((t - 40) * 1.9)));
  const stages = [
    { at: 8, label: "Клонирование", meta: "312 файлов" },
    { at: 18, label: "Определение стека", meta: "Next.js + Supabase" },
    { at: 55, label: "Поиск кандидатов (Гончая)", meta: found + " найдено" },
    { at: 92, label: "Проверка эксплуатируемости (Стратег)", meta: checked + "/84" },
    { at: 101, label: "Формирование отчёта", meta: "" },
  ];
  return (
    <div>
      <TopNav go={go} right={<Button variant="ghost" size="sm" onClick={() => go("landing")}>Отменить</Button>} />
      <div style={{ maxWidth: 640, margin: "0 auto", padding: "72px 24px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px/1.3 var(--font-ui)", margin: "0 0 4px" }}>Сканирую</h2>
        <div style={{ font: "14px var(--font-mono)", color: "var(--text-2)", marginBottom: 32 }}>{repo || "github.com/user/repo"}</div>
        <Card pad={24} style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          {stages.map((s, i) => (
            <Stage key={i} label={s.label} meta={t > s.at ? s.meta : (t > (stages[i - 1] ? stages[i - 1].at : -1) ? s.meta : "")}
              status={t > s.at ? "done" : (i === 0 || t > stages[i - 1].at) ? "active" : "pending"} />
          ))}
          <div style={{ marginTop: 20 }}>
            <Progress value={Math.min(100, t)} eta={t < 100 ? "~" + Math.max(1, Math.round((100 - t) * 0.55)) + " сек" : "готово"} />
          </div>
        </Card>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 24, padding: "14px 18px",
          border: "1px dashed var(--border-2)", borderRadius: "var(--radius-l)" }}>
          <span style={{ font: "13px var(--font-ui)", color: "var(--text-2)", flex: 1 }}>Крупный репо? Пришлём на почту, когда готово:</span>
          <input placeholder="email" style={{ background: "var(--bg-inset)", border: "1px solid var(--border-2)",
            borderRadius: "var(--radius-s)", padding: "6px 10px", color: "var(--text-1)", font: "13px var(--font-mono)", outline: "none", width: 180 }} />
          <Button variant="secondary" size="sm">Ок</Button>
        </div>
      </div>
    </div>
  );
};
