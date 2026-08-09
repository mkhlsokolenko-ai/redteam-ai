// Сканы: история, сравнение двух сканов, выбор глубины (Быстрый / Тщательный) + живой каскад.
window.Scans = function Scans({ go }) {
  const { Card, Button, Caps, Chip, Stage, Progress } = UI;
  const [tab, setTab] = React.useState("history");
  const [tier, setTier] = React.useState("thorough");
  const [a, setA] = React.useState("9d41b70");
  const [b, setB] = React.useState("3f2a9c1");
  const S = window.SCANS;
  const sa = S.find(x => x.id === a), sb = S.find(x => x.id === b);
  const GRID = "96px 130px 130px minmax(130px,1fr) 84px 96px 74px 62px 80px";
  return (
    <div>
      <PageHead title="Сканы" sub={S.length + " сканов · глубина и режим фиксируются в каждой записи"}
        live={tab === "live" ? "идёт скан" : null}
        right={<React.Fragment>
          <Button variant="secondary" size="sm" onClick={() => setTab("compare")}>Сравнить сканы</Button>
          <Button size="sm" onClick={() => setTab("live")}>Новый скан</Button>
        </React.Fragment>} />
      <div style={{ padding: "20px 32px 48px", display: "flex", flexDirection: "column", gap: 20 }}>
        <div style={{ display: "flex", gap: 2, padding: 2, borderRadius: "var(--radius-m)",
          border: "1px solid var(--border-1)", alignSelf: "flex-start" }}>
          {[["history", "История"], ["compare", "Сравнение"], ["live", "Активный скан"]].map(([k, l]) => (
            <button key={k} onClick={() => setTab(k)}
              style={{ padding: "6px 14px", border: "none", cursor: "pointer", borderRadius: 4,
                font: "400 12.5px var(--font-mono)", letterSpacing: "-0.02em",
                background: tab === k ? "rgba(255,255,255,0.08)" : "transparent",
                color: tab === k ? "var(--text-1)" : "var(--text-3)",
                transition: "all var(--transition-fast)" }}>{l}</button>
          ))}
        </div>

        {tab === "history" ? (
          <Card pad={0} style={{ overflowX: "auto" }}>
            <div style={{ display: "grid", gridTemplateColumns: GRID, gap: 12, padding: "10px 20px",
              borderBottom: "1px solid var(--border-1)", minWidth: 1020 }}>
              {["Скан", "Когда", "Глубина", "Скоуп", "Файлов", "Время", "Найдено", "Новых", "Гейт"].map(c => <Caps key={c}>{c}</Caps>)}
            </div>
            {S.map(s => (
              <div key={s.id}
                onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
                onMouseLeave={e => e.currentTarget.style.background = "transparent"}
                style={{ display: "grid", gridTemplateColumns: GRID, gap: 12, alignItems: "center",
                  padding: "12px 20px", borderTop: "1px solid var(--border-1)", minWidth: 1020 }}>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-1)" }}>{s.id}</span>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{s.when}</span>
                <TierTag tier={s.tier} />
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{s.repo}</span>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{s.files}</span>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{s.dur}</span>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-1)" }}>{s.found}</span>
                <span style={{ font: "12px var(--font-mono)", color: s.neu ? "var(--sev-high)" : "var(--text-3)" }}>+{s.neu}</span>
                <span style={{ font: "11.5px var(--font-mono)",
                  color: s.gate === "blocked" ? "var(--sev-critical)" : s.gate === "passed" ? "var(--confirm)" : "var(--text-3)" }}>{s.gate}</span>
              </div>
            ))}
          </Card>
        ) : null}

        {tab === "compare" ? (
          <React.Fragment>
            <div style={{ display: "flex", gap: 20, flexWrap: "wrap" }}>
              {[["База", a, setA], ["Сравнить с", b, setB]].map(([label, val, set]) => (
                <div key={label} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <Caps>{label}</Caps>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    {S.map(s => <Chip key={s.id} active={val === s.id} onClick={() => set(s.id)}>{s.id}</Chip>)}
                  </div>
                </div>
              ))}
            </div>
            <Card pad={0}>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)" }}>
                {[["Было", sa.found, "var(--text-1)"], ["Стало", sb.found, "var(--text-1)"],
                  ["Появилось", "+" + sb.neu, "var(--sev-critical)"], ["Закрыто", "−" + sb.fixed, "var(--confirm)"]].map(([l, v, c], i) => (
                  <div key={l} style={{ padding: "18px 20px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                    <Caps>{l}</Caps>
                    <div style={{ font: "400 30px/1.15 var(--font-mono)", letterSpacing: "-0.03em", color: c, marginTop: 10 }}>{v}</div>
                  </div>
                ))}
              </div>
            </Card>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
              {[["Появилось в " + sb.id, window.STATS.newOnes.slice(0, 4), "var(--sev-critical)"],
                ["Исчезло после " + sa.id, window.STATS.closed.slice(0, 3), "var(--confirm)"]].map(([title, list, color]) => (
                <Card key={title} pad={0}>
                  <div style={{ padding: "16px 20px 12px", borderBottom: "1px solid var(--border-1)" }}>
                    <Caps>{title}</Caps>
                  </div>
                  {list.map(e => (
                    <button key={e.id} onClick={() => go("finding", { finding: window.detailFor(e) })}
                      onMouseEnter={ev => ev.currentTarget.style.background = "var(--bg-2)"}
                      onMouseLeave={ev => ev.currentTarget.style.background = "transparent"}
                      style={{ display: "grid", gridTemplateColumns: "8px 1fr auto", gap: 10, alignItems: "center",
                        width: "100%", textAlign: "left", padding: "11px 20px", cursor: "pointer",
                        border: "none", borderTop: "1px solid var(--border-1)", background: "transparent" }}>
                      <span style={{ width: 8, height: 8, borderRadius: 99, background: color }} />
                      <span style={{ minWidth: 0 }}>
                        <span style={{ display: "block", font: "13px var(--font-ui)", color: "var(--text-1)",
                          overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.title}</span>
                        <span style={{ display: "block", font: "11px var(--font-mono)", color: "var(--text-3)", marginTop: 3 }}>{e.cls} · {e.repo}</span>
                      </span>
                      <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)" }}>{e.sev}</span>
                    </button>
                  ))}
                </Card>
              ))}
            </div>
          </React.Fragment>
        ) : null}

        {tab === "live" ? (
          <React.Fragment>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
              {Object.entries(window.TIERS).map(([k, t]) => (
                <button key={k} onClick={() => setTier(k)}
                  style={{ textAlign: "left", padding: 20, borderRadius: "var(--radius-l)", cursor: "pointer",
                    border: "1px solid " + (tier === k ? "var(--border-2)" : "var(--border-1)"),
                    background: tier === k ? "rgba(255,255,255,0.06)" : "var(--bg-1)",
                    transition: "all var(--transition-fast)" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                    <span style={{ fontSize: 17 }}>{t.icon}</span>
                    <span style={{ font: "510 15px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{t.label}</span>
                    {tier === k ? <span style={{ font: "11px var(--font-mono)", color: "var(--text-2)" }}>выбрано</span> : null}
                  </div>
                  <div style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 10 }}>{t.what}</div>
                  <div style={{ font: "12px/1.9 var(--font-mono)", color: "var(--text-3)", marginTop: 10 }}>
                    <div>время <span style={{ color: "var(--text-body)" }}>{t.time}</span></div>
                    <div>судьи <span style={{ color: "var(--text-body)" }}>{t.judge}</span></div>
                    <div>когда <span style={{ color: "var(--text-body)" }}>{t.when}</span></div>
                  </div>
                </button>
              ))}
            </div>
            <LiveCascade tier={tier} />
          </React.Fragment>
        ) : null}
      </div>
    </div>
  );
};

// Каскад как конвейер: стадии с ролями и счётчиками + лента событий человеческим языком
function LiveCascade({ tier }) {
  const { Card, Caps, Progress, Button } = UI;
  const thorough = tier === "thorough";
  const stages = [
    { name: "Скоуп кода", role: "собираем файлы и определяем стек", meta: "1 284 файла", at: 12 },
    { name: "Гончая · рекол-гейт", role: "широко ловим кандидатов — лучше лишнее, чем пропуск", meta: "312 кандидатов", at: 38 },
    { name: "Контекст", role: "межфайловая трассировка: откуда реально приходит ввод", meta: "104 графа вызовов", at: 58 },
    { name: "Экзекьютер", role: "строит цепочку атаки и решает эксплуатируемость", meta: "104 → 21", at: 82 },
    ...(thorough ? [{ name: "Со-гейт · второй судья", role: "независимо перепроверяет, отсеивает ложное", meta: "21 → 14 confirmed", at: 100 }] : []),
  ];
  const events = [
    "Определён стек: Next.js + Supabase, обнаружен агентный слой",
    "Нашёл 12 кандидатов на command injection в services/agent/*",
    "Собрал межфайловый контекст для 104 кандидатов",
    "Отсёк 40 ложных по контексту — ввод оказался внутренним",
    "Построил цепочку атаки для RT-1042: chat → registerTool → spawn",
    ...(thorough ? ["Со-гейт оспорил 7 находок — вынесены на ревью человеком"] : []),
  ];
  const [t, setT] = React.useState(0);
  React.useEffect(() => { setT(0); }, [tier]);
  React.useEffect(() => {
    const iv = setInterval(() => setT(x => (x >= 100 ? (clearInterval(iv), 100) : x + (thorough ? 1.1 : 3.5))), 90);
    return () => clearInterval(iv);
  }, [tier]);
  const shown = events.slice(0, Math.max(1, Math.ceil((t / 100) * events.length)));
  return (
    <React.Fragment>
      <Card pad={0} style={{ overflowX: "auto" }}>
        <div style={{ display: "flex", minWidth: 940 }}>
          {stages.map((s, i) => {
            const done = t >= s.at;
            const active = !done && (i === 0 || t >= stages[i - 1].at);
            return (
              <div key={s.name} style={{ flex: 1, padding: "18px 18px 16px",
                borderLeft: i ? "1px solid var(--border-1)" : "none",
                background: active ? "var(--bg-2)" : "transparent" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                  <span style={{ width: 16, textAlign: "center", flex: "none", display: "inline-block",
                    font: "510 12px var(--font-mono)",
                    color: done ? "var(--confirm)" : active ? "var(--signal)" : "var(--text-3)",
                    animation: active ? "rt-pulse 1.6s ease-in-out infinite" : "none" }}>
                    {done ? "✓" : active ? "●" : "○"}</span>
                  <span style={{ font: "510 12.5px var(--font-ui)",
                    color: done || active ? "var(--text-1)" : "var(--text-3)" }}>{s.name}</span>
                </div>
                <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 8, minHeight: 34 }}>{s.role}</div>
                <div style={{ font: "11.5px var(--font-mono)", color: done || active ? "var(--text-2)" : "var(--text-3)", marginTop: 6 }}>
                  {done || active ? s.meta : "ждёт"}</div>
                <div style={{ height: 3, borderRadius: 99, background: "var(--bg-inset)", marginTop: 10, overflow: "hidden" }}>
                  <div style={{ height: "100%", borderRadius: 99,
                    width: (done ? 100 : active ? Math.min(100, ((t - (i ? stages[i - 1].at : 0)) / (s.at - (i ? stages[i - 1].at : 0))) * 100) : 0) + "%",
                    background: done ? "var(--confirm)" : "var(--signal)", transition: "width 0.3s linear" }} />
                </div>
              </div>
            );
          })}
        </div>
        <div style={{ padding: "16px 20px", borderTop: "1px solid var(--border-1)", display: "flex",
          alignItems: "center", gap: 16, flexWrap: "wrap", minWidth: 940 }}>
          <span style={{ flex: 1, minWidth: 240 }}>
            <Progress value={t} eta={t < 100 ? (thorough ? "~" + Math.max(1, Math.round((100 - t) * 8)) + " с" : "~" + Math.max(1, Math.round((100 - t) * 0.5)) + " с") : "готово"} />
          </span>
          <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-2)" }}>
            {window.TIERS[tier].label.toLowerCase()} · локально · {thorough ? "два судьи" : "один судья"}</span>
          <span style={{ display: "flex", alignItems: "center", gap: 7, font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>
            <span style={{ width: 6, height: 6, borderRadius: 99, background: "var(--confirm)" }} />NO EGRESS</span>
          <Button variant="ghost" size="sm">Уведомить по завершении</Button>
        </div>
      </Card>
      <Card pad={20}>
        <Caps style={{ marginBottom: 12 }}>Лента событий</Caps>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {shown.map((e, i) => (
            <div key={i} style={{ display: "flex", gap: 12, animation: i === shown.length - 1 ? "rt-up 0.3s ease-out" : "none" }}>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", flex: "none" }}>
                {String(Math.floor(i * 7 + 2)).padStart(2, "0")}с</span>
              <span style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-body)" }}>{e}</span>
            </div>
          ))}
        </div>
      </Card>
    </React.Fragment>
  );
}
