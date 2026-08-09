window.Dashboard = function Dashboard({ go }) {
  const { Card, Button, Caps, SevDot } = UI;
  const [depth, setDepth] = React.useState(1440);
  const S = window.STATS;
  const kpi = [
    ["Confirmed сейчас", String(S.confirmed), "var(--sev-critical)",
      S.review + " needs review · " + S.likelyFp + " likely FP", "exploitable"],
    ["Новых с прошлого скана", String(S.newCount), "var(--sev-high)", "алерт ушёл в #appsec", "new"],
    ["MTTR", S.mttr, "var(--text-1)", "SLA critical — 3 д", "mttr"],
    ["AI-native долг", String(S.aiDebt), "var(--tag-violet)", S.aiShare + "% открытых", "aidebt"],
  ];
  // Все глубины считаются из журнала: i = 0 — самая старая корзина слева, «сейчас» справа
  const buckets = React.useMemo(() => {
    const n = depth === 60 ? 6 : depth === 300 ? 5 : depth === 1440 ? 6 : 7;
    const step = depth / n;
    const inWin = (t, from, to) => { const m = (window.NOW - t) / 60000; return m >= from && m < to; };
    const unit = depth === 60 ? "м" : depth === 10080 ? "д" : "ч";
    const div = depth === 60 ? 1 : depth === 10080 ? 1440 : 60;
    return Array.from({ length: n }, (_, i) => {
      const from = depth - (i + 1) * step, to = depth - i * step;
      return {
        w: "−" + Math.round(to / div) + unit, from, to,
        introduced: window.EVENTS.filter(e => inWin(e.found, from, to)).length,
        fixed: window.EVENTS.filter(e => e.closedAt && inWin(e.closedAt, from, to)).length,
      };
    });
  }, [depth]);
  const maxB = Math.max(4, ...buckets.map(b => Math.max(b.introduced, b.fixed)));

  // Гистограмма за последние сутки: вершина = класс
  const dayByClass = React.useMemo(() => {
    const ev = window.eventsFor({ minutes: 1440 });
    const map = {};
    ev.forEach(e => { map[e.cls] = (map[e.cls] || 0) + 1; });
    return Object.entries(map).sort((a, b) => b[1] - a[1]);
  }, []);
  const maxDay = Math.max(...dayByClass.map(([, n]) => n), 1);

  return (
    <div>
      <PageHead title="Risk posture" sub="4 репозитория · последний скан 14:02 · тщательный · balanced"
        live="сканер активен"
        right={<React.Fragment>
          <Button variant="secondary" size="sm">Экспорт SARIF</Button>
          <Button size="sm" onClick={() => go("findings")}>К находкам</Button>
        </React.Fragment>} />
      <div style={{ padding: "24px 32px 48px", display: "flex", flexDirection: "column", gap: 20 }}>
        <Card pad={0}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)" }}>
            {kpi.map(([label, val, color, note, key], i) => (
              <button key={label} onClick={() => go("kpi", { kpiKey: key })}
                title={label + " — раскрыть, как считается"}
                onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
                onMouseLeave={e => e.currentTarget.style.background = "transparent"}
                style={{ padding: "18px 20px", textAlign: "left", cursor: "pointer", border: "none",
                  background: "transparent", transition: "background var(--transition-fast)",
                  borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                <Caps>{label}</Caps>
                <div style={{ font: "400 32px/1.15 var(--font-mono)", letterSpacing: "-0.03em", color, margin: "12px 0 6px" }}>{val}</div>
                <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                  <span style={{ font: "12px var(--font-ui)", color: "var(--text-3)" }}>{note}</span>
                  <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>→</span>
                </div>
              </button>
            ))}
          </div>
        </Card>

        <div style={{ display: "grid", gridTemplateColumns: "1.4fr 1fr", gap: 14, alignItems: "start" }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <Card pad={20}>
              <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 18, flexWrap: "wrap" }}>
                <Caps style={{ flex: 1 }}>Introduced vs fixed</Caps>
                <div style={{ display: "flex", gap: 2, padding: 2, borderRadius: "var(--radius-m)",
                  border: "1px solid var(--border-1)" }}>
                  {window.DEPTHS.map(([l, m]) => (
                    <button key={l} onClick={() => setDepth(m)}
                      style={{ padding: "4px 10px", border: "none", cursor: "pointer", borderRadius: 4,
                        font: "400 12px var(--font-mono)", letterSpacing: "-0.02em",
                        background: depth === m ? "rgba(255,255,255,0.08)" : "transparent",
                        color: depth === m ? "var(--text-1)" : "var(--text-3)",
                        transition: "all var(--transition-fast)" }}>{l}</button>
                  ))}
                </div>
              </div>
              <div style={{ display: "flex", gap: 8, marginBottom: 14 }}>
                <span style={{ display: "flex", alignItems: "center", gap: 6, font: "11.5px var(--font-mono)", color: "var(--text-2)" }}>
                  <span style={{ width: 8, height: 8, borderRadius: 2, background: "var(--sev-critical)" }} />introduced</span>
                <span style={{ display: "flex", alignItems: "center", gap: 6, font: "11.5px var(--font-mono)", color: "var(--text-2)" }}>
                  <span style={{ width: 8, height: 8, borderRadius: 2, background: "var(--confirm)" }} />fixed</span>
                <span style={{ marginLeft: "auto", font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>клик по колонке — список с PR и CR</span>
              </div>
              <div style={{ display: "flex", gap: 18, alignItems: "flex-end", height: 150 }}>
                {buckets.map((w, bi) => (
                  <div key={w.w + bi} style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", gap: 8 }}>
                    <div style={{ display: "flex", gap: 5, alignItems: "flex-end", height: 120 }}>
                      {[["introduced", w.introduced, "var(--sev-critical)"], ["fixed", w.fixed, "var(--confirm)"]].map(([kind, n, color]) => (
                        <button key={kind} title={w.w + " · " + kind + ": " + n + " — открыть список"}
                          onClick={() => go("drill", { window: { from: w.from, to: w.to, label: w.w }, kind })}
                          onMouseEnter={e => e.currentTarget.style.filter = "brightness(1.25)"}
                          onMouseLeave={e => e.currentTarget.style.filter = "none"}
                          style={{ width: 16, height: Math.max(2, (n / maxB) * 120), background: color, border: "none", padding: 0,
                            borderRadius: "3px 3px 0 0", cursor: "pointer", transition: "filter var(--transition-fast)" }} />
                      ))}
                    </div>
                    <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)" }}>{w.w}</span>
                  </div>
                ))}
              </div>
            </Card>

            <Card pad={20}>
              <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 18 }}>
                <Caps style={{ flex: 1 }}>Найдено за сутки — по классам</Caps>
                <span style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>клик по точке — срез класса</span>
              </div>
              <ClassTrend go={go} data={dayByClass} max={maxDay} />
            </Card>
          </div>

          <LiveClassLog go={go} />
        </div>
      </div>
    </div>
  );
};

// Линия тренда: точка = класс. Рисуем 1:1 в пиксельных единицах (без downscale),
// подписи и хит-зоны — HTML-оверлей, чтобы шрифт и цели клика не масштабировались.
function ClassTrend({ go, data, max }) {
  const box = React.useRef(null);
  const [w, setW] = React.useState(0);
  const [hover, setHover] = React.useState(null);
  React.useEffect(() => {
    const el = box.current;
    if (!el) return;
    const measure = () => setW(el.clientWidth);
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const H = 176, padL = 30, padR = 14, padT = 16, padB = 30;
  const n = Math.max(2, data.length);
  const width = w;
  const x = i => padL + (i * (width - padL - padR)) / (n - 1);
  const y = v => padT + (1 - v / max) * (H - padT - padB);
  const pts = data.map(([cls, v], i) => ({ cls, v, i, cx: x(i), cy: y(v), ai: window.CLASSES[cls].kind === "ai" }));
  const line = pts.map(p => p.cx.toFixed(1) + "," + p.cy.toFixed(1)).join(" ");
  const area = "M" + padL + "," + y(0) + " L" + pts.map(p => p.cx.toFixed(1) + "," + p.cy.toFixed(1)).join(" L") + " L" + x(n - 1) + "," + y(0) + " Z";
  const ticks = [0, Math.round(max / 2), max];
  return (
    <div ref={box} style={{ position: "relative", height: H }}>
      {w ? (
        <React.Fragment>
          <svg width={width} height={H} viewBox={"0 0 " + width + " " + H}
            style={{ display: "block", position: "absolute", inset: 0 }}>
            {ticks.map(t => (
              <line key={t} x1={padL} x2={width - padR} y1={y(t)} y2={y(t)} stroke="var(--border-1)" strokeWidth="1" />
            ))}
            <path d={area} fill="rgba(99, 102, 241, 0.10)" />
            <polyline points={line} fill="none" stroke="var(--tag-violet)" strokeWidth="2"
              strokeLinejoin="round" strokeLinecap="round" />
            {pts.map(p => (
              <circle key={p.cls} cx={p.cx} cy={p.cy} r={hover === p.cls ? 6 : 4}
                fill={p.ai ? "var(--tag-violet)" : "var(--bg-0)"}
                stroke={p.ai ? "var(--tag-violet)" : "var(--text-2)"} strokeWidth="2" />
            ))}
          </svg>

          {ticks.map(t => (
            <span key={"tick" + t} style={{ position: "absolute", left: 0, top: y(t) - 7, width: padL - 8,
              textAlign: "right", font: "10.5px var(--font-mono)", color: "var(--text-3)", pointerEvents: "none" }}>{t}</span>
          ))}

          {pts.map(p => (
            <button key={p.cls} onClick={() => go("scope", { scope: { cls: p.cls } })}
              onMouseEnter={() => setHover(p.cls)} onMouseLeave={() => setHover(null)}
              title={p.cls + " · " + window.CLASSES[p.cls].name + ": " + p.v + " за сутки"}
              style={{ position: "absolute", left: p.cx - 14, top: padT - 6, width: 28, height: H - padT - 4,
                display: "flex", flexDirection: "column", justifyContent: "flex-end", alignItems: "center",
                padding: 0, border: "none", cursor: "pointer",
                background: hover === p.cls ? "rgba(255,255,255,0.05)" : "transparent",
                borderRadius: "var(--radius-s)", transition: "background var(--transition-fast)" }}>
              <span style={{ font: "10.5px var(--font-mono)", letterSpacing: "-0.02em",
                color: hover === p.cls ? "var(--text-1)" : "var(--text-3)" }}>{p.cls}</span>
            </button>
          ))}

          {hover ? (() => {
            const p = pts.find(q => q.cls === hover);
            const left = Math.min(Math.max(p.cx - 72, 0), width - 144);
            return (
              <div style={{ position: "absolute", left, top: 0, width: 144, padding: "8px 10px", pointerEvents: "none",
                background: "var(--bg-2)", border: "1px solid var(--border-2)", borderRadius: "var(--radius-m)",
                boxShadow: "var(--shadow-raised)" }}>
                <div style={{ font: "11px var(--font-mono)", color: "var(--text-2)" }}>{p.cls} · {window.CLASSES[p.cls].name}</div>
                <div style={{ font: "400 18px var(--font-mono)", color: "var(--text-1)", marginTop: 3 }}>{p.v}</div>
              </div>
            );
          })() : null}
        </React.Fragment>
      ) : null}
    </div>
  );
}

// Живая лента: новые находки приходят сверху, как онлайн-лог
function LiveClassLog({ go }) {
  const { Card, Caps, SevDot } = UI;
  const seed = React.useMemo(() => [...window.EVENTS].sort((a, b) => b.found - a.found).slice(0, 40), []);
  const [items, setItems] = React.useState(() => seed.slice(0, 9));
  const cursor = React.useRef(9);
  React.useEffect(() => {
    const iv = setInterval(() => {
      const src = seed[cursor.current % seed.length];
      cursor.current += 1;
      setItems(list => {
        // новая запись всегда свежее текущей головы — лента идёт вверх по времени
        const head = list[0];
        const found = new Date(+head.found + 60000 * (1 + Math.floor(Math.random() * 4)));
        return [{ ...src, found, key: src.id + "-" + cursor.current, live: true }, ...list].slice(0, 9);
      });
    }, 3200);
    return () => clearInterval(iv);
  }, [seed]);
  return (
    <Card pad={0} style={{ display: "flex", flexDirection: "column", maxHeight: 520 }}>
      <div style={{ padding: "18px 20px 12px", display: "flex", alignItems: "center", gap: 10 }}>
        <Caps style={{ flex: 1 }}>Поток находок</Caps>
        <UI.Live label="live" />
      </div>
      <div style={{ overflow: "hidden", borderTop: "1px solid var(--border-1)" }}>
        {items.map((e, i) => (
          <button key={e.key || e.id} onClick={() => go("scope", { scope: { cls: e.cls } })}
            onMouseEnter={ev => ev.currentTarget.style.background = "var(--bg-2)"}
            onMouseLeave={ev => ev.currentTarget.style.background = "transparent"}
            style={{ display: "grid", gridTemplateColumns: "44px 10px 1fr auto", gap: 10, alignItems: "center",
              width: "100%", textAlign: "left", padding: "10px 20px", cursor: "pointer",
              border: "none", borderBottom: "1px solid var(--border-1)", background: "transparent",
              animation: i === 0 ? "rt-up 0.35s ease-out" : "none", transition: "background var(--transition-fast)" }}>
            <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)" }}>{window.fmtTime(e.found)}</span>
            <SevDot level={e.sev} />
            <span style={{ minWidth: 0 }}>
              <span style={{ display: "block", font: "12.5px var(--font-mono)", color: "var(--text-body)",
                overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {e.cls} · {e.repo}</span>
              <span style={{ display: "block", font: "11px var(--font-ui)", color: "var(--text-3)", marginTop: 2,
                overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.title}</span>
            </span>
            <span style={{ display: "flex", alignItems: "center", gap: 6, flex: "none" }}>
              <VerdictTag verdict={e.confidence} short />
              <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)" }}>{e.sev}</span></span>
          </button>
        ))}
      </div>
      <div style={{ padding: "10px 20px", font: "11px var(--font-mono)", color: "var(--text-3)" }}>
        класс · репозиторий · критичность · таймстемп — клик открывает срез класса</div>
    </Card>
  );
}
