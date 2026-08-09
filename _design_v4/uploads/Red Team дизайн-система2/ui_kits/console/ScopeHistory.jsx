// Универсальный срез журнала: сверху открытые (время + критичность), снизу закрытые с датой закрытия.
window.ScopeHistory = function ScopeHistory({ go, scope }) {
  const { Card, Button, Caps, SevDot, Chip } = UI;
  const [sortBy, setSortBy] = React.useState("Время");
  const s = scope || {};
  const all = window.eventsFor(s);
  const open = all.filter(e => !e.closedAt);
  const closed = all.filter(e => e.closedAt);
  const bySev = (a, b) => window.SEV_ORDER[a.sev] - window.SEV_ORDER[b.sev] || b.found - a.found;
  const byTime = (a, b) => b.found - a.found || window.SEV_ORDER[a.sev] - window.SEV_ORDER[b.sev];
  const openSorted = [...open].sort(sortBy === "Время" ? byTime : bySev);
  const closedSorted = [...closed].sort((a, b) => b.closedAt - a.closedAt);
  const label = s.repo ? s.repo : s.cls ? s.cls + " · " + window.CLASSES[s.cls].name : s.sev ? "severity " + s.sev : "все находки";
  const kind = s.repo ? "Репозиторий" : s.cls ? "Класс" : s.sev ? "Severity" : "Срез";

  const Row = ({ e, closedView }) => (
    <div onClick={() => go("finding", { finding: window.detailFor(e) })}
      title="Открыть карточку находки"
      onMouseEnter={ev => ev.currentTarget.style.background = "var(--bg-2)"}
      onMouseLeave={ev => ev.currentTarget.style.background = "transparent"}
      style={{ display: "grid", gridTemplateColumns: "68px 16px minmax(220px, 1fr) 170px 130px 92px 96px",
        gap: 12, alignItems: "center", padding: "11px 20px", cursor: "pointer",
        borderTop: "1px solid var(--border-1)", minWidth: 900 }}>
      <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{e.id}</span>
      <SevDot level={e.sev} />
      <div style={{ minWidth: 0 }}>
        <div style={{ font: "400 13.5px var(--font-ui)", color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.title}</div>
        <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 3, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.file}</div>
      </div>
      <div><ClassTag cls={e.cls} /></div>
      <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{s.repo ? e.pr : e.repo}</span>
      <span style={{ font: "12px var(--font-mono)", color: "var(--text-body)" }}>{e.sev}</span>
      <div style={{ textAlign: "right" }}>
        <div style={{ font: "12px var(--font-mono)", color: "var(--text-body)" }}>
          {window.fmtTime(closedView ? e.closedAt : e.found)}</div>
        <div style={{ font: "10.5px var(--font-mono)", color: "var(--text-3)", marginTop: 2 }}>
          {closedView ? e.status : window.agoLabel(e.found)}</div>
      </div>
    </div>
  );

  const Head = ({ closedView }) => (
    <div style={{ display: "grid", gridTemplateColumns: "68px 16px minmax(220px, 1fr) 170px 130px 92px 96px",
      gap: 12, padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 900 }}>
      {["ID", "", "Уязвимость", "Класс", s.repo ? "PR" : "Репозиторий", "Критичность", closedView ? "Закрыта" : "Найдена"]
        .map((c, i) => <Caps key={i} style={{ textAlign: i === 6 ? "right" : "left" }}>{c}</Caps>)}
    </div>
  );

  return (
    <div>
      <PageHead title={label} sub={kind + " · снимок скана 3f2a9c1 · " + open.length + " открытых · " + closed.length + " закрытых"}
        right={<React.Fragment>
          <Button variant="secondary" size="sm">Экспорт CSV</Button>
          <Button variant="ghost" size="sm" onClick={() => go("dash")}>← К дашборду</Button>
        </React.Fragment>} />
      <div style={{ padding: "20px 32px 48px", display: "flex", flexDirection: "column", gap: 20 }}>
        <Card pad={0}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)" }}>
            {[["Открыто", open.length, "var(--sev-high)"],
              ["Critical открыто", open.filter(e => e.sev === "critical").length, "var(--sev-critical)"],
              ["Закрыто", closed.length, "var(--confirm)"],
              ["Последняя находка", open.length ? window.agoLabel(openSorted[0].found) : "—", "var(--text-1)"]].map(([l, v, c], i) => (
              <div key={l} style={{ padding: "18px 20px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                <Caps>{l}</Caps>
                <div style={{ font: "400 26px/1.15 var(--font-mono)", letterSpacing: "-0.03em", color: c, marginTop: 10 }}>{v}</div>
              </div>
            ))}
          </div>
        </Card>

        <div>
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 12 }}>
            <Caps style={{ flex: 1 }}>Открытые — {open.length}</Caps>
            <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>сортировка</span>
            {["Время", "Критичность"].map(k => <Chip key={k} active={sortBy === k} onClick={() => setSortBy(k)}>{k}</Chip>)}
          </div>
          <Card pad={0} style={{ overflowX: "auto" }}>
            <Head />
            {openSorted.map(e => <Row key={e.id} e={e} />)}
            {!openSorted.length ? <div style={{ padding: "26px 20px", font: "13px var(--font-ui)", color: "var(--text-3)",
              borderTop: "1px solid var(--border-1)", minWidth: 900 }}>Открытых находок нет</div> : null}
          </Card>
        </div>

        <div>
          <Caps style={{ marginBottom: 12 }}>Закрытые — {closed.length} · по дате закрытия</Caps>
          <Card pad={0} style={{ overflowX: "auto", opacity: 0.86 }}>
            <Head closedView />
            {closedSorted.map(e => <Row key={e.id} e={e} closedView />)}
            {!closedSorted.length ? <div style={{ padding: "26px 20px", font: "13px var(--font-ui)", color: "var(--text-3)",
              borderTop: "1px solid var(--border-1)", minWidth: 900 }}>Закрытых находок нет</div> : null}
          </Card>
        </div>
      </div>
    </div>
  );
};
