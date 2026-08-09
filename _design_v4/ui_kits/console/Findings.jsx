const GRID = "16px 70px minmax(240px, 1fr) 180px 128px 104px 84px 76px 66px";

window.Findings = function Findings({ go }) {
  const { Card, Button, Chip, SevDot, Caps } = UI;
  const [kind, setKind] = React.useState("Все");
  const [status, setStatus] = React.useState("Все");
  const [conf, setConf] = React.useState("Все");
  const [sel, setSel] = React.useState([]);
  const [muted, setMuted] = React.useState([]);   // помеченные ложными — приглушаются на месте
  const S = window.STATS;
  const source = React.useMemo(() => [...window.EVENTS]
    .sort((a, b) => window.SEV_ORDER[a.sev] - window.SEV_ORDER[b.sev] || b.found - a.found)
    .map(e => ({ ...e, isNew: !e.closedAt && (window.NOW - e.found) / 60000 <= S.scanWindow,
      owner: window.ACTORS[e.pusher].type === "agent" ? "@platform" : window.ACTORS[e.pusher].handle,
      age: window.agoLabel(e.found) })), []);
  const CONF = { "Все": null, "Confirmed": "confirmed", "Needs review": "review", "Likely FP": "likely_fp" };
  const list = source.filter(f =>
    (kind === "Все" || (kind === "AI-native" ? window.CLASSES[f.cls].kind === "ai" : window.CLASSES[f.cls].kind === "classic")) &&
    (status === "Все" || f.status === status) &&
    (conf === "Все" || f.confidence === CONF[conf]));
  const toggle = id => setSel(s => s.includes(id) ? s.filter(x => x !== id) : [...s, id]);
  return (
    <div>
      <PageHead title="Находки" sub={S.confirmed + " confirmed · " + S.review + " needs review · " + S.likelyFp + " likely FP · дедуп по fingerprint"}
        right={<React.Fragment>
          <Button variant="secondary" size="sm">SARIF</Button>
          <Button variant="secondary" size="sm">CSV</Button>
          <Button size="sm">Отчёт владельцу</Button>
        </React.Fragment>} />
      <div style={{ padding: "20px 32px 48px" }}>
        <div style={{ display: "flex", gap: 8, marginBottom: 16, flexWrap: "wrap", alignItems: "center" }}>
          {["Все", "AI-native", "Классика"].map(k => <Chip key={k} active={kind === k} onClick={() => setKind(k)}>{k}</Chip>)}
          <span style={{ width: 1, height: 20, background: "var(--border-1)", margin: "0 6px" }} />
          {["Все", "open", "triaged", "regressed", "fixed", "wontfix"].map(s =>
            <Chip key={s} active={status === s} onClick={() => setStatus(s)}>{s}</Chip>)}
          <span style={{ width: 1, height: 20, background: "var(--border-1)", margin: "0 6px" }} />
          {Object.keys(CONF).map(c => <Chip key={c} active={conf === c} onClick={() => setConf(c)}>{c}</Chip>)}
        </div>
        {sel.length ? (
          <div style={{ display: "flex", alignItems: "center", gap: 10, padding: "10px 16px", marginBottom: 12,
            background: "var(--bg-2)", border: "1px solid var(--border-2)", borderRadius: "var(--radius-m)" }}>
            <span style={{ font: "510 13px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>Выбрано {sel.length}</span>
            <Button variant="secondary" size="sm">Confirm</Button>
            <Button variant="secondary" size="sm">Assign codeowner</Button>
            <Button variant="secondary" size="sm">Mute с причиной</Button>
            <Button variant="ghost" size="sm" onClick={() => setSel([])}>Снять</Button>
          </div>
        ) : null}
        <Card pad={0} style={{ overflowX: "auto" }}>
          <div style={{ display: "grid", gridTemplateColumns: GRID, gap: 12, alignItems: "center",
            padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 1100 }}>
            <span />
            {["ID", "Находка", "Класс", "Уверенность", "Репозиторий", "Owner", "Статус", "Возраст"].map(l => <Caps key={l}>{l}</Caps>)}
          </div>
          {list.map(f => (
            <div key={f.id}
              onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
              onMouseLeave={e => e.currentTarget.style.background = "transparent"}
              style={{ display: "grid", gridTemplateColumns: GRID, alignItems: "center", gap: 12,
                padding: "12px 20px", minWidth: 1100, opacity: muted.includes(f.id) ? 0.45 : 1,
                borderTop: "1px solid var(--border-1)", cursor: "pointer" }}
              onClick={() => go("finding", { finding: window.detailFor(f) })}>
              <input type="checkbox" checked={sel.includes(f.id)} onClick={e => e.stopPropagation()}
                onChange={() => toggle(f.id)} style={{ width: 14, height: 14, accentColor: "#EF1735", cursor: "pointer" }} />
              <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{f.id}</span>
              <div style={{ minWidth: 0, display: "flex", alignItems: "center", gap: 9, overflow: "hidden" }}>
                <SevDot level={f.sev} />
                <div style={{ minWidth: 0 }}>
                  <div style={{ font: "510 13.5px var(--font-ui)", display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                    <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.title}</span>
                    {f.isNew ? <span style={{ font: "510 10px var(--font-mono)", color: "var(--text-body)", flex: "none",
                      border: "1px solid var(--border-2)", borderRadius: 99, padding: "1px 6px" }}>NEW</span> : null}
                  </div>
                  <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 3,
                    overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.file}</div>
                </div>
              </div>
              <div style={{ minWidth: 0 }}><ClassTag cls={f.cls} /></div>
              <div style={{ minWidth: 0 }}><VerdictTag verdict={muted.includes(f.id) ? "likely_fp" : f.confidence} /></div>
              <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{f.repo}</span>
              <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{f.owner}</span>
              <span><StatusTag status={muted.includes(f.id) ? "wontfix" : f.status} /></span>
              <span style={{ display: "flex", alignItems: "center", gap: 8, justifyContent: "flex-end" }}>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>{f.age}</span>
                <button title="Пометить ложным — быстрый жест, аудит-след сохраняется"
                  onClick={e => { e.stopPropagation(); setMuted(m => m.includes(f.id) ? m.filter(x => x !== f.id) : [...m, f.id]); }}
                  style={{ width: 20, height: 20, flex: "none", border: "1px solid var(--border-1)",
                    borderRadius: "var(--radius-s)", cursor: "pointer", padding: 0,
                    background: muted.includes(f.id) ? "var(--bg-2)" : "transparent",
                    color: muted.includes(f.id) ? "var(--text-1)" : "var(--text-3)",
                    font: "11px var(--font-mono)", lineHeight: 1 }}>⊘</button>
              </span>
            </div>
          ))}
          {!list.length ? <div style={{ padding: "28px 20px", font: "13px var(--font-ui)", color: "var(--text-3)", borderTop: "1px solid var(--border-1)", minWidth: 1100 }}>
            Ничего не нашлось под этот фильтр — <span style={{ color: "var(--text-body)" }}>сбросьте фильтры</span></div> : null}
        </Card>
      </div>
    </div>
  );
};
