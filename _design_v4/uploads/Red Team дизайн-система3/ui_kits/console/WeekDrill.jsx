window.Actor = function Actor({ id, role }) {
  const a = window.ACTORS[id];
  if (!a) return <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>— не проводился</span>;
  const agent = a.type === "agent";
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
      <span title={agent ? "Агент" : "Человек"}
        style={{ display: "inline-flex", alignItems: "center", justifyContent: "center", flex: "none",
          width: 20, height: 20, borderRadius: "var(--radius-s)", font: "590 9px var(--font-mono)",
          border: "1px solid " + (agent ? "rgba(99, 102, 241, 0.38)" : "var(--border-2)"),
          background: agent ? "rgba(99, 102, 241, 0.12)" : "var(--bg-2)",
          color: agent ? "var(--tag-violet)" : "var(--text-2)" }}>{agent ? "AI" : "H"}</span>
      <div style={{ minWidth: 0 }}>
        <div style={{ font: "500 12.5px var(--font-ui)", color: "var(--text-1)", display: "flex", alignItems: "center", gap: 6 }}>
          <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{a.name}</span>
          {agent ? <span style={{ flex: "none", font: "510 9.5px var(--font-mono)", letterSpacing: "0.06em",
            color: "var(--tag-violet)", border: "1px solid rgba(99, 102, 241, 0.38)", borderRadius: 99, padding: "0 5px" }}>АГЕНТ</span> : null}
        </div>
        <div style={{ font: "10.5px var(--font-mono)", color: "var(--text-3)", marginTop: 2,
          overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {a.id}{agent ? " · build " + a.build : " · " + a.handle}</div>
      </div>
    </div>
  );
};

const DRILL_GRID = "72px minmax(240px, 1fr) 150px 118px 72px minmax(190px, 210px) minmax(190px, 210px)";

window.WeekDrill = function WeekDrill({ go, week, kind, timeWindow }) {
  const { Card, Button, Chip, Caps, SevDot } = UI;
  const [who, setWho] = React.useState("Все");
  const all = React.useMemo(() => {
    if (!timeWindow) return window.weekItems(week, kind);
    const inWin = t => { const m = (window.NOW - t) / 60000; return m >= timeWindow.from && m < timeWindow.to; };
    return window.EVENTS
      .filter(e => kind === "introduced" ? inWin(e.found) : e.closedAt && inWin(e.closedAt))
      .sort((a, b) => (kind === "introduced" ? b.found - a.found : b.closedAt - a.closedAt))
      .map(e => ({ id: e.id, cls: e.cls, sev: e.sev, title: e.title, repo: e.repo, pr: e.pr,
        cr: e.reviewer ? "CR-" + e.pr.slice(1) : null, pusher: e.pusher, reviewer: e.reviewer,
        date: window.fmtTime(kind === "introduced" ? e.found : e.closedAt) }));
  }, [week, kind, timeWindow]);
  const rows = all.filter(r => {
    if (who === "Все") return true;
    const p = window.ACTORS[r.pusher], c = r.reviewer ? window.ACTORS[r.reviewer] : null;
    if (who === "Пушил агент") return p && p.type === "agent";
    if (who === "CR провёл агент") return c && c.type === "agent";
    if (who === "Без CR") return !r.reviewer;
    return true;
  });
  const introduced = kind === "introduced";
  const agentPushed = all.filter(r => window.ACTORS[r.pusher].type === "agent").length;
  const agentReviewed = all.filter(r => r.reviewer && window.ACTORS[r.reviewer].type === "agent").length;
  const noCr = all.filter(r => !r.reviewer).length;
  return (
    <div>
      <PageHead title={(introduced ? "Внесено" : "Починено") + " · " + (timeWindow ? timeWindow.label : week)}
        sub={all.length + " находок · атрибуция по PR и code review"}
        right={<React.Fragment>
          <Button variant="secondary" size="sm">Экспорт CSV</Button>
          <Button variant="ghost" size="sm" onClick={() => go("dash")}>← К дашборду</Button>
        </React.Fragment>} />
      <div style={{ padding: "20px 32px 48px" }}>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12, marginBottom: 18 }}>
          {[["Запушено агентом", agentPushed + " / " + all.length, "var(--tag-violet)"],
            ["CR провёл агент", agentReviewed + " / " + all.length, "var(--tag-violet)"],
            ["Слито без CR", noCr + " / " + all.length, noCr ? "var(--sev-critical)" : "var(--confirm)"]].map(([l, v, c]) => (
            <Card key={l} pad={16}>
              <Caps>{l}</Caps>
              <div style={{ font: "510 24px var(--font-mono)", color: c, marginTop: 8 }}>{v}</div>
            </Card>
          ))}
        </div>
        <div style={{ display: "flex", gap: 8, marginBottom: 14, flexWrap: "wrap" }}>
          {["Все", "Пушил агент", "CR провёл агент", "Без CR"].map(k =>
            <Chip key={k} active={who === k} onClick={() => setWho(k)}>{k}</Chip>)}
        </div>
        <Card pad={0} style={{ overflowX: "auto" }}>
          <div style={{ display: "grid", gridTemplateColumns: DRILL_GRID, gap: 12, alignItems: "center",
            padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 1080 }}>
            {["ID", "Уязвимость", "Репозиторий", "PR", "CR", "Кто запушил", "Кто провёл CR"].map(l => <Caps key={l}>{l}</Caps>)}
          </div>
          {rows.map(r => (
            <div key={r.id}
              onClick={() => go("finding", { finding: window.detailFor(window.EVENTS.find(e => e.id === r.id) || r) })}
              title="Открыть карточку находки"
              onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
              onMouseLeave={e => e.currentTarget.style.background = "transparent"}
              style={{ display: "grid", gridTemplateColumns: DRILL_GRID, gap: 12, alignItems: "center", cursor: "pointer",
                padding: "12px 20px", borderTop: "1px solid var(--border-1)", minWidth: 1080 }}>
              <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{r.id}</span>
              <div style={{ minWidth: 0, display: "flex", alignItems: "center", gap: 9 }}>
                <SevDot level={r.sev} />
                <div style={{ minWidth: 0 }}>
                  <div style={{ font: "510 13px var(--font-ui)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.title}</div>
                  <div style={{ marginTop: 4 }}><ClassTag cls={r.cls} /></div>
                </div>
              </div>
              <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{r.repo}</span>
              <span style={{ font: "12px var(--font-mono)", color: "var(--text-body)" }}>{r.pr}</span>
              <span style={{ font: "12px var(--font-mono)", color: r.cr ? "var(--text-2)" : "var(--sev-critical)" }}>{r.cr || "нет"}</span>
              <Actor id={r.pusher} />
              <Actor id={r.reviewer} />
            </div>
          ))}
          {!rows.length ? <div style={{ padding: "28px 20px", font: "13px var(--font-ui)", color: "var(--text-3)",
            borderTop: "1px solid var(--border-1)", minWidth: 1080 }}>Ничего не нашлось под этот фильтр</div> : null}
        </Card>
        <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)", marginTop: 14, maxWidth: 720 }}>
          Агенты помечены значком AI и версией сборки — так видно, какая связка «агент пушит → агент ревьюит» вносит больше всего эксплуатируемых находок.</div>
      </div>
    </div>
  );
};
