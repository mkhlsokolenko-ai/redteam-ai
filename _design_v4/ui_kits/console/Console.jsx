function ConsoleApp() {
  const [screen, setScreen] = React.useState("dash");
  const [finding, setFinding] = React.useState(null);
  const [action, setAction] = React.useState("");
  const [drill, setDrill] = React.useState({ week: "W32", kind: "introduced" });
  const [kpiKey, setKpiKey] = React.useState("exploitable");
  const [scope, setScope] = React.useState({ repo: "pmhucks/web" });
  const go = (s, extra) => {
    if (extra && extra.finding) { setFinding(extra.finding); setAction(""); }
    if (extra && (extra.week || extra.window)) setDrill({ week: extra.week, kind: extra.kind, timeWindow: extra.window || null });
    if (extra && extra.kpiKey) setKpiKey(extra.kpiKey);
    if (extra && extra.scope) setScope(extra.scope);
    setScreen(s === "finding" ? "finding" : s);
    window.scrollTo(0, 0);
  };
  const P = { go, finding, action, act: setAction, week: drill.week, kind: drill.kind, timeWindow: drill.timeWindow, kpiKey, scope };
  return (
    <Shell screen={screen} go={go}>
      {screen === "findings" ? <Findings {...P} />
        : screen === "finding" ? <FindingDetail {...P} />
        : screen === "ci" ? <CiGate {...P} />
        : screen === "deploy" ? <Deploy {...P} />
        : screen === "drill" ? <WeekDrill {...P} />
        : screen === "kpi" ? <KpiDrill {...P} />
        : screen === "scope" ? <ScopeHistory {...P} />
        : screen === "scans" ? <Scans {...P} />
        : screen === "reports" ? <Reports {...P} />
        : screen === "targets" ? <Targets {...P} />
        : screen === "sources" ? <Sources {...P} />
        : screen === "settings" ? <Settings {...P} />
        : <Dashboard {...P} />}
    </Shell>
  );
}
ReactDOM.createRoot(document.getElementById("root")).render(<ConsoleApp />);
