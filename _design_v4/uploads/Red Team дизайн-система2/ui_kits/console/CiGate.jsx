window.CiGate = function CiGate({ go }) {
  const { Card, Button, Caps, Stage, Progress, SevDot } = UI;
  const [mode, setMode] = React.useState("strict");
  const [running, setRunning] = React.useState(false);
  const [t, setT] = React.useState(100);
  React.useEffect(() => {
    if (!running) return;
    const iv = setInterval(() => setT(x => x >= 100 ? (clearInterval(iv), setRunning(false), 100) : x + 4), 90);
    return () => clearInterval(iv);
  }, [running]);
  const run = () => { setT(0); setRunning(true); };
  const S = window.SCAN;
  const ST = window.STATS;
  const passed = mode !== "strict";
  const stageAt = [25, 55, 75, 100];
  return (
    <div>
      <PageHead title="CI-гейт" sub={"redteam scan " + S.repo + " · commit " + S.commit + " · " + S.branch}
        right={<React.Fragment>
          <Button variant="secondary" size="sm">Скачать SARIF</Button>
          <Button size="sm" onClick={run} disabled={running}>{running ? "Идёт скан…" : "Запустить скан"}</Button>
        </React.Fragment>} />
      <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: 20, padding: "20px 32px 48px", alignItems: "start" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <Card pad={20}>
            <Caps style={{ marginBottom: 14 }}>Каскад детекции</Caps>
            {S.stages.map((s, i) => (
              <Stage key={i} label={s.label} meta={t >= stageAt[i] ? s.meta : ""}
                status={t >= stageAt[i] ? "done" : (i === 0 || t >= stageAt[i - 1]) ? "active" : "pending"} />
            ))}
            <div style={{ marginTop: 18 }}>
              <Progress value={t} eta={t < 100 ? "~" + Math.max(1, Math.round((100 - t) * 3.4)) + " с" : S.duration} />
            </div>
          </Card>

          <Card pad={0}>
            <div style={{ padding: "16px 20px", display: "flex", alignItems: "center", gap: 12,
              borderBottom: "1px solid var(--border-1)" }}>
              <span style={{ width: 10, height: 10, borderRadius: 99, flex: "none",
                background: passed ? "var(--sev-medium)" : "var(--sev-critical)" }} />
              <span style={{ font: "510 14px var(--font-ui)", flex: 1 }}>
                {passed ? "Гейт пройден с предупреждением" : "Гейт заблокировал PR — " + ST.newCount + " новых EXPLOITABLE"}</span>
              <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>exit code {passed ? 0 : 1}</span>
            </div>
            <div style={{ padding: "14px 20px", background: "var(--bg-inset)" }}>
              <div style={{ font: "11.5px/1.9 var(--font-mono)", color: "var(--text-2)" }}>
                <div><span style={{ color: "var(--text-3)" }}>$</span> redteam scan . --mode {mode} --fail-on new-exploitable</div>
                <div>scanned {S.files} files in {S.duration} · {ST.exploitable} exploitable ({ST.newCount} new)</div>
                <div style={{ color: passed ? "var(--sev-medium)" : "var(--sev-critical)" }}>
                  {passed ? "warning: " + ST.newCount + " new findings reported, gate not blocking in " + mode : "error: blocking gate — " + ST.newCount + " new exploitable findings"}</div>
              </div>
            </div>
          </Card>

          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Inline-комментарий в PR</Caps>
            <div style={{ border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)", overflow: "hidden" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 9, padding: "10px 14px", background: "var(--bg-2)" }}>
                <img src="../../assets/logo-a-blindspot.svg" style={{ width: 16, height: 16 }} alt="" />
                <span style={{ font: "510 12.5px var(--font-mono)", color: "#EF1735" }}>red-team</span>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>bot · app/api/admin/analytics/route.ts:8</span>
              </div>
              <div style={{ padding: "14px", display: "flex", flexDirection: "column", gap: 8 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 9 }}>
                  <SevDot level="critical" />
                  <span style={{ font: "510 13.5px var(--font-ui)" }}>b2c route-no-auth — EXPLOITABLE</span>
                </div>
                <div style={{ font: "12.5px/1.7 var(--font-mono)", color: "var(--text-2)" }}>
                  GET /api/admin/analytics → db(service_role).select("*")<br />
                  ↳ на пути нет getSession()/isAdmin(), RLS обходится service_role<br />
                  ↳ PoC: curl -s https://target/api/admin/analytics → 200 OK, 41k строк
                </div>
                <a href="#" onClick={e => { e.preventDefault(); go("finding", { finding: window.FINDINGS[0] }); }}
                  style={{ font: "510 12.5px var(--font-ui)" }}>Открыть находку RT-1042 →</a>
              </div>
            </div>
          </Card>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>EXECUTOR_MODE</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {[["discovery", "recall-first — максимум кандидатов, больше шума"],
                ["balanced", "дефолт — баланс recall и precision"],
                ["strict", "CI-гейт — минимум шума, блокирует PR"]].map(([k, d]) => (
                <button key={k} onClick={() => setMode(k)}
                  style={{ textAlign: "left", padding: "10px 12px", borderRadius: "var(--radius-m)", cursor: "pointer",
                    border: "1px solid " + (mode === k ? "var(--border-2)" : "var(--border-1)"),
                    background: mode === k ? "rgba(255,255,255,0.06)" : "transparent", transition: "all var(--transition-fast)" }}>
                  <div style={{ font: "510 13px var(--font-mono)", color: "var(--text-1)" }}>{k}</div>
                  <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 3 }}>{d}</div>
                </button>
              ))}
            </div>
          </Card>
          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Алертинг</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {[["PR inline-комментарий", true], ["Slack #appsec", true], ["Jira-тикет на critical", true],
                ["Webhook на новые EXPLOITABLE", true], ["Digest вместо real-time", false]].map(([l, on]) => (
                <div key={l} style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span style={{ width: 30, height: 18, borderRadius: 99, flex: "none", padding: 2,
                    background: on ? "rgba(255,255,255,0.16)" : "var(--bg-2)", border: "1px solid var(--border-2)",
                    display: "flex", justifyContent: on ? "flex-end" : "flex-start" }}>
                    <span style={{ width: 12, height: 12, borderRadius: 99, background: on ? "var(--text-1)" : "var(--text-3)" }} /></span>
                  <span style={{ font: "13px var(--font-ui)", color: on ? "var(--text-1)" : "var(--text-3)" }}>{l}</span>
                </div>
              ))}
            </div>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 12 }}>
              Алерт только на NEW — известные находки не флудят</div>
          </Card>
        </div>
      </div>
    </div>
  );
};
