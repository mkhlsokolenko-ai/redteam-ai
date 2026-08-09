window.FindingDetail = function FindingDetail({ go, finding, act, action }) {
  const { Card, Button, Caps, SevDot, Tag } = UI;
  const f = finding || window.FINDINGS[0];
  return (
    <div>
      <PageHead title={f.title} sub={f.file}
        right={<React.Fragment>
          <Button variant="ghost" size="sm" onClick={() => go("findings")}>← К списку</Button>
        </React.Fragment>} />
      <div style={{ display: "grid", gridTemplateColumns: "1fr 320px", gap: 20, padding: "20px 32px 48px", alignItems: "start" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7, padding: "3px 10px", borderRadius: 999,
              background: "var(--sev-" + f.sev + "-bg)", color: "var(--sev-" + f.sev + ")", font: "510 12px var(--font-mono)" }}>
              <SevDot level={f.sev} style={{ width: 6, height: 6 }} />{f.sev}</span>
            <span style={{ padding: "3px 10px", borderRadius: 999, background: "var(--confirm-bg)",
              color: "var(--confirm)", font: "510 12px var(--font-mono)" }}>✓ {f.verdict}</span>
            <ClassTag cls={f.cls} />
            {f.std.map(s => <Tag key={s}>{s}</Tag>)}
          </div>

          <div style={{ background: "var(--figure-bg)", borderRadius: "var(--radius-l)", padding: 24 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 18 }}>
              <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, letterSpacing: "-0.02em",
                textTransform: "uppercase", color: "var(--figure-text-2)", flex: 1 }}>
                Attack chain — evidence, а не «уверенность модели»</span>
              <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, letterSpacing: "-0.02em",
                color: "var(--figure-text-2)" }}>{f.id}</span>
            </div>
            <div style={{ display: "flex", flexDirection: "column" }}>
              {f.chain.map((c, i) => {
                const last = i === f.chain.length - 1;
                const accent = c.step === "Отсутствующий guard" ? "#C4231F" : last ? "#2C7A3F" : "var(--figure-text)";
                return (
                  <div key={i} style={{ display: "flex", gap: 14 }}>
                    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", flex: "none", width: 14 }}>
                      <span style={{ width: 10, height: 10, borderRadius: 99, background: accent, marginTop: 4, flex: "none" }} />
                      {!last ? <span style={{ width: 1, flex: 1, background: "var(--figure-border)", minHeight: 22 }} /> : null}
                    </div>
                    <div style={{ paddingBottom: last ? 0 : 16, minWidth: 0 }}>
                      <div style={{ font: "400 12px var(--font-mono)", letterSpacing: "-0.02em", textTransform: "uppercase", color: accent }}>{c.step}</div>
                      <div style={{ font: "400 14px/1.5 var(--font-ui)", letterSpacing: "-0.011em", color: "var(--figure-text)", marginTop: 5, textWrap: "pretty" }}>{c.text}</div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Код · sink подсвечен</Caps>
            <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
              borderRadius: "var(--radius-m)", padding: "14px 16px", font: "12.5px/1.7 var(--font-mono)",
              color: "var(--text-1)", whiteSpace: "pre-wrap", overflowX: "auto" }}>{f.snippet}</pre>
            <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 10 }}>{f.file}</div>
          </Card>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 14, position: "sticky", top: 20 }}>
          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Триаж</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <Button block onClick={() => act("Confirmed — назначено " + f.owner)}>Confirm</Button>
              <Button block variant="secondary" onClick={() => act("Assigned → " + f.owner)}>Assign codeowner</Button>
              <Button block variant="secondary" onClick={() => act("Muted с причиной · аудит-след записан")}>Mute с причиной</Button>
              <div style={{ display: "flex", gap: 8 }}>
                <Button block variant="ghost" onClick={() => act("Snoozed на 14 дней")}>Snooze</Button>
                <Button block variant="ghost" onClick={() => act("Помечено FP · уйдёт в маховик")}>Mark FP</Button>
              </div>
            </div>
            {action ? <div style={{ marginTop: 12, padding: "9px 12px", borderRadius: "var(--radius-s)",
              background: "var(--confirm-bg)", color: "var(--confirm)", font: "12px var(--font-mono)" }}>✓ {action}</div> : null}
          </Card>
          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Метаданные</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 9, font: "12px var(--font-mono)" }}>
              {[["id", f.id], ["fingerprint", f.fp], ["repo", f.repo], ["owner", f.owner], ["возраст", f.age], ["режим", "balanced"]].map(([k, v]) => (
                <div key={k} style={{ display: "flex", gap: 10 }}>
                  <span style={{ color: "var(--text-3)", width: 88, flex: "none" }}>{k}</span>
                  <span style={{ color: "var(--text-1)", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>{v}</span>
                </div>
              ))}
              <div style={{ display: "flex", gap: 10 }}>
                <span style={{ color: "var(--text-3)", width: 88, flex: "none" }}>статус</span>
                <StatusTag status={f.status} />
              </div>
            </div>
          </Card>
          <Card pad={18}>
            <Caps style={{ marginBottom: 10 }}>История</Caps>
            <div style={{ font: "11.5px/1.9 var(--font-mono)", color: "var(--text-2)" }}>
              <div><span style={{ color: "var(--text-3)" }}>14:02</span> найдено, скан 3f2a9c1</div>
              {f.status === "regressed" ? <div><span style={{ color: "var(--text-3)" }}>вчера</span> <span style={{ color: "var(--sev-critical)" }}>регрессия</span> после fix RT-0811</div> : null}
              <div><span style={{ color: "var(--text-3)" }}>14:03</span> алерт → Slack #appsec</div>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
};
