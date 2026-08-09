window.FindingDetail = function FindingDetail({ go, finding, unlocked }) {
  const { TopNav, Button, Card, SevDot, Conf, Tag, Caps } = UI;
  const x = finding || window.FINDINGS[0];
  const free = x.id === 1; // один бесплатный тизер
  const open = unlocked || free;
  const Lock = ({ children, h = 120 }) => open ? children : (
    <div style={{ position: "relative", borderRadius: "var(--radius-m)", overflow: "hidden" }}>
      <div style={{ filter: "blur(6px)", pointerEvents: "none", userSelect: "none" }}>{children}</div>
      <div style={{ position: "absolute", inset: 0, background: "var(--overlay)", display: "flex",
        alignItems: "center", justifyContent: "center", gap: 10, flexDirection: "column" }}>
        <span style={{ fontSize: 20 }}>🔒</span>
        <Button size="sm" onClick={() => go("paywall", { finding: x })}>Разблокировать</Button>
      </div>
    </div>
  );
  const CodeBlock = ({ text, add }) => (
    <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
      borderRadius: "var(--radius-m)", padding: "14px 16px", font: "12.5px/1.6 var(--font-mono)",
      color: add ? "var(--diff-add)" : "var(--text-1)", whiteSpace: "pre-wrap", overflowX: "auto" }}>{text}</pre>
  );
  return (
    <div>
      <TopNav go={go} right={<Button variant="ghost" size="sm" onClick={() => go("results")}>← К находкам</Button>} />
      <div style={{ maxWidth: 840, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "flex-start", gap: 12, marginBottom: 6 }}>
          <SevDot level={x.sev} style={{ marginTop: 12, width: 10, height: 10 }} />
          <h2 style={{ font: "510 24px/1.3 var(--font-ui)", margin: 0, flex: 1 }}>{x.title}</h2>
        </div>
        <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginLeft: 22 }}>{x.file}</div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", margin: "14px 0 32px", marginLeft: 22, flexWrap: "wrap" }}>
          <Tag>severity: {x.sev}</Tag>
          {x.tags.map(t => <Tag key={t}>{t}</Tag>)}
          <Conf verdict={x.verdict} />
        </div>
        <Caps style={{ marginBottom: 10 }}>Почему это дыра</Caps>
        <p style={{ font: "14.5px/1.6 var(--font-ui)", color: "var(--text-1)", margin: "0 0 32px", maxWidth: 680, textWrap: "pretty" }}>{x.why}</p>
        <Caps style={{ marginBottom: 10 }}>Как эксплуатируется (PoC)</Caps>
        <div style={{ marginBottom: 32 }}>
          <Lock><CodeBlock text={"curl -s https://target.app/api/admin/analytics \\\n  -H 'accept: application/json'\n# → 200 OK: агрегаты всех пользователей"} /></Lock>
        </div>
        <Caps style={{ marginBottom: 10 }}>Как починить</Caps>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, alignItems: "start" }}>
          <Card pad={16} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ font: "510 13px var(--font-ui)", color: "var(--text-2)" }}>Код (diff)</div>
            <Lock><CodeBlock add text={x.fixCode} /></Lock>
          </Card>
          <Card pad={16} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ font: "510 13px var(--font-ui)", color: "var(--text-2)" }}>Промпт для Cursor / ChatGPT</div>
            <Lock><CodeBlock text={"«" + x.fixPrompt + "»"} /></Lock>
            {open ? <Button variant="secondary" size="sm" style={{ alignSelf: "flex-start" }}>📋 Скопировать</Button> : null}
          </Card>
        </div>
        {!unlocked ? (
          <div style={{ display: "flex", alignItems: "center", gap: 14, marginTop: 32, padding: "16px 20px",
            background: "var(--accent-bg)", border: "1px solid var(--accent-border)", borderRadius: "var(--radius-l)" }}>
            <span style={{ font: "14px var(--font-ui)", flex: 1 }}>Разблокировать все фиксы — от <b style={{ fontFamily: "var(--font-mono)" }}>250 ₽</b></span>
            <Button onClick={() => go("paywall", { finding: x })}>Пополнить и открыть</Button>
          </div>
        ) : null}
      </div>
    </div>
  );
};
