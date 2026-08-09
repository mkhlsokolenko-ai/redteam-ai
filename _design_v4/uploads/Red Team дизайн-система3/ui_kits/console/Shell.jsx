window.Shell = function Shell({ screen, go, children }) {
  const items = [
    ["dash", "Дашборд", "M4"],
    ["findings", "Находки", "M3"],
    ["scans", "Сканы", "M1"],
    ["ci", "CI / гейт", "M5"],
    ["reports", "Отчёты", "M3"],
    ["targets", "Активы и согласия", "RoE"],
    ["sources", "Источники", "M1"],
    ["settings", "Настройки", "M5"],
    ["deploy", "Деплой", "M6"],
  ];
  return (
    <div style={{ display: "flex", minHeight: "100vh" }}>
      <div style={{ width: 224, flex: "none", borderRight: "1px solid var(--border-1)",
        background: "var(--bg-1)", padding: "20px 12px", display: "flex", flexDirection: "column", gap: 4 }}>
        <div style={{ padding: "0 10px 20px", display: "flex", alignItems: "center", gap: 9 }}>
          <img src="../../assets/logo-a-blindspot.svg" style={{ width: 22, height: 22 }} alt="" />
          <span style={{ fontFamily: "var(--font-mono)", fontWeight: 510, fontSize: 15, color: "#EF1735" }}>red-team</span>
        </div>
        {items.map(([k, label, mod]) => {
          const on = screen === k
            || (k === "findings" && ["finding", "scope", "drill", "kpi"].includes(screen));
          return (
            <button key={k} onClick={() => go(k)}
              style={{ display: "flex", alignItems: "center", gap: 8, padding: "9px 12px", textAlign: "left",
                borderRadius: "var(--radius-m)", cursor: "pointer", border: "none",
                borderLeft: "3px solid " + (on ? "#EF1735" : "transparent"),
                background: on ? "var(--bg-2)" : "transparent",
                color: on ? "var(--text-1)" : "var(--text-2)",
                font: (on ? 510 : 400) + " 13.5px var(--font-ui)", transition: "all var(--transition-fast)" }}>
              <span style={{ flex: 1 }}>{label}</span>
              <span style={{ font: "10.5px var(--font-mono)", color: "var(--text-3)" }}>{mod}</span>
            </button>
          );
        })}
        <div style={{ marginTop: "auto", padding: "12px 12px 0", borderTop: "1px solid var(--border-1)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 7, font: "11.5px var(--font-mono)", letterSpacing: "-0.02em", color: "var(--confirm)" }}>
            <span style={{ width: 6, height: 6, borderRadius: 99, background: "var(--confirm)", flex: "none" }} />
            NO-EGRESS · AIR-GAP
          </div>
          <div style={{ font: "11px var(--font-mono)", color: "var(--text-3)", marginTop: 6 }}>appliance A · L40S 48G</div>
        </div>
      </div>
      <div style={{ flex: 1, minWidth: 0, animation: "rt-up 0.3s ease-out" }}>{children}</div>
    </div>
  );
};

window.PageHead = function PageHead({ title, sub, right, live }) {
  return (
    <div style={{ display: "flex", alignItems: "flex-end", gap: 16, padding: "28px 32px 20px",
      borderBottom: "1px solid var(--border-1)" }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <h1 style={{ font: "510 22px var(--font-ui)", letterSpacing: "-0.012em", margin: 0 }}>{title}</h1>
          {live ? <UI.Live label={live} /> : null}
        </div>
        {sub ? <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginTop: 5 }}>{sub}</div> : null}
      </div>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>{right}</div>
    </div>
  );
};

window.ClassTag = function ClassTag({ cls }) {
  const c = window.CLASSES[cls] || { name: cls, kind: "classic" };
  const ai = c.kind === "ai";
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "2px 8px",
      borderRadius: "var(--radius-s)", whiteSpace: "nowrap",
      border: "1px solid " + (ai ? "rgba(99, 102, 241, 0.38)" : "var(--border-1)"),
      background: ai ? "rgba(99, 102, 241, 0.12)" : "var(--bg-2)",
      color: ai ? "var(--tag-violet)" : "var(--text-2)", font: "500 11px var(--font-mono)" }}>
      {cls} · {c.name}
    </span>
  );
};

window.StatusTag = function StatusTag({ status }) {
  const M = {
    open: ["open", "var(--sev-high)"], triaged: ["triaged", "var(--text-body)"],
    fixed: ["fixed", "var(--confirm)"], wontfix: ["wontfix", "var(--text-3)"],
    regressed: ["regressed", "var(--sev-critical)"], reopened: ["reopened", "var(--sev-critical)"],
  };
  const [label, color] = M[status] || [status, "var(--text-2)"];
  return <span style={{ font: "510 11px var(--font-mono)", color, whiteSpace: "nowrap" }}>{label}</span>;
};

// Уверенность — отдельная ось от severity (галочка / глаз / перечёркнутый глаз)
window.VerdictTag = function VerdictTag({ verdict, short }) {
  const v = window.VERDICTS[verdict] || window.VERDICTS.confirmed;
  return (
    <span title={v.label + " — " + v.note}
      style={{ display: "inline-flex", alignItems: "center", gap: 6, whiteSpace: "nowrap",
        padding: short ? "2px 7px" : "3px 10px", borderRadius: "var(--radius-pill)",
        background: v.bg, color: v.color,
        border: verdict === "likely_fp" ? "1px solid var(--border-1)" : "1px solid transparent",
        font: "510 11.5px var(--font-mono)", letterSpacing: "-0.02em", cursor: "default",
        opacity: verdict === "likely_fp" ? 0.75 : 1 }}>
      {v.short}{short ? "" : " " + v.label}</span>
  );
};

window.TierTag = function TierTag({ tier }) {
  const t = window.TIERS[tier] || window.TIERS.fast;
  return (
    <span title={t.label + " · " + t.what}
      style={{ display: "inline-flex", alignItems: "center", gap: 5, padding: "2px 8px",
        borderRadius: "var(--radius-s)", border: "1px solid var(--border-1)", background: "var(--bg-2)",
        font: "11px var(--font-mono)", color: "var(--text-2)", whiteSpace: "nowrap" }}>
      {t.icon} {t.label}</span>
  );
};
