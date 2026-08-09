import React from "react";

export function ConfidenceBadge({ verdict = "confirmed", short, style }) {
  const ok = verdict === "confirmed";
  return (
    <span title={ok ? "Стратег подтвердил эксплуатируемость (REAL)" : "Кандидат, требует ручной проверки (UNCERTAIN)"}
      style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: short ? "3px 8px" : "3px 10px",
      borderRadius: "var(--radius-pill)",
      background: ok ? "var(--confirm-bg)" : "var(--uncertain-bg)",
      color: ok ? "var(--confirm)" : "var(--uncertain)",
      fontFamily: "var(--font-mono)", fontSize: 12, fontWeight: 510, ...style }}>
      {ok ? "\u2713" : "\u26A0"}{short ? "" : ok ? " подтверждено" : " требует проверки"}
    </span>
  );
}
