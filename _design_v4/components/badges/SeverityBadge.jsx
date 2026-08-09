import React from "react";

const LABELS = { critical: "critical", high: "high", medium: "medium", low: "low" };

export function SeverityBadge({ level = "medium", count, dotOnly, style }) {
  const c = "var(--sev-" + (LABELS[level] ? level : "medium") + ")";
  const bg = "var(--sev-" + (LABELS[level] ? level : "medium") + "-bg)";
  if (dotOnly) return <span title={level} style={{ width: 8, height: 8, borderRadius: 99, background: c, display: "inline-block", flex: "none", ...style }} />;
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "3px 10px",
      borderRadius: "var(--radius-pill)", background: bg, color: c,
      fontFamily: "var(--font-mono)", fontSize: 12, fontWeight: 510, ...style }}>
      <span style={{ width: 6, height: 6, borderRadius: 99, background: c }} />
      {count != null ? count + " " : ""}{LABELS[level] || level}
    </span>
  );
}
