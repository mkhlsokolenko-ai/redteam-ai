import React from "react";

export function ScanStage({ status = "pending", label, meta, style }) {
  const icon = status === "done" ? "\u2713" : status === "active" ? "\u27F3" : "\u25CB";
  const color = status === "done" ? "var(--confirm)" : status === "active" ? "var(--accent)" : "var(--text-3)";
  return (
    <div style={{ display: "flex", alignItems: "baseline", gap: 12, fontFamily: "var(--font-mono)", fontSize: 13.5, lineHeight: 1.9, ...style }}>
      <span style={{ color, fontWeight: 590, width: 16, textAlign: "center", flex: "none",
        display: "inline-block",
        animation: status === "active" ? "rt-spin 1.6s linear infinite" : "none" }}>{icon}</span>
      <span style={{ color: status === "pending" ? "var(--text-3)" : "var(--text-1)", flex: 1 }}>{label}</span>
      {meta ? <span style={{ color: "var(--text-2)" }}>{meta}</span> : null}
      <style>{"@keyframes rt-spin { to { transform: rotate(360deg); } }"}</style>
    </div>
  );
}
