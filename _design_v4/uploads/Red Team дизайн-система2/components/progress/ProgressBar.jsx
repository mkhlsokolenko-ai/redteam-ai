import React from "react";

export function ProgressBar({ value = 0, eta, style }) {
  const v = Math.max(0, Math.min(100, value));
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 14, ...style }}>
      <div style={{ flex: 1, height: 6, borderRadius: 99, background: "var(--bg-2)", overflow: "hidden" }}>
        <div style={{ width: v + "%", height: "100%", borderRadius: 99, background: "var(--accent)", transition: "width 0.4s cubic-bezier(0.4,0,0.2,1)" }} />
      </div>
      <span style={{ fontFamily: "var(--font-mono)", fontSize: 13, fontWeight: 510, color: "var(--text-1)", minWidth: 40, textAlign: "right" }}>{Math.round(v)}%</span>
      {eta ? <span style={{ fontFamily: "var(--font-mono)", fontSize: 12.5, color: "var(--text-3)" }}>{eta}</span> : null}
    </div>
  );
}
