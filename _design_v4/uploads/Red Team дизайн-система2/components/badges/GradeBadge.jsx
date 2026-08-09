import React from "react";

const COLORS = { A: "var(--sev-low)", B: "var(--sev-low)", C: "var(--sev-medium)", D: "var(--sev-high)", E: "var(--sev-critical)", F: "var(--sev-critical)" };

export function GradeBadge({ grade = "C", size = 32, style }) {
  const c = COLORS[grade] || "var(--text-2)";
  return (
    <span style={{ display: "inline-flex", alignItems: "center", justifyContent: "center",
      width: size, height: size, borderRadius: "var(--radius-s)",
      border: "1px solid " + c, color: c, background: "transparent",
      fontFamily: "var(--font-mono)", fontWeight: 590, fontSize: size * 0.55, ...style }}>{grade}</span>
  );
}
