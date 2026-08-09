import React from "react";

export function Tag({ children, style }) {
  return (
    <span style={{ display: "inline-flex", alignItems: "center", padding: "2px 8px",
      borderRadius: "var(--radius-s)", border: "1px solid var(--border-1)",
      background: "var(--bg-2)", color: "var(--text-2)",
      fontFamily: "var(--font-mono)", fontSize: 11, fontWeight: 500, whiteSpace: "nowrap", ...style }}>{children}</span>
  );
}
