import React from "react";

export function Chip({ active, onClick, children, style }) {
  const [hover, setHover] = React.useState(false);
  return (
    <button onClick={onClick}
      onMouseEnter={() => setHover(true)} onMouseLeave={() => setHover(false)}
      style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "6px 14px",
      borderRadius: "var(--radius-pill)", cursor: "pointer",
      border: "1px solid " + (active || hover ? "var(--border-2)" : "var(--border-1)"),
      background: active ? "rgba(255,255,255,0.06)" : hover ? "var(--bg-2)" : "transparent",
      color: active ? "var(--text-1)" : "var(--text-2)",
      fontFamily: "var(--font-ui)", fontSize: 13, fontWeight: 500,
      transition: "all var(--transition-fast)", ...style }}>{children}</button>
  );
}
