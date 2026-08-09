import React from "react";

export function Card({ raised, pad = 20, style, children, ...rest }) {
  return (
    <div style={{ background: raised ? "var(--bg-2)" : "var(--bg-1)",
      border: "1px solid var(--border-1)", borderRadius: "var(--radius-l)",
      boxShadow: raised ? "var(--shadow-raised)" : "var(--shadow-panel)",
      padding: pad, ...style }} {...rest}>{children}</div>
  );
}
