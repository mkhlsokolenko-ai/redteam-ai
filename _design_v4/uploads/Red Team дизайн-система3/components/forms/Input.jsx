import React from "react";

export function Input({ mono, prefix, hint, error, style, wrapStyle, ...rest }) {
  const [focus, setFocus] = React.useState(false);
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6, ...wrapStyle }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8,
        background: "var(--bg-inset)", borderRadius: "var(--radius-m)",
        border: "1px solid " + (error ? "var(--sev-critical)" : focus ? "var(--accent)" : "var(--border-2)"),
        boxShadow: focus ? "var(--focus-ring)" : "none",
        padding: "0 14px", height: 44, transition: "all var(--transition-fast)" }}>
        {prefix ? <span style={{ color: "var(--text-3)", fontFamily: "var(--font-mono)", fontSize: 13 }}>{prefix}</span> : null}
        <input onFocus={() => setFocus(true)} onBlur={() => setFocus(false)}
          style={{ flex: 1, background: "transparent", border: "none", outline: "none",
            color: "var(--text-1)", fontSize: 14, minWidth: 0,
            fontFamily: mono ? "var(--font-mono)" : "var(--font-ui)", ...style }} {...rest} />
      </div>
      {error ? <span style={{ fontSize: 12.5, color: "var(--sev-critical)" }}>{error}</span>
        : hint ? <span style={{ fontSize: 12.5, color: "var(--text-3)" }}>{hint}</span> : null}
    </div>
  );
}
