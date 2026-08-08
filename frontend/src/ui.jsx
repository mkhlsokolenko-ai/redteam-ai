// Примитивы дизайн-системы red-team.tech (портированы из _design_v4/ui_kits/app/ui.jsx).
import React from "react";

export const UI = {};

UI.Button = function Button({ variant = "primary", size = "md", block, disabled, style, children, ...rest }) {
  const S = { sm: [28, 12, 12.5], md: [36, 16, 14], lg: [44, 20, 15] }[size] || [36, 16, 14];
  const V = {
    primary: { background: "var(--accent)", color: "#fff", border: "1px solid transparent" },
    secondary: { background: "var(--bg-2)", color: "var(--text-1)", border: "1px solid var(--border-2)" },
    ghost: { background: "transparent", color: "var(--text-2)", border: "1px solid transparent" },
  }[variant];
  const [h, setH] = React.useState(false);
  const hov = disabled ? {} : variant === "primary" && h ? { background: "var(--accent-hover)" }
    : h ? { background: "var(--bg-2)", color: "var(--text-1)", borderColor: "var(--border-2)" } : {};
  return <button disabled={disabled} onMouseEnter={() => setH(true)} onMouseLeave={() => setH(false)}
    style={{ display: block ? "flex" : "inline-flex", width: block ? "100%" : undefined, alignItems: "center",
      justifyContent: "center", gap: 8, height: S[0], padding: "0 " + S[1] + "px", fontSize: S[2],
      fontFamily: "var(--font-ui)", fontWeight: 510, borderRadius: "var(--radius-m)",
      cursor: disabled ? "not-allowed" : "pointer", opacity: disabled ? 0.45 : 1,
      transition: "all var(--transition-fast)", ...V, ...hov, ...style }} {...rest}>{children}</button>;
};

UI.Card = ({ raised, pad = 20, style, children, ...rest }) =>
  <div style={{ background: raised ? "var(--bg-2)" : "var(--bg-1)", border: "1px solid var(--border-1)",
    borderRadius: "var(--radius-l)", boxShadow: raised ? "var(--shadow-raised)" : "var(--shadow-panel)",
    padding: pad, ...style }} {...rest}>{children}</div>;

UI.Grade = ({ grade, size = 32 }) => {
  const c = { A: "var(--sev-low)", B: "var(--sev-low)", C: "var(--sev-medium)", D: "var(--sev-high)", E: "var(--sev-critical)", F: "var(--sev-critical)" }[grade];
  return <span style={{ display: "inline-flex", alignItems: "center", justifyContent: "center", width: size, height: size,
    borderRadius: "var(--radius-s)", border: "1px solid " + c, color: c,
    fontFamily: "var(--font-mono)", fontWeight: 590, fontSize: size * 0.55 }}>{grade}</span>;
};

UI.Caps = ({ children, style }) =>
  <div style={{ fontFamily: "var(--font-mono)", fontSize: 12, fontWeight: 400, letterSpacing: "-0.02em",
    textTransform: "uppercase", color: "var(--text-2)", ...style }}>{children}</div>;

UI.Wordmark = ({ onClick, size = 15 }) =>
  <span onClick={onClick} style={{ display: "inline-flex", alignItems: "center", gap: 8, fontFamily: "var(--font-mono)", fontWeight: 510, fontSize: size, cursor: onClick ? "pointer" : "default", color: "#EF1735" }}>
    <img src="/assets/logo-a-blindspot.svg" style={{ width: size * 1.35, height: size * 1.35 }} alt="" />
    red-team</span>;

UI.TopNav = ({ onHome, right }) =>
  <div style={{ display: "flex", alignItems: "center", gap: 16, padding: "0 32px", height: 56,
    borderBottom: "1px solid var(--border-1)", background: "rgba(11,15,20,0.85)", backdropFilter: "blur(12px)",
    position: "sticky", top: 0, zIndex: 10 }}>
    <UI.Wordmark onClick={onHome} />
    <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 8 }}>{right}</div>
  </div>;
