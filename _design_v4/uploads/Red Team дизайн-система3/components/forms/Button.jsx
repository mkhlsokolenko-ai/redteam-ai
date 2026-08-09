import React from "react";

const SIZES = { sm: { h: 28, px: 12, fs: 12.5 }, md: { h: 36, px: 16, fs: 14 }, lg: { h: 44, px: 20, fs: 15 } };
const VARIANTS = {
  primary:   { background: "var(--accent)", color: "var(--text-on-accent)", border: "1px solid transparent" },
  secondary: { background: "var(--bg-2)", color: "var(--text-1)", border: "1px solid var(--border-2)" },
  ghost:     { background: "transparent", color: "var(--text-2)", border: "1px solid transparent" },
  danger:    { background: "var(--sev-critical)", color: "#fff", border: "1px solid transparent" },
};

export function Button({ variant = "primary", size = "md", block, disabled, style, children, ...rest }) {
  const s = SIZES[size] || SIZES.md;
  const v = VARIANTS[variant] || VARIANTS.primary;
  const [hover, setHover] = React.useState(false);
  const hoverStyle = disabled ? {} : variant === "primary" && hover ? { background: "var(--accent-hover)" }
    : variant === "danger" && hover ? { filter: "brightness(1.1)" }
    : hover ? { borderColor: "var(--border-2)", background: "var(--bg-2)", color: "var(--text-1)" } : {};
  return (
    <button disabled={disabled}
      onMouseEnter={() => setHover(true)} onMouseLeave={() => setHover(false)}
      style={{ display: block ? "flex" : "inline-flex", width: block ? "100%" : undefined,
        alignItems: "center", justifyContent: "center", gap: 8,
        height: s.h, padding: "0 " + s.px + "px", fontSize: s.fs,
        fontFamily: "var(--font-ui)", fontWeight: 510, borderRadius: "var(--radius-m)",
        cursor: disabled ? "not-allowed" : "pointer", opacity: disabled ? 0.45 : 1,
        transition: "all var(--transition-fast)", ...v, ...hoverStyle, ...style }}
      {...rest}>{children}</button>
  );
}
