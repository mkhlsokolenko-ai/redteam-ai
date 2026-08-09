import React from "react";
import { SeverityBadge } from "../badges/SeverityBadge.jsx";
import { ConfidenceBadge } from "../badges/ConfidenceBadge.jsx";
import { Tag } from "../badges/Tag.jsx";

export function FindingRow({ severity = "medium", verdict = "confirmed", title, file, tags = [], teaser, onFix, fixLabel = "Показать фикс", onClick, style }) {
  const [hover, setHover] = React.useState(false);
  return (
    <div onClick={onClick}
      onMouseEnter={() => setHover(true)} onMouseLeave={() => setHover(false)}
      style={{ display: "flex", gap: 14, alignItems: "flex-start", padding: "14px 18px",
      background: hover ? "var(--bg-2)" : "var(--bg-1)",
      border: "1px solid var(--border-1)", borderRadius: "var(--radius-l)",
      cursor: onClick ? "pointer" : "default", transition: "background var(--transition-fast)", ...style }}>
      <SeverityBadge level={severity} dotOnly style={{ marginTop: 7 }} />
      <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 6 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ fontFamily: "var(--font-ui)", fontSize: 15, fontWeight: 510, color: "var(--text-1)", flex: 1 }}>{title}</span>
          <ConfidenceBadge verdict={verdict} short />
        </div>
        {file ? <span style={{ fontFamily: "var(--font-mono)", fontSize: 12.5, color: "var(--text-2)" }}>{file}</span> : null}
        {teaser ? <span style={{ fontFamily: "var(--font-ui)", fontSize: 13.5, color: "var(--text-2)", lineHeight: 1.5 }}>{teaser}</span> : null}
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          {tags.map((t, i) => <Tag key={i}>{t}</Tag>)}
          {onFix ? <button onClick={(e) => { e.stopPropagation(); onFix(); }}
            style={{ marginLeft: "auto", background: "transparent", border: "none", cursor: "pointer",
            color: "var(--accent)", fontFamily: "var(--font-ui)", fontSize: 13, fontWeight: 510, padding: 0 }}>{fixLabel}</button> : null}
        </div>
      </div>
    </div>
  );
}
