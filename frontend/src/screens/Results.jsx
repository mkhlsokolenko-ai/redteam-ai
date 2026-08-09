// S3 — Результаты скана: реальные находки демо-скана, severity+confidence, пейвол на фиксы.
import React from "react";
import { UI } from "../ui.jsx";

export default function Results({ result, onNewScan, onAuth, onOpenFinding, onReport }) {
  const { TopNav, Button, Card, Chip, SevDot, SevPill, Conf, Tag, Grade, Caps } = UI;
  const [filter, setFilter] = React.useState("Все");
  const findings = result.findings || [];
  const sev = result.summary?.severity || {};
  const conf = result.summary?.confidence || {};
  const groups = ["Все", ...Array.from(new Set(findings.map(f => f.group).filter(Boolean)))];
  const list = findings.filter(x => filter === "Все" || x.group === filter);

  return (
    <div>
      <TopNav onHome={onNewScan} right={<>
        <Button variant="ghost" size="sm" onClick={onNewScan}>Новый скан</Button>
        <Button variant="secondary" size="sm" onClick={onAuth}>{result.id ? "Кабинет" : "Войти"}</Button>
      </>} />
      <div style={{ maxWidth: 840, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 14, marginBottom: 20 }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ font: "510 20px var(--font-mono)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {result.repo_url.replace(/^https?:\/\//, "")}</div>
            <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)", marginTop: 2 }}>
              {findings.length} находок · ~{Math.round(result.loc / 1000)}K строк · только что</div>
          </div>
          <Grade grade={result.grade} size={44} />
        </div>

        <Card pad={18} style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap", marginBottom: 20 }}>
          <Caps style={{ marginRight: 4 }}>Сводка</Caps>
          {sev.critical ? <SevPill level="critical" count={sev.critical} /> : null}
          {sev.high ? <SevPill level="high" count={sev.high} /> : null}
          {sev.medium ? <SevPill level="medium" count={sev.medium} /> : null}
          <span style={{ width: 1, height: 18, background: "var(--border-2)", margin: "0 4px" }} />
          <Conf verdict="confirmed" /><span style={{ font: "510 12px var(--font-mono)", color: "var(--text-2)" }}>{conf.confirmed || 0}</span>
          <Conf verdict="uncertain" /><span style={{ font: "510 12px var(--font-mono)", color: "var(--text-2)" }}>{conf.uncertain || 0}</span>
        </Card>

        {groups.length > 2 ? (
          <div style={{ display: "flex", gap: 8, marginBottom: 16, flexWrap: "wrap" }}>
            {groups.map(g => <Chip key={g} active={filter === g} onClick={() => setFilter(g)}>{g}</Chip>)}
          </div>
        ) : null}

        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {list.map((x, i) => (
            <div key={i} onClick={() => onOpenFinding(x)}
              style={{ display: "flex", gap: 14, alignItems: "flex-start", padding: "14px 18px",
                background: "var(--bg-1)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-l)", cursor: "pointer" }}
              onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
              onMouseLeave={e => e.currentTarget.style.background = "var(--bg-1)"}>
              <SevDot level={x.severity} style={{ marginTop: 7 }} />
              <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 6 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span style={{ font: "510 15px var(--font-ui)", flex: 1 }}>{x.title}</span>
                  <Conf verdict={x.confidence} short />
                </div>
                <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>{x.file}:{x.line}</span>
                {x.teaser ? <span style={{ font: "13.5px/1.5 var(--font-ui)", color: "var(--text-2)" }}>{x.teaser}</span> : null}
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  {(x.tags || []).map(t => <Tag key={t}>{t}</Tag>)}
                  <span style={{ marginLeft: "auto", color: "var(--accent)", font: "510 13px var(--font-ui)" }}>
                    Показать фикс 🔒</span>
                </div>
              </div>
            </div>
          ))}
        </div>

        <div style={{ display: "flex", gap: 10, marginTop: 24 }}>
          {result.id ? (
            <Button onClick={() => onReport ? onReport(result) : window.open(`/scans/${result.id}/report`, "_blank")}>⬇ Отчёт</Button>
          ) : (
            <Button onClick={onAuth}>🔓 Открыть фиксы</Button>
          )}
          <Button variant="secondary" onClick={onNewScan}>Новый скан</Button>
        </div>
      </div>
    </div>
  );
}
