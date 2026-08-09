// S4 — Карточка находки: почему дыра → PoC → фикс (diff + Cursor-промпт). Фикс под пейволом (blur+🔒).
// Первая находка бесплатна (API вернул why/poc/fixCode/fixPrompt); остальные — фикс не отправляется, показываем blur-заглушку.
import React from "react";
import { UI } from "../ui.jsx";

function CodeBlock({ text, add }) {
  return <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
    borderRadius: "var(--radius-m)", padding: "14px 16px", font: "12.5px/1.6 var(--font-mono)",
    color: add ? "var(--diff-add)" : "var(--text-1)", whiteSpace: "pre-wrap", overflowX: "auto" }}>{text}</pre>;
}

const FAKE = "──────────────────────\n████  ████████ ██████\n██████████  ████ ███\n────  ████████████──";

function Locked({ onUnlock }) {
  const { Button } = UI;
  return (
    <div style={{ position: "relative", borderRadius: "var(--radius-m)", overflow: "hidden" }}>
      <div style={{ filter: "blur(6px)", pointerEvents: "none", userSelect: "none" }}><CodeBlock text={FAKE} /></div>
      <div style={{ position: "absolute", inset: 0, background: "rgba(8,9,10,0.55)", display: "flex",
        alignItems: "center", justifyContent: "center", gap: 10, flexDirection: "column" }}>
        <span style={{ fontSize: 20 }}>🔒</span>
        <Button size="sm" onClick={onUnlock}>Разблокировать</Button>
      </div>
    </div>
  );
}

export default function FindingDetail({ finding: x, onBack, onUnlock }) {
  const { TopNav, Button, Card, SevDot, Conf, Tag, Caps } = UI;
  const open = !x.paywalled;
  return (
    <div>
      <TopNav onHome={onBack} right={<Button variant="ghost" size="sm" onClick={onBack}>← К находкам</Button>} />
      <div style={{ maxWidth: 840, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "flex-start", gap: 12, marginBottom: 6 }}>
          <SevDot level={x.severity} style={{ marginTop: 12, width: 10, height: 10 }} />
          <h2 style={{ font: "510 24px/1.3 var(--font-ui)", margin: 0, flex: 1 }}>{x.title}</h2>
        </div>
        <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginLeft: 22 }}>{x.file}:{x.line}</div>
        <div style={{ display: "flex", gap: 8, alignItems: "center", margin: "14px 0 32px 22px", flexWrap: "wrap" }}>
          <Tag>severity: {x.severity}</Tag>
          {(x.tags || []).map(t => <Tag key={t}>{t}</Tag>)}
          <Conf verdict={x.confidence} />
        </div>

        <Caps style={{ marginBottom: 10 }}>Почему это дыра</Caps>
        <p style={{ font: "14.5px/1.6 var(--font-ui)", color: "var(--text-1)", margin: "0 0 32px", maxWidth: 680 }}>
          {open ? x.why : x.teaser}</p>

        <Caps style={{ marginBottom: 10 }}>Как эксплуатируется (PoC)</Caps>
        <div style={{ marginBottom: 32 }}>
          {open ? <CodeBlock text={x.poc} /> : <Locked onUnlock={onUnlock} />}
        </div>

        <Caps style={{ marginBottom: 10 }}>Как починить</Caps>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, alignItems: "start" }}>
          <Card pad={16} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ font: "510 13px var(--font-ui)", color: "var(--text-2)" }}>Код (diff)</div>
            {open ? <CodeBlock add text={x.fixCode} /> : <Locked onUnlock={onUnlock} />}
          </Card>
          <Card pad={16} style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div style={{ font: "510 13px var(--font-ui)", color: "var(--text-2)" }}>Промпт для Cursor / ChatGPT</div>
            {open ? <CodeBlock text={"«" + x.fixPrompt + "»"} /> : <Locked onUnlock={onUnlock} />}
          </Card>
        </div>

        {open ? (
          <div style={{ marginTop: 20, font: "13px var(--font-ui)", color: "var(--text-3)" }}>
            🎉 Первый фикс — бесплатно. Остальные находки открываются после пополнения.</div>
        ) : (
          <div style={{ display: "flex", alignItems: "center", gap: 14, marginTop: 32, padding: "16px 20px",
            background: "var(--accent-bg)", border: "1px solid var(--accent-border)", borderRadius: "var(--radius-l)" }}>
            <span style={{ font: "14px var(--font-ui)", flex: 1 }}>Разблокировать фиксы — тщательный скан от <b style={{ fontFamily: "var(--font-mono)" }}>150 ₽</b></span>
            <Button onClick={onUnlock}>Пополнить и открыть</Button>
          </div>
        )}
      </div>
    </div>
  );
}
