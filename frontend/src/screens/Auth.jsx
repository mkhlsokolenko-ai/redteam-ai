// S5 — Вход (magic-link). Портирован из дизайна, подключён к реальному API.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

export default function Auth({ onBack }) {
  const { Button, Card, Wordmark } = UI;
  const [email, setEmail] = React.useState("");
  const [sent, setSent] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");

  const submit = async () => {
    setBusy(true); setErr("");
    try {
      await api.authRequest(email);
      setSent(true);
    } catch (e) {
      setErr(e.message || "Не удалось отправить ссылку");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: 24 }}>
      <Card raised pad={32} style={{ width: 380, animation: "rt-up 0.4s ease-out" }}>
        <div style={{ textAlign: "center", marginBottom: 24 }}><Wordmark size={17} /></div>
        <h2 style={{ font: "510 18px var(--font-ui)", margin: "0 0 20px", textAlign: "center" }}>Войти в red-team.tech</h2>

        <Button block variant="secondary" style={{ height: 44 }}
          onClick={() => { window.location.href = "/auth/github"; }}>
          <svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>
          Продолжить с GitHub</Button>

        <Button block variant="secondary" style={{ height: 44, marginTop: 10 }}
          onClick={() => { window.location.href = "/auth/yandex"; }}>
          <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="12" fill="#FC3F1D"/><path d="M13.3 6.4h-1.2c-2.2 0-3.4 1.1-3.4 2.8 0 1.4.6 2.2 1.9 3l1 .7-2.7 4.1H7l2.5-3.7c-1.5-1-2.3-2-2.3-3.9 0-2.4 1.7-4 4.8-4h2.7v11.6h-1.4V6.4z" fill="#fff"/></svg>
          Войти через Яндекс ID</Button>

        <div style={{ display: "flex", alignItems: "center", gap: 12, margin: "18px 0", color: "var(--text-3)", fontSize: 12 }}>
          <span style={{ flex: 1, height: 1, background: "var(--border-1)" }} />или<span style={{ flex: 1, height: 1, background: "var(--border-1)" }} />
        </div>

        {sent ? (
          <div style={{ textAlign: "center", font: "13.5px/1.5 var(--font-ui)", color: "var(--confirm)", padding: "10px 0" }}>
            ✓ Ссылка для входа отправлена на<br /><b style={{ fontFamily: "var(--font-mono)" }}>{email}</b>
            <div style={{ color: "var(--text-3)", fontSize: 12, marginTop: 10 }}>Проверь почту и открой ссылку, чтобы войти.</div>
          </div>
        ) : (
          <>
            <input value={email} onChange={e => setEmail(e.target.value)} placeholder="email"
              onKeyDown={e => e.key === "Enter" && email.includes("@") && !busy && submit()}
              style={{ width: "100%", background: "var(--bg-inset)", border: "1px solid var(--border-2)",
              borderRadius: "var(--radius-m)", padding: "0 14px", height: 42, color: "var(--text-1)",
              font: "13.5px var(--font-mono)", outline: "none", marginBottom: 10 }} />
            <Button block variant="secondary" disabled={!email.includes("@") || busy} onClick={submit}>
              {busy ? "Отправляем…" : "Отправить magic-link"}</Button>
            {err ? <div style={{ color: "var(--accent)", fontSize: 12.5, marginTop: 10, textAlign: "center" }}>{err}</div> : null}
          </>
        )}

        <p style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", textAlign: "center", margin: "20px 0 0" }}>
          Регистрируясь, ты соглашаешься с <a href="/terms" style={{ color: "var(--text-2)" }}>офертой</a> и <a href="/privacy" style={{ color: "var(--text-2)" }}>политикой обработки данных</a>.</p>
        {onBack ? (
          <div style={{ textAlign: "center", marginTop: 14 }}>
            <a href="#" onClick={e => { e.preventDefault(); onBack(); }} style={{ font: "12.5px var(--font-ui)", color: "var(--text-3)" }}>← на главную</a>
          </div>
        ) : null}
      </Card>
    </div>
  );
}
