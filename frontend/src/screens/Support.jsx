// Поддержка: форма обращения (публичная) → письмо в support@red-team.tech.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

export default function Support({ onBack, user }) {
  const { Button, Card, Wordmark } = UI;
  const [form, setForm] = React.useState({ name: "", email: user?.email || "", message: "" });
  const [busy, setBusy] = React.useState(false);
  const [sent, setSent] = React.useState(false);
  const [err, setErr] = React.useState("");

  const submit = async () => {
    setErr("");
    if (!form.email.includes("@") || form.message.trim().length < 5) { setErr("Укажи email и сообщение (от 5 символов)"); return; }
    setBusy(true);
    try { await api.support(form); setSent(true); }
    catch (e) { setErr(e.message || "Не удалось отправить"); }
    finally { setBusy(false); }
  };
  const inp = { width: "100%", boxSizing: "border-box", background: "var(--bg-inset)", border: "1px solid var(--border-2)",
    borderRadius: "var(--radius-m)", padding: "10px 14px", color: "var(--text-1)", font: "13.5px var(--font-ui)", outline: "none" };

  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: 24 }}>
      <Card raised pad={30} style={{ width: "min(440px, 92vw)", boxSizing: "border-box", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ textAlign: "center", marginBottom: 18 }}><Wordmark size={17} /></div>
        <h2 style={{ font: "510 18px var(--font-ui)", margin: "0 0 6px", textAlign: "center" }}>Поддержка</h2>
        <p style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-2)", textAlign: "center", margin: "0 0 18px" }}>
          Напиши нам — ответим на указанную почту. Или на <a href="mailto:support@red-team.tech" style={{ color: "var(--accent)" }}>support@red-team.tech</a>.</p>

        {sent ? (
          <div style={{ textAlign: "center", font: "13.5px/1.6 var(--font-ui)", color: "var(--confirm)", padding: "12px 0" }}>
            ✓ Отправлено! Ответим на <b style={{ fontFamily: "var(--font-mono)", fontWeight: 590 }}>{form.email}</b>.
            <div style={{ marginTop: 14 }}><Button variant="secondary" onClick={onBack}>На главную</Button></div>
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <input value={form.name} onChange={e => setForm(f => ({ ...f, name: e.target.value }))} placeholder="Имя (необязательно)" style={inp} />
            <input value={form.email} onChange={e => setForm(f => ({ ...f, email: e.target.value }))} placeholder="Ваш email" style={inp} />
            <textarea value={form.message} onChange={e => setForm(f => ({ ...f, message: e.target.value }))} placeholder="Опишите вопрос или проблему"
              rows={6} style={{ ...inp, resize: "vertical", font: "13.5px/1.5 var(--font-ui)" }} />
            {err ? <div style={{ color: "var(--sev-critical)", font: "12.5px var(--font-ui)" }}>{err}</div> : null}
            <div style={{ display: "flex", gap: 8 }}>
              <Button disabled={busy} onClick={submit}>{busy ? "Отправляем…" : "Отправить"}</Button>
              {onBack ? <Button variant="secondary" onClick={onBack}>Назад</Button> : null}
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
