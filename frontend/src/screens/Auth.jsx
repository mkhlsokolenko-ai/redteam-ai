// S5 — Вход по дизайну: вкладки GitHub / Почта / Яндекс ID + обязательное принятие правил (RoE).
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const GH = <svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor" style={{ flex: "none" }}><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" /></svg>;
const YA = <span style={{ width: 18, height: 18, borderRadius: 4, background: "#FC3F1D", color: "#fff", display: "grid", placeItems: "center", font: "590 12px var(--font-ui)", flex: "none" }}>Я</span>;
const GL = <svg width="18" height="18" viewBox="0 0 16 16" style={{ flex: "none" }}><path fill="#FC6D26" d="M8 15.1 5.06 6.02H10.9L8 15.1z" /><path fill="#E24329" d="M8 15.1 5.06 6.02H1.4L8 15.1z" /><path fill="#FCA326" d="M1.4 6.02.55 8.66c-.08.24 0 .5.2.65L8 15.1 1.4 6.02z" /><path fill="#E24329" d="M1.4 6.02h3.66L3.5 1.16c-.08-.24-.42-.24-.5 0L1.4 6.02z" /><path fill="#FC6D26" d="M8 15.1l2.94-9.08h3.66L8 15.1z" /><path fill="#FCA326" d="M14.6 6.02l.85 2.64c.08.24 0 .5-.2.65L8 15.1l6.6-9.08z" /><path fill="#E24329" d="M14.6 6.02h-3.66l1.57-4.86c.08-.24.42-.24.5 0l1.59 4.86z" /></svg>;
const GG = <svg width="18" height="18" viewBox="0 0 48 48" style={{ flex: "none" }}><path fill="#4285F4" d="M45.12 24.5c0-1.56-.14-3.06-.4-4.5H24v8.51h11.84c-.51 2.75-2.06 5.08-4.39 6.64v5.52h7.11c4.16-3.83 6.56-9.47 6.56-16.17z" /><path fill="#34A853" d="M24 46c5.94 0 10.92-1.97 14.56-5.33l-7.11-5.52c-1.97 1.32-4.49 2.1-7.45 2.1-5.73 0-10.58-3.87-12.31-9.07H4.34v5.7C7.96 41.07 15.4 46 24 46z" /><path fill="#FBBC05" d="M11.69 28.18C11.25 26.86 11 25.45 11 24s.25-2.86.69-4.18v-5.7H4.34C2.85 17.09 2 20.45 2 24s.85 6.91 2.34 9.88l7.35-5.7z" /><path fill="#EA4335" d="M24 10.75c3.23 0 6.13 1.11 8.41 3.29l6.31-6.31C34.91 4.18 29.93 2 24 2 15.4 2 7.96 6.93 4.34 14.12l7.35 5.7c1.73-5.2 6.58-9.07 12.31-9.07z" /></svg>;

export default function Auth({ onBack }) {
  const { Button, Card, Wordmark } = UI;
  const [tab, setTab] = React.useState("github");
  const [email, setEmail] = React.useState("");
  const [sent, setSent] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [ok, setOk] = React.useState(false);          // принял правила
  const [err, setErr] = React.useState("");

  const gate = () => { if (!ok) { setErr("Без принятия правил аккаунт не создаётся"); return false; } return true; };
  const oauth = (path) => { if (!gate()) return; window.location.href = path; };
  const sendLink = async () => {
    if (!gate()) return;
    if (!email.includes("@")) { setErr("Введите корректный email"); return; }
    setBusy(true); setErr("");
    try { await api.authRequest(email); setSent(true); }
    catch (e) { setErr(e.message || "Не удалось отправить ссылку"); }
    finally { setBusy(false); }
  };

  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: 24 }}>
      <Card raised pad={30} style={{ width: "min(400px, 92vw)", boxSizing: "border-box", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ textAlign: "center", marginBottom: 20 }}><Wordmark size={17} /></div>
        <h2 style={{ font: "510 17px var(--font-ui)", color: "var(--text-1)", margin: "0 0 6px", textAlign: "center" }}>
          Войти в red-team.tech</h2>
        <p style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-2)", textAlign: "center", margin: "0 0 20px" }}>
          Результаты сканов сохранятся за тобой</p>

        <div style={{ display: "flex", gap: 6, marginBottom: 18 }}>
          {[["github", "GitHub"], ["gitlab", "GitLab"], ["email", "Почта"], ["yandex", "Яндекс"], ["google", "Google"]].map(([k, l]) => (
            <button key={k} onClick={() => { setTab(k); setErr(""); }}
              style={{ flex: 1, padding: "7px 0", cursor: "pointer", borderRadius: "var(--radius-s)",
                border: "1px solid " + (tab === k ? "var(--border-2)" : "transparent"),
                background: tab === k ? "rgba(255,255,255,0.06)" : "transparent",
                color: tab === k ? "var(--text-1)" : "var(--text-2)",
                font: (tab === k ? 510 : 400) + " 12.5px var(--font-ui)", transition: "all var(--transition-fast)" }}>{l}</button>
          ))}
        </div>

        {tab === "github" ? (
          <>
            <Button block variant="secondary" style={{ height: 44 }} onClick={() => oauth("/auth/github")}>{GH} Продолжить с GitHub</Button>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
              Доступ только на чтение выбранных репозиториев. Приватные тоже можно.</div>
          </>
        ) : null}

        {tab === "gitlab" ? (
          <>
            <Button block variant="secondary" style={{ height: 44 }} onClick={() => oauth("/auth/gitlab")}>{GL} Продолжить с GitLab</Button>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
              Доступ только на чтение выбранных проектов. Приватные тоже можно.</div>
          </>
        ) : null}

        {tab === "yandex" ? (
          <>
            <Button block variant="secondary" style={{ height: 44 }} onClick={() => oauth("/auth/yandex")}>{YA} Войти по Яндекс ID</Button>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
              Подойдёт, если сканируешь домены и репозитории вне GitHub.</div>
          </>
        ) : null}

        {tab === "google" ? (
          <>
            <Button block variant="secondary" style={{ height: 44 }} onClick={() => oauth("/auth/google")}>{GG} Продолжить с Google</Button>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
              Быстрый вход через Google-аккаунт. Подойдёт для доменов и репозиториев вне GitHub.</div>
          </>
        ) : null}

        {tab === "email" ? (
          sent ? (
            <div style={{ textAlign: "center", font: "13px/1.6 var(--font-ui)", color: "var(--confirm)", padding: "6px 0" }}>
              ✓ Ссылка для входа отправлена на<br /><b style={{ fontFamily: "var(--font-mono)", fontWeight: 590 }}>{email}</b>
              <div style={{ color: "var(--text-3)", fontSize: 12, marginTop: 10 }}>Открой ссылку из письма, чтобы войти. Действует 15 минут.</div>
            </div>
          ) : (
            <>
              <input value={email} onChange={e => { setEmail(e.target.value); setErr(""); }} placeholder="you@example.com"
                onKeyDown={e => e.key === "Enter" && !busy && sendLink()}
                style={{ width: "100%", boxSizing: "border-box", background: "var(--bg-inset)", border: "1px solid var(--border-2)",
                  borderRadius: "var(--radius-m)", padding: "0 14px", height: 42, color: "var(--text-1)",
                  font: "13.5px var(--font-mono)", outline: "none" }} />
              <Button block variant="secondary" style={{ marginTop: 10 }} disabled={busy} onClick={sendLink}>
                {busy ? "Отправляем…" : "Прислать ссылку для входа"}</Button>
            </>
          )
        ) : null}

        {/* Обязательное принятие правил (RoE) */}
        <div onClick={() => { setOk(v => !v); setErr(""); }}
          style={{ display: "flex", gap: 10, alignItems: "flex-start", cursor: "pointer", marginTop: 20,
            padding: "12px 14px", borderRadius: "var(--radius-m)",
            border: "1px solid " + (err ? "var(--sev-critical)" : ok ? "var(--border-2)" : "var(--border-1)"),
            background: ok ? "rgba(255,255,255,0.04)" : "transparent", transition: "all var(--transition-fast)" }}>
          <span style={{ width: 16, height: 16, borderRadius: 4, flex: "none", marginTop: 1, display: "grid", placeItems: "center",
            font: "11px var(--font-mono)", border: "1px solid " + (ok ? "var(--accent)" : "var(--border-2)"),
            background: ok ? "var(--accent)" : "transparent", color: "#fff" }}>{ok ? "✓" : ""}</span>
          <span style={{ font: "12px/1.5 var(--font-ui)", color: ok ? "var(--text-body)" : "var(--text-2)" }}>
            Я сканирую только свои цели и принимаю{" "}
            <a href="/terms" onClick={e => e.stopPropagation()} style={{ color: "var(--text-1)", textDecoration: "underline", textUnderlineOffset: 2 }}>
              правила и соглашение об ответственности</a></span>
        </div>
        {err ? <div style={{ font: "11.5px var(--font-ui)", color: "var(--sev-critical)", marginTop: 8 }}>{err}</div> : null}

        <p style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", textAlign: "center", margin: "18px 0 0" }}>
          Код читается только на время скана и не используется для обучения моделей.</p>
        {onBack ? (
          <div style={{ textAlign: "center", marginTop: 14 }}>
            <a href="#" onClick={e => { e.preventDefault(); onBack(); }} style={{ font: "12.5px var(--font-ui)", color: "var(--text-3)" }}>← на главную</a>
          </div>
        ) : null}
      </Card>
    </div>
  );
}
