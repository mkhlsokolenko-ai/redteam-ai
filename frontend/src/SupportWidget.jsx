// Плавающая кнопка поддержки → чат с RAG-ботом (Мистраль + база знаний).
// 👍/👎 дообогащают базу; если бот не нашёл — эскалация на форму «написать человеку».
// Самодостаточный компонент, монтируется поверх всего приложения на любом экране.
import React from "react";
import { api } from "./api.js";

const SID_KEY = "rt_chat_sid";
function sessionId() {
  let s = localStorage.getItem(SID_KEY);
  if (!s) {
    s = (crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2) + Date.now().toString(36)).replace(/-/g, "");
    localStorage.setItem(SID_KEY, s);
  }
  return s;
}

function RobotIcon({ size = 26 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="4" y="8" width="16" height="11" rx="2.5" />
      <path d="M12 8V4.5" /><circle cx="12" cy="3" r="1.25" fill="currentColor" stroke="none" />
      <circle cx="9" cy="13" r="1.35" fill="currentColor" stroke="none" />
      <circle cx="15" cy="13" r="1.35" fill="currentColor" stroke="none" />
      <path d="M9.5 16.4h5" />
      <path d="M2 12v3" /><path d="M22 12v3" />
    </svg>
  );
}

const GREETING = {
  role: "bot", id: null, answered: true,
  text: "Привет! Я бот поддержки red-team.tech. Спросите про подключение репозитория, цены, приватность, возвраты — отвечу из базы знаний. Не найду — передам команде.",
};

export default function SupportWidget() {
  const [open, setOpen] = React.useState(false);
  const [msgs, setMsgs] = React.useState([GREETING]);
  const [input, setInput] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [mode, setMode] = React.useState("chat");         // chat | human
  const [human, setHuman] = React.useState({ email: "", name: "", message: "" });
  const [humanSent, setHumanSent] = React.useState(false);
  const [humanErr, setHumanErr] = React.useState("");
  const [votes, setVotes] = React.useState({});           // message_id -> 1|-1
  const scrollRef = React.useRef(null);
  const sid = React.useRef(sessionId());

  React.useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [msgs, open, mode]);

  const send = async () => {
    const q = input.trim();
    if (!q || busy) return;
    setInput("");
    setMsgs(m => [...m, { role: "user", text: q }]);
    setBusy(true);
    try {
      const r = await api.chat(sid.current, q);
      setMsgs(m => [...m, { role: "bot", id: r.message_id, text: r.answer, answered: r.answered, sources: r.sources }]);
    } catch (e) {
      const why = e.kind === "timeout" ? "Бот долго не отвечает" : e.kind === "network" ? "Нет связи с сервером" : "Не удалось связаться с ботом";
      setMsgs(m => [...m, { role: "bot", id: null, answered: false, text: `${why}. Попробуйте ещё раз или напишите на support@red-team.tech.` }]);
    } finally { setBusy(false); }
  };

  const vote = async (id, v) => {
    if (!id || votes[id]) return;
    setVotes(s => ({ ...s, [id]: v }));
    try { await api.chatVote(id, v); } catch { /* тихо */ }
  };

  const sendHuman = async () => {
    setHumanErr("");
    if (!human.email.includes("@") || human.message.trim().length < 5) { setHumanErr("Укажите email и сообщение (от 5 символов)"); return; }
    setBusy(true);
    try { await api.support(human); setHumanSent(true); }
    catch (e) { setHumanErr((e.message || "Не удалось отправить") + " Можно написать напрямую на support@red-team.tech."); }
    finally { setBusy(false); }
  };

  // — стили (дизайн-система: CSS-переменные) —
  const C = {
    fab: { position: "fixed", right: 20, bottom: 20, width: 56, height: 56, borderRadius: "50%",
      background: "#08090A", color: "var(--accent)", border: "2px solid var(--accent)", cursor: "pointer", zIndex: 9998,
      boxShadow: "0 8px 24px rgba(239,23,53,0.35)", display: "flex", alignItems: "center", justifyContent: "center",
      font: "22px/1 var(--font-ui)", transition: "transform 0.15s ease, box-shadow 0.15s ease" },
    panel: { position: "fixed", right: 20, bottom: 88, width: 380, maxWidth: "calc(100vw - 40px)", height: 560,
      maxHeight: "calc(100vh - 120px)", background: "var(--bg-1)", border: "1px solid var(--border-2)",
      borderRadius: 14, zIndex: 9999, display: "flex", flexDirection: "column", overflow: "hidden",
      boxShadow: "0 24px 64px rgba(0,0,0,0.5)", animation: "rt-up 0.25s ease-out" },
    head: { padding: "14px 16px", borderBottom: "1px solid var(--border-1, #23252a)", display: "flex",
      alignItems: "center", justifyContent: "space-between", background: "var(--bg-2)" },
    body: { flex: 1, overflowY: "auto", padding: "14px 14px 4px", display: "flex", flexDirection: "column", gap: 10 },
    foot: { padding: 12, borderTop: "1px solid var(--border-1, #23252a)", display: "flex", gap: 8 },
    inp: { flex: 1, boxSizing: "border-box", background: "var(--bg-inset)", border: "1px solid var(--border-2)",
      borderRadius: "var(--radius-m)", padding: "9px 12px", color: "var(--text-1)", font: "13.5px var(--font-ui)", outline: "none", resize: "none" },
    btn: { background: "var(--accent)", color: "#fff", border: "none", borderRadius: "var(--radius-m)",
      padding: "0 14px", cursor: "pointer", font: "600 13px var(--font-ui)" },
  };
  const bubble = (role) => ({
    alignSelf: role === "user" ? "flex-end" : "flex-start",
    maxWidth: "85%", padding: "9px 12px", borderRadius: 12,
    background: role === "user" ? "var(--accent-bg)" : "var(--bg-2)",
    border: role === "user" ? "1px solid rgba(239,23,53,0.25)" : "1px solid var(--border-2)",
    color: "var(--text-1)", font: "13.5px/1.5 var(--font-ui)", whiteSpace: "pre-wrap", wordBreak: "break-word",
  });

  return (
    <>
      {open && (
        <div style={C.panel} role="dialog" aria-label="Поддержка">
          <div style={C.head}>
            <div style={{ font: "600 14px var(--font-ui)", color: "var(--text-1)" }}>
              Поддержка <span style={{ color: "var(--text-3)", font: "11px var(--font-mono)" }}>· red-team.tech</span>
            </div>
            <div style={{ display: "flex", gap: 6 }}>
              <button onClick={() => { setMode(mode === "chat" ? "human" : "chat"); }}
                style={{ background: "none", border: "1px solid var(--border-2)", color: "var(--text-2)",
                  borderRadius: 6, padding: "3px 8px", cursor: "pointer", font: "11px var(--font-ui)" }}>
                {mode === "chat" ? "Написать человеку" : "← В чат"}
              </button>
              <button onClick={() => setOpen(false)} aria-label="Закрыть"
                style={{ background: "none", border: "none", color: "var(--text-2)", cursor: "pointer", font: "18px/1 var(--font-ui)" }}>×</button>
            </div>
          </div>

          {mode === "chat" ? (
            <>
              <div style={C.body} ref={scrollRef}>
                {msgs.map((m, i) => (
                  <div key={i} style={{ display: "flex", flexDirection: "column", gap: 4, alignItems: m.role === "user" ? "flex-end" : "flex-start" }}>
                    <div style={bubble(m.role)}>{m.text}</div>
                    {m.role === "bot" && m.id && (
                      <div style={{ display: "flex", gap: 8, paddingLeft: 4 }}>
                        <button onClick={() => vote(m.id, 1)} disabled={!!votes[m.id]} title="Полезно"
                          style={{ background: "none", border: "none", cursor: votes[m.id] ? "default" : "pointer",
                            opacity: votes[m.id] === 1 ? 1 : votes[m.id] ? 0.3 : 0.6, font: "13px" }}>👍</button>
                        <button onClick={() => vote(m.id, -1)} disabled={!!votes[m.id]} title="Не помогло"
                          style={{ background: "none", border: "none", cursor: votes[m.id] ? "default" : "pointer",
                            opacity: votes[m.id] === -1 ? 1 : votes[m.id] ? 0.3 : 0.6, font: "13px" }}>👎</button>
                        {votes[m.id] && <span style={{ color: "var(--text-3)", font: "11px var(--font-ui)", alignSelf: "center" }}>спасибо</span>}
                      </div>
                    )}
                  </div>
                ))}
                {busy && <div style={{ ...bubble("bot"), color: "var(--text-3)" }}>печатает…</div>}
              </div>
              <div style={C.foot}>
                <textarea rows={1} value={input} placeholder="Ваш вопрос…" style={C.inp}
                  onChange={e => setInput(e.target.value)}
                  onKeyDown={e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }} />
                <button style={C.btn} onClick={send} disabled={busy}>→</button>
              </div>
            </>
          ) : (
            <div style={{ ...C.body, gap: 10 }}>
              {humanSent ? (
                <div style={{ margin: "auto", textAlign: "center", color: "var(--confirm)", font: "13.5px/1.6 var(--font-ui)" }}>
                  ✓ Отправлено! Ответим на <b style={{ fontFamily: "var(--font-mono)" }}>{human.email}</b>.
                </div>
              ) : (
                <>
                  <div style={{ color: "var(--text-2)", font: "12.5px/1.5 var(--font-ui)" }}>
                    Напишите нам — ответим на почту. Или на <a href="mailto:support@red-team.tech" style={{ color: "var(--accent)" }}>support@red-team.tech</a>.
                  </div>
                  <input value={human.name} onChange={e => setHuman(h => ({ ...h, name: e.target.value }))} placeholder="Имя (необязательно)" style={{ ...C.inp, flex: "none" }} />
                  <input value={human.email} onChange={e => setHuman(h => ({ ...h, email: e.target.value }))} placeholder="Ваш email" style={{ ...C.inp, flex: "none" }} />
                  <textarea value={human.message} onChange={e => setHuman(h => ({ ...h, message: e.target.value }))} placeholder="Опишите вопрос" rows={5} style={{ ...C.inp, flex: "none" }} />
                  {humanErr ? <div style={{ color: "var(--sev-critical, #EF1735)", font: "12px/1.4 var(--font-ui)" }}>{humanErr}</div> : null}
                  <button style={C.btn} onClick={sendHuman} disabled={busy}>{busy ? "Отправляем…" : "Отправить"}</button>
                </>
              )}
            </div>
          )}
        </div>
      )}
      <button style={C.fab} onClick={() => setOpen(o => !o)} aria-label="Поддержка" title="Поддержка">
        {open ? <span style={{ font: "300 26px/1 var(--font-ui)" }}>×</span> : <RobotIcon />}
      </button>
    </>
  );
}
