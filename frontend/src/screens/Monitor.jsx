// Мониторинг репо: когда сканировать (триггер) и куда сообщать (канал + контакт).
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const TRIGGERS = [["pr", "На каждый Pull Request", "скан только по изменённым строкам"],
  ["push", "На каждый push", "любой коммит в отслеживаемые ветки"],
  ["schedule", "По расписанию", "раз в неделю, весь репозиторий"]];
const CHANNELS = [["email", "Почта", "адрес e-mail"], ["telegram", "Telegram", "@username или chat id"],
  ["webhook", "Webhook", "https://…"]];

export default function Monitor({ repo, user, onBack, onBilling, onAccount }) {
  const { TopNav, AccountChip, Card, Button, Caps, Toggle, Chip } = UI;
  const [enabled, setEnabled] = React.useState(!!repo.monitoring);
  const [trigger, setTrigger] = React.useState(repo.scan_trigger || "pr");
  const [channel, setChannel] = React.useState(repo.notify_channel || "email");
  const [contact, setContact] = React.useState(repo.notify_contact || (channel === "email" ? user?.email || "" : ""));
  const [busy, setBusy] = React.useState(false);
  const [msg, setMsg] = React.useState("");
  const [err, setErr] = React.useState("");

  const placeholder = CHANNELS.find(c => c[0] === channel)?.[2];

  const save = async () => {
    setErr(""); setMsg(""); setBusy(true);
    try {
      await api.setMonitoring(repo.id, { enabled, channel, contact: contact.trim(), trigger });
      setMsg(enabled ? "Мониторинг включён — сообщим на " + contact.trim() : "Мониторинг выключен");
    } catch (e) {
      setErr(e.status === 422 ? (e.message || "Проверьте контакт") : (e.message || "Ошибка"));
    } finally { setBusy(false); }
  };

  return (
    <div>
      <TopNav onHome={onBack} right={<AccountChip user={user} onAccount={onAccount} onBilling={onBilling} />} />
      <div style={{ maxWidth: 640, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 4 }}>
          <h2 style={{ font: "510 24px var(--font-ui)", margin: 0 }}>Мониторинг</h2>
          <span style={{ font: "13px var(--font-mono)", color: "var(--text-3)" }}>{repo.full_name}</span>
        </div>
        <p style={{ font: "13px var(--font-ui)", color: "var(--text-2)", margin: "0 0 22px" }}>
          Сканируем изменения автоматически и сообщаем о новых подтверждённых находках.</p>

        <Card pad={22} style={{ marginBottom: 16 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <div style={{ flex: 1 }}>
              <div style={{ font: "510 14px var(--font-ui)", color: "var(--text-1)" }}>Мониторинг репозитория</div>
              <div style={{ font: "12.5px var(--font-ui)", color: "var(--text-3)", marginTop: 3 }}>
                Тариф — 1 ₽ за 100 изменённых строк. Нет коммитов — нет списаний.</div>
            </div>
            <Toggle on={enabled} onClick={() => setEnabled(v => !v)} />
          </div>
        </Card>

        <div style={{ opacity: enabled ? 1 : 0.5, pointerEvents: enabled ? "auto" : "none", transition: "opacity var(--transition-fast)" }}>
          <Card pad={22} style={{ marginBottom: 16 }}>
            <Caps style={{ marginBottom: 12 }}>Когда сканировать</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {TRIGGERS.map(([k, l, d]) => (
                <button key={k} onClick={() => setTrigger(k)}
                  style={{ textAlign: "left", padding: "11px 14px", borderRadius: "var(--radius-m)", cursor: "pointer",
                    border: "1px solid " + (trigger === k ? "var(--border-2)" : "var(--border-1)"),
                    background: trigger === k ? "rgba(255,255,255,0.06)" : "transparent", transition: "all var(--transition-fast)" }}>
                  <div style={{ font: "510 13px var(--font-ui)", color: "var(--text-1)" }}>{l}</div>
                  <div style={{ font: "12px var(--font-ui)", color: "var(--text-2)", marginTop: 3 }}>{d}</div>
                </button>
              ))}
            </div>
          </Card>

          <Card pad={22} style={{ marginBottom: 16 }}>
            <Caps style={{ marginBottom: 12 }}>Куда сообщать</Caps>
            <div style={{ display: "flex", gap: 8, marginBottom: 12, flexWrap: "wrap" }}>
              {CHANNELS.map(([k, l]) => <Chip key={k} active={channel === k}
                onClick={() => { setChannel(k); if (k === "email" && !contact) setContact(user?.email || ""); }}>{l}</Chip>)}
            </div>
            <input value={contact} onChange={e => { setContact(e.target.value); setErr(""); }} placeholder={placeholder}
              style={{ width: "100%", boxSizing: "border-box", background: "var(--bg-inset)", border: "1px solid var(--border-2)",
                borderRadius: "var(--radius-m)", padding: "0 14px", height: 42, color: "var(--text-1)",
                font: "13.5px var(--font-mono)", outline: "none" }} />
          </Card>
        </div>

        {err ? <div style={{ color: "var(--sev-critical)", font: "13px var(--font-ui)", marginBottom: 12 }}>{err}</div> : null}
        {msg ? <div style={{ color: "var(--confirm)", font: "13px var(--font-mono)", marginBottom: 12 }}>✓ {msg}</div> : null}
        <div style={{ display: "flex", gap: 10 }}>
          <Button onClick={save} disabled={busy}>{busy ? "Сохраняю…" : "Сохранить"}</Button>
          <Button variant="secondary" onClick={onBack}>← Назад к репозиторию</Button>
        </div>
      </div>
    </div>
  );
}
