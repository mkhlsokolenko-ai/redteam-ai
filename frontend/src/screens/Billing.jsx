// S8 — Баланс и оплата: пополнение (Робокасса СБП/карта, своя сумма) + история операций.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

export default function Billing({ onHome, user, go }) {
  const { AuthNav, Card, Button, Caps } = UI;
  const [balance, setBalance] = React.useState(0);
  const [amount, setAmount] = React.useState(50000);
  const [hist, setHist] = React.useState([]);
  const [err, setErr] = React.useState("");
  const [lowThr, setLowThr] = React.useState(0);       // порог алерта «баланс на исходе» (₽)
  const [lowSaved, setLowSaved] = React.useState(false);

  const load = async () => {
    try { const b = await api.balance(); setBalance(b.balance_kopecks); setLowThr(Math.round((b.low_balance_kopecks || 0) / 100)); } catch {}
    try { setHist(await api.history()); } catch {}
  };
  React.useEffect(() => { load(); }, []);

  const saveLow = async () => {
    try { await api.setLowBalance(Math.max(0, Math.round((parseFloat(lowThr) || 0) * 100))); setLowSaved(true); UI.toast("Порог сохранён", "info"); setTimeout(() => setLowSaved(false), 2500); }
    catch (e) { UI.toast(e.message || "Ошибка", "err"); }
  };

  const topup = async () => {
    setErr("");
    if (!amount || amount < 5000) { setErr("Минимальная сумма пополнения — 50 ₽"); UI.toast("Минимум 50 ₽", "err"); return; }
    try { const r = await api.topup(amount); UI.toast("Переходим к оплате…", "info"); window.location = r.confirmation_url; }
    catch (e) { const m = e.status === 503 ? "Оплата подключается — скоро" : (e.message || "Ошибка оплаты"); setErr(m); UI.toast(m, "err"); }
  };
  const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";
  const dt = s => { try { return new Date(s).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }); } catch { return ""; } };

  return (
    <div>
      <AuthNav go={go} active="billing" user={{ ...(user || {}), balance_kopecks: balance }} />
      <div style={{ maxWidth: 680, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px var(--font-ui)", margin: "0 0 20px" }}>Баланс и оплата</h2>

        <Card pad={24} style={{ marginBottom: 20 }}>
          <div style={{ display: "flex", alignItems: "center", marginBottom: 14 }}>
            <Caps style={{ flex: 1 }}>Текущий баланс</Caps>
            <span style={{ font: "590 22px var(--font-mono)", color: "var(--text-1)" }}>{rub(balance)}</span>
          </div>
          <Caps style={{ marginBottom: 10 }}>Пополнить</Caps>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            {[10000, 50000, 100000].map(a => (
              <button key={a} onClick={() => setAmount(a)}
                style={{ padding: "10px 14px", borderRadius: "var(--radius-m)", cursor: "pointer",
                font: "510 15px var(--font-mono)", transition: "all var(--transition-fast)",
                border: "1px solid " + (amount === a ? "var(--accent-border)" : "var(--border-2)"),
                background: amount === a ? "var(--accent-bg)" : "var(--bg-2)",
                color: amount === a ? "var(--accent)" : "var(--text-1)" }}>{rub(a)}</button>
            ))}
            <input type="number" min="50" step="10" placeholder="Своя сумма, ₽" inputMode="numeric"
              value={amount ? Math.round(amount / 100) : ""}
              onChange={e => { const v = parseFloat(e.target.value); setAmount(v > 0 ? Math.round(v * 100) : 0); }}
              style={{ width: 118, height: 42, padding: "0 10px", borderRadius: "var(--radius-m)",
                border: "1px solid var(--border-2)", background: "var(--bg-2)", color: "var(--text-1)",
                font: "510 14px var(--font-mono)", outline: "none" }} />
            <Button style={{ marginLeft: "auto", height: 42 }} onClick={topup}>Пополнить</Button>
          </div>
          {err ? <div style={{ color: "var(--accent)", font: "13px var(--font-ui)", marginTop: 10 }}>{err}</div> : null}
          <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
            Оплата через Робокассу (СБП, карта). Чек НПД придёт на почту. Возврат остатка — по запросу.
            {user && user.telegram_connected ? <> · Пополнять можно и из Telegram: команда <b>/topup</b>.</> : null}</div>
        </Card>

        <Card pad={24} style={{ marginBottom: 20 }}>
          <Caps style={{ marginBottom: 10 }}>Уведомление о низком балансе</Caps>
          <div style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-2)", marginBottom: 12 }}>
            Пришлём алерт в Telegram и на почту, когда баланс упадёт ниже порога. <b>0</b> — выключено.</div>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <input type="number" min="0" step="50" inputMode="numeric" value={lowThr}
              onChange={e => setLowThr(e.target.value)} placeholder="Порог, ₽"
              style={{ width: 140, height: 42, padding: "0 12px", borderRadius: "var(--radius-m)",
                border: "1px solid var(--border-2)", background: "var(--bg-2)", color: "var(--text-1)",
                font: "510 15px var(--font-mono)", outline: "none" }} />
            <span style={{ font: "13px var(--font-ui)", color: "var(--text-3)" }}>₽</span>
            <Button variant="secondary" style={{ marginLeft: "auto", height: 42 }} onClick={saveLow}>
              {lowSaved ? "✓ Сохранено" : "Сохранить"}</Button>
          </div>
        </Card>

        <Card pad={24}>
          <Caps style={{ marginBottom: 12 }}>История операций</Caps>
          {hist.length === 0 ? <div style={{ color: "var(--text-3)", font: "13px var(--font-ui)" }}>Пока пусто.</div> : (
            <div style={{ font: "12.5px/2.2 var(--font-mono)" }}>
              {hist.map((h, i) => (
                <div key={i} style={{ display: "flex", alignItems: "center", gap: 10, borderTop: i ? "1px solid var(--border-1)" : "none", padding: "4px 0" }}>
                  <span style={{ color: "var(--text-3)", width: 96, flex: "none" }}>{dt(h.created_at)}</span>
                  <span style={{ color: "var(--text-2)", flex: 1 }}>{h.reason_ru}{h.ref ? " · " + h.ref : ""}</span>
                  <span style={{ color: h.delta_kopecks > 0 ? "var(--confirm)" : "var(--text-1)", fontWeight: 510 }}>
                    {h.delta_kopecks > 0 ? "+" : ""}{rub(h.delta_kopecks)}</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
