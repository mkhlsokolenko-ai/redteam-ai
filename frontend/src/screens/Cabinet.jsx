// Кабинет (S6): баланс, новый (платный) скан, история сканов. Авторизованный флоу.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

export default function Cabinet({ user, onLogout, onHome, onOpenScan, onNewScanResult, onRepos }) {
  const { TopNav, Card, Button, Caps } = UI;
  const [url, setUrl] = React.useState("");
  const [tier, setTier] = React.useState("thorough");
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [scans, setScans] = React.useState([]);
  const [balance, setBalance] = React.useState(user.balance_kopecks || 0);
  const [amount, setAmount] = React.useState(50000);
  const [payErr, setPayErr] = React.useState("");

  const topup = async () => {
    setPayErr("");
    try {
      const r = await api.topup(amount);
      window.location = r.confirmation_url;                // редирект на оплату ЮKassa
    } catch (e) {
      setPayErr(e.status === 503 ? "Оплата подключается — скоро" : (e.message || "Ошибка оплаты"));
    }
  };

  const load = async () => {
    try { setScans(await api.listScans()); } catch {}
    try { setBalance((await api.balance()).balance_kopecks); } catch {}
  };
  React.useEffect(() => { load(); }, []);

  const runScan = async () => {
    const v = url.trim();
    if (!/^(https?:\/\/)?(www\.)?github\.com\/[^/]+\/[^/]+/.test(v)) { setErr("Публичный github.com/*"); return; }
    setBusy(true); setErr("");
    try {
      const r = await api.createScan(v.startsWith("http") ? v : "https://" + v, tier);
      setBalance(r.balance_kopecks); load();
      onNewScanResult(r);
    } catch (e) {
      if (e.status === 402) {
        const d = e.data?.detail || {};
        setErr(`Нужно пополнить на ${((d.topup_needed_kopecks || 0) / 100).toLocaleString("ru-RU")} ₽ (скан стоит ${((d.cost_kopecks || 0) / 100).toLocaleString("ru-RU")} ₽)`);
      } else setErr(e.message || "Ошибка скана");
    } finally { setBusy(false); }
  };

  const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";
  return (
    <div>
      <TopNav onHome={onHome} right={
        <span style={{ font: "510 13px var(--font-mono)", color: "var(--text-2)" }}>
          {user.email} · <span style={{ color: "var(--text-1)" }}>{rub(balance)}</span>
        </span>} />
      <div style={{ maxWidth: 720, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px var(--font-ui)", margin: "0 0 20px" }}>Кабинет</h2>

        <Card pad={24} style={{ marginBottom: 20 }}>
          <Caps style={{ marginBottom: 12 }}>Новый скан</Caps>
          <div style={{ display: "flex", gap: 10 }}>
            <input value={url} onChange={e => { setUrl(e.target.value); setErr(""); }}
              onKeyDown={e => e.key === "Enter" && !busy && runScan()} placeholder="github.com/user/repo"
              style={{ flex: 1, background: "var(--bg-inset)", border: "1px solid var(--border-2)",
              borderRadius: "var(--radius-m)", padding: "0 14px", height: 42, color: "var(--text-1)",
              font: "13.5px var(--font-mono)", outline: "none" }} />
            <Button onClick={runScan} disabled={busy}>{busy ? "Сканирую…" : "Скан ▶"}</Button>
          </div>
          <div style={{ display: "flex", gap: 14, marginTop: 12, font: "13px var(--font-ui)", color: "var(--text-2)" }}>
            {["fast", "thorough"].map(t => (
              <label key={t} style={{ cursor: "pointer", color: tier === t ? "var(--text-1)" : "var(--text-3)" }}>
                <input type="radio" checked={tier === t} onChange={() => setTier(t)} style={{ marginRight: 6 }} />
                {t === "fast" ? "Быстрый · 1₽/100 строк (мин 50₽)" : "Тщательный · 3₽/100 строк"}</label>
            ))}
          </div>
          {err ? <div style={{ color: "var(--accent)", font: "13px var(--font-ui)", marginTop: 10 }}>{err}</div> : null}
          <div style={{ marginTop: 12 }}>
            <a href="#" onClick={e => { e.preventDefault(); onRepos && onRepos(); }} style={{ font: "13px var(--font-ui)", color: "var(--accent)" }}>
              Мои репозитории → подключить функции (карта ПДн, гейт, секрет-вахта…)</a>
          </div>
        </Card>

        <Card pad={24} style={{ marginBottom: 20 }}>
          <div style={{ display: "flex", alignItems: "center", marginBottom: 14 }}>
            <Caps style={{ flex: 1 }}>Баланс</Caps>
            <span style={{ font: "510 18px var(--font-mono)", color: "var(--text-1)" }}>{rub(balance)}</span>
          </div>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            {[10000, 50000, 100000].map(a => (
              <button key={a} onClick={() => setAmount(a)}
                style={{ padding: "9px 18px", borderRadius: "var(--radius-m)", cursor: "pointer",
                font: "510 14px var(--font-mono)", transition: "all var(--transition-fast)",
                border: "1px solid " + (amount === a ? "var(--accent-border)" : "var(--border-2)"),
                background: amount === a ? "var(--accent-bg)" : "var(--bg-2)",
                color: amount === a ? "var(--accent)" : "var(--text-1)" }}>{rub(a)}</button>
            ))}
            <Button style={{ marginLeft: "auto" }} onClick={topup}>Пополнить · СБП/карта</Button>
          </div>
          {payErr ? <div style={{ color: "var(--accent)", font: "13px var(--font-ui)", marginTop: 10 }}>{payErr}</div> : null}
          <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
            Быстрый 1₽/100 строк (мин 50₽) · Тщательный 3₽/100 (дисконт выше 100K). Чек НПД придёт на почту.</div>
        </Card>

        <Card pad={24}>
          <Caps style={{ marginBottom: 12 }}>История сканов</Caps>
          {scans.length === 0 ? <div style={{ color: "var(--text-3)", font: "13px var(--font-ui)" }}>Пока пусто — запусти первый скан.</div> : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {scans.map(s => (
                <div key={s.id} onClick={() => onOpenScan(s.id)}
                  style={{ display: "flex", alignItems: "center", gap: 12, padding: "10px 12px", cursor: "pointer",
                  borderRadius: "var(--radius-m)", border: "1px solid var(--border-1)" }}
                  onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
                  onMouseLeave={e => e.currentTarget.style.background = "transparent"}>
                  <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{s.repo_url.replace(/^https?:\/\//, "")}</span>
                  <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{s.findings_count} нах.</span>
                  <UI.Grade grade={s.grade || "?"} size={26} />
                </div>
              ))}
            </div>
          )}
        </Card>

        <div style={{ marginTop: 20 }}><Button variant="secondary" onClick={onLogout}>Выйти</Button></div>
      </div>
    </div>
  );
}
