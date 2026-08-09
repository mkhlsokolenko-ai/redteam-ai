// Расходы: за что и сколько списали/пополнили, по каждой операции.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => (k > 0 ? "+" : "") + (k / 100).toLocaleString("ru-RU") + " ₽";
const fmtDt = s => { try { return new Date(s).toLocaleString("ru-RU", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }); } catch { return ""; } };
const FILTERS = [["all", "Все"], ["scan", "Сканы"], ["addon", "Функции"], ["topup", "Пополнения"], ["refund", "Возвраты"]];

export default function Ledger({ user, onHome, onBilling }) {
  const { TopNav, AccountChip, Card, Button, Caps } = UI;
  const [rows, setRows] = React.useState([]);
  const [filter, setFilter] = React.useState("all");
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => { api.history().then(setRows).catch(() => {}).finally(() => setLoading(false)); }, []);
  const list = rows.filter(r => filter === "all" || r.reason === filter);
  const spent = rows.filter(r => r.delta_kopecks < 0).reduce((s, r) => s + r.delta_kopecks, 0);
  const added = rows.filter(r => r.delta_kopecks > 0).reduce((s, r) => s + r.delta_kopecks, 0);

  return (
    <div>
      <TopNav onHome={onHome} right={<AccountChip user={user} onAccount={onHome} onBilling={onBilling} />} />
      <div style={{ maxWidth: 720, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 18 }}>
          <h2 style={{ font: "510 24px var(--font-ui)", margin: 0, flex: 1 }}>Расходы</h2>
          <Button variant="secondary" size="sm" onClick={onBilling}>Пополнить →</Button>
        </div>

        <div style={{ display: "flex", gap: 12, marginBottom: 18 }}>
          <Card pad={16} style={{ flex: 1 }}>
            <Caps>Потрачено</Caps>
            <div style={{ font: "400 22px var(--font-mono)", color: "var(--text-1)", marginTop: 6 }}>{(Math.abs(spent) / 100).toLocaleString("ru-RU")} ₽</div>
          </Card>
          <Card pad={16} style={{ flex: 1 }}>
            <Caps>Пополнено</Caps>
            <div style={{ font: "400 22px var(--font-mono)", color: "var(--confirm)", marginTop: 6 }}>{(added / 100).toLocaleString("ru-RU")} ₽</div>
          </Card>
        </div>

        <div style={{ display: "flex", gap: 8, marginBottom: 16, flexWrap: "wrap" }}>
          {FILTERS.map(([k, l]) => <UI.Chip key={k} active={filter === k} onClick={() => setFilter(k)}>{l}</UI.Chip>)}
        </div>

        <Card pad={0}>
          {loading ? <div style={{ padding: "26px 20px", font: "13px var(--font-mono)", color: "var(--text-3)" }}>загрузка…</div>
          : list.length === 0 ? <div style={{ padding: "26px 20px", font: "13px var(--font-ui)", color: "var(--text-3)" }}>Операций нет.</div>
          : list.map((r, i) => (
            <div key={i} style={{ display: "flex", gap: 14, padding: "13px 18px", alignItems: "baseline",
              borderTop: i ? "1px solid var(--border-1)" : "none" }}>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", flex: "none", width: 96 }}>{fmtDt(r.created_at)}</span>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ font: "13px var(--font-ui)", color: "var(--text-1)" }}>{r.reason_ru || r.reason}</div>
                {r.ref ? <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 3 }}>{r.ref}</div> : null}
              </div>
              <div style={{ textAlign: "right", flex: "none" }}>
                <div style={{ font: "13px var(--font-mono)", color: r.delta_kopecks < 0 ? "var(--text-1)" : "var(--confirm)" }}>{rub(r.delta_kopecks)}</div>
                <div style={{ font: "11px var(--font-mono)", color: "var(--text-3)", marginTop: 2 }}>ост. {(r.balance_after_kopecks / 100).toLocaleString("ru-RU")} ₽</div>
              </div>
            </div>
          ))}
        </Card>
        <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)", marginTop: 14 }}>
          На каждое пополнение приходит чек НПД («Мой налог»). Списания за сканы и функции — по факту.</div>
      </div>
    </div>
  );
}
