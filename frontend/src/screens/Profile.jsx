// Профиль: аккаунт, способ входа, правовая рамка, удаление данных.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";
const fmtDate = s => { try { return new Date(s).toLocaleDateString("ru-RU", { day: "2-digit", month: "long", year: "numeric" }); } catch { return "—"; } };

export default function Profile({ user, onHome, onLogout, onBilling }) {
  const { TopNav, AccountChip, Card, Button, Caps } = UI;
  const [me, setMe] = React.useState(user);
  React.useEffect(() => { api.me().then(setMe).catch(() => {}); }, []);

  const Row = ({ k, v, accent }) => (
    <div style={{ display: "flex", gap: 12, alignItems: "baseline", padding: "9px 0", borderTop: "1px solid var(--border-1)" }}>
      <span style={{ font: "11.5px var(--font-mono)", textTransform: "uppercase", letterSpacing: "-0.02em",
        color: "var(--text-3)", width: 150, flex: "none" }}>{k}</span>
      <span style={{ font: "13px var(--font-mono)", color: accent ? "var(--text-1)" : "var(--text-body)", flex: 1, wordBreak: "break-all" }}>{v}</span>
    </div>
  );

  const auth = me.github_login ? "GitHub · @" + me.github_login : "Почта (magic-link)";

  return (
    <div>
      <TopNav onHome={onHome} right={<AccountChip user={me} onAccount={onHome} onBilling={onBilling} />} />
      <div style={{ maxWidth: 640, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px var(--font-ui)", margin: "0 0 20px" }}>Профиль</h2>

        <Card pad={22} style={{ marginBottom: 16 }}>
          <Caps style={{ marginBottom: 6 }}>Аккаунт</Caps>
          <Row k="email" v={<>{me.email} {me.email_verified ? <span style={{ color: "var(--confirm)" }}>✓ подтверждён</span> : <span style={{ color: "var(--text-3)" }}>не подтверждён</span>}</>} accent />
          <Row k="способ входа" v={auth} />
          <Row k="телефон" v={me.phone || "—"} />
          <Row k="баланс" v={rub(me.balance_kopecks || 0)} accent />
          <Row k="в системе с" v={fmtDate(me.created_at)} />
        </Card>

        <Card pad={22} style={{ marginBottom: 16 }}>
          <Caps style={{ marginBottom: 6 }}>Правовая рамка</Caps>
          <Row k="оператор" v="Самозанятый Соколенко М.В." />
          <Row k="ИНН" v="772374232935" />
          <Row k="согласие на ПДн" v={me.pdn_consent_at ? "дано " + fmtDate(me.pdn_consent_at) : "—"} />
          <div style={{ display: "flex", gap: 16, marginTop: 14, font: "13px var(--font-ui)" }}>
            <a href="/terms" style={{ color: "var(--accent)" }}>Оферта</a>
            <a href="/privacy" style={{ color: "var(--accent)" }}>Политика ПДн</a>
          </div>
        </Card>

        <Card pad={22} style={{ marginBottom: 20 }}>
          <Caps style={{ marginBottom: 8 }}>Данные</Caps>
          <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-2)" }}>
            По 152-ФЗ можно запросить выгрузку или удаление своих данных. Мы удалим аккаунт, историю сканов
            и остаток баланса вернём тем же способом оплаты.</div>
          <a href="mailto:mkhlsokolenko@gmail.com?subject=Удаление%20данных%20red-team.tech"
            style={{ display: "inline-block", marginTop: 12, font: "13px var(--font-ui)", color: "var(--accent)" }}>
            Запросить удаление данных →</a>
        </Card>

        <Button variant="secondary" onClick={onLogout}>Выйти</Button>
      </div>
    </div>
  );
}
