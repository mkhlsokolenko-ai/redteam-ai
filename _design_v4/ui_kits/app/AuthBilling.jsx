window.Auth = function Auth({ go, next }) {
  const { Button, Card, Wordmark } = UI;
  const [email, setEmail] = React.useState("");
  const [sent, setSent] = React.useState(false);
  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: 24 }}>
      <Card raised pad={32} style={{ width: 380, animation: "rt-up 0.4s ease-out" }}>
        <div style={{ textAlign: "center", marginBottom: 24 }}><Wordmark size={17} /></div>
        <h2 style={{ font: "510 18px var(--font-ui)", margin: "0 0 20px", textAlign: "center" }}>Войти в red-team.tech</h2>
        <Button block variant="secondary" style={{ height: 44 }} onClick={() => go(next || "billing")}>
          <svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>
          Продолжить с GitHub</Button>
        <div style={{ display: "flex", alignItems: "center", gap: 12, margin: "18px 0", color: "var(--text-3)", fontSize: 12 }}>
          <span style={{ flex: 1, height: 1, background: "var(--border-1)" }} />или<span style={{ flex: 1, height: 1, background: "var(--border-1)" }} />
        </div>
        {sent ? (
          <div style={{ textAlign: "center", font: "13.5px/1.5 var(--font-ui)", color: "var(--confirm)", padding: "10px 0" }}>
            ✓ Ссылка для входа отправлена на {email}<br/>
            <a href="#" onClick={e => { e.preventDefault(); go(next || "billing"); }} style={{ fontSize: 12.5 }}>(демо: перейти по ссылке)</a>
          </div>
        ) : (
          <React.Fragment>
            <input value={email} onChange={e => setEmail(e.target.value)} placeholder="email"
              style={{ width: "100%", background: "var(--bg-inset)", border: "1px solid var(--border-2)",
              borderRadius: "var(--radius-m)", padding: "0 14px", height: 42, color: "var(--text-1)",
              font: "13.5px var(--font-mono)", outline: "none", marginBottom: 10 }} />
            <Button block variant="secondary" disabled={!email.includes("@")} onClick={() => setSent(true)}>Отправить magic-link</Button>
          </React.Fragment>
        )}
        <p style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", textAlign: "center", margin: "20px 0 0" }}>
          Регистрируясь, ты соглашаешься с офертой и политикой данных.</p>
      </Card>
    </div>
  );
};

window.Billing = function Billing({ go, onPaid, balance }) {
  const { TopNav, Button, Card, Caps } = UI;
  const [amount, setAmount] = React.useState(500);
  const paid = balance > 0;
  return (
    <div>
      <TopNav go={go} right={<span style={{ font: "510 13px var(--font-mono)", color: "var(--text-2)" }}>
        Баланс: <span style={{ color: "var(--text-1)" }}>{balance.toLocaleString("ru-RU")} ₽</span></span>} />
      <div style={{ maxWidth: 640, margin: "0 auto", padding: "48px 24px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px var(--font-ui)", margin: "0 0 24px" }}>Баланс и оплата</h2>
        <Card pad={24} style={{ marginBottom: 20 }}>
          <Caps style={{ marginBottom: 12 }}>Пополнить</Caps>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            {[500, 1000, 5000].map(a => (
              <button key={a} onClick={() => setAmount(a)}
                style={{ padding: "10px 20px", borderRadius: "var(--radius-m)", cursor: "pointer",
                font: "510 15px var(--font-mono)", transition: "all var(--transition-fast)",
                border: "1px solid " + (amount === a ? "var(--accent-border)" : "var(--border-2)"),
                background: amount === a ? "var(--accent-bg)" : "var(--bg-2)",
                color: amount === a ? "var(--accent)" : "var(--text-1)" }}>{a.toLocaleString("ru-RU")} ₽</button>
            ))}
            <Button style={{ marginLeft: "auto", height: 42 }} onClick={() => onPaid(amount)}>Оплатить</Button>
          </div>
        </Card>
        <Card pad={24} style={{ marginBottom: 20 }}>
          <Caps style={{ marginBottom: 12 }}>Как считается цена</Caps>
          <ul style={{ margin: 0, padding: "0 0 0 18px", font: "13.5px/1.8 var(--font-ui)", color: "var(--text-2)" }}>
            <li>Стартовый скан — <b style={{ color: "var(--text-1)", fontFamily: "var(--font-mono)" }}>250 ₽</b></li>
            <li>Крупный репо — по объёму (единицы анализа), цену показываем <b style={{ color: "var(--text-1)" }}>до</b> запуска</li>
          </ul>
        </Card>
        <Card pad={24}>
          <Caps style={{ marginBottom: 12 }}>История списаний</Caps>
          <div style={{ font: "12.5px/2.1 var(--font-mono)", color: "var(--text-2)" }}>
            {paid ? <div><span style={{ color: "var(--text-3)" }}>14:05</span>  Пополнение <span style={{ color: "var(--confirm)", float: "right" }}>+{balance.toLocaleString("ru-RU")} ₽</span></div> : null}
            <div><span style={{ color: "var(--text-3)" }}>14:02</span>  user/repo скан #a1b2c3 <span style={{ float: "right" }}>0 ₽ · первый бесплатный</span></div>
          </div>
        </Card>
        {paid ? (
          <div style={{ display: "flex", alignItems: "center", gap: 14, marginTop: 20, padding: "16px 20px",
            background: "var(--confirm-bg)", border: "1px solid var(--confirm)", borderRadius: "var(--radius-l)" }}>
            <span style={{ font: "14px var(--font-ui)", flex: 1, color: "var(--confirm)" }}>✓ Фиксы разблокированы</span>
            <Button onClick={() => go("results")}>К находкам</Button>
          </div>
        ) : null}
      </div>
    </div>
  );
};
