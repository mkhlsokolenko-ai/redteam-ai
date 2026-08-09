// Black-box: скан живого домена. Без подтверждённого владения не запускается —
// в RU-зонах сверяемся с регистратором и шлём 5-символьный код на телефон владельца.
const { Card, Button, Caps } = UI;

window.BlackBox = function BlackBox({ go, domain, setDomain, verified, setVerified, authed, balance, setTier }) {
  const [step, setStep] = React.useState(verified ? "done" : "domain");
  const [val, setVal] = React.useState(domain || "");
  const [err, setErr] = React.useState("");
  const [code, setCode] = React.useState(["", "", "", "", ""]);
  const [codeErr, setCodeErr] = React.useState("");
  const [sec, setSec] = React.useState(0);
  const refs = React.useRef([]);
  const R = window.REGISTRAR;
  const zone = window.RU_ZONES.find(z => val.trim().toLowerCase().endsWith(z));

  React.useEffect(() => {
    if (step !== "code" || sec <= 0) return;
    const iv = setInterval(() => setSec(s => Math.max(0, s - 1)), 1000);
    return () => clearInterval(iv);
  }, [step, sec]);

  const lookup = () => {
    const d = val.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (!/^[a-z0-9а-я-]+\.[a-zа-я]{2,}$/i.test(d)) return setErr("Похоже на неполный домен — например shop.ru");
    setVal(d); setDomain(d); setErr(""); setStep("registrar");
  };
  const send = () => { setStep("code"); setSec(60); setTimeout(() => refs.current[0] && refs.current[0].focus(), 80); };
  const onCode = (i, v) => {
    const ch = v.replace(/[^0-9a-zA-Zа-яА-Я]/g, "").slice(-1).toUpperCase();
    const next = code.slice(); next[i] = ch; setCode(next); setCodeErr("");
    if (ch && i < 4) refs.current[i + 1] && refs.current[i + 1].focus();
  };
  const check = () => {
    if (code.some(c => !c)) return setCodeErr("Введите все " + window.CODE_LEN + " символов из СМС");
    setVerified(true); setStep("done");
  };

  const Row = ({ k, v, accent }) => (
    <div style={{ display: "flex", gap: 12, alignItems: "baseline" }}>
      <span style={{ font: "11.5px var(--font-mono)", letterSpacing: "-0.02em", textTransform: "uppercase",
        color: "var(--text-3)", width: 120, flex: "none" }}>{k}</span>
      <span style={{ font: "13px var(--font-mono)", color: accent ? "var(--text-1)" : "var(--text-body)" }}>{v}</span>
    </div>
  );

  return (
    <div>
      <Nav go={go} screen="blackbox" authed={authed} balance={balance} />
      <div style={{ maxWidth: 720, margin: "0 auto", padding: "48px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 6 }}>
          <span style={{ fontSize: 17 }}>🌐</span>
          <h2 style={{ font: "510 24px var(--font-ui)", letterSpacing: "-0.014em", margin: 0, color: "var(--text-1)" }}>
            Black-box — скан живого сайта</h2>
        </div>
        <p style={{ font: "14px/1.6 var(--font-ui)", color: "var(--text-2)", margin: "0 0 26px", textWrap: "pretty" }}>
          Смотрим снаружи, как атакующий: открытые эндпоинты, забытые админки, утечки в ответах, обход
          авторизации. Кода не видим — поэтому сначала подтверждаем, что домен твой.
        </p>

        <Stepper step={step} />

        {step === "domain" ? (
          <Card pad={24} style={{ marginTop: 18 }}>
            <Caps style={{ marginBottom: 12 }}>Домен цели</Caps>
            <div style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <span style={{ flex: 1 }}>
                <Field value={val} onChange={v => { setVal(v); setErr(""); }} placeholder="shop.ru" err={err}
                  hint={!err && zone ? "RU-зона (" + zone + ") — проверим владельца через регистратора"
                    : !err ? "для зон вне RU подтверждение через DNS-запись TXT" : ""} autoFocus />
              </span>
              <Button style={{ height: 38 }} onClick={lookup}>Проверить владельца</Button>
            </div>
          </Card>
        ) : null}

        {step === "registrar" ? (
          <Card pad={24} style={{ marginTop: 18 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 16 }}>
              <Caps style={{ flex: 1 }}>Данные регистратора · {val}</Caps>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>запись найдена</span>
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <Row k="регистратор" v={R.registrar} />
              <Row k="владелец" v={R.org} />
              <Row k="телефон" v={R.phone} accent />
              <Row k="создан" v={R.created} />
              <Row k="оплачен до" v={R.paidTill} />
              <Row k="ns" v={R.nserver} />
            </div>
            <div style={{ marginTop: 18, padding: "14px 16px", background: "var(--bg-2)",
              border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)" }}>
              <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-body)" }}>
                Отправим {window.CODE_LEN}-символьный код на телефон владельца из реестра. Номер мы не
                показываем полностью и не сохраняем — только факт совпадения кода.</div>
            </div>
            <div style={{ display: "flex", gap: 10, marginTop: 16, alignItems: "center" }}>
              <Button onClick={send}>Отправить код на {R.phone}</Button>
              <button onClick={() => setStep("domain")}
                style={{ background: "transparent", border: "none", cursor: "pointer", padding: 0,
                  font: "13px var(--font-ui)", color: "var(--text-2)" }}>Другой домен</button>
            </div>
          </Card>
        ) : null}

        {step === "code" ? (
          <Card pad={24} style={{ marginTop: 18 }}>
            <Caps style={{ marginBottom: 6 }}>Код из СМС</Caps>
            <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)", marginBottom: 16 }}>
              Отправлен на {R.phone} — телефон владельца {val} по данным регистратора</div>
            <div style={{ display: "flex", gap: 8 }}>
              {code.map((c, i) => (
                <input key={i} ref={el => refs.current[i] = el} value={c} maxLength={1}
                  onChange={e => onCode(i, e.target.value)}
                  onKeyDown={e => { if (e.key === "Backspace" && !c && i > 0) refs.current[i - 1].focus(); }}
                  style={{ width: 46, height: 54, textAlign: "center", background: "var(--bg-inset)",
                    border: "1px solid " + (codeErr ? "var(--sev-critical)" : c ? "var(--border-2)" : "var(--border-1)"),
                    borderRadius: "var(--radius-m)", color: "var(--text-1)", outline: "none",
                    font: "510 22px var(--font-mono)", transition: "all var(--transition-fast)" }} />
              ))}
            </div>
            {codeErr ? <div style={{ font: "12px var(--font-ui)", color: "var(--sev-critical)", marginTop: 10 }}>{codeErr}</div> : null}
            <div style={{ display: "flex", gap: 12, alignItems: "center", marginTop: 18 }}>
              <Button onClick={check}>Подтвердить владение</Button>
              <button onClick={() => sec === 0 && setSec(60)} disabled={sec > 0}
                style={{ background: "transparent", border: "none", padding: 0,
                  cursor: sec > 0 ? "default" : "pointer", font: "12.5px var(--font-mono)",
                  color: sec > 0 ? "var(--text-3)" : "var(--text-2)" }}>
                {sec > 0 ? "выслать снова через " + sec + " с" : "выслать снова"}</button>
            </div>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 16 }}>
              Демо: подойдёт любой набор из {window.CODE_LEN} символов. Если телефон в реестре устарел —
              подтверждение доступно через TXT-запись в DNS.</div>
          </Card>
        ) : null}

        {step === "done" ? (
          <React.Fragment>
            <Card pad={24} style={{ marginTop: 18 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                <span style={{ width: 26, height: 26, borderRadius: 99, background: "var(--confirm-bg)",
                  color: "var(--confirm)", display: "grid", placeItems: "center",
                  font: "13px var(--font-mono)", flex: "none" }}>✓</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ font: "510 15px var(--font-mono)", color: "var(--text-1)" }}>{val}</div>
                  <div style={{ font: "12.5px var(--font-ui)", color: "var(--confirm)", marginTop: 4 }}>
                    владение подтверждено кодом с телефона регистратора</div>
                </div>
                <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)" }}>действует 90 дней</span>
              </div>
            </Card>
            <div style={{ marginTop: 14 }}>
              <LocMeter lines={window.BB_ENDPOINTS} label="эндпоинтов обнаружено картой сайта"
                price={window.PRICING.bb(window.BB_ENDPOINTS)}
                priceNote={window.PRICING.bbPerEndpoint + " ₽ за эндпоинт"} run />
            </div>
            <Card pad={20} style={{ marginTop: 14 }}>
              <Caps style={{ marginBottom: 12 }}>Что проверим снаружи</Caps>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px 20px",
                font: "13px/1.5 var(--font-ui)", color: "var(--text-2)" }}>
                {["Эндпоинты без авторизации", "Забытые админки и dev-роуты", "IDOR перебором id",
                  "Утечки в ответах и заголовках", "Открытые бакеты и файлы", "Prompt injection в публичном чате",
                  "Публичные ссылки на отчёты", "Ошибки с трассировкой стека"].map(t => (
                  <div key={t} style={{ display: "flex", gap: 8 }}>
                    <span style={{ color: "var(--text-3)" }}>·</span>{t}</div>
                ))}
              </div>
            </Card>
            <div style={{ display: "flex", gap: 12, marginTop: 20, alignItems: "center" }}>
              <Button size="lg" onClick={() => { setTier("blackbox"); go("scan"); }}>
                {window.TIERS.blackbox.cta} · {window.rub(window.PRICING.bb(window.BB_ENDPOINTS))}</Button>
              <span style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-3)" }}>
                Запуск попадёт в журнал: аккаунт, IP, время, домен.</span>
            </div>
          </React.Fragment>
        ) : null}
      </div>
    </div>
  );
};

function Stepper({ step }) {
  const order = ["domain", "registrar", "code", "done"];
  const at = order.indexOf(step);
  const L = [["Домен", "какую цель смотрим"], ["Регистратор", "кто владелец по реестру"],
    ["Код владельцу", "подтверждение по телефону"], ["Готово", "можно запускать"]];
  return (
    <div style={{ display: "flex", gap: 0, border: "1px solid var(--border-1)",
      borderRadius: "var(--radius-m)", overflow: "hidden" }}>
      {L.map(([t, d], i) => {
        const done = i < at, now = i === at;
        return (
          <div key={t} style={{ flex: 1, padding: "12px 14px", background: now ? "var(--bg-2)" : "transparent",
            borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
              <span style={{ font: "11px var(--font-mono)", width: 12, flex: "none",
                color: done ? "var(--confirm)" : now ? "var(--signal)" : "var(--text-3)" }}>
                {done ? "✓" : now ? "●" : "○"}</span>
              <span style={{ font: "510 12.5px var(--font-ui)",
                color: done || now ? "var(--text-1)" : "var(--text-3)" }}>{t}</span>
            </div>
            <div style={{ font: "11px var(--font-ui)", color: "var(--text-3)", marginTop: 5 }}>{d}</div>
          </div>
        );
      })}
    </div>
  );
}
