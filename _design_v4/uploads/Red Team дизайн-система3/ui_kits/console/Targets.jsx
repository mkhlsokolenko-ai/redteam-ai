// Активы и согласия (RoE): статический анализ vs живая эксплуатация — визуально резкая разница.
window.Targets = function Targets({ go }) {
  const { Card, Button, Caps } = UI;
  const [sel, setSel] = React.useState(window.TARGETS[3].name);
  const t = window.TARGETS.find(x => x.name === sel) || window.TARGETS[0];
  const ST = {
    authorized: { label: "Авторизовано (владелец)", color: "var(--confirm)", dot: "var(--confirm)" },
    consented: { label: "Согласие получено", color: "var(--uncertain)", dot: "var(--uncertain)" },
    blocked: { label: "Нет согласия — скан заблокирован", color: "var(--sev-critical)", dot: "var(--sev-critical)" },
  };
  const Perm = ({ on, title, desc, hard }) => (
    <div style={{ display: "flex", gap: 12, padding: "14px 16px", borderRadius: "var(--radius-m)",
      background: on ? (hard ? "rgba(235, 87, 87, 0.10)" : "var(--bg-2)") : "var(--bg-2)",
      border: "1px solid " + (on ? (hard ? "var(--sev-critical)" : "var(--border-2)") : "var(--border-1)") }}>
      <span style={{ width: 18, height: 18, flex: "none", marginTop: 1, borderRadius: 4,
        display: "flex", alignItems: "center", justifyContent: "center",
        border: "1px solid " + (on ? (hard ? "var(--sev-critical)" : "var(--border-2)") : "var(--border-1)"),
        background: on ? (hard ? "var(--sev-critical)" : "rgba(255,255,255,0.16)") : "transparent",
        color: on ? "#fff" : "transparent", font: "11px var(--font-mono)" }}>✓</span>
      <div style={{ minWidth: 0 }}>
        <div style={{ font: "510 13px var(--font-ui)", color: on ? "var(--text-1)" : "var(--text-3)" }}>{title}</div>
        <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 4 }}>{desc}</div>
      </div>
    </div>
  );
  return (
    <div>
      <PageHead title="Активы и согласия" sub="RoE · без согласия скан не запускается, живая эксплуатация — отдельное разрешение"
        right={<React.Fragment>
          <Button variant="secondary" size="sm">Аудит-лог согласий</Button>
          <Button size="sm">Добавить цель</Button>
        </React.Fragment>} />
      <div style={{ display: "grid", gridTemplateColumns: "1.15fr 1fr", gap: 20, padding: "20px 32px 48px", alignItems: "start" }}>
        <Card pad={0} style={{ overflowX: "auto" }}>
          <div style={{ display: "grid", gridTemplateColumns: "12px minmax(150px,1fr) 130px 1fr",
            gap: 12, padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 520 }}>
            {["", "Цель", "Тип", "Статус согласия"].map((c, i) => <Caps key={i}>{c}</Caps>)}
          </div>
          {window.TARGETS.map(x => (
            <button key={x.name} onClick={() => setSel(x.name)}
              onMouseEnter={e => { if (sel !== x.name) e.currentTarget.style.background = "var(--bg-2)"; }}
              onMouseLeave={e => { if (sel !== x.name) e.currentTarget.style.background = "transparent"; }}
              style={{ display: "grid", gridTemplateColumns: "12px minmax(150px,1fr) 130px 1fr", gap: 12,
                alignItems: "center", width: "100%", textAlign: "left", padding: "13px 20px", cursor: "pointer",
                border: "none", borderTop: "1px solid var(--border-1)", minWidth: 520,
                background: sel === x.name ? "var(--bg-2)" : "transparent",
                transition: "background var(--transition-fast)" }}>
              <span style={{ width: 8, height: 8, borderRadius: 99, background: ST[x.status].dot, flex: "none" }} />
              <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)" }}>{x.name}</span>
              <span style={{ font: "12px var(--font-ui)", color: "var(--text-2)" }}>{x.kind}</span>
              <span style={{ display: "flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                <span style={{ font: "11.5px var(--font-mono)", color: ST[x.status].color,
                  overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{x.consent}</span>
                {x.live ? <span style={{ flex: "none", padding: "1px 6px", borderRadius: 99,
                  border: "1px solid var(--sev-critical)", color: "var(--sev-critical)",
                  font: "510 9.5px var(--font-mono)", letterSpacing: "0.04em" }}>LIVE</span> : null}
              </span>
            </button>
          ))}
        </Card>

        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <Card pad={20}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
              <span style={{ width: 8, height: 8, borderRadius: 99, background: ST[t.status].dot, flex: "none" }} />
              <span style={{ font: "510 16px var(--font-mono)", color: "var(--text-1)", flex: 1 }}>{t.name}</span>
            </div>
            <div style={{ font: "12.5px var(--font-mono)", color: ST[t.status].color, marginBottom: 18 }}>{ST[t.status].label}</div>
            <div style={{ display: "flex", flexDirection: "column", gap: 9, font: "12px var(--font-mono)", marginBottom: 18 }}>
              {[["владелец", t.owner], ["основание", t.consent], ["скоуп", t.scope], ["срок", t.until]].map(([k, v]) => (
                <div key={k} style={{ display: "flex", gap: 10 }}>
                  <span style={{ color: "var(--text-3)", width: 84, flex: "none" }}>{k}</span>
                  <span style={{ color: "var(--text-1)" }}>{v}</span>
                </div>
              ))}
            </div>
            <Caps style={{ marginBottom: 10 }}>Что разрешено</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <Perm on={t.status !== "blocked"} title="Статический анализ исходников"
                desc="Чтение кода локально, построение attack-chain. Разрешено по умолчанию при наличии согласия." />
              <Perm on={t.live} hard title="Живая эксплуатация · генерация и запуск PoC"
                desc={t.live
                  ? "Требует подписи ответственного. Все атакующие действия по цели разблокированы."
                  : "Запрещено. Кнопки генерации PoC по этой цели задизейблены во всём продукте."} />
            </div>
            {t.status === "blocked" ? (
              <div style={{ marginTop: 16, padding: "12px 14px", borderRadius: "var(--radius-m)",
                background: "rgba(235, 87, 87, 0.10)", border: "1px solid var(--sev-critical)" }}>
                <span style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--sev-critical)" }}>
                  Скан по цели не запустится: запуск заблокирован до получения письменного согласия владельца.</span>
              </div>
            ) : null}
          </Card>
          <Card pad={18}>
            <Caps style={{ marginBottom: 10 }}>Аудит-лог согласий · неизменяемый</Caps>
            <div style={{ font: "11.5px/1.9 var(--font-mono)", color: "var(--text-2)" }}>
              <div><span style={{ color: "var(--text-3)" }}>28.07</span> scid/app · RoE подписан, статик до 30.09</div>
              <div><span style={{ color: "var(--text-3)" }}>21.07</span> mira/agent · включена живая эксплуатация (@ml)</div>
              <div><span style={{ color: "var(--text-3)" }}>02.07</span> acme/checkout · запрос отправлен, ответа нет</div>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
};
