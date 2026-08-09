// Карточка репозитория: итог сканера + настройка функций именно этого репо.
const { Card, Button, Caps, Chip } = UI;

window.RepoDetail = function RepoDetail({ go, repoName, addons, setAddon, openFinding, balance, setRepo, act, action }) {
  const r = window.MY_REPOS.find(x => x.name === repoName) || window.MY_REPOS[0];
  const on = addons[r.name] || {};
  const [tab, setTab] = React.useState("findings");
  const F = window.FINDINGS.slice(0, r.open || 1);
  const P = window.PRICING;
  const monthly = window.ADDONS.filter(a => a.per === "mo" && on[a.id]).reduce((s, a) => s + a.price, 0);
  const byClass = Object.entries(F.reduce((acc, f) => {
    acc[f.cls] = (acc[f.cls] || 0) + 1; return acc;
  }, {})).sort((a, b) => b[1] - a[1]);

  return (
    <div>
      <Nav go={go} screen="repo" authed balance={balance} />
      <PageHead title={r.name} sub={r.stack + " · " + r.lines.toLocaleString("ru-RU") + " строк в " + r.files + " файлах · скан " + r.last}
        live={r.monitor ? "монитор вкл" : null}
        right={<React.Fragment>
          <Button variant="ghost" size="sm" onClick={() => go("cabinet")}>← Все репозитории</Button>
          <Button variant="secondary" size="sm" onClick={() => { setRepo("github.com/" + r.name); go("tier"); }}>
            Пересканировать</Button>
        </React.Fragment>} />

      <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: 20, alignItems: "start",
        maxWidth: 1240, margin: "0 auto", padding: "22px 32px 56px" }}>

        <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
          <Card pad={0}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)" }}>
              {[["Оценка", r.grade, "grade"], ["Открыто", r.open, r.open ? "var(--sev-critical)" : "var(--confirm)"],
                ["Новых с прошлого", r.neu, r.neu ? "var(--sev-high)" : "var(--text-2)"],
                ["Строк под наблюдением", r.lines.toLocaleString("ru-RU"), "var(--text-1)"]].map(([l, v, c], i) => (
                <div key={l} style={{ padding: "18px 20px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                  <Caps>{l}</Caps>
                  {c === "grade" ? (
                    <div style={{ marginTop: 10 }}><UI.Grade grade={v} size={34} /></div>
                  ) : (
                    <div style={{ font: "400 26px var(--font-mono)", letterSpacing: "-0.03em", color: c, marginTop: 10 }}>{v}</div>
                  )}
                </div>
              ))}
            </div>
          </Card>

          <div style={{ display: "flex", gap: 8 }}>
            {[["findings", "Находки"], ["classes", "По классам"], ["spend", "Расходы по репо"]].map(([k, l]) =>
              <Chip key={k} active={tab === k} onClick={() => setTab(k)}>{l}</Chip>)}
          </div>

          {tab === "findings" ? (
            <Card pad={0}>
              {F.map(f => <FindingRow key={f.id} f={f} onOpen={openFinding} locked={false} />)}
              {!F.length ? <div style={{ padding: "26px 20px", font: "13px var(--font-ui)", color: "var(--confirm)" }}>
                Открытых находок нет — последний скан чист</div> : null}
            </Card>
          ) : null}

          {tab === "classes" ? (
            <Card pad={20}>
              <Caps style={{ marginBottom: 14 }}>Из чего складывается долг</Caps>
              <div style={{ display: "flex", flexDirection: "column", gap: 11 }}>
                {byClass.map(([cls, n]) => (
                  <div key={cls} style={{ display: "flex", alignItems: "center", gap: 12 }}>
                    <span style={{ flex: "none", width: 190 }}><ClassTag cls={cls} /></span>
                    <span style={{ flex: 1, height: 6, background: "var(--bg-2)", borderRadius: 99, overflow: "hidden" }}>
                      <span style={{ display: "block", height: "100%", width: (n / F.length * 100) + "%",
                        background: window.CLASSES[cls].kind === "ai" ? "var(--tag-violet)" : "var(--text-3)" }} /></span>
                    <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-1)", width: 20, textAlign: "right" }}>{n}</span>
                  </div>
                ))}
              </div>
              <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 16,
                paddingTop: 14, borderTop: "1px solid var(--border-1)" }}>
                Фиолетовым — AI-native классы. Обычные сканеры их не проверяют.</div>
            </Card>
          ) : null}

          {tab === "spend" ? (
            <Card pad={0}>
              {window.LEDGER.filter(l => l.target === r.name).map((l, i) => (
                <div key={i} style={{ display: "flex", gap: 14, padding: "13px 20px", alignItems: "baseline",
                  borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                  <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", flex: "none", width: 84 }}>{l.d}</span>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ font: "13px var(--font-ui)", color: "var(--text-1)" }}>{l.what}</div>
                    <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 3 }}>{l.detail}</div>
                  </div>
                  <span style={{ font: "13px var(--font-mono)", flex: "none",
                    color: l.sum < 0 ? "var(--text-1)" : "var(--confirm)" }}>
                    {l.sum ? window.rub(l.sum) : "0 ₽"}</span>
                </div>
              ))}
              <div style={{ display: "flex", justifyContent: "space-between", padding: "14px 20px",
                borderTop: "1px solid var(--border-2)", background: "var(--bg-2)" }}>
                <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>
                  функции этого репо, в месяц</span>
                <span style={{ font: "510 13px var(--font-mono)", color: "var(--text-1)" }}>{window.rub(monthly)}</span>
              </div>
            </Card>
          ) : null}
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 14, position: "sticky", top: 76 }}>
          <Card pad={18}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
              <Caps style={{ flex: 1 }}>Функции этого репозитория</Caps>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-2)" }}>{window.rub(monthly)} / мес</span>
            </div>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginBottom: 14 }}>
              Включаются и отключаются отдельно для {r.name}. Остаток месяца при отключении возвращается на баланс.</div>
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              {window.ADDONS.map(a => {
                const active = !!on[a.id];
                return (
                  <div key={a.id} style={{ display: "flex", gap: 11, alignItems: "flex-start" }}>
                    <Toggle on={active} onClick={() => {
                      setAddon(r.name, a.id, !active);
                      act((active ? "Отключено: " : "Подключено: ") + a.name);
                    }} />
                    <div style={{ minWidth: 0 }}>
                      <div style={{ display: "flex", alignItems: "baseline", gap: 7, flexWrap: "wrap" }}>
                        <span style={{ fontSize: 12 }}>{a.icon}</span>
                        <span style={{ font: "510 13px var(--font-ui)",
                          color: active ? "var(--text-1)" : "var(--text-2)" }}>{a.name}</span>
                      </div>
                      <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>
                        {window.rub(a.price)} {a.unit}</div>
                      {active ? (
                        <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 6 }}>{a.note}</div>
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>
            {action ? (
              <div style={{ marginTop: 14, padding: "9px 12px", borderRadius: "var(--radius-s)",
                background: "var(--confirm-bg)", color: "var(--confirm)", font: "11.5px var(--font-mono)" }}>✓ {action}</div>
            ) : null}
            <a href="#" onClick={e => { e.preventDefault(); go("pricing"); }}
              style={{ display: "block", font: "12px var(--font-ui)", color: "var(--text-2)", marginTop: 14 }}>
              Что делает каждая функция →</a>
          </Card>

          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Следующий скан</Caps>
            <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-body)" }}>
              {r.monitor
                ? "На каждый PR, только по изменённым строкам. Обычный коммит — " + window.rub(P.diff(400)) + "."
                : "Мониторинг выключен — сканы только вручную."}</div>
            <Button block variant="secondary" size="sm" style={{ marginTop: 12 }} onClick={() => go("monitor")}>
              {r.monitor ? "Настроить мониторинг" : "Включить мониторинг"}</Button>
          </Card>

          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Полный пересчёт</Caps>
            <LocMeter lines={r.lines} files={r.files} label="строк в репозитории"
              price={P.scan(r.lines)} priceNote="1 ₽ за 100 строк" />
            <Button block style={{ marginTop: 12 }} onClick={() => { setRepo("github.com/" + r.name); go("tier"); }}>
              Тщательный скан · {window.rub(P.scan(r.lines))}</Button>
          </Card>
        </div>
      </div>
    </div>
  );
};
