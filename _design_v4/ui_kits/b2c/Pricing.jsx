// Цены: основной тариф от объёма кода + функции, тарифицируемые отдельно.
const { Card, Button, Caps } = UI;

window.Pricing = function Pricing({ go, authed, balance, addons }) {
  const P = window.PRICING;
  const BASE = [
    { icon: "⚡", name: "Быстрый скан", price: "бесплатно", unit: "без ограничений",
      what: "Первичный проход по всей базе: широкий охват, один судья. Часть находок без цепочки атаки.",
      free: true },
    { icon: "🔬", name: "Тщательный скан", price: "1 ₽", unit: "за 100 строк кода",
      what: "Цепочка атаки на каждую находку, второй независимый судья, готовый фикс и промпт.",
      extra: "минимум " + window.rub(P.min) + " за прогон · не списываем, если нет ни одной подтверждённой находки" },
    { icon: "🌐", name: "Black-box скан", price: "3 ₽", unit: "за эндпоинт",
      what: "Живой сайт снаружи, без доступа к коду. Требует подтверждения владения доменом.",
      extra: "минимум " + window.rub(P.bbMin) + " за прогон" },
    { icon: "👁", name: "Мониторинг", price: "1 ₽", unit: "за 100 изменённых строк",
      what: "Скан на каждый коммит или PR. Считаем только диф — обычно 2–6 ₽ за коммит.",
      extra: "без абонентской платы: нет коммитов — нет списаний" },
  ];
  return (
    <div>
      <Nav go={go} screen="pricing" authed={authed} balance={balance} />
      <div style={{ maxWidth: 940, margin: "0 auto", padding: "56px 24px 72px", animation: "rt-up 0.4s ease-out" }}>
        <h1 style={{ font: "590 34px/1.15 var(--font-ui)", letterSpacing: "-0.02em", margin: 0, color: "var(--text-1)" }}>
          Платишь за объём, а не за доступ</h1>
        <p style={{ font: "15.5px/1.6 var(--font-ui)", color: "var(--text-2)", margin: "16px 0 0", maxWidth: 640, textWrap: "pretty" }}>
          Цена считается от числа строк, которые сканер реально прочитал. Никакой подписки за «место в
          платформе» и никаких лимитов на количество репозиториев.
        </p>

        <div style={{ marginTop: 40 }}>
          <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 16 }}>
            <Caps>Основные цены</Caps>
            <span style={{ font: "12px var(--font-ui)", color: "var(--text-3)" }}>это всё, что нужно для работы</span>
          </div>
          <Card pad={0}>
            {BASE.map((b, i) => (
              <div key={b.name} style={{ display: "flex", gap: 20, padding: "20px 22px", alignItems: "flex-start",
                borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                <span style={{ fontSize: 17, flex: "none", width: 24, textAlign: "center", marginTop: 1 }}>{b.icon}</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ font: "510 16px var(--font-ui)", color: "var(--text-1)" }}>{b.name}</div>
                  <div style={{ font: "13.5px/1.55 var(--font-ui)", color: "var(--text-2)", marginTop: 7, textWrap: "pretty" }}>{b.what}</div>
                  {b.extra ? <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 7 }}>{b.extra}</div> : null}
                </div>
                <div style={{ textAlign: "right", flex: "none", width: 150 }}>
                  <div style={{ font: "400 22px var(--font-mono)", letterSpacing: "-0.02em",
                    color: b.free ? "var(--confirm)" : "var(--text-1)" }}>{b.price}</div>
                  <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 5 }}>{b.unit}</div>
                </div>
              </div>
            ))}
          </Card>
          <div style={{ display: "flex", gap: 16, marginTop: 12, flexWrap: "wrap" }}>
            {[["Репозиторий на 28 400 строк", "тщательный скан — " + window.rub(P.scan(28400))],
              ["Коммит на 412 строк", "мониторинг — " + window.rub(P.diff(412))],
              ["Сайт на 148 эндпоинтов", "black-box — " + window.rub(P.bb(148))]].map(([a, b]) => (
              <div key={a} style={{ flex: 1, minWidth: 210, padding: "12px 16px", background: "var(--bg-2)",
                border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)" }}>
                <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)" }}>{a}</div>
                <div style={{ font: "510 13.5px var(--font-mono)", color: "var(--text-1)", marginTop: 6 }}>{b}</div>
              </div>
            ))}
          </div>
        </div>

        <div style={{ marginTop: 48 }}>
          <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 16 }}>
            <Caps>Дополнительные функции</Caps>
            <span style={{ font: "12px var(--font-ui)", color: "var(--text-3)" }}>
              включаются на конкретный репозиторий — открой его карточку в «Моих репозиториях»</span>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
            {window.ADDONS.map(a => {
              const onCount = Object.keys(addons || {}).filter(r => (addons[r] || {})[a.id]).length;
              return (
                <Card key={a.id} pad={20}>
                  <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                    <span style={{ fontSize: 16, flex: "none", marginTop: 1 }}>{a.icon}</span>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ font: "510 15px var(--font-ui)", color: "var(--text-1)" }}>{a.name}</div>
                      <div style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)", marginTop: 5 }}>
                        {window.rub(a.price)} <span style={{ color: "var(--text-3)" }}>{a.unit}</span></div>
                    </div>
                    {onCount ? (
                      <span style={{ font: "11px var(--font-mono)", color: "var(--confirm)", flex: "none" }}>
                        вкл. на {onCount}</span>
                    ) : null}
                  </div>
                  <div style={{ font: "13px/1.55 var(--font-ui)", color: "var(--text-2)", marginTop: 12, textWrap: "pretty" }}>{a.what}</div>
                  <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 9,
                    paddingTop: 9, borderTop: "1px solid var(--border-1)" }}>{a.note}</div>
                </Card>
              );
            })}
          </div>
        </div>

        <Card pad={22} style={{ marginTop: 32 }}>
          <Caps style={{ marginBottom: 12 }}>Мелкий шрифт, который стоит прочитать</Caps>
          <div style={{ font: "13.5px/1.75 var(--font-ui)", color: "var(--text-2)" }}>
            Строки считаются без бинарников, зависимостей и сгенерированного кода — за node_modules мы не берём.
            Баланс не сгорает; неизрасходованное возвращаем по запросу в течение 14 дней.
            Ежемесячные функции списываются в день подключения и отключаются в один клик — остаток месяца
            не сгорает, а возвращается на баланс пропорционально.
          </div>
        </Card>

        <div style={{ display: "flex", gap: 12, marginTop: 32, alignItems: "center" }}>
          <Button size="lg" onClick={() => go("landing")}>Начать с бесплатного скана</Button>
          <a href="#" onClick={e => { e.preventDefault(); go("rules"); }}
            style={{ font: "13px var(--font-ui)", color: "var(--text-2)" }}>Правила и ответственность →</a>
        </div>
      </div>
    </div>
  );
};
