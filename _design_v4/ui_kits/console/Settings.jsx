// Настройки: алертинг, каналы доставки, правила маршрутизации, SLA, доступ, аудит.
const CHANNELS = [
  { id: "slack", kind: "Slack", target: "#appsec", owner: "@platform", on: true, note: "инцидент-канал команды" },
  { id: "slack2", kind: "Slack", target: "#ml-security", owner: "@ml", on: true, note: "только AI-native классы" },
  { id: "mail", kind: "Email", target: "appsec@company.ru", owner: "AppSec", on: true, note: "дайджест и отчёты" },
  { id: "mail2", kind: "Email", target: "ciso@company.ru", owner: "CISO", on: true, note: "только critical и SLA-нарушения" },
  { id: "tg", kind: "Telegram", target: "@redteam_alerts", owner: "дежурный", on: false, note: "резервный канал" },
  { id: "jira", kind: "Jira", target: "SEC / проект AppSec", owner: "—", on: true, note: "тикет на critical" },
  { id: "hook", kind: "Webhook", target: "https://soc.internal/hooks/redteam", owner: "SOC", on: true, note: "SIEM-интеграция" },
  { id: "pd", kind: "PagerDuty", target: "escalation-appsec", owner: "дежурный", on: false, note: "эскалация ночью" },
];

const RULES = [
  { id: 1, when: ["severity ≥ critical", "любой класс", "business-critical"], how: "мгновенно", to: ["Slack #appsec", "PagerDuty", "Jira"], on: true },
  { id: 2, when: ["severity ≥ high", "AI-native классы", "любая система"], how: "мгновенно", to: ["Slack #ml-security"], on: true },
  { id: 3, when: ["любая severity", "любой класс", "business-critical"], how: "дайджест 09:00", to: ["Email appsec@"], on: true },
  { id: 4, when: ["SLA-нарушение", "любой класс", "любая система"], how: "мгновенно", to: ["Email ciso@", "Slack #appsec"], on: true },
  { id: 5, when: ["severity ≤ medium", "любой класс", "business-operations"], how: "дайджест понедельник", to: ["Email appsec@"], on: true },
  { id: 6, when: ["новая регрессия", "любой класс", "любая система"], how: "мгновенно", to: ["Slack #appsec", "Webhook SOC"], on: true },
];

window.Settings = function Settings({ go }) {
  const { Card, Button, Caps, Chip } = UI;
  const [tab, setTab] = React.useState("alerts");
  const [freq, setFreq] = React.useState("Мгновенно");
  const [quiet, setQuiet] = React.useState(true);
  const [chans, setChans] = React.useState(() => CHANNELS.reduce((a, c) => ((a[c.id] = c.on), a), {}));
  const [rules, setRules] = React.useState(() => RULES.reduce((a, r) => ((a[r.id] = r.on), a), {}));
  const tabs = [["alerts", "Алертинг"], ["channels", "Каналы"], ["rules", "Правила"],
    ["sla", "SLA и эскалация"], ["access", "Доступ"], ["audit", "Аудит и хранение"]];

  const Toggle = ({ on, onClick }) => (
    <span onClick={onClick} style={{ width: 30, height: 18, borderRadius: 99, flex: "none", padding: 2, cursor: "pointer",
      background: on ? "rgba(255,255,255,0.16)" : "var(--bg-2)", border: "1px solid var(--border-2)",
      display: "flex", justifyContent: on ? "flex-end" : "flex-start", transition: "all var(--transition-fast)" }}>
      <span style={{ width: 12, height: 12, borderRadius: 99, background: on ? "var(--text-1)" : "var(--text-3)" }} /></span>
  );
  const Row = ({ children, cols, minWidth = 820 }) => (
    <div style={{ display: "grid", gridTemplateColumns: cols, gap: 12, alignItems: "center",
      padding: "12px 20px", borderTop: "1px solid var(--border-1)", minWidth }}>{children}</div>
  );

  return (
    <div>
      <PageHead title="Настройки" sub="алертинг, каналы доставки, правила маршрутизации, SLA и доступ"
        right={<React.Fragment>
          <Button variant="ghost" size="sm">Сбросить</Button>
          <Button size="sm">Сохранить</Button>
        </React.Fragment>} />
      <div style={{ padding: "20px 32px 48px", display: "flex", flexDirection: "column", gap: 20 }}>
        <div style={{ display: "flex", gap: 2, padding: 2, borderRadius: "var(--radius-m)",
          border: "1px solid var(--border-1)", alignSelf: "flex-start", flexWrap: "wrap" }}>
          {tabs.map(([k, l]) => (
            <button key={k} onClick={() => setTab(k)}
              style={{ padding: "6px 14px", border: "none", cursor: "pointer", borderRadius: 4,
                font: "400 12.5px var(--font-mono)", letterSpacing: "-0.02em",
                background: tab === k ? "rgba(255,255,255,0.08)" : "transparent",
                color: tab === k ? "var(--text-1)" : "var(--text-3)",
                transition: "all var(--transition-fast)" }}>{l}</button>
          ))}
        </div>

        {tab === "alerts" ? (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, alignItems: "start" }}>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 18 }}>
              <div>
                <Caps style={{ marginBottom: 10 }}>Периодичность уведомлений</Caps>
                <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                  {["Мгновенно", "Каждый час", "Дайджест 09:00", "Раз в неделю"].map(f =>
                    <Chip key={f} active={freq === f} onClick={() => setFreq(f)}>{f}</Chip>)}
                </div>
                <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
                  Правила ниже могут переопределять это значение для отдельных severity и классов систем.</div>
              </div>
              <div style={{ borderTop: "1px solid var(--border-1)", paddingTop: 16 }}>
                <Caps style={{ marginBottom: 12 }}>Порог и шум</Caps>
                {[["Только новые находки (NEW)", true], ["Схлопывать повторы по fingerprint", true],
                  ["Уведомлять о регрессиях отдельно", true], ["Присылать FP-статистику", false]].map(([l, on]) => (
                  <div key={l} style={{ display: "flex", alignItems: "center", gap: 10, padding: "7px 0" }}>
                    <Toggle on={on} onClick={() => {}} />
                    <span style={{ font: "13px var(--font-ui)", color: on ? "var(--text-1)" : "var(--text-3)" }}>{l}</span>
                  </div>
                ))}
              </div>
            </Card>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 18 }}>
              <div>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <Caps style={{ flex: 1 }}>Тихие часы</Caps>
                  <Toggle on={quiet} onClick={() => setQuiet(v => !v)} />
                </div>
                <div style={{ font: "13px var(--font-ui)", color: "var(--text-body)", marginTop: 10 }}>
                  22:00 — 08:00, кроме severity critical на business-critical системах</div>
              </div>
              <div style={{ borderTop: "1px solid var(--border-1)", paddingTop: 16 }}>
                <Caps style={{ marginBottom: 12 }}>Расписание сканов</Caps>
                <div style={{ font: "12.5px/2 var(--font-mono)", color: "var(--text-2)" }}>
                  <div>На каждый PR <span style={{ color: "var(--text-1)", float: "right" }}>strict</span></div>
                  <div>Ночной полный <span style={{ color: "var(--text-1)", float: "right" }}>03:00 · balanced</span></div>
                  <div>Недельный discovery <span style={{ color: "var(--text-1)", float: "right" }}>сб 01:00</span></div>
                </div>
              </div>
            </Card>
          </div>
        ) : null}

        {tab === "channels" ? (
          <Card pad={0} style={{ overflowX: "auto" }}>
            <div style={{ display: "grid", gridTemplateColumns: "44px 120px minmax(200px,1fr) 130px minmax(180px,1fr)",
              gap: 12, padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 820 }}>
              {["Вкл", "Тип", "Адрес", "Владелец", "Назначение"].map(c => <Caps key={c}>{c}</Caps>)}
            </div>
            {CHANNELS.map(c => (
              <Row key={c.id} cols="44px 120px minmax(200px,1fr) 130px minmax(180px,1fr)">
                <Toggle on={chans[c.id]} onClick={() => setChans(s => ({ ...s, [c.id]: !s[c.id] }))} />
                <span style={{ font: "12.5px var(--font-ui)", color: "var(--text-1)" }}>{c.kind}</span>
                <span style={{ font: "12.5px var(--font-mono)", color: chans[c.id] ? "var(--text-body)" : "var(--text-3)",
                  overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{c.target}</span>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{c.owner}</span>
                <span style={{ font: "12px var(--font-ui)", color: "var(--text-3)" }}>{c.note}</span>
              </Row>
            ))}
            <div style={{ padding: "14px 20px", borderTop: "1px solid var(--border-1)", minWidth: 820 }}>
              <Button variant="secondary" size="sm">Добавить канал</Button>
            </div>
          </Card>
        ) : null}

        {tab === "rules" ? (
          <React.Fragment>
            <Card pad={0} style={{ overflowX: "auto" }}>
              <div style={{ display: "grid", gridTemplateColumns: "44px minmax(300px,1.6fr) 160px minmax(220px,1fr)",
                gap: 12, padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 900 }}>
                {["Вкл", "Условие: severity · класс · тип системы", "Периодичность", "Куда"].map(c => <Caps key={c}>{c}</Caps>)}
              </div>
              {RULES.map(r => (
                <Row key={r.id} cols="44px minmax(300px,1.6fr) 160px minmax(220px,1fr)" minWidth={900}>
                  <Toggle on={rules[r.id]} onClick={() => setRules(s => ({ ...s, [r.id]: !s[r.id] }))} />
                  <span style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {r.when.map(w => (
                      <span key={w} style={{ padding: "2px 8px", borderRadius: "var(--radius-s)",
                        border: "1px solid var(--border-1)", background: "var(--bg-2)",
                        font: "11px var(--font-mono)", color: rules[r.id] ? "var(--text-body)" : "var(--text-3)" }}>{w}</span>
                    ))}
                  </span>
                  <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{r.how}</span>
                  <span style={{ font: "12px var(--font-ui)", color: "var(--text-2)" }}>{r.to.join(" · ")}</span>
                </Row>
              ))}
              <div style={{ padding: "14px 20px", borderTop: "1px solid var(--border-1)", minWidth: 900 }}>
                <Button variant="secondary" size="sm">Добавить правило</Button>
              </div>
            </Card>
            <Card pad={20}>
              <Caps style={{ marginBottom: 12 }}>Классификация систем</Caps>
              <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 14 }}>
                {[["business-critical", "Простой = потеря денег или данных клиентов", "мгновенно, эскалация 24/7"],
                  ["business-operations", "Внутренние процессы, простой терпим", "дайджест, рабочие часы"],
                  ["sandbox", "Прототипы и эксперименты", "без алертов, только в отчёте"]].map(([n, d, a]) => (
                  <div key={n} style={{ padding: "14px 16px", background: "var(--bg-2)",
                    border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)" }}>
                    <div style={{ font: "12px var(--font-mono)", letterSpacing: "-0.02em", color: "var(--text-1)" }}>{n}</div>
                    <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 8 }}>{d}</div>
                    <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 8 }}>{a}</div>
                  </div>
                ))}
              </div>
            </Card>
          </React.Fragment>
        ) : null}

        {tab === "sla" ? (
          <div style={{ display: "grid", gridTemplateColumns: "1.2fr 1fr", gap: 16, alignItems: "start" }}>
            <Card pad={0} style={{ overflowX: "auto" }}>
              <div style={{ padding: "16px 20px 12px", borderBottom: "1px solid var(--border-1)", minWidth: 620 }}>
                <Caps>Сроки устранения</Caps>
              </div>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr 1fr", gap: 12,
                padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 620 }}>
                {["Severity", "business-critical", "business-operations", "Эскалация"].map(c => <Caps key={c}>{c}</Caps>)}
              </div>
              {[["critical", "24 часа", "3 дня", "CISO через 12 ч"], ["high", "3 дня", "7 дней", "тимлид через 2 д"],
                ["medium", "14 дней", "30 дней", "—"], ["low", "60 дней", "квартал", "—"]].map(r => (
                <Row key={r[0]} cols="1fr 1fr 1fr 1fr" minWidth={620}>
                  {r.map((c, i) => <span key={i} style={{ font: (i ? "12.5px var(--font-mono)" : "12.5px var(--font-ui)"),
                    color: i ? "var(--text-body)" : "var(--text-1)" }}>{c}</span>)}
                </Row>
              ))}
            </Card>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <Caps>Исключения и заглушение</Caps>
              <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-body)" }}>
                Mute требует причины и срока. Через месяц исключение автоматически истекает и находка возвращается в очередь.</div>
              <div style={{ font: "12.5px/2 var(--font-mono)", color: "var(--text-2)" }}>
                <div>Активных исключений <span style={{ color: "var(--text-1)", float: "right" }}>6</span></div>
                <div>Истекает на неделе <span style={{ color: "var(--uncertain)", float: "right" }}>2</span></div>
                <div>Без причины <span style={{ color: "var(--confirm)", float: "right" }}>0</span></div>
              </div>
              <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)" }}>
                Каждое исключение попадает в аудит-лог с автором и обоснованием.</div>
            </Card>
          </div>
        ) : null}

        {tab === "access" ? (
          <div style={{ display: "grid", gridTemplateColumns: "1.3fr 1fr", gap: 16, alignItems: "start" }}>
            <Card pad={0} style={{ overflowX: "auto" }}>
              <div style={{ display: "grid", gridTemplateColumns: "150px minmax(240px,1fr) 1fr", gap: 12,
                padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 620 }}>
                {["Роль", "Права", "Кому"].map(c => <Caps key={c}>{c}</Caps>)}
              </div>
              {[["owner", "всё, включая доступы и деплой", "2 человека"],
                ["appsec", "триаж, правила, SLA, экспорт", "5 человек"],
                ["developer", "находки своих репозиториев", "по codeowners"],
                ["auditor", "только чтение и аудит-лог", "внешний аудит"],
                ["ci-bot", "запуск скана и отправка результата", "сервисный токен"]].map(r => (
                <Row key={r[0]} cols="150px minmax(240px,1fr) 1fr" minWidth={620}>
                  <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-1)" }}>{r[0]}</span>
                  <span style={{ font: "12.5px var(--font-ui)", color: "var(--text-2)" }}>{r[1]}</span>
                  <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>{r[2]}</span>
                </Row>
              ))}
            </Card>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <Caps>Аутентификация</Caps>
              <div style={{ font: "12.5px/2 var(--font-mono)", color: "var(--text-2)" }}>
                <div>SSO (OIDC / SAML) <span style={{ color: "var(--confirm)", float: "right" }}>включено</span></div>
                <div>SCIM-провижининг <span style={{ color: "var(--confirm)", float: "right" }}>включено</span></div>
                <div>Локальные пароли <span style={{ color: "var(--text-3)", float: "right" }}>запрещены</span></div>
                <div>MFA <span style={{ color: "var(--confirm)", float: "right" }}>обязательна</span></div>
              </div>
              <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)" }}>
                Права на находки наследуются из codeowners репозитория — разработчик видит только свой код.</div>
            </Card>
          </div>
        ) : null}

        {tab === "audit" ? (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, alignItems: "start" }}>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <Caps>Хранение данных</Caps>
              <div style={{ font: "12.5px/2 var(--font-mono)", color: "var(--text-2)" }}>
                <div>Находки и история <span style={{ color: "var(--text-1)", float: "right" }}>бессрочно</span></div>
                <div>Сниппеты кода <span style={{ color: "var(--text-1)", float: "right" }}>90 дней</span></div>
                <div>Аудит-лог <span style={{ color: "var(--text-1)", float: "right" }}>1 год</span></div>
                <div>Артефакты сканов <span style={{ color: "var(--text-1)", float: "right" }}>30 дней</span></div>
              </div>
              <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)" }}>
                Редакция секретов включена: значения токенов и ключей не сохраняются даже в сниппетах.</div>
            </Card>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <Caps>Последние действия</Caps>
              <div style={{ font: "11.5px/1.9 var(--font-mono)", color: "var(--text-2)" }}>
                <div><span style={{ color: "var(--text-3)" }}>14:05</span> @mlevchenko · confirm RT-1042</div>
                <div><span style={{ color: "var(--text-3)" }}>13:58</span> @dastashov · mute RT-1004 (staging-only, 30 д)</div>
                <div><span style={{ color: "var(--text-3)" }}>11:20</span> @ikim · правило «AI-native → #ml-security» включено</div>
                <div><span style={{ color: "var(--text-3)" }}>09:02</span> ci-bot · скан 3f2a9c1, exit 1</div>
                <div><span style={{ color: "var(--text-3)" }}>08:40</span> @pguryev · SLA critical изменён 48ч → 24ч</div>
              </div>
              <Button variant="secondary" size="sm" style={{ alignSelf: "flex-start" }}>Экспорт аудит-лога</Button>
            </Card>
          </div>
        ) : null}
      </div>
    </div>
  );
};
