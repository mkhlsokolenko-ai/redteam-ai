// Личный контур: вход, мои репозитории, мониторинг, отчёт, расходы, профиль, баланс.
const { Card, Button, Caps, Chip, SevDot } = UI;

const GH = <svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor" style={{ flex: "none" }}><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" /></svg>;
const YA = <span style={{ width: 18, height: 18, borderRadius: 4, background: "#FC3F1D", color: "#fff",
  display: "grid", placeItems: "center", font: "700 12px var(--font-ui)", flex: "none" }}>Я</span>;

window.Auth = function Auth({ go, next, login }) {
  const [tab, setTab] = React.useState("github");
  const [email, setEmail] = React.useState("");
  const [sent, setSent] = React.useState(false);
  const [ok, setOk] = React.useState(false);
  const [err, setErr] = React.useState("");
  const enter = () => {
    if (!ok) return setErr("Без принятия правил аккаунт не создаётся");
    login(next || "billing");
  };
  return (
    <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", padding: 24 }}>
      <Card raised pad={30} style={{ width: 400, animation: "rt-up 0.4s ease-out" }}>
        <div style={{ textAlign: "center", marginBottom: 20 }}><UI.Wordmark size={17} /></div>
        <h2 style={{ font: "510 17px var(--font-ui)", color: "var(--text-1)", margin: "0 0 6px", textAlign: "center" }}>
          Войти, чтобы открыть фиксы</h2>
        <p style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-2)", textAlign: "center", margin: "0 0 20px" }}>
          Результаты скана сохранятся за тобой</p>

        <div style={{ display: "flex", gap: 6, marginBottom: 18 }}>
          {[["github", "GitHub"], ["email", "Почта"], ["yandex", "Яндекс ID"]].map(([k, l]) => (
            <button key={k} onClick={() => { setTab(k); setErr(""); }}
              style={{ flex: 1, padding: "7px 0", cursor: "pointer", borderRadius: "var(--radius-s)",
                border: "1px solid " + (tab === k ? "var(--border-2)" : "transparent"),
                background: tab === k ? "rgba(255,255,255,0.06)" : "transparent",
                color: tab === k ? "var(--text-1)" : "var(--text-2)",
                font: (tab === k ? 510 : 400) + " 12.5px var(--font-ui)",
                transition: "all var(--transition-fast)" }}>{l}</button>
          ))}
        </div>

        {tab === "github" ? (
          <React.Fragment>
            <Button block variant="secondary" style={{ height: 44 }} onClick={enter}>{GH} Продолжить с GitHub</Button>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
              Ставится GitHub App с правом только на чтение выбранных репозиториев. Приватные тоже можно.</div>
          </React.Fragment>
        ) : null}

        {tab === "yandex" ? (
          <React.Fragment>
            <Button block variant="secondary" style={{ height: 44 }} onClick={enter}>{YA} Войти по Яндекс ID</Button>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
              Подойдёт, если сканируешь домены и репозитории вне GitHub. Оплата картой РФ.</div>
          </React.Fragment>
        ) : null}

        {tab === "email" ? (
          sent ? (
            <div style={{ textAlign: "center", font: "13px/1.6 var(--font-ui)", color: "var(--confirm)", padding: "6px 0" }}>
              ✓ Ссылка отправлена на {email}<br />
              <a href="#" onClick={e => { e.preventDefault(); enter(); }}
                style={{ font: "12.5px var(--font-ui)", color: "var(--text-2)" }}>(демо: перейти по ссылке)</a>
            </div>
          ) : (
            <React.Fragment>
              <Field value={email} onChange={setEmail} placeholder="you@example.com" mono={false} />
              <Button block variant="secondary" style={{ marginTop: 10 }}
                disabled={!email.includes("@")} onClick={() => { if (!ok) return setErr("Без принятия правил аккаунт не создаётся"); setSent(true); }}>
                Прислать ссылку для входа</Button>
            </React.Fragment>
          )
        ) : null}

        <div onClick={() => { setOk(v => !v); setErr(""); }}
          style={{ display: "flex", gap: 10, alignItems: "flex-start", cursor: "pointer", marginTop: 20,
            padding: "12px 14px", borderRadius: "var(--radius-m)",
            border: "1px solid " + (err ? "var(--sev-critical)" : ok ? "var(--border-2)" : "var(--border-1)"),
            background: ok ? "rgba(255,255,255,0.04)" : "transparent",
            transition: "all var(--transition-fast)" }}>
          <span style={{ width: 16, height: 16, borderRadius: 4, flex: "none", marginTop: 1,
            display: "grid", placeItems: "center", font: "11px var(--font-mono)",
            border: "1px solid " + (ok ? "var(--accent)" : "var(--border-2)"),
            background: ok ? "var(--accent)" : "transparent", color: "#fff" }}>{ok ? "✓" : ""}</span>
          <span style={{ font: "12px/1.5 var(--font-ui)", color: ok ? "var(--text-body)" : "var(--text-2)" }}>
            Я сканирую только свои цели и принимаю{" "}
            <a href="#" onClick={e => { e.stopPropagation(); e.preventDefault(); go("rules"); }}
              style={{ color: "var(--text-1)", textDecoration: "underline", textUnderlineOffset: 2 }}>
              правила и соглашение об ответственности</a></span>
        </div>
        {err ? <div style={{ font: "11.5px var(--font-ui)", color: "var(--sev-critical)", marginTop: 8 }}>{err}</div> : null}

        <p style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", textAlign: "center", margin: "18px 0 0" }}>
          Код читается на время скана и удаляется после. Мы не обучаем на нём модели.</p>
      </Card>
    </div>
  );
};

window.Cabinet = function Cabinet({ go, balance, openFinding, setRepoName, addons, connected, connect }) {
  const repos = window.MY_REPOS.filter(r => connected.includes(r.name));
  const avail = window.AVAILABLE_REPOS.filter(r => !connected.includes(r.name));
  const [panel, setPanel] = React.useState(false);
  const streaming = repos.some(r => r.monitor);
  const totalLines = repos.reduce((s, r) => s + r.lines, 0);
  return (
    <div>
      <Nav go={go} screen="cabinet" authed balance={balance} />
      <PageHead title="Мои репозитории"
        sub={repos.length + " подключено · " + totalLines.toLocaleString("ru-RU") + " строк под наблюдением"}
        live={streaming ? "монитор активен" : null}
        right={<React.Fragment>
          <Button variant="secondary" size="sm" onClick={() => setPanel(v => !v)}>
            {panel ? "Скрыть" : "Подключить репозиторий"}</Button>
          <Button size="sm" onClick={() => go("landing")}>Новый скан</Button>
        </React.Fragment>} />
      <div style={{ maxWidth: 1100, margin: "0 auto", padding: "24px 32px 56px",
        display: "flex", flexDirection: "column", gap: 20 }}>

        {panel ? (
          <Card pad={20} style={{ animation: "rt-up 0.3s ease-out" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
              <Caps style={{ flex: 1 }}>Доступно через GitHub App</Caps>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>право только на чтение</span>
            </div>
            <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginBottom: 14 }}>
              Первый быстрый скан после подключения — бесплатно. Тщательный считается по строкам.</div>
            <div style={{ display: "flex", flexDirection: "column" }}>
              {avail.map((r, i) => (
                <div key={r.name} style={{ display: "flex", alignItems: "center", gap: 14, padding: "12px 0",
                  borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                  <span style={{ flex: 1, minWidth: 0 }}>
                    <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)" }}>{r.name}</span>
                    {r.priv ? <span style={{ font: "10.5px var(--font-mono)", color: "var(--text-3)",
                      border: "1px solid var(--border-1)", borderRadius: 3, padding: "1px 5px", marginLeft: 8 }}>private</span> : null}
                    <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>
                      {r.stack} · {r.lines.toLocaleString("ru-RU")} строк</div>
                  </span>
                  <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)", flex: "none" }}>
                    тщательный ≈ {window.rub(window.PRICING.scan(r.lines))}</span>
                  <Button size="sm" variant="secondary" onClick={() => connect(r)}>Подключить</Button>
                </div>
              ))}
              {!avail.length ? <div style={{ font: "13px var(--font-ui)", color: "var(--text-3)" }}>
                Все доступные репозитории уже подключены</div> : null}
            </div>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 14,
              paddingTop: 12, borderTop: "1px solid var(--border-1)" }}>
              Нет нужного? Расширь доступ приложения в настройках GitHub — или подключи домен через black-box.</div>
          </Card>
        ) : null}

        <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 14 }}>
          {repos.map(r => {
            const on = Object.keys(addons[r.name] || {}).filter(k => addons[r.name][k]).length;
            return (
              <Card key={r.name} pad={20} onClick={() => { setRepoName(r.name); go("repo"); }}
                style={{ display: "flex", flexDirection: "column", gap: 14, cursor: "pointer" }}>
                <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ font: "13.5px var(--font-mono)", color: "var(--text-1)",
                      overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{r.name}</div>
                    <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 5 }}>
                      {r.stack} · {(r.lines / 1000).toFixed(1).replace(".", ",")}k строк</div>
                  </div>
                  <UI.Grade grade={r.grade} size={32} />
                </div>
                <div style={{ display: "flex", alignItems: "flex-end", gap: 12 }}>
                  <div style={{ flex: 1 }}>
                    <div style={{ font: "400 24px var(--font-mono)", letterSpacing: "-0.03em",
                      color: r.open ? "var(--sev-critical)" : "var(--confirm)" }}>{r.open}</div>
                    <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 3 }}>
                      открыто{r.neu ? " · +" + r.neu + " новых" : ""}</div>
                  </div>
                  <Spark data={r.trend} color={r.open ? "var(--sev-critical)" : "var(--confirm)"} />
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: 8, paddingTop: 12,
                  borderTop: "1px solid var(--border-1)" }}>
                  <span style={{ display: "flex", alignItems: "center", gap: 6, flex: 1,
                    font: "11.5px var(--font-mono)", color: r.monitor ? "var(--confirm)" : "var(--text-3)" }}>
                    <span style={{ width: 6, height: 6, borderRadius: 99,
                      background: r.monitor ? "var(--confirm)" : "var(--text-3)" }} />
                    {r.monitor ? "МОНИТОР ВКЛ" : "МОНИТОР ВЫКЛ"}</span>
                  <span style={{ font: "11.5px var(--font-mono)", color: on ? "var(--text-2)" : "var(--text-3)" }}>
                    {on ? on + " функц." : "без функций"}</span>
                </div>
              </Card>
            );
          })}
        </div>

        <div style={{ display: "grid", gridTemplateColumns: "1.35fr 1fr", gap: 16, alignItems: "start" }}>
          <Card pad={0}>
            <div style={{ padding: "18px 20px 12px", display: "flex", alignItems: "center", gap: 12 }}>
              <Caps style={{ flex: 1 }}>Появилось после последнего коммита</Caps>
              <span style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>клик — карточка находки</span>
            </div>
            {window.FINDINGS.slice(0, 4).map(f => (
              <FindingRow key={f.id} f={f} onOpen={openFinding} locked={false} />
            ))}
          </Card>
          <ScanLog stream={streaming} />
        </div>
      </div>
    </div>
  );
};

window.Monitor = function Monitor({ go, balance, profile, setProfile }) {
  const [when, setWhen] = React.useState("Каждый PR");
  const [depth, setDepth] = React.useState("fast");
  const [ch, setCh] = React.useState({
    pr: { on: true, val: "" },
    mail: { on: true, val: profile.useRegEmail ? profile.email : "" },
    tg: { on: false, val: "" },
    hook: { on: false, val: "" },
  });
  const [rules, setRules] = React.useState({ crit: true, ai: true, review: false, medium: false });
  const CH = {
    pr: { label: "Комментарий в Pull Request", note: "главный канал — прямо в код-ревью", contact: null },
    mail: { label: "Email", note: "дайджест и критичное", contact: "почта", ph: "you@example.com",
      hint: "по умолчанию берём почту регистрации", mono: false,
      ok: v => v.includes("@") && v.includes("."), err: "Похоже на неполный адрес" },
    tg: { label: "Telegram", note: "личные алерты в бот @redteam_alerts", contact: "ник в телеграме", ph: "@yourname",
      hint: "начни диалог с ботом, чтобы он мог писать первым", mono: true,
      ok: v => /^@?[a-zA-Z0-9_]{5,}$/.test(v), err: "Ник вида @yourname, минимум 5 символов" },
    hook: { label: "Webhook", note: "для своей автоматизации", contact: "эндпоинт", ph: "https://hooks.you.dev/redteam",
      hint: "POST с JSON находки, повтор при ошибке 3 раза", mono: true,
      ok: v => /^https:\/\/.+\..+/.test(v), err: "Нужен https-адрес" },
  };
  const RL = [["crit", "Только critical и high", "не шумим на мелочи"],
    ["ai", "Все AI-native классы", "prompt injection, RAG, agent-tools"],
    ["review", "Спорное («нужна проверка»)", "если хочешь видеть и это"],
    ["medium", "Всё, включая medium", "полный поток"]];
  const set = (k, patch) => setCh(s => ({ ...s, [k]: { ...s[k], ...patch } }));
  const missing = Object.keys(CH).filter(k => CH[k].contact && ch[k].on && !CH[k].ok(ch[k].val.trim()));

  return (
    <div>
      <Nav go={go} screen="monitor" authed balance={balance} />
      <PageHead title="Мониторинг" sub="скан на каждый коммит · 1 ₽ за 100 изменённых строк"
        right={<Button size="sm" disabled={missing.length > 0}>
          {missing.length ? "Заполни контакты" : "Сохранить"}</Button>} />
      <div style={{ maxWidth: 1000, margin: "0 auto", padding: "24px 32px 56px",
        display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, alignItems: "start" }}>

        <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 20 }}>
          <div>
            <Caps style={{ marginBottom: 10 }}>Репозиторий</Caps>
            <div style={{ display: "flex", alignItems: "center", gap: 12, padding: "12px 14px",
              background: "var(--bg-2)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)" }}>
              <span style={{ color: "var(--text-2)", display: "flex" }}>{GH}</span>
              <span style={{ flex: 1, font: "13px var(--font-mono)", color: "var(--text-1)" }}>you/side-project</span>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>подключён</span>
            </div>
            <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
              Средний коммит в этом репо — 400 строк, это {window.rub(window.PRICING.diff(400))} за прогон.
              Нет коммитов — нет списаний.</div>
          </div>
          <div style={{ borderTop: "1px solid var(--border-1)", paddingTop: 18 }}>
            <Caps style={{ marginBottom: 10 }}>Когда сканировать</Caps>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {["Каждый PR", "Каждый push в main", "Раз в сутки", "Вручную"].map(w =>
                <Chip key={w} active={when === w} onClick={() => setWhen(w)}>{w}</Chip>)}
            </div>
            <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 12 }}>
              {when === "Вручную" || when === "Раз в сутки"
                ? "История сканов будет показана таблицей — запусков мало."
                : "История сканов пойдёт потоком, как лог: коммиты идут постоянно."}</div>
          </div>
          <div style={{ borderTop: "1px solid var(--border-1)", paddingTop: 18 }}>
            <Caps style={{ marginBottom: 10 }}>Глубина автоскана</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {["fast", "thorough"].map(k => {
                const t = window.TIERS[k];
                return (
                  <button key={k} onClick={() => setDepth(k)}
                    style={{ textAlign: "left", padding: "11px 14px", borderRadius: "var(--radius-m)", cursor: "pointer",
                      border: "1px solid " + (depth === k ? "var(--border-2)" : "var(--border-1)"),
                      background: depth === k ? "rgba(255,255,255,0.06)" : "transparent",
                      transition: "all var(--transition-fast)" }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span>{t.icon}</span>
                      <span style={{ font: "510 13px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{t.label}</span>
                      <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)" }}>{t.time}</span>
                    </div>
                    <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 5 }}>
                      {k === "fast" ? "по изменённым строкам — обычно 2–6 ₽ за коммит"
                        : "весь репозиторий целиком, " + window.rub(window.PRICING.scan(28400)) + " за прогон"}</div>
                  </button>
                );
              })}
            </div>
          </div>
        </Card>

        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Куда сообщать</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              {Object.entries(CH).map(([k, c]) => {
                const st = ch[k];
                const bad = c.contact && st.on && st.val.trim() && !c.ok(st.val.trim());
                return (
                  <div key={k}>
                    <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
                      <Toggle on={st.on} onClick={() => set(k, { on: !st.on })} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ font: "13px var(--font-ui)", color: st.on ? "var(--text-1)" : "var(--text-3)" }}>{c.label}</div>
                        <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 3 }}>{c.note}</div>
                      </div>
                    </div>
                    {c.contact && st.on ? (
                      <div style={{ marginTop: 9, marginLeft: 40, animation: "rt-up 0.25s ease-out" }}>
                        <Caps style={{ marginBottom: 6 }}>{c.contact}</Caps>
                        <Field value={st.val} onChange={v => set(k, { val: v })} placeholder={c.ph} size="sm"
                          mono={c.mono} err={bad ? c.err : ""} hint={!bad ? c.hint : ""} />
                        {k === "mail" && profile.email && st.val !== profile.email ? (
                          <button onClick={() => set(k, { val: profile.email })}
                            style={{ background: "transparent", border: "none", padding: 0, cursor: "pointer",
                              font: "11.5px var(--font-ui)", color: "var(--accent)", marginTop: 6 }}>
                            подставить почту регистрации</button>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          </Card>
          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>О чём сообщать</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
              {RL.map(([k, label, note]) => (
                <div key={k} style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
                  <Toggle on={rules[k]} onClick={() => setRules(s => ({ ...s, [k]: !s[k] }))} />
                  <div style={{ minWidth: 0 }}>
                    <div style={{ font: "13px var(--font-ui)", color: rules[k] ? "var(--text-1)" : "var(--text-3)" }}>{label}</div>
                    <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 3 }}>{note}</div>
                  </div>
                </div>
              ))}
            </div>
            <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 14,
              paddingTop: 14, borderTop: "1px solid var(--border-1)" }}>
              Пишем только про новое. Уже известные находки повторно не дёргают.</div>
          </Card>
        </div>
      </div>
    </div>
  );
};

window.Profile = function Profile({ go, balance, profile, setProfile, connected, addons }) {
  const P = profile;
  const monthly = Object.keys(addons).reduce((s, repo) =>
    s + window.ADDONS.filter(a => a.per === "mo" && (addons[repo] || {})[a.id]).reduce((x, a) => x + a.price, 0), 0);
  const Line = ({ k, v }) => (
    <div style={{ display: "flex", gap: 12, alignItems: "baseline" }}>
      <span style={{ font: "11.5px var(--font-mono)", letterSpacing: "-0.02em", textTransform: "uppercase",
        color: "var(--text-3)", width: 130, flex: "none" }}>{k}</span>
      <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)" }}>{v}</span>
    </div>
  );
  return (
    <div>
      <Nav go={go} screen="profile" authed balance={balance} />
      <PageHead title="Профиль" sub="аккаунт, уведомления по умолчанию и правовая рамка" />
      <div style={{ maxWidth: 760, margin: "0 auto", padding: "24px 32px 56px",
        display: "flex", flexDirection: "column", gap: 16 }}>

        <Card pad={22}>
          <Caps style={{ marginBottom: 14 }}>Аккаунт</Caps>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <Line k="почта" v={P.email} />
            <Line k="вход через" v={P.via} />
            <Line k="с нами с" v={P.since} />
            <Line k="репозиториев" v={connected.length} />
            <Line k="функций в месяц" v={window.rub(monthly)} />
          </div>
        </Card>

        <Card pad={22}>
          <Caps style={{ marginBottom: 14 }}>Уведомления по умолчанию</Caps>
          <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
            <Toggle on={P.useRegEmail} onClick={() => setProfile({ ...P, useRegEmail: !P.useRegEmail })} />
            <div style={{ minWidth: 0 }}>
              <div style={{ font: "13.5px var(--font-ui)", color: "var(--text-1)" }}>
                Отсылать на почту, указанную при регистрации</div>
              <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 5 }}>
                {P.useRegEmail
                  ? "Новые репозитории сразу получают " + P.email + " как канал — менять для каждого не нужно."
                  : "Для каждого репозитория почту придётся указывать вручную в настройках мониторинга."}</div>
            </div>
          </div>
          <div style={{ marginTop: 16, paddingTop: 16, borderTop: "1px solid var(--border-1)" }}>
            <Caps style={{ marginBottom: 8 }}>сменить основную почту</Caps>
            <div style={{ display: "flex", gap: 10, alignItems: "flex-start" }}>
              <span style={{ flex: 1 }}>
                <Field value={P.email} onChange={v => setProfile({ ...P, email: v })} mono={false}
                  hint="потребуется подтверждение по ссылке" /></span>
              <Button variant="secondary" size="sm" style={{ height: 38 }}>Подтвердить</Button>
            </div>
          </div>
        </Card>

        <Card pad={22}>
          <Caps style={{ marginBottom: 14 }}>Правовая рамка</Caps>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ width: 18, height: 18, borderRadius: 4, background: "var(--confirm-bg)",
              color: "var(--confirm)", display: "grid", placeItems: "center", font: "11px var(--font-mono)", flex: "none" }}>✓</span>
            <span style={{ font: "13px var(--font-ui)", color: "var(--text-body)", flex: 1 }}>
              Правила и соглашение об ответственности приняты {P.since}</span>
            <a href="#" onClick={e => { e.preventDefault(); go("rules"); }}
              style={{ font: "12.5px var(--font-ui)", color: "var(--text-2)" }}>Прочитать →</a>
          </div>
          <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)", marginTop: 14 }}>
            Все запуски сканов пишутся в неизменяемый журнал: аккаунт, IP, время, цель. Журнал доступен
            тебе целиком и передаётся третьим лицам только по законному запросу.
          </div>
        </Card>

        <Card pad={22}>
          <Caps style={{ marginBottom: 14 }}>Данные и удаление</Caps>
          <div style={{ font: "13px/1.65 var(--font-ui)", color: "var(--text-2)" }}>
            Исходники удаляются сразу после скана. Находки хранятся, пока подключён репозиторий, — их можно
            выгрузить в отчёт или удалить вместе с репозиторием.
          </div>
          <div style={{ display: "flex", gap: 10, marginTop: 16 }}>
            <Button variant="secondary" size="sm" onClick={() => go("report")}>Выгрузить всё в отчёт</Button>
            <Button variant="ghost" size="sm">Удалить аккаунт</Button>
          </div>
        </Card>
      </div>
    </div>
  );
};

window.Ledger = function Ledger({ go, balance, ledger }) {
  const [f, setF] = React.useState("Всё");
  const KIND = { scan: ["Скан", "var(--text-1)"], diff: ["Мониторинг", "var(--text-1)"],
    free: ["Бесплатно", "var(--confirm)"], topup: ["Пополнение", "var(--confirm)"],
    addon: ["Функция", "var(--text-1)"] };
  const FILT = { "Всё": null, "Сканы": ["scan", "diff", "free"], "Функции": ["addon"], "Пополнения": ["topup"] };
  const rows = ledger.filter(l => !FILT[f] || FILT[f].includes(l.kind));
  const spent = ledger.filter(l => l.sum < 0).reduce((s, l) => s + l.sum, 0);
  const top = ledger.filter(l => l.sum > 0).reduce((s, l) => s + l.sum, 0);
  return (
    <div>
      <Nav go={go} screen="ledger" authed balance={balance} />
      <PageHead title="Расходы" sub="за что и сколько списали — по каждой операции"
        right={<React.Fragment>
          <Button variant="ghost" size="sm">Выгрузить CSV</Button>
          <Button size="sm" onClick={() => go("billing")}>Пополнить</Button>
        </React.Fragment>} />
      <div style={{ maxWidth: 900, margin: "0 auto", padding: "24px 32px 56px",
        display: "flex", flexDirection: "column", gap: 16 }}>

        <Card pad={0}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)" }}>
            {[["Пополнено", window.rub(top), "var(--confirm)"],
              ["Израсходовано", window.rub(Math.abs(spent)), "var(--text-1)"],
              ["Остаток", window.rub(balance), "var(--text-1)"]].map(([l, v, c], i) => (
              <div key={l} style={{ padding: "18px 20px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                <Caps>{l}</Caps>
                <div style={{ font: "400 26px var(--font-mono)", letterSpacing: "-0.03em", color: c, marginTop: 10 }}>{v}</div>
              </div>
            ))}
          </div>
        </Card>

        <div style={{ display: "flex", gap: 8 }}>
          {Object.keys(FILT).map(k => <Chip key={k} active={f === k} onClick={() => setF(k)}>{k}</Chip>)}
        </div>

        <Card pad={0}>
          <div style={{ display: "grid", gridTemplateColumns: "92px 1fr 150px 96px",
            padding: "10px 20px", borderBottom: "1px solid var(--border-1)" }}>
            <Caps>когда</Caps><Caps>за что</Caps><Caps>цель</Caps>
            <Caps style={{ textAlign: "right" }}>сумма</Caps>
          </div>
          {rows.map((l, i) => (
            <div key={i} style={{ display: "grid", gridTemplateColumns: "92px 1fr 150px 96px", gap: 12,
              padding: "13px 20px", alignItems: "baseline", borderTop: i ? "1px solid var(--border-1)" : "none" }}>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)" }}>{l.d}</span>
              <div style={{ minWidth: 0 }}>
                <div style={{ display: "flex", alignItems: "baseline", gap: 8, flexWrap: "wrap" }}>
                  <span style={{ font: "13px var(--font-ui)", color: "var(--text-1)" }}>{l.what}</span>
                  <span style={{ font: "10.5px var(--font-mono)", color: (KIND[l.kind] || KIND.scan)[1],
                    border: "1px solid var(--border-1)", borderRadius: 3, padding: "1px 5px" }}>
                    {(KIND[l.kind] || KIND.scan)[0]}</span>
                </div>
                <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>{l.detail}</div>
              </div>
              <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)", minWidth: 0,
                overflow: "hidden", textOverflow: "ellipsis" }}>{l.target}</span>
              <span style={{ font: "510 13px var(--font-mono)", textAlign: "right",
                color: l.sum > 0 ? "var(--confirm)" : l.sum < 0 ? "var(--text-1)" : "var(--text-3)" }}>
                {l.sum > 0 ? "+" : ""}{window.rub(l.sum)}</span>
            </div>
          ))}
        </Card>

        <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)" }}>
          Ежемесячные функции списываются в день подключения. При отключении остаток месяца возвращается
          на баланс пропорционально — строкой «возврат».
        </div>
      </div>
    </div>
  );
};

window.Billing = function Billing({ go, balance, onPaid, unlocked, ledger }) {
  const [amount, setAmount] = React.useState(500);
  const [custom, setCustom] = React.useState("");
  const P = window.PRICING;
  const value = custom.trim() ? parseInt(custom.replace(/\D/g, ""), 10) || 0 : amount;
  const bad = custom.trim() && (value < 100 || value > 100000);
  return (
    <div>
      <Nav go={go} screen="billing" authed balance={balance} />
      <PageHead title="Баланс" sub="платишь за объём кода, а не за место в подписке"
        right={<Button variant="ghost" size="sm" onClick={() => go("ledger")}>Все расходы →</Button>} />
      <div style={{ maxWidth: 760, margin: "0 auto", padding: "24px 32px 56px",
        display: "flex", flexDirection: "column", gap: 16 }}>

        <Card pad={24}>
          <Caps style={{ marginBottom: 14 }}>Пополнить</Caps>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            {[250, 500, 2000].map(a => (
              <button key={a} onClick={() => { setAmount(a); setCustom(""); }}
                style={{ padding: "11px 20px", borderRadius: "var(--radius-m)", cursor: "pointer",
                  font: "510 15px var(--font-mono)", transition: "all var(--transition-fast)",
                  border: "1px solid " + (!custom.trim() && amount === a ? "var(--border-2)" : "var(--border-1)"),
                  background: !custom.trim() && amount === a ? "rgba(255,255,255,0.06)" : "var(--bg-2)",
                  color: "var(--text-1)" }}>{window.rub(a)}</button>
            ))}
            <div style={{ display: "flex", alignItems: "center", gap: 8, flex: 1, minWidth: 200 }}>
              <span style={{ font: "12.5px var(--font-ui)", color: "var(--text-3)", flex: "none" }}>или своя сумма</span>
              <span style={{ flex: 1, maxWidth: 130 }}>
                <Field value={custom} onChange={v => setCustom(v.replace(/[^\d ]/g, ""))} placeholder="1 500 ₽"
                  err={bad ? "от 100 до 100 000 ₽" : ""} /></span>
            </div>
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 14, marginTop: 18,
            paddingTop: 16, borderTop: "1px solid var(--border-1)", flexWrap: "wrap" }}>
            <Button disabled={!value || bad} onClick={() => onPaid(value)}>
              Оплатить {value && !bad ? window.rub(value) : ""}</Button>
            <span style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-3)", flex: 1, minWidth: 220 }}>
              {value && !bad
                ? "Хватит примерно на " + Math.max(1, Math.floor(value / P.scan(28400))) +
                  " тщательных сканов репо на 28 400 строк или " + Math.floor(value / P.diff(400)) + " коммитов мониторинга."
                : "Карта РФ, СБП или Яндекс Pay. Комиссии нет."}</span>
          </div>
        </Card>

        <Card pad={24}>
          <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 14 }}>
            <Caps style={{ flex: 1 }}>Что сколько стоит</Caps>
            <a href="#" onClick={e => { e.preventDefault(); go("pricing"); }}
              style={{ font: "12px var(--font-ui)", color: "var(--text-2)" }}>Все цены и функции →</a>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {[["Быстрый скан", "бесплатно", "без ограничений по количеству"],
              ["Тщательный скан", "1 ₽ / 100 строк", "минимум " + window.rub(P.min) + " · нет находок — нет списания"],
              ["Мониторинг", "1 ₽ / 100 строк дифа", "обычный коммит — 2–6 ₽"],
              ["Black-box скан", "3 ₽ / эндпоинт", "минимум " + window.rub(P.bbMin)]].map(([n, p, note]) => (
              <div key={n} style={{ display: "flex", alignItems: "baseline", gap: 12 }}>
                <div style={{ flex: 1 }}>
                  <div style={{ font: "13.5px var(--font-ui)", color: "var(--text-1)" }}>{n}</div>
                  <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 3 }}>{note}</div>
                </div>
                <span style={{ font: "510 13.5px var(--font-mono)",
                  color: p === "бесплатно" ? "var(--confirm)" : "var(--text-1)" }}>{p}</span>
              </div>
            ))}
          </div>
        </Card>

        <Card pad={24}>
          <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 14 }}>
            <Caps style={{ flex: 1 }}>Последние операции</Caps>
            <a href="#" onClick={e => { e.preventDefault(); go("ledger"); }}
              style={{ font: "12px var(--font-ui)", color: "var(--text-2)" }}>Все расходы →</a>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {ledger.slice(0, 4).map((l, i) => (
              <div key={i} style={{ display: "flex", gap: 12, alignItems: "baseline",
                font: "12.5px var(--font-mono)" }}>
                <span style={{ color: "var(--text-3)", flex: "none", width: 84 }}>{l.d}</span>
                <span style={{ color: "var(--text-body)", flex: 1, minWidth: 0, overflow: "hidden",
                  textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{l.what}</span>
                <span style={{ flex: "none", color: l.sum > 0 ? "var(--confirm)" : "var(--text-1)" }}>
                  {l.sum > 0 ? "+" : ""}{window.rub(l.sum)}</span>
              </div>
            ))}
          </div>
        </Card>

        {unlocked ? (
          <div style={{ display: "flex", alignItems: "center", gap: 14, padding: "16px 20px",
            background: "var(--confirm-bg)", border: "1px solid var(--confirm)", borderRadius: "var(--radius-l)" }}>
            <span style={{ font: "14px var(--font-ui)", flex: 1, color: "var(--confirm)" }}>✓ Фиксы открыты</span>
            <Button onClick={() => go("results")}>К находкам</Button>
          </div>
        ) : null}
      </div>
    </div>
  );
};
