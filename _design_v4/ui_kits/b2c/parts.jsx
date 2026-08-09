// Общие части B2C-прототипа поверх примитивов системы (../app/ui.jsx).
const { Card, Button, Caps, Chip, SevDot } = UI;

window.Nav = function Nav({ go, screen, authed, balance }) {
  const items = authed
    ? [["cabinet", "Мои репозитории"], ["monitor", "Мониторинг"], ["report", "Отчёты"], ["ledger", "Расходы"], ["profile", "Профиль"]]
    : [["pricing", "Цены"], ["method", "Методология"], ["about", "О нас"], ["rules", "Правила"]];
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 20, padding: "0 32px", height: 60,
      borderBottom: "1px solid var(--border-1)", background: "rgba(8,9,10,0.86)",
      backdropFilter: "blur(12px)", position: "sticky", top: 0, zIndex: 20 }}>
      <UI.Wordmark onClick={() => go(authed ? "cabinet" : "landing")} size={15} />
      <div style={{ display: "flex", gap: 4 }}>
        {items.map(([k, label]) => {
          const on = screen === k;
          return (
            <button key={k} onClick={() => go(k)}
              style={{ padding: "7px 12px", border: "none", cursor: "pointer", borderRadius: "var(--radius-m)",
                background: on ? "rgba(255,255,255,0.06)" : "transparent",
                color: on ? "var(--text-1)" : "var(--text-2)",
                font: (on ? 510 : 400) + " 13.5px var(--font-ui)", whiteSpace: "nowrap",
                transition: "all var(--transition-fast)" }}>{label}</button>
          );
        })}
      </div>
      <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 12 }}>
        {authed ? (
          <React.Fragment>
            <button onClick={() => go("billing")}
              style={{ background: "transparent", border: "none", cursor: "pointer", padding: 0,
                font: "12.5px var(--font-mono)", color: "var(--text-2)", whiteSpace: "nowrap" }}>
              баланс <span style={{ color: "var(--text-1)" }}>{window.rub(balance)}</span></button>
            <Button variant="secondary" size="sm" onClick={() => go("landing")}>Новый скан</Button>
          </React.Fragment>
        ) : (
          <React.Fragment>
            <Button variant="ghost" size="sm" onClick={() => go("auth")}>Войти</Button>
            <Button size="sm" onClick={() => go("landing")}>Скан ▶</Button>
          </React.Fragment>
        )}
      </div>
    </div>
  );
};

window.PageHead = function PageHead({ title, sub, right, live }) {
  return (
    <div style={{ display: "flex", alignItems: "flex-end", gap: 16, padding: "28px 32px 20px",
      borderBottom: "1px solid var(--border-1)" }}>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <h1 style={{ font: "510 22px var(--font-ui)", letterSpacing: "-0.012em", margin: 0 }}>{title}</h1>
          {live ? <UI.Live label={live} /> : null}
        </div>
        {sub ? <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginTop: 5 }}>{sub}</div> : null}
      </div>
      <div style={{ display: "flex", gap: 8, alignItems: "center" }}>{right}</div>
    </div>
  );
};

window.ClassTag = function ClassTag({ cls }) {
  const c = window.CLASSES[cls];
  const ai = c.kind === "ai";
  return (
    <span title={ai ? "AI-native класс — слепое пятно обычных сканеров" : "Классический класс"}
      style={{ display: "inline-flex", alignItems: "center", padding: "2px 8px", whiteSpace: "nowrap",
        borderRadius: "var(--radius-s)", font: "500 11px var(--font-mono)", cursor: "default",
        border: "1px solid " + (ai ? "rgba(99, 102, 241, 0.38)" : "var(--border-1)"),
        background: ai ? "rgba(99, 102, 241, 0.12)" : "var(--bg-2)",
        color: ai ? "var(--tag-violet)" : "var(--text-2)" }}>{cls} · {c.name}</span>
  );
};

window.VerdictTag = function VerdictTag({ verdict, short }) {
  const v = window.VERDICTS[verdict] || window.VERDICTS.confirmed;
  return (
    <span title={v.label + " — " + v.note}
      style={{ display: "inline-flex", alignItems: "center", gap: 6, whiteSpace: "nowrap", cursor: "default",
        padding: short ? "2px 7px" : "3px 10px", borderRadius: "var(--radius-pill)",
        background: v.bg, color: v.color, opacity: verdict === "likely_fp" ? 0.75 : 1,
        border: "1px solid " + (verdict === "likely_fp" ? "var(--border-1)" : "transparent"),
        font: "510 11.5px var(--font-mono)", letterSpacing: "-0.02em" }}>
      {v.short}{short ? "" : " " + v.label}</span>
  );
};

window.TierTag = function TierTag({ tier }) {
  const t = window.TIERS[tier];
  return (
    <span title={t.label + " · " + t.what}
      style={{ display: "inline-flex", alignItems: "center", gap: 5, padding: "2px 8px",
        borderRadius: "var(--radius-s)", border: "1px solid var(--border-1)", background: "var(--bg-2)",
        font: "11px var(--font-mono)", color: "var(--text-2)", whiteSpace: "nowrap" }}>{t.icon} {t.label}</span>
  );
};

// Спарклайн тренда репозитория — без осей, только форма
window.Spark = function Spark({ data, w = 76, h = 26, color = "var(--text-2)" }) {
  const max = Math.max(...data, 1);
  const pts = data.map((v, i) => [(i / (data.length - 1)) * w, h - (v / max) * (h - 3) - 1.5]);
  return (
    <svg width={w} height={h} style={{ display: "block", overflow: "visible" }}>
      <polyline points={pts.map(p => p[0].toFixed(1) + "," + p[1].toFixed(1)).join(" ")}
        fill="none" stroke={color} strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={pts[pts.length - 1][0]} cy={pts[pts.length - 1][1]} r="2.5" fill={color} />
    </svg>
  );
};

window.Toggle = function Toggle({ on, onClick, disabled }) {
  return (
    <span onClick={disabled ? undefined : onClick}
      style={{ width: 30, height: 18, borderRadius: 99, flex: "none", padding: 2,
        cursor: disabled ? "not-allowed" : "pointer", opacity: disabled ? 0.4 : 1,
        background: on ? "rgba(255,255,255,0.16)" : "var(--bg-2)", border: "1px solid var(--border-2)",
        display: "flex", justifyContent: on ? "flex-end" : "flex-start", transition: "all var(--transition-fast)" }}>
      <span style={{ width: 12, height: 12, borderRadius: 99, background: on ? "var(--text-1)" : "var(--text-3)" }} /></span>
  );
};

window.Field = function Field({ value, onChange, placeholder, mono = true, err, hint, width, autoFocus, size = "md" }) {
  const [focus, setFocus] = React.useState(false);
  return (
    <div style={{ width: width || "100%" }}>
      <input value={value} autoFocus={autoFocus} placeholder={placeholder}
        onChange={e => onChange(e.target.value)}
        onFocus={() => setFocus(true)} onBlur={() => setFocus(false)}
        style={{ width: "100%", height: size === "sm" ? 32 : 38, padding: "0 12px",
          background: "var(--bg-inset)", borderRadius: "var(--radius-s)", outline: "none",
          border: "1px solid " + (err ? "var(--sev-critical)" : focus ? "var(--accent)" : "var(--border-2)"),
          boxShadow: focus ? "var(--focus-ring)" : "none", color: "var(--text-1)",
          font: (size === "sm" ? "12.5px " : "13px ") + (mono ? "var(--font-mono)" : "var(--font-ui)"),
          transition: "all var(--transition-fast)" }} />
      {err || hint ? (
        <div style={{ font: "11.5px/1.45 var(--font-ui)", marginTop: 5,
          color: err ? "var(--sev-critical)" : "var(--text-3)" }}>{err || hint}</div>
      ) : null}
    </div>
  );
};

// Счётчик строк кода: считаем объём и тут же собираем из него цену.
window.LocMeter = function LocMeter({ lines, files, label = "строк кода в репозитории", price, priceNote, run }) {
  const [n, setN] = React.useState(0);
  React.useEffect(() => {
    const t0 = performance.now(), dur = 900;
    let raf;
    const tick = t => {
      const p = Math.min(1, (t - t0) / dur);
      setN(Math.round(lines * (1 - Math.pow(1 - p, 3))));
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [lines]);
  const shown = run ? n : lines;
  return (
    <div style={{ display: "flex", alignItems: "stretch", background: "var(--bg-2)",
      border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)", overflow: "hidden" }}>
      <div style={{ flex: 1, padding: "14px 18px" }}>
        <Caps>{label}</Caps>
        <div style={{ display: "flex", alignItems: "baseline", gap: 10, marginTop: 8 }}>
          <span style={{ font: "400 26px var(--font-mono)", letterSpacing: "-0.03em", color: "var(--text-1)",
            fontVariantNumeric: "tabular-nums" }}>{shown.toLocaleString("ru-RU")}</span>
          {files ? <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>в {files} файлах</span> : null}
        </div>
      </div>
      {price != null ? (
        <div style={{ padding: "14px 18px", borderLeft: "1px solid var(--border-1)", minWidth: 148 }}>
          <Caps>к оплате</Caps>
          <div style={{ font: "400 26px var(--font-mono)", letterSpacing: "-0.03em", marginTop: 8,
            color: price ? "var(--text-1)" : "var(--confirm)", fontVariantNumeric: "tabular-nums" }}>
            {price ? window.rub(price) : "бесплатно"}</div>
          {priceNote ? <div style={{ font: "11px var(--font-mono)", color: "var(--text-3)", marginTop: 5 }}>{priceNote}</div> : null}
        </div>
      ) : null}
    </div>
  );
};

// История сканов: поток, если коммиты идут постоянно; таблица, если запуски редкие.
window.ScanLog = function ScanLog({ stream, repo }) {
  const [rows, setRows] = React.useState(() =>
    (repo ? window.COMMIT_STREAM.filter(c => c.repo === repo) : window.COMMIT_STREAM).slice());
  const [i, setI] = React.useState(0);
  React.useEffect(() => {
    if (!stream || i >= window.NEW_COMMITS.length) return;
    const to = setTimeout(() => {
      const c = window.NEW_COMMITS[i];
      if (!repo || c.repo === repo) {
        const d = new Date();
        const p = n => String(n).padStart(2, "0");
        setRows(r => [{ ...c, t: p(d.getHours()) + ":" + p(d.getMinutes()), fresh: true }, ...r]);
      }
      setI(x => x + 1);
    }, 5200);
    return () => clearTimeout(to);
  }, [stream, i, repo]);

  if (!stream) {
    const hist = repo ? window.SCAN_HISTORY.filter(s => s.repo === repo) : window.SCAN_HISTORY;
    return (
      <Card pad={0}>
        <div style={{ padding: "16px 20px", display: "flex", alignItems: "baseline", gap: 12 }}>
          <Caps style={{ flex: 1 }}>История сканов</Caps>
          <span style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>запуски вручную и по расписанию</span>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 100px 90px 80px",
          padding: "9px 20px", borderTop: "1px solid var(--border-1)", borderBottom: "1px solid var(--border-1)" }}>
          <Caps>скан</Caps><Caps>глубина</Caps><Caps>найдено</Caps><Caps>стоимость</Caps>
        </div>
        {hist.map(s => (
          <div key={s.id} style={{ display: "grid", gridTemplateColumns: "1fr 100px 90px 80px", gap: 10,
            alignItems: "center", padding: "12px 20px", borderTop: "1px solid var(--border-1)" }}>
            <div style={{ minWidth: 0 }}>
              <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-1)" }}>{s.id}</span>
              <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>
                {s.repo} · {s.when}</div>
            </div>
            <span><TierTag tier={s.tier} /></span>
            <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-1)" }}>
              {s.found}{s.neu ? <span style={{ color: "var(--sev-high)" }}> +{s.neu}</span> : null}</span>
            <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>{s.cost}</span>
          </div>
        ))}
        {!hist.length ? <div style={{ padding: "22px 20px", font: "13px var(--font-ui)", color: "var(--text-3)",
          borderTop: "1px solid var(--border-1)" }}>Сканов пока не было</div> : null}
      </Card>
    );
  }

  return (
    <Card pad={0}>
      <div style={{ padding: "16px 20px", display: "flex", alignItems: "center", gap: 12 }}>
        <Caps style={{ flex: 1 }}>Поток сканов</Caps>
        <span style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>скан на каждый коммит</span>
        <UI.Live label="live" />
      </div>
      <div style={{ maxHeight: 340, overflowY: "auto", borderTop: "1px solid var(--border-1)" }}>
        {rows.map((c, k) => (
          <div key={c.sha + k} style={{ display: "flex", gap: 12, alignItems: "baseline", padding: "10px 20px",
            borderBottom: "1px solid var(--border-1)", font: "12px var(--font-mono)",
            background: c.fresh && k === 0 ? "var(--bg-2)" : "transparent",
            animation: c.fresh ? "rt-up 0.35s ease-out" : "none" }}>
            <span style={{ color: "var(--text-3)", flex: "none", width: 38 }}>{c.t}</span>
            <span style={{ color: "var(--signal)", flex: "none", width: 60 }}>{c.sha}</span>
            <span style={{ color: "var(--text-2)", flex: 1, minWidth: 0, overflow: "hidden",
              textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{c.msg}</span>
            <span style={{ color: "var(--text-3)", flex: "none", width: 62, textAlign: "right" }}>+{c.lines} стр</span>
            <span style={{ flex: "none", width: 52, textAlign: "right",
              color: c.found ? "var(--sev-high)" : "var(--text-3)" }}>
              {c.found ? c.found + " нов." : "чисто"}</span>
            <span style={{ color: "var(--text-2)", flex: "none", width: 34, textAlign: "right" }}>{c.cost} ₽</span>
          </div>
        ))}
      </div>
      <div style={{ display: "flex", padding: "12px 20px", gap: 12, font: "11.5px var(--font-mono)", color: "var(--text-3)" }}>
        <span style={{ flex: 1 }}>за сегодня {rows.reduce((s, c) => s + c.found, 0)} новых находок</span>
        <span>списано {rows.reduce((s, c) => s + c.cost, 0)} ₽</span>
      </div>
    </Card>
  );
};

// Строка находки — один компонент для результатов скана и кабинета
window.FindingRow = function FindingRow({ f, onOpen, locked, teaser }) {
  const [hover, setHover] = React.useState(false);
  const fp = f.conf === "likely_fp";
  return (
    <div onClick={() => onOpen(f)}
      onMouseEnter={() => setHover(true)} onMouseLeave={() => setHover(false)}
      style={{ display: "flex", gap: 14, alignItems: "flex-start", padding: "14px 18px", cursor: "pointer",
        background: hover ? "var(--bg-2)" : "transparent", opacity: fp ? 0.62 : 1,
        borderTop: "1px solid var(--border-1)", transition: "background var(--transition-fast)" }}>
      <SevDot level={f.sev} style={{ marginTop: 7 }} />
      <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 6 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span style={{ font: "510 14.5px var(--font-ui)", color: "var(--text-1)", flex: 1,
            overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.title}</span>
          <VerdictTag verdict={f.conf} short />
          <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", width: 54, textAlign: "right" }}>{f.sev}</span>
        </div>
        <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{f.file}</span>
        {teaser ? <span style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-2)" }}>{f.chain[4].text}</span> : null}
        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
          <ClassTag cls={f.cls} />
          {f.std.map(s => <UI.Tag key={s}>{s}</UI.Tag>)}
          <span style={{ marginLeft: "auto", font: "510 12.5px var(--font-ui)",
            color: locked && !f.free ? "var(--text-3)" : "var(--accent)" }}>
            {locked && !f.free ? "Показать фикс 🔒" : f.free && locked ? "Показать фикс — бесплатно" : "Показать фикс"}</span>
        </div>
      </div>
    </div>
  );
};

// Замок на платном содержимом: блюр + объяснение, а не пустое место
window.Locked = function Locked({ open, children, onUnlock, label = "Разблокировать" }) {
  if (open) return children;
  return (
    <div style={{ position: "relative", borderRadius: "var(--radius-m)", overflow: "hidden" }}>
      <div style={{ filter: "blur(6px)", pointerEvents: "none", userSelect: "none" }}>{children}</div>
      <div style={{ position: "absolute", inset: 0, background: "var(--overlay)", display: "flex",
        flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 10 }}>
        <span style={{ fontSize: 18 }}>🔒</span>
        <Button size="sm" onClick={onUnlock}>{label}</Button>
      </div>
    </div>
  );
};
