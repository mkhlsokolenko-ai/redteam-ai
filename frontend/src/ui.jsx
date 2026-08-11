// Примитивы дизайн-системы red-team.tech (портированы из _design_v4/ui_kits/app/ui.jsx).
import React from "react";

export const UI = {};

// Реактивный брейкпоинт: true на телефонах (≤ breakpoint px). Для inline-стилей (медиа-запросы их не берут).
UI.useIsMobile = (breakpoint = 640) => {
  const q = "(max-width: " + breakpoint + "px)";
  const get = () => (typeof window !== "undefined" && window.matchMedia ? window.matchMedia(q).matches : false);
  const [m, setM] = React.useState(get);
  React.useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mq = window.matchMedia(q);
    const on = () => setM(mq.matches);
    on();
    mq.addEventListener ? mq.addEventListener("change", on) : mq.addListener(on);
    return () => { mq.removeEventListener ? mq.removeEventListener("change", on) : mq.removeListener(on); };
  }, [q]);
  return m;
};

UI.Button = function Button({ variant = "primary", size = "md", block, disabled, style, children, ...rest }) {
  const S = { sm: [28, 12, 12.5], md: [36, 16, 14], lg: [44, 20, 15] }[size] || [36, 16, 14];
  const V = {
    primary: { background: "var(--accent)", color: "#fff", border: "1px solid transparent" },
    secondary: { background: "var(--bg-2)", color: "var(--text-1)", border: "1px solid var(--border-2)" },
    ghost: { background: "transparent", color: "var(--text-2)", border: "1px solid transparent" },
  }[variant];
  const [h, setH] = React.useState(false);
  const hov = disabled ? {} : variant === "primary" && h ? { background: "var(--accent-hover)" }
    : h ? { background: "var(--bg-2)", color: "var(--text-1)", borderColor: "var(--border-2)" } : {};
  return <button disabled={disabled} onMouseEnter={() => setH(true)} onMouseLeave={() => setH(false)}
    style={{ display: block ? "flex" : "inline-flex", width: block ? "100%" : undefined, alignItems: "center",
      justifyContent: "center", gap: 8, height: S[0], padding: "0 " + S[1] + "px", fontSize: S[2],
      fontFamily: "var(--font-ui)", fontWeight: 510, borderRadius: "var(--radius-m)",
      cursor: disabled ? "not-allowed" : "pointer", opacity: disabled ? 0.45 : 1,
      transition: "all var(--transition-fast)", ...V, ...hov, ...style }} {...rest}>{children}</button>;
};

UI.Card = ({ raised, pad = 20, style, children, ...rest }) =>
  <div style={{ background: raised ? "var(--bg-2)" : "var(--bg-1)", border: "1px solid var(--border-1)",
    borderRadius: "var(--radius-l)", boxShadow: raised ? "var(--shadow-raised)" : "var(--shadow-panel)",
    padding: pad, ...style }} {...rest}>{children}</div>;

UI.Grade = ({ grade, size = 32 }) => {
  const c = { A: "var(--sev-low)", B: "var(--sev-low)", C: "var(--sev-medium)", D: "var(--sev-high)", E: "var(--sev-critical)", F: "var(--sev-critical)" }[grade];
  return <span style={{ display: "inline-flex", alignItems: "center", justifyContent: "center", width: size, height: size,
    borderRadius: "var(--radius-s)", border: "1px solid " + c, color: c,
    fontFamily: "var(--font-mono)", fontWeight: 590, fontSize: size * 0.55 }}>{grade}</span>;
};

UI.Caps = ({ children, style }) =>
  <div style={{ fontFamily: "var(--font-mono)", fontSize: 12, fontWeight: 400, letterSpacing: "-0.02em",
    textTransform: "uppercase", color: "var(--text-2)", ...style }}>{children}</div>;

UI.Wordmark = ({ onClick, size = 15 }) =>
  <span onClick={onClick} style={{ display: "inline-flex", alignItems: "center", gap: 8, fontFamily: "var(--font-mono)", fontWeight: 510, fontSize: size, cursor: onClick ? "pointer" : "default", color: "#EF1735" }}>
    <img src="/assets/logo-a-blindspot.svg" style={{ width: size * 1.35, height: size * 1.35 }} alt="" />
    <span>red-team<span style={{ color: "var(--text-2)" }}>.tech</span></span></span>;

UI.SevDot = ({ level, style }) =>
  <span style={{ width: 8, height: 8, borderRadius: 99, background: "var(--sev-" + level + ")", display: "inline-block", flex: "none", ...style }} />;

UI.SevPill = ({ level, count, label }) =>
  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "3px 10px", borderRadius: 999,
    background: "var(--sev-" + level + "-bg)", color: "var(--sev-" + level + ")",
    fontFamily: "var(--font-mono)", fontSize: 12, fontWeight: 510 }}>
    <span style={{ width: 6, height: 6, borderRadius: 99, background: "var(--sev-" + level + ")" }} />
    {count != null ? count + " " : ""}{label || level}</span>;

UI.Conf = ({ verdict, short }) => {
  // три состояния оси уверенности (отдельной от severity): подтверждено / требует проверки / скорее ложное
  const V = {
    confirmed:  { icon: "✓", label: "подтверждено",     bg: "var(--confirm-bg)",   fg: "var(--confirm)",   tip: "Стратег подтвердил эксплуатируемость (REAL)", op: 1 },
    uncertain:  { icon: "⚠", label: "требует проверки", bg: "var(--uncertain-bg)", fg: "var(--uncertain)", tip: "Кандидат, нужна ручная проверка (UNCERTAIN)", op: 1 },
    likely_fp:  { icon: "⊘", label: "скорее ложное",    bg: "var(--bg-2)",         fg: "var(--text-3)",    tip: "Вероятно ложное срабатывание (LIKELY FP)", op: 0.85 },
  };
  const v = V[verdict] || V.uncertain;
  return <span title={v.tip}
    style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "3px " + (short ? 8 : 10) + "px",
    borderRadius: 999, background: v.bg, color: v.fg, opacity: v.op, fontFamily: "var(--font-mono)", fontSize: 12,
    fontWeight: 510, whiteSpace: "nowrap", cursor: "default" }}>
    {v.icon}{short ? "" : " " + v.label}</span>;
};

UI.Tag = ({ children }) =>
  <span style={{ padding: "2px 8px", borderRadius: "var(--radius-s)", border: "1px solid var(--border-1)",
    background: "var(--bg-2)", color: "var(--text-2)", fontFamily: "var(--font-mono)", fontSize: 11,
    fontWeight: 500, whiteSpace: "nowrap" }}>{children}</span>;

UI.Chip = ({ active, onClick, children }) => {
  const [h, setH] = React.useState(false);
  return <button onClick={onClick} onMouseEnter={() => setH(true)} onMouseLeave={() => setH(false)}
    style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "6px 14px", borderRadius: 999,
    cursor: "pointer", border: "1px solid " + (active ? "var(--border-2)" : h ? "var(--border-2)" : "var(--border-1)"),
    background: active ? "rgba(255,255,255,0.06)" : h ? "var(--bg-2)" : "transparent",
    color: active ? "var(--text-1)" : "var(--text-2)", fontFamily: "var(--font-ui)", fontSize: 13,
    fontWeight: 500, transition: "all var(--transition-fast)" }}>{children}</button>;
};

UI.Stage = ({ status, label, meta }) => {
  const icon = status === "done" ? "✓" : status === "active" ? "⟳" : "○";
  const color = status === "done" ? "var(--confirm)" : status === "active" ? "var(--accent)" : "var(--text-3)";
  return <div style={{ display: "flex", alignItems: "baseline", gap: 12, fontFamily: "var(--font-mono)", fontSize: 13.5, lineHeight: 2 }}>
    <span style={{ color, fontWeight: 590, width: 16, textAlign: "center", flex: "none", display: "inline-block",
      animation: status === "active" ? "rt-spin 1.6s linear infinite" : "none" }}>{icon}</span>
    <span style={{ color: status === "pending" ? "var(--text-3)" : "var(--text-1)", flex: 1 }}>{label}</span>
    {meta ? <span style={{ color: "var(--text-2)" }}>{meta}</span> : null}
  </div>;
};

UI.Progress = ({ value, eta }) =>
  <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
    <div style={{ flex: 1, height: 6, borderRadius: 99, background: "var(--bg-2)", overflow: "hidden" }}>
      <div style={{ width: value + "%", height: "100%", borderRadius: 99, background: "var(--accent)", transition: "width 0.4s cubic-bezier(0.4,0,0.2,1)" }} />
    </div>
    <span style={{ fontFamily: "var(--font-mono)", fontSize: 13, fontWeight: 510, minWidth: 40, textAlign: "right" }}>{Math.round(value)}%</span>
    {eta ? <span style={{ fontFamily: "var(--font-mono)", fontSize: 12.5, color: "var(--text-3)" }}>{eta}</span> : null}
  </div>;

UI.Toggle = ({ on, onClick, disabled }) =>
  <button onClick={disabled ? undefined : onClick} disabled={disabled} aria-pressed={!!on}
    style={{ width: 38, height: 22, borderRadius: 999, flex: "none", padding: 2, cursor: disabled ? "not-allowed" : "pointer",
      border: "1px solid " + (on ? "var(--accent)" : "var(--border-2)"),
      background: on ? "var(--accent)" : "var(--bg-2)", opacity: disabled ? 0.5 : 1,
      transition: "all var(--transition-fast)", position: "relative" }}>
    <span style={{ display: "block", width: 16, height: 16, borderRadius: 99, background: "#fff",
      transform: on ? "translateX(16px)" : "translateX(0)", transition: "transform var(--transition-fast)" }} /></button>;

// Счётчик строк кода → тут же собирает цену. run=true запускает анимацию счёта.
UI.LocMeter = ({ lines, files, label = "строк кода в репозитории", price, priceNote, run }) => {
  const [n, setN] = React.useState(run ? 0 : lines);
  React.useEffect(() => {
    if (!run) { setN(lines); return; }
    const t0 = performance.now(), dur = 900; let raf;
    const tick = t => { const p = Math.min(1, (t - t0) / dur); setN(Math.round(lines * (1 - Math.pow(1 - p, 3)))); if (p < 1) raf = requestAnimationFrame(tick); };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [lines, run]);
  return (
    <div style={{ display: "flex", alignItems: "stretch", background: "var(--bg-2)",
      border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)", overflow: "hidden" }}>
      <div style={{ flex: 1, padding: "14px 18px" }}>
        <UI.Caps>{label}</UI.Caps>
        <div style={{ display: "flex", alignItems: "baseline", gap: 10, marginTop: 8 }}>
          <span style={{ font: "400 26px var(--font-mono)", letterSpacing: "-0.03em", color: "var(--text-1)", fontVariantNumeric: "tabular-nums" }}>{n.toLocaleString("ru-RU")}</span>
          {files ? <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)" }}>в {files} файлах</span> : null}
        </div>
      </div>
      {price != null ? (
        <div style={{ padding: "14px 18px", borderLeft: "1px solid var(--border-1)", minWidth: 148 }}>
          <UI.Caps>к оплате</UI.Caps>
          <div style={{ font: "400 26px var(--font-mono)", letterSpacing: "-0.03em", marginTop: 8,
            color: price ? "var(--text-1)" : "var(--confirm)", fontVariantNumeric: "tabular-nums" }}>
            {price ? (price / 100).toLocaleString("ru-RU") + " ₽" : "бесплатно"}</div>
          {priceNote ? <div style={{ font: "11px var(--font-mono)", color: "var(--text-3)", marginTop: 5 }}>{priceNote}</div> : null}
        </div>
      ) : null}
    </div>
  );
};

// Навигация авторизованной зоны (как parts.jsx Nav): разделы + баланс + Новый скан.
UI.AuthNav = ({ go, active, user }) => {
  const mob = UI.useIsMobile(760);
  const items = [["repos", "Мои репозитории"], ["blackbox", "Black-box"], ["ledger", "Расходы"], ["profile", "Профиль"]];
  if (user?.is_admin) items.push(["admin", "Админ"]);
  const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";
  return (
    <div style={{ display: "flex", alignItems: "center", gap: mob ? 10 : 18, padding: mob ? "0 14px" : "0 32px", height: 60,
      borderBottom: "1px solid var(--border-1)", background: "rgba(8,9,10,0.86)", backdropFilter: "blur(12px)",
      position: "sticky", top: 0, zIndex: 20 }}>
      <UI.Wordmark onClick={() => go("repos")} size={15} />
      <div style={{ display: "flex", gap: 2, overflowX: mob ? "auto" : "visible", minWidth: 0,
        scrollbarWidth: "none", msOverflowStyle: "none" }}>
        {items.map(([k, label]) => {
          const on = active === k;
          return (
            <button key={k} onClick={() => go(k)}
              style={{ padding: "7px 12px", border: "none", cursor: "pointer", borderRadius: "var(--radius-m)",
                background: on ? "rgba(255,255,255,0.06)" : "transparent", color: on ? "var(--text-1)" : "var(--text-2)",
                font: (on ? 510 : 400) + " 13.5px var(--font-ui)", whiteSpace: "nowrap", transition: "all var(--transition-fast)" }}>{label}</button>
          );
        })}
      </div>
      <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: mob ? 8 : 12, flex: "none" }}>
        <button onClick={() => go("billing")}
          style={{ background: "transparent", border: "none", cursor: "pointer", padding: 0,
            font: "12.5px var(--font-mono)", color: "var(--text-2)", whiteSpace: "nowrap" }}>
          {mob ? "" : "баланс "}<span style={{ color: "var(--text-1)" }}>{rub(user?.balance_kopecks || 0)}</span></button>
        {!mob ? <UI.Button variant="secondary" size="sm" onClick={() => go("account")}>Новый скан</UI.Button> : null}
        <UI.Button size="sm" onClick={() => go("logout")}
          style={{ background: "var(--accent)", color: "#fff", border: "1px solid transparent" }}>Выйти</UI.Button>
      </div>
    </div>
  );
};

// Спарклайн: компактный SVG-тренд по массиву чисел (напр. находки за сканы во времени).
// values[0] — самое старое. Точки + линия + заливка; последняя точка выделена.
UI.Sparkline = ({ values = [], width = 132, height = 34, color = "var(--accent)", strokeWidth = 1.6 }) => {
  const v = values.filter(x => typeof x === "number" && isFinite(x));
  if (v.length < 2) return null;
  const pad = 3, w = width - pad * 2, h = height - pad * 2;
  const max = Math.max(...v), min = Math.min(...v), span = max - min || 1;
  const x = i => pad + (v.length === 1 ? w / 2 : (i / (v.length - 1)) * w);
  const y = val => pad + h - ((val - min) / span) * h;
  const pts = v.map((val, i) => [x(i), y(val)]);
  const line = pts.map(([px, py]) => px.toFixed(1) + "," + py.toFixed(1)).join(" ");
  const area = `${pad},${pad + h} ${line} ${(pad + w).toFixed(1)},${pad + h}`;
  const [lx, ly] = pts[pts.length - 1];
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} style={{ display: "block", overflow: "visible" }}>
      <polygon points={area} fill={color} opacity="0.10" />
      <polyline points={line} fill="none" stroke={color} strokeWidth={strokeWidth} strokeLinejoin="round" strokeLinecap="round" opacity="0.85" />
      <circle cx={lx} cy={ly} r={2.6} fill={color} />
    </svg>
  );
};

UI.Live = ({ label = "live" }) =>
  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "2px 9px", borderRadius: 999,
    background: "var(--sev-critical-bg, rgba(235,87,87,0.12))", color: "var(--accent)",
    font: "510 11px var(--font-mono)", letterSpacing: "-0.01em", textTransform: "uppercase" }}>
    <span style={{ width: 6, height: 6, borderRadius: 99, background: "var(--accent)",
      animation: "rt-pulse 1.6s ease-in-out infinite" }} />{label}</span>;

// Account-чип для правой части TopNav: клик на email → кабинет, на баланс → пополнение.
UI.AccountChip = ({ user, onAccount, onBilling }) =>
  <span style={{ font: "510 13px var(--font-mono)", color: "var(--text-2)" }}>
    <a href="#" onClick={e => { e.preventDefault(); onAccount && onAccount(); }}
      style={{ color: "var(--text-2)" }} title="В кабинет">{user?.email}</a>
    {" · "}
    <a href="#" onClick={e => { e.preventDefault(); onBilling && onBilling(); }}
      style={{ color: "var(--text-1)" }} title="Пополнить баланс">{((user?.balance_kopecks || 0) / 100).toLocaleString("ru-RU")} ₽</a>
  </span>;

UI.TopNav = ({ onHome, right }) => {
  const mob = UI.useIsMobile(680);
  return (
    <div style={{ display: "flex", alignItems: "center", gap: mob ? 8 : 16, padding: mob ? "0 14px" : "0 32px", height: 56,
      borderBottom: "1px solid var(--border-1)", background: "rgba(11,15,20,0.85)", backdropFilter: "blur(12px)",
      position: "sticky", top: 0, zIndex: 10 }}>
      <UI.Wordmark onClick={onHome} />
      <div style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 8 }}>{right}</div>
    </div>
  );
};

// ── Тосты: лёгкая шина событий + хост. Вызов из любого места: UI.toast("Скопировано") ──
const _toastBus = [];                                  // подписчики (обычно один хост)
let _toastSeq = 0;
UI.toast = (message, kind = "ok") => {                 // kind: "ok" | "err" | "info"
  const t = { id: ++_toastSeq, message, kind };
  _toastBus.forEach(fn => fn(t));
  return t.id;
};
UI.ToastHost = () => {
  const [items, setItems] = React.useState([]);
  React.useEffect(() => {
    const push = t => {
      setItems(list => [...list, t]);
      setTimeout(() => setItems(list => list.filter(x => x.id !== t.id)), t.kind === "err" ? 5200 : 3400);
    };
    _toastBus.push(push);
    return () => { const i = _toastBus.indexOf(push); if (i >= 0) _toastBus.splice(i, 1); };
  }, []);
  const C = { ok: "var(--confirm)", err: "var(--sev-critical)", info: "var(--text-1)" };
  const ICON = { ok: "✓", err: "✕", info: "→" };
  return (
    <div style={{ position: "fixed", left: "50%", bottom: 24, transform: "translateX(-50%)", zIndex: 9999,
      display: "flex", flexDirection: "column", gap: 8, alignItems: "center", pointerEvents: "none", width: "min(92vw, 420px)" }}>
      {items.map(t => (
        <div key={t.id} onClick={() => setItems(list => list.filter(x => x.id !== t.id))}
          style={{ pointerEvents: "auto", cursor: "pointer", display: "flex", alignItems: "center", gap: 10,
            padding: "11px 16px", borderRadius: "var(--radius-m)", maxWidth: "100%",
            background: "var(--bg-2)", border: "1px solid var(--border-2)", boxShadow: "0 12px 32px rgba(0,0,0,0.44)",
            font: "13px/1.4 var(--font-ui)", color: "var(--text-1)", animation: "rt-up 0.24s ease-out" }}>
          <span style={{ color: C[t.kind] || C.info, fontWeight: 600, flex: "none" }}>{ICON[t.kind] || ICON.info}</span>
          <span>{t.message}</span>
        </div>
      ))}
    </div>
  );
};
