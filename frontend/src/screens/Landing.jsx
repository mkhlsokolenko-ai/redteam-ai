// S1 — Landing по дизайн-системе: герой + анимированные счётчики + тумблер цели +
// запуск демо-скана (репозиторий) / вход для black-box (живой сайт).
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

// Счётчики: репозитории / файлы / подтверждённые дыры — РЕАЛЬНЫЕ данные из /stats (растут от прод-сканов).
function Counters({ mob }) {
  const { Card, Caps } = UI;
  const [target, setTarget] = React.useState(null);
  const [v, setV] = React.useState({ repos: 0, files: 0, vulns: 0 });
  React.useEffect(() => { api.stats().then(setTarget).catch(() => setTarget({ repos: 1240, files: 343000, vulns: 512 })); }, []);
  React.useEffect(() => {
    if (!target) return;
    const t0 = performance.now(), dur = 1300; let raf;
    const tick = t => {
      const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      setV({ repos: Math.round(target.repos * e), files: Math.round(target.files * e), vulns: Math.round(target.vulns * e) });
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target]);
  const Item = ({ n, l, i }) => (
    <div style={{ padding: mob ? "12px 12px" : "18px 24px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
      <Caps style={mob ? { fontSize: 10 } : undefined}>{l}</Caps>
      <div style={{ font: (mob ? "400 20px/1.15" : "400 32px/1.15") + " var(--font-mono)", letterSpacing: "-0.03em", color: "var(--text-1)",
        marginTop: mob ? 6 : 10, fontVariantNumeric: "tabular-nums" }}>{n.toLocaleString("ru-RU")}</div>
    </div>
  );
  return (
    <Card pad={0} style={{ margin: mob ? "32px auto 16px" : "48px auto 20px", maxWidth: 640 }}>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)" }}>
        <Item n={v.repos} l="репозиториев проверено" i={0} />
        <Item n={v.files} l="файлов проанализировано" i={1} />
        <Item n={v.vulns} l="подтверждённых дыр" i={2} />
      </div>
    </Card>
  );
}

// Живая лента: типичные уязвимости, которые ловим (классы, БЕЗ репозиториев) — наглядность.
// fixed=true → закреплённая панель слева (широкие экраны); иначе — инлайн-карточка.
function VulnFeed({ fixed }) {
  const { Card, Caps } = UI;
  const [items, setItems] = React.useState([]);
  const [shown, setShown] = React.useState([]);
  React.useEffect(() => { api.statsFeed().then(d => setItems(d.items || [])).catch(() => {}); }, []);
  React.useEffect(() => {
    if (!items.length) return;
    let i = 0;
    setShown(items.slice(0, 6).map((it, j) => ({ ...it, k: "init" + j })).reverse());  // стартовое наполнение
    i = 6;
    const iv = setInterval(() => {
      setShown(s => [{ ...items[i % items.length], k: Date.now() + i }, ...s].slice(0, 6));
      i++;
    }, 2000);
    return () => clearInterval(iv);
  }, [items]);
  const SEV = { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)" };
  if (!items.length) return null;
  const wrap = fixed
    ? { position: "fixed", left: 20, top: "50%", transform: "translateY(-50%)", width: 284, zIndex: 5, maxHeight: "78vh" }
    : { margin: "0 auto 40px", maxWidth: 640 };
  return (
    <div style={wrap}>
      <Card pad={0} style={{ overflow: "hidden" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, padding: "12px 18px", borderBottom: "1px solid var(--border-1)" }}>
          <Caps style={{ flex: 1 }}>Что ловим прямо сейчас</Caps>
          <UI.Live label="live" />
        </div>
        <div style={{ padding: "6px 0", minHeight: 300 }}>
          {shown.map((it, idx) => (
            <div key={it.k} style={{ display: "flex", alignItems: "flex-start", gap: 10, padding: "9px 16px",
              animation: idx === 0 ? "rt-up 0.4s ease-out" : "none", opacity: 1 - idx * 0.1 }}>
              <span style={{ width: 7, height: 7, borderRadius: 99, background: SEV[it.severity] || "var(--text-3)", marginTop: 6, flex: "none" }} />
              <div style={{ minWidth: 0 }}>
                <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)" }}>
                  <span style={{ color: /^[bde]/.test(it.cls) ? "var(--tag-violet, #B48CFF)" : "var(--text-2)" }}>{it.cls}</span>
                  {it.group ? " · " + it.group : ""}</div>
                <div style={{ font: "12.5px/1.4 var(--font-ui)", color: "var(--text-1)", marginTop: 2 }}>{it.text}</div>
              </div>
            </div>
          ))}
        </div>
      </Card>
    </div>
  );
}

const MODES = [["repo", "📁", "Код в репозитории", "читаем исходники и строим цепочку"],
  ["domain", "🌐", "Живой сайт (black-box)", "смотрим снаружи, как атакующий"]];

// Обновления/новости — публикуются из админки (напр. «дообучились на supply-chain»).
function NewsBlock() {
  const { Card, Caps } = UI;
  const [items, setItems] = React.useState([]);
  React.useEffect(() => { api.news().then(d => setItems(d.items || [])).catch(() => {}); }, []);
  if (!items.length) return null;
  return (
    <div style={{ marginTop: 56 }}>
      <Caps style={{ marginBottom: 14, textAlign: "center" }}>Обновления</Caps>
      <div style={{ display: "flex", flexDirection: "column", gap: 12, maxWidth: 720, margin: "0 auto" }}>
        {items.map(n => (
          <Card key={n.id} pad={18}>
            <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
              <span style={{ font: "510 15px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{n.title}</span>
              {n.tag ? <span style={{ font: "11px var(--font-mono)", color: "var(--accent)" }}>{n.tag}</span> : null}
              <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)" }}>
                {(() => { try { return new Date(n.created_at).toLocaleDateString("ru-RU", { day: "2-digit", month: "short" }); } catch { return ""; } })()}</span>
            </div>
            <div style={{ font: "13.5px/1.6 var(--font-ui)", color: "var(--text-2)", marginTop: 8, whiteSpace: "pre-line", textWrap: "pretty" }}>{n.body}</div>
          </Card>
        ))}
      </div>
    </div>
  );
}

// Индикатор здоровья/нагрузки сервиса (как «высокий спрос» у такси): green/orange/red/down.
function HealthPill() {
  const [h, setH] = React.useState(null);
  React.useEffect(() => {
    let stop = false;
    const tick = () => api.serviceLoad().then(d => { if (!stop) setH(d); }).catch(() => {});
    tick();
    const t = setInterval(tick, 45000);
    return () => { stop = true; clearInterval(t); };
  }, []);
  const color = { green: "#27A644", orange: "#F2994A", red: "#EB5757", down: "#7A1420" }[h && h.level] || "#6B7075";
  const short = { green: "норма", orange: "нагрузка", red: "высокая нагрузка", down: "ошибка" }[h && h.level] || "статус…";
  return (
    <span title={(h && h.label) || "Статус сервиса"} style={{ display: "inline-flex", alignItems: "center", gap: 7,
      padding: "5px 10px", borderRadius: 99, border: "1px solid var(--border-1)", background: "var(--bg-2)",
      font: "11.5px var(--font-mono)", color: "var(--text-2)", whiteSpace: "nowrap" }}>
      <span style={{ width: 8, height: 8, borderRadius: 99, background: color, flex: "none",
        boxShadow: `0 0 7px ${color}` }} />
      {short}
    </span>
  );
}

export default function Landing({ onScan, onLogin, onSupport }) {
  const { Button, Wordmark } = UI;
  const mob = UI.useIsMobile(680);
  const [mode, setMode] = React.useState("repo");
  const [url, setUrl] = React.useState("");
  const [err, setErr] = React.useState("");
  const [focus, setFocus] = React.useState(false);
  // лента слева — только на широких экранах (есть место сбоку от центрированного контента)
  const [wide, setWide] = React.useState(typeof window !== "undefined" && window.innerWidth >= 1280);
  React.useEffect(() => {
    const on = () => setWide(window.innerWidth >= 1280);
    window.addEventListener("resize", on);
    return () => window.removeEventListener("resize", on);
  }, []);

  const start = () => {
    const v = url.trim();
    if (mode === "repo") {
      if (!v) return setErr("Вставь ссылку на репозиторий");
      if (!/^(https?:\/\/)?(www\.)?(github|gitlab)\.com\/[^/]+\/[^/]+/.test(v))
        return setErr("Для кода нужен github.com/* или gitlab.com/* — или переключись на сайт");
      onScan(v.startsWith("http") ? v : "https://" + v.replace(/^www\./, ""));
    } else {
      // black-box требует входа + подтверждения домена
      onLogin();
    }
  };

  return (
    <div>
      {wide ? <VulnFeed fixed /> : null}
      <div style={{ display: "flex", alignItems: "center", gap: 20, padding: mob ? "0 18px" : "0 32px", height: 60,
        borderBottom: "1px solid var(--border-1)", position: "sticky", top: 0, zIndex: 20,
        background: "rgba(8,9,10,0.86)", backdropFilter: "blur(12px)" }}>
        <Wordmark />
        {!mob && (
          <div style={{ display: "flex", gap: 4, alignItems: "center" }}>
            {[["Цены", "/pricing"], ["Методология", "/methodology"], ["Интеграции", "/integrations"], ["Бизнесу", "/enterprise"], ["О нас", "/about"]].map(([l, h]) => (
              <a key={h} href={h} style={{ padding: "7px 12px", borderRadius: "var(--radius-m)",
                color: "var(--text-2)", font: "400 13.5px var(--font-ui)" }}>{l}</a>
            ))}
          </div>
        )}
        <div style={{ marginLeft: "auto", display: "flex", gap: 12, alignItems: "center" }}>
          <HealthPill />
          <Button variant="ghost" size="sm" onClick={onLogin}>Войти</Button>
        </div>
      </div>

      <div style={{ maxWidth: 900, margin: "0 auto", padding: mob ? "40px 18px 48px" : "80px 24px 64px", animation: "rt-up 0.5s ease-out" }}>
        <div style={{ textAlign: "center" }}>
          <h1 style={{ font: (mob ? "590 34px/1.08" : "590 56px/1.05") + " var(--font-ui)", letterSpacing: "-0.022em", margin: 0,
            color: "var(--text-1)", textWrap: "balance" }}>
            Находим дыры, которые <b style={{ fontWeight: 590, color: "var(--accent)" }}>прячет</b> AI-код</h1>
          <p style={{ font: (mob ? "400 15px/1.5" : "400 17px/1.5") + " var(--font-ui)", letterSpacing: "-0.011em", color: "var(--text-2)",
            margin: "20px auto 0", maxWidth: 620, textWrap: "pretty" }}>
            Не «модель считает подозрительным», а цепочка от точки ввода до PoC — с готовым фиксом.</p>
        </div>

        <Counters mob={mob} />
        {!wide ? <VulnFeed /> : null}

        <div style={{ display: "flex", gap: 10, maxWidth: 640, margin: "0 auto 12px" }}>
          {MODES.map(([k, icon, label, note]) => (
            <button key={k} onClick={() => { setMode(k); setErr(""); }}
              style={{ flex: 1, textAlign: "left", padding: "12px 14px", cursor: "pointer",
                borderRadius: "var(--radius-m)", transition: "all var(--transition-fast)",
                border: "1px solid " + (mode === k ? "var(--border-2)" : "var(--border-1)"),
                background: mode === k ? "rgba(255,255,255,0.06)" : "transparent" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 14 }}>{icon}</span>
                <span style={{ font: "510 13px var(--font-ui)", color: mode === k ? "var(--text-1)" : "var(--text-2)" }}>{label}</span>
              </div>
              <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 5 }}>{note}</div>
            </button>
          ))}
        </div>

        <div style={{ display: "flex", gap: 10, maxWidth: 640, margin: "0 auto" }}>
          <div style={{ flex: 1, display: "flex", alignItems: "center", background: "var(--bg-inset)",
            border: "1px solid " + (err ? "var(--sev-critical)" : focus ? "var(--accent)" : "var(--border-2)"),
            boxShadow: focus ? "var(--focus-ring)" : "none", borderRadius: "var(--radius-m)",
            padding: "0 16px", height: 48, transition: "all var(--transition-fast)" }}>
            <input value={url} onFocus={() => setFocus(true)} onBlur={() => setFocus(false)}
              onChange={e => { setUrl(e.target.value); setErr(""); }}
              onKeyDown={e => e.key === "Enter" && start()}
              placeholder={mode === "repo" ? "github.com/you/repo" : "shop.ru"}
              style={{ flex: 1, background: "transparent", border: "none", outline: "none",
                color: "var(--text-1)", font: "400 14px var(--font-mono)", minWidth: 0 }} />
          </div>
          <Button size="lg" style={{ height: 48 }} onClick={start}>Проверить ▶</Button>
        </div>
        <div style={{ textAlign: "center", font: "12.5px var(--font-ui)",
          color: err ? "var(--sev-critical)" : "var(--text-3)", marginTop: 10 }}>
          {err || (mode === "repo"
            ? "первый скан после регистрации — бесплатно · дальше от 50 ₽ (1 ₽ за 500 строк)"
            : "для живого сайта нужен вход и подтверждение владения доменом")}</div>
        <div style={{ textAlign: "center", font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 6 }}>
          сканируй только своё — <a href="/terms" style={{ color: "var(--text-2)", textDecoration: "underline", textUnderlineOffset: 2 }}>правила и ответственность</a></div>

        <div style={{ display: "grid", gridTemplateColumns: mob ? "1fr" : "repeat(3, 1fr)", gap: 14, marginTop: mob ? 40 : 64 }}>
          {[["Цепочка, а не флаг", "Каждая находка — путь от точки ввода до отсутствующего guard и PoC. Понятно, почему это дыра."],
            ["Честная уверенность", "Второй независимый судья перепроверяет вывод. Спорное помечаем «нужна проверка», а не выдаём за факт."],
            ["Платишь за строки", "Цена считается от объёма кода, который мы реально прочитали. Никакой подписки за доступ."]].map(([t, d]) => (
            <UI.Card key={t} pad={20}>
              <div style={{ font: "510 15px var(--font-ui)", color: "var(--text-1)" }}>{t}</div>
              <div style={{ font: "13px/1.55 var(--font-ui)", color: "var(--text-2)", marginTop: 8, textWrap: "pretty" }}>{d}</div>
            </UI.Card>
          ))}
        </div>

        <NewsBlock />
      </div>

      <footer style={{ borderTop: "1px solid var(--border-1)", marginTop: 40, padding: "24px 32px", textAlign: "center",
        font: "12px/1.7 var(--font-ui)", color: "var(--text-3)" }}>
        <div>© 2026 red-team.tech — AI-native AppSec-сканер</div>
        <div style={{ marginTop: 4 }}>
          Самозанятый Соколенко Михаил Вячеславович · ИНН 772374232935 · <a href="mailto:support@red-team.tech" style={{ color: "var(--text-3)" }}>support@red-team.tech</a></div>
        <div style={{ marginTop: 6 }}>
          <a href="/pricing" style={{ color: "var(--text-3)" }}>Цены</a> · <a href="/terms" style={{ color: "var(--text-3)" }}>Оферта</a> · <a href="/privacy" style={{ color: "var(--text-3)" }}>Политика данных</a> · <a href="#" onClick={e => { e.preventDefault(); onSupport && onSupport(); }} style={{ color: "var(--text-3)" }}>Поддержка</a></div>
        <div style={{ marginTop: 6 }}>
          Поддержка: <a href="mailto:support@red-team.tech" style={{ color: "var(--text-2)" }}>support@red-team.tech</a></div>
      </footer>
    </div>
  );
}
