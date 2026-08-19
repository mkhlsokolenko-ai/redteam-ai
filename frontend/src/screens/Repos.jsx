// Мои репозитории (S7) — грид карточек по дизайн-системе: grade, открытые находки,
// статус монитора, число функций. Клик по карточке → карточка репо. Панель подключения из GitHub.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";

// Мини-тренд открытых находок по репо (хронологич. ряд по сканам). Тренд вниз = зелёный (стало
// безопаснее), вверх = красный. Без осей/подписей — компактный индикатор на карточке.
function Sparkline({ values, w = 76, h = 22 }) {
  if (!values || values.length < 2) return null;
  const max = Math.max(...values), min = Math.min(...values), span = (max - min) || 1;
  const step = w / (values.length - 1);
  const pts = values.map((v, i) =>
    `${(i * step).toFixed(1)},${(h - 3 - ((v - min) / span) * (h - 6)).toFixed(1)}`).join(" ");
  const down = values[values.length - 1] <= values[0];      // меньше дыр к концу = хорошо
  const col = down ? "var(--confirm)" : "var(--sev-critical)";
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} style={{ display: "block", flex: "none" }} aria-hidden="true">
      <polyline points={pts} fill="none" stroke={col} strokeWidth="1.5" strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}

export default function Repos({ user, go, onHome, onScanRepo, onOpenRepo, onBlackBox }) {
  const { AuthNav, Card, Button, Caps, Grade } = UI;
  const mob = UI.useIsMobile(760);
  const [connected, setConnected] = React.useState([]);
  const [ghRepos, setGhRepos] = React.useState(null);   // null=не грузили
  const [ghErr, setGhErr] = React.useState("");
  const [scanMap, setScanMap] = React.useState({});     // full_name → {grade, open, loc}
  const [histMap, setHistMap] = React.useState({});     // full_name → [open,...] хронологич. (sparkline)
  const [langMap, setLangMap] = React.useState({});     // full_name → язык
  const [panel, setPanel] = React.useState(false);
  const [msg, setMsg] = React.useState("");
  const [manual, setManual] = React.useState("");       // ручное добавление по ссылке
  const [manualErr, setManualErr] = React.useState("");

  // owner/repo из любой формы: github.com/owner/repo, https://…, или owner/repo
  const parseFullName = (v) => {
    const m = v.trim().replace(/^https?:\/\//, "").replace(/^www\./, "")
      .replace(/^github\.com\//, "").replace(/\.git$/, "").replace(/\/$/, "")
      .match(/^([^/\s]+)\/([^/\s]+)/);
    return m ? `${m[1]}/${m[2]}` : null;
  };
  const addManual = async () => {
    const fn = parseFullName(manual);
    if (!fn) { setManualErr("Формат: github.com/owner/repo"); return; }
    setManualErr("");
    try { await api.connectRepo(fn); setManual(""); setMsg(`Подключён ${fn}`); load(); }
    catch (e) { setManualErr(e.message || "Не удалось подключить"); }
  };

  const load = async () => {
    try {
      const conn = await api.connectedRepos();
      setConnected(conn);
      const scans = await api.listScans();
      const m = {}, hraw = {};
      for (const s of scans) {
        const key = (s.repo_url || "").replace(/^https?:\/\//, "").replace(/^github\.com\//, "");
        // берём последний (самый свежий id) скан на каждый репо
        if (!m[key]) m[key] = { grade: s.grade, open: s.findings_count, loc: s.loc };
        (hraw[key] || (hraw[key] = [])).push({ id: s.id, open: s.findings_count || 0 });
      }
      const h = {};                                          // хронологич. ряд (последние 10 сканов)
      for (const k in hraw) h[k] = hraw[k].sort((a, b) => a.id - b.id).slice(-10).map(x => x.open);
      setScanMap(m); setHistMap(h);
    } catch {}
  };
  React.useEffect(() => { load(); loadGithub(); }, []);

  const loadGithub = async () => {
    setGhErr("");
    const merged = [];
    if (user?.github_login) {                                // GitHub-репо (если вход через GitHub)
      try { (await api.githubRepos()).repos?.forEach(r => merged.push({ ...r, provider: "github" })); }
      catch (e) { setGhErr(e.status === 400 ? "github" : (e.message || "Ошибка GitHub")); }
    }
    if (user?.gitlab_login) {                                // GitLab-проекты (если вход через GitLab)
      try { (await api.gitlabRepos()).repos?.forEach(r => merged.push({ ...r, provider: "gitlab" })); }
      catch { /* gitlab необязателен */ }
    }
    setGhRepos(merged);
    const lm = {}; merged.forEach(g => { if (g.language) lm[g.full_name] = g.language; });
    setLangMap(lm);
  };

  const connect = async (full_name, provider = "github") => { await api.connectRepo(full_name, provider); setMsg(`Подключён ${full_name}`); load(); };

  const totalLines = connected.reduce((s, r) => {
    const sc = scanMap[r.full_name]; return s + (sc?.loc || 0);
  }, 0);
  const monitoringOn = connected.some(r => r.monitoring);

  return (
    <div>
      <AuthNav go={go} active="repos" user={user} />

      {/* PageHead */}
      <div style={{ borderBottom: "1px solid var(--border-1)" }}>
        <div style={{ maxWidth: 1100, margin: "0 auto", padding: "22px 32px", display: "flex", alignItems: "center", gap: 16 }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <h2 style={{ font: "510 24px var(--font-ui)", letterSpacing: "-0.014em", margin: 0 }}>Мои репозитории</h2>
              {monitoringOn ? (
                <span style={{ display: "inline-flex", alignItems: "center", gap: 6, font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>
                  <span style={{ width: 6, height: 6, borderRadius: 99, background: "var(--confirm)" }} />монитор активен</span>
              ) : null}
            </div>
            <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)", marginTop: 4 }}>
              {connected.length} подключено{totalLines ? " · " + totalLines.toLocaleString("ru-RU") + " строк под наблюдением" : ""}</div>
          </div>
          <a href="#" onClick={e => { e.preventDefault(); onBlackBox && onBlackBox(); }}
            style={{ font: "13px var(--font-ui)", color: "var(--accent)" }}>🌐 Black-box</a>
          <Button variant="secondary" size="sm" onClick={() => setPanel(v => !v)}>
            {panel ? "Скрыть" : "Подключить репозиторий"}</Button>
        </div>
      </div>

      <div style={{ maxWidth: 1100, margin: "0 auto", padding: "24px 32px 56px", display: "flex", flexDirection: "column", gap: 20, animation: "rt-up 0.4s ease-out" }}>
        {msg ? <div style={{ font: "13px var(--font-mono)", color: "var(--confirm)" }}>✓ {msg}</div> : null}

        {/* Панель подключения из GitHub */}
        {panel ? (
          <Card pad={20} style={{ animation: "rt-up 0.3s ease-out" }}>
            {/* Ручное добавление по ссылке — работает при ЛЮБОМ входе (magic-link/Яндекс/GitHub) */}
            <Caps style={{ marginBottom: 8 }}>Добавить репозиторий по ссылке</Caps>
            <div style={{ display: "flex", gap: 10 }}>
              <input value={manual} onChange={e => { setManual(e.target.value); setManualErr(""); }}
                onKeyDown={e => e.key === "Enter" && addManual()} placeholder="github.com/owner/repo"
                style={{ flex: 1, background: "var(--bg-inset)", border: "1px solid var(--border-2)",
                  borderRadius: "var(--radius-m)", padding: "0 14px", height: 40, color: "var(--text-1)",
                  font: "13px var(--font-mono)", outline: "none" }} />
              <Button onClick={addManual}>Подключить</Button>
            </div>
            {manualErr ? <div style={{ color: "var(--sev-critical)", font: "12.5px var(--font-ui)", marginTop: 8 }}>{manualErr}</div> : null}
            <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 8 }}>
              Публичный GitHub-репозиторий. Токен не нужен — вставь ссылку и подключай.</div>

            <div style={{ height: 1, background: "var(--border-1)", margin: "18px 0" }} />

            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
              <Caps style={{ flex: 1 }}>Или все репозитории через GitHub</Caps>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>право только на чтение</span>
            </div>
            <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginBottom: 14 }}>
              Подключишь GitHub — увидишь список всех своих репо (в т.ч. приватных) и подключишь в один клик.</div>
            {ghErr === "github" ? (
              <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)" }}>
                GitHub не подключён. <a href="/auth/github" style={{ color: "var(--accent)" }}>Продолжить с GitHub →</a></div>
            ) : ghErr ? <div style={{ color: "var(--accent)", font: "13px var(--font-ui)" }}>{ghErr}</div>
            : ghRepos === null ? <div style={{ color: "var(--text-3)", font: "13px var(--font-ui)" }}>Загрузка списка…</div>
            : (
              <div style={{ display: "flex", flexDirection: "column", maxHeight: 360, overflowY: "auto" }}>
                {ghRepos.map((g, i) => {
                  const prov = g.provider || "github";
                  const conn = connected.some(c => c.full_name === g.full_name && (c.provider || "github") === prov);
                  return (
                    <div key={prov + "/" + g.full_name} style={{ display: "flex", alignItems: "center", gap: 14, padding: "12px 0",
                      borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                      <span style={{ flex: 1, minWidth: 0 }}>
                        <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)" }}>{g.full_name}</span>
                        <span style={{ font: "10px var(--font-mono)", color: prov === "gitlab" ? "#FC6D26" : "var(--text-3)",
                          border: "1px solid var(--border-1)", borderRadius: 3, padding: "1px 5px", marginLeft: 8 }}>{prov}</span>
                        {g.private ? <span style={{ font: "10.5px var(--font-mono)", color: "var(--text-3)",
                          border: "1px solid var(--border-1)", borderRadius: 3, padding: "1px 5px", marginLeft: 6 }}>private</span> : null}
                        {g.language ? <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>{g.language}</div> : null}
                      </span>
                      {conn ? <span style={{ font: "12px var(--font-mono)", color: "var(--confirm)", flex: "none" }}>подключён</span>
                        : <Button size="sm" variant="secondary" onClick={() => connect(g.full_name, prov)}>Подключить</Button>}
                    </div>
                  );
                })}
                {!ghRepos.length ? <div style={{ font: "13px var(--font-ui)", color: "var(--text-3)" }}>Репозиториев не найдено.</div> : null}
              </div>
            )}
          </Card>
        ) : null}

        {/* Грид карточек подключённых репо */}
        {connected.length === 0 ? (
          <Card pad={32} style={{ textAlign: "center" }}>
            <div style={{ font: "14px var(--font-ui)", color: "var(--text-2)" }}>Пока нет подключённых репозиториев.</div>
            <div style={{ font: "12.5px var(--font-ui)", color: "var(--text-3)", marginTop: 6 }}>Вставь ссылку на публичный репо или подключи GitHub для авто-списка.</div>
            <Button style={{ marginTop: 16 }} onClick={() => setPanel(true)}>Подключить репозиторий</Button>
          </Card>
        ) : (
          <div style={{ display: "grid", gridTemplateColumns: mob ? "1fr" : "repeat(auto-fill, minmax(240px, 1fr))", gap: 14 }}>
            {connected.map(r => {
              const sc = scanMap[r.full_name] || {};
              const open = sc.open || 0;
              const funcs = (r.addons || []).length;
              const lang = langMap[r.full_name];
              const [owner, name] = r.full_name.split("/");
              return (
                <Card key={r.id} pad={20} onClick={() => onOpenRepo && onOpenRepo(r)}
                  style={{ display: "flex", flexDirection: "column", gap: 14, cursor: "pointer" }}
                  onMouseEnter={e => e.currentTarget.style.borderColor = "var(--border-2)"}
                  onMouseLeave={e => e.currentTarget.style.borderColor = "var(--border-1)"}>
                  <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ font: "13.5px var(--font-mono)", color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                        <span style={{ color: "var(--text-3)" }}>{owner}/</span>{name}</div>
                      <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 5 }}>
                        {lang ? lang + " · " : ""}{sc.loc ? (sc.loc / 1000).toFixed(1).replace(".", ",") + "k строк" : "ещё не сканирован"}</div>
                    </div>
                    {sc.grade ? <Grade grade={sc.grade} size={32} /> : (
                      <span style={{ font: "400 20px var(--font-mono)", color: "var(--text-3)" }}>—</span>)}
                  </div>
                  <div style={{ display: "flex", alignItems: "flex-end", gap: 12 }}>
                    <div style={{ flex: 1 }}>
                      <div style={{ font: "400 24px var(--font-mono)", letterSpacing: "-0.03em",
                        color: open ? "var(--sev-critical)" : sc.grade ? "var(--confirm)" : "var(--text-3)" }}>
                        {sc.grade ? open : "—"}</div>
                      <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 3 }}>
                        {sc.grade ? "открыто" : "нет сканов"}</div>
                    </div>
                    {(histMap[r.full_name] || []).length > 1 ? (
                      <div title="тренд открытых находок по последним сканам" style={{ alignSelf: "flex-end", paddingBottom: 2 }}>
                        <Sparkline values={histMap[r.full_name]} />
                      </div>
                    ) : null}
                    <button onClick={e => { e.stopPropagation(); onScanRepo("https://github.com/" + r.full_name); }}
                      style={{ background: "transparent", border: "1px solid var(--border-2)", borderRadius: "var(--radius-s)",
                        color: "var(--text-2)", font: "11.5px var(--font-mono)", padding: "4px 10px", cursor: "pointer", flex: "none" }}>
                      скан ▶</button>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, paddingTop: 12, borderTop: "1px solid var(--border-1)" }}>
                    <span style={{ display: "flex", alignItems: "center", gap: 6, flex: 1,
                      font: "11.5px var(--font-mono)", color: r.monitoring ? "var(--confirm)" : "var(--text-3)" }}>
                      <span style={{ width: 6, height: 6, borderRadius: 99, background: r.monitoring ? "var(--confirm)" : "var(--text-3)" }} />
                      {r.monitoring ? "МОНИТОР ВКЛ" : "МОНИТОР ВЫКЛ"}</span>
                    <span style={{ font: "11.5px var(--font-mono)", color: funcs ? "var(--text-2)" : "var(--text-3)" }}>
                      {funcs ? funcs + " функц." : "без функций"}</span>
                  </div>
                </Card>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
