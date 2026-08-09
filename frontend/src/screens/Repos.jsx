// Мои репозитории (S7) — грид карточек по дизайн-системе: grade, открытые находки,
// статус монитора, число функций. Клик по карточке → карточка репо. Панель подключения из GitHub.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";

export default function Repos({ onHome, onScanRepo, onOpenRepo, onBlackBox }) {
  const { TopNav, Card, Button, Caps, Grade } = UI;
  const [connected, setConnected] = React.useState([]);
  const [ghRepos, setGhRepos] = React.useState(null);   // null=не грузили
  const [ghErr, setGhErr] = React.useState("");
  const [scanMap, setScanMap] = React.useState({});     // full_name → {grade, open, loc}
  const [langMap, setLangMap] = React.useState({});     // full_name → язык
  const [panel, setPanel] = React.useState(false);
  const [msg, setMsg] = React.useState("");

  const load = async () => {
    try {
      const conn = await api.connectedRepos();
      setConnected(conn);
      const scans = await api.listScans();
      const m = {};
      for (const s of scans) {
        const key = (s.repo_url || "").replace(/^https?:\/\//, "").replace(/^github\.com\//, "");
        // берём последний (самый свежий id) скан на каждый репо
        if (!m[key]) m[key] = { grade: s.grade, open: s.findings_count, loc: s.loc };
      }
      setScanMap(m);
    } catch {}
  };
  React.useEffect(() => { load(); loadGithub(); }, []);

  const loadGithub = async () => {
    setGhErr("");
    try {
      const d = await api.githubRepos();
      setGhRepos(d.repos || []);
      const lm = {}; (d.repos || []).forEach(g => { if (g.language) lm[g.full_name] = g.language; });
      setLangMap(lm);
    } catch (e) { setGhErr(e.status === 400 ? "github" : (e.message || "Ошибка GitHub")); setGhRepos([]); }
  };

  const connect = async (full_name) => { await api.connectRepo(full_name); setMsg(`Подключён ${full_name}`); load(); };

  const totalLines = connected.reduce((s, r) => {
    const sc = scanMap[r.full_name]; return s + (sc?.loc || 0);
  }, 0);
  const monitoringOn = connected.some(r => r.monitoring);

  return (
    <div>
      <TopNav onHome={onHome} right={<Button variant="ghost" size="sm" onClick={onHome}>← Кабинет</Button>} />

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
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
              <Caps style={{ flex: 1 }}>Доступно через GitHub</Caps>
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>право только на чтение</span>
            </div>
            <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginBottom: 14 }}>
              Подключи репозиторий — потом можно запускать сканы и включать функции на него.</div>
            {ghErr === "github" ? (
              <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)" }}>
                GitHub не подключён. <a href="/auth/github" style={{ color: "var(--accent)" }}>Продолжить с GitHub →</a></div>
            ) : ghErr ? <div style={{ color: "var(--accent)", font: "13px var(--font-ui)" }}>{ghErr}</div>
            : ghRepos === null ? <div style={{ color: "var(--text-3)", font: "13px var(--font-ui)" }}>Загрузка списка…</div>
            : (
              <div style={{ display: "flex", flexDirection: "column", maxHeight: 360, overflowY: "auto" }}>
                {ghRepos.map((g, i) => {
                  const conn = connected.some(c => c.full_name === g.full_name);
                  return (
                    <div key={g.full_name} style={{ display: "flex", alignItems: "center", gap: 14, padding: "12px 0",
                      borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                      <span style={{ flex: 1, minWidth: 0 }}>
                        <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)" }}>{g.full_name}</span>
                        {g.private ? <span style={{ font: "10.5px var(--font-mono)", color: "var(--text-3)",
                          border: "1px solid var(--border-1)", borderRadius: 3, padding: "1px 5px", marginLeft: 8 }}>private</span> : null}
                        {g.language ? <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>{g.language}</div> : null}
                      </span>
                      {conn ? <span style={{ font: "12px var(--font-mono)", color: "var(--confirm)", flex: "none" }}>подключён</span>
                        : <Button size="sm" variant="secondary" onClick={() => connect(g.full_name)}>Подключить</Button>}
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
            <Button style={{ marginTop: 16 }} onClick={() => setPanel(true)}>Подключить из GitHub</Button>
          </Card>
        ) : (
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 14 }}>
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
