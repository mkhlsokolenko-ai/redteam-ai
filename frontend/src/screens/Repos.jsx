// Мои репозитории (S7): подключение репо из GitHub + функции на каждом (карта ПДн, гейт, секрет-вахта…).
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

export default function Repos({ onHome, onScanRepo, onOpenRepo, onBlackBox }) {
  const { TopNav, Card, Button, Caps } = UI;
  const [connected, setConnected] = React.useState([]);
  const [catalog, setCatalog] = React.useState([]);
  const [ghRepos, setGhRepos] = React.useState(null);   // null=не грузили, []=нет github
  const [ghErr, setGhErr] = React.useState("");
  const [msg, setMsg] = React.useState("");

  const load = async () => {
    try { setConnected(await api.connectedRepos()); } catch {}
    try { setCatalog(await api.addonCatalog()); } catch {}
  };
  React.useEffect(() => { load(); loadGithub(); }, []);   // сразу показываем и подключённые, и все репо из GitHub

  const loadGithub = async () => {
    setGhErr("");
    try { const d = await api.githubRepos(); setGhRepos(d.repos || []); }
    catch (e) { setGhErr(e.status === 400 ? "github" : (e.message || "Ошибка GitHub")); setGhRepos([]); }
  };

  const connect = async (full_name) => { await api.connectRepo(full_name); load(); setMsg(`Подключён ${full_name}`); };
  const toggle = async (repoId, addonId, on) => {
    setMsg("");
    try { await api.toggleAddon(repoId, addonId, on); load(); }
    catch (e) {
      if (e.status === 402) { const d = e.data?.detail || {}; setMsg(`Нужно пополнить на ${((d.topup_needed_kopecks || 0) / 100).toLocaleString("ru-RU")} ₽`); }
      else setMsg(e.message || "Ошибка");
    }
  };
  const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";

  return (
    <div>
      <TopNav onHome={onHome} right={<Button variant="ghost" size="sm" onClick={onHome}>← Кабинет</Button>} />
      <div style={{ maxWidth: 760, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12, margin: "0 0 20px" }}>
          <h2 style={{ font: "510 24px var(--font-ui)", margin: 0, flex: 1 }}>Мои репозитории</h2>
          <a href="#" onClick={e => { e.preventDefault(); onBlackBox && onBlackBox(); }}
            style={{ font: "13px var(--font-ui)", color: "var(--accent)" }}>🌐 Проверить живой сайт (black-box) →</a>
        </div>
        {msg ? <div style={{ color: "var(--accent)", font: "13px var(--font-ui)", marginBottom: 12 }}>{msg}</div> : null}

        <Card pad={24} style={{ marginBottom: 20 }}>
          <Caps style={{ marginBottom: 12 }}>Подключённые</Caps>
          {connected.length === 0 ? <div style={{ color: "var(--text-3)", font: "13px var(--font-ui)" }}>Пока нет — подключи из GitHub ниже.</div> : (
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              {connected.map(r => (
                <div key={r.id} style={{ borderBottom: "1px solid var(--border-1)", paddingBottom: 12 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
                    <a href="#" onClick={e => { e.preventDefault(); onOpenRepo && onOpenRepo(r); }}
                      style={{ font: "510 14px var(--font-mono)", color: "var(--text-1)", flex: 1, textDecoration: "none" }}>{r.full_name} →</a>
                    <Button variant="secondary" size="sm" onClick={() => onOpenRepo && onOpenRepo(r)}>Карточка</Button>
                    <Button size="sm" onClick={() => onScanRepo("https://github.com/" + r.full_name)}>Скан ▶</Button>
                  </div>
                  <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                    {catalog.map(a => {
                      const on = (r.addons || []).includes(a.id);
                      return (
                        <button key={a.id} onClick={() => toggle(r.id, a.id, !on)} title={a.name}
                          style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "5px 11px", borderRadius: 999, cursor: "pointer",
                          border: "1px solid " + (on ? "var(--confirm)" : "var(--border-2)"),
                          background: on ? "var(--confirm-bg)" : "var(--bg-2)",
                          color: on ? "var(--confirm)" : "var(--text-2)", font: "12px var(--font-ui)" }}>
                          {a.icon} {a.name.split(" ")[0]} · {rub(a.price)}{a.period === "mo" ? "/мес" : ""} {on ? "✓" : ""}</button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card pad={24}>
          <div style={{ display: "flex", alignItems: "center", marginBottom: 12 }}>
            <Caps style={{ flex: 1 }}>Из GitHub</Caps>
            <Button variant="secondary" size="sm" onClick={loadGithub}>Загрузить список</Button>
          </div>
          {ghErr === "github" ? (
            <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)" }}>
              GitHub не подключён. <a href="/auth/github" style={{ color: "var(--accent)" }}>Продолжить с GitHub →</a></div>
          ) : ghErr ? <div style={{ color: "var(--accent)", font: "13px var(--font-ui)" }}>{ghErr}</div>
          : ghRepos === null ? <div style={{ color: "var(--text-3)", font: "13px var(--font-ui)" }}>Нажми «Загрузить список», чтобы увидеть свои репозитории.</div>
          : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 340, overflowY: "auto" }}>
              {ghRepos.map(g => {
                const conn = connected.some(c => c.full_name === g.full_name);
                return (
                  <div key={g.full_name} style={{ display: "flex", alignItems: "center", gap: 10, padding: "8px 10px", borderRadius: "var(--radius-m)", border: "1px solid var(--border-1)" }}>
                    <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)", flex: 1, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                      {g.private ? "🔒 " : ""}{g.full_name}</span>
                    {g.language ? <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)" }}>{g.language}</span> : null}
                    {conn ? <span style={{ font: "12px var(--font-mono)", color: "var(--confirm)" }}>подключён</span>
                      : <Button size="sm" variant="secondary" onClick={() => connect(g.full_name)}>Подключить</Button>}
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
