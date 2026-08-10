// Админ-дашборд: продуктовые/затратные метрики + юзеры + публикация новостей.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => Math.round((k || 0) / 100).toLocaleString("ru-RU") + " ₽";
const fmtDate = s => { try { return new Date(s).toLocaleDateString("ru-RU", { day: "2-digit", month: "short", year: "2-digit" }); } catch { return "—"; } };

function Stat({ label, value, sub, color }) {
  const { Card, Caps } = UI;
  return (
    <Card pad={18}>
      <Caps>{label}</Caps>
      <div style={{ font: "400 26px var(--font-mono)", letterSpacing: "-0.03em", color: color || "var(--text-1)", marginTop: 8 }}>{value}</div>
      {sub ? <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 4 }}>{sub}</div> : null}
    </Card>
  );
}

export default function Admin({ user, go }) {
  const { AuthNav, Card, Button, Caps } = UI;
  const [m, setM] = React.useState(null);
  const [users, setUsers] = React.useState([]);
  const [news, setNews] = React.useState([]);
  const [tab, setTab] = React.useState("metrics");
  const [form, setForm] = React.useState({ title: "", body: "", tag: "", published: true });
  const [costs, setCosts] = React.useState([]);
  const [cform, setCform] = React.useState({ name: "", amount: "", period: "month", category: "server" });
  const [msg, setMsg] = React.useState("");
  const [err, setErr] = React.useState("");

  const load = async () => {
    try { setM(await api.adminMetrics()); } catch (e) { setErr(e.status === 403 ? "Доступ только для админа" : (e.message || "Ошибка")); }
    try { setUsers(await api.adminUsers()); } catch {}
    try { setNews(await api.adminNews()); } catch {}
    try { setCosts(await api.adminCosts()); } catch {}
  };

  const addCost = async () => {
    setErr(""); setMsg("");
    const amt = Math.round(parseFloat(String(cform.amount).replace(",", ".")) * 100);
    if (!cform.name.trim() || !amt || amt < 0) { setErr("Название и сумма обязательны"); return; }
    try {
      if (cform.id) await api.updateCost(cform.id, { name: cform.name, amount_kopecks: amt, period: cform.period, category: cform.category, active: true });
      else await api.createCost({ name: cform.name, amount_kopecks: amt, period: cform.period, category: cform.category, active: true });
      setCform({ name: "", amount: "", period: "month", category: "server" });
      setCosts(await api.adminCosts()); setM(await api.adminMetrics());
    } catch (e) { setErr(e.message || "Ошибка"); }
  };
  const editCost = (c) => setCform({ id: c.id, name: c.name, amount: (c.amount_kopecks / 100).toString(), period: c.period, category: c.category || "other" });
  const delCost = async (id) => { try { await api.deleteCost(id); setCosts(await api.adminCosts()); setM(await api.adminMetrics()); } catch {} };
  React.useEffect(() => { load(); }, []);

  const publish = async () => {
    setMsg(""); setErr("");
    if (form.title.trim().length < 2 || !form.body.trim()) { setErr("Заголовок и текст обязательны"); return; }
    try {
      if (form.id) await api.updateNews(form.id, form);
      else await api.createNews(form);
      setForm({ title: "", body: "", tag: "", published: true }); setMsg("Опубликовано");
      setNews(await api.adminNews());
    } catch (e) { setErr(e.message || "Ошибка публикации"); }
  };
  const editNews = (n) => setForm({ id: n.id, title: n.title, body: n.body, tag: n.tag || "", published: n.published });
  const delNews = async (id) => { try { await api.deleteNews(id); setNews(await api.adminNews()); } catch {} };

  const inp = { width: "100%", boxSizing: "border-box", background: "var(--bg-inset)", border: "1px solid var(--border-2)",
    borderRadius: "var(--radius-m)", padding: "10px 14px", color: "var(--text-1)", font: "13.5px var(--font-ui)", outline: "none" };

  return (
    <div>
      <AuthNav go={go} active="admin" user={user} />
      <div style={{ maxWidth: 1100, margin: "0 auto", padding: "28px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 18 }}>
          <h2 style={{ font: "510 24px var(--font-ui)", margin: 0, flex: 1 }}>Админ-дашборд</h2>
          {[["metrics", "Метрики"], ["costs", "Затраты"], ["users", "Юзеры"], ["news", "Новости"]].map(([k, l]) =>
            <UI.Chip key={k} active={tab === k} onClick={() => setTab(k)}>{l}</UI.Chip>)}
        </div>
        {err ? <div style={{ color: "var(--sev-critical)", font: "13px var(--font-ui)", marginBottom: 14 }}>{err}</div> : null}

        {tab === "metrics" && m ? (
          <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12 }}>
              <Stat label="Юзеров" value={m.users.total} sub={`${m.users.with_github} через GitHub`} />
              <Stat label="Сканировали" value={m.users.scanned} sub={`конверсия ${m.funnel.conv_scan_pct}%`} />
              <Stat label="Платящих" value={m.users.paid} sub={`конверсия ${m.funnel.conv_pay_pct}%`} color="var(--confirm)" />
              <Stat label="Находок" value={m.scans.findings} sub={`${m.scans.total} сканов`} />
            </div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12 }}>
              <Stat label="Строк проверено" value={(m.scans.lines_analyzed).toLocaleString("ru-RU")} />
              <Stat label="Доход / мес" value={rub(m.money.income_month_kopecks)} sub={`выручка всего ${rub(m.money.revenue_total_kopecks)}`} color="var(--confirm)" />
              <Stat label="Расход / мес" value={rub(m.money.outcome_month_kopecks)} sub="из статей затрат →" />
              <Stat label="Профит / мес" value={rub(m.money.profit_month_kopecks)} sub={m.money.costs_once_kopecks ? `разовые ${rub(m.money.costs_once_kopecks)}` : ""}
                color={m.money.profit_month_kopecks >= 0 ? "var(--confirm)" : "var(--sev-high)"} />
            </div>
            <Card pad={18}>
              <Caps style={{ marginBottom: 10 }}>Воронка</Caps>
              <div style={{ font: "13px/1.9 var(--font-mono)", color: "var(--text-2)" }}>
                Регистрации <b style={{ color: "var(--text-1)" }}>{m.funnel.registered}</b> →
                Сканировали <b style={{ color: "var(--text-1)" }}>{m.funnel.scanned}</b> ({m.funnel.conv_scan_pct}%) →
                Оплатили <b style={{ color: "var(--confirm)" }}>{m.funnel.paid}</b> ({m.funnel.conv_pay_pct}%)</div>
              <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 8 }}>
                Баланс всех юзеров на счету: {rub(m.money.balance_total_kopecks)} · затраты и профит — во вкладке «Затраты».</div>
            </Card>
          </div>
        ) : null}

        {tab === "costs" ? (
          <div style={{ display: "grid", gridTemplateColumns: "360px 1fr", gap: 20, alignItems: "start" }}>
            <Card pad={20}>
              <Caps style={{ marginBottom: 12 }}>{cform.id ? "Изменить статью" : "Добавить статью затрат"}</Caps>
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <input value={cform.name} onChange={e => setCform(f => ({ ...f, name: e.target.value }))} placeholder="Название (напр. Аренда GPU qudata)" style={inp} />
                <div style={{ display: "flex", gap: 10 }}>
                  <input value={cform.amount} onChange={e => setCform(f => ({ ...f, amount: e.target.value.replace(/[^\d.,]/g, "") }))} placeholder="Сумма ₽" style={{ ...inp, flex: 1 }} />
                  <select value={cform.period} onChange={e => setCform(f => ({ ...f, period: e.target.value }))} style={{ ...inp, width: 130 }}>
                    <option value="month">в месяц</option><option value="once">разово</option>
                  </select>
                </div>
                <select value={cform.category} onChange={e => setCform(f => ({ ...f, category: e.target.value }))} style={inp}>
                  {["server", "gpu", "domain", "email", "payment", "other"].map(c => <option key={c} value={c}>{c}</option>)}
                </select>
                <div style={{ display: "flex", gap: 8 }}>
                  <Button onClick={addCost}>{cform.id ? "Сохранить" : "Добавить"}</Button>
                  {cform.id ? <Button variant="secondary" onClick={() => setCform({ name: "", amount: "", period: "month", category: "server" })}>Новая</Button> : null}
                </div>
              </div>
            </Card>

            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              {m ? (
                <Card pad={0}>
                  <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)" }}>
                    {[["Доход / мес", rub(m.money.income_month_kopecks), "var(--confirm)"],
                      ["Расход / мес", rub(m.money.outcome_month_kopecks), "var(--text-1)"],
                      ["Профит / мес", rub(m.money.profit_month_kopecks), m.money.profit_month_kopecks >= 0 ? "var(--confirm)" : "var(--sev-critical)"]].map(([l, v, c], i) => (
                      <div key={l} style={{ padding: "18px 20px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                        <Caps>{l}</Caps>
                        <div style={{ font: "400 24px var(--font-mono)", color: c, marginTop: 8 }}>{v}</div>
                      </div>
                    ))}
                  </div>
                </Card>
              ) : null}
              <Card pad={0}>
                <div style={{ padding: "14px 18px" }}><Caps>Статьи затрат</Caps></div>
                {costs.map((c, i) => (
                  <div key={c.id} style={{ display: "flex", alignItems: "center", gap: 12, padding: "11px 18px", borderTop: "1px solid var(--border-1)" }}>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <span style={{ font: "13px var(--font-ui)", color: "var(--text-1)" }}>{c.name}</span>
                      <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)", marginLeft: 8 }}>{c.category} · {c.period === "month" ? "мес" : "разово"}</span>
                    </div>
                    <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)" }}>{rub(c.amount_kopecks)}</span>
                    <a href="#" onClick={e => { e.preventDefault(); editCost(c); }} style={{ font: "12px var(--font-ui)", color: "var(--text-2)" }}>изм.</a>
                    <a href="#" onClick={e => { e.preventDefault(); delCost(c.id); }} style={{ font: "12px var(--font-ui)", color: "var(--sev-critical)" }}>удл.</a>
                  </div>
                ))}
                {!costs.length ? <div style={{ padding: "20px 18px", color: "var(--text-3)", font: "13px var(--font-ui)", borderTop: "1px solid var(--border-1)" }}>Статей нет — добавь слева (сервер, GPU, домен, почта, эквайринг…).</div> : null}
              </Card>
            </div>
          </div>
        ) : null}

        {tab === "users" ? (
          <Card pad={0}>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 90px 70px 110px 60px", padding: "10px 18px", borderBottom: "1px solid var(--border-1)" }}>
              {["email", "баланс", "сканов", "с нами с", "роль"].map(h => <Caps key={h}>{h}</Caps>)}
            </div>
            {users.map((u, i) => (
              <div key={u.id} style={{ display: "grid", gridTemplateColumns: "1fr 90px 70px 110px 60px", gap: 8, padding: "11px 18px",
                alignItems: "center", borderTop: i ? "1px solid var(--border-1)" : "none", font: "12.5px var(--font-mono)" }}>
                <span style={{ color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis" }}>{u.email}{u.github_login ? " ⃟" : ""}</span>
                <span style={{ color: "var(--text-2)" }}>{rub(u.balance_kopecks)}</span>
                <span style={{ color: "var(--text-2)" }}>{u.scans}</span>
                <span style={{ color: "var(--text-3)" }}>{fmtDate(u.created_at)}</span>
                <span style={{ color: u.is_admin ? "var(--accent)" : "var(--text-3)" }}>{u.is_admin ? "admin" : "user"}</span>
              </div>
            ))}
            {!users.length ? <div style={{ padding: "24px 18px", color: "var(--text-3)", font: "13px var(--font-ui)" }}>Юзеров пока нет.</div> : null}
          </Card>
        ) : null}

        {tab === "news" ? (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20, alignItems: "start" }}>
            <Card pad={20}>
              <Caps style={{ marginBottom: 12 }}>{form.id ? "Редактировать" : "Опубликовать новость"}</Caps>
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <input value={form.title} onChange={e => setForm(f => ({ ...f, title: e.target.value }))} placeholder="Заголовок" style={inp} />
                <input value={form.tag} onChange={e => setForm(f => ({ ...f, tag: e.target.value }))} placeholder="Тег (напр. обновление модели)" style={inp} />
                <textarea value={form.body} onChange={e => setForm(f => ({ ...f, body: e.target.value }))} placeholder="Текст (можно в несколько строк)"
                  rows={6} style={{ ...inp, resize: "vertical", font: "13px/1.5 var(--font-ui)" }} />
                <label style={{ display: "flex", gap: 8, alignItems: "center", font: "13px var(--font-ui)", color: "var(--text-2)" }}>
                  <input type="checkbox" checked={form.published} onChange={e => setForm(f => ({ ...f, published: e.target.checked }))} />
                  Опубликовать на главной сразу</label>
                <div style={{ display: "flex", gap: 8 }}>
                  <Button onClick={publish}>{form.id ? "Сохранить" : "Опубликовать"}</Button>
                  {form.id ? <Button variant="secondary" onClick={() => setForm({ title: "", body: "", tag: "", published: true })}>Новая</Button> : null}
                </div>
                {msg ? <div style={{ color: "var(--confirm)", font: "12.5px var(--font-mono)" }}>✓ {msg}</div> : null}
              </div>
            </Card>
            <Card pad={0}>
              <div style={{ padding: "16px 18px" }}><Caps>Все новости</Caps></div>
              {news.map((n, i) => (
                <div key={n.id} style={{ padding: "12px 18px", borderTop: "1px solid var(--border-1)" }}>
                  <div style={{ display: "flex", alignItems: "baseline", gap: 8 }}>
                    <span style={{ font: "510 13.5px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{n.title}</span>
                    <span style={{ font: "11px var(--font-mono)", color: n.published ? "var(--confirm)" : "var(--text-3)" }}>{n.published ? "опубл." : "черновик"}</span>
                  </div>
                  {n.tag ? <div style={{ font: "11px var(--font-mono)", color: "var(--accent)", marginTop: 3 }}>{n.tag}</div> : null}
                  <div style={{ font: "12px/1.4 var(--font-ui)", color: "var(--text-3)", marginTop: 4, maxHeight: 34, overflow: "hidden" }}>{n.body}</div>
                  <div style={{ display: "flex", gap: 12, marginTop: 6 }}>
                    <a href="#" onClick={e => { e.preventDefault(); editNews(n); }} style={{ font: "12px var(--font-ui)", color: "var(--text-2)" }}>изменить</a>
                    <a href="#" onClick={e => { e.preventDefault(); delNews(n.id); }} style={{ font: "12px var(--font-ui)", color: "var(--sev-critical)" }}>удалить</a>
                  </div>
                </div>
              ))}
              {!news.length ? <div style={{ padding: "20px 18px", color: "var(--text-3)", font: "13px var(--font-ui)", borderTop: "1px solid var(--border-1)" }}>Новостей пока нет.</div> : null}
            </Card>
          </div>
        ) : null}
      </div>
    </div>
  );
}
