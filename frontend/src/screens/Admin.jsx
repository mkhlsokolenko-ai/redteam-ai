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
  const [cohorts, setCohorts] = React.useState(null);
  const [news, setNews] = React.useState([]);
  const [tab, setTab] = React.useState("metrics");
  const [form, setForm] = React.useState({ title: "", body: "", tag: "", published: true });
  const [costs, setCosts] = React.useState([]);
  const [cform, setCform] = React.useState({ name: "", amount: "", period: "month", category: "server" });
  const [admins, setAdmins] = React.useState([]);
  const [faq, setFaq] = React.useState([]);
  const [unans, setUnans] = React.useState([]);
  const [fform, setFform] = React.useState({ question: "", answer: "", keywords: "" });
  const [resolveDraft, setResolveDraft] = React.useState({});
  const [refunds, setRefunds] = React.useState([]);
  const [rlookup, setRlookup] = React.useState(null);
  const [rform, setRform] = React.useState({ email: "", amount: "", reason: "unused_balance", kind: "money_out", payment_id: "", op_key: "", note: "" });
  const [gated, setGated] = React.useState(true);       // нужна 2FA
  const [otp, setOtp] = React.useState({ email: user?.email || "", code: "", sent: false });
  const [msg, setMsg] = React.useState("");
  const [err, setErr] = React.useState("");

  const load = async () => {
    try { setM(await api.adminMetrics()); setGated(false); }
    catch (e) { if (e.status === 403) { setGated(true); return; } setErr(e.message || "Ошибка"); }
    try { setUsers(await api.adminUsers()); } catch {}
    try { setCohorts(await api.adminCohorts()); } catch {}
    try { setNews(await api.adminNews()); } catch {}
    try { setCosts(await api.adminCosts()); } catch {}
    try { setAdmins(await api.adminList()); } catch {}
    try { setFaq(await api.adminFaq()); } catch {}
    try { setUnans(await api.adminUnanswered()); } catch {}
    try { setRefunds(await api.adminRefunds()); } catch {}
  };

  const doLookup = async () => {
    setErr(""); setMsg("");
    try { setRlookup(await api.refundLookup(rform.email)); }
    catch (e) { setRlookup(null); setErr(e.message || "Пользователь не найден"); }
  };
  const doRefund = async () => {
    setErr(""); setMsg("");
    const amt = Math.round(parseFloat(String(rform.amount).replace(",", ".")) * 100);
    if (!rform.email.includes("@") || !amt || amt <= 0) { setErr("Email и сумма обязательны"); return; }
    try {
      const r = await api.createRefund({ email: rform.email, amount_kopecks: amt, reason: rform.reason, kind: rform.kind,
        payment_id: rform.payment_id ? Number(rform.payment_id) : null, op_key: rform.op_key || null, note: rform.note || null });
      setMsg(r.status === "done" ? "✓ Возврат проведён" : "Списано с баланса — выполни возврат в кабинете Robokassa и отметь «выполнено»");
      setRform({ email: "", amount: "", reason: "unused_balance", kind: "money_out", payment_id: "", op_key: "", note: "" }); setRlookup(null);
      setRefunds(await api.adminRefunds());
    } catch (e) { setErr(e.message || "Ошибка"); }
  };
  const completeR = async (id) => { try { await api.completeRefund(id); setRefunds(await api.adminRefunds()); } catch (e) { setErr(e.message || "Ошибка"); } };
  const rejectR = async (id) => { try { await api.rejectRefund(id); setRefunds(await api.adminRefunds()); } catch (e) { setErr(e.message || "Ошибка"); } };
  const delUser = async (u) => {
    if (!window.confirm(`Удалить ${u.email} и ВСЕ его данные (сканы, находки, репо, платежи)?\nОперация необратима.`)) return;
    try { const r = await api.deleteUser(u.id); UI.toast(`Удалён ${r.deleted} (сканов ${r.scans})`, "info"); setUsers(await api.adminUsers()); }
    catch (e) { const m = e.message || "Ошибка удаления"; setErr(m); UI.toast(m, "err"); }
  };

  const saveFaq = async () => {
    setErr("");
    if (fform.question.trim().length < 3 || fform.answer.trim().length < 3) { setErr("Вопрос и ответ обязательны"); return; }
    try {
      const payload = { question: fform.question, answer: fform.answer, keywords: fform.keywords, active: true };
      if (fform.id) await api.updateFaq(fform.id, payload); else await api.createFaq(payload);
      setFform({ question: "", answer: "", keywords: "" }); setFaq(await api.adminFaq());
    } catch (e) { setErr(e.message || "Ошибка"); }
  };
  const editFaq = (f) => setFform({ id: f.id, question: f.question, answer: f.answer, keywords: f.keywords || "" });
  const delFaq = async (id) => { try { await api.deleteFaq(id); setFaq(await api.adminFaq()); } catch {} };
  const resolveQ = async (id, makeFaq) => {
    const ans = (resolveDraft[id] || "").trim();
    if (ans.length < 3) { setErr("Введите ответ для этого вопроса"); return; }
    try { await api.resolveUnanswered(id, ans, makeFaq); setUnans(await api.adminUnanswered()); if (makeFaq) setFaq(await api.adminFaq()); }
    catch (e) { setErr(e.message || "Ошибка"); }
  };
  const dismissQ = async (id) => { try { await api.dismissUnanswered(id); setUnans(await api.adminUnanswered()); } catch {} };

  const sendCode = async () => {
    setErr(""); setMsg("");
    try { await api.admin2faRequest(otp.email); setOtp(o => ({ ...o, sent: true })); setMsg("Код отправлен на почту"); }
    catch (e) { setErr(e.message || "Ошибка"); }
  };
  const verifyCode = async () => {
    setErr("");
    try { await api.admin2faVerify(otp.email, otp.code); setOtp(o => ({ ...o, code: "" })); load(); }
    catch (e) { setErr(e.message || "Неверный код"); }
  };
  const addAdmin = async (email) => { try { await api.addAdmin(email); setAdmins(await api.adminList()); } catch (e) { setErr(e.message || "Ошибка"); } };
  const delAdmin = async (id) => { try { await api.removeAdmin(id); setAdmins(await api.adminList()); } catch (e) { setErr(e.message || "Ошибка"); } };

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
      {gated ? (
        <div style={{ maxWidth: 420, margin: "60px auto", padding: "0 24px", animation: "rt-up 0.4s ease-out" }}>
          <Card pad={28}>
            <h2 style={{ font: "510 18px var(--font-ui)", margin: "0 0 6px" }}>Вход в админ-панель</h2>
            <p style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-2)", margin: "0 0 18px" }}>
              Двухфакторный вход: одноразовый код придёт на почту администратора.</p>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <input value={otp.email} onChange={e => setOtp(o => ({ ...o, email: e.target.value }))} placeholder="admin@email" style={inp} />
              {!otp.sent ? (
                <Button onClick={sendCode}>Отправить код</Button>
              ) : (
                <>
                  <input value={otp.code} onChange={e => setOtp(o => ({ ...o, code: e.target.value.replace(/\D/g, "").slice(0, 6) }))}
                    onKeyDown={e => e.key === "Enter" && verifyCode()} placeholder="код из письма"
                    style={{ ...inp, textAlign: "center", letterSpacing: "6px", font: "510 20px var(--font-mono)" }} />
                  <div style={{ display: "flex", gap: 8 }}>
                    <Button onClick={verifyCode}>Войти</Button>
                    <Button variant="secondary" onClick={sendCode}>Выслать снова</Button>
                  </div>
                </>
              )}
              {msg ? <div style={{ color: "var(--confirm)", font: "12.5px var(--font-mono)" }}>✓ {msg}</div> : null}
              {err ? <div style={{ color: "var(--sev-critical)", font: "12.5px var(--font-ui)" }}>{err}</div> : null}
            </div>
          </Card>
        </div>
      ) : (
      <div style={{ maxWidth: 1100, margin: "0 auto", padding: "28px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 18 }}>
          <h2 style={{ font: "510 24px var(--font-ui)", margin: 0, flex: 1 }}>Админ-дашборд</h2>
          <a href="/grafana/" target="_blank" rel="noopener"
             title="Prometheus + Grafana: система, GPU, пайплайн"
             style={{ font: "510 13px var(--font-ui)", color: "var(--accent)", textDecoration: "none",
               border: "1px solid var(--accent-border)", background: "var(--accent-bg)",
               borderRadius: "var(--radius-m)", padding: "7px 14px", whiteSpace: "nowrap" }}>📊 Grafana ↗</a>
          {[["metrics", "Метрики"], ["costs", "Затраты"], ["refunds", "Возвраты"], ["users", "Юзеры"], ["news", "Новости"], ["support", "Поддержка"], ["admins", "Админы"]].map(([k, l]) =>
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
            {cohorts ? (
              <Card pad={18}>
                <Caps style={{ marginBottom: 10 }}>Вовлечённость <span style={{ color: "var(--text-3)", textTransform: "none" }}>(активность = логины + сканы)</span></Caps>
                <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 12, marginBottom: 16 }}>
                  <Stat label="DAU" value={cohorts.dau} sub="активны за 24ч" />
                  <Stat label="WAU" value={cohorts.wau} sub="за 7 дней" />
                  <Stat label="MAU" value={cohorts.mau} sub="за 30 дней" />
                  <Stat label="Churn 30д" value={cohorts.churn_30d_pct + "%"} sub="ушли из активных"
                    color={cohorts.churn_30d_pct > 50 ? "var(--sev-high)" : "var(--text-1)"} />
                </div>
                <Caps style={{ marginBottom: 8 }}>Retention по когортам регистрации</Caps>
                <div style={{ display: "grid", gridTemplateColumns: "120px 60px 1fr", font: "11px var(--font-mono)", color: "var(--text-3)", paddingBottom: 4 }}>
                  <span>когорта</span><span>размер</span><span>нед 0 · 1 · 2 · 3 (% вернулись)</span>
                </div>
                {cohorts.cohorts && cohorts.cohorts.length ? cohorts.cohorts.map((c, i) => (
                  <div key={i} style={{ display: "grid", gridTemplateColumns: "120px 60px 1fr", gap: 6, font: "12px var(--font-mono)",
                    padding: "5px 0", borderTop: "1px solid var(--border-1)", alignItems: "center" }}>
                    <span style={{ color: "var(--text-2)" }}>{c.cohort}</span>
                    <span style={{ color: "var(--text-2)" }}>{c.size}</span>
                    <span style={{ display: "flex", gap: 4 }}>
                      {c.retention_pct.map((p, j) => (
                        <span key={j} style={{ minWidth: 42, textAlign: "center", borderRadius: 4, padding: "2px 0",
                          background: `rgba(39,166,68,${Math.min(0.85, p / 130)})`, color: p > 0 ? "var(--text-1)" : "var(--text-3)" }}>{p}%</span>
                      ))}
                    </span>
                  </div>
                )) : <div style={{ color: "var(--text-3)", font: "12px var(--font-ui)", padding: "8px 0" }}>Нет данных по когортам.</div>}
              </Card>
            ) : null}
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
                    <option value="month">в месяц</option><option value="hour">в час</option><option value="once">разово</option>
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
                    {[["Доход / день", m.money.income_day_kopecks, m.money.income_month_kopecks, "var(--confirm)"],
                      ["Расход / день", m.money.outcome_day_kopecks, m.money.outcome_month_kopecks, "var(--text-1)"],
                      ["Профит / день", m.money.profit_day_kopecks, m.money.profit_month_kopecks,
                        m.money.profit_day_kopecks >= 0 ? "var(--confirm)" : "var(--sev-critical)"]].map(([l, d, mo, c], i) => (
                      <div key={l} style={{ padding: "18px 20px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                        <Caps>{l}</Caps>
                        <div style={{ font: "400 24px var(--font-mono)", color: c, marginTop: 8 }}>{rub(d)}</div>
                        <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>в месяц {rub(mo)}</div>
                      </div>
                    ))}
                  </div>
                  <div style={{ padding: "10px 20px", borderTop: "1px solid var(--border-1)", font: "11px/1.5 var(--font-ui)", color: "var(--text-3)" }}>
                    Приведено к дню: помесячные ÷ дней в текущем месяце, почасовые × 24 (always-on). Разовые не входят в день.
                    {m.money.costs_once_kopecks ? ` Разовые: ${rub(m.money.costs_once_kopecks)}.` : ""}</div>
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
            <div style={{ display: "grid", gridTemplateColumns: "1fr 90px 70px 110px 60px 40px", padding: "10px 18px", borderBottom: "1px solid var(--border-1)" }}>
              {["email", "баланс", "сканов", "с нами с", "роль", ""].map((h, j) => <Caps key={j}>{h}</Caps>)}
            </div>
            {users.map((u, i) => (
              <div key={u.id} style={{ display: "grid", gridTemplateColumns: "1fr 90px 70px 110px 60px 40px", gap: 8, padding: "11px 18px",
                alignItems: "center", borderTop: i ? "1px solid var(--border-1)" : "none", font: "12.5px var(--font-mono)" }}>
                <span style={{ color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis" }}>{u.email}{u.github_login ? " ⃟" : ""}</span>
                <span style={{ color: "var(--text-2)" }}>{rub(u.balance_kopecks)}</span>
                <span style={{ color: "var(--text-2)" }}>{u.scans}</span>
                <span style={{ color: "var(--text-3)" }}>{fmtDate(u.created_at)}</span>
                <span style={{ color: u.is_admin ? "var(--accent)" : "var(--text-3)" }}>{u.is_admin ? "admin" : "user"}</span>
                {u.is_admin ? <span /> : (
                  <button onClick={() => delUser(u)} title="Удалить юзера и все его данные"
                    style={{ background: "none", border: "none", cursor: "pointer", color: "var(--text-3)", fontSize: 15, padding: 0 }}
                    onMouseEnter={e => e.currentTarget.style.color = "var(--sev-critical)"}
                    onMouseLeave={e => e.currentTarget.style.color = "var(--text-3)"}>🗑</button>
                )}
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

        {tab === "refunds" ? (
          <div style={{ display: "grid", gridTemplateColumns: "380px 1fr", gap: 20, alignItems: "start" }}>
            <Card pad={20}>
              <Caps style={{ marginBottom: 12 }}>Провести возврат</Caps>
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div style={{ display: "flex", gap: 8 }}>
                  <input value={rform.email} onChange={e => setRform(f => ({ ...f, email: e.target.value }))} placeholder="email пользователя" style={{ ...inp, flex: 1 }} />
                  <Button variant="secondary" onClick={doLookup}>Найти</Button>
                </div>
                {rlookup ? (
                  <div style={{ background: "var(--bg-inset)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)", padding: "10px 12px" }}>
                    <div style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>баланс: <b style={{ color: "var(--confirm)" }}>{rub(rlookup.user.balance_kopecks)}</b></div>
                    {rlookup.payments.length ? <div style={{ font: "11px var(--font-mono)", color: "var(--text-3)", marginTop: 6 }}>платежи (клик — подставить InvId):</div> : null}
                    {rlookup.payments.slice(0, 6).map(p => (
                      <a key={p.id} href="#" onClick={e => { e.preventDefault(); setRform(f => ({ ...f, payment_id: String(p.id), amount: (p.amount_kopecks / 100).toString() })); }}
                        style={{ display: "block", font: "11.5px var(--font-mono)", color: p.status === "succeeded" ? "var(--text-1)" : "var(--text-3)", marginTop: 3 }}>
                        #{p.id} · {rub(p.amount_kopecks)} · {p.status}</a>
                    ))}
                  </div>
                ) : null}
                <input value={rform.amount} onChange={e => setRform(f => ({ ...f, amount: e.target.value.replace(/[^\d.,]/g, "") }))} placeholder="Сумма возврата ₽" style={inp} />
                <select value={rform.kind} onChange={e => setRform(f => ({ ...f, kind: e.target.value }))} style={inp}>
                  <option value="money_out">Деньги на карту/СБП (списать с баланса)</option>
                  <option value="balance_credit">Зачислить на баланс (компенсация)</option>
                </select>
                <select value={rform.reason} onChange={e => setRform(f => ({ ...f, reason: e.target.value }))} style={inp}>
                  <option value="unused_balance">Неиспользованный остаток (§5.1)</option>
                  <option value="our_fault">Вина оператора / сбой (§5.2)</option>
                  <option value="other">Иное</option>
                </select>
                {rform.kind === "money_out" ? (
                  <input value={rform.op_key} onChange={e => setRform(f => ({ ...f, op_key: e.target.value }))} placeholder="OpKey операции (для авто-возврата по API, необязательно)" style={inp} />
                ) : null}
                <textarea value={rform.note} onChange={e => setRform(f => ({ ...f, note: e.target.value }))} placeholder="Комментарий (необязательно)" rows={2} style={{ ...inp, resize: "vertical", font: "12.5px/1.4 var(--font-ui)" }} />
                <Button onClick={doRefund}>Провести возврат</Button>
                {msg ? <div style={{ color: "var(--confirm)", font: "12px/1.5 var(--font-mono)" }}>{msg}</div> : null}
                <div style={{ font: "11px/1.6 var(--font-ui)", color: "var(--text-3)", marginTop: 2 }}>
                  «На карту/СБП» списывает сумму с баланса и возвращает деньги через Robokassa (по API, если включён Partner-API, иначе — вручную в кабинете, статус «ручной» → отметь «выполнено»). «На баланс» — мгновенная компенсация. Юзеру уходит письмо.</div>
              </div>
            </Card>

            <Card pad={0}>
              <div style={{ padding: "14px 18px" }}><Caps>Возвраты · {refunds.length}</Caps></div>
              {refunds.map((r) => (
                <div key={r.id} style={{ padding: "12px 18px", borderTop: "1px solid var(--border-1)" }}>
                  <div style={{ display: "flex", alignItems: "baseline", gap: 8 }}>
                    <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)", flex: 1, overflow: "hidden", textOverflow: "ellipsis" }}>{r.email || `user#${r.user_id}`}</span>
                    <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)" }}>{rub(r.amount_kopecks)}</span>
                    <span style={{ font: "10.5px var(--font-mono)", color: r.kind === "balance_credit" ? "var(--text-2)" : "var(--accent)" }}>{r.kind === "balance_credit" ? "на баланс" : "на карту"}</span>
                    <span style={{ font: "10.5px var(--font-mono)", color: r.status === "done" ? "var(--confirm)" : r.status === "manual" ? "var(--sev-high)" : r.status === "rejected" ? "var(--text-3)" : "var(--text-2)" }}>
                      {r.status === "done" ? "выполнен" : r.status === "manual" ? "ручной" : r.status === "rejected" ? "отклонён" : r.status}</span>
                  </div>
                  <div style={{ font: "10.5px var(--font-mono)", color: "var(--text-3)", marginTop: 3 }}>
                    {fmtDate(r.created_at)} · {r.reason}{r.payment_id ? ` · InvId ${r.payment_id}` : ""}{r.admin_email ? ` · ${r.admin_email}` : ""}</div>
                  {r.status === "manual" ? (
                    <div style={{ display: "flex", gap: 12, marginTop: 6 }}>
                      <a href="#" onClick={e => { e.preventDefault(); completeR(r.id); }} style={{ font: "12px var(--font-ui)", color: "var(--confirm)" }}>отметить выполненным</a>
                      <a href="#" onClick={e => { e.preventDefault(); rejectR(r.id); }} style={{ font: "12px var(--font-ui)", color: "var(--sev-critical)" }}>отклонить (вернуть на баланс)</a>
                    </div>
                  ) : null}
                </div>
              ))}
              {!refunds.length ? <div style={{ padding: "20px 18px", color: "var(--text-3)", font: "13px var(--font-ui)", borderTop: "1px solid var(--border-1)" }}>Возвратов пока нет.</div> : null}
            </Card>
          </div>
        ) : null}

        {tab === "support" ? (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 20, alignItems: "start" }}>
            <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <Card pad={20}>
                <Caps style={{ marginBottom: 12 }}>{fform.id ? "Изменить запись базы знаний" : "Добавить в базу знаний (FAQ)"}</Caps>
                <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                  <input value={fform.question} onChange={e => setFform(f => ({ ...f, question: e.target.value }))} placeholder="Вопрос (как его задаёт пользователь)" style={inp} />
                  <textarea value={fform.answer} onChange={e => setFform(f => ({ ...f, answer: e.target.value }))} placeholder="Канонический ответ бота" rows={5} style={{ ...inp, resize: "vertical", font: "13px/1.5 var(--font-ui)" }} />
                  <input value={fform.keywords} onChange={e => setFform(f => ({ ...f, keywords: e.target.value }))} placeholder="Ключевые слова/синонимы через пробел (для поиска)" style={inp} />
                  <div style={{ display: "flex", gap: 8 }}>
                    <Button onClick={saveFaq}>{fform.id ? "Сохранить" : "Добавить"}</Button>
                    {fform.id ? <Button variant="secondary" onClick={() => setFform({ question: "", answer: "", keywords: "" })}>Новая</Button> : null}
                  </div>
                </div>
              </Card>
              <Card pad={0}>
                <div style={{ padding: "14px 18px" }}><Caps>База знаний · {faq.length}</Caps></div>
                {faq.map((f) => (
                  <div key={f.id} style={{ padding: "12px 18px", borderTop: "1px solid var(--border-1)", opacity: f.active ? 1 : 0.5 }}>
                    <div style={{ display: "flex", alignItems: "baseline", gap: 8 }}>
                      <span style={{ font: "510 13px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{f.question}</span>
                      <span style={{ font: "11px var(--font-mono)", color: "var(--confirm)" }}>👍{f.votes_up}</span>
                      <span style={{ font: "11px var(--font-mono)", color: "var(--sev-high)" }}>👎{f.votes_down}</span>
                    </div>
                    <div style={{ font: "12px/1.4 var(--font-ui)", color: "var(--text-3)", marginTop: 4, maxHeight: 34, overflow: "hidden" }}>{f.answer}</div>
                    <div style={{ display: "flex", gap: 12, marginTop: 6 }}>
                      <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)", flex: 1 }}>{f.source === "unanswered" ? "из очереди" : f.source}</span>
                      <a href="#" onClick={e => { e.preventDefault(); editFaq(f); }} style={{ font: "12px var(--font-ui)", color: "var(--text-2)" }}>изменить</a>
                      <a href="#" onClick={e => { e.preventDefault(); delFaq(f.id); }} style={{ font: "12px var(--font-ui)", color: "var(--sev-critical)" }}>удалить</a>
                    </div>
                  </div>
                ))}
                {!faq.length ? <div style={{ padding: "20px 18px", color: "var(--text-3)", font: "13px var(--font-ui)", borderTop: "1px solid var(--border-1)" }}>База пуста — бот наполнит её при первом обращении стартовым набором.</div> : null}
              </Card>
            </div>

            <Card pad={0}>
              <div style={{ padding: "14px 18px" }}><Caps>Очередь без ответа · {unans.filter(q => q.status === "new").length} новых</Caps>
                <div style={{ font: "11px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 4 }}>Вопросы, на которые бот не нашёл ответа или получил 👎. Ответь — и (галка) запись уйдёт в базу знаний.</div>
              </div>
              {unans.map((q) => (
                <div key={q.id} style={{ padding: "12px 18px", borderTop: "1px solid var(--border-1)", opacity: q.status === "new" ? 1 : 0.55 }}>
                  <div style={{ display: "flex", alignItems: "baseline", gap: 8 }}>
                    <span style={{ font: "13px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{q.question}</span>
                    <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)" }}>×{q.count}</span>
                    <span style={{ font: "11px var(--font-mono)", color: q.status === "new" ? "var(--accent)" : "var(--confirm)" }}>{q.status === "new" ? "new" : q.status === "answered" ? "отвечено" : "скрыто"}</span>
                  </div>
                  {q.status === "new" ? (
                    <div style={{ marginTop: 8 }}>
                      <textarea value={resolveDraft[q.id] || ""} onChange={e => setResolveDraft(d => ({ ...d, [q.id]: e.target.value }))}
                        placeholder="Ответ (человек или ЛЛМ по нашим данным)" rows={3} style={{ ...inp, resize: "vertical", font: "12.5px/1.4 var(--font-ui)" }} />
                      <div style={{ display: "flex", gap: 10, marginTop: 6, alignItems: "center" }}>
                        <a href="#" onClick={e => { e.preventDefault(); resolveQ(q.id, true); }} style={{ font: "12px var(--font-ui)", color: "var(--confirm)" }}>Ответить + в базу знаний</a>
                        <a href="#" onClick={e => { e.preventDefault(); resolveQ(q.id, false); }} style={{ font: "12px var(--font-ui)", color: "var(--text-2)" }}>только сохранить</a>
                        <a href="#" onClick={e => { e.preventDefault(); dismissQ(q.id); }} style={{ font: "12px var(--font-ui)", color: "var(--sev-critical)", marginLeft: "auto" }}>скрыть</a>
                      </div>
                    </div>
                  ) : q.answer ? <div style={{ font: "12px/1.4 var(--font-ui)", color: "var(--text-3)", marginTop: 4 }}>{q.answer}</div> : null}
                </div>
              ))}
              {!unans.length ? <div style={{ padding: "20px 18px", color: "var(--text-3)", font: "13px var(--font-ui)", borderTop: "1px solid var(--border-1)" }}>Очередь пуста — бот справляется 🎉</div> : null}
            </Card>
          </div>
        ) : null}

        {tab === "admins" ? (
          <Card pad={0} style={{ maxWidth: 560 }}>
            <div style={{ padding: "16px 18px", display: "flex", alignItems: "center", gap: 10 }}>
              <Caps style={{ flex: 1 }}>Администраторы (доступ по 2FA)</Caps>
              <AddAdmin onAdd={addAdmin} />
            </div>
            {admins.map((a, i) => (
              <div key={a.id} style={{ display: "flex", alignItems: "center", gap: 12, padding: "12px 18px", borderTop: "1px solid var(--border-1)" }}>
                <span style={{ flex: 1, font: "13px var(--font-mono)", color: "var(--text-1)" }}>{a.email}</span>
                <span style={{ font: "11px var(--font-mono)", color: "var(--text-3)" }}>{fmtDate(a.created_at)}</span>
                <a href="#" onClick={e => { e.preventDefault(); delAdmin(a.id); }} style={{ font: "12px var(--font-ui)", color: "var(--sev-critical)" }}>удалить</a>
              </div>
            ))}
            <div style={{ padding: "12px 18px", borderTop: "1px solid var(--border-1)", font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)" }}>
              Каждый вход в админку — через одноразовый код на почту. Удаление почты мгновенно отзывает доступ.</div>
          </Card>
        ) : null}
      </div>
      )}
    </div>
  );
}

function AddAdmin({ onAdd }) {
  const [v, setV] = React.useState("");
  return (
    <span style={{ display: "flex", gap: 6 }}>
      <input value={v} onChange={e => setV(e.target.value)} placeholder="admin@email"
        style={{ background: "var(--bg-inset)", border: "1px solid var(--border-2)", borderRadius: "var(--radius-s)",
          padding: "6px 10px", color: "var(--text-1)", font: "12.5px var(--font-mono)", outline: "none", width: 180 }} />
      <UI.Button size="sm" onClick={() => { if (v.includes("@")) { onAdd(v.trim()); setV(""); } }}>Добавить</UI.Button>
    </span>
  );
}
