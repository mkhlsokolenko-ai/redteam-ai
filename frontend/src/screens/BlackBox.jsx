// Мои домены (👁 Аргус) — грид карточек по дизайн-системе (как «Мои репозитории»):
// статус, находки, монитор, число функций. Клик → детейл: подтверждение владения →
// Аргус-скан внешней поверхности + результаты + тоглы функций (тиры мониторинга).
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";
const sevColor = s => ({ critical: "var(--sev-critical)", high: "var(--sev-high)",
  medium: "var(--sev-medium, #D4B106)", low: "var(--text-3)" }[s] || "var(--text-3)");

export default function BlackBox({ user, go, onHome }) {
  const { AuthNav, Card, Button, Caps, Toggle } = UI;
  const mob = UI.useIsMobile(760);
  const [view, setView] = React.useState("list");        // list | add | detail
  const [domains, setDomains] = React.useState([]);
  const [catalog, setCatalog] = React.useState([]);
  const [sel, setSel] = React.useState(null);            // выбранный домен (детейл)
  const [active, setActive] = React.useState(new Set()); // включённые функции домена
  const [busyAddon, setBusyAddon] = React.useState("");
  const [bb, setBb] = React.useState(null);              // {scan, findings}
  const [bbBusy, setBbBusy] = React.useState(false);
  const [openF, setOpenF] = React.useState(-1);          // раскрытая находка (детали по клику)

  const stat = (label, value, color) => (
    <div style={{ padding: "18px 20px", borderLeft: "1px solid var(--border-1)", flex: 1 }}>
      <Caps>{label}</Caps>
      <div style={{ font: "400 24px var(--font-mono)", letterSpacing: "-0.03em", color: color || "var(--text-1)", marginTop: 10 }}>{value}</div>
    </div>
  );
  // add-flow
  const [val, setVal] = React.useState("");
  const [method, setMethod] = React.useState("dns-txt");
  const [info, setInfo] = React.useState(null);
  const [step, setStep] = React.useState("domain");      // domain | verify | consent | done
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [agree, setAgree] = React.useState(false);

  const loadDomains = React.useCallback(async () => { try { setDomains(await api.listDomains()); } catch {} }, []);
  React.useEffect(() => { loadDomains(); api.argusAddonCatalog().then(setCatalog).catch(() => {}); }, [loadDomains]);

  const goList = () => { setView("list"); setSel(null); setInfo(null); setBb(null); setErr(""); loadDomains(); };
  const openDomain = (d) => {
    setSel(d); setBb(null); setErr(""); setActive(new Set(d.addons || []));
    setInfo({ id: d.id, domain: d.domain });
    setStep(d.authorized ? "done" : (d.status === "verified" ? "consent" : "verify"));
    setView("detail");
  };
  const startAdd = () => { setVal(""); setInfo(null); setErr(""); setStep("domain"); setMethod("dns-txt"); setView("add"); };

  const addDomain = async () => {
    const d = val.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) return setErr("Похоже на неполный домен — например shop.ru");
    setErr(""); setBusy(true);
    try { const r = await api.addDomain(d, method); setInfo(r); setVal(d); setSel({ id: r.id, domain: d, authorized: false }); setStep("verify"); setView("detail"); }
    catch (e) { setErr(e.message || "Не удалось добавить домен"); }
    finally { setBusy(false); }
  };
  const verify = async () => {
    setErr(""); setBusy(true);
    try {
      const r = await api.verifyDomain(info.id);
      if (r.status === "verified") { setInfo(i => ({ ...i, ...r })); setStep("consent"); }
      else setErr(r.hint || "Запись не найдена — проверь публикацию и подожди DNS-пропагацию");
    } catch (e) { setErr(e.message || "Ошибка проверки"); } finally { setBusy(false); }
  };
  const consent = async () => {
    setErr(""); setBusy(true);
    try { const r = await api.consentDomain(info.id, true); setInfo(i => ({ ...i, ...r })); setStep("done"); loadDomains(); }
    catch (e) { setErr(e.message || "Ошибка согласия"); } finally { setBusy(false); }
  };

  const loadBB = React.useCallback(async (id) => { try { const r = await api.blackboxResults(id); setBb(r); return r; } catch { return null; } }, []);
  const startBB = async (deep = false) => {
    setErr(""); setBbBusy(true);
    try { await api.startBlackbox(sel.id, deep); UI.toast("👁 Аргус запущен — сканирую внешнюю поверхность…", "info"); }
    catch (e) { setErr(e.message || "Ошибка запуска"); UI.toast(e.message || "Ошибка", "err"); }
    finally { setBbBusy(false); }
  };
  React.useEffect(() => {
    if (view !== "detail" || !sel || step !== "done") return;
    let stop = false, t;
    const tick = async () => {
      const r = await loadBB(sel.id);
      const st = r && r.scan && r.scan.status;
      if (!stop && (st === "queued" || st === "running")) t = setTimeout(tick, 4000);
    };
    tick();
    return () => { stop = true; clearTimeout(t); };
  }, [view, sel, step, loadBB, bbBusy]);

  const toggle = async (a) => {
    const on = active.has(a.id); setBusyAddon(a.id); setErr("");
    try {
      await api.toggleArgusAddon(sel.id, a.id, !on);
      setActive(prev => { const n = new Set(prev); on ? n.delete(a.id) : n.add(a.id); return n; });
      UI.toast(on ? "Функция отключена" : `Подключено: ${a.name}`, "info");
      loadDomains();
    } catch (e) {
      if (e.status === 402) { UI.toast("Недостаточно средств — пополните баланс", "err"); go && go("billing"); }
      else { setErr(e.message || "Ошибка"); UI.toast(e.message || "Ошибка", "err"); }
    } finally { setBusyAddon(""); }
  };

  const monthly = catalog.filter(a => a.period === "mo" && active.has(a.id)).reduce((s, a) => s + a.price, 0);

  // ── LIST ────────────────────────────────────────────────────────────────
  if (view === "list") {
    const monitoringOn = domains.some(d => d.monitoring);
    return (
      <div>
        <AuthNav go={go} active="blackbox" user={user} />
        <div style={{ borderBottom: "1px solid var(--border-1)" }}>
          <div style={{ maxWidth: 1100, margin: "0 auto", padding: "22px 32px", display: "flex", alignItems: "center", gap: 16 }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <span style={{ fontSize: 18 }}>👁</span>
                <h2 style={{ font: "510 24px var(--font-ui)", letterSpacing: "-0.014em", margin: 0 }}>Мои домены</h2>
                {monitoringOn ? (
                  <span style={{ display: "inline-flex", alignItems: "center", gap: 6, font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>
                    <span style={{ width: 6, height: 6, borderRadius: 99, background: "var(--confirm)" }} />Аргус активен</span>
                ) : null}
              </div>
              <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)", marginTop: 4 }}>
                Внешняя поверхность: экспозиции, мисконфиги, утечки в индексах (OWASP LLM08) · {domains.length} {domains.length === 1 ? "домен" : "домена/ов"}</div>
            </div>
            <Button size="sm" onClick={startAdd}>Добавить домен</Button>
          </div>
        </div>

        <div style={{ maxWidth: 1100, margin: "0 auto", padding: "24px 32px 56px", animation: "rt-up 0.4s ease-out" }}>
          {domains.length === 0 ? (
            <Card pad={32} style={{ textAlign: "center" }}>
              <div style={{ font: "14px var(--font-ui)", color: "var(--text-2)" }}>Пока нет добавленных доменов.</div>
              <div style={{ font: "12.5px var(--font-ui)", color: "var(--text-3)", marginTop: 6 }}>Добавь домен, подтверди владение — и Аргус посмотрит на него снаружи, как атакующий.</div>
              <Button style={{ marginTop: 16 }} onClick={startAdd}>Добавить домен</Button>
            </Card>
          ) : (
            <div style={{ display: "grid", gridTemplateColumns: mob ? "1fr" : "repeat(auto-fill, minmax(240px, 1fr))", gap: 14 }}>
              {domains.map(d => {
                const ls = d.last_scan;
                const n = ls ? ls.n_findings : 0;
                const funcs = (d.addons || []).length;
                return (
                  <Card key={d.id} pad={20} onClick={() => openDomain(d)}
                    style={{ display: "flex", flexDirection: "column", gap: 14, cursor: "pointer" }}
                    onMouseEnter={e => e.currentTarget.style.borderColor = "var(--border-2)"}
                    onMouseLeave={e => e.currentTarget.style.borderColor = "var(--border-1)"}>
                    <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ font: "13.5px var(--font-mono)", color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{d.domain}</div>
                        <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 5 }}>
                          {ls ? (ls.n_hosts + " хостов") : "ещё не сканирован"}</div>
                      </div>
                      <span style={{ font: "11px var(--font-mono)", flex: "none", padding: "2px 8px", borderRadius: 5,
                        border: "1px solid " + (d.authorized ? "var(--confirm)" : "var(--border-2)"),
                        color: d.authorized ? "var(--confirm)" : "var(--text-3)" }}>
                        {d.authorized ? "✓ авториз." : (d.status === "verified" ? "согласие" : "не подтв.")}</span>
                    </div>
                    <div style={{ display: "flex", alignItems: "flex-end", gap: 12 }}>
                      <div style={{ flex: 1 }}>
                        <div style={{ font: "400 24px var(--font-mono)", letterSpacing: "-0.03em",
                          color: n ? "var(--sev-critical)" : ls ? "var(--confirm)" : "var(--text-3)" }}>{ls ? n : "—"}</div>
                        <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 3 }}>{ls ? "находок" : "нет сканов"}</div>
                      </div>
                    </div>
                    <div style={{ display: "flex", alignItems: "center", gap: 8, paddingTop: 12, borderTop: "1px solid var(--border-1)" }}>
                      <span style={{ display: "flex", alignItems: "center", gap: 6, flex: 1, font: "11.5px var(--font-mono)", color: d.monitoring ? "var(--confirm)" : "var(--text-3)" }}>
                        <span style={{ width: 6, height: 6, borderRadius: 99, background: d.monitoring ? "var(--confirm)" : "var(--text-3)" }} />
                        {d.monitoring ? "МОНИТОР ВКЛ" : "МОНИТОР ВЫКЛ"}</span>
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

  // ── ADD (ввод домена + метод) ─────────────────────────────────────────────
  const inputStyle = { flex: 1, background: "var(--bg-inset)", border: "1px solid var(--border-2)",
    borderRadius: "var(--radius-m)", padding: "0 14px", height: 40, color: "var(--text-1)", font: "13.5px var(--font-mono)", outline: "none" };
  if (view === "add") {
    return (
      <div>
        <AuthNav go={go} active="blackbox" user={user} />
        <div style={{ maxWidth: 720, margin: "0 auto", padding: "44px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
          <a href="#" onClick={e => { e.preventDefault(); goList(); }} style={{ font: "13px var(--font-ui)", color: "var(--text-3)" }}>← Мои домены</a>
          <h2 style={{ font: "510 24px var(--font-ui)", margin: "12px 0 6px" }}>Добавить домен</h2>
          <p style={{ font: "14px/1.6 var(--font-ui)", color: "var(--text-2)", margin: "0 0 24px" }}>
            Аргус смотрит снаружи, как атакующий: открытые эндпоинты, забытые админки, утечки в поисковых/AI-индексах. Кода не видим — сначала подтверждаем, что домен твой.</p>
          <Card pad={24}>
            <Caps style={{ marginBottom: 12 }}>Домен цели</Caps>
            <div style={{ display: "flex", gap: 10 }}>
              <input value={val} autoFocus placeholder="shop.ru" style={inputStyle}
                onChange={e => { setVal(e.target.value); setErr(""); }}
                onKeyDown={e => e.key === "Enter" && !busy && addDomain()} />
              <Button onClick={addDomain} disabled={busy}>{busy ? "…" : "Продолжить"}</Button>
            </div>
            <div style={{ display: "flex", gap: 14, marginTop: 12, font: "13px var(--font-ui)" }}>
              {[["dns-txt", "TXT-запись в DNS"], ["file", "Файл на сайте"]].map(([m, l]) => (
                <label key={m} style={{ cursor: "pointer", color: method === m ? "var(--text-1)" : "var(--text-3)" }}>
                  <input type="radio" checked={method === m} onChange={() => setMethod(m)} style={{ marginRight: 6 }} />{l}</label>
              ))}
            </div>
            {err ? <div style={{ color: "var(--sev-critical)", font: "13px var(--font-ui)", marginTop: 10 }}>{err}</div> : null}
          </Card>
        </div>
      </div>
    );
  }

  // ── DETAIL ────────────────────────────────────────────────────────────────
  return (
    <div>
      <AuthNav go={go} active="blackbox" user={user} />
      <div style={{ maxWidth: step === "done" ? 1180 : 820, margin: "0 auto", padding: "28px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <a href="#" onClick={e => { e.preventDefault(); goList(); }} style={{ font: "13px var(--font-ui)", color: "var(--text-3)" }}>← Мои домены</a>
        <div style={{ display: "flex", alignItems: "center", gap: 10, margin: "12px 0 22px" }}>
          <span style={{ fontSize: 17 }}>👁</span>
          <h2 style={{ font: "510 24px var(--font-mono)", margin: 0 }}>{(sel && sel.domain) || (info && info.domain)}</h2>
          {step === "done" ? <span style={{ font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>авторизован</span> : null}
        </div>
        {err ? <div style={{ color: "var(--sev-critical)", font: "13px var(--font-ui)", marginBottom: 14 }}>{err}</div> : null}

        {step === "verify" && info ? (
          <Card pad={24}>
            <Caps style={{ marginBottom: 14 }}>Подтверждение владения · {info.domain}</Caps>
            {method === "dns-txt" ? (
              <div style={{ font: "13px/1.7 var(--font-ui)", color: "var(--text-body)" }}>
                Добавь TXT-запись в DNS домена:
                <div style={{ marginTop: 8, padding: "10px 12px", background: "var(--bg-inset)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)", font: "12.5px var(--font-mono)", color: "var(--text-1)", wordBreak: "break-all" }}>
                  <div><span style={{ color: "var(--text-3)" }}>host:</span> {(info.dns_txt && info.dns_txt.host) || info.domain}</div>
                  <div><span style={{ color: "var(--text-3)" }}>type:</span> TXT</div>
                  <div><span style={{ color: "var(--text-3)" }}>value:</span> {info.dns_txt && info.dns_txt.value}</div>
                </div>
              </div>
            ) : (
              <div style={{ font: "13px/1.7 var(--font-ui)", color: "var(--text-body)" }}>
                Выложи файл <b>{info.file && info.file.url}</b> с содержимым:
                <div style={{ marginTop: 8, padding: "10px 12px", background: "var(--bg-inset)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)", font: "12.5px var(--font-mono)", color: "var(--text-1)" }}>{info.file && info.file.content}</div>
              </div>
            )}
            <div style={{ display: "flex", gap: 10, marginTop: 16 }}>
              <Button onClick={verify} disabled={busy}>{busy ? "Проверяю…" : "Проверить запись"}</Button>
            </div>
          </Card>
        ) : null}

        {step === "consent" && info ? (
          <Card pad={24}>
            <div style={{ font: "13px var(--font-mono)", color: "var(--confirm)", marginBottom: 12 }}>✓ владение доменом подтверждено</div>
            <Caps style={{ marginBottom: 10 }}>Правила теста (RoE)</Caps>
            <div style={{ font: "13px/1.7 var(--font-ui)", color: "var(--text-body)", padding: "14px 16px", background: "var(--bg-2)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)" }}>
              Я владею доменом <b>{info.domain}</b> или официально уполномочен проводить его тестирование на безопасность. Запуск попадёт в журнал: аккаунт, IP, время, домен.</div>
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start", marginTop: 16, cursor: "pointer", font: "13px/1.5 var(--font-ui)", color: "var(--text-1)" }}>
              <input type="checkbox" checked={agree} onChange={e => setAgree(e.target.checked)} style={{ marginTop: 3 }} />
              Согласен с правилами и подтверждаю право на тестирование этого домена</label>
            <div style={{ marginTop: 16 }}><Button onClick={consent} disabled={!agree || busy}>{busy ? "…" : "Принять и авторизовать домен"}</Button></div>
          </Card>
        ) : null}

        {step === "done" ? (
          <div style={{ display: "grid", gridTemplateColumns: mob ? "1fr" : "1fr 340px", gap: 20, alignItems: "start" }}>
            {/* ЛЕВО: счётчики + находки (паттерн RepoDetail) */}
            <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
              <Card pad={0}>
                <div style={{ display: "flex" }}>
                  <div style={{ padding: "18px 20px", flex: 1 }}>
                    <Caps>Хостов</Caps>
                    <div style={{ font: "400 24px var(--font-mono)", letterSpacing: "-0.03em", color: "var(--text-1)", marginTop: 10 }}>
                      {bb && bb.scan ? bb.scan.n_hosts : "—"}</div>
                  </div>
                  {stat("Находок", bb && bb.scan ? (bb.scan.n_findings || "0") : "—", (bb && bb.scan && bb.scan.n_findings) ? "var(--sev-critical)" : "var(--confirm)")}
                  {stat("Функций", active.size || "—")}
                </div>
              </Card>

              <Card pad={0}>
                {bb && bb.scan && (bb.scan.status === "running" || bb.scan.status === "queued") ? (
                  <div style={{ padding: "26px 20px", font: "13px var(--font-mono)", color: "var(--accent)" }}>
                    ⟳ Аргус сканирует внешнюю поверхность…</div>
                ) : bb && bb.findings && bb.findings.length ? bb.findings.map((f, i) => (
                  <div key={i}>
                    <div onClick={() => setOpenF(openF === i ? -1 : i)}
                      style={{ display: "flex", alignItems: "center", gap: 12, padding: "13px 18px", cursor: "pointer",
                        borderTop: i ? "1px solid var(--border-1)" : "none" }}
                      onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
                      onMouseLeave={e => e.currentTarget.style.background = "transparent"}>
                      <UI.SevDot level={f.severity} />
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ font: "13.5px var(--font-ui)", color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.title || f.kind}</div>
                        <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 3, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.url} · {f.kind}</div>
                      </div>
                      <span style={{ font: "10px var(--font-mono)", textTransform: "uppercase", color: sevColor(f.severity), flex: "none" }}>{f.severity}</span>
                    </div>
                    {openF === i ? (
                      <div style={{ padding: "2px 18px 16px 42px", background: "var(--bg-2)" }}>
                        <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-2)", wordBreak: "break-all", paddingTop: 8 }}>{f.url}</div>
                        {f.evidence ? <div style={{ font: "12.5px/1.6 var(--font-ui)", color: "var(--text-2)", marginTop: 8 }}>{f.evidence}</div> : null}
                        {f.tags && f.tags.length ? (
                          <div style={{ marginTop: 10, display: "flex", gap: 6, flexWrap: "wrap" }}>
                            {f.tags.map((t, j) => <span key={j} style={{ font: "10px var(--font-mono)", color: "var(--text-3)", border: "1px solid var(--border-1)", borderRadius: 4, padding: "1px 6px" }}>{t}</span>)}</div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                )) : (
                  <div style={{ padding: "26px 20px", font: "13px var(--font-ui)", color: (bb && bb.scan) ? "var(--confirm)" : "var(--text-3)" }}>
                    {bb && bb.scan ? "Внешних экспозиций не найдено — чисто." : "Ещё не сканировался — запусти Аргус справа."}</div>
                )}
              </Card>
            </div>

            {/* ПРАВО: скан-контролы + функции этого домена */}
            <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <Card pad={18}>
                <Caps style={{ marginBottom: 12 }}>Скан внешней поверхности</Caps>
                {(!bb || !bb.scan || bb.scan.status === "done" || bb.scan.status === "failed") ? (
                  <>
                    <Button block onClick={() => startBB(false)} disabled={bbBusy}>{bbBusy ? "…" : (bb && bb.scan ? "Пересканировать ▶" : "Запустить Аргус ▶")}</Button>
                    <Button block variant="secondary" size="sm" style={{ marginTop: 10 }} onClick={() => startBB(true)} disabled={bbBusy}>Глубокий (Amass)</Button>
                  </>
                ) : <div style={{ font: "13px var(--font-mono)", color: "var(--accent)" }}>⟳ {bb.scan.status === "queued" ? "в очереди…" : "сканирую…"}</div>}
                {bb && bb.scan && bb.scan.status === "failed" ? <div style={{ color: "var(--sev-critical)", font: "12px var(--font-ui)", marginTop: 10 }}>Ошибка: {bb.scan.error || "скан не удался"}</div> : null}
                {bb && bb.scan && bb.scan.status === "done" ? <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 10 }}>{bb.scan.deep ? "глубокий (Amass)" : "быстрый"} · {bb.scan.n_hosts} хостов</div> : null}
              </Card>

              <Card pad={18}>
                <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
                  <Caps style={{ flex: 1 }}>Функции этого домена</Caps>
                  <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-2)" }}>{rub(monthly)}/мес</span>
                </div>
                <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginBottom: 14 }}>
                  Помесячные списываются с баланса при включении. Работает только по подтверждённому домену.</div>
                <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                  {catalog.map(a => {
                    const on = active.has(a.id);
                    return (
                      <div key={a.id} style={{ display: "flex", gap: 11, alignItems: "flex-start" }}>
                        <Toggle on={on} disabled={busyAddon === a.id} onClick={() => toggle(a)} />
                        <div style={{ minWidth: 0 }}>
                          <div style={{ display: "flex", alignItems: "baseline", gap: 7, flexWrap: "wrap" }}>
                            <span style={{ fontSize: 12 }}>{a.icon}</span>
                            <span style={{ font: "510 13px var(--font-ui)", color: on ? "var(--text-1)" : "var(--text-2)" }}>{a.name}</span>
                          </div>
                          <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 4 }}>{a.desc}</div>
                          <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>{rub(a.price)} / мес</div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </Card>
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
