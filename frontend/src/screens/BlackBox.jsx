// Black-box: скан живого сайта. Без подтверждённого владения не запускается.
// Реальный флоу бэкенда: домен → DNS-TXT/файл (контроль над доменом) → RoE-согласие → авторизован.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const STEPS = [
  ["Домен", "какую цель смотрим"],
  ["Проверка", "подтвердить владение"],
  ["Согласие", "правила теста (RoE)"],
  ["Готово", "домен авторизован"],
];

function Stepper({ at }) {
  return (
    <div style={{ display: "flex", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)", overflow: "hidden" }}>
      {STEPS.map(([t, d], i) => {
        const done = i < at, now = i === at;
        return (
          <div key={t} style={{ flex: 1, padding: "12px 14px", background: now ? "var(--bg-2)" : "transparent",
            borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 7 }}>
              <span style={{ font: "11px var(--font-mono)", width: 12, flex: "none",
                color: done ? "var(--confirm)" : now ? "var(--accent)" : "var(--text-3)" }}>
                {done ? "✓" : now ? "●" : "○"}</span>
              <span style={{ font: "510 12.5px var(--font-ui)", color: done || now ? "var(--text-1)" : "var(--text-3)" }}>{t}</span>
            </div>
            <div style={{ font: "11px var(--font-ui)", color: "var(--text-3)", marginTop: 5 }}>{d}</div>
          </div>
        );
      })}
    </div>
  );
}

const Row = ({ k, v, mono = true, copy }) => (
  <div style={{ display: "flex", gap: 12, alignItems: "baseline" }}>
    <span style={{ font: "11.5px var(--font-mono)", textTransform: "uppercase", letterSpacing: "-0.02em",
      color: "var(--text-3)", width: 90, flex: "none" }}>{k}</span>
    <span style={{ font: (mono ? "13px var(--font-mono)" : "13px var(--font-ui)"), color: "var(--text-1)",
      flex: 1, wordBreak: "break-all" }}>{v}</span>
    {copy ? <button onClick={() => { navigator.clipboard?.writeText(copy); UI.toast("Скопировано"); }}
      style={{ background: "transparent", border: "1px solid var(--border-1)", borderRadius: "var(--radius-s)",
        color: "var(--text-2)", font: "11px var(--font-mono)", padding: "2px 8px", cursor: "pointer", flex: "none" }}>копировать</button> : null}
  </div>
);

export default function BlackBox({ onHome, onBilling, user, go }) {
  const { AuthNav, Card, Button, Caps } = UI;
  const mob = UI.useIsMobile(680);
  const [step, setStep] = React.useState("domain");
  const [val, setVal] = React.useState("");
  const [method, setMethod] = React.useState("dns-txt");
  const [info, setInfo] = React.useState(null);       // ответ бэкенда (инструкции + статус)
  const [busy, setBusy] = React.useState(false);
  const [err, setErr] = React.useState("");
  const [agree, setAgree] = React.useState(false);
  const [bb, setBb] = React.useState(null);            // {scan, findings}
  const [bbBusy, setBbBusy] = React.useState(false);
  const [myDomains, setMyDomains] = React.useState([]);

  const at = { domain: 0, verify: 1, consent: 2, done: 3 }[step];

  const loadDomains = React.useCallback(async () => {
    try { setMyDomains(await api.listDomains()); } catch {}
  }, []);
  React.useEffect(() => { loadDomains(); }, [loadDomains]);
  const openDomain = (d) => {
    setErr(""); setBb(null); setInfo({ id: d.id, domain: d.domain });
    setStep(d.authorized ? "done" : (d.status === "verified" ? "consent" : "verify"));
  };

  const loadBB = React.useCallback(async (id) => {
    try { const r = await api.blackboxResults(id); setBb(r); return r; } catch { return null; }
  }, []);
  const startBB = async (deep = false) => {
    setErr(""); setBbBusy(true);
    try { await api.startBlackbox(info.id, deep); UI.toast("👁 Аргус запущен — сканирую внешнюю поверхность…", "info"); }
    catch (e) { setErr(e.message || "Ошибка запуска"); UI.toast(e.message || "Ошибка", "err"); }
    finally { setBbBusy(false); }
  };
  React.useEffect(() => {
    if (step !== "done" || !info) return;
    let stop = false, t;
    const tick = async () => {
      const r = await loadBB(info.id);
      const st = r && r.scan && r.scan.status;
      if (!stop && (st === "queued" || st === "running")) t = setTimeout(tick, 4000);
    };
    tick();
    return () => { stop = true; clearTimeout(t); };
  }, [step, info, loadBB, bbBusy]);

  const sevColor = s => ({ critical: "var(--sev-critical)", high: "var(--sev-high)",
    medium: "var(--sev-medium, #D4B106)", low: "var(--text-3)" }[s] || "var(--text-3)");

  const addDomain = async () => {
    const d = val.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(d)) return setErr("Похоже на неполный домен — например shop.ru");
    setErr(""); setBusy(true);
    try {
      const r = await api.addDomain(d, method);
      setInfo(r); setVal(d); setStep("verify");
    } catch (e) { setErr(e.message || "Не удалось добавить домен"); }
    finally { setBusy(false); }
  };

  const verify = async () => {
    setErr(""); setBusy(true);
    try {
      const r = await api.verifyDomain(info.id);
      if (r.status === "verified") { setInfo(i => ({ ...i, ...r })); setStep("consent"); }
      else setErr(r.hint || "Запись не найдена — проверь публикацию и подожди DNS-пропагацию");
    } catch (e) { setErr(e.message || "Ошибка проверки"); }
    finally { setBusy(false); }
  };

  const consent = async () => {
    setErr(""); setBusy(true);
    try {
      const r = await api.consentDomain(info.id, true);
      setInfo(i => ({ ...i, ...r })); setStep("done");
    } catch (e) { setErr(e.message || "Ошибка согласия"); }
    finally { setBusy(false); }
  };

  const inputStyle = {
    flex: 1, background: "var(--bg-inset)", border: "1px solid var(--border-2)", borderRadius: "var(--radius-m)",
    padding: "0 14px", height: 40, color: "var(--text-1)", font: "13.5px var(--font-mono)", outline: "none",
  };

  return (
    <div>
      <AuthNav go={go} active="blackbox" user={user} />
      <div style={{ maxWidth: 720, margin: "0 auto", padding: "44px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 6 }}>
          <span style={{ fontSize: 17 }}>🌐</span>
          <h2 style={{ font: "510 24px var(--font-ui)", margin: 0 }}>Black-box — скан живого сайта</h2>
        </div>
        <p style={{ font: "14px/1.6 var(--font-ui)", color: "var(--text-2)", margin: "0 0 24px" }}>
          Смотрим снаружи, как атакующий: открытые эндпоинты, забытые админки, утечки в ответах, обход
          авторизации. Кода не видим — поэтому сначала подтверждаем, что домен твой.</p>

        <Stepper at={at} />

        {step === "domain" ? (
          <>
          <Card pad={24} style={{ marginTop: 18 }}>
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
          {myDomains.length ? (
            <Card pad={20} style={{ marginTop: 14 }}>
              <Caps style={{ marginBottom: 10 }}>Мои домены</Caps>
              {myDomains.map((d, i) => (
                <div key={d.id} style={{ display: "flex", alignItems: "center", gap: 10, padding: "10px 0",
                  borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                  <span style={{ flex: 1, font: "13.5px var(--font-mono)", color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis" }}>{d.domain}</span>
                  <span style={{ font: "11.5px var(--font-mono)", flex: "none",
                    color: d.authorized ? "var(--confirm)" : "var(--text-3)" }}>
                    {d.authorized ? "авторизован" : (d.status === "verified" ? "нужно согласие" : "не подтверждён")}</span>
                  <Button variant="secondary" onClick={() => openDomain(d)}>{d.authorized ? "Отчёт Аргуса →" : "Продолжить"}</Button>
                </div>
              ))}
            </Card>
          ) : null}
          </>
        ) : null}

        {step === "verify" && info ? (
          <Card pad={24} style={{ marginTop: 18 }}>
            <Caps style={{ marginBottom: 14 }}>Подтверждение владения · {info.domain}</Caps>
            {method === "dns-txt" ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-body)", marginBottom: 4 }}>
                  Добавь TXT-запись в DNS домена:</div>
                <Row k="host" v={info.dns_txt.host} />
                <Row k="type" v={info.dns_txt.type} />
                <Row k="value" v={info.dns_txt.value} copy={info.dns_txt.value} />
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-body)", marginBottom: 4 }}>
                  Размести файл по адресу с этим содержимым:</div>
                <Row k="url" v={info.file.url} copy={info.file.url} />
                <Row k="содержимое" v={info.file.content} copy={info.file.content} />
              </div>
            )}
            {err ? <div style={{ color: "var(--sev-high)", font: "13px/1.5 var(--font-ui)", marginTop: 14 }}>{err}</div> : null}
            <div style={{ display: "flex", gap: 10, marginTop: 18, alignItems: "center" }}>
              <Button onClick={verify} disabled={busy}>{busy ? "Проверяю…" : "Проверить запись"}</Button>
              <button onClick={() => { setStep("domain"); setErr(""); }}
                style={{ background: "transparent", border: "none", cursor: "pointer", padding: 0,
                  font: "13px var(--font-ui)", color: "var(--text-2)" }}>Другой домен</button>
            </div>
            <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 14 }}>
              DNS может обновляться до нескольких часов. Если не нашли запись сразу — повтори позже.</div>
          </Card>
        ) : null}

        {step === "consent" && info ? (
          <Card pad={24} style={{ marginTop: 18 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 14 }}>
              <span style={{ width: 22, height: 22, borderRadius: 99, background: "var(--confirm-bg)", color: "var(--confirm)",
                display: "grid", placeItems: "center", font: "12px var(--font-mono)", flex: "none" }}>✓</span>
              <span style={{ font: "13px var(--font-mono)", color: "var(--confirm)" }}>владение доменом подтверждено</span>
              {info.rdap_registrant ? <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginLeft: "auto" }}>
                реестр: {info.rdap_registrant}</span> : null}
            </div>
            <Caps style={{ marginBottom: 10 }}>Правила теста (RoE)</Caps>
            <div style={{ font: "13px/1.7 var(--font-ui)", color: "var(--text-body)", padding: "14px 16px",
              background: "var(--bg-2)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)" }}>
              Я владею доменом <b style={{ fontWeight: 590 }}>{info.domain}</b> или официально уполномочен проводить
              его тестирование на безопасность. Принимаю условия и понимаю, что будет выполнен активный (black-box) тест.
              Запуск попадёт в журнал: аккаунт, IP, время, домен.</div>
            <label style={{ display: "flex", gap: 10, alignItems: "flex-start", marginTop: 16, cursor: "pointer",
              font: "13px/1.5 var(--font-ui)", color: "var(--text-1)" }}>
              <input type="checkbox" checked={agree} onChange={e => setAgree(e.target.checked)} style={{ marginTop: 3 }} />
              Согласен с правилами и подтверждаю право на тестирование этого домена</label>
            {err ? <div style={{ color: "var(--sev-critical)", font: "13px var(--font-ui)", marginTop: 10 }}>{err}</div> : null}
            <div style={{ marginTop: 16 }}>
              <Button onClick={consent} disabled={!agree || busy}>{busy ? "…" : "Принять и авторизовать домен"}</Button>
            </div>
          </Card>
        ) : null}

        {step === "done" && info ? (
          <>
            <Card pad={24} style={{ marginTop: 18 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
                <span style={{ width: 26, height: 26, borderRadius: 99, background: "var(--confirm-bg)", color: "var(--confirm)",
                  display: "grid", placeItems: "center", font: "13px var(--font-mono)", flex: "none" }}>✓</span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ font: "510 15px var(--font-mono)", color: "var(--text-1)" }}>{info.domain}</div>
                  <div style={{ font: "12.5px var(--font-ui)", color: "var(--confirm)", marginTop: 4 }}>
                    домен авторизован для black-box — владение + согласие RoE зафиксированы</div>
                </div>
              </div>
            </Card>
            <Card pad={20} style={{ marginTop: 14 }}>
              <Caps style={{ marginBottom: 12 }}>Что проверим снаружи</Caps>
              <div style={{ display: "grid", gridTemplateColumns: mob ? "1fr" : "1fr 1fr", gap: "10px 20px",
                font: "13px/1.5 var(--font-ui)", color: "var(--text-2)" }}>
                {["Эндпоинты без авторизации", "Забытые админки и dev-роуты", "IDOR перебором id",
                  "Утечки в ответах и заголовках", "Открытые бакеты и файлы", "Prompt injection в публичном чате",
                  "Публичные ссылки на отчёты", "Ошибки с трассировкой стека"].map(t => (
                  <div key={t} style={{ display: "flex", gap: 8 }}><span style={{ color: "var(--text-3)" }}>·</span>{t}</div>
                ))}
              </div>
            </Card>
            <Card pad={20} style={{ marginTop: 14 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: (bb && bb.scan) ? 14 : 0, flexWrap: "wrap" }}>
                <Caps style={{ flex: 1 }}>👁 Аргус — скан внешней поверхности</Caps>
                {(!bb || !bb.scan || bb.scan.status === "done" || bb.scan.status === "failed") ? (
                  <>
                    <Button onClick={() => startBB(false)} disabled={bbBusy}>{bbBusy ? "…" : (bb && bb.scan ? "Пересканировать" : "Запустить Аргус")}</Button>
                    <Button variant="secondary" onClick={() => startBB(true)} disabled={bbBusy} title="Amass: активный перебор сабдоменов + ASN/netblock — дольше, глубже">Глубокий</Button>
                  </>
                ) : (
                  <span style={{ font: "13px var(--font-mono)", color: "var(--accent)" }}>
                    ⟳ {bb.scan.status === "queued" ? "в очереди…" : "сканирую…"}</span>
                )}
              </div>
              {bb && bb.scan && bb.scan.status === "failed" ? (
                <div style={{ color: "var(--sev-critical)", font: "13px var(--font-ui)" }}>Ошибка: {bb.scan.error || "скан не удался"}</div>
              ) : null}
              {bb && bb.scan && bb.scan.status === "done" ? (
                <div>
                  <div style={{ font: "12px var(--font-mono)", color: "var(--text-3)", marginBottom: 10 }}>
                    хостов: {bb.scan.n_hosts} · находок: {bb.scan.n_findings} · {bb.scan.deep ? "глубокий (Amass)" : "быстрый"}</div>
                  {bb.findings.length ? bb.findings.map((f, i) => (
                    <div key={i} style={{ display: "flex", gap: 10, padding: "8px 0", borderTop: i ? "1px solid var(--border-1)" : "none", alignItems: "baseline" }}>
                      <span style={{ width: 62, flex: "none", font: "10px var(--font-mono)", textTransform: "uppercase", color: sevColor(f.severity) }}>{f.severity}</span>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ font: "13px var(--font-ui)", color: "var(--text-1)" }}>{f.title || f.kind}</div>
                        <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", wordBreak: "break-all" }}>{f.url}{f.evidence ? " · " + f.evidence : ""}</div>
                      </div>
                    </div>
                  )) : <div style={{ color: "var(--confirm)", font: "13px var(--font-ui)" }}>✓ Внешних экспозиций не найдено.</div>}
                </div>
              ) : null}
            </Card>
            <div style={{ display: "flex", gap: 10, marginTop: 16 }}>
              <Button onClick={() => go && go("repos")}>К репозиториям</Button>
              <Button variant="secondary" onClick={() => (onHome ? onHome() : go && go("account"))}>В кабинет</Button>
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
}
