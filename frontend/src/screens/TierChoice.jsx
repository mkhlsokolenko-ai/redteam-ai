// Выбор глубины скана + развилка оплаты. Логика:
//  • репо ≤ лимита И бесплатное демо не использовано → «У вас есть 1 бесплатный скан» (быстрый бесплатно)
//  • репо > лимита ИЛИ демо использовано → платно: есть деньги → «Запустить · X₽»; нет → «Пополнить»
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";
const TIERS = {
  fast:     { icon: "⚡", label: "Быстрый", what: "широкий проход каскадом: находим кандидатов и явные дыры.",
    time: "секунды", judge: "один проход", cta: "Быстрый скан" },
  thorough: { icon: "🎯", label: "Тщательный", what: "полный каскад со вторым судьёй: цепочка атаки и PoC по каждой находке.",
    time: "1–3 минуты", judge: "два независимых судьи", cta: "Тщательный скан" },
};

export default function TierChoice({ repo, user, onPick, onBack, onLogin, onBilling }) {
  const { TopNav, Button, Caps, LocMeter } = UI;
  const isMobile = UI.useIsMobile();
  const [sel, setSel] = React.useState("fast");
  const [est, setEst] = React.useState(null);
  const [err, setErr] = React.useState("");

  React.useEffect(() => {
    api.estimatePublic(repo.startsWith("http") ? repo : "https://" + repo)
      .then(setEst).catch(e => setErr(e.message || "Не удалось оценить объём"));
  }, [repo]);

  const anon = !user;
  const balance = user ? user.balance_kopecks : 0;
  const costFast = est ? est.cost_fast_kopecks : 0;
  const costThorough = est ? est.cost_thorough_kopecks : 0;
  const cost = sel === "fast" ? costFast : costThorough;
  const demoLimit = est ? est.demo_max_loc : 7000;

  // бесплатное демо: зарегистрирован, не использовал, репо в лимите — и только быстрый тир
  const demoAvail = !!user && !user.demo_used && !!est && est.demo_eligible;
  const isFreeRun = demoAvail && sel === "fast";
  const enough = balance >= cost;

  const action = () => {
    if (anon) return onLogin();
    if (isFreeRun) return onPick("fast", "demo");     // бесплатный демо-скан
    if (!enough) return onBilling && onBilling();      // денег не хватает → пополнить
    onPick(sel, "paid");                               // платный скан
  };
  const btnLabel = anon ? "Войти для скана"
    : isFreeRun ? "🎁 Запустить бесплатно"
    : enough ? `${TIERS[sel].cta} · ${rub(cost)}`
    : `Пополнить баланс · нужно ${rub(cost)}`;

  // пояснение-баннер под размером
  let banner = null;
  if (est && user) {
    if (demoAvail) banner = { c: "var(--confirm)", t: `🎁 У вас есть 1 бесплатный скан. Быстрый — бесплатно${sel === "thorough" ? "; тщательный — за оплату с баланса" : ""}.` };
    else if (!est.demo_eligible && !user.demo_used) banner = { c: "var(--text-2)", t: `Репозиторий большой (~${(est.loc || 0).toLocaleString("ru-RU")} строк) — бесплатное демо до ${demoLimit.toLocaleString("ru-RU")} строк. Полный скан спишем с баланса.` };
    else if (user.demo_used) banner = { c: "var(--text-2)", t: "Бесплатный скан уже использован. Скан спишется с баланса (нет подтверждённых находок — не спишем)." };
  }

  return (
    <div>
      <TopNav onHome={onBack} right={<Button variant="ghost" size="sm" onClick={onBack}>← Назад</Button>} />
      <div style={{ maxWidth: 840, margin: "0 auto", padding: isMobile ? "32px 18px" : "56px 24px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 26px var(--font-ui)", letterSpacing: "-0.012em", margin: 0, color: "var(--text-1)" }}>
          Насколько глубоко смотреть?</h2>
        <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginTop: 6, marginBottom: 20 }}>
          {repo.replace(/^https?:\/\//, "")}{user ? ` · баланс ${rub(balance)}` : ""}</div>

        {err ? <div style={{ color: "var(--sev-critical)", font: "13px var(--font-ui)", marginBottom: 16 }}>{err}</div> : null}

        <LocMeter lines={est ? est.loc : 0} price={est ? (isFreeRun ? 0 : cost) : null}
          priceNote={isFreeRun ? "бесплатный скан" : sel === "fast" ? "1 ₽ за 500 строк, минимум 50 ₽" : "3 ₽ за 500 строк, минимум 150 ₽"} run={!!est} />

        {banner ? (
          <div style={{ marginTop: 14, padding: "11px 14px", borderRadius: "var(--radius-m)",
            background: "var(--bg-2)", border: "1px solid var(--border-1)", color: banner.c, font: "12.5px/1.5 var(--font-ui)" }}>
            {banner.t}</div>
        ) : null}

        <div style={{ display: "grid", gridTemplateColumns: isMobile ? "1fr" : "1fr 1fr", gap: 14, marginTop: 14 }}>
          {["fast", "thorough"].map(k => {
            const t = TIERS[k];
            const free = demoAvail && k === "fast";
            const shownPrice = free ? "бесплатно" : rub(k === "fast" ? costFast : costThorough);
            return (
              <button key={k} onClick={() => setSel(k)}
                style={{ textAlign: "left", padding: 22, borderRadius: "var(--radius-l)", cursor: "pointer",
                  border: "1px solid " + (sel === k ? "var(--border-2)" : "var(--border-1)"),
                  background: sel === k ? "rgba(255,255,255,0.06)" : "var(--bg-1)", transition: "all var(--transition-fast)" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span style={{ fontSize: 17 }}>{t.icon}</span>
                  <span style={{ font: "510 16px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{t.label}</span>
                  <span style={{ font: "510 13px var(--font-mono)", color: free ? "var(--confirm)" : "var(--text-1)" }}>{shownPrice}</span>
                </div>
                <div style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 12 }}>{t.what}</div>
                <div style={{ font: "12px/1.9 var(--font-mono)", color: "var(--text-3)", marginTop: 12 }}>
                  <div>время <span style={{ color: "var(--text-body)" }}>
                    {est ? (k === "fast" ? est.eta_fast_human : est.eta_thorough_human) : t.time}</span></div>
                  <div>судьи <span style={{ color: "var(--text-body)" }}>{t.judge}</span></div>
                  <div>цепочка атаки <span style={{ color: k === "fast" ? "var(--text-3)" : "var(--confirm)" }}>
                    {k === "fast" ? "у части находок" : "у каждой находки"}</span></div>
                </div>
              </button>
            );
          })}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 14, marginTop: 24, flexWrap: "wrap" }}>
          <Button size="lg" onClick={action} disabled={!est}>{btnLabel}</Button>
          {!isFreeRun && !anon && !enough ? (
            <span style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--sev-high)", flex: 1, minWidth: 220 }}>
              На балансе {rub(balance)} — не хватает {rub(cost - balance)}. Пополните и вернитесь к скану.</span>
          ) : (
            <span style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-3)", flex: 1, minWidth: 220 }}>
              Нет подтверждённых находок — не списываем.</span>
          )}
        </div>
        <a href="/pricing" style={{ display: "inline-block", font: "12.5px var(--font-ui)", color: "var(--text-2)", marginTop: 16 }}>
          Как считается цена →</a>
      </div>
    </div>
  );
}
