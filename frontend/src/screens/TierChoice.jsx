// Выбор глубины скана — решение, а не настройка. LocMeter считает строки → цену.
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

export default function TierChoice({ repo, user, onPick, onBack, onLogin }) {
  const { TopNav, Button, Caps, LocMeter } = UI;
  const [sel, setSel] = React.useState("fast");
  const [est, setEst] = React.useState(null);
  const [err, setErr] = React.useState("");

  React.useEffect(() => {
    api.estimatePublic(repo.startsWith("http") ? repo : "https://" + repo)
      .then(setEst).catch(e => setErr(e.message || "Не удалось оценить объём"));
  }, [repo]);

  const anon = !user;
  const costFast = est ? est.cost_fast_kopecks : 0;
  const costThorough = est ? est.cost_thorough_kopecks : 0;
  // цена в LocMeter: для анонима быстрый = демо бесплатно
  const price = sel === "fast" ? (anon ? 0 : costFast) : costThorough;
  const priceNote = sel === "fast"
    ? (anon ? "демо-скан бесплатно" : "1 ₽ за 100 строк, минимум 50 ₽")
    : "3 ₽ за 100 строк, минимум 150 ₽";

  const go = () => {
    if (sel === "thorough" && anon) return onLogin();
    onPick(sel);
  };
  const ctaPrice = sel === "fast" ? (anon ? "" : " · " + rub(costFast)) : " · " + rub(costThorough);

  return (
    <div>
      <TopNav onHome={onBack} right={<Button variant="ghost" size="sm" onClick={onBack}>← Назад</Button>} />
      <div style={{ maxWidth: 840, margin: "0 auto", padding: "56px 24px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 26px var(--font-ui)", letterSpacing: "-0.012em", margin: 0, color: "var(--text-1)" }}>
          Насколько глубоко смотреть?</h2>
        <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginTop: 6, marginBottom: 20 }}>
          {repo.replace(/^https?:\/\//, "")}</div>

        {err ? <div style={{ color: "var(--sev-critical)", font: "13px var(--font-ui)", marginBottom: 16 }}>{err}</div> : null}

        <LocMeter lines={est ? est.loc : 0} price={est ? price : null} priceNote={priceNote} run={!!est} />

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14, marginTop: 14 }}>
          {["fast", "thorough"].map(k => {
            const t = TIERS[k];
            const shownPrice = k === "fast" ? (anon ? "демо бесплатно" : rub(costFast)) : rub(costThorough);
            return (
              <button key={k} onClick={() => setSel(k)}
                style={{ textAlign: "left", padding: 22, borderRadius: "var(--radius-l)", cursor: "pointer",
                  border: "1px solid " + (sel === k ? "var(--border-2)" : "var(--border-1)"),
                  background: sel === k ? "rgba(255,255,255,0.06)" : "var(--bg-1)", transition: "all var(--transition-fast)" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span style={{ fontSize: 17 }}>{t.icon}</span>
                  <span style={{ font: "510 16px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{t.label}</span>
                  <span style={{ font: "510 13px var(--font-mono)", color: k === "fast" && anon ? "var(--confirm)" : "var(--text-1)" }}>{shownPrice}</span>
                </div>
                <div style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 12 }}>{t.what}</div>
                <div style={{ font: "12px/1.9 var(--font-mono)", color: "var(--text-3)", marginTop: 12 }}>
                  <div>время <span style={{ color: "var(--text-body)" }}>{t.time}</span></div>
                  <div>судьи <span style={{ color: "var(--text-body)" }}>{t.judge}</span></div>
                  <div>цепочка атаки <span style={{ color: k === "fast" ? "var(--text-3)" : "var(--confirm)" }}>
                    {k === "fast" ? "у части находок" : "у каждой находки"}</span></div>
                </div>
              </button>
            );
          })}
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 14, marginTop: 24, flexWrap: "wrap" }}>
          <Button size="lg" onClick={go} disabled={!est}>{TIERS[sel].cta}{ctaPrice}</Button>
          <span style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-3)", flex: 1, minWidth: 260 }}>
            {sel === "fast"
              ? (anon ? "Демо-скан бесплатный и без регистрации. Глубину поднимешь после." : "Списываем с баланса после скана.")
              : anon ? "Тщательный скан — после входа: спишем с баланса, нет находок — не списываем."
                     : "Списываем с баланса после скана. Нет подтверждённых находок — не списываем."}</span>
        </div>
        <a href="/pricing" style={{ display: "inline-block", font: "12.5px var(--font-ui)", color: "var(--text-2)", marginTop: 16 }}>
          Как считается цена →</a>
      </div>
    </div>
  );
}
