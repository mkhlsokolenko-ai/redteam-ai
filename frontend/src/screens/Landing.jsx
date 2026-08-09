// S1 — Landing: ввод GitHub-URL + живой счётчик + запуск демо-скана. Портирован из дизайна.
import React from "react";
import { UI } from "../ui.jsx";

function Counter() {
  const target = { repos: 1441, files: 198474, vulns: 356 };
  const [v, setV] = React.useState({ repos: 0, files: 0, vulns: 0 });
  React.useEffect(() => {
    const t0 = performance.now(), dur = 1400;
    let raf;
    const tick = (t) => {
      const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      setV({ repos: Math.round(target.repos * e), files: Math.round(target.files * e), vulns: Math.round(target.vulns * e) });
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, []);
  const fmt = n => n.toLocaleString("ru-RU");
  const Item = ({ n, l }) => (
    <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
      <span style={{ font: "510 40px/1.15 var(--font-mono)", fontVariantNumeric: "tabular-nums" }}>{fmt(n)}</span>
      <span style={{ font: "12.5px var(--font-ui)", color: "var(--text-3)" }}>{l}</span>
    </div>
  );
  return (
    <div style={{ display: "flex", gap: 48, justifyContent: "center", marginTop: 32, padding: "24px 32px",
      background: "var(--bg-1)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-l)" }}>
      <Item n={v.repos} l="репозиториев проверено" />
      <Item n={v.files} l="файлов проанализировано" />
      <Item n={v.vulns} l="подтверждённых уязвимостей" />
    </div>
  );
}

export default function Landing({ onScan, onLogin }) {
  const { Button, Wordmark } = UI;
  const [url, setUrl] = React.useState("");
  const [err, setErr] = React.useState("");
  const [focus, setFocus] = React.useState(false);
  const scan = () => {
    const v = url.trim();
    if (!v) { setErr("Вставь ссылку на репозиторий"); return; }
    if (!/^(https?:\/\/)?(www\.)?github\.com\/[^/]+\/[^/]+/.test(v)) {
      setErr("Только публичный github.com/* — для приватного кода смотри on-prem"); return;
    }
    const norm = v.startsWith("http") ? v : "https://" + v.replace(/^www\./, "");
    onScan(norm);
  };
  return (
    <div>
      <div style={{ display: "flex", alignItems: "center", padding: "0 32px", height: 56 }}>
        <Wordmark />
        <div style={{ marginLeft: "auto", display: "flex", gap: 18, alignItems: "center" }}>
          <a href="/about" style={{ color: "var(--text-2)", font: "14px var(--font-ui)" }}>О нас</a>
          <a href="/methodology" style={{ color: "var(--text-2)", font: "14px var(--font-ui)" }}>Методика</a>
          <a href="/approach" style={{ color: "var(--text-2)", font: "14px var(--font-ui)" }}>Подход</a>
          <a href="/pricing" style={{ color: "var(--text-2)", font: "14px var(--font-ui)" }}>Цены</a>
          <Button variant="secondary" size="sm" onClick={onLogin}>Войти</Button>
        </div>
      </div>
      <div style={{ maxWidth: 760, margin: "0 auto", padding: "88px 24px 64px", textAlign: "center", animation: "rt-up 0.5s ease-out" }}>
        <h1 style={{ font: "590 52px/1.15 var(--font-ui)", margin: 0, letterSpacing: "-0.02em", textWrap: "balance" }}>
          Найди слепые зоны, которые прячет AI-код</h1>
        <p style={{ font: "400 16px/1.55 var(--font-ui)", color: "var(--text-2)", margin: "18px auto 0", maxWidth: 560, textWrap: "pretty" }}>
          RLS, IDOR, prompt injection, утечки данных наружу — то, что не видят обычные сканеры</p>
        <Counter />
        <div style={{ display: "flex", gap: 10, maxWidth: 620, margin: "40px auto 0" }}>
          <div style={{ flex: 1, display: "flex", alignItems: "center", background: "var(--bg-inset)",
            border: "1px solid " + (err ? "var(--sev-critical)" : focus ? "var(--accent)" : "var(--border-2)"),
            borderRadius: "var(--radius-m)", padding: "0 16px", height: 48, transition: "all var(--transition-fast)" }}>
            <input value={url} onFocus={() => setFocus(true)} onBlur={() => setFocus(false)}
              onChange={e => { setUrl(e.target.value); setErr(""); }}
              onKeyDown={e => e.key === "Enter" && scan()} placeholder="github.com/user/repo"
              style={{ flex: 1, background: "transparent", border: "none", outline: "none",
                color: "var(--text-1)", font: "400 14px var(--font-mono)", minWidth: 0 }} />
          </div>
          <Button size="lg" style={{ height: 48 }} onClick={scan}>Скан ▶</Button>
        </div>
        <div style={{ font: "12.5px var(--font-ui)", color: err ? "var(--sev-critical)" : "var(--text-3)", marginTop: 10 }}>
          {err || "только публичный репозиторий · без регистрации"}</div>
        <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 6 }}>
          анализируем код через AI — не сканируй здесь корпоративный/чувствительный код</div>
        <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)", marginTop: 24 }}>
          Находки: severity + confidence (✓ подтверждено / ⚠ требует проверки), без FP</div>
      </div>

      <footer style={{ borderTop: "1px solid var(--border-1)", marginTop: 40, padding: "24px 32px", textAlign: "center",
        font: "12px/1.7 var(--font-ui)", color: "var(--text-3)" }}>
        <div>© 2026 red-team.tech — сканер уязвимостей AI-кода</div>
        <div style={{ marginTop: 4 }}>
          Самозанятый Соколенко Михаил Вячеславович · ИНН 772374232935 · <a href="mailto:mkhlsokolenko@gmail.com" style={{ color: "var(--text-3)" }}>mkhlsokolenko@gmail.com</a>
        </div>
        <div style={{ marginTop: 6 }}>
          <a href="/pricing" style={{ color: "var(--text-3)" }}>Цены</a> · <a href="/terms" style={{ color: "var(--text-3)" }}>Оферта</a> · <a href="/privacy" style={{ color: "var(--text-3)" }}>Политика данных</a>
        </div>
      </footer>
    </div>
  );
}
