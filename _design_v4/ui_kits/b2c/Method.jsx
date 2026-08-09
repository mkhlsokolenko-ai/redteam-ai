// Методология: семейства классов, привязка к стандартам и что значит оценка.
const { Card, Button, Caps } = UI;

const plural = (n, one, few, many) => {
  const m10 = n % 10, m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return one;
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
  return many;
};

window.Method = function Method({ go, authed, balance }) {
  const [fam, setFam] = React.useState("all");
  const F = window.FAMILIES;
  const entries = Object.entries(window.CLASSES);
  const shown = fam === "all" ? entries : entries.filter(([id]) => id[0] === fam);
  return (
    <div>
      <Nav go={go} screen="method" authed={authed} balance={balance} />
      <div style={{ maxWidth: 980, margin: "0 auto", padding: "56px 24px 72px", animation: "rt-up 0.4s ease-out" }}>
        <h1 style={{ font: "590 34px/1.15 var(--font-ui)", letterSpacing: "-0.02em", margin: 0, color: "var(--text-1)" }}>
          Методология: 17 классов и что значат буквы</h1>
        <p style={{ font: "15.5px/1.6 var(--font-ui)", color: "var(--text-2)", margin: "16px 0 0", maxWidth: 660, textWrap: "pretty" }}>
          Буква в идентификаторе класса — это не порядок и не важность, а ответ на вопрос «что именно
          сломано». Одна и та же дыра может выглядеть по-разному в коде, но ломается всегда одна из четырёх вещей.
        </p>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)", gap: 14, marginTop: 32 }}>
          {Object.entries(F).map(([k, f]) => {
            const n = entries.filter(([id]) => id[0] === k).length;
            const active = fam === k;
            return (
              <button key={k} onClick={() => setFam(active ? "all" : k)}
                style={{ textAlign: "left", padding: 18, borderRadius: "var(--radius-l)", cursor: "pointer",
                  border: "1px solid " + (active ? "var(--border-2)" : "var(--border-1)"),
                  background: active ? "rgba(255,255,255,0.06)" : "var(--bg-1)",
                  transition: "all var(--transition-fast)" }}>
                <div style={{ display: "flex", alignItems: "baseline", gap: 10 }}>
                  <span style={{ font: "400 26px var(--font-mono)", letterSpacing: "-0.03em", color: "var(--text-1)" }}>{f.letter}</span>
                  <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginLeft: "auto" }}>{n} {plural(n, "класс", "класса", "классов")}</span>
                </div>
                <div style={{ font: "510 14px var(--font-ui)", color: "var(--text-1)", marginTop: 10 }}>{f.name}</div>
                <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 7, textWrap: "pretty" }}>{f.idea}</div>
              </button>
            );
          })}
        </div>

        <div style={{ marginTop: 32 }}>
          <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 12 }}>
            <Caps>Классы и привязка к стандартам</Caps>
            <span style={{ font: "12px var(--font-ui)", color: "var(--text-3)" }}>
              {fam === "all" ? "клик по семейству выше — чтобы отфильтровать" : "показано семейство " + F[fam].letter}</span>
          </div>
          <Card pad={0}>
            <div style={{ display: "grid", gridTemplateColumns: "minmax(180px, max-content) 1fr 210px",
              padding: "11px 20px", borderBottom: "1px solid var(--border-1)" }}>
              <Caps>класс</Caps><Caps>что происходит</Caps><Caps>стандарты</Caps>
            </div>
            {shown.map(([id, c], i) => (
              <div key={id} style={{ display: "grid", gridTemplateColumns: "minmax(180px, max-content) 1fr 210px", gap: 14,
                padding: "13px 20px", alignItems: "baseline", borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                <span><ClassTag cls={id} /></span>
                <span style={{ font: "13.5px/1.5 var(--font-ui)", color: "var(--text-body)", textWrap: "pretty" }}>{c.what}</span>
                <span style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {c.std.map(s => <UI.Tag key={s}>{s}</UI.Tag>)}</span>
              </div>
            ))}
          </Card>
          <div style={{ display: "flex", gap: 20, marginTop: 12, flexWrap: "wrap",
            font: "12px var(--font-ui)", color: "var(--text-3)" }}>
            <span>Фиолетовым помечены AI-native классы — {entries.filter(([, c]) => c.kind === "ai").length} из {entries.length}.
              Обычные SAST их не проверяют.</span>
          </div>
        </div>

        <div style={{ marginTop: 44 }}>
          <Caps style={{ marginBottom: 12 }}>Оценка репозитория — A, B, C, D, F</Caps>
          <p style={{ font: "13.5px/1.6 var(--font-ui)", color: "var(--text-2)", margin: "0 0 16px", maxWidth: 660 }}>
            Считаем плотность подтверждённого риска на 10 000 строк кода — иначе большой проект всегда
            выглядел бы хуже маленького. В оценку идут только находки со статусом «подтверждено»: спорные
            и опровергнутые её не портят.
          </p>
          <Card pad={0}>
            {window.GRADES.map(([g, short, rule, color], i) => (
              <div key={g} style={{ display: "flex", gap: 18, alignItems: "center", padding: "14px 20px",
                borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                <span style={{ flex: "none" }}><UI.Grade grade={g} size={32} /></span>
                <span style={{ font: "510 14px var(--font-ui)", color, width: 140, flex: "none" }}>{short}</span>
                <span style={{ font: "13px var(--font-ui)", color: "var(--text-2)", flex: 1 }}>{rule}</span>
              </div>
            ))}
          </Card>
        </div>

        <div style={{ marginTop: 44 }}>
          <Caps style={{ marginBottom: 12 }}>Три статуса уверенности</Caps>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 14 }}>
            {Object.entries(window.VERDICTS).map(([k, v]) => (
              <Card key={k} pad={18}>
                <VerdictTag verdict={k} />
                <div style={{ font: "13px/1.55 var(--font-ui)", color: "var(--text-2)", marginTop: 12, textWrap: "pretty" }}>{v.note}</div>
              </Card>
            ))}
          </div>
          <p style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-3)", margin: "14px 0 0", maxWidth: 660 }}>
            Критичность и уверенность — разные оси. «critical + нужна проверка» значит: если это правда,
            последствия тяжёлые, но мы пока не уверены. Смешивать эти оси в одно число — значит врать.
          </p>
        </div>

        <div style={{ display: "flex", gap: 12, marginTop: 40, alignItems: "center" }}>
          <Button onClick={() => go("landing")}>Проверить свой код</Button>
          <a href="#" onClick={e => { e.preventDefault(); go("about"); }}
            style={{ font: "13px var(--font-ui)", color: "var(--text-2)" }}>Как работает каскад →</a>
        </div>
      </div>
    </div>
  );
};
