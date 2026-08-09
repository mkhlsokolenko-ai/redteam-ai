// Раскрытие KPI: как считается, из чего складывается — всё из window.EVENTS.
function buildKpi() {
  const S = window.STATS, E = window.EVENTS;
  const sevs = ["critical", "high", "medium", "low"];
  // Плитка «Confirmed сейчас» → состав считаем по тому же срезу, что и значение
  const confirmedOpen = S.open.filter(e => e.confidence === "confirmed");
  const repoRow = repo => {
    const list = confirmedOpen.filter(e => e.repo === repo);
    return [repo, ...sevs.map(s => String(S.bySev(list, s))), String(list.length)];
  };
  const totals = sevs.map(s => String(S.bySev(confirmedOpen, s)));
  const aiRows = Object.entries(S.aiOpen.reduce((a, e) => ((a[e.cls] = (a[e.cls] || 0) + 1), a), {}))
    .sort((a, b) => b[1] - a[1])
    .map(([cls, n]) => {
      const repos = [...new Set(S.aiOpen.filter(e => e.cls === cls).map(e => e.repo))];
      return [cls + " " + window.CLASSES[cls].name.toLowerCase(), String(n), repos.slice(0, 2).join(", "), "0", "EXPLOITABLE"];
    });
  const sevMttr = sevs.map(s => {
    const cl = S.closed.filter(e => e.sev === s);
    const sla = { critical: "3 д", high: "7 д", medium: "30 д", low: "90 д" }[s];
    const limit = { critical: 3, high: 7, medium: 30, low: 90 }[s];
    const viol = cl.filter(e => (e.closedAt - e.found) / 86400000 > limit).length;
    return [s, String(cl.length), S.mttrOf(cl), sla, String(viol)];
  });
  const noCr = S.closed.filter(e => !e.reviewer);
  sevMttr.push(["Без CR", String(noCr.length), S.mttrOf(noCr), "—", "—"]);

  return {
    exploitable: {
      title: "Confirmed сейчас", value: String(S.confirmed), color: "var(--sev-critical)",
      formula: "COUNT(findings WHERE verdict = EXPLOITABLE\n              AND confidence = confirmed\n              AND closed_at IS NULL)",
      note: "В счёт риска идут только находки, по которым согласились оба судьи. Needs review и Likely FP видны отдельно и в это число не входят — уверенность мы не прячем за общей цифрой.",
      stats: [["Confirmed", String(S.confirmed)], ["Needs review", String(S.review)],
        ["Likely FP", String(S.likelyFp)], ["Открытых всего", String(S.exploitable)]],
      breakdown: { caps: "Состав числа — только confirmed · клик по строке открывает историю репозитория",
        cols: ["Репозиторий", "critical", "high", "medium", "low", "Итого"],
        rows: window.REPOS.map(repoRow),
        total: ["Итого", ...totals, String(S.confirmed)] },
      proof: [
        "Считается по срезу на 14:02, коммит 3f2a9c1 — тот же снимок, что в списке находок и в срезах.",
        "Уверенность — отдельная ось от критичности: " + S.review + " находок вынесены человеку (судьи разошлись), " + S.likelyFp + " опровергнуты со-гейтом и остаются видимыми приглушёнными.",
        "Дедуп по fingerprint; fixed и wontfix исключены, regressed возвращаются в счёт автоматически.",
      ],
    },
    new: {
      title: "Новых с прошлого скана", value: String(S.newCount), color: "var(--sev-high)",
      formula: "COUNT(findings WHERE first_seen_at > previous_scan_at) — сравнение по fingerprint",
      note: "NEW-vs-KNOWN: алерт уходит только на новое, известные находки не флудят каналы. Окно — последние " + (S.scanWindow / 60) + " ч.",
      stats: [["Появилось", String(S.newCount)], ["Из них critical", String(S.bySev(S.newOnes, "critical"))],
        ["Запушено агентом", String(S.newOnes.filter(e => window.ACTORS[e.pusher].type === "agent").length)],
        ["Без CR", String(S.newOnes.filter(e => !e.reviewer).length)]],
      breakdown: { caps: "Что появилось — клик открывает срез класса",
        cols: ["ID", "Класс", "Репозиторий", "PR", "Кто запушил"],
        rows: [...S.newOnes].sort((a, b) => b.found - a.found).map(e => [e.id,
          e.cls + " " + window.CLASSES[e.cls].name.toLowerCase(), e.repo, e.pr,
          window.ACTORS[e.pusher].name + (window.ACTORS[e.pusher].type === "agent" ? " · агент" : "")]),
        total: ["Итого", String(S.newCount) + " находок", "—", "—",
          S.newOnes.filter(e => window.ACTORS[e.pusher].type === "agent").length + " запушено агентом"] },
      proof: [
        "Окно совпадает с интервалом между сканами — находка старше окна считается известной и алерт не шлёт.",
        "Regressed попадают сюда повторно: fingerprint совпал с ранее закрытой находкой.",
        "Алерты ушли в PR-комментарий и Slack #appsec, тикет заводится только на critical.",
      ],
    },
    mttr: {
      title: "MTTR", value: S.mttr, color: "var(--text-1)",
      formula: "AVG(closed_at − first_seen_at) по всем закрытым находкам снимка",
      note: "SLA: critical — 3 дня, high — 7, medium — 30. Считаем по календарным дням.",
      stats: [["Закрыто", String(S.closed.length)], ["Открыто сейчас", String(S.exploitable)],
        ["MTTR critical", S.mttrOf(S.closed.filter(e => e.sev === "critical"))],
        ["Закрыто без CR", String(S.closed.filter(e => !e.reviewer).length)]],
      breakdown: { caps: "По severity — клик открывает срез", cols: ["Severity", "Закрыто", "MTTR", "SLA", "Нарушений"], rows: sevMttr },
      proof: [
        "Отсчёт от first_seen (момент скана), а не от момента триажа — иначе метрика прячет очередь.",
        "Reopened считаются заново: время до повторного фикса добавляется отдельной записью.",
        "Строка «Без CR» показывает, как отсутствие ревью растягивает время до фикса.",
      ],
    },
    aidebt: {
      title: "AI-native долг", value: String(S.aiDebt), color: "var(--tag-violet)",
      formula: "COUNT(open findings WHERE class.kind = ai-native) · доля от всех открытых",
      note: "10 из 17 классов таксономии — AI-native. Классический SAST их структурно не видит (Semgrep = 0.00).",
      stats: [["AI-native открыто", String(S.aiDebt)], ["Классика открыто", String(S.exploitable - S.aiDebt)],
        ["Доля AI-native", S.aiShare + "%"], ["Классов затронуто", String(new Set(S.aiOpen.map(e => e.cls)).size)]],
      breakdown: { caps: "По классам — клик открывает срез класса",
        cols: ["Класс", "Открыто", "Репозитории", "Semgrep", "Наш вердикт"], rows: aiRows,
        total: ["Итого", String(S.aiDebt), String(new Set(S.aiOpen.map(e => e.repo)).size) + " репо", "0", "—"] },
      proof: [
        "Колонка Semgrep — сколько тех же находок дал Layer-0: ноль на всех AI-native классах.",
        "Долг растёт быстрее классики — отдельная метрика нужна, чтобы он не размывался в общем счёте.",
        "Каждая строка ведёт в срез класса: там видно, в каких репозиториях и когда это появилось.",
      ],
    },
  };
}

window.KpiDrill = function KpiDrill({ go, kpiKey }) {
  const { Card, Button, Caps } = UI;
  const KPI = React.useMemo(buildKpi, []);
  const k = KPI[kpiKey] || KPI.exploitable;
  const b = k.breakdown;
  const grid = "minmax(180px, 1.4fr) " + b.cols.slice(1).map(() => "1fr").join(" ");
  // первый столбец таблицы задаёт срез: репозиторий / класс / severity
  const scopeOf = (first) => {
    if (kpiKey === "exploitable") return { repo: first };
    if (kpiKey === "aidebt") return { cls: first.split(" ")[0] };
    if (kpiKey === "mttr") return ["critical", "high", "medium", "low"].includes(first) ? { sev: first } : null;
    if (kpiKey === "new") { const row = b.rows.find(r => r[0] === first); return row ? { cls: row[1].split(" ")[0] } : null; }
    return null;
  };
  return (
    <div>
      <PageHead title={k.title} sub={"скан 3f2a9c1 · 14:02 · режим balanced"}
        right={<React.Fragment>
          <Button variant="secondary" size="sm">Экспорт CSV</Button>
          <Button variant="ghost" size="sm" onClick={() => go("dash")}>← К дашборду</Button>
        </React.Fragment>} />
      <div style={{ padding: "24px 32px 48px", display: "flex", flexDirection: "column", gap: 20 }}>
        <div style={{ display: "flex", gap: 20, alignItems: "stretch" }}>
          <Card pad={24} style={{ width: 260, flex: "none" }}>
            <Caps>Значение на дашборде</Caps>
            <div style={{ font: "400 64px/1 var(--font-mono)", letterSpacing: "-0.03em", color: k.color, margin: "16px 0 0" }}>{k.value}</div>
          </Card>
          <Card pad={24} style={{ flex: 1, minWidth: 0 }}>
            <Caps>Как считается</Caps>
            <pre style={{ margin: "12px 0 14px", background: "var(--bg-inset)", border: "1px solid var(--border-1)",
              borderRadius: "var(--radius-m)", padding: "12px 14px", font: "12.5px/1.6 var(--font-mono)",
              color: "var(--text-body)", whiteSpace: "pre-wrap" }}>{k.formula}</pre>
            <div style={{ font: "14px/1.5 var(--font-ui)", color: "var(--text-body)", textWrap: "pretty" }}>{k.note}</div>
          </Card>
        </div>

        <Card pad={0}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)" }}>
            {k.stats.map(([l, v], i) => (
              <div key={l} style={{ padding: "18px 20px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                <Caps>{l}</Caps>
                <div style={{ font: "400 28px/1.15 var(--font-mono)", letterSpacing: "-0.03em", color: "var(--text-1)", marginTop: 10 }}>{v}</div>
              </div>
            ))}
          </div>
        </Card>

        <Card pad={0} style={{ overflowX: "auto" }}>
          <div style={{ padding: "16px 20px 12px", borderBottom: "1px solid var(--border-1)", minWidth: 720 }}>
            <Caps>{b.caps}</Caps>
          </div>
          <div style={{ display: "grid", gridTemplateColumns: grid, gap: 12, padding: "10px 20px",
            borderBottom: "1px solid var(--border-1)", minWidth: 720 }}>
            {b.cols.map((c, i) => <Caps key={c} style={{ textAlign: i ? "right" : "left" }}>{c}</Caps>)}
          </div>
          {b.rows.map((r, ri) => {
            const sc = scopeOf(r[0]);
            return (
            <div key={ri} onClick={() => sc && go("scope", { scope: sc })}
              title={sc ? "Открыть историю: " + r[0] : undefined}
              onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
              onMouseLeave={e => e.currentTarget.style.background = "transparent"}
              style={{ display: "grid", gridTemplateColumns: grid, gap: 12, padding: "12px 20px", cursor: sc ? "pointer" : "default",
                borderTop: ri ? "1px solid var(--border-1)" : "none", minWidth: 720 }}>
              {r.map((cell, ci) => (
                <span key={ci} style={{ font: (ci ? "400 13px var(--font-mono)" : "400 13px var(--font-ui)"),
                  color: ci ? "var(--text-body)" : "var(--text-1)", textAlign: ci ? "right" : "left",
                  overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{cell}</span>
              ))}
            </div>
            );
          })}
          {b.total ? (
            <div style={{ display: "grid", gridTemplateColumns: grid, gap: 12, padding: "12px 20px",
              borderTop: "1px solid var(--border-2)", minWidth: 720 }}>
              {b.total.map((cell, ci) => (
                <span key={ci} style={{ font: "400 13px var(--font-mono)", color: "var(--text-1)",
                  textAlign: ci ? "right" : "left" }}>{cell}</span>
              ))}
            </div>
          ) : null}
        </Card>

        <Card pad={24}>
          <Caps style={{ marginBottom: 14 }}>Почему цифре можно верить</Caps>
          <div style={{ display: "flex", flexDirection: "column", gap: 10, maxWidth: 760 }}>
            {k.proof.map((p, i) => (
              <div key={i} style={{ display: "flex", gap: 12 }}>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-3)", flex: "none", marginTop: 2 }}>
                  {String(i + 1).padStart(2, "0")}</span>
                <span style={{ font: "400 14px/1.5 var(--font-ui)", color: "var(--text-body)", textWrap: "pretty" }}>{p}</span>
              </div>
            ))}
          </div>
        </Card>

        <div style={{ display: "flex", gap: 10 }}>
          <Button onClick={() => go("findings")}>Открыть находки</Button>
          <Button variant="secondary" onClick={() => go("ci")}>Посмотреть скан</Button>
        </div>
      </div>
    </div>
  );
};
