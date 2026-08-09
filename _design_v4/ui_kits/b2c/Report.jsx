// Отчёт: чем поделиться с командой или заказчиком, с маскированием секретов и ПДн.
const { Card, Button, Caps, Chip } = UI;

window.Report = function Report({ go, balance, repo, addons }) {
  const [fmt, setFmt] = React.useState("pdf");
  const [scope, setScope] = React.useState("Только подтверждённые");
  const [redact, setRedact] = React.useState(true);
  const branded = Object.keys(addons || {}).some(r => (addons[r] || {}).brand);
  const pdnOn = Object.keys(addons || {}).some(r => (addons[r] || {}).pdn);
  const F = window.FINDINGS;
  const pick = {
    "Все находки": () => F,
    "Только подтверждённые": () => F.filter(f => f.conf === "confirmed"),
    "Critical и high": () => F.filter(f => f.sev === "critical" || f.sev === "high"),
    "Только AI-native": () => F.filter(f => window.CLASSES[f.cls].kind === "ai"),
  }[scope];
  const rows = pick();
  const FMT = { pdf: ["PDF", "показать команде или заказчику"], md: ["Markdown", "в тикет или README"],
    sarif: ["SARIF", "в GitHub Security tab"], csv: ["CSV", "в таблицу"] };
  return (
    <div>
      <Nav go={go} screen="report" authed balance={balance} />
      <PageHead title="Отчёт" sub={"секреты маскируются по умолчанию" + (pdnOn ? " · ПДн обезличены по 152-ФЗ" : "")}
        right={<Button size="sm">Скачать · {FMT[fmt][0]}</Button>} />
      <div style={{ maxWidth: 1100, margin: "0 auto", padding: "24px 32px 56px",
        display: "grid", gridTemplateColumns: "320px 1fr", gap: 20, alignItems: "start" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Формат</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {Object.entries(FMT).map(([k, [label, note]]) => (
                <button key={k} onClick={() => setFmt(k)}
                  style={{ textAlign: "left", padding: "11px 14px", borderRadius: "var(--radius-m)", cursor: "pointer",
                    border: "1px solid " + (fmt === k ? "var(--border-2)" : "var(--border-1)"),
                    background: fmt === k ? "rgba(255,255,255,0.06)" : "transparent",
                    transition: "all var(--transition-fast)" }}>
                  <div style={{ font: "510 13px var(--font-mono)", color: "var(--text-1)" }}>{label}</div>
                  <div style={{ font: "12px var(--font-ui)", color: "var(--text-2)", marginTop: 4 }}>{note}</div>
                </button>
              ))}
            </div>
          </Card>
          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Что включить</Caps>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {["Все находки", "Только подтверждённые", "Critical и high", "Только AI-native"].map(s =>
                <Chip key={s} active={scope === s} onClick={() => setScope(s)}>{s}</Chip>)}
            </div>
            <div style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)", marginTop: 14 }}>
              войдёт <span style={{ color: "var(--text-1)" }}>{rows.length}</span> находок</div>
          </Card>
          <Card pad={20}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Caps style={{ flex: 1 }}>Маскировать секреты</Caps>
              <Toggle on={redact} onClick={() => setRedact(v => !v)} />
            </div>
            <pre style={{ margin: "12px 0 0", background: "var(--bg-inset)", border: "1px solid var(--border-1)",
              borderRadius: "var(--radius-s)", padding: "10px 12px", font: "11.5px/1.7 var(--font-mono)",
              color: redact ? "var(--confirm)" : "var(--sev-critical)", whiteSpace: "pre-wrap" }}>
              {redact
                ? 'SERVICE_ROLE_KEY = "sk_live_••••••••"' + (pdnOn ? '\nphone = "+7 ••• ••• 42 71"\ninn = "77••••••23"' : "")
                : 'SERVICE_ROLE_KEY = "sk_live_9f31c0a4b7e2"' + (pdnOn ? '\nphone = "+7 903 118 42 71"\ninn = "7714203923"' : "")}</pre>
            {!redact ? (
              <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--sev-critical)", marginTop: 8 }}>
                В отчёт попадут настоящие ключи{pdnOn ? " и персональные данные" : ""} — не отправляй такой файл наружу.</div>
            ) : pdnOn ? (
              <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 8 }}>
                Функция «Карта ПДн и обезличка» включена: телефоны, ФИО, ИНН и счета маскируются автоматически.</div>
            ) : (
              <button onClick={() => go("pricing")}
                style={{ background: "transparent", border: "none", padding: 0, cursor: "pointer", marginTop: 8,
                  font: "11.5px/1.5 var(--font-ui)", color: "var(--accent)", textAlign: "left" }}>
                Маскировать ещё и ПДн по 152-ФЗ →</button>
            )}
          </Card>
        </div>

        <Card pad={0}>
          <div style={{ padding: "16px 20px", borderBottom: "1px solid var(--border-1)", display: "flex", gap: 12 }}>
            <Caps style={{ flex: 1 }}>Превью · {FMT[fmt][0]}</Caps>
            <span style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>
              {branded && fmt === "pdf" ? "с твоим логотипом и подписью" : FMT[fmt][1]}</span>
          </div>
          <div style={{ padding: 24 }}>
            {fmt === "sarif" || fmt === "csv" ? (
              <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
                borderRadius: "var(--radius-m)", padding: "16px 18px", font: "12px/1.7 var(--font-mono)",
                color: "var(--text-body)", whiteSpace: "pre-wrap", overflowX: "auto" }}>{fmt === "sarif"
                  ? `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "RedTeam" } },
    "results": [{
      "ruleId": "b3/route-no-auth",
      "level": "error",
      "message": { "text": "Admin-роут без проверки сессии" },
      "locations": [{ "physicalLocation": {
        "artifactLocation": { "uri": "app/api/admin/analytics/route.ts" },
        "region": { "startLine": 8 } } }],
      "properties": { "verdict": "EXPLOITABLE", "confidence": "confirmed" }
    }]
  }]
}`
                  : "id,класс,критичность,уверенность,файл\n" +
                    rows.slice(0, 5).map(f => [f.id, f.cls, f.sev, f.conf, f.file].join(",")).join("\n")}</pre>
            ) : (
              <div style={{ background: fmt === "pdf" ? "var(--figure-bg)" : "var(--bg-inset)",
                color: fmt === "pdf" ? "var(--figure-text)" : "var(--text-body)",
                borderRadius: "var(--radius-m)", padding: 28,
                border: fmt === "pdf" ? "none" : "1px solid var(--border-1)" }}>
                {branded && fmt === "pdf" ? (
                  <div style={{ display: "flex", alignItems: "center", gap: 10, paddingBottom: 16,
                    marginBottom: 18, borderBottom: "1px solid var(--figure-border)" }}>
                    <span style={{ width: 22, height: 22, borderRadius: 5, background: "#1F1F1F",
                      color: "#fff", display: "grid", placeItems: "center", font: "700 11px var(--font-ui)" }}>Я</span>
                    <span style={{ font: "510 13px var(--font-ui)", color: "var(--figure-text)" }}>Твоя студия</span>
                    <span style={{ marginLeft: "auto", font: "11.5px var(--font-mono)", color: "var(--figure-text-2)" }}>
                      подготовлено 06.08.2026</span>
                  </div>
                ) : null}
                <div style={{ font: "400 22px var(--font-ui)", letterSpacing: "-0.012em" }}>
                  {fmt === "md" ? "# Отчёт по безопасности" : "Отчёт по безопасности"}</div>
                <div style={{ font: "12.5px/1.9 var(--font-mono)", marginTop: 14,
                  color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-2)" }}>
                  <div>Репозиторий: {repo || "github.com/you/side-project"}</div>
                  <div>Скан: 3f2a9c1 · 06.08.2026 · тщательный</div>
                  <div>Оценка: {window.STATS.grade} · находок в отчёте: {rows.length}</div>
                  <div>Секреты: {redact ? "замаскированы" : "НЕ замаскированы"}
                    {pdnOn ? " · ПДн: обезличены (152-ФЗ)" : ""}</div>
                </div>
                <div style={{ height: 1, background: fmt === "pdf" ? "var(--figure-border)" : "var(--border-1)", margin: "20px 0" }} />
                {rows.slice(0, 3).map(f => (
                  <div key={f.id} style={{ marginTop: 16 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span style={{ width: 8, height: 8, borderRadius: 99, flex: "none",
                        background: "var(--sev-" + f.sev + ")" }} />
                      <span style={{ font: "510 14px var(--font-ui)" }}>{f.title}</span>
                      <span style={{ font: "11px var(--font-mono)",
                        color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-3)" }}>
                        {f.cls} · {f.sev} · {window.VERDICTS[f.conf].label.toLowerCase()}</span>
                    </div>
                    <div style={{ font: "12px var(--font-mono)", marginTop: 5,
                      color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-2)" }}>{f.file}</div>
                    <div style={{ font: "12.5px/1.6 var(--font-ui)", marginTop: 6,
                      color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-2)" }}>
                      Цепочка: ввод → путь → отсутствующий guard → sink → PoC</div>
                  </div>
                ))}
                {rows.length > 3 ? (
                  <div style={{ font: "12px var(--font-ui)", marginTop: 20,
                    color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-3)" }}>… и ещё {rows.length - 3}</div>
                ) : null}
              </div>
            )}
          </div>
        </Card>
      </div>
    </div>
  );
};
