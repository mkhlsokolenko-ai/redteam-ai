// Отчёты: формат, состав, редакция секретов (по умолчанию ВКЛ), превью до экспорта.
window.Reports = function Reports({ go }) {
  const { Card, Button, Caps, Chip, SevDot } = UI;
  const [fmt, setFmt] = React.useState("pdf");
  const [scope, setScope] = React.useState("Только confirmed");
  const [redact, setRedact] = React.useState(true);
  const S = window.STATS;
  const FMT = {
    pdf: { label: "PDF", for: "руководству и владельцу цели", note: "с шапкой, правовой рамкой и подписью" },
    sarif: { label: "SARIF", for: "GitHub Security tab и CI", note: "нативный формат code scanning" },
    md: { label: "Markdown", for: "тикеты и README", note: "attack-chain как текст" },
    csv: { label: "CSV", for: "таблицы и сводки", note: "плоский список без цепочек" },
  };
  // Один предикат для счётчика и для превью — иначе цифра расходится с содержимым
  const pick = {
    "Все находки": () => [...S.open, ...S.closed],
    "Только confirmed": () => S.open.filter(e => e.confidence === "confirmed"),
    "Critical и High": () => S.open.filter(e => e.sev === "critical" || e.sev === "high"),
    "Только AI-native": () => S.aiOpen,
  }[scope];
  const rows = pick();
  const count = rows.length;
  const sample = rows.slice(0, 3);
  return (
    <div>
      <PageHead title="Отчёты" sub="экспорт наружу: владельцу цели или в аудит · секреты маскируются"
        right={<Button size="sm">Экспортировать · {FMT[fmt].label}</Button>} />
      <div style={{ display: "grid", gridTemplateColumns: "360px 1fr", gap: 20, padding: "20px 32px 48px", alignItems: "start" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Формат</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {Object.entries(FMT).map(([k, v]) => (
                <button key={k} onClick={() => setFmt(k)}
                  style={{ textAlign: "left", padding: "11px 14px", borderRadius: "var(--radius-m)", cursor: "pointer",
                    border: "1px solid " + (fmt === k ? "var(--border-2)" : "var(--border-1)"),
                    background: fmt === k ? "rgba(255,255,255,0.06)" : "transparent",
                    transition: "all var(--transition-fast)" }}>
                  <div style={{ font: "510 13px var(--font-mono)", color: "var(--text-1)" }}>{v.label}</div>
                  <div style={{ font: "12px var(--font-ui)", color: "var(--text-2)", marginTop: 4 }}>для {v.for}</div>
                </button>
              ))}
            </div>
          </Card>
          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Состав</Caps>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {["Все находки", "Только confirmed", "Critical и High", "Только AI-native"].map(s =>
                <Chip key={s} active={scope === s} onClick={() => setScope(s)}>{s}</Chip>)}
            </div>
            <div style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)", marginTop: 14 }}>
              в отчёт войдёт <span style={{ color: "var(--text-1)" }}>{count}</span> находок</div>
          </Card>
          <Card pad={20}>
            <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
              <Caps style={{ flex: 1 }}>Редакция секретов</Caps>
              <span onClick={() => setRedact(v => !v)}
                style={{ width: 30, height: 18, borderRadius: 99, flex: "none", padding: 2, cursor: "pointer",
                  background: redact ? "rgba(255,255,255,0.16)" : "var(--bg-2)", border: "1px solid var(--border-2)",
                  display: "flex", justifyContent: redact ? "flex-end" : "flex-start" }}>
                <span style={{ width: 12, height: 12, borderRadius: 99, background: redact ? "var(--text-1)" : "var(--text-3)" }} /></span>
            </div>
            <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
              По умолчанию включено — мы не тиражируем утечки в отчётах.</div>
            <pre style={{ margin: "12px 0 0", background: "var(--bg-inset)", border: "1px solid var(--border-1)",
              borderRadius: "var(--radius-s)", padding: "10px 12px", font: "11.5px/1.6 var(--font-mono)",
              color: redact ? "var(--confirm)" : "var(--sev-critical)", whiteSpace: "pre-wrap" }}>{redact
                ? 'SERVICE_ROLE_KEY = "sk_live_••••••••••••"'
                : 'SERVICE_ROLE_KEY = "sk_live_9f31c0a4b7e2"'}</pre>
            {!redact ? (
              <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--sev-critical)", marginTop: 8 }}>
                Отчёт будет содержать реальные значения секретов — так делать не нужно.</div>
            ) : null}
          </Card>
        </div>

        <Card pad={0}>
          <div style={{ padding: "16px 20px", borderBottom: "1px solid var(--border-1)", display: "flex", alignItems: "center", gap: 12 }}>
            <Caps style={{ flex: 1 }}>Превью · {FMT[fmt].label}</Caps>
            <span style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>{FMT[fmt].note}</span>
          </div>
          <div style={{ padding: 24 }}>
            {fmt === "sarif" || fmt === "csv" ? (
              <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
                borderRadius: "var(--radius-m)", padding: "16px 18px", font: "12px/1.7 var(--font-mono)",
                color: "var(--text-body)", whiteSpace: "pre-wrap", overflowX: "auto" }}>{fmt === "sarif"
                  ? `{
  "version": "2.1.0",
  "runs": [{
    "tool": { "driver": { "name": "RedTeam", "semanticVersion": "0.9.3" } },
    "results": [{
      "ruleId": "b2c/route-no-auth",
      "level": "error",
      "message": { "text": "Admin-роут без проверки сессии" },
      "locations": [{ "physicalLocation": {
        "artifactLocation": { "uri": "app/api/admin/analytics/route.ts" },
        "region": { "startLine": 8 } } }],
      "properties": { "verdict": "EXPLOITABLE", "confidence": "confirmed",
        "attackChain": ["input", "path", "missing-guard", "sink", "poc"] }
    }]
  }]
}`
                  : `id,class,severity,confidence,repo,file,line,status
RT-1042,b2c,critical,confirmed,pmhucks/web,app/api/admin/analytics/route.ts,8,open
RT-1039,c1,critical,confirmed,pmhucks/web,lib/rag/index.ts,14,triaged
RT-1028,b2,high,review,pmhucks/web,app/api/docs/[id]/route.ts,11,regressed`}</pre>
            ) : (
              <div style={{ background: fmt === "pdf" ? "var(--figure-bg)" : "var(--bg-inset)",
                color: fmt === "pdf" ? "var(--figure-text)" : "var(--text-body)",
                borderRadius: "var(--radius-m)", padding: 28,
                border: fmt === "pdf" ? "none" : "1px solid var(--border-1)" }}>
                <div style={{ font: "400 22px var(--font-ui)", letterSpacing: "-0.012em" }}>
                  {fmt === "md" ? "# Отчёт RedTeam" : "Отчёт о безопасности"}</div>
                <div style={{ font: "12.5px/1.9 var(--font-mono)", marginTop: 14,
                  color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-2)" }}>
                  <div>Цель: pmhucks/web · ветка main · коммит 3f2a9c1</div>
                  <div>Дата: 05.08.2026 · Глубина: тщательный · Режим: balanced</div>
                  <div>Охват: 1 284 файла · 17 классов</div>
                  <div>Правовая рамка: владелец — мы, статический анализ</div>
                  <div>Запускал: @mlevchenko · Секреты: {redact ? "замаскированы" : "НЕ замаскированы"}</div>
                </div>
                <div style={{ height: 1, background: fmt === "pdf" ? "var(--figure-border)" : "var(--border-1)", margin: "20px 0" }} />
                <div style={{ font: "11px var(--font-mono)", letterSpacing: "-0.02em", textTransform: "uppercase",
                  color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-3)" }}>Находки — {count}</div>
                {sample.map(e => (
                  <div key={e.id} style={{ marginTop: 16 }}>
                    <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                      <span style={{ width: 8, height: 8, borderRadius: 99, flex: "none",
                        background: "var(--sev-" + e.sev + ")" }} />
                      <span style={{ font: "510 14px var(--font-ui)" }}>{e.title}</span>
                      <span style={{ font: "11px var(--font-mono)",
                        color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-3)" }}>{e.sev} · {e.cls} · {window.VERDICTS[e.confidence].label}</span>
                    </div>
                    <div style={{ font: "12px var(--font-mono)", marginTop: 5,
                      color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-2)" }}>{e.file}</div>
                    <div style={{ font: "12.5px/1.6 var(--font-ui)", marginTop: 6,
                      color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-2)" }}>
                      Цепочка: ввод → путь → отсутствующий guard → sink → PoC</div>
                  </div>
                ))}
                <div style={{ font: "12px var(--font-ui)", marginTop: 20,
                  color: fmt === "pdf" ? "var(--figure-text-2)" : "var(--text-3)" }}>… и ещё {Math.max(0, count - sample.length)} находок</div>
              </div>
            )}
          </div>
          <div style={{ padding: "14px 20px", borderTop: "1px solid var(--border-1)", display: "flex", gap: 10, alignItems: "center" }}>
            <Button size="sm">Экспортировать</Button>
            <Button variant="secondary" size="sm">Скопировать локальную ссылку</Button>
            <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginLeft: "auto" }}>
              файл сохраняется на appliance, наружу не отправляется</span>
          </div>
        </Card>
      </div>
    </div>
  );
};
