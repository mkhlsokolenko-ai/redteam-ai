window.Deploy = function Deploy() {
  const { Card, Button, Caps } = UI;
  const [mode, setMode] = React.useState("A");
  const modes = {
    A: { title: "Self-hosted appliance", sub: "M6-A · рекомендовано",
      body: "Весь каскад и дашборд в docker-compose на GPU клиента. Наружу не уходит ничего.",
      egress: "0 внешних вызовов", audit: "аудируемо: сетевые политики deny-all" },
    B: { title: "On-prem data-plane + SaaS control-plane", sub: "M6-B",
      body: "Модели и скан у клиента; наружу по outbound mTLS только метаданные находок — класс, файл:строка, статус. Сырой код не покидает периметр.",
      egress: "только findings-metadata по mTLS", audit: "аудируемо: allow-list одного endpoint" },
    C: { title: "Air-gapped", sub: "M6-C",
      body: "Полная изоляция. Обновления моделей и правил — оффлайн-пакетом с подписью.",
      egress: "физически невозможен", audit: "аудируемо: нет сетевого интерфейса" },
  };
  const m = modes[mode];
  return (
    <div>
      <PageHead title="Деплой и приватность" sub="no-egress-first · ноль стороннего LLM-egress как аудируемое свойство"
        right={<Button variant="secondary" size="sm">Скачать compliance-репорт</Button>} />
      <div style={{ display: "grid", gridTemplateColumns: "1fr 340px", gap: 20, padding: "20px 32px 48px", alignItems: "start" }}>
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 12 }}>
            {Object.keys(modes).map(k => (
              <button key={k} onClick={() => setMode(k)}
                style={{ textAlign: "left", padding: "16px", borderRadius: "var(--radius-l)", cursor: "pointer",
                  border: "1px solid " + (mode === k ? "var(--border-2)" : "var(--border-1)"),
                  background: mode === k ? "rgba(255,255,255,0.06)" : "var(--bg-1)", transition: "all var(--transition-fast)" }}>
                <div style={{ font: "510 12px var(--font-mono)", color: mode === k ? "var(--text-body)" : "var(--text-3)" }}>{modes[k].sub}</div>
                <div style={{ font: "510 14px var(--font-ui)", color: "var(--text-1)", marginTop: 6 }}>{modes[k].title}</div>
              </button>
            ))}
          </div>
          <Card pad={20}>
            <Caps style={{ marginBottom: 10 }}>Что уходит наружу</Caps>
            <p style={{ font: "14px/1.6 var(--font-ui)", color: "var(--text-1)", margin: "0 0 16px", maxWidth: 620, textWrap: "pretty" }}>{m.body}</p>
            <div style={{ display: "flex", gap: 12 }}>
              <div style={{ flex: 1, padding: "12px 14px", borderRadius: "var(--radius-m)",
                background: "var(--confirm-bg)", border: "1px solid var(--confirm)" }}>
                <div style={{ font: "11px var(--font-ui)", letterSpacing: "0.08em", textTransform: "uppercase", color: "var(--confirm)" }}>Egress</div>
                <div style={{ font: "13px var(--font-mono)", color: "var(--text-1)", marginTop: 5 }}>{m.egress}</div>
              </div>
              <div style={{ flex: 1, padding: "12px 14px", borderRadius: "var(--radius-m)",
                background: "var(--bg-2)", border: "1px solid var(--border-1)" }}>
                <div style={{ font: "11px var(--font-ui)", letterSpacing: "0.08em", textTransform: "uppercase", color: "var(--text-2)" }}>Проверка</div>
                <div style={{ font: "13px var(--font-mono)", color: "var(--text-1)", marginTop: 5 }}>{m.audit}</div>
              </div>
            </div>
          </Card>
          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Пайплайн — все модели локальные</Caps>
            <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap", font: "12.5px var(--font-mono)" }}>
              {["Semgrep Layer-0", "Гончая-3B (Qwen)", "Контекст v2 (tree-sitter)", "Экзекьютер (Mistral-24B)"].map((s, i) => (
                <React.Fragment key={s}>
                  {i ? <span style={{ color: "var(--text-3)" }}>→</span> : null}
                  <span style={{ padding: "6px 12px", borderRadius: "var(--radius-s)", background: "var(--bg-2)",
                    border: "1px solid var(--border-1)", color: "var(--text-1)" }}>{s}</span>
                </React.Fragment>
              ))}
            </div>
            <div style={{ font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 14 }}>
              Декорреляция: Гончая — Qwen, Экзекьютер — Mistral. ≤27 ГБ VRAM (4-bit), одна карта.</div>
          </Card>
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Compliance</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 9, font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>
              {[["OWASP LLM Top-10", "маппинг активен"], ["CWE", "маппинг активен"], ["PCI", "маппинг активен"],
                ["SOC2 / ISO", "в треке"], ["Редакция секретов", "включена"], ["Audit-log", "90 дней"]].map(([k, v]) => (
                <div key={k} style={{ display: "flex", gap: 10 }}>
                  <span style={{ flex: 1, color: "var(--text-1)" }}>{k}</span>
                  <span style={{ color: v.includes("треке") ? "var(--uncertain)" : "var(--confirm)" }}>{v}</span>
                </div>
              ))}
            </div>
          </Card>
          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Железо</Caps>
            <div style={{ font: "12.5px/2 var(--font-mono)", color: "var(--text-2)" }}>
              <div>GPU <span style={{ color: "var(--text-1)", float: "right" }}>L40S 48 ГБ</span></div>
              <div>VRAM пик <span style={{ color: "var(--text-1)", float: "right" }}>26.4 / 48 ГБ</span></div>
              <div>Квантизация <span style={{ color: "var(--text-1)", float: "right" }}>bnb-4bit</span></div>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
};
