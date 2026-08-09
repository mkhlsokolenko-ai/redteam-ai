// Карточка находки — ядро продукта: attack-chain на светлой «фигуре», фикс за пейволом.
const { Card, Button, Caps, SevDot, Tag } = UI;

window.Finding = function Finding({ go, finding, unlocked, authed, balance, act, action, from }) {
  const f = finding || window.FINDINGS[0];
  const v = window.VERDICTS[f.conf];
  const open = unlocked || f.free;
  const fix = window.FIX_HINT[f.cls];
  const [copied, setCopied] = React.useState(false);
  const Code = ({ text, add }) => (
    <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
      borderRadius: "var(--radius-m)", padding: "14px 16px", font: "12.5px/1.7 var(--font-mono)",
      color: add ? "var(--diff-add)" : "var(--text-body)", whiteSpace: "pre-wrap", overflowX: "auto" }}>{text}</pre>
  );
  return (
    <div>
      <Nav go={go} screen="finding" authed={authed} balance={balance} />
      <PageHead title={f.title} sub={f.file}
        right={<Button variant="ghost" size="sm" onClick={() => go(from || "results")}>← Назад</Button>} />
      <div style={{ display: "grid", gridTemplateColumns: "1fr 320px", gap: 20,
        padding: "20px 32px 56px", alignItems: "start", maxWidth: 1240, margin: "0 auto" }}>

        <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7, padding: "3px 10px",
              borderRadius: "var(--radius-pill)", background: "var(--sev-" + f.sev + "-bg)",
              color: "var(--sev-" + f.sev + ")", font: "510 12px var(--font-mono)" }}>
              <SevDot level={f.sev} style={{ width: 6, height: 6 }} />{f.sev}</span>
            <VerdictTag verdict={f.conf} />
            <ClassTag cls={f.cls} />
            <TierTag tier={f.tier} />
            {f.std.map(s => <Tag key={s}>{s}</Tag>)}
          </div>

          <div style={{ background: "var(--figure-bg)", borderRadius: "var(--radius-l)", padding: 24 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 18 }}>
              <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, letterSpacing: "-0.02em",
                textTransform: "uppercase", color: "var(--figure-text-2)", flex: 1 }}>
                Как это ломают — цепочка, а не догадка</span>
              <span style={{ fontFamily: "var(--font-mono)", fontSize: 12, color: "var(--figure-text-2)" }}>{f.id}</span>
            </div>
            <div style={{ display: "flex", flexDirection: "column" }}>
              {f.chain.map((c, i) => {
                const last = i === f.chain.length - 1;
                const color = c.step === "Отсутствующий guard" ? "#C4231F" : last ? "#2C7A3F" : "var(--figure-text)";
                return (
                  <div key={i} style={{ display: "flex", gap: 14 }}>
                    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", flex: "none", width: 14 }}>
                      <span style={{ width: 10, height: 10, borderRadius: 99, background: color, marginTop: 4, flex: "none" }} />
                      {!last ? <span style={{ width: 1, flex: 1, background: "var(--figure-border)", minHeight: 22 }} /> : null}
                    </div>
                    <div style={{ paddingBottom: last ? 0 : 16, minWidth: 0 }}>
                      <div style={{ font: "400 12px var(--font-mono)", letterSpacing: "-0.02em",
                        textTransform: "uppercase", color }}>{c.step}</div>
                      <div style={{ font: "400 14px/1.5 var(--font-ui)", letterSpacing: "-0.011em",
                        color: "var(--figure-text)", marginTop: 5, textWrap: "pretty" }}>{c.text}</div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <Card pad={20}>
            <Caps style={{ marginBottom: 14 }}>Насколько мы уверены</Caps>
            <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14 }}>
              {[["Экзекьютер", "строит цепочку и решает эксплуатируемость", "EXPLOITABLE", "var(--confirm)"],
                ["Второй судья", "независимая перепроверка другой моделью", v.label, v.color]].map(([who, role, verdict, color]) => (
                <div key={who} style={{ padding: "14px 16px", background: "var(--bg-2)",
                  border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)" }}>
                  <div style={{ font: "12px var(--font-mono)", letterSpacing: "-0.02em", color: "var(--text-1)" }}>{who}</div>
                  <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 6 }}>{role}</div>
                  <div style={{ font: "510 13px var(--font-mono)", color, marginTop: 10 }}>{verdict}</div>
                </div>
              ))}
            </div>
            {f.conf !== "confirmed" ? (
              <div style={{ marginTop: 14, padding: "12px 14px", borderRadius: "var(--radius-m)",
                background: v.bg, border: "1px solid " + (f.conf === "review" ? "var(--uncertain)" : "var(--border-2)") }}>
                <span style={{ font: "13px/1.5 var(--font-ui)", color: v.color }}>
                  {f.conf === "review"
                    ? "Судьи разошлись — показываем как «нужна проверка», а не выдаём за точное. Уверенность и опасность — разные вещи."
                    : "Второй судья опроверг вывод. Не прячем: находка приглушена, но доступна — решение можно проверить самому."}</span>
              </div>
            ) : null}
          </Card>

          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Откуда приходит ввод</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {f.callers.map((c, i) => (
                <div key={i} style={{ display: "flex", gap: 12, alignItems: "baseline" }}>
                  <span style={{ font: "11px var(--font-mono)", letterSpacing: "-0.02em", textTransform: "uppercase",
                    color: "var(--text-3)", width: 118, flex: "none" }}>{c.role}</span>
                  <div style={{ minWidth: 0 }}>
                    <div style={{ font: "12.5px var(--font-mono)", color: "var(--text-body)" }}>{c.file}</div>
                    <div style={{ font: "12.5px var(--font-ui)", color: "var(--text-2)", marginTop: 3 }}>{c.text}</div>
                  </div>
                </div>
              ))}
              <div style={{ display: "flex", gap: 12, alignItems: "baseline", paddingTop: 10,
                borderTop: "1px solid var(--border-1)" }}>
                <span style={{ font: "11px var(--font-mono)", letterSpacing: "-0.02em", textTransform: "uppercase",
                  color: "var(--sev-critical)", width: 118, flex: "none" }}>sink</span>
                <div style={{ font: "12.5px var(--font-mono)", color: "var(--text-1)" }}>{f.file}</div>
              </div>
            </div>
          </Card>

          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>Код · опасная строка</Caps>
            <Code text={"// " + f.file + "\n" + f.sink} />
          </Card>

          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>PoC — как воспроизвести</Caps>
            <Locked open={open} onUnlock={() => go(authed ? "billing" : "auth")}>
              <Code text={"curl -s https://your-app.vercel.app" + f.file.split(":")[0].replace(/^app/, "").replace(/\/route\.ts$/, "") + " \\\n  -H 'accept: application/json'\n# → 200 OK: " + f.chain[4].text.toLowerCase()} />
            </Locked>
          </Card>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 14, position: "sticky", top: 76 }}>
          <Card pad={18}>
            <Caps style={{ marginBottom: 10 }}>Как починить</Caps>
            <div style={{ font: "13px/1.55 var(--font-ui)", color: "var(--text-body)", textWrap: "pretty" }}>{fix}</div>
            <div style={{ marginTop: 12 }}>
              <Locked open={open} onUnlock={() => go(authed ? "billing" : "auth")}>
                <Code add text={f.fixCode} />
              </Locked>
            </div>
          </Card>

          <Card pad={18}>
            <Caps style={{ marginBottom: 10 }}>Промпт для Cursor</Caps>
            <Locked open={open} onUnlock={() => go(authed ? "billing" : "auth")}>
              <Code text={"«" + f.prompt + "»"} />
            </Locked>
            {open ? (
              <Button variant="secondary" size="sm" style={{ marginTop: 10 }}
                onClick={() => { setCopied(true); setTimeout(() => setCopied(false), 1600); }}>
                {copied ? "✓ Скопировано" : "Скопировать промпт"}</Button>
            ) : null}
          </Card>

          {open ? (
            <Card pad={18}>
              <Caps style={{ marginBottom: 10 }}>Отметить</Caps>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <Button block variant="secondary" onClick={() => act("Отмечено «починил» — проверим на следующем скане")}>Починил</Button>
                <div style={{ display: "flex", gap: 8 }}>
                  <Button block variant="ghost" onClick={() => act("Отложено на 14 дней")}>Отложить</Button>
                  <Button block variant="ghost" onClick={() => act("Помечено ложным — учтём в модели")}>Ложное</Button>
                </div>
              </div>
              {action ? (
                <div style={{ marginTop: 12, padding: "9px 12px", borderRadius: "var(--radius-s)",
                  background: "var(--confirm-bg)", color: "var(--confirm)", font: "12px var(--font-mono)" }}>✓ {action}</div>
              ) : null}
            </Card>
          ) : (
            <div style={{ padding: "16px 18px", background: "var(--bg-1)",
              border: "1px solid var(--border-2)", borderRadius: "var(--radius-l)" }}>
              <div style={{ font: "510 14px var(--font-ui)", color: "var(--text-1)" }}>Открыть все фиксы — 250 ₽</div>
              <div style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-2)", margin: "6px 0 12px" }}>
                Diff, промпт и PoC по каждой находке этого скана.</div>
              <Button block onClick={() => go(authed ? "billing" : "auth")}>Открыть фиксы</Button>
            </div>
          )}

          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Детали</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 9, font: "12px var(--font-mono)" }}>
              {[["id", f.id], ["fingerprint", f.fp], ["найдена", window.agoLabel(f.found)],
                ["глубина", window.TIERS[f.tier].label.toLowerCase()]].map(([k, val]) => (
                <div key={k} style={{ display: "flex", gap: 10 }}>
                  <span style={{ color: "var(--text-3)", width: 88, flex: "none" }}>{k}</span>
                  <span style={{ color: "var(--text-1)", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis" }}>{val}</span>
                </div>
              ))}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
};
