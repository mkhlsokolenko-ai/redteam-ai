// S4 — Карточка находки: attack-chain на светлой «фигуре» (улика), судьи, sink, PoC + фикс.
// Цепочка-улика видна всегда; PoC/фикс/промпт под пейволом (blur+🔒). Первая находка — фикс бесплатно.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

function Code({ text, add }) {
  return <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
    borderRadius: "var(--radius-m)", padding: "14px 16px", font: "12.5px/1.7 var(--font-mono)",
    color: add ? "var(--diff-add)" : "var(--text-body)", whiteSpace: "pre-wrap", overflowX: "auto" }}>{text}</pre>;
}

function Locked({ open, children, onUnlock, label = "Разблокировать" }) {
  if (open) return children;
  return (
    <div style={{ position: "relative", borderRadius: "var(--radius-m)", overflow: "hidden" }}>
      <div style={{ filter: "blur(6px)", pointerEvents: "none", userSelect: "none" }}>{children}</div>
      <div style={{ position: "absolute", inset: 0, background: "rgba(8,9,10,0.55)", display: "flex",
        flexDirection: "column", alignItems: "center", justifyContent: "center", gap: 10 }}>
        <span style={{ fontSize: 18 }}>🔒</span>
        <UI.Button size="sm" onClick={onUnlock}>{label}</UI.Button>
      </div>
    </div>
  );
}

// Строим цепочку атаки из taint_path → sink → следствие.
function buildChain(x) {
  const parts = (x.taint_path || "").split(/\s*(?:→|—>|->|—)\s*/).map(s => s.trim()).filter(Boolean);
  const chain = [];
  if (parts.length) {
    chain.push({ step: "Точка ввода", text: parts[0] });
    parts.slice(1).forEach(p => chain.push({ step: "Путь данных", text: p }));
  }
  chain.push({ step: "Отсутствующий guard", text: "Нет проверки прав/валидации перед опасной операцией", guard: true });
  if (x.sink) chain.push({ step: "Sink", text: x.sink });
  const why = x.why || x.teaser || "";
  const result = why.split(/(?<=[.!])\s/)[0] || why;
  if (result) chain.push({ step: "Результат", text: result, last: true });
  return chain;
}

export default function FindingDetail({ finding: x, scanId, onBack, onUnlock }) {
  const { TopNav, Button, Card, SevDot, Conf, Tag, Caps } = UI;
  const isMobile = UI.useIsMobile(820);
  const open = !x.paywalled;
  const [copied, setCopied] = React.useState(false);
  const [status, setStatus] = React.useState(x.status || "open");
  const [statusBusy, setStatusBusy] = React.useState("");

  const STATUS_RU = { open: "открыта", fixed: "починена", snoozed: "отложена", false_positive: "ложное" };
  const mark = async (action) => {
    if (!scanId || !x.id) return;
    setStatusBusy(action);
    try {
      const r = await api.setFindingStatus(scanId, x.id, action);
      setStatus(r.status);
      UI.toast(action === "reopen" ? "Находка снова открыта" : `Статус обновлён: ${STATUS_RU[r.status] || r.status}`);
    } catch {
      UI.toast("Не удалось сохранить статус — попробуйте ещё раз", "err");
    } finally { setStatusBusy(""); }
  };
  const chain = buildChain(x);
  const callers = (x.taint_path || "").split(/\s*(?:→|—>|->|—)\s*/).map(s => s.trim()).filter(Boolean);
  const isAi = /^[bd]/.test(x.cls || "");

  return (
    <div>
      <TopNav onHome={onBack} right={<Button variant="ghost" size="sm" onClick={onBack}>← К находкам</Button>} />

      {/* PageHead */}
      <div style={{ borderBottom: "1px solid var(--border-1)" }}>
        <div style={{ maxWidth: 1240, margin: "0 auto", padding: "24px 32px 18px" }}>
          <div style={{ display: "flex", alignItems: "flex-start", gap: 10 }}>
            <SevDot level={x.severity} style={{ marginTop: 9, width: 10, height: 10 }} />
            <h1 style={{ font: "510 22px/1.25 var(--font-ui)", letterSpacing: "-0.012em", margin: 0, flex: 1 }}>{x.title}</h1>
          </div>
          <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginTop: 5, marginLeft: 20 }}>{x.file}:{x.line}</div>
        </div>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: isMobile ? "1fr" : "1fr 320px", gap: 20,
        padding: isMobile ? "18px 18px 48px" : "20px 32px 56px",
        alignItems: "start", maxWidth: 1240, margin: "0 auto", animation: "rt-up 0.4s ease-out" }}>

        {/* Левая колонка */}
        <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 7, padding: "3px 10px",
              borderRadius: "var(--radius-pill)", background: "var(--sev-" + x.severity + "-bg)",
              color: "var(--sev-" + x.severity + ")", font: "510 12px var(--font-mono)" }}>
              <SevDot level={x.severity} style={{ width: 6, height: 6 }} />{x.severity}</span>
            <Conf verdict={x.confidence} />
            <span style={{ display: "inline-flex", alignItems: "center", padding: "2px 8px", borderRadius: "var(--radius-s)",
              font: "500 11px var(--font-mono)", border: "1px solid " + (isAi ? "rgba(99,102,241,0.38)" : "var(--border-1)"),
              background: isAi ? "rgba(99,102,241,0.12)" : "var(--bg-2)", color: isAi ? "var(--tag-violet, #B48CFF)" : "var(--text-2)" }}>
              {x.cls}{isAi ? " · AI-native" : ""}</span>
            {(x.tags || []).map(t => <Tag key={t}>{t}</Tag>)}
          </div>

          {/* Attack-chain на светлой фигуре */}
          <div style={{ background: "var(--figure-bg)", borderRadius: "var(--radius-l)", padding: 24 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 18 }}>
              <span style={{ font: "12px var(--font-mono)", letterSpacing: "-0.02em", textTransform: "uppercase",
                color: "var(--figure-text-2)", flex: 1 }}>Как это ломают — цепочка, а не догадка</span>
              <span style={{ font: "12px var(--font-mono)", color: "var(--figure-text-2)" }}>{x.cls}</span>
            </div>
            <div style={{ display: "flex", flexDirection: "column" }}>
              {chain.map((c, i) => {
                const last = i === chain.length - 1;
                const color = c.guard ? "#C4231F" : last ? "#2C7A3F" : "var(--figure-text)";
                return (
                  <div key={i} style={{ display: "flex", gap: 14 }}>
                    <div style={{ display: "flex", flexDirection: "column", alignItems: "center", flex: "none", width: 14 }}>
                      <span style={{ width: 10, height: 10, borderRadius: 99, background: color, marginTop: 4, flex: "none" }} />
                      {!last ? <span style={{ width: 1, flex: 1, background: "var(--figure-border)", minHeight: 22 }} /> : null}
                    </div>
                    <div style={{ paddingBottom: last ? 0 : 16, minWidth: 0 }}>
                      <div style={{ font: "400 12px var(--font-mono)", letterSpacing: "-0.02em", textTransform: "uppercase", color }}>{c.step}</div>
                      <div style={{ font: "400 14px/1.5 var(--font-ui)", letterSpacing: "-0.011em",
                        color: "var(--figure-text)", marginTop: 5, textWrap: "pretty" }}>{c.text}</div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Судьи */}
          <Card pad={20}>
            <Caps style={{ marginBottom: 14 }}>Насколько мы уверены</Caps>
            <div style={{ display: "grid", gridTemplateColumns: isMobile ? "1fr" : "1fr 1fr", gap: 14 }}>
              {[["Экзекьютер", "строит цепочку и решает эксплуатируемость", "EXPLOITABLE", "var(--confirm)"],
                ["Второй судья", "независимая перепроверка другой моделью",
                  x.confidence === "confirmed" ? "ПОДТВЕРЖДЕНО" : x.confidence === "likely_fp" ? "СКОРЕЕ ЛОЖНОЕ" : "НУЖНА ПРОВЕРКА",
                  x.confidence === "confirmed" ? "var(--confirm)" : x.confidence === "likely_fp" ? "var(--text-3)" : "var(--uncertain)"]]
                .map(([who, role, verdict, color]) => (
                <div key={who} style={{ padding: "14px 16px", background: "var(--bg-2)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)" }}>
                  <div style={{ font: "12px var(--font-mono)", color: "var(--text-1)" }}>{who}</div>
                  <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 6 }}>{role}</div>
                  <div style={{ font: "510 13px var(--font-mono)", color, marginTop: 10 }}>{verdict}</div>
                </div>
              ))}
            </div>
            {x.confidence !== "confirmed" ? (
              <div style={{ marginTop: 14, padding: "12px 14px", borderRadius: "var(--radius-m)", background: "var(--uncertain-bg)",
                border: "1px solid var(--uncertain)" }}>
                <span style={{ font: "13px/1.5 var(--font-ui)", color: "var(--uncertain)" }}>
                  Судьи разошлись — показываем как «нужна проверка», а не выдаём за точное. Уверенность и опасность — разные вещи.</span>
              </div>
            ) : null}
          </Card>

          {/* Откуда приходит ввод */}
          {callers.length ? (
            <Card pad={20}>
              <Caps style={{ marginBottom: 12 }}>Откуда приходит ввод</Caps>
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                {callers.map((c, i) => (
                  <div key={i} style={{ display: "flex", gap: 12, alignItems: "baseline" }}>
                    <span style={{ font: "11px var(--font-mono)", textTransform: "uppercase", letterSpacing: "-0.02em",
                      color: "var(--text-3)", width: 110, flex: "none" }}>{i === 0 ? "источник" : "шаг " + i}</span>
                    <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-body)" }}>{c}</span>
                  </div>
                ))}
                <div style={{ display: "flex", gap: 12, alignItems: "baseline", paddingTop: 10, borderTop: "1px solid var(--border-1)" }}>
                  <span style={{ font: "11px var(--font-mono)", textTransform: "uppercase", letterSpacing: "-0.02em",
                    color: "var(--sev-critical)", width: 110, flex: "none" }}>sink</span>
                  <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-1)" }}>{x.sink}</span>
                </div>
              </div>
            </Card>
          ) : null}

          {/* Опасная строка */}
          {x.sink ? (
            <Card pad={20}>
              <Caps style={{ marginBottom: 12 }}>Код · опасная строка</Caps>
              <Code text={"// " + x.file + ":" + x.line + "\n" + x.sink} />
            </Card>
          ) : null}

          {/* PoC */}
          <Card pad={20}>
            <Caps style={{ marginBottom: 12 }}>PoC — как воспроизвести</Caps>
            <Locked open={open} onUnlock={onUnlock}>
              <Code text={x.poc || "curl …\n# → воспроизведение эксплойта"} />
            </Locked>
          </Card>
        </div>

        {/* Сайдбар */}
        <div style={{ display: "flex", flexDirection: "column", gap: 14, position: "sticky", top: 76 }}>
          <Card pad={18}>
            <Caps style={{ marginBottom: 10 }}>Почему это дыра</Caps>
            <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-body)", textWrap: "pretty" }}>{x.why || x.teaser}</div>
          </Card>

          <Card pad={18}>
            <Caps style={{ marginBottom: 10 }}>Как починить · diff</Caps>
            <Locked open={open} onUnlock={onUnlock}>
              <Code add text={x.fixCode || "- уязвимый код\n+ безопасный код"} />
            </Locked>
          </Card>

          <Card pad={18}>
            <Caps style={{ marginBottom: 10 }}>Промпт для Cursor</Caps>
            <Locked open={open} onUnlock={onUnlock}>
              <Code text={"«" + (x.fixPrompt || "Почини эту уязвимость …") + "»"} />
            </Locked>
            {open && x.fixPrompt ? (
              <Button variant="secondary" size="sm" style={{ marginTop: 10 }}
                onClick={() => { navigator.clipboard?.writeText(x.fixPrompt); setCopied(true); UI.toast("Промпт скопирован"); setTimeout(() => setCopied(false), 1600); }}>
                {copied ? "✓ Скопировано" : "Скопировать промпт"}</Button>
            ) : null}
          </Card>

          {open ? (
            <div style={{ padding: "12px 14px", background: "var(--confirm-bg)", borderRadius: "var(--radius-m)",
              font: "12.5px/1.5 var(--font-ui)", color: "var(--confirm)" }}>🎉 Фикс открыт. Остальные — после пополнения.</div>
          ) : (
            <div style={{ padding: "16px 18px", background: "var(--bg-1)", border: "1px solid var(--border-2)", borderRadius: "var(--radius-l)" }}>
              <div style={{ font: "510 14px var(--font-ui)", color: "var(--text-1)" }}>Открыть фиксы</div>
              <div style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-2)", margin: "6px 0 12px" }}>
                Diff, промпт для Cursor и PoC по каждой находке этого скана.</div>
              <Button block onClick={onUnlock}>Пополнить и открыть</Button>
            </div>
          )}

          {scanId && x.id ? (
            <Card pad={18}>
              <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
                <Caps style={{ flex: 1 }}>Отметить</Caps>
                <span style={{ font: "11.5px var(--font-mono)",
                  color: status === "fixed" ? "var(--confirm)" : status === "false_positive" ? "var(--text-3)" : status === "snoozed" ? "var(--uncertain)" : "var(--text-2)" }}>
                  {STATUS_RU[status]}</span>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <Button block variant="secondary" disabled={!!statusBusy} onClick={() => mark("fixed")}>Починил</Button>
                <div style={{ display: "flex", gap: 8 }}>
                  <Button block variant="ghost" disabled={!!statusBusy} onClick={() => mark("snooze")}>Отложить</Button>
                  <Button block variant="ghost" disabled={!!statusBusy} onClick={() => mark("false_positive")}>Ложное</Button>
                </div>
                {status !== "open" ? (
                  <a href="#" onClick={e => { e.preventDefault(); mark("reopen"); }}
                    style={{ font: "12px var(--font-ui)", color: "var(--text-3)", textAlign: "center", marginTop: 2 }}>вернуть в открытые</a>
                ) : null}
              </div>
            </Card>
          ) : null}

          <Card pad={18}>
            <Caps style={{ marginBottom: 12 }}>Детали</Caps>
            <div style={{ display: "flex", flexDirection: "column", gap: 9, font: "12px var(--font-mono)" }}>
              {[["класс", x.cls], ["файл", x.file], ["строка", x.line],
                ["уверенность", x.confidence === "confirmed" ? "подтверждено" : x.confidence === "likely_fp" ? "скорее ложное" : "нужна проверка"]]
                .map(([k, val]) => (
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
}
