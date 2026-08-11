// Отчёт (in-app): формат + охват + маскирование секретов → превью и скачивание.
// HTML-отчёт формирует бэкенд (/scans/{id}/report), MD/SARIF/CSV собираем из находок на клиенте.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const FMT = {
  pdf:  ["PDF", "показать команде или заказчику (бренд red-team.tech)"],
  html: ["HTML", "самодостаточная веб-страница"],
  md:   ["Markdown", "в тикет или README"],
  sarif:["SARIF", "во вкладку GitHub Security"],
  csv:  ["CSV", "в таблицу"],
};
const SERVER_FMT = new Set(["pdf", "html"]);   // формируются на сервере (нужен сохранённый скан)
const SCOPES = ["Все находки", "Только подтверждённые", "Critical и high", "Только AI-native"];
const AI_GROUPS = new Set(["LLM-Agent", "LLM", "Agent"]);

function isAi(f) { return AI_GROUPS.has(f.group) || /^[bd]/.test(f.cls || ""); }
function mask(s, redact) {
  if (!redact || !s) return s || "";
  return String(s).replace(/(sk_live_|sk-|ghp_|xox[baprs]-|AKIA)[A-Za-z0-9_\-]+/g, "$1••••••••")
    .replace(/\b(\+7|8)[\s\-()]*\d[\d\s\-()]{7,}\d\b/g, "+7 ••• ••• •• ••");
}

export default function Report({ scan, onBack, onPricing }) {
  const { TopNav, Card, Button, Caps, Chip, Toggle, Grade } = UI;
  const mob = UI.useIsMobile(820);
  const [fmt, setFmt] = React.useState(scan.id ? "pdf" : "md");
  const [scope, setScope] = React.useState("Только подтверждённые");
  const [redact, setRedact] = React.useState(true);

  const all = scan.findings || [];
  const rows = React.useMemo(() => {
    if (scope === "Только подтверждённые") return all.filter(f => f.confidence === "confirmed");
    if (scope === "Critical и high") return all.filter(f => f.severity === "critical" || f.severity === "high");
    if (scope === "Только AI-native") return all.filter(isAi);
    return all;
  }, [scope, all]);

  const repo = (scan.repo_url || "").replace(/^https?:\/\//, "");

  const buildMd = () => {
    let s = `# Отчёт по безопасности — red-team.tech\n\n`;
    s += `- Репозиторий: ${repo}\n- Оценка: ${scan.grade || "?"}\n- Находок в отчёте: ${rows.length}\n`;
    s += `- Секреты: ${redact ? "замаскированы" : "НЕ замаскированы"}\n\n`;
    rows.forEach((f, i) => {
      s += `## ${i + 1}. ${f.title}\n\n`;
      s += `- Класс: \`${f.cls}\` · критичность: ${f.severity} · ${f.confidence === "confirmed" ? "подтверждено" : "требует проверки"}\n`;
      s += `- Файл: \`${f.file}:${f.line}\`\n`;
      if (f.tags?.length) s += `- Стандарты: ${f.tags.join(", ")}\n`;
      s += `\n${mask(f.why || f.teaser, redact)}\n`;
      if (f.fixCode) s += `\n\`\`\`diff\n${mask(f.fixCode, redact)}\n\`\`\`\n`;
      s += `\n`;
    });
    s += `---\nСгенерировано red-team.tech · Самозанятый Соколенко М.В., ИНН 772374232935\n`;
    return s;
  };
  const buildCsv = () => {
    const head = "id,класс,группа,критичность,уверенность,файл,строка,заголовок\n";
    const esc = v => `"${String(v ?? "").replace(/"/g, '""')}"`;
    return head + rows.map(f => [f.id ?? "", f.cls, f.group || "", f.severity, f.confidence,
      f.file, f.line, mask(f.title, redact)].map(esc).join(",")).join("\n");
  };
  const buildSarif = () => JSON.stringify({
    version: "2.1.0", $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: { driver: { name: "RedTeam", informationUri: "https://red-team.tech", version: "1.0" } },
      results: rows.map(f => ({
        ruleId: `${f.cls}`, level: f.severity === "critical" || f.severity === "high" ? "error" : "warning",
        message: { text: mask(f.title, redact) },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.file }, region: { startLine: f.line || 1 } } }],
        properties: { verdict: f.confidence === "confirmed" ? "EXPLOITABLE" : "CANDIDATE", confidence: f.confidence },
      })),
    }],
  }, null, 2);

  const download = () => {
    if (SERVER_FMT.has(fmt) && scan.id) { window.open(api.reportUrl(scan.id, fmt), "_blank"); return; }
    const map = { md: [buildMd(), "text/markdown", "md"], csv: [buildCsv(), "text/csv", "csv"],
                  sarif: [buildSarif(), "application/json", "sarif.json"] };
    const [content, mime, ext] = map[fmt] || map.md;
    const blob = new Blob([content], { type: mime + ";charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `red-team-report-${scan.id || "demo"}.${ext}`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  };

  const preText = fmt === "sarif" ? buildSarif() : fmt === "csv" ? buildCsv() : buildMd();

  return (
    <div>
      <TopNav onHome={onBack} right={
        <span style={{ display: "flex", gap: 8 }}>
          <Button size="sm" variant="secondary" onClick={onBack}>← Назад</Button>
          <Button size="sm" onClick={download}>↓ Скачать · {FMT[fmt][0]}</Button>
        </span>} />
      <div style={{ maxWidth: 1100, margin: "0 auto", padding: "28px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: 12, marginBottom: 4 }}>
          <h2 style={{ font: "510 24px var(--font-ui)", margin: 0 }}>Отчёт</h2>
          <span style={{ font: "13px var(--font-mono)", color: "var(--text-3)" }}>{repo}</span>
        </div>
        <p style={{ font: "13px var(--font-ui)", color: "var(--text-2)", margin: "0 0 22px" }}>
          Секреты и телефоны маскируются по умолчанию — можно делиться с командой.</p>

        <div style={{ display: "grid", gridTemplateColumns: mob ? "1fr" : "320px 1fr", gap: 20, alignItems: "start" }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <Card pad={20}>
              <Caps style={{ marginBottom: 12 }}>Формат</Caps>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {Object.entries(FMT).map(([k, [label, note]]) => {
                  const disabled = SERVER_FMT.has(k) && !scan.id;
                  return (
                    <button key={k} onClick={() => !disabled && setFmt(k)} disabled={disabled}
                      style={{ textAlign: "left", padding: "11px 14px", borderRadius: "var(--radius-m)",
                        cursor: disabled ? "not-allowed" : "pointer", opacity: disabled ? 0.4 : 1,
                        border: "1px solid " + (fmt === k ? "var(--border-2)" : "var(--border-1)"),
                        background: fmt === k ? "rgba(255,255,255,0.06)" : "transparent",
                        transition: "all var(--transition-fast)" }}>
                      <div style={{ font: "510 13px var(--font-mono)", color: "var(--text-1)" }}>{label}
                        {disabled ? <span style={{ color: "var(--text-3)", fontWeight: 400 }}> · войди для HTML</span> : null}</div>
                      <div style={{ font: "12px var(--font-ui)", color: "var(--text-2)", marginTop: 4 }}>{note}</div>
                    </button>
                  );
                })}
              </div>
            </Card>

            <Card pad={20}>
              <Caps style={{ marginBottom: 12 }}>Что включить</Caps>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                {SCOPES.map(s => <Chip key={s} active={scope === s} onClick={() => setScope(s)}>{s}</Chip>)}
              </div>
              <div style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)", marginTop: 14 }}>
                войдёт <span style={{ color: "var(--text-1)" }}>{rows.length}</span> из {all.length} находок</div>
            </Card>

            <Card pad={20}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                <Caps style={{ flex: 1 }}>Маскировать секреты</Caps>
                <Toggle on={redact} onClick={() => setRedact(v => !v)} />
              </div>
              {!redact ? (
                <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--sev-critical)", marginTop: 10 }}>
                  В отчёт попадут настоящие ключи и телефоны — не отправляй такой файл наружу.</div>
              ) : (
                <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 10 }}>
                  Ключи (sk_live…, ghp_…, AKIA…) и телефоны заменяются на •••• в тексте и фиксах.</div>
              )}
            </Card>
          </div>

          <Card pad={0}>
            <div style={{ padding: "16px 20px", borderBottom: "1px solid var(--border-1)", display: "flex", gap: 12, alignItems: "center" }}>
              <Caps style={{ flex: 1 }}>Превью · {FMT[fmt][0]}</Caps>
              {scan.grade ? <Grade grade={scan.grade} size={26} /> : null}
              <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)" }}>{rows.length} нах.</span>
              <Button size="sm" onClick={download}>↓ Скачать</Button>
            </div>
            <div style={{ padding: 20 }}>
              <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
                borderRadius: "var(--radius-m)", padding: "16px 18px", font: "12px/1.7 var(--font-mono)",
                color: "var(--text-body)", whiteSpace: "pre-wrap", overflowX: "auto", maxHeight: 520 }}>
                {rows.length ? preText : "Под текущий фильтр находок нет — измени охват."}</pre>
            </div>
            <div style={{ padding: "0 20px 20px" }}>
              <Button onClick={download} style={{ width: "100%" }}>↓ Скачать отчёт · {FMT[fmt][0]}</Button>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
