// S3 — Результаты скана: реальные находки демо-скана, severity+confidence, пейвол на фиксы.
import React from "react";
import { UI } from "../ui.jsx";

export default function Results({ result, onNewScan, onAuth, onOpenFinding, onReport }) {
  const { TopNav, Button, Card, Chip, SevDot, SevPill, Conf, Tag, Grade, Caps } = UI;
  const mob = UI.useIsMobile(680);
  const [filter, setFilter] = React.useState("Все");
  const findings = result.findings || [];
  const groups = ["Все", ...Array.from(new Set(findings.map(f => f.group).filter(Boolean)))];
  const list = findings.filter(x => filter === "Все" || x.group === filter);
  const isAi = f => /^[bd]/.test(f.cls || "");
  const stats = {
    confirmed: findings.filter(f => f.confidence === "confirmed").length,
    review: findings.filter(f => f.confidence === "uncertain").length,
    likely_fp: findings.filter(f => f.confidence === "likely_fp").length,
    ai: findings.filter(isAi).length,
  };

  return (
    <div>
      <TopNav onHome={onNewScan} right={<>
        <Button variant="ghost" size="sm" onClick={onNewScan}>Новый скан</Button>
        <Button variant="secondary" size="sm" onClick={onAuth}>{result.id ? "Кабинет" : "Войти"}</Button>
      </>} />
      <div style={{ maxWidth: 840, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 14, marginBottom: 20 }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ font: "510 20px var(--font-mono)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {(result.repo_url || "").replace(/^https?:\/\//, "")}</div>
            <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)", marginTop: 2 }}>
              {findings.length} находок · ~{Math.round(result.loc / 1000)}K строк · {result.cached
                ? <span style={{ color: "var(--confirm)" }}>из кеша — репозиторий не менялся, не списали</span>
                : "только что"}
              {result.verified_fixed > 0
                ? <span style={{ color: "var(--confirm)", marginLeft: 8, fontWeight: 590 }}>✓ {result.verified_fixed} устранено с прошлого скана</span>
                : null}</div>
          </div>
          <Grade grade={result.grade} size={44} />
        </div>

        <Card pad={0} style={{ marginBottom: 18 }}>
          <div style={{ display: "grid", gridTemplateColumns: mob ? "1fr 1fr" : "repeat(4, 1fr)" }}>
            {[["Подтверждено", stats.confirmed, "var(--sev-critical)", "цепочка построена целиком"],
              ["Нужна проверка", stats.review, "var(--uncertain)", "судьи разошлись"],
              ["Скорее ложное", stats.likely_fp, "var(--text-3)", "второй судья опроверг"],
              ["AI-native", stats.ai, "var(--tag-violet, #B48CFF)", "не видят обычные сканеры"]].map(([l, v, c, n], i) => (
              <div key={l} style={{ padding: "18px 20px",
                borderLeft: (mob ? i % 2 !== 0 : i !== 0) ? "1px solid var(--border-1)" : "none",
                borderTop: (mob && i >= 2) ? "1px solid var(--border-1)" : "none" }}>
                <Caps>{l}</Caps>
                <div style={{ font: "400 30px/1.15 var(--font-mono)", letterSpacing: "-0.03em", color: c, margin: "10px 0 6px" }}>{v}</div>
                <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>{n}</div>
              </div>
            ))}
          </div>
        </Card>

        {groups.length > 2 ? (
          <div style={{ display: "flex", gap: 8, marginBottom: 16, flexWrap: "wrap" }}>
            {groups.map(g => <Chip key={g} active={filter === g} onClick={() => setFilter(g)}>{g}</Chip>)}
          </div>
        ) : null}

        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {list.length === 0 ? (
            <div style={{ padding: "40px 18px", textAlign: "center", background: "var(--bg-1)",
                border: "1px solid var(--border-1)", borderRadius: "var(--radius-l)" }}>
              {findings.length === 0 ? (
                <>
                  <div style={{ font: "30px var(--font-ui)", marginBottom: 8 }}>✓</div>
                  <div style={{ font: "510 16px var(--font-ui)", color: "var(--confirm)", marginBottom: 4 }}>Чисто — уязвимостей не найдено</div>
                  <div style={{ font: "13.5px/1.5 var(--font-ui)", color: "var(--text-3)", maxWidth: 380, margin: "0 auto" }}>
                    Каскад прошёл по коду и не нашёл эксплуатируемых дыр. Это хороший знак.</div>
                </>
              ) : (
                <>
                  <div style={{ font: "510 15px var(--font-ui)", color: "var(--text-2)", marginBottom: 6 }}>В группе «{filter}» находок нет</div>
                  <a href="#" onClick={e => { e.preventDefault(); setFilter("Все"); }}
                    style={{ color: "var(--accent)", font: "13px var(--font-ui)" }}>Показать все находки</a>
                </>
              )}
            </div>
          ) : list.map((x, i) => (
            <div key={i} onClick={() => onOpenFinding(x)}
              style={{ display: "flex", gap: 14, alignItems: "flex-start", padding: "14px 18px",
                background: "var(--bg-1)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-l)", cursor: "pointer" }}
              onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
              onMouseLeave={e => e.currentTarget.style.background = "var(--bg-1)"}>
              <SevDot level={x.severity} style={{ marginTop: 7 }} />
              <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 6 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span style={{ font: "510 15px var(--font-ui)", flex: 1 }}>{x.title}</span>
                  <Conf verdict={x.confidence} short />
                </div>
                <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>{x.file}:{x.line}</span>
                {x.teaser ? <span style={{ font: "13.5px/1.5 var(--font-ui)", color: "var(--text-2)" }}>{x.teaser}</span> : null}
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  {(x.tags || []).map(t => <Tag key={t}>{t}</Tag>)}
                  <span style={{ marginLeft: "auto", color: "var(--accent)", font: "510 13px var(--font-ui)" }}>
                    Показать фикс 🔒</span>
                </div>
              </div>
            </div>
          ))}
        </div>

        <div style={{ display: "flex", gap: 10, marginTop: 24 }}>
          {result.id ? (
            <Button onClick={() => onReport ? onReport(result) : window.open(`/scans/${result.id}/report`, "_blank")}>⬇ Отчёт</Button>
          ) : (
            <Button onClick={onAuth}>🔓 Открыть фиксы</Button>
          )}
          <Button variant="secondary" onClick={onNewScan}>Новый скан</Button>
        </div>
      </div>
    </div>
  );
}
