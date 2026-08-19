// Карточка репозитория: сводка последнего скана + настройка функций именно этого репо.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";

export default function RepoDetail({ repo, user, go, onBack, onRescan, onOpenFinding, onOpenReport, onBilling, onAccount, onMonitor }) {
  const { AuthNav, Card, Button, Caps, Chip, Toggle, Grade, SevDot, Sparkline } = UI;
  const isMobile = UI.useIsMobile(820);
  const [addons, setAddons] = React.useState([]);           // каталог функций
  const [active, setActive] = React.useState(new Set(repo.addons || []));
  const [scans, setScans] = React.useState([]);             // сканы этого репо
  const [last, setLast] = React.useState(null);             // последний скан с находками
  const [tab, setTab] = React.useState("findings");
  const [note, setNote] = React.useState("");
  const [appNote, setAppNote] = React.useState("");        // плашка-объяснение для GitHub-App-фич
  const [busyAddon, setBusyAddon] = React.useState("");

  const short = repo.full_name;

  React.useEffect(() => {
    (async () => {
      try { setAddons(await api.addonCatalog()); } catch {}
      try {
        const all = await api.listScans();
        const mine = all.filter(s => (s.repo_url || "").replace(/^https?:\/\//, "").includes(short));
        setScans(mine);
        if (mine[0]) { try { setLast(await api.getScan(mine[0].id)); } catch {} }
      } catch {}
    })();
  }, [short]);

  const monthly = addons.filter(a => a.period === "mo" && active.has(a.id)).reduce((s, a) => s + a.price, 0);
  // Тренд находок: сканы приходят новыми-первыми → разворачиваем в хронологию (старые→новые).
  const trend = scans.slice().reverse()
    .map(s => (typeof s.findings_count === "number" ? s.findings_count : null))
    .filter(x => x !== null);
  const trendDelta = trend.length >= 2 ? trend[trend.length - 1] - trend[trend.length - 2] : 0;
  const findings = last?.findings || [];
  const byClass = Object.entries(findings.reduce((acc, f) => { acc[f.cls] = (acc[f.cls] || 0) + 1; return acc; }, {}))
    .sort((a, b) => b[1] - a[1]);
  const maxN = byClass.length ? byClass[0][1] : 1;
  const isAi = cls => /^[bd]/.test(cls || "");

  const toggle = async (a) => {
    const enable = !active.has(a.id);
    setBusyAddon(a.id); setNote(""); setAppNote("");
    try {
      await api.toggleAddon(repo.id, a.id, enable);
      setActive(s => { const n = new Set(s); enable ? n.add(a.id) : n.delete(a.id); return n; });
      setNote((enable ? "Подключено: " : "Отключено: ") + a.name);
      if (enable && a.requires === "github_app") {
        setAppNote("Чтобы «" + a.name + "» заработала, установите GitHub App «red-team.tech» на этот репозиторий: "
          + "github.com/apps/red-team-tech → Install → выберите репозиторий. Без установки функция не активна (списание вернём).");
      }
    } catch (e) {
      if (e.status === 402) { setNote("Недостаточно средств — пополни баланс"); onBilling && onBilling(); }
      else setNote(e.message || "Ошибка");
    } finally { setBusyAddon(""); }
  };

  const stat = (label, value, color) => (
    <div style={{ padding: "18px 20px", borderLeft: "1px solid var(--border-1)", flex: 1 }}>
      <Caps>{label}</Caps>
      <div style={{ font: "400 24px var(--font-mono)", letterSpacing: "-0.03em", color: color || "var(--text-1)", marginTop: 10 }}>{value}</div>
    </div>
  );

  return (
    <div>
      <AuthNav go={go} active="repos" user={user} />

      <div style={{ maxWidth: 1180, margin: "0 auto", padding: "24px 24px 56px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 18 }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <h2 style={{ font: "510 22px var(--font-mono)", margin: 0, color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{short}</h2>
            <div style={{ font: "12.5px var(--font-ui)", color: "var(--text-3)", marginTop: 4 }}>
              {repo.monitoring ? "монитор включён · " : ""}{scans.length ? `сканов: ${scans.length}` : "ещё не сканировался"}</div>
          </div>
          <Button variant="ghost" size="sm" onClick={onBack}>← Все репозитории</Button>
          <Button variant="secondary" size="sm" onClick={() => onRescan((repo.url || "https://github.com/" + short), "thorough")}>Пересканировать</Button>
        </div>

        <div style={{ display: "grid", gridTemplateColumns: isMobile ? "1fr" : "1fr 340px", gap: 20, alignItems: "start" }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 16, minWidth: 0 }}>
            <Card pad={0}>
              <div style={{ display: "flex" }}>
                <div style={{ padding: "18px 20px", flex: 1 }}>
                  <Caps>Оценка</Caps>
                  <div style={{ marginTop: 8 }}>{last?.grade ? <Grade grade={last.grade} size={32} /> :
                    <span style={{ font: "400 24px var(--font-mono)", color: "var(--text-3)" }}>—</span>}</div>
                </div>
                {stat("Находок", findings.length || "—", findings.length ? "var(--sev-critical)" : "var(--confirm)")}
                {stat("Строк", last?.loc ? last.loc.toLocaleString("ru-RU") : "—")}
                {stat("Функций", active.size || "—")}
              </div>
            </Card>

            {trend.length >= 2 ? (
              <Card pad={0}>
                <div style={{ display: "flex", alignItems: "center", gap: 16, padding: "16px 20px" }}>
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <Caps>Динамика находок</Caps>
                    <div style={{ display: "flex", alignItems: "baseline", gap: 8, marginTop: 8 }}>
                      <span style={{ font: "400 24px var(--font-mono)", letterSpacing: "-0.03em", color: "var(--text-1)" }}>{trend[trend.length - 1]}</span>
                      <span style={{ font: "12px var(--font-mono)",
                        color: trendDelta > 0 ? "var(--sev-critical)" : trendDelta < 0 ? "var(--confirm)" : "var(--text-3)" }}>
                        {trendDelta > 0 ? "▲ +" + trendDelta : trendDelta < 0 ? "▼ " + trendDelta : "без изменений"}
                        <span style={{ color: "var(--text-3)" }}> за {trend.length} скан.</span></span>
                    </div>
                  </div>
                  <Sparkline values={trend} width={isMobile ? 120 : 160} height={38}
                    color={trendDelta > 0 ? "var(--sev-critical)" : trendDelta < 0 ? "var(--confirm)" : "var(--text-3)"} />
                </div>
              </Card>
            ) : null}

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              {[["findings", "Находки"], ["classes", "По классам"], ["spend", "Расходы по репо"]].map(([k, l]) =>
                <Chip key={k} active={tab === k} onClick={() => setTab(k)}>{l}</Chip>)}
            </div>

            {tab === "findings" ? (
              <Card pad={0}>
                {findings.length ? findings.map((f, i) => (
                  <div key={f.id || i} onClick={() => onOpenFinding && onOpenFinding(f, last?.id)}
                    style={{ display: "flex", alignItems: "center", gap: 12, padding: "13px 18px", cursor: "pointer",
                      borderTop: i ? "1px solid var(--border-1)" : "none" }}
                    onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
                    onMouseLeave={e => e.currentTarget.style.background = "transparent"}>
                    <SevDot level={f.severity} />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ font: "13.5px var(--font-ui)", color: "var(--text-1)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{f.title}</div>
                      <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 3 }}>{f.file}:{f.line} · {f.cls}</div>
                    </div>
                    <UI.Conf verdict={f.confidence} short />
                  </div>
                )) : (
                  <div style={{ padding: "26px 20px", font: "13px var(--font-ui)", color: scans.length ? "var(--confirm)" : "var(--text-3)" }}>
                    {scans.length ? "Открытых находок нет — последний скан чист" : "Репозиторий ещё не сканировался — запусти скан."}</div>
                )}
              </Card>
            ) : null}

            {tab === "classes" ? (
              <Card pad={20}>
                <Caps style={{ marginBottom: 14 }}>Из чего складывается долг</Caps>
                {byClass.length ? (
                  <>
                    <div style={{ display: "flex", flexDirection: "column", gap: 11 }}>
                      {byClass.map(([cls, n]) => (
                        <div key={cls} style={{ display: "flex", alignItems: "center", gap: 12 }}>
                          <span style={{ flex: "none", width: 60, font: "12.5px var(--font-mono)", color: isAi(cls) ? "var(--tag-violet, #B48CFF)" : "var(--text-2)" }}>{cls}</span>
                          <span style={{ flex: 1, height: 6, background: "var(--bg-2)", borderRadius: 99, overflow: "hidden" }}>
                            <span style={{ display: "block", height: "100%", width: (n / maxN * 100) + "%",
                              background: isAi(cls) ? "var(--tag-violet, #B48CFF)" : "var(--text-3)" }} /></span>
                          <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-1)", width: 20, textAlign: "right" }}>{n}</span>
                        </div>
                      ))}
                    </div>
                    <div style={{ font: "12px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 16, paddingTop: 14, borderTop: "1px solid var(--border-1)" }}>
                      Фиолетовым — AI-native классы (B/D). Обычные сканеры их не проверяют.</div>
                  </>
                ) : <div style={{ font: "13px var(--font-ui)", color: "var(--text-3)" }}>Нет находок для разбивки.</div>}
              </Card>
            ) : null}

            {tab === "spend" ? (
              <Card pad={0}>
                {scans.length ? scans.map((s, i) => (
                  <div key={s.id} style={{ display: "flex", gap: 14, padding: "13px 18px", alignItems: "baseline",
                    borderTop: i ? "1px solid var(--border-1)" : "none" }}>
                    <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", flex: "none", width: 70 }}>#{s.id}</span>
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ font: "13px var(--font-ui)", color: "var(--text-1)" }}>Скан · {s.findings_count} нах.</div>
                      <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 3 }}>~{Math.round((s.loc || 0) / 1000)}K строк</div>
                    </div>
                    <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)", flex: "none" }}>{rub(s.cost_kopecks)}</span>
                  </div>
                )) : <div style={{ padding: "26px 20px", font: "13px var(--font-ui)", color: "var(--text-3)" }}>Расходов по репо пока нет.</div>}
                <div style={{ display: "flex", justifyContent: "space-between", padding: "14px 18px",
                  borderTop: "1px solid var(--border-2)", background: "var(--bg-2)" }}>
                  <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>функции этого репо, в месяц</span>
                  <span style={{ font: "510 13px var(--font-mono)", color: "var(--text-1)" }}>{rub(monthly)}</span>
                </div>
              </Card>
            ) : null}
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <Card pad={18}>
              <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 4 }}>
                <Caps style={{ flex: 1 }}>Функции этого репозитория</Caps>
                <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-2)" }}>{rub(monthly)}/мес</span>
              </div>
              <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginBottom: 14 }}>
                Включаются отдельно для {short}. Помесячные списываются с баланса при включении.</div>
              <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
                {addons.map(a => {
                  const on = active.has(a.id);
                  return (
                    <div key={a.id} style={{ display: "flex", gap: 11, alignItems: "flex-start" }}>
                      <Toggle on={on} disabled={busyAddon === a.id} onClick={() => toggle(a)} />
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: "flex", alignItems: "baseline", gap: 7, flexWrap: "wrap" }}>
                          <span style={{ fontSize: 12 }}>{a.icon}</span>
                          <span style={{ font: "510 13px var(--font-ui)", color: on ? "var(--text-1)" : "var(--text-2)" }}>{a.name}</span>
                          {a.requires === "github_app" ? (
                            <span style={{ font: "10px var(--font-mono)", color: "var(--accent)", border: "1px solid var(--accent)",
                              borderRadius: 4, padding: "1px 5px" }}>GitHub App</span>) : null}
                        </div>
                        {a.note ? <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 4 }}>{a.note}</div> : null}
                        <div style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", marginTop: 4 }}>
                          {rub(a.price)} {a.period === "mo" ? "/ мес" : "/ событие"}</div>
                      </div>
                    </div>
                  );
                })}
              </div>
              {note ? (
                <div style={{ marginTop: 14, padding: "9px 12px", borderRadius: "var(--radius-s)",
                  background: "var(--confirm-bg)", color: "var(--confirm)", font: "11.5px var(--font-mono)" }}>✓ {note}</div>
              ) : null}
              {appNote ? (
                <div style={{ marginTop: 10, padding: "10px 12px", borderRadius: "var(--radius-s)",
                  background: "var(--accent-bg)", border: "1px solid var(--accent)", color: "var(--text-2)",
                  font: "11.5px/1.55 var(--font-ui)" }}>
                  <b style={{ color: "var(--accent)" }}>Нужен GitHub App.</b> {appNote}{" "}
                  <a href="https://github.com/apps/red-team-tech" target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>Установить →</a>
                </div>
              ) : null}
            </Card>

            <Card pad={18}>
              <div style={{ display: "flex", alignItems: "center", gap: 10, marginBottom: 8 }}>
                <Caps style={{ flex: 1 }}>Мониторинг</Caps>
                <span style={{ font: "11.5px var(--font-mono)", color: repo.monitoring ? "var(--confirm)" : "var(--text-3)" }}>
                  {repo.monitoring ? "включён" : "выключен"}</span>
              </div>
              <div style={{ font: "12.5px/1.6 var(--font-ui)", color: "var(--text-2)" }}>
                {repo.monitoring
                  ? `Скан на ${repo.scan_trigger === "push" ? "каждый push" : repo.scan_trigger === "schedule" ? "расписании" : "каждый PR"} · уведомления: ${repo.notify_channel}`
                  : "Автосканы изменений выключены — сканы только вручную."}</div>
              <Button block variant="secondary" size="sm" style={{ marginTop: 12 }} onClick={onMonitor}>
                {repo.monitoring ? "Настроить мониторинг" : "Включить мониторинг"}</Button>
            </Card>

            <Card pad={18}>
              <Caps style={{ marginBottom: 12 }}>Полный пересчёт</Caps>
              <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-body)" }}>
                Тщательный скан всего репозитория — 3 ₽ за 500 строк (дисконт выше 100K).</div>
              <Button block style={{ marginTop: 12 }} onClick={() => onRescan((repo.url || "https://github.com/" + short), "thorough")}>Тщательный скан ▶</Button>
              {last?.id ? (
                <Button block variant="secondary" size="sm" style={{ marginTop: 10 }} onClick={() => onOpenReport && onOpenReport(last)}>Отчёт по последнему скану →</Button>
              ) : null}
            </Card>
          </div>
        </div>
      </div>
    </div>
  );
}
