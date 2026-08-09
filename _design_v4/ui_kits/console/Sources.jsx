// Источники данных: CI/CD-эндпоинт, GitHub-организации, локальные пути, реестры.
window.Sources = function Sources({ go }) {
  const { Card, Button, Caps } = UI;
  const [tab, setTab] = React.useState("repos");
  const tabs = [["repos", "Репозитории"], ["ci", "CI / CD"], ["registry", "Реестры и артефакты"], ["tokens", "Доступы"]];
  const repos = [
    { name: "pmhucks/web", provider: "GitHub Enterprise", branch: "main", crit: "business-critical", mode: "PR + nightly", last: "14:02", state: "ok" },
    { name: "mira/agent", provider: "GitHub Enterprise", branch: "main", crit: "business-critical", mode: "PR", last: "13:41", state: "ok" },
    { name: "julia/core", provider: "GitLab self-managed", branch: "develop", crit: "business-operations", mode: "nightly", last: "03:00", state: "ok" },
    { name: "scid/app", provider: "Bitbucket DC", branch: "main", crit: "business-operations", mode: "по требованию", last: "2 д назад", state: "stale" },
  ];
  const Field = ({ label, value, mono = true, hint }) => (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <Caps>{label}</Caps>
      <div style={{ display: "flex", alignItems: "center", height: 40, padding: "0 12px",
        background: "var(--bg-inset)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-m)",
        font: (mono ? "13px var(--font-mono)" : "13.5px var(--font-ui)"), color: "var(--text-body)",
        overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{value}</div>
      {hint ? <span style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>{hint}</span> : null}
    </div>
  );
  return (
    <div>
      <PageHead title="Источники данных" sub="откуда сканер берёт код · 4 подключения · весь трафик внутри периметра"
        right={<React.Fragment>
          <Button variant="secondary" size="sm">Проверить связь</Button>
          <Button size="sm">Добавить источник</Button>
        </React.Fragment>} />
      <div style={{ padding: "20px 32px 48px", display: "flex", flexDirection: "column", gap: 20 }}>
        <div style={{ display: "flex", gap: 2, padding: 2, borderRadius: "var(--radius-m)",
          border: "1px solid var(--border-1)", alignSelf: "flex-start" }}>
          {tabs.map(([k, l]) => (
            <button key={k} onClick={() => setTab(k)}
              style={{ padding: "6px 14px", border: "none", cursor: "pointer", borderRadius: 4,
                font: "400 12.5px var(--font-mono)", letterSpacing: "-0.02em",
                background: tab === k ? "rgba(255,255,255,0.08)" : "transparent",
                color: tab === k ? "var(--text-1)" : "var(--text-3)",
                transition: "all var(--transition-fast)" }}>{l}</button>
          ))}
        </div>

        {tab === "repos" ? (
          <Card pad={0} style={{ overflowX: "auto" }}>
            <div style={{ display: "grid", gridTemplateColumns: "minmax(160px,1fr) 180px 110px 170px 150px 90px",
              gap: 12, padding: "10px 20px", borderBottom: "1px solid var(--border-1)", minWidth: 900 }}>
              {["Репозиторий", "Провайдер", "Ветка", "Класс системы", "Режим скана", "Скан"].map(c => <Caps key={c}>{c}</Caps>)}
            </div>
            {repos.map(r => (
              <div key={r.name}
                onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
                onMouseLeave={e => e.currentTarget.style.background = "transparent"}
                style={{ display: "grid", gridTemplateColumns: "minmax(160px,1fr) 180px 110px 170px 150px 90px",
                  gap: 12, alignItems: "center", padding: "12px 20px",
                  borderTop: "1px solid var(--border-1)", minWidth: 900 }}>
                <span style={{ font: "13px var(--font-mono)", color: "var(--text-1)" }}>{r.name}</span>
                <span style={{ font: "12.5px var(--font-ui)", color: "var(--text-2)" }}>{r.provider}</span>
                <span style={{ font: "12px var(--font-mono)", color: "var(--text-2)" }}>{r.branch}</span>
                <span style={{ font: "11.5px var(--font-mono)", letterSpacing: "-0.02em",
                  color: r.crit === "business-critical" ? "var(--sev-high)" : "var(--text-2)" }}>{r.crit}</span>
                <span style={{ font: "12.5px var(--font-ui)", color: "var(--text-2)" }}>{r.mode}</span>
                <span style={{ font: "12px var(--font-mono)", color: r.state === "ok" ? "var(--confirm)" : "var(--uncertain)" }}>{r.last}</span>
              </div>
            ))}
          </Card>
        ) : null}

        {tab === "ci" ? (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, alignItems: "start" }}>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <Caps>Эндпоинт приёмки сканов</Caps>
              <Field label="Scan API" value="https://redteam.internal/api/v1/scan" hint="только внутренний DNS, mTLS обязателен" />
              <Field label="Webhook результата" value="https://redteam.internal/api/v1/hooks/result" />
              <Field label="Отпечаток сертификата" value="sha256:4f:2a:9c:1e:… (appliance A)" />
            </Card>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <Caps>Шаг в пайплайне</Caps>
              <pre style={{ margin: 0, background: "var(--bg-inset)", border: "1px solid var(--border-1)",
                borderRadius: "var(--radius-m)", padding: "14px 16px", font: "12.5px/1.7 var(--font-mono)",
                color: "var(--text-body)", whiteSpace: "pre-wrap" }}>{`- name: redteam scan
  run: |
    redteam scan . \\
      --endpoint $REDTEAM_URL \\
      --mode strict \\
      --fail-on new-exploitable \\
      --sarif redteam.sarif`}</pre>
              <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)" }}>
                Гейт возвращает exit 1 только на новые EXPLOITABLE — известные находки пайплайн не ломают.</div>
            </Card>
          </div>
        ) : null}

        {tab === "registry" ? (
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16, alignItems: "start" }}>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <Caps>Контейнеры и артефакты</Caps>
              <Field label="Registry" value="harbor.internal/redteam" />
              <Field label="Сканируемые образы" value="web:*, agent:*, core:*" />
              <Field label="IaC-конфигурации" value="infra/**/*.tf, k8s/**/*.yaml" mono />
            </Card>
            <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 16 }}>
              <Caps>Оффлайн-обновления</Caps>
              <Field label="Пакет моделей и правил" value="redteam-rules-2026.08.pkg · подпись проверена" />
              <Field label="Текущая сборка" value="rt-0.9.3 · Гончая-3B · Экзекьютер-24B" />
              <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)" }}>
                В air-gapped контуре обновления загружаются вручную: подпись проверяется до применения.</div>
            </Card>
          </div>
        ) : null}

        {tab === "tokens" ? (
          <Card pad={20} style={{ display: "flex", flexDirection: "column", gap: 16, maxWidth: 640 }}>
            <Caps>Сервисные доступы</Caps>
            <Field label="GitHub App" value="redteam-scanner · read-only на contents и pull_requests" mono={false} />
            <Field label="Срок действия токена" value="ротация каждые 30 дней · следующая 03.09" mono={false} />
            <Field label="Секреты" value="в Vault, путь kv/redteam/*" />
            <div style={{ font: "12px/1.6 var(--font-ui)", color: "var(--text-3)" }}>
              Сканеру нужен только доступ на чтение. Права на запись в репозиторий не запрашиваются никогда.</div>
          </Card>
        ) : null}
      </div>
    </div>
  );
};
