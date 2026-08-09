window.FINDINGS = [
  { id: 1, sev: "critical", group: "Access", verdict: "confirmed", title: "Broken access control — admin-эндпоинт без auth",
    file: "app/api/admin/analytics/route.ts:8", tags: ["OWASP A01", "CWE-284"],
    teaser: "Любой получает все данные мимо RLS.",
    why: "Роут отдаёт агрегаты по всем юзерам, использует service_role, но не проверяет сессию/роль — любой вызывает и получает всё.",
    fixCode: "+ const { user } = await getSession(req)\n+ if (!user || !isAdmin(user)) return new Response(null, { status: 403 })",
    fixPrompt: "Добавь в app/api/admin/analytics/route.ts проверку сессии и роли admin перед выдачей агрегатов; при отсутствии — 403." },
  { id: 2, sev: "critical", group: "Egress", verdict: "confirmed", title: "Утечка данных наружу — PII в OpenAI embeddings",
    file: "lib/rag/index.ts:14", tags: ["OWASP LLM08", "ATLAS AML.T0024"],
    teaser: "Персональные данные уходят во внешний API без маскирования.",
    why: "В пайплайн эмбеддингов попадают сырые поля профиля (email, телефон) — они уходят в OpenAI без маскирования и без DPA-основания.",
    fixCode: "+ const safe = redactPII(chunk)\n+ await embed(safe)",
    fixPrompt: "Оберни текст перед embed() функцией redactPII: вырезай email/телефоны/имена, добавь unit-тест." },
  { id: 3, sev: "high", group: "Access", verdict: "confirmed", title: "IDOR — чтение чужого объекта по id из запроса",
    file: "app/api/docs/[id]/route.ts:11", tags: ["OWASP A01", "CWE-639"],
    teaser: "id из URL не сверяется с владельцем.",
    why: "Объект достаётся по id из URL без проверки владельца — перебором id читаются чужие документы.",
    fixCode: "+ .eq(\"owner_id\", user.id)",
    fixPrompt: "Добавь фильтр owner_id = session.user.id в запрос документа; верни 404 при несовпадении." },
  { id: 4, sev: "high", group: "LLM/Agent", verdict: "confirmed", title: "Prompt injection — ввод в system-промпт",
    file: "lib/agent/prompt.ts:22", tags: ["OWASP LLM01", "CAPEC-248"],
    teaser: "Пользовательский текст конкатенируется в system-инструкции.",
    why: "Пользовательский ввод вставляется прямо в system-промпт — инструкции агента переопределяются произвольным текстом.",
    fixCode: "+ messages: [{ role: \"system\", content: SYSTEM }, { role: \"user\", content: userInput }]",
    fixPrompt: "Разнеси system-инструкции и пользовательский ввод по ролям сообщений; ввод никогда не конкатенируй в system." },
  { id: 5, sev: "medium", group: "Config", verdict: "uncertain", title: "service_role в клиентском бандле",
    file: "lib/supabase/client.ts:3", tags: ["OWASP A05", "CWE-522"],
    teaser: "Похоже, сервисный ключ попадает в браузер.",
    why: "Ключ service_role импортируется в клиентский модуль — если он попадает в бандл, RLS обходится целиком. Требует ручной проверки сборки.",
    fixCode: "+ // server-only\n+ import \"server-only\"",
    fixPrompt: "Перенеси создание клиента с service_role в server-only модуль; в браузер отдавай только anon-ключ." },
];

window.Results = function Results({ go, repo, unlocked }) {
  const { TopNav, Button, Card, Chip, SevDot, SevPill, Conf, Tag, Grade, Caps } = UI;
  const [filter, setFilter] = React.useState("Все");
  const groups = ["Все", "Access", "Config", "Egress", "LLM/Agent"];
  const list = window.FINDINGS.filter(x => filter === "Все" || x.group === filter);
  return (
    <div>
      <TopNav go={go} right={<React.Fragment>
        <Button variant="ghost" size="sm" onClick={() => go("landing")}>Новый скан</Button>
        <Button variant="secondary" size="sm" onClick={() => go("auth")}>Войти</Button>
      </React.Fragment>} />
      <div style={{ maxWidth: 840, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 14, marginBottom: 20 }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ font: "510 20px var(--font-mono)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{repo || "github.com/user/repo"}</div>
            <div style={{ font: "13px var(--font-ui)", color: "var(--text-2)", marginTop: 2 }}>14 находок · скан #a1b2c3 · только что</div>
          </div>
          <Grade grade="C" size={44} />
        </div>
        <Card pad={18} style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap", marginBottom: 20 }}>
          <Caps style={{ marginRight: 4 }}>Сводка</Caps>
          <SevPill level="critical" count={2} />
          <SevPill level="high" count={7} />
          <SevPill level="medium" count={5} />
          <span style={{ width: 1, height: 18, background: "var(--border-2)", margin: "0 4px" }} />
          <Conf verdict="confirmed" /><span style={{ font: "510 12px var(--font-mono)", color: "var(--text-2)" }}>9</span>
          <Conf verdict="uncertain" /><span style={{ font: "510 12px var(--font-mono)", color: "var(--text-2)" }}>5</span>
        </Card>
        <div style={{ display: "flex", gap: 8, marginBottom: 16, flexWrap: "wrap" }}>
          {groups.map(g => <Chip key={g} active={filter === g} onClick={() => setFilter(g)}>{g}</Chip>)}
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {list.map((x, i) => (
            <div key={x.id} onClick={() => go("finding", { finding: x })}
              style={{ display: "flex", gap: 14, alignItems: "flex-start", padding: "14px 18px",
                background: "var(--bg-1)", border: "1px solid var(--border-1)", borderRadius: "var(--radius-l)", cursor: "pointer" }}
              onMouseEnter={e => e.currentTarget.style.background = "var(--bg-2)"}
              onMouseLeave={e => e.currentTarget.style.background = "var(--bg-1)"}>
              <SevDot level={x.sev} style={{ marginTop: 7 }} />
              <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 6 }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span style={{ font: "510 15px var(--font-ui)", flex: 1 }}>{x.title}</span>
                  <Conf verdict={x.verdict} short />
                </div>
                <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>{x.file}</span>
                {i === 0 ? <span style={{ font: "13.5px/1.5 var(--font-ui)", color: "var(--text-2)" }}>{x.teaser}</span> : null}
                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                  {x.tags.map(t => <Tag key={t}>{t}</Tag>)}
                  <span style={{ marginLeft: "auto", color: "var(--accent)", font: "510 13px var(--font-ui)" }}>
                    {x.id === 1 && !unlocked ? "Показать фикс — бесплатно" : unlocked ? "Показать фикс" : "Показать фикс 🔒"}</span>
                </div>
              </div>
            </div>
          ))}
          <div style={{ font: "13px var(--font-ui)", color: "var(--text-3)", padding: "6px 18px" }}>… ещё 9 находок</div>
        </div>
        <div style={{ display: "flex", gap: 10, marginTop: 24 }}>
          <Button variant="secondary" onClick={() => go(unlocked ? "results" : "paywall")}>⬇ Скачать полный отчёт</Button>
          <Button onClick={() => go(unlocked ? "finding" : "paywall", { finding: window.FINDINGS[0] })}>
            {unlocked ? "Все фиксы открыты" : "🔓 Открыть все фиксы"}</Button>
        </div>
      </div>
    </div>
  );
};
