// Публичная воронка: лендинг → выбор глубины → скан → результаты.
const { Card, Button, Caps, Chip, SevDot, Progress } = UI;

window.Landing = function Landing({ go, setRepo, setDomain, authed, balance }) {
  const [mode, setMode] = React.useState("repo");
  const [url, setUrl] = React.useState("");
  const [err, setErr] = React.useState("");
  const [focus, setFocus] = React.useState(false);
  const start = () => {
    const v = url.trim();
    if (mode === "repo") {
      if (!v) return setErr("Вставь ссылку на репозиторий");
      if (!/^(https?:\/\/)?(www\.)?github\.com\/[^\/]+\/[^\/]+/.test(v))
        return setErr("Для кода нужен github.com/* — или переключись на сайт");
      setRepo(v.replace(/^https?:\/\/(www\.)?/, ""));
      go("tier");
    } else {
      if (!v) return setErr("Введи домен — например shop.ru");
      setDomain(v.replace(/^https?:\/\//, "").replace(/\/.*$/, ""));
      go("blackbox");
    }
  };
  const MODES = [["repo", "📁", "Код в репозитории", "читаем исходники и строим цепочку"],
    ["domain", "🌐", "Живой сайт (black-box)", "смотрим снаружи, как атакующий"]];
  return (
    <div>
      <Nav go={go} screen="landing" authed={authed} balance={balance} />
      <div style={{ maxWidth: 900, margin: "0 auto", padding: "80px 24px 64px", animation: "rt-up 0.5s ease-out" }}>
        <div style={{ textAlign: "center" }}>
          <h1 style={{ font: "590 56px/1.05 var(--font-ui)", letterSpacing: "-0.022em", margin: 0,
            color: "var(--text-1)", textWrap: "balance" }}>
            Находим дыры, которые <b>прячет</b> AI-код</h1>
          <p style={{ font: "400 17px/1.5 var(--font-ui)", letterSpacing: "-0.011em", color: "var(--text-2)",
            margin: "20px auto 0", maxWidth: 620, textWrap: "pretty" }}>
            Предлагаем не «модель считает подозрительным», а цепочку от точки ввода до PoC — с готовым фиксом!</p>
        </div>

        <Counters />

        <div style={{ display: "flex", gap: 10, maxWidth: 640, margin: "0 auto 12px" }}>
          {MODES.map(([k, icon, label, note]) => (
            <button key={k} onClick={() => { setMode(k); setErr(""); }}
              style={{ flex: 1, textAlign: "left", padding: "12px 14px", cursor: "pointer",
                borderRadius: "var(--radius-m)", transition: "all var(--transition-fast)",
                border: "1px solid " + (mode === k ? "var(--border-2)" : "var(--border-1)"),
                background: mode === k ? "rgba(255,255,255,0.06)" : "transparent" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 14 }}>{icon}</span>
                <span style={{ font: "510 13px var(--font-ui)",
                  color: mode === k ? "var(--text-1)" : "var(--text-2)" }}>{label}</span>
              </div>
              <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)", marginTop: 5 }}>{note}</div>
            </button>
          ))}
        </div>

        <div style={{ display: "flex", gap: 10, maxWidth: 640, margin: "0 auto" }}>
          <div style={{ flex: 1, display: "flex", alignItems: "center", background: "var(--bg-inset)",
            border: "1px solid " + (err ? "var(--sev-critical)" : focus ? "var(--accent)" : "var(--border-2)"),
            boxShadow: focus ? "var(--focus-ring)" : "none", borderRadius: "var(--radius-m)",
            padding: "0 16px", height: 48, transition: "all var(--transition-fast)" }}>
            <input value={url} onFocus={() => setFocus(true)} onBlur={() => setFocus(false)}
              onChange={e => { setUrl(e.target.value); setErr(""); }}
              onKeyDown={e => e.key === "Enter" && start()}
              placeholder={mode === "repo" ? "github.com/you/repo" : "shop.ru"}
              style={{ flex: 1, background: "transparent", border: "none", outline: "none",
                color: "var(--text-1)", font: "400 14px var(--font-mono)", minWidth: 0 }} />
          </div>
          <Button size="lg" style={{ height: 48 }} onClick={start}>Проверить ▶</Button>
        </div>
        <div style={{ textAlign: "center", font: "12.5px var(--font-ui)",
          color: err ? "var(--sev-critical)" : "var(--text-3)", marginTop: 10 }}>
          {err || (mode === "repo"
            ? "первый быстрый скан бесплатно · дальше 1 ₽ за 100 строк кода"
            : "для живого сайта потребуется подтверждение владения доменом")}</div>
        <div style={{ textAlign: "center", font: "12px var(--font-ui)", color: "var(--text-3)", marginTop: 6 }}>
          сканируй только своё — <a href="#" onClick={e => { e.preventDefault(); go("rules"); }}
            style={{ color: "var(--text-2)", textDecoration: "underline", textUnderlineOffset: 2 }}>правила и ответственность</a></div>

        <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 14, marginTop: 64 }}>
          {[["Цепочка, а не флаг", "Каждая находка — путь от точки ввода до отсутствующего guard и PoC. Понятно, почему это дыра."],
            ["Честная уверенность", "Второй независимый судья перепроверяет вывод. Спорное помечаем «нужна проверка», а не выдаём за факт."],
            ["Платишь за строки", "Цена считается от объёма кода, который мы реально прочитали. Никакой подписки за доступ."]].map(([t, d]) => (
            <Card key={t} pad={20}>
              <div style={{ font: "510 15px var(--font-ui)", color: "var(--text-1)" }}>{t}</div>
              <div style={{ font: "13px/1.55 var(--font-ui)", color: "var(--text-2)", marginTop: 8, textWrap: "pretty" }}>{d}</div>
            </Card>
          ))}
        </div>
      </div>
    </div>
  );
};

function Counters() {
  const target = { repos: 1441, files: 198474, vulns: 356 };
  const [v, setV] = React.useState({ repos: 0, files: 0, vulns: 0 });
  React.useEffect(() => {
    const t0 = performance.now(), dur = 1200;
    let raf;
    const tick = t => {
      const p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      setV({ repos: Math.round(target.repos * e), files: Math.round(target.files * e), vulns: Math.round(target.vulns * e) });
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, []);
  const Item = ({ n, l, i }) => (
    <div style={{ padding: "18px 24px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
      <Caps>{l}</Caps>
      <div style={{ font: "400 32px/1.15 var(--font-mono)", letterSpacing: "-0.03em", color: "var(--text-1)", marginTop: 10 }}>
        {n.toLocaleString("ru-RU")}</div>
    </div>
  );
  return (
    <Card pad={0} style={{ margin: "48px auto 40px", maxWidth: 640 }}>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)" }}>
        <Item n={v.repos} l="репозиториев" i={0} />
        <Item n={v.files} l="файлов" i={1} />
        <Item n={v.vulns} l="подтверждённых дыр" i={2} />
      </div>
    </Card>
  );
}

// Выбор глубины — первоклассное решение, а не настройка. Здесь же монетизация.
window.TierChoice = function TierChoice({ go, repo, setTier, balance, authed }) {
  const [sel, setSel] = React.useState("fast");
  const P = window.PRICING;
  const known = window.MY_REPOS.find(r => repo.endsWith(r.name));
  const lines = known ? known.lines : 28400;
  const files = known ? known.files : 312;
  const price = sel === "fast" ? 0 : P.scan(lines);
  return (
    <div>
      <Nav go={go} screen="tier" authed={authed} balance={balance} />
      <div style={{ maxWidth: 840, margin: "0 auto", padding: "56px 24px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 26px var(--font-ui)", letterSpacing: "-0.012em", margin: 0, color: "var(--text-1)" }}>
          Насколько глубоко смотреть?</h2>
        <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginTop: 6, marginBottom: 20 }}>{repo}</div>

        <LocMeter lines={lines} files={files} price={price}
          priceNote={sel === "fast" ? "быстрый скан не тарифицируется" : "1 ₽ за 100 строк, минимум " + window.rub(P.min)} run />

        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 14, marginTop: 14 }}>
          {["fast", "thorough"].map(k => {
            const t = window.TIERS[k];
            return (
              <button key={k} onClick={() => setSel(k)}
                style={{ textAlign: "left", padding: 22, borderRadius: "var(--radius-l)", cursor: "pointer",
                  border: "1px solid " + (sel === k ? "var(--border-2)" : "var(--border-1)"),
                  background: sel === k ? "rgba(255,255,255,0.06)" : "var(--bg-1)",
                  transition: "all var(--transition-fast)" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <span style={{ fontSize: 17 }}>{t.icon}</span>
                  <span style={{ font: "510 16px var(--font-ui)", color: "var(--text-1)", flex: 1 }}>{t.label}</span>
                  <span style={{ font: "510 13px var(--font-mono)",
                    color: k === "fast" ? "var(--confirm)" : "var(--text-1)" }}>
                    {k === "fast" ? "бесплатно" : window.rub(P.scan(lines))}</span>
                </div>
                <div style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 12 }}>{t.what}</div>
                <div style={{ font: "12px/1.9 var(--font-mono)", color: "var(--text-3)", marginTop: 12 }}>
                  <div>время <span style={{ color: "var(--text-body)" }}>{t.time}</span></div>
                  <div>судьи <span style={{ color: "var(--text-body)" }}>{t.judge}</span></div>
                  <div>цепочка атаки <span style={{ color: k === "fast" ? "var(--text-3)" : "var(--confirm)" }}>
                    {k === "fast" ? "только у части находок" : "у каждой находки"}</span></div>
                </div>
              </button>
            );
          })}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 14, marginTop: 24, flexWrap: "wrap" }}>
          <Button size="lg" onClick={() => { setTier(sel); go("scan"); }}>
            {window.TIERS[sel].cta}{price ? " · " + window.rub(price) : ""}</Button>
          <span style={{ font: "12.5px/1.5 var(--font-ui)", color: "var(--text-3)", flex: 1, minWidth: 260 }}>
            {sel === "fast"
              ? "Быстрый скан бесплатный и без регистрации. Глубину можно поднять после."
              : "Списываем с баланса после скана. Нет подтверждённых находок — не списываем."}</span>
        </div>
        <a href="#" onClick={e => { e.preventDefault(); go("pricing"); }}
          style={{ display: "inline-block", font: "12.5px var(--font-ui)", color: "var(--text-2)", marginTop: 16 }}>
          Как считается цена →</a>
      </div>
    </div>
  );
};

// Скан: каскад как конвейер с ролями стадий + лента событий человеческим языком
window.Scan = function Scan({ go, repo, domain, tier, authed, balance }) {
  const bb = tier === "blackbox";
  const thorough = tier === "thorough";
  const slow = thorough || bb;
  const target = bb ? domain : repo;
  const stages = bb ? [
    { name: "Карта сайта", role: "обходим страницы и собираем эндпоинты", meta: "148 эндпоинтов", at: 22 },
    { name: "Пробы доступа", role: "проверяем, что отвечает без авторизации", meta: "148 → 31", at: 52 },
    { name: "Анализ ответов", role: "ищем утечки в теле, заголовках и ошибках", meta: "31 → 12", at: 78 },
    { name: "Сборка цепочек", role: "строим маршрут атаки из наблюдаемого снаружи", meta: "12 → 7", at: 100 },
  ] : [
    { name: "Скоуп кода", role: "собираем файлы и определяем стек", meta: "312 файлов", at: 14 },
    { name: "Гончая", role: "широко ловим кандидатов — лучше лишнее, чем пропуск", meta: "84 кандидата", at: 40 },
    { name: "Контекст", role: "трассируем вызовы: откуда реально приходит ввод", meta: "41 граф", at: 62 },
    { name: "Экзекьютер", role: "строит цепочку атаки и решает эксплуатируемость", meta: "41 → 9", at: thorough ? 84 : 100 },
    ...(thorough ? [{ name: "Второй судья", role: "независимо перепроверяет, отсеивает ложное", meta: "9 → 7", at: 100 }] : []),
  ];
  const events = bb ? [
    "Нашла карту сайта и 148 эндпоинтов, включая 6 dev-роутов",
    "31 эндпоинт ответил без авторизации",
    "В /api/admin/analytics агрегаты отдаются анониму",
    "В ошибке 500 нашла трассировку стека и имена таблиц",
    "Собрала 7 цепочек, воспроизводимых снаружи",
  ] : [
    "Определён стек: Next.js + Supabase, обнаружен агентный слой",
    "Нашла 12 кандидатов на утечку данных в lib/rag/*",
    "Собрала межфайловый контекст для 41 кандидата",
    "Отсекла 32 ложных — ввод оказался внутренним",
    "Построила цепочку для RT-1042: публичный роут → service_role → выгрузка",
    ...(thorough ? ["Второй судья оспорил 2 находки — помечены «нужна проверка»"] : []),
  ];
  const [t, setT] = React.useState(0);
  React.useEffect(() => {
    const iv = setInterval(() => setT(x => (x >= 100 ? (clearInterval(iv), 100) : x + (slow ? 1.4 : 3.2))), 90);
    return () => clearInterval(iv);
  }, [slow]);
  React.useEffect(() => {
    if (t >= 100) { const to = setTimeout(() => go("results"), 800); return () => clearTimeout(to); }
  }, [t]);
  const shown = events.slice(0, Math.max(1, Math.ceil((t / 100) * events.length)));
  return (
    <div>
      <Nav go={go} screen="scan" authed={authed} balance={balance} />
      <div style={{ maxWidth: 900, margin: "0 auto", padding: "48px 24px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 4 }}>
          <h2 style={{ font: "510 22px var(--font-ui)", margin: 0, color: "var(--text-1)" }}>Сканирую</h2>
          <UI.Live label={window.TIERS[tier].label.toLowerCase() + " скан"} />
        </div>
        <div style={{ font: "13px var(--font-mono)", color: "var(--text-2)", marginBottom: 24 }}>{target}</div>

        <Card pad={0} style={{ overflowX: "auto" }}>
          <div style={{ display: "flex", minWidth: 760 }}>
            {stages.map((s, i) => {
              const done = t >= s.at;
              const active = !done && (i === 0 || t >= stages[i - 1].at);
              return (
                <div key={s.name} style={{ flex: 1, padding: "18px 16px",
                  borderLeft: i ? "1px solid var(--border-1)" : "none",
                  background: active ? "var(--bg-2)" : "transparent" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                    <span style={{ width: 14, textAlign: "center", flex: "none", font: "510 12px var(--font-mono)",
                      color: done ? "var(--confirm)" : active ? "var(--signal)" : "var(--text-3)",
                      animation: active ? "rt-pulse 1.6s ease-in-out infinite" : "none" }}>
                      {done ? "✓" : active ? "●" : "○"}</span>
                    <span style={{ font: "510 12.5px var(--font-ui)",
                      color: done || active ? "var(--text-1)" : "var(--text-3)" }}>{s.name}</span>
                  </div>
                  <div style={{ font: "11.5px/1.5 var(--font-ui)", color: "var(--text-3)", marginTop: 8, minHeight: 34 }}>{s.role}</div>
                  <div style={{ font: "11.5px var(--font-mono)", marginTop: 6,
                    color: done || active ? "var(--text-2)" : "var(--text-3)" }}>{done || active ? s.meta : "ждёт"}</div>
                </div>
              );
            })}
          </div>
          <div style={{ padding: "16px 20px", borderTop: "1px solid var(--border-1)", display: "flex",
            alignItems: "center", gap: 16, flexWrap: "wrap", minWidth: 760 }}>
            <span style={{ flex: 1, minWidth: 220 }}>
              <Progress value={t} eta={t < 100 ? "~" + Math.max(1, Math.round((100 - t) * (slow ? 3.6 : 0.4))) + " с" : "готово"} />
            </span>
            <span style={{ display: "flex", alignItems: "center", gap: 7, font: "11.5px var(--font-mono)", color: "var(--confirm)" }}>
              <span style={{ width: 6, height: 6, borderRadius: 99, background: "var(--confirm)" }} />
              {bb ? "ТОЛЬКО НЕРАЗРУШАЮЩИЕ ПРОБЫ" : "КОД НЕ УХОДИТ НАРУЖУ"}</span>
          </div>
        </Card>

        <Card pad={20} style={{ marginTop: 14 }}>
          <Caps style={{ marginBottom: 12 }}>Что происходит</Caps>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {shown.map((e, i) => (
              <div key={i} style={{ display: "flex", gap: 12, animation: i === shown.length - 1 ? "rt-up 0.3s ease-out" : "none" }}>
                <span style={{ font: "11.5px var(--font-mono)", color: "var(--text-3)", flex: "none" }}>
                  {String(Math.floor(i * 6 + 2)).padStart(2, "0")}с</span>
                <span style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-body)" }}>{e}</span>
              </div>
            ))}
          </div>
        </Card>

        <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 20, padding: "14px 18px",
          border: "1px dashed var(--border-2)", borderRadius: "var(--radius-l)" }}>
          <span style={{ font: "13px var(--font-ui)", color: "var(--text-2)", flex: 1 }}>Пришлём результат на почту, когда готово:</span>
          <input placeholder="email" style={{ background: "var(--bg-inset)", border: "1px solid var(--border-2)",
            borderRadius: "var(--radius-s)", padding: "7px 10px", color: "var(--text-1)",
            font: "13px var(--font-mono)", outline: "none", width: 190 }} />
          <Button variant="secondary" size="sm">Ок</Button>
        </div>
      </div>
    </div>
  );
};

// Результаты скана: grade + сводка по уверенности + список находок
window.Results = function Results({ go, repo, tier, unlocked, authed, balance, openFinding }) {
  const [kind, setKind] = React.useState("Все");
  const [conf, setConf] = React.useState("Все");
  const S = window.STATS;
  const CONF = { "Все": null, "Подтверждено": "confirmed", "Нужна проверка": "review", "Скорее ложное": "likely_fp" };
  const list = window.FINDINGS.filter(f =>
    (kind === "Все" || (kind === "AI-native" ? window.CLASSES[f.cls].kind === "ai" : window.CLASSES[f.cls].kind === "classic")) &&
    (conf === "Все" || f.conf === CONF[conf]));
  return (
    <div>
      <Nav go={go} screen="results" authed={authed} balance={balance} />
      <div style={{ maxWidth: 960, margin: "0 auto", padding: "32px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 20 }}>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ font: "510 20px var(--font-mono)", color: "var(--text-1)",
              overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{repo}</div>
            <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: 6 }}>
              <span style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>скан 3f2a9c1 · только что</span>
              <TierTag tier={tier} />
            </div>
          </div>
          <UI.Grade grade={S.grade} size={48} />
        </div>

        <Card pad={0} style={{ marginBottom: 18 }}>
          <div style={{ display: "grid", gridTemplateColumns: "repeat(4, 1fr)" }}>
            {[["Подтверждено", S.confirmed, "var(--sev-critical)", "цепочка построена целиком"],
              ["Нужна проверка", S.review, "var(--uncertain)", "судьи разошлись"],
              ["Скорее ложное", S.likelyFp, "var(--text-3)", "второй судья опроверг"],
              ["AI-native", S.ai, "var(--tag-violet)", "не видят обычные сканеры"]].map(([l, v, c, n], i) => (
              <div key={l} style={{ padding: "18px 20px", borderLeft: i ? "1px solid var(--border-1)" : "none" }}>
                <Caps>{l}</Caps>
                <div style={{ font: "400 30px/1.15 var(--font-mono)", letterSpacing: "-0.03em", color: c, margin: "10px 0 6px" }}>{v}</div>
                <div style={{ font: "11.5px var(--font-ui)", color: "var(--text-3)" }}>{n}</div>
              </div>
            ))}
          </div>
        </Card>

        <div style={{ display: "flex", gap: 8, marginBottom: 14, flexWrap: "wrap", alignItems: "center" }}>
          {["Все", "AI-native", "Классика"].map(k => <Chip key={k} active={kind === k} onClick={() => setKind(k)}>{k}</Chip>)}
          <span style={{ width: 1, height: 20, background: "var(--border-1)", margin: "0 6px" }} />
          {Object.keys(CONF).map(c => <Chip key={c} active={conf === c} onClick={() => setConf(c)}>{c}</Chip>)}
        </div>

        <Card pad={0}>
          {list.map((f, i) => (
            <FindingRow key={f.id} f={f} onOpen={openFinding} locked={!unlocked} teaser={i === 0} />
          ))}
          {!list.length ? <div style={{ padding: "28px 20px", font: "13px var(--font-ui)", color: "var(--text-3)" }}>
            Под этот фильтр ничего не попало</div> : null}
        </Card>

        {!unlocked ? (
          <div style={{ display: "flex", alignItems: "center", gap: 16, marginTop: 20, padding: "18px 22px",
            background: "var(--bg-1)", border: "1px solid var(--border-2)", borderRadius: "var(--radius-l)" }}>
            <div style={{ flex: 1 }}>
              <div style={{ font: "510 15px var(--font-ui)", color: "var(--text-1)" }}>
                Открыть фиксы на все {S.total} находок — {window.rub(window.PRICING.scan(28400))}</div>
              <div style={{ font: "13px/1.5 var(--font-ui)", color: "var(--text-2)", marginTop: 5 }}>
                28 400 строк кода × 1 ₽ за 100. Код-diff, промпт для Cursor и PoC по каждой.
                Первая находка открыта бесплатно.</div>
            </div>
            <Button onClick={() => go(authed ? "billing" : "auth")}>Открыть фиксы</Button>
          </div>
        ) : (
          <div style={{ display: "flex", gap: 10, marginTop: 20 }}>
            <Button onClick={() => go("monitor")}>Следить за каждым коммитом</Button>
            <Button variant="secondary" onClick={() => go("report")}>Скачать отчёт</Button>
          </div>
        )}
      </div>
    </div>
  );
};
