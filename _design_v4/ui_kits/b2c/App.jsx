function App() {
  const [screen, setScreen] = React.useState("landing");
  const [repo, setRepo] = React.useState("github.com/you/side-project");
  const [repoName, setRepoName] = React.useState("you/side-project");
  const [domain, setDomain] = React.useState("");
  const [verified, setVerified] = React.useState(false);
  const [tier, setTier] = React.useState("fast");
  const [finding, setFinding] = React.useState(null);
  const [from, setFrom] = React.useState("results");
  const [authNext, setAuthNext] = React.useState("billing");
  const [action, setAction] = React.useState("");
  const [balance, setBalance] = React.useState(0);
  const [unlocked, setUnlocked] = React.useState(false);
  const [authed, setAuthed] = React.useState(false);
  const [profile, setProfile] = React.useState({ ...window.PROFILE, useRegEmail: true });
  const [addons, setAddons] = React.useState(window.REPO_ADDONS);
  const [connected, setConnected] = React.useState(window.MY_REPOS.map(r => r.name));
  const [ledger, setLedger] = React.useState(window.LEDGER);

  const PRIVATE = ["cabinet", "monitor", "report", "billing", "ledger", "profile", "repo"];
  const go = s => {
    if (PRIVATE.includes(s) && !authed) { setAuthNext(s); return setScreen("auth"); }
    setScreen(s);
    setAction("");
    window.scrollTo(0, 0);
  };
  // Вход должен ставить authed и экран одновременно — иначе go() отбросит назад на авторизацию
  const login = target => { setAuthed(true); setScreen(target || "cabinet"); window.scrollTo(0, 0); };
  const openFinding = f => { setFinding(f); setAction(""); setFrom(screen); setScreen("finding"); window.scrollTo(0, 0); };

  const onPaid = a => {
    const cost = window.PRICING.scan(28400);
    setBalance(b => b + a - cost);
    setUnlocked(true);
    const d = new Date(), p = n => String(n).padStart(2, "0");
    const stamp = "06.08 " + p(d.getHours()) + ":" + p(d.getMinutes());
    setLedger(l => [
      { d: stamp, kind: "scan", what: "Фиксы · скан 3f2a9c1", target: repoName,
        detail: "28 400 строк × 1 ₽ / 100", sum: -cost },
      { d: stamp, kind: "topup", what: "Пополнение · карта ••4417", target: "—", detail: "без комиссии", sum: a },
      ...l]);
  };

  const setAddon = (repoN, id, on) => {
    setAddons(s => ({ ...s, [repoN]: { ...(s[repoN] || {}), [id]: on } }));
    const a = window.ADDONS.find(x => x.id === id);
    if (a.per === "mo") {
      const d = new Date(), p = n => String(n).padStart(2, "0");
      setBalance(b => b + (on ? -a.price : a.price));
      setLedger(l => [{ d: "06.08 " + p(d.getHours()) + ":" + p(d.getMinutes()), kind: "addon",
        what: (on ? "" : "Возврат · ") + a.name, target: repoN,
        detail: on ? "подключено на месяц" : "отключено, остаток возвращён",
        sum: on ? -a.price : a.price }, ...l]);
    }
  };

  const connect = r => {
    if (!window.MY_REPOS.find(x => x.name === r.name))
      window.MY_REPOS.push({ name: r.name, stack: r.stack, grade: "—", open: 0, neu: 0,
        lines: r.lines, files: Math.round(r.lines / 90), monitor: false, last: "не сканировался",
        trend: [0, 0, 0, 0, 0, 0] });
    setConnected(c => c.includes(r.name) ? c : [...c, r.name]);
    setAddons(s => ({ ...s, [r.name]: s[r.name] || {} }));
  };

  const P = { go, repo, setRepo, repoName, setRepoName, domain, setDomain, verified, setVerified,
    tier, setTier, finding, from, action, act: setAction, balance, onPaid, unlocked, authed, setAuthed, login,
    openFinding, profile, setProfile, addons, setAddon, connected, connect, ledger, next: authNext };

  return screen === "landing" ? <Landing {...P} />
    : screen === "tier" ? <TierChoice {...P} />
    : screen === "scan" ? <Scan {...P} />
    : screen === "results" ? <Results {...P} />
    : screen === "finding" ? <Finding {...P} />
    : screen === "blackbox" ? <BlackBox {...P} />
    : screen === "auth" ? <Auth {...P} />
    : screen === "cabinet" ? <Cabinet {...P} />
    : screen === "repo" ? <RepoDetail {...P} />
    : screen === "monitor" ? <Monitor {...P} />
    : screen === "report" ? <Report {...P} />
    : screen === "ledger" ? <Ledger {...P} />
    : screen === "profile" ? <Profile {...P} />
    : screen === "billing" ? <Billing {...P} />
    : screen === "pricing" ? <Pricing {...P} />
    : screen === "about" ? <About {...P} />
    : screen === "method" ? <Method {...P} />
    : screen === "rules" ? <Rules {...P} />
    : <Landing {...P} />;
}
ReactDOM.createRoot(document.getElementById("root")).render(<App />);
