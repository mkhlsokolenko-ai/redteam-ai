function App() {
  const [screen, setScreen] = React.useState("landing");
  const [ctx, setCtx] = React.useState({ repo: "github.com/user/repo", finding: null });
  const [balance, setBalance] = React.useState(0);
  const [unlocked, setUnlocked] = React.useState(false);
  const [authed, setAuthed] = React.useState(false);
  const go = (s, extra) => {
    if (extra) setCtx(c => ({ ...c, ...extra }));
    if (s === "paywall") { s = authed ? "billing" : "auth"; setCtx(c => ({ ...c, next: "billing" })); }
    if (s === "billing" || s === "results") setAuthed(a => a || s === "billing");
    setScreen(s);
    window.scrollTo(0, 0);
  };
  const onPaid = (a) => { setBalance(b => b + a); setUnlocked(true); };
  const P = { go, repo: ctx.repo, finding: ctx.finding, next: ctx.next, unlocked, balance, onPaid };
  return screen === "landing" ? <Landing {...P} />
    : screen === "progress" ? <ScanProgress {...P} />
    : screen === "results" ? <Results {...P} />
    : screen === "finding" ? <FindingDetail {...P} />
    : screen === "auth" ? <Auth {...P} />
    : screen === "billing" ? <Billing {...P} />
    : screen === "enterprise" ? <Enterprise {...P} />
    : <Landing {...P} />;
}
ReactDOM.createRoot(document.getElementById("root")).render(<App />);
