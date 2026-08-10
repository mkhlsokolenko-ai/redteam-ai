// Публичная воронка red-team.tech: Landing(S1) → Progress(S2) → Results(S3) → Auth(S5) → кабинет.
// + вход по magic-link (/enter?token=) и восстановление сессии.
import React from "react";
import { UI } from "./ui.jsx";
import { api } from "./api.js";
import { pageview, track } from "./analytics.js";
import Landing from "./screens/Landing.jsx";
import ScanProgress from "./screens/ScanProgress.jsx";
import TierChoice from "./screens/TierChoice.jsx";
import Results from "./screens/Results.jsx";
import FindingDetail from "./screens/FindingDetail.jsx";
import Cabinet from "./screens/Cabinet.jsx";
import Repos from "./screens/Repos.jsx";
import RepoDetail from "./screens/RepoDetail.jsx";
import Report from "./screens/Report.jsx";
import BlackBox from "./screens/BlackBox.jsx";
import Monitor from "./screens/Monitor.jsx";
import Profile from "./screens/Profile.jsx";
import Ledger from "./screens/Ledger.jsx";
import Admin from "./screens/Admin.jsx";
import Billing from "./screens/Billing.jsx";
import Auth from "./screens/Auth.jsx";
import Support from "./screens/Support.jsx";

function AccountStub({ user, onLogout, onHome }) {
  const { TopNav, Card, Button, Caps } = UI;
  return (
    <div>
      <TopNav onHome={onHome} right={
        <span style={{ font: "510 13px var(--font-mono)", color: "var(--text-2)" }}>
          {user.email} · <span style={{ color: "var(--text-1)" }}>{(user.balance_kopecks / 100).toLocaleString("ru-RU")} ₽</span>
        </span>} />
      <div style={{ maxWidth: 640, margin: "0 auto", padding: "48px 24px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px var(--font-ui)", margin: "0 0 8px" }}>Ты в системе 🎉</h2>
        <p style={{ color: "var(--text-2)", font: "14px/1.6 var(--font-ui)", margin: "0 0 24px" }}>
          Кабинет и разблокировка фиксов (S8 billing) — следующим шагом. Пока можно гонять демо-сканы.</p>
        <Card pad={24} style={{ marginBottom: 16 }}>
          <Caps style={{ marginBottom: 12 }}>Аккаунт</Caps>
          <div style={{ font: "13px/2 var(--font-mono)", color: "var(--text-2)" }}>
            <div>email: <span style={{ color: "var(--text-1)" }}>{user.email}</span></div>
            <div>телефон: <span style={{ color: "var(--text-1)" }}>{user.phone || "—"}</span></div>
            <div>баланс: <span style={{ color: "var(--text-1)" }}>{(user.balance_kopecks / 100).toLocaleString("ru-RU")} ₽</span></div>
          </div>
        </Card>
        <div style={{ display: "flex", gap: 10 }}>
          <Button onClick={onHome}>Новый скан</Button>
          <Button variant="secondary" onClick={onLogout}>Выйти</Button>
        </div>
      </div>
    </div>
  );
}

export default function App() {
  const [screen, setScreen] = React.useState("landing");
  const [ctx, setCtx] = React.useState({});
  const [user, setUser] = React.useState(null);
  const [loading, setLoading] = React.useState(true);
  const [verifyErr, setVerifyErr] = React.useState("");

  React.useEffect(() => {
    (async () => {
      const url = new URL(window.location.href);
      const p = url.searchParams;
      let postAuth = null;                       // куда вести ПОСЛЕ загрузки user

      if (url.pathname === "/enter" && p.get("token")) {
        try { await api.authVerify(p.get("token")); track("signup"); postAuth = "repos"; }
        catch (e) { setVerifyErr(e.message || "Ссылка недействительна или устарела"); }
        window.history.replaceState({}, "", "/");
      } else if (p.get("github") === "connected") {
        track("signup"); postAuth = "repos"; window.history.replaceState({}, "", "/");
      } else if (p.get("yandex") === "connected") {
        track("signup"); postAuth = "repos"; window.history.replaceState({}, "", "/");
      } else if (p.get("topup") === "done") {
        postAuth = "account"; window.history.replaceState({}, "", "/");
      }

      // СНАЧАЛА грузим user, ПОТОМ ставим экран — иначе гард "repos && user" проваливался
      let u = null;
      try { u = await api.me(); } catch {}
      setUser(u);
      if (u && postAuth) setScreen(postAuth);    // вход/регистрация → сразу Мои репозитории
      else if (postAuth === "repos" && !u) setScreen("auth");   // verify не удался → на вход
      setLoading(false);
    })();
  }, []);

  const logout = async () => { try { await api.logout(); } catch {} setUser(null); setScreen("landing"); };
  const nav = (s) => (s === "logout" ? logout() : setScreen(s));   // AuthNav-навигация + выход
  const gotoAuth = () => setScreen(user ? "account" : "auth");

  // SPA-хиты аналитики на каждом экране воронки
  React.useEffect(() => { pageview("/" + screen); }, [screen]);

  if (loading) {
    return <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", color: "var(--text-3)", fontFamily: "var(--font-mono)" }}>загрузка…</div>;
  }

  if (screen === "tier" && ctx.repo) {
    return <TierChoice repo={ctx.repo} user={user} onBack={() => setScreen(user ? "account" : "landing")}
      onLogin={gotoAuth}
      onPick={tier => {
        track("scan_started", { repo: ctx.repo });
        const run = () => (user ? api.createScan(ctx.repo, tier) : api.demoScan(ctx.repo, tier));
        setCtx(c => ({ ...c, tier, run })); setScreen("progress");
      }} />;
  }
  if (screen === "progress") {
    return <ScanProgress repo={ctx.repo} run={ctx.run} tier={ctx.tier || "fast"}
      onCancel={() => setScreen(user ? "account" : "landing")}
      onDone={res => { setCtx(c => ({ ...c, result: res })); setScreen("results"); }} />;
  }
  if (screen === "results" && ctx.result) {
    return <Results result={ctx.result} onAuth={gotoAuth}
      onNewScan={() => setScreen(ctx.result.id ? "account" : "landing")}
      onReport={r => { setCtx(c => ({ ...c, report: r })); setScreen("report"); }}
      onOpenFinding={f => { setCtx(c => ({ ...c, finding: f, findingBack: "results", findingScanId: ctx.result?.id })); setScreen("finding"); }} />;
  }
  if (screen === "report" && ctx.report) {
    return <Report scan={ctx.report} onBack={() => setScreen("results")}
      onPricing={() => { window.location = "/pricing"; }} />;
  }
  if (screen === "finding" && ctx.finding) {
    return <FindingDetail finding={ctx.finding} scanId={ctx.findingScanId}
      onBack={() => setScreen(ctx.findingBack || "results")} onUnlock={gotoAuth} />;
  }
  if (screen === "support") {
    return <Support user={user} onBack={() => setScreen(user ? "account" : "landing")} />;
  }
  if (screen === "auth") {
    return (
      <>
        {verifyErr ? <div style={{ textAlign: "center", padding: 12, background: "var(--accent-bg)", color: "var(--accent)", font: "13px var(--font-mono)" }}>{verifyErr}</div> : null}
        <Auth onBack={() => setScreen("landing")} />
      </>
    );
  }
  if (screen === "account" && user) {
    return <Cabinet user={user} go={nav} onLogout={logout} onHome={() => setScreen("landing")}
      onRepos={() => setScreen("repos")} onBilling={() => setScreen("billing")}
      onProfile={() => setScreen("profile")} onLedger={() => setScreen("ledger")}
      onBlackBox={() => setScreen("blackbox")}
      onNewScan={(repo, tier) => { track("scan_started", { repo }); setCtx({ repo, tier, run: () => api.createScan(repo, tier) }); setScreen("progress"); }}
      onOpenScan={async id => { try { const r = await api.getScan(id); setCtx({ result: r }); setScreen("results"); } catch {} }} />;
  }
  if (screen === "billing" && user) {
    return <Billing user={user} go={nav} onHome={() => setScreen("account")} />;
  }
  if (screen === "profile" && user) {
    return <Profile user={user} go={nav} onHome={() => setScreen("account")} onLogout={logout} onBilling={() => setScreen("billing")} />;
  }
  if (screen === "ledger" && user) {
    return <Ledger user={user} go={nav} onHome={() => setScreen("account")} onBilling={() => setScreen("billing")} />;
  }
  if (screen === "admin" && user && user.is_admin) {
    return <Admin user={user} go={nav} />;
  }
  if (screen === "monitor" && user && ctx.repoDetail) {
    return <Monitor repo={ctx.repoDetail} user={user} go={nav} onBilling={() => setScreen("billing")}
      onAccount={() => setScreen("account")} onBack={() => setScreen("repodetail")} />;
  }
  if (screen === "repos" && user) {
    return <Repos user={user} go={nav} onHome={() => setScreen("account")}
      onScanRepo={(url, tier = "thorough") => { track("scan_started", { repo: url }); setCtx({ repo: url, tier, run: () => api.createScan(url, tier) }); setScreen("progress"); }}
      onOpenRepo={r => { setCtx(c => ({ ...c, repoDetail: r })); setScreen("repodetail"); }}
      onBlackBox={() => setScreen("blackbox")} />;
  }
  if (screen === "repodetail" && user && ctx.repoDetail) {
    return <RepoDetail repo={ctx.repoDetail} user={user} go={nav} onBack={() => setScreen("repos")}
      onBilling={() => setScreen("billing")} onAccount={() => setScreen("account")}
      onMonitor={() => setScreen("monitor")}
      onRescan={(url, tier = "thorough") => { track("scan_started", { repo: url }); setCtx(c => ({ ...c, repo: url, tier, run: () => api.createScan(url, tier) })); setScreen("progress"); }}
      onOpenFinding={(f, sid) => { setCtx(c => ({ ...c, finding: f, findingBack: "repodetail", findingScanId: sid })); setScreen("finding"); }}
      onOpenReport={r => { setCtx(c => ({ ...c, report: r })); setScreen("report"); }} />;
  }
  if (screen === "blackbox" && user) {
    return <BlackBox user={user} go={nav} onHome={() => setScreen("account")} onBilling={() => setScreen("billing")} />;
  }

  // landing (default)
  return (
    <>
      {verifyErr ? <div style={{ textAlign: "center", padding: 12, background: "var(--accent-bg)", color: "var(--accent)", font: "13px var(--font-mono)" }}>{verifyErr}</div> : null}
      <Landing onScan={r => { track("scan_started", { repo: r }); setCtx({ repo: r, tier: "fast", run: () => api.demoScan(r) }); setScreen("progress"); }}
        onLogin={gotoAuth} onSupport={() => setScreen("support")} />
    </>
  );
}
