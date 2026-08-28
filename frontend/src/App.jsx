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
      } else if (p.get("gitlab") === "connected") {
        track("signup"); postAuth = "repos"; window.history.replaceState({}, "", "/");
      } else if (p.get("yandex") === "connected") {
        track("signup"); postAuth = "repos"; window.history.replaceState({}, "", "/");
      } else if (p.get("google") === "connected") {
        track("signup"); postAuth = "repos"; window.history.replaceState({}, "", "/");
      } else if (p.get("topup") === "done") {
        postAuth = "account"; window.history.replaceState({}, "", "/");
      }

      // СНАЧАЛА грузим user, ПОТОМ ставим экран — иначе гард "repos && user" проваливался
      let u = null;
      try { u = await api.me(); } catch {}
      setUser(u);
      let pending = null;
      try { pending = localStorage.getItem("rt_pending_repo"); } catch {}
      if (u && pending) { try { localStorage.removeItem("rt_pending_repo"); } catch {} setCtx({ repo: pending }); setScreen("tier"); }  // после регистрации → демо-скан репо
      else if (u && postAuth) setScreen(postAuth);    // вход/регистрация → сразу Мои репозитории
      else if (postAuth === "repos" && !u) setScreen("auth");   // verify не удался → на вход
      setLoading(false);
    })();
  }, []);

  const [hist, setHist] = React.useState([]);                      // стек истории навигации
  const logout = async () => { try { await api.logout(); } catch {} setUser(null); setHist([]); setScreen("landing"); };
  // go — навигация вперёд (пушит текущий экран в историю); back — возврат на РЕАЛЬНЫЙ предыдущий экран
  const go = (s) => { if (s === "logout") return logout(); if (s === screen) return; setHist(h => [...h, screen]); setScreen(s); };
  const back = () => setHist(h => { const nh = h.slice(); const prev = nh.pop(); setScreen(prev ?? (user ? "account" : "landing")); return nh; });
  const gotoAuth = () => go(user ? "account" : "auth");

  // SPA-хиты аналитики на каждом экране воронки
  React.useEffect(() => { pageview("/" + screen); }, [screen]);

  if (loading) {
    return <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", color: "var(--text-3)", fontFamily: "var(--font-mono)" }}>загрузка…</div>;
  }

  if (screen === "tier" && ctx.repo) {
    return <TierChoice repo={ctx.repo} user={user} onBack={back}
      onLogin={gotoAuth}
      onBilling={() => go("billing")}
      onPick={(tier, mode) => {                                       // mode: "demo" (бесплатно 1 раз) | "paid" (списание с баланса)
        track("scan_started", { repo: ctx.repo, mode });
        const run = () => (mode === "demo" ? api.demoScan(ctx.repo) : api.createScan(ctx.repo, tier));
        setCtx(c => ({ ...c, tier, run })); setScreen("progress");   // flow-переход (не в историю)
      }} />;
  }
  if (screen === "progress") {
    return <ScanProgress repo={ctx.repo} run={ctx.run} tier={ctx.tier || "fast"}
      onCancel={back}
      onDone={res => { setCtx(c => ({ ...c, result: res })); setScreen("results"); }} />;   // flow (не в историю → «назад» из результатов = инициатор скана)
  }
  if (screen === "results" && ctx.result) {
    return <Results result={ctx.result} onAuth={gotoAuth} onBack={back}
      onNewScan={() => go(user ? "account" : "landing")}
      onReport={r => { setCtx(c => ({ ...c, report: r })); go("report"); }}
      onOpenFinding={f => { setCtx(c => ({ ...c, finding: f, findingScanId: ctx.result?.id })); go("finding"); }} />;
  }
  if (screen === "report" && ctx.report) {
    return <Report scan={ctx.report} onBack={back}
      onPricing={() => { window.location = "/pricing"; }} />;
  }
  if (screen === "finding" && ctx.finding) {
    return <FindingDetail finding={ctx.finding} scanId={ctx.findingScanId}
      onBack={back} onUnlock={gotoAuth} />;
  }
  if (screen === "support") {
    return <Support user={user} onBack={back} />;
  }
  if (screen === "auth") {
    return (
      <>
        {verifyErr ? <div style={{ textAlign: "center", padding: 12, background: "var(--accent-bg)", color: "var(--accent)", font: "13px var(--font-mono)" }}>{verifyErr}</div> : null}
        <Auth onBack={back} />
      </>
    );
  }
  if (screen === "account" && user) {
    return <Cabinet user={user} go={go} onLogout={logout} onHome={() => go("landing")}
      onRepos={() => go("repos")} onBilling={() => go("billing")}
      onProfile={() => go("profile")} onLedger={() => go("ledger")}
      onBlackBox={() => go("blackbox")}
      onNewScan={(repo) => { setCtx({ repo }); go("tier"); }}
      onOpenScan={async id => { try { const r = await api.getScan(id); setCtx({ result: r }); go("results"); } catch {} }} />;
  }
  if (screen === "billing" && user) {
    return <Billing user={user} go={go} onHome={back} />;
  }
  if (screen === "profile" && user) {
    return <Profile user={user} go={go} onHome={back} onLogout={logout} onBilling={() => go("billing")} />;
  }
  if (screen === "ledger" && user) {
    return <Ledger user={user} go={go} onHome={back} onBilling={() => go("billing")} />;
  }
  if (screen === "admin" && user && user.is_admin) {
    return <Admin user={user} go={go} />;
  }
  if (screen === "monitor" && user && ctx.repoDetail) {
    return <Monitor repo={ctx.repoDetail} user={user} go={go} onBilling={() => go("billing")}
      onAccount={() => go("account")} onBack={back} />;
  }
  if (screen === "repos" && user) {
    return <Repos user={user} go={go} onHome={back}
      onScanRepo={(url) => { setCtx({ repo: url }); go("tier"); }}
      onOpenRepo={r => { setCtx(c => ({ ...c, repoDetail: r })); go("repodetail"); }}
      onBlackBox={() => go("blackbox")} />;
  }
  if (screen === "repodetail" && user && ctx.repoDetail) {
    return <RepoDetail repo={ctx.repoDetail} user={user} go={go} onBack={back}
      onBilling={() => go("billing")} onAccount={() => go("account")}
      onMonitor={() => go("monitor")}
      onRescan={(url) => { setCtx(c => ({ ...c, repo: url })); go("tier"); }}
      onOpenFinding={(f, sid) => { setCtx(c => ({ ...c, finding: f, findingScanId: sid })); go("finding"); }}
      onOpenReport={r => { setCtx(c => ({ ...c, report: r })); go("report"); }} />;
  }
  if (screen === "blackbox" && user) {
    return <BlackBox user={user} go={go} onHome={() => go("account")} onBilling={() => go("billing")} />;
  }

  // гард истёкшей сессии: экран из авторизованной зоны, а user пропал → на вход с пояснением (не молча на Landing)
  const AUTHED = ["account", "billing", "profile", "ledger", "admin", "monitor", "repos", "repodetail", "blackbox"];
  if (AUTHED.includes(screen) && !user) {
    return (
      <>
        <div style={{ textAlign: "center", padding: 12, background: "var(--accent-bg)", color: "var(--accent)", font: "13px var(--font-mono)" }}>
          Сессия истекла — войдите заново.</div>
        <Auth onBack={() => setScreen("landing")} />
      </>
    );
  }

  // landing (default)
  return (
    <>
      {verifyErr ? <div style={{ textAlign: "center", padding: 12, background: "var(--accent-bg)", color: "var(--accent)", font: "13px var(--font-mono)" }}>{verifyErr}</div> : null}
      <Landing onScan={r => {
        if (user) { setCtx({ repo: r }); go("tier"); }
        else { try { localStorage.setItem("rt_pending_repo", r); } catch {} go("auth"); }   // демо — после регистрации
      }}
        onLogin={gotoAuth} onSupport={() => setScreen("support")} />
    </>
  );
}
