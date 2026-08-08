// Оболочка публичной воронки. Пока реализован S5 (auth) + вход по magic-link (/enter?token=)
// + заглушка кабинета. S1 (скан-воронка) — следующим циклом.
import React from "react";
import { UI } from "./ui.jsx";
import { api } from "./api.js";
import Auth from "./screens/Auth.jsx";

function AccountStub({ user, onLogout }) {
  const { TopNav, Card, Button, Caps } = UI;
  return (
    <div>
      <TopNav right={
        <span style={{ font: "510 13px var(--font-mono)", color: "var(--text-2)" }}>
          {user.email} · <span style={{ color: "var(--text-1)" }}>{(user.balance_kopecks / 100).toLocaleString("ru-RU")} ₽</span>
        </span>} />
      <div style={{ maxWidth: 640, margin: "0 auto", padding: "48px 24px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px var(--font-ui)", margin: "0 0 8px" }}>Ты в системе 🎉</h2>
        <p style={{ color: "var(--text-2)", font: "14px/1.6 var(--font-ui)", margin: "0 0 24px" }}>
          Вход по magic-link работает. Скоро тут появится скан-воронка (S1) и кабинет.</p>
        <Card pad={24} style={{ marginBottom: 16 }}>
          <Caps style={{ marginBottom: 12 }}>Аккаунт</Caps>
          <div style={{ font: "13px/2 var(--font-mono)", color: "var(--text-2)" }}>
            <div>email: <span style={{ color: "var(--text-1)" }}>{user.email}</span></div>
            <div>телефон: <span style={{ color: "var(--text-1)" }}>{user.phone || "—"}</span></div>
            <div>баланс: <span style={{ color: "var(--text-1)" }}>{(user.balance_kopecks / 100).toLocaleString("ru-RU")} ₽</span></div>
          </div>
        </Card>
        <Button variant="secondary" onClick={onLogout}>Выйти</Button>
      </div>
    </div>
  );
}

export default function App() {
  const [user, setUser] = React.useState(null);
  const [loading, setLoading] = React.useState(true);
  const [verifyErr, setVerifyErr] = React.useState("");

  React.useEffect(() => {
    (async () => {
      // вход по magic-link: /enter?token=...
      const url = new URL(window.location.href);
      if (url.pathname === "/enter" && url.searchParams.get("token")) {
        try {
          await api.authVerify(url.searchParams.get("token"));
        } catch (e) {
          setVerifyErr(e.message || "Ссылка недействительна или устарела");
        }
        window.history.replaceState({}, "", "/");   // чистим токен из URL
      }
      // восстановить сессию
      try { setUser(await api.me()); } catch { setUser(null); }
      setLoading(false);
    })();
  }, []);

  const logout = async () => { try { await api.logout(); } catch {} setUser(null); };

  if (loading) {
    return <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", color: "var(--text-3)", fontFamily: "var(--font-mono)" }}>загрузка…</div>;
  }
  if (user) return <AccountStub user={user} onLogout={logout} />;
  return (
    <>
      {verifyErr ? (
        <div style={{ textAlign: "center", padding: "12px", background: "var(--accent-bg)", color: "var(--accent)", font: "13px var(--font-mono)" }}>
          {verifyErr}
        </div>
      ) : null}
      <Auth />
    </>
  );
}
