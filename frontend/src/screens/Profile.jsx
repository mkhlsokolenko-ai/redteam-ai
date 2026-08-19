// Профиль: аккаунт, способ входа, правовая рамка, удаление данных.
import React from "react";
import { UI } from "../ui.jsx";
import { api } from "../api.js";

const rub = k => (k / 100).toLocaleString("ru-RU") + " ₽";
const fmtDate = s => { try { return new Date(s).toLocaleDateString("ru-RU", { day: "2-digit", month: "long", year: "numeric" }); } catch { return "—"; } };

export default function Profile({ user, go, onHome, onLogout, onBilling }) {
  const { AuthNav, Card, Button, Caps } = UI;
  const [me, setMe] = React.useState(user);
  const [logo, setLogo] = React.useState(null);       // data:image/... URI клиента (для co-branding PDF)
  const [logoBusy, setLogoBusy] = React.useState(false);
  const fileRef = React.useRef(null);
  React.useEffect(() => { api.me().then(setMe).catch(() => {}); }, []);
  React.useEffect(() => { api.getReportLogo().then(r => setLogo(r.logo || null)).catch(() => {}); }, []);

  const pickLogo = (file) => {
    if (!file) return;
    if (!/^image\/(png|jpe?g|svg\+xml)$/.test(file.type)) { UI.toast("Нужен PNG, JPEG или SVG", "err"); return; }
    if (file.size > 280 * 1024) { UI.toast("Логотип до 280 КБ", "err"); return; }
    const rd = new FileReader();
    rd.onload = async () => {
      const dataUri = String(rd.result);
      setLogoBusy(true);
      try { await api.setReportLogo(dataUri); setLogo(dataUri); UI.toast("Логотип сохранён — появится в PDF при аддоне «Отчёт под клиента»"); }
      catch (e) { UI.toast(e.message || "Не удалось сохранить", "err"); }
      finally { setLogoBusy(false); }
    };
    rd.readAsDataURL(file);
  };
  const removeLogo = async () => {
    setLogoBusy(true);
    try { await api.setReportLogo(null); setLogo(null); UI.toast("Логотип удалён"); }
    catch (e) { UI.toast(e.message || "Ошибка", "err"); }
    finally { setLogoBusy(false); }
  };

  const [keys, setKeys] = React.useState([]);
  const [newKey, setNewKey] = React.useState(null);    // плейнтекст только что созданного (показ один раз)
  const [keyBusy, setKeyBusy] = React.useState(false);
  React.useEffect(() => { api.listApiKeys().then(setKeys).catch(() => {}); }, []);
  const createKey = async () => {
    const label = (window.prompt("Название ключа (напр. «CI прод», «ноутбук») — можно пусто:") || "").trim();
    setKeyBusy(true);
    try { const r = await api.createApiKey(label); setNewKey(r.key); setKeys(await api.listApiKeys()); }
    catch (e) { UI.toast(e.message || "Не удалось создать ключ", "err"); }
    finally { setKeyBusy(false); }
  };
  const revokeKey = async (id) => {
    if (!window.confirm("Отозвать ключ? Всё, что им пользуется, перестанет работать.")) return;
    try { await api.revokeApiKey(id); setKeys(await api.listApiKeys()); UI.toast("Ключ отозван"); }
    catch (e) { UI.toast(e.message || "Ошибка", "err"); }
  };

  const Row = ({ k, v, accent }) => (
    <div style={{ display: "flex", gap: 12, alignItems: "baseline", padding: "9px 0", borderTop: "1px solid var(--border-1)" }}>
      <span style={{ font: "11.5px var(--font-mono)", textTransform: "uppercase", letterSpacing: "-0.02em",
        color: "var(--text-3)", width: 150, flex: "none" }}>{k}</span>
      <span style={{ font: "13px var(--font-mono)", color: accent ? "var(--text-1)" : "var(--text-body)", flex: 1, wordBreak: "break-all" }}>{v}</span>
    </div>
  );

  const auth = me.github_login ? "GitHub · @" + me.github_login : "Почта (magic-link)";

  return (
    <div>
      <AuthNav go={go} active="profile" user={me} />
      <div style={{ maxWidth: 640, margin: "0 auto", padding: "40px 24px 64px", animation: "rt-up 0.4s ease-out" }}>
        <h2 style={{ font: "510 24px var(--font-ui)", margin: "0 0 20px" }}>Профиль</h2>

        <Card pad={22} style={{ marginBottom: 16 }}>
          <Caps style={{ marginBottom: 6 }}>Аккаунт</Caps>
          <Row k="email" v={<>{me.email} {me.email_verified ? <span style={{ color: "var(--confirm)" }}>✓ подтверждён</span> : <span style={{ color: "var(--text-3)" }}>не подтверждён</span>}</>} accent />
          <Row k="способ входа" v={auth} />
          <Row k="телефон" v={me.phone || "—"} />
          <Row k="баланс" v={rub(me.balance_kopecks || 0)} accent />
          <Row k="в системе с" v={fmtDate(me.created_at)} />
        </Card>

        <Card pad={22} style={{ marginBottom: 16 }}>
          <Caps style={{ marginBottom: 6 }}>Логотип в отчётах (co-branding)</Caps>
          <div style={{ font: "12.5px/1.6 var(--font-ui)", color: "var(--text-2)", marginBottom: 14 }}>
            Ваш логотип встанет в шапку PDF-отчёта рядом с red-team.tech — удобно показывать команде или заказчику. PNG, JPEG или SVG, до 280 КБ.
            <br /><span style={{ color: "var(--text-3)" }}>Co-branding появляется в отчёте, когда на репозитории включён аддон «Отчёт под клиента».</span></div>
          <div style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, padding: "10px 14px", borderRadius: "var(--radius-m)",
              background: "#fff", border: "1px solid var(--border-2)", minHeight: 34 }}>
              {logo ? <img src={logo} alt="логотип" style={{ maxHeight: 34, maxWidth: 150, display: "block" }} />
                    : <span style={{ font: "12px var(--font-mono)", color: "#8A9099" }}>превью шапки</span>}
              <span style={{ font: "12px var(--font-mono)", color: "#C2C7CC" }}>×</span>
              <span style={{ font: "600 13px var(--font-mono)", color: "#EF1735" }}>red-team<span style={{ color: "#1A1D21" }}>.tech</span></span>
            </div>
            <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/svg+xml" style={{ display: "none" }}
              onChange={e => { pickLogo(e.target.files?.[0]); e.target.value = ""; }} />
            <Button variant="secondary" size="sm" disabled={logoBusy} onClick={() => fileRef.current?.click()}>
              {logoBusy ? "…" : logo ? "Заменить" : "Загрузить логотип"}</Button>
            {logo ? <Button variant="ghost" size="sm" disabled={logoBusy} onClick={removeLogo}>Убрать</Button> : null}
          </div>
        </Card>

        <Card pad={22} style={{ marginBottom: 16 }}>
          <Caps style={{ marginBottom: 6 }}>API-ключи (CLI · CI · MCP)</Caps>
          <div style={{ font: "12.5px/1.6 var(--font-ui)", color: "var(--text-2)", marginBottom: 12 }}>
            Для rt-scan, GitHub/GitLab CI, Claude Code hook и MCP. Ключ привязан к этому счёту —
            списание 1₽ за 500 строк (fast), 3₽ (deep-судья). <a href="/integrations" style={{ color: "var(--accent)" }}>Как подключить →</a>
          </div>
          {newKey ? (
            <div style={{ padding: "12px 14px", borderRadius: "var(--radius-m)", background: "var(--accent-bg)",
                border: "1px solid var(--accent)", marginBottom: 12 }}>
              <div style={{ font: "12px var(--font-ui)", color: "var(--text-2)", marginBottom: 6 }}>
                Скопируйте ключ — он показывается один раз:</div>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <code style={{ flex: 1, font: "12.5px var(--font-mono)", color: "var(--text-1)", wordBreak: "break-all" }}>{newKey}</code>
                <Button size="sm" onClick={() => { navigator.clipboard?.writeText(newKey); UI.toast("Ключ скопирован"); }}>Копировать</Button>
              </div>
              <a href="#" onClick={e => { e.preventDefault(); setNewKey(null); }}
                style={{ display: "inline-block", marginTop: 8, font: "12px var(--font-ui)", color: "var(--text-3)" }}>Скрыть</a>
            </div>
          ) : null}
          {keys.length === 0 ? (
            <div style={{ font: "13px var(--font-ui)", color: "var(--text-3)", marginBottom: 12 }}>Ключей пока нет.</div>
          ) : (
            <div style={{ marginBottom: 12 }}>
              {keys.map(k => (
                <div key={k.id} style={{ display: "flex", gap: 10, alignItems: "center", padding: "9px 0", borderTop: "1px solid var(--border-1)" }}>
                  <code style={{ font: "12.5px var(--font-mono)", color: "var(--text-2)" }}>{k.prefix}…</code>
                  <span style={{ flex: 1, font: "13px var(--font-ui)", color: "var(--text-2)" }}>
                    {k.label || "без названия"}
                    <span style={{ color: "var(--text-3)" }}>{k.last_used_at ? " · использован" : " · не использовался"}</span>
                  </span>
                  <Button variant="ghost" size="sm" onClick={() => revokeKey(k.id)}>Отозвать</Button>
                </div>
              ))}
            </div>
          )}
          <Button variant="secondary" size="sm" disabled={keyBusy} onClick={createKey}>
            {keyBusy ? "…" : "Создать ключ"}</Button>
        </Card>

        <Card pad={22} style={{ marginBottom: 16 }}>
          <Caps style={{ marginBottom: 6 }}>Правовая рамка</Caps>
          <Row k="оператор" v="Самозанятый Соколенко М.В." />
          <Row k="ИНН" v="772374232935" />
          <Row k="согласие на ПДн" v={me.pdn_consent_at ? "дано " + fmtDate(me.pdn_consent_at) : "—"} />
          <div style={{ display: "flex", gap: 16, marginTop: 14, font: "13px var(--font-ui)" }}>
            <a href="/terms" style={{ color: "var(--accent)" }}>Оферта</a>
            <a href="/privacy" style={{ color: "var(--accent)" }}>Политика ПДн</a>
          </div>
        </Card>

        <Card pad={22} style={{ marginBottom: 20 }}>
          <Caps style={{ marginBottom: 8 }}>Данные</Caps>
          <div style={{ font: "13px/1.6 var(--font-ui)", color: "var(--text-2)" }}>
            По 152-ФЗ можно запросить выгрузку или удаление своих данных. Мы удалим аккаунт, историю сканов
            и остаток баланса вернём тем же способом оплаты.</div>
          <a href="mailto:support@red-team.tech?subject=Удаление%20данных%20red-team.tech"
            style={{ display: "inline-block", marginTop: 12, font: "13px var(--font-ui)", color: "var(--accent)" }}>
            Запросить удаление данных →</a>
        </Card>

        <Button variant="secondary" onClick={onLogout}>Выйти</Button>
      </div>
    </div>
  );
}
