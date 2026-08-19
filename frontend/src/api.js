// API-клиент red-team.tech. Same-origin (Caddy проксирует /auth,/scans,/billing на backend),
// поэтому httpOnly session-cookie работает без CORS.

async function req(path, opts = {}) {
  const { timeout = 25000, ...rest } = opts;   // таймаут по умолчанию 25с (переопределяется на долгих операциях)
  const ctrl = new AbortController();
  const to = setTimeout(() => ctrl.abort(), timeout);
  let r;
  try {
    r = await fetch(path, {
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      signal: ctrl.signal,
      ...rest,
    });
  } catch (e) {
    // сеть/таймаут — не оставляем пользователя в пустоте
    const timedOut = e.name === "AbortError";
    const err = new Error(timedOut
      ? "Превышено время ожидания ответа. Проверьте связь и попробуйте ещё раз."
      : "Нет связи с сервером. Проверьте интернет и попробуйте ещё раз.");
    err.kind = timedOut ? "timeout" : "network";
    throw err;
  } finally {
    clearTimeout(to);
  }
  let data = {};
  try { data = await r.json(); } catch { /* пустое тело */ }
  if (!r.ok) {
    let msg = typeof data.detail === "string" ? data.detail : `Ошибка ${r.status}`;
    if (data.trace_id) msg += ` (код ${data.trace_id})`;   // юзер может назвать код в поддержку
    const err = new Error(msg);
    err.status = r.status;
    err.data = data;
    err.trace_id = data.trace_id;
    throw err;
  }
  return data;
}

export const api = {
  // auth
  authRequest: (email) => req("/auth/request", { method: "POST", body: JSON.stringify({ email }) }),
  authVerify: (token) => req(`/auth/verify?token=${encodeURIComponent(token)}`),
  me: () => req("/auth/me"),
  logout: () => req("/auth/logout", { method: "POST" }),
  getReportLogo: () => req("/auth/report-logo"),
  setReportLogo: (logo) => req("/auth/report-logo", { method: "POST", body: JSON.stringify({ logo }) }),
  listApiKeys: () => req("/auth/api-keys"),
  createApiKey: (label) => req("/auth/api-keys", { method: "POST", body: JSON.stringify({ label }) }),
  revokeApiKey: (id) => req(`/auth/api-keys/${id}`, { method: "DELETE" }),
  tgStatus: () => req("/telegram/status"),
  tgBindLink: () => req("/telegram/bind-link", { method: "POST" }),
  tgUnbind: () => req("/telegram/unbind", { method: "POST" }),
  // billing
  balance: () => req("/billing/balance"),
  history: () => req("/billing/history"),
  topup: (amount_kopecks) => req("/billing/topup", { method: "POST", body: JSON.stringify({ amount_kopecks }) }),
  setLowBalance: (threshold_kopecks) => req("/billing/low-balance", { method: "POST", body: JSON.stringify({ threshold_kopecks }) }),
  // scans
  demoScan: (repo_url, tier = "fast") => req("/scans/demo", { method: "POST", timeout: 600000, body: JSON.stringify({ repo_url, tier }) }),
  estimate: (repo_url, tier = "fast") => req("/scans/estimate", { method: "POST", body: JSON.stringify({ repo_url, tier }) }),
  estimatePublic: (repo_url) => req("/scans/estimate-public", { method: "POST", body: JSON.stringify({ repo_url }) }),
  createScan: (repo_url, tier = "fast") => req("/scans", { method: "POST", timeout: 600000, body: JSON.stringify({ repo_url, tier }) }),
  listScans: () => req("/scans"),
  getScan: (id) => req(`/scans/${id}`),
  // github + репозитории
  githubRepos: () => req("/repos"),                       // все репо из GitHub
  gitlabRepos: () => req("/gitlab/repos"),                // проекты из GitLab
  connectedRepos: () => req("/repos/connected"),          // подключённые
  addonCatalog: () => req("/repos/addons"),
  connectRepo: (full_name, provider = "github") => req("/repos/connect", { method: "POST", body: JSON.stringify({ full_name, provider }) }),
  disconnectRepo: (id) => req(`/repos/${id}/disconnect`, { method: "POST" }),
  toggleAddon: (repoId, addonId, enable) => req(`/repos/${repoId}/addons/${addonId}`, { method: "POST", body: JSON.stringify({ enable }) }),
  setMonitoring: (repoId, cfg) => req(`/repos/${repoId}/monitoring`, { method: "POST", body: JSON.stringify(cfg) }),
  // домены (black-box: подтверждение владения → RoE-согласие)
  addDomain: (domain, method = "dns-txt") => req("/domains", { method: "POST", body: JSON.stringify({ domain, method }) }),
  listDomains: () => req("/domains"),
  verifyDomain: (id) => req(`/domains/${id}/verify`, { method: "POST" }),
  consentDomain: (id, agree = true) => req(`/domains/${id}/consent`, { method: "POST", body: JSON.stringify({ agree }) }),
  startBlackbox: (id, deep = false) => req(`/domains/${id}/blackbox`, { method: "POST", body: JSON.stringify({ deep }) }),
  blackboxResults: (id) => req(`/domains/${id}/blackbox`),
  argusAddonCatalog: () => req("/domains/addons"),
  toggleArgusAddon: (domainId, addonId, enable) => req(`/domains/${domainId}/addons/${addonId}`, { method: "POST", body: JSON.stringify({ enable }) }),
  // публичная статистика + новости для лендинга
  stats: () => req("/stats"),
  statsFeed: () => req("/stats/feed"),
  serviceLoad: () => req("/stats/load"),
  news: () => req("/news"),
  support: (data) => req("/support", { method: "POST", body: JSON.stringify(data) }),
  // саппорт-бот (RAG-чат)
  chat: (session_id, message) => req("/support/chat", { method: "POST", timeout: 90000, body: JSON.stringify({ session_id, message }) }),
  chatVote: (message_id, vote) => req("/support/chat/vote", { method: "POST", body: JSON.stringify({ message_id, vote }) }),
  // админка
  adminMetrics: () => req("/admin/metrics"),
  adminUsers: () => req("/admin/users"),
  deleteUser: (id) => req(`/admin/users/${id}`, { method: "DELETE" }),
  adminCohorts: () => req("/admin/cohorts"),
  adminNews: () => req("/admin/news"),
  createNews: (n) => req("/admin/news", { method: "POST", body: JSON.stringify(n) }),
  updateNews: (id, n) => req(`/admin/news/${id}`, { method: "PATCH", body: JSON.stringify(n) }),
  deleteNews: (id) => req(`/admin/news/${id}`, { method: "DELETE" }),
  admin2faRequest: (email) => req("/admin/2fa/request", { method: "POST", body: JSON.stringify({ email }) }),
  admin2faVerify: (email, code) => req("/admin/2fa/verify", { method: "POST", body: JSON.stringify({ email, code }) }),
  adminList: () => req("/admin/admins"),
  addAdmin: (email) => req("/admin/admins", { method: "POST", body: JSON.stringify({ email }) }),
  removeAdmin: (id) => req(`/admin/admins/${id}`, { method: "DELETE" }),
  // саппорт-бот: база знаний + очередь без ответа
  adminFaq: () => req("/admin/faq"),
  createFaq: (f) => req("/admin/faq", { method: "POST", body: JSON.stringify(f) }),
  updateFaq: (id, f) => req(`/admin/faq/${id}`, { method: "PATCH", body: JSON.stringify(f) }),
  deleteFaq: (id) => req(`/admin/faq/${id}`, { method: "DELETE" }),
  adminUnanswered: () => req("/admin/unanswered"),
  resolveUnanswered: (id, answer, make_faq = true) => req(`/admin/unanswered/${id}/resolve`, { method: "POST", body: JSON.stringify({ answer, make_faq }) }),
  dismissUnanswered: (id) => req(`/admin/unanswered/${id}/dismiss`, { method: "POST" }),
  // возвраты
  adminRefunds: () => req("/admin/refunds"),
  refundLookup: (email) => req(`/admin/refunds/lookup?email=${encodeURIComponent(email)}`),
  createRefund: (r) => req("/admin/refunds", { method: "POST", body: JSON.stringify(r) }),
  completeRefund: (id) => req(`/admin/refunds/${id}/complete`, { method: "POST" }),
  rejectRefund: (id) => req(`/admin/refunds/${id}/reject`, { method: "POST" }),
  adminCosts: () => req("/admin/costs"),
  createCost: (c) => req("/admin/costs", { method: "POST", body: JSON.stringify(c) }),
  updateCost: (id, c) => req(`/admin/costs/${id}`, { method: "PATCH", body: JSON.stringify(c) }),
  deleteCost: (id) => req(`/admin/costs/${id}`, { method: "DELETE" }),
  // отчёт (скачивание — same-origin, cookie-сессия); format=html|pdf
  reportUrl: (scanId, format = "html") => `/scans/${scanId}/report${format === "pdf" ? "?format=pdf" : ""}`,
  // действие на находке: fixed | snooze | false_positive | reopen
  setFindingStatus: (scanId, findingId, action) =>
    req(`/scans/${scanId}/findings/${findingId}/status`, { method: "POST", body: JSON.stringify({ action }) }),
};
