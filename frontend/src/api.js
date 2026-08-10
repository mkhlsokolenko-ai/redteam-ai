// API-клиент red-team.tech. Same-origin (Caddy проксирует /auth,/scans,/billing на backend),
// поэтому httpOnly session-cookie работает без CORS.

async function req(path, opts = {}) {
  const r = await fetch(path, {
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    ...opts,
  });
  let data = {};
  try { data = await r.json(); } catch { /* пустое тело */ }
  if (!r.ok) {
    const err = new Error(typeof data.detail === "string" ? data.detail : `Ошибка ${r.status}`);
    err.status = r.status;
    err.data = data;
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
  // billing
  balance: () => req("/billing/balance"),
  history: () => req("/billing/history"),
  topup: (amount_kopecks) => req("/billing/topup", { method: "POST", body: JSON.stringify({ amount_kopecks }) }),
  // scans
  demoScan: (repo_url, tier = "fast") => req("/scans/demo", { method: "POST", body: JSON.stringify({ repo_url, tier }) }),
  estimate: (repo_url, tier = "fast") => req("/scans/estimate", { method: "POST", body: JSON.stringify({ repo_url, tier }) }),
  estimatePublic: (repo_url) => req("/scans/estimate-public", { method: "POST", body: JSON.stringify({ repo_url }) }),
  createScan: (repo_url, tier = "fast") => req("/scans", { method: "POST", body: JSON.stringify({ repo_url, tier }) }),
  listScans: () => req("/scans"),
  getScan: (id) => req(`/scans/${id}`),
  // github + репозитории
  githubRepos: () => req("/repos"),                       // все репо из GitHub
  connectedRepos: () => req("/repos/connected"),          // подключённые
  addonCatalog: () => req("/repos/addons"),
  connectRepo: (full_name) => req("/repos/connect", { method: "POST", body: JSON.stringify({ full_name }) }),
  disconnectRepo: (id) => req(`/repos/${id}/disconnect`, { method: "POST" }),
  toggleAddon: (repoId, addonId, enable) => req(`/repos/${repoId}/addons/${addonId}`, { method: "POST", body: JSON.stringify({ enable }) }),
  setMonitoring: (repoId, cfg) => req(`/repos/${repoId}/monitoring`, { method: "POST", body: JSON.stringify(cfg) }),
  // домены (black-box: подтверждение владения → RoE-согласие)
  addDomain: (domain, method = "dns-txt") => req("/domains", { method: "POST", body: JSON.stringify({ domain, method }) }),
  listDomains: () => req("/domains"),
  verifyDomain: (id) => req(`/domains/${id}/verify`, { method: "POST" }),
  consentDomain: (id, agree = true) => req(`/domains/${id}/consent`, { method: "POST", body: JSON.stringify({ agree }) }),
  // публичная статистика + новости для лендинга
  stats: () => req("/stats"),
  statsFeed: () => req("/stats/feed"),
  news: () => req("/news"),
  support: (data) => req("/support", { method: "POST", body: JSON.stringify(data) }),
  // саппорт-бот (RAG-чат)
  chat: (session_id, message) => req("/support/chat", { method: "POST", body: JSON.stringify({ session_id, message }) }),
  chatVote: (message_id, vote) => req("/support/chat/vote", { method: "POST", body: JSON.stringify({ message_id, vote }) }),
  // админка
  adminMetrics: () => req("/admin/metrics"),
  adminUsers: () => req("/admin/users"),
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
