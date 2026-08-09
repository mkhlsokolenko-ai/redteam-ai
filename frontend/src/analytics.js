// Аналитика воронки: виртуальные хиты SPA + цели (Яндекс.Метрика + GA4).
// ID берутся из window.__YM_ID__ / window.__GA_ID__ (заданы в index.html). Если пусто — no-op.

export function pageview(path) {
  const url = window.location.origin + path;
  if (window.ym && window.__YM_ID__) {
    try { window.ym(window.__YM_ID__, "hit", url, { title: document.title }); } catch {}
  }
  if (window.gtag && window.__GA_ID__) {
    try { window.gtag("event", "page_view", { page_path: path, page_location: url }); } catch {}
  }
}

// Достижение цели воронки (напр. "scan_started", "signup", "topup").
export function track(goal, params) {
  if (window.ym && window.__YM_ID__) {
    try { window.ym(window.__YM_ID__, "reachGoal", goal, params); } catch {}
  }
  if (window.gtag && window.__GA_ID__) {
    try { window.gtag("event", goal, params); } catch {}
  }
}
