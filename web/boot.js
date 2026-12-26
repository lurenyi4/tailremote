(() => {
  'use strict';
  if (location.search.includes('token=')) {
    try {
      const u = new URL(location.href);
      if (u.searchParams.has('token')) {
        u.searchParams.delete('token');
        history.replaceState(null, '', u.pathname + u.search + u.hash);
      }
    } catch {}
  }
  const initialEl = document.getElementById('tr-initial-status');
  if (initialEl) {
    try {
      const parsed = JSON.parse(initialEl.textContent || '');
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        window.__trInitialStatus = parsed;
      }
    } catch {}
    initialEl.remove();
  }
  if (!window.__trInitialStatus) {
    window.__trStatusFetch = fetch('/api/status', { cache: 'no-store' });
    window.__trStatusFetch.catch(() => {});
  }
})();
