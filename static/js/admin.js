(() => {
  document.querySelectorAll('form[data-confirm]').forEach(f =>
    f.addEventListener('submit', e => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));

  const live = document.querySelector('[data-live]');
  if (live) {
    setInterval(async () => {
      if (document.hidden || document.activeElement?.matches('input,select,textarea')) return;
      try {
        const r = await fetch(location.href, { credentials: 'same-origin' });
        if (!r.ok) return;
        const doc = new DOMParser().parseFromString(await r.text(), 'text/html');
        const fresh = doc.querySelector('[data-live]');
        if (fresh) live.innerHTML = fresh.innerHTML;
      } catch (_) {}
    }, 30000);
  }
})();
