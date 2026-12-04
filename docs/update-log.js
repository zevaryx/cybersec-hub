// update-log.js: on breaking-news pages, show the newest three update-log entries and fold the older ones behind a button.
// Without JavaScript every entry stays visible, and scripts/make-feed.py still reads the full list from the HTML.
(() => {
  const SHOW = 3;
  document.querySelectorAll('ol.update-log').forEach((log, i) => {
    const older = [...log.children].slice(SHOW);
    if (!older.length) return;
    log.id ||= `update-log-${i + 1}`;
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn btn-sm log-toggle';
    btn.setAttribute('aria-controls', log.id);
    const set = open => {
      log.classList.toggle('is-collapsed', !open);
      btn.setAttribute('aria-expanded', String(open));
      btn.textContent = open ? 'Hide earlier updates'
        : `Show ${older.length} earlier update${older.length === 1 ? '' : 's'}`;
    };
    btn.addEventListener('click', () => set(log.classList.contains('is-collapsed')));
    log.after(btn);
    // A link straight to an older entry (#u-...) opens the list first.
    const reveal = () => {
      const el = location.hash && document.getElementById(decodeURIComponent(location.hash.slice(1)));
      if (el && older.includes(el)) { set(true); el.scrollIntoView(); }
    };
    set(false);
    reveal();
    addEventListener('hashchange', reveal);
  });
})();
