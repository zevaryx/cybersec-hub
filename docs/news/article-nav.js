// article-nav.js: keeps an article's contents list in reach. Shared by every article under news/.
// Wide screens: a copy of the "On this page" list sits beside the text once the original has scrolled away.
// Narrower screens: a small "Contents" button appears instead. Without JavaScript the list at the top still works.
(function () {
  const toc = document.querySelector('nav.toc');
  if (!toc) return;
  const links = [...toc.querySelectorAll('a[href^="#"]')].filter(a => document.getElementById(a.hash.slice(1)));
  if (links.length < 4) return;

  const side = document.createElement('nav');
  side.className = 'side-toc';
  side.setAttribute('aria-label', 'On this page, side list');
  const list = document.createElement('ol');
  const pairs = links.map(a => {
    const li = document.createElement('li'), b = document.createElement('a');
    b.href = a.hash;
    b.textContent = a.textContent.trim();
    li.append(b);
    list.append(li);
    return { b, target: document.getElementById(a.hash.slice(1)) };
  });
  side.append(list);

  const btn = document.createElement('a');
  btn.className = 'to-contents';
  btn.textContent = '↑ Contents';
  if (!toc.id) toc.id = 'contents';
  btn.href = '#' + toc.id;
  document.body.append(side, btn);

  // mark the section being read: the last one whose top is above a line 30% down the window
  let queued = false;
  function mark() {
    queued = false;
    const past = toc.getBoundingClientRect().bottom < 0;      // show both only once the original list has scrolled away
    side.classList.toggle('show', past);
    btn.classList.toggle('show', past);
    let cur = null;
    for (const p of pairs) if (p.target.getBoundingClientRect().top <= innerHeight * .3) cur = p;
    for (const p of pairs) {
      const on = p === cur;
      if (on === p.b.hasAttribute('aria-current')) continue;
      if (on) {
        p.b.setAttribute('aria-current', 'location');
        const r = p.b.getBoundingClientRect(), s = side.getBoundingClientRect();
        if (r.top < s.top || r.bottom > s.bottom) side.scrollTop += r.top - s.top - s.height / 2;
      } else p.b.removeAttribute('aria-current');
    }
  }
  const queue = () => { if (!queued) { queued = true; requestAnimationFrame(mark); } };
  addEventListener('scroll', queue, { passive: true });
  addEventListener('resize', queue);
  mark();
})();
