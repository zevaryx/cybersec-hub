// news.js: sorts the article list by date (data-date="YYYY-MM-DD"), latest or oldest first, and filters it
// by kind (data-kind="roundup" | "story"). Both choices are kept in the address (?sort=oldest&show=story)
// so a sorted or filtered link can be shared.
const list = document.getElementById('episodes');
const sortNav = document.getElementById('sort-nav');
const kindNav = document.getElementById('kind-nav');
const sortButtons = [...sortNav.querySelectorAll('button[data-sort]')];
const kindButtons = [...kindNav.querySelectorAll('button[data-kind]')];
const KINDS = ['all', 'roundup', 'story'];

function sort(order) {
  const items = [...list.children].sort((a, b) => a.dataset.date.localeCompare(b.dataset.date) || a.dataset.kind.localeCompare(b.dataset.kind));
  if (order !== 'oldest') items.reverse();
  list.append(...items);
  for (const b of sortButtons) b.setAttribute('aria-pressed', String(b.dataset.sort === (order === 'oldest' ? 'oldest' : 'latest')));
}

function show(kind) {
  if (!KINDS.includes(kind)) kind = 'all';
  for (const li of list.children) li.hidden = kind !== 'all' && li.dataset.kind !== kind;
  for (const b of kindButtons) b.setAttribute('aria-pressed', String(b.dataset.kind === kind));
}

function remember(key, value, fallback) {
  const url = new URL(location.href);
  if (value === fallback) url.searchParams.delete(key); else url.searchParams.set(key, value);
  history.replaceState(null, '', url);
}

for (const b of sortButtons) b.addEventListener('click', () => { remember('sort', b.dataset.sort, 'latest'); sort(b.dataset.sort); });
for (const b of kindButtons) b.addEventListener('click', () => { remember('show', b.dataset.kind, 'all'); show(b.dataset.kind); });

const params = new URLSearchParams(location.search);
sortNav.hidden = false;
kindNav.hidden = false;
sort(params.get('sort') === 'oldest' ? 'oldest' : 'latest');
show(params.get('show') || 'all');

// ---------------------------------------------------------------- easter eggs (listed in plans/EASTER_EGGS.md)
function egg(msg) {
  let t = document.querySelector('.hub-toast');
  if (!t) {
    t = document.createElement('p');
    t.className = 'hub-toast';
    t.setAttribute('role', 'status');
    document.body.append(t);
  }
  t.textContent = msg;
  t.classList.remove('show');
  void t.offsetWidth;                                   // restart the animation
  t.classList.add('show');
  clearTimeout(t.hide);
  t.hide = setTimeout(() => t.classList.remove('show'), 6000);   // reduced motion has no animation to end it
}

// sorting the list over and over
let sorts = 0;
for (const b of sortButtons) {
  b.addEventListener('click', () => {
    sorts++;
    if (sorts !== 6) return;
    const shown = [...list.children].filter(li => !li.hidden).length;
    if (shown === 1) egg('Sorting one article: done instantly, every time. Come back next month for a harder problem.');
    else egg('Sorted again. Same news either way, sadly.');
  });
}

// filtering to stories, then round-ups, then stories again, and so on
let flips = 0, lastKind = 'all';
for (const b of kindButtons) {
  b.addEventListener('click', () => {
    const k = b.dataset.kind;
    if (k !== 'all' && lastKind !== 'all' && k !== lastKind) flips++; else if (k === 'all') flips = 0;
    lastKind = k;
    if (flips === 4) egg('Round-up, story, round-up, story. Either way the advice is the same: patch, back up, and read the sources.');
  });
}

console.log('%c// BREAKING NEWS', 'color:#ff2e88;font:700 16px monospace');
console.log('Local person opens browser console. Experts say this is a good habit. Every article lists its sources: check our work too.');
