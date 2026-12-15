// breaking.js: breaking and developing news, the hub's single source of truth.
//
// Edit the list between /*DATA*/ and /*END*/ (strict JSON: double quotes, no trailing commas, because
// /opt/claude-tooling/hub-feed/make-feed.py reads it to build feed.xml). Newest first.
//   id       the article folder name under news/breaking/
//   status   "BREAKING" | "DEVELOPING" | "UPDATED" show in the ticker and the cards;
//            "RETIRED" hides an item from both but keeps it in the news page's archive
//            (shown as "ARCHIVED"); add "feedStatus" to keep the status its earlier feed items had
//   statusSince  optional, with feedStatus: ISO time of the update-log entry where the status changed; feed items
//            from then on use "status", earlier ones keep "feedStatus" (e.g. BREAKING -> DEVELOPING)
//   title    headline (plain text)
//   url      relative to the site root (this file's folder), e.g. "news/breaking/pqc-break/"
//   updated  "YYYY-MM-DD HH:MM TZ", TZ one of UTC GMT EST EDT CST CDT MST MDT PST PDT
//   summary  one line
//
// The page puts an empty <div id="breaking"></div> where the ticker and cards go (data-cards="false" for the
// ticker only, as on the news page, which lists every item in its <ol id="breaking-archive"> instead), then loads this file straight after it, not deferred, so the content
// is drawn before first paint. An empty list draws nothing and takes no space.
const BREAKING = /*DATA*/[
  {
    "id": "nemesiis",
    "status": "DEVELOPING",
    "feedStatus": "BREAKING",
    "statusSince": "2026-12-13T01:22:00-07:00",
    "title": "NemesIIS: Windows web servers running ASP.NET are being taken over with one request",
    "url": "news/breaking/nemesiis/",
    "updated": "2026-12-14 22:10 MST",
    "summary": "A pre-authentication code execution flaw in classic ASP.NET on IIS (CVE-2026-142748) is being exploited, and Microsoft confirms it: nearly 3,400 servers hit, including Etherscan, the US Patent and Trademark Office and Kentucky; ransomware from a single request; AI-run intrusions; Cobalt Strike, web shells and stolen machine keys that survive patching. New compromises have slowed, but unpatched servers are hit again within minutes. A second exploited IIS flaw, CVE-2026-105519, has an emergency out-of-band Windows update that does not include the NemesIIS fix. Install the December .NET Framework update and the out-of-band Windows update, and restart; Server 2012 R2 has no fix listed. The patches by version, stopgaps, indicators of compromise, hunting queries for Defender, Sentinel, Splunk, Elastic, Sigma and Suricata, and PowerShell checks."
  },
  {
    "id": "ecc-break",
    "status": "RETIRED",
    "feedStatus": "BREAKING",
    "statusSince": "2026-12-08T10:28:00-07:00",
    "statusSinceAs": "DEVELOPING",
    "title": "The NSA's elliptic-curve warning: what we know, and what we don't",
    "url": "news/breaking/ecc-break/",
    "updated": "2026-12-13 00:51 MST",
    "summary": "Archived live coverage from 2 to 10 December. The full story: AI labs found weaknesses in some of the internet's cryptography, the NSA says move to post-quantum now, and the curves are still officially unnamed."
  },
  {
    "id": "pqc-break",
    "status": "RETIRED",
    "feedStatus": "DEVELOPING",
    "title": "Anthropic's lattice papers: a galactic quantum attack, not a practical break",
    "url": "news/breaking/pqc-break/",
    "updated": "2026-11-30 19:35 MST",
    "summary": "Archived live coverage from 30 November. The full story: Anthropic's lattice papers, a quantum attack that only works at sizes far beyond ML-KEM and ML-DSA."
  }
]/*END*/;

(() => {
  const script = document.currentScript;
  const base = new URL('.', script ? script.src : location.href);
  const TZ = { UTC: 0, GMT: 0, EST: -5, EDT: -4, CST: -6, CDT: -5, MST: -7, MDT: -6, PST: -8, PDT: -7 };
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
  const href = item => new URL(item.url, base).href;
  function when(item) {                         // "2026-11-30 13:30 MST" -> {iso, text}
    const m = /^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d) ([A-Z]{3})$/.exec(item.updated || '');
    if (!m) return { iso: '', text: item.updated || '' };
    const off = TZ[m[6]] ?? 0, sign = off < 0 ? '-' : '+', hh = String(Math.abs(off)).padStart(2, '0');
    return { iso: `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}${sign}${hh}:00`, text: `${+m[3]} ${MONTHS[m[2] - 1]} ${m[1]}, ${m[4]}:${m[5]} ${m[6]}` };
  }
  const chip = s => `<span class="bn-chip" data-status="${esc(s)}">${esc(s === 'RETIRED' ? 'ARCHIVED' : s)}</span>`;
  const live = BREAKING.filter(i => i.status !== 'RETIRED');

  // ---------------------------------------------------------------- ticker + cards
  const slot = document.getElementById('breaking');
  if (slot && live.length) {
    const item = (i, hidden) => `<li>${chip(i.status)} <a href="${esc(href(i))}"${hidden ? ' tabindex="-1"' : ''}>${esc(i.title)}</a>` +
      ` <span class="ticker-time">updated ${esc(when(i).text)}</span></li>`;
    const track = hidden => `<ul class="ticker-track"${hidden ? ' aria-hidden="true"' : ''}>${live.map(i => item(i, hidden)).join('')}</ul>`;
    slot.innerHTML =
      `<div class="ticker" role="region" aria-label="Breaking news ticker" data-top="${esc(live[0].status)}">` +
        `<span class="ticker-label" aria-hidden="true">// LIVE</span>` +
        `<div class="ticker-window"><div class="ticker-rail">${track(false)}${track(true)}</div></div>` +
        `<button type="button" class="ticker-toggle" aria-pressed="false" hidden>Pause</button>` +
      `</div>` +
      (slot.dataset.cards === 'false' ? '' :
      `<section class="breaking-now" aria-labelledby="breaking-h">` +
        `<h2 id="breaking-h" class="hub-h2">Breaking / developing</h2>` +
        `<div class="bn-grid">${live.map(i => {
          const w = when(i);
          return `<article class="bn-card" data-status="${esc(i.status)}">` +
            `<p class="bn-meta">${chip(i.status)} <time datetime="${esc(w.iso)}">Updated ${esc(w.text)}</time></p>` +
            `<h3><a href="${esc(href(i))}">${esc(i.title)}</a></h3>` +
            `<p class="bn-summary">${esc(i.summary)}</p>` +
            `<p class="bn-more" aria-hidden="true">What we know, what's claimed, what to do →</p>` +
          `</article>`;
        }).join('')}</div>` +
      `</section>`);

    // scroll only when it doesn't fit (or there's more than one headline), and never under reduced motion
    const ticker = slot.querySelector('.ticker'), rail = ticker.querySelector('.ticker-rail');
    const win = ticker.querySelector('.ticker-window'), btn = ticker.querySelector('.ticker-toggle');
    const reduce = matchMedia('(prefers-reduced-motion: reduce)');
    const fit = () => {
      const first = rail.firstElementChild;
      ticker.classList.add('scrolling');                    // measure the headlines at their natural width
      const natural = first.scrollWidth - 48;               // minus the gap kept before the repeat
      const scroll = !reduce.matches && (live.length > 1 || natural > win.clientWidth);
      ticker.classList.toggle('scrolling', scroll);
      btn.hidden = !scroll;
      if (scroll) rail.style.animationDuration = Math.max(12, first.scrollWidth / 70) + 's';   // ~70px a second
    };
    btn.addEventListener('click', () => {
      const paused = ticker.classList.toggle('paused');
      btn.setAttribute('aria-pressed', String(paused));
      btn.textContent = paused ? 'Play' : 'Pause';
    });
    fit();
    addEventListener('resize', fit);
    reduce.addEventListener?.('change', fit);
    if (document.fonts) document.fonts.ready.then(fit);
  }

  // ---------------------------------------------------------------- news page archive (every item, retired ones too)
  const archive = document.getElementById('breaking-archive');
  if (archive) {
    const row = i => {
      const w = when(i);
      return `<li data-status="${esc(i.status)}">${chip(i.status)} <a href="${esc(href(i))}">${esc(i.title)}</a>` +
        ` <time datetime="${esc(w.iso)}">updated ${esc(w.text)}</time><span class="bn-summary">${esc(i.summary)}</span></li>`;
    };
    // Live stories stay listed; archived (RETIRED) ones fold away behind a closed <details> so they don't crowd the page.
    const retired = BREAKING.filter(i => i.status === 'RETIRED');
    archive.innerHTML = live.map(row).join('');
    archive.hidden = !live.length;
    if (retired.length) {
      archive.insertAdjacentHTML('afterend',
        `<details class="bn-archived"><summary>Archived stories (${retired.length})</summary>` +
        `<ol class="bn-archive">${retired.map(row).join('')}</ol></details>`);
    }
    const sec = archive.closest('section');
    if (sec) sec.hidden = !BREAKING.length;
  }
})();
