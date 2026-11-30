// pqc-break/app.js: re-check the title's SHA-256 in the reader's browser (Web Crypto; nothing is sent anywhere).
const TITLE = 'Quasi-polynomial quantum algorithms for integral lattices and module lattices of small rank over power-of-two cyclotomic rings';
const POSTED = 'cfbaf75b3a174da179befb0af94421f60a2cdfcf94b24ab1aa565978d6f335a4';   // Hoskinson's SHA-256, as posted

const btn = document.getElementById('verify-btn');
const out = document.getElementById('verify-out');
btn?.addEventListener('click', async () => {
  if (!globalThis.crypto?.subtle) {
    out.textContent = 'Your browser blocks Web Crypto on this page; try the command above instead.';
    return;
  }
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(TITLE));
  const hex = [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
  out.dataset.ok = String(hex === POSTED);
  out.textContent = hex === POSTED
    ? `✓ ${hex.slice(0, 16)}… matches the posted hash.`
    : `✗ got ${hex.slice(0, 16)}…, which doesn't match.`;
});

// easter egg (listed in plans/EASTER_EGGS.md under "Breaking news")
console.log('%c// DEVELOPING', 'color:#f6e94b;font:700 16px monospace');
console.log('Committing to a secret? Hash a random nonce with it: sha256(nonce ‖ message). ' +
  'Otherwise someone with a good guess and a terminal will open your envelope early. (Ask us how we know.)');

// open the collapsed expert section when a link (or the address) points into it
function openFor(hash) {
  const el = hash && document.getElementById(decodeURIComponent(hash.slice(1)));
  const d = el && el.closest('details');
  if (d && !d.open) { d.open = true; el.scrollIntoView(); }
}
addEventListener('hashchange', () => openFor(location.hash));
document.addEventListener('click', e => {
  const a = e.target.closest('a[href^="#"]');
  if (a) openFor(a.getAttribute('href'));
});
openFor(location.hash);
