// 2026-11-anthropic-lattice-papers/app.js: re-check the leaked title's SHA-256 in the reader's browser
// (Web Crypto; nothing is sent anywhere), and open the expert section when a link points into it.
const TITLE = 'Quasi-polynomial quantum algorithms for integral lattices and module lattices of small rank over power-of-two cyclotomic rings';
const POSTED = 'cfbaf75b3a174da179befb0af94421f60a2cdfcf94b24ab1aa565978d6f335a4';   // Hoskinson's SHA-256, as posted

const btn = document.getElementById('verify-btn');
const out = document.getElementById('verify-out');
let checks = 0;
btn?.addEventListener('click', async () => {
  checks++;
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
  // easter egg: the fifth check
  if (checks === 5) out.textContent += ' Same answer five times running: hashes are deterministic. That\'s why a guessable title can be checked, and why you add a nonce.';
});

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

// ---------------------------------------------------------------- easter eggs (listed in plans/EASTER_EGGS.md)
console.log('%c// GALACTIC', 'color:#00f0ff;font:700 16px monospace');
console.log('Committing to a secret? Hash a random nonce with it: sha256(nonce ‖ message). ' +
  'Otherwise someone with a good guess and a terminal will open your envelope early. (Ask us how we know.)');
