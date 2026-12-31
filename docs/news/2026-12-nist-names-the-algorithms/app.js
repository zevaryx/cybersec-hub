// 2026-12-nist-names-the-algorithms/app.js: how long an algorithm has left, from NIST's Transition Timelines page as of 30 December 2026.
// Runs in the browser only; nothing is sent anywhere. Easter eggs are listed in plans/EASTER_EGGS.md.
(function (root) {
  'use strict';
  const END27 = Date.UTC(2028, 0, 1), END28 = Date.UTC(2029, 0, 1), END32 = Date.UTC(2033, 0, 1);   // each limit is the end of 31 December
  const HYBRID = ' On its own, that is: it can still be one half of an approved hybrid.';
  const small = (name, extra) => ['bad', `<b>${name}.</b> Deprecated now. Not allowed for new signatures or keys after 31 December 2027.${HYBRID}${extra || ''}`, END27];
  const large = (name, extra) => ['mid', `<b>${name}.</b> Acceptable until 31 December 2028, then deprecated. Planned to be disallowed after 31 December 2032.${extra || ''}`, END32];
  const never = (name, why) => ['bad', `<b>${name}.</b> ${why}`];
  const RULES = [
    [/^(x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|mlkem768x25519(-sha256)?|x-?wing)$/, () => ['ok', '<b>A hybrid with ML-KEM.</b> This is where to be. The curve half can fall and the ML-KEM half still protects you.']],
    [/^(ssh-)?mldsa44-ed25519$/, () => ['ok', '<b>A hybrid signature.</b> NIST still allows a disallowed algorithm as one part of a dual signature, as long as another part is approved. ML-DSA is.']],
    [/^ml-?kem(-?(512|768|1024))?$/, () => ['ok', '<b>ML-KEM.</b> No end date. It\'s the replacement for key exchange. US national security systems need ML-KEM-1024.']],
    [/^(ml-?dsa(-?(44|65|87))?|slh-?dsa.*|sphincs.*|lms|hss|xmss)$/, () => ['ok', '<b>Post-quantum signatures.</b> No end date. This is where signatures are going.']],
    [/^(p-?256|secp256r1|prime256v1|nistp256|es256|ecdsa(-sha2-nistp256)?|ecdh|ecc)$/, () => small('P-256', ' Named in the joint statement.')],
    [/^(ed25519|ssh-ed25519|eddsa)$/, () => small('Ed25519', ' Named in the joint statement.')],
    [/^(p-?224|secp224r1|[kb]-?(233|283))$/, (m) => small(m.toUpperCase())],
    [/^(x25519|curve25519)$/, () => ['bad', '<b>X25519.</b> NIST never approved it on its own, so it isn\'t in the tables. The joint statement flags prime-field curves "other than P-384 or P-521", which we read as covering it. Use X25519MLKEM768, the hybrid.']],
    [/^secp256k1$/, () => ['bad', '<b>secp256k1.</b> Not one of NIST\'s own curves. It\'s a 256-bit prime-field curve, so we read the joint statement as covering it.']],
    [/^(p-?(384|521)|secp(384|521)r1|nistp(384|521)|es(384|512))$/, (m) => large(m.toUpperCase().replace(/^P(\d)/, 'P-$1'), ' A good stopgap.')],
    [/^ed448$/, () => large('Ed448', ' But the joint statement flags prime-field curves "other than P-384 or P-521", and Ed448 is one, so don\'t choose it as a stopgap.')],
    [/^(ssh-)?rsa(-?(\d{3,5}))?$/, (m, g) => g[3] && +g[3] < 2048 ? never(`RSA-${g[3]}`, 'Already disallowed for new signatures and keys. Replace it.') : large(g[3] ? `RSA-${g[3]}` : 'RSA, 2048 bits or more', ' Not on the joint statement\'s list.')],
    [/^(dsa|ssh-dss)$/, () => never('DSA', 'Already disallowed for new signatures, and in the group that "should be mitigated immediately". Replace it first.')],
    [/^(bls.*|bn-?\d+|pairings?|kzg|groth16)$/, () => never('Pairing-based cryptography', 'In the group that "should be mitigated immediately". It isn\'t in NIST\'s tables, so there\'s no date to wait for.')],
    [/^(ike(v2)?-?)?(dh-?)?(group-?)?(22|23|24)$/, (m, g) => never(`Diffie-Hellman group ${g[5]}`, 'Named in the joint statement: mitigate immediately. Already disallowed for new keys.')],
    [/^(dh|diffie-?hellman|ffdhe\d*|(dh-?)?group-?(14|15|16|17|18))$/, () => large('Diffie-Hellman with a safe-prime group of 2048 bits or more', ' Check yours isn\'t group 22, 23 or 24.')],
    [/^aes(-?(128|192|256))?(-?gcm)?$/, () => ['ok', '<b>AES.</b> No end date. None of this is about AES.']],
    [/^(sha-?(256|384|512)|sha3(-?\d+)?)$/, () => ['ok', '<b>SHA-2 and SHA-3 at 256 bits or more.</b> Not part of this. It\'s the public-key half of cryptography that\'s in trouble.']],
    // easter eggs
    [/^(rot-?13|caesar)$/, () => ['info', '<b>Caesar cipher.</b> Never approved. Suetonius says Julius Caesar used a shift of three. NIST\'s guidance would have been brief.']],
    [/^enigma$/, () => ['info', '<b>Enigma.</b> Polish mathematicians first broke it in 1932, and it stayed in service until 1945. Thirteen years is what "we\'ll migrate later" looks like.']],
    [/^(one-?time-?pad|otp)$/, () => ['ok', '<b>One-time pad.</b> Provably unbreakable, and no deadline ever. The catch is posting everyone a key as long as everything they\'ll ever say.']],
  ];
  function lookup(raw, now) {
    const q = String(raw).trim().toLowerCase().replace(/[\s_]+/g, '-').slice(0, 60);
    if (!q) return null;
    for (const [re, f] of RULES) {
      const g = q.match(re);
      if (!g) continue;
      const [level, html, end] = f(g[0], g);
      if (!end) return { level, html };
      const days = Math.ceil((end - now) / 864e5);
      return { level, html: html + (days > 0 ? ` <b>${days.toLocaleString('en-GB')} days left.</b>` : ' <b>That date has passed.</b>') };
    }
    return { level: 'info', html: 'Not in our list. Try a name like P-256, Ed25519, RSA-2048, P-384, X25519, DSA or ML-DSA, or look it up on NIST\'s page.' };
  }
  if (typeof module !== 'undefined') { module.exports = { lookup }; return; }
  const box = document.getElementById('alg-in'), out = document.getElementById('alg-out');
  const run = () => {
    const r = lookup(box.value, Date.now());
    if (!r) { out.removeAttribute('data-level'); out.textContent = ''; return; }
    out.dataset.level = r.level;
    out.innerHTML = r.html;                                  // our own strings only; nothing typed is echoed back except a matched name
  };
  box.addEventListener('input', run);
  box.addEventListener('keydown', (e) => { if (e.key === 'Enter') e.preventDefault(); });
  console.log('%c// PRECOMPUTATION: 2^170 OPERATIONS', 'color:#ffd23f;font:700 16px monospace');
  console.log('We skipped it. So did everyone else, which is rather the point. You could migrate in the time it would take.');
})(this);
