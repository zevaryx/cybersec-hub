// 2026-12-nsa-elliptic-curve-warning/app.js (from the ecc-break live page): classify a pasted SSH public key or algorithm name against NSA advisory PP-26-4956's lists.
// Runs in the browser only; nothing is sent anywhere. Easter eggs are listed in plans/EASTER_EGGS.md.
const input = document.getElementById('key-in');
const out = document.getElementById('key-out');

const BAD = 'bad', MID = 'mid', OK = 'ok', INFO = 'info';
const say = (level, html) => { out.dataset.level = level; out.innerHTML = html; };

const FLAG_CURVE = 'A 256-bit elliptic curve: flagged in the advisory\'s inventory step ("elliptic curves other than P-384 or P-521"). Move first.';
const FLAG_EDDSA = 'Flagged by name ("EdDSA") in the advisory\'s inventory step. Move first.';

// Names people might paste, normalised to lower case without spaces.
const NAMES = [
  [/^(x448|curve448|curve448-sha512)$/, MID, '<b>X448.</b> A 448-bit curve: outside the NSA\'s suites, so the advisory\'s list ("elliptic curves other than P-384 or P-521") still catches it, but it isn\'t one of the 256-bit curves everyone is worried about. Neil Madden suggests 448-bit curves as a stopgap for Curve25519 users. A post-quantum hybrid is the real fix.'],
  [/^(x25519mlkem768|secp256r1mlkem768|secp384r1mlkem1024|mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?)$/, OK,
    '<b>Post-quantum hybrid key exchange.</b> Good: the ML-KEM (or sntrup761) half protects you even if the curve half falls. This is what the advisory asks for.'],
  [/^(mlkem(512|768|1024)|ml-kem-(512|768|1024))$/, OK, '<b>ML-KEM.</b> The post-quantum destination for key exchange. CNSA 2.0 wants ML-KEM-1024 for national security systems.'],
  [/^ssh-mldsa44-ed25519$/, OK, '<b>Hybrid ML-DSA-44 + Ed25519</b> (OpenSSH 10.6). Good: a signature needs both halves, so it stays secure if Ed25519 falls. This is the SSH key type Filippo Valsorda recommends rotating to.'],
  [/^(mldsa(44|65|87)|ml-dsa-(44|65|87))$/, OK, '<b>ML-DSA.</b> The post-quantum destination for signatures. CNSA 2.0 wants ML-DSA-87 for national security systems.'],
  [/^(lms|xmss|hss|slh-dsa.*)$/, OK, '<b>Hash-based signatures.</b> Not affected by anything here; LMS and XMSS are approved in CNSA 2.0 for firmware and software signing.'],
  [/^(x25519|curve25519|ecdh-x25519|curve25519-sha256(@libssh\.org)?)$/, BAD, `<b>X25519.</b> ${FLAG_CURVE} Switch to a hybrid such as X25519MLKEM768.`],
  [/^(ed25519|ssh-ed25519|eddsa|ed448|ssh-ed448)$/, BAD, `<b>EdDSA (Ed25519 or Ed448).</b> ${FLAG_EDDSA}`],
  [/^(p-?256|secp256r1|prime256v1|nistp256|es256|ecdsa-sha2-nistp256|ecdh-sha2-nistp256|ecdsa-with-sha256|secp256k1)$/, BAD, `<b>A 256-bit curve.</b> ${FLAG_CURVE}`],
  [/^(p-?384|secp384r1|nistp384|es384|ecdsa-sha2-nistp384|ecdh-sha2-nistp384|ecdsa-with-sha384)$/, MID, '<b>P-384.</b> Approved in CNSA 1.0 and named by the advisory as a stopgap and base size for roots. Fine for now; plan the move to ML-DSA/ML-KEM.'],
  [/^(p-?521|secp521r1|nistp521|es512|ecdsa-sha2-nistp521|ecdh-sha2-nistp521)$/, MID, '<b>P-521.</b> Not flagged by the advisory (it excludes only curves "other than P-384 or P-521"). A stopgap; plan the move to PQC.'],
  [/^(bls12-?381|bn254|bls)$/, BAD, '<b>Pairing-based cryptography.</b> Flagged by name in the advisory. BLS12-381\'s group order is 255 bits.'],
  [/^(dsa|ssh-dss)$/, BAD, '<b>DSA.</b> Flagged by name, and long obsolete anyway.'],
  [/^(aes-?256.*|aes256-gcm(@openssh\.com)?|sha-?384|sha-?512|sha3-?(384|512)|chacha20-poly1305(@openssh\.com)?)$/, OK, '<b>Symmetric crypto or a hash.</b> Nothing in the advisory or statements suggests these are affected.'],
];

function rsaBits(blobB64) {
  // ssh-rsa public key blob: string "ssh-rsa", mpint e, mpint n
  const bin = atob(blobB64);
  let i = 0;
  const u32 = () => { const v = (bin.charCodeAt(i) << 24 | bin.charCodeAt(i + 1) << 16 | bin.charCodeAt(i + 2) << 8 | bin.charCodeAt(i + 3)) >>> 0; i += 4; return v; };
  const take = () => { const n = u32(); const s = bin.slice(i, i + n); i += n; if (s.length !== n) throw new Error('short'); return s; };
  if (take() !== 'ssh-rsa') throw new Error('type');
  take();                                    // e
  const n = take();
  let k = 0;
  while (k < n.length && n.charCodeAt(k) === 0) k++;  // mpint leading zero
  if (k === n.length) throw new Error('zero');
  return (n.length - k - 1) * 8 + (32 - Math.clz32(n.charCodeAt(k)));
}

function classifyRsa(bits) {
  if (bits < 2048) return [BAD, `<b>RSA-${bits}.</b> Too small by any standard. Replace it.`];
  if (bits < 3072) return [MID, `<b>RSA-${bits}.</b> The advisory allows 2048-bit RSA only where it "may be required for legacy support". Use 3072 or more, or better, ML-DSA.`];
  return [MID, `<b>RSA-${bits}.</b> Approved in CNSA 1.0 and named as a stopgap ("RSA 3K"). Fine for now; plan the move to ML-DSA.`];
}

function check() {
  const raw = input.value.trim();
  if (!raw) { out.removeAttribute('data-level'); out.textContent = ''; return; }

  // easter egg (and a real warning): a private key
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(raw)) {
    say(BAD, '<b>That\'s a private key.</b> Nothing was sent anywhere, but please don\'t paste private keys into web pages, even ones that promise to behave. Paste the <code>.pub</code> file instead. If this key was ever pasted somewhere less polite, rotate it.');
    return;
  }

  const first = raw.split(/\s+/);
  const type = first[0].toLowerCase();

  // SSH public key lines: "<type> <base64> [comment]"
  if (first.length >= 2 && /^[A-Za-z0-9+/=]{40,}$/.test(first[1])) {
    if (type === 'ssh-rsa' || type === 'rsa-sha2-256' || type === 'rsa-sha2-512') {
      try { return say(...classifyRsa(rsaBits(first[1]))); }
      catch { return say(INFO, 'That looks like an RSA key, but it didn\'t decode. Check you copied the whole line.'); }
    }
    if (type.startsWith('sk-')) {
      return say(BAD, '<b>A hardware security key</b> (' + type.replace(/</g, '&lt;') + '). These use Ed25519 or P-256, both flagged, and the key can\'t be upgraded in place. Keep using it for now (it still beats a key on disk), and watch your vendor and OpenSSH for post-quantum options.');
    }
  }

  const name = type.replace(/^ecdsa-sha2-/, m => m).replace(/\s+/g, '');
  if (name === 'ssh-rsa' || name === 'rsa') return say(MID, '<b>RSA.</b> Its size decides: paste the whole public key line and we\'ll measure it. 3072 bits or more is the advisory\'s stopgap.');
  if (/^rsa-?(\d{3,5})$/.test(name)) return say(...classifyRsa(+name.match(/(\d{3,5})/)[1]));

  for (const [re, level, msg] of NAMES) if (re.test(name)) {
    if (name === 'secp256k1') return say(BAD, `<b>secp256k1.</b> ${FLAG_CURVE}`);
    if (name === 'p-256' || name === 'p256') {             // easter egg: the most-asked curve
      return say(BAD, `<b>P-256.</b> ${FLAG_CURVE} Its seed, at least, is no longer a mystery: in October Claude traced it to a random number generator seeded in 1997, and Anthropic called that "not a cryptographic break". This week is different.`);
    }
    return say(level, msg);
  }

  // easter egg: the NSA's own curve-shaped history
  if (/^dual[_ -]?ec([_ -]?drbg)?$/.test(raw.toLowerCase())) return say(BAD, '<b>Dual_EC_DRBG.</b> An elliptic-curve random number generator, and not a new worry: NIST advised against it in 2013 after reporting of a possible NSA backdoor, and removed it from its standard in 2015. It\'s part of why critics of the NSA want NIST to lead this time.');
  if (/^in bocca al lupo!?$/.test(raw.toLowerCase())) return say(OK, 'Crepi! (Now go rotate something.)');
  say(INFO, 'Not recognised. Try a full SSH public key line, or a name like X25519, secp384r1, ed25519, ML-KEM-768 or rsa-3072.');
}

input?.addEventListener('input', check);

console.log('%c// SLOWED, NOT SETTLED', 'color:#ffd23f;font:700 16px monospace');
console.log('If you can read this, you can also run `ssh -Q kex` and `ssh -Q key`. ' +
  'Inventory is step 1 of the advisory, and it starts on your own machine. The news has gone quiet; the migration hasn\'t.');
