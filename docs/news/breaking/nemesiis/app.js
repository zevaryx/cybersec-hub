// nemesiis/app.js: copy buttons for the queries, and a checker that matches a pasted log line or command line
// against the indicators Huntress, Field Effect, Bitdefender, Rapid7 and Searchlight published, and those we've seen first-hand. Runs in the browser only; nothing is
// sent anywhere. Easter eggs are listed in plans/EASTER_EGGS.md.

// ------------------------------------------------------------------ copy buttons
for (const pre of document.querySelectorAll('pre.code')) {
  const wrap = document.createElement('div');
  wrap.className = 'code-wrap';
  pre.replaceWith(wrap);
  wrap.append(pre);
  if (!navigator.clipboard) continue;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'copy-btn';
  btn.textContent = 'Copy';
  btn.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(pre.innerText); btn.textContent = 'Copied'; }
    catch { btn.textContent = 'Select it'; }
    setTimeout(() => { btn.textContent = 'Copy'; }, 1600);
  });
  wrap.prepend(btn);
}

// ------------------------------------------------------------------ checker
const input = document.getElementById('line-in');
const out = document.getElementById('line-out');
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// [level, label, regex, source]. "bad" = exploit request or code that ran; "mid" = worth a look.
const RULES = [
  ['bad', 'Exploit path start: <code>/:</code>, a curly or full-width quote, then <code>,1)</code>', /\/:[\u201C\u201D\uFF02"],\d+\)/, 'Huntress'],
  ['bad', 'Injected VB type initializer using the Response object', /Shared[+\s]Sub[+\s]New[\s\S]*HttpContext\.Current\.Response/i, 'Huntress'],
  ['bad', 'The payload\'s wrapper: <code>Sub R(__ctrl) #Const P=1 #EndIf</code>', /Sub[+\s]R\(__ctrl\)[\s\S]{0,12}#Const[+\s]P=1/i, 'Huntress'],
  ['bad', 'Dot segments leading to the WinSxS WebAdmin page', /(\/\.\.\.){7,8}\/Windows\/WinSxS\/[^/]*aspnet_webadmin_b03f5f7f11d50a3a[^/]*\/default\.aspx/i, 'Huntress'],
  ['bad', 'A quote, <code>,number)</code> and a line break: the shape Microsoft\'s WAF rule blocks', /[\u201C\u201D\uFF02"]\s*,\s*\d+\s*\)\s*[\u2028\u2029\u0085\r\n]/, 'Microsoft (Azure WAF)'],
  ['bad', 'The <code>NEMESIIS-RCE</code> marker', /NEMESIIS-RCE/i, 'Huntress'],
  ['bad', 'Command output redirected to <code>C:\\Windows\\TEMP\\o_??????.txt</code>', /\\TEMP\\o_[a-z0-9]{6}\.txt/i, 'Huntress'],
  ['bad', 'Arithmetic check: <code>set /a</code> on an eight-digit number minus 1', /set \/a \d{8}-1/i, 'Huntress, Field Effect'],
  ['bad', 'Random-marker check: <code>echo HG</code> and eight hex characters', /echo HG[0-9a-f]{8}/i, 'Field Effect'],
  ['bad', 'PowerShell download-and-run (<code>iex(irm(</code>)', /iex\s*\(\s*irm\s*\(/i, 'Field Effect'],
  ['bad', 'The payload server <code>149.104.111.71</code>', /149(\.|\[\.\])104(\.|\[\.\])111(\.|\[\.\])71/, 'Field Effect'],
  ['bad', 'The NukeRAT download host', /kaquanhao\.oss-cn-hongkong/i, 'Huntress'],
  ['bad', 'GodPotato privilege escalation tool', /GodPotato|\\Temp\\gp\.exe/i, 'Huntress'],
  ['bad', 'The writable-folder probe file <code>zz_probe.txt</code>', /zz_probe\.txt/i, 'Field Effect'],
  ['bad', 'The secret search: <code>findstr</code> for connection strings and keys', /findstr[^\n]*(connectionString|AWS_SECRET_ACCESS_KEY|machineKey)/i, 'Huntress'],
  ['bad', 'A search for API tokens (<code>AKIA</code>, <code>sk-ant-</code>, <code>sk-proj-</code>, <code>AIza</code>, <code>hf_</code>, <code>ghp_</code>, <code>xoxb-</code>)', /findstr[^\n]*(AKIA|sk-ant-|sk-proj-|AIza|hf_|ghp_|xoxb-)/, 'seen first-hand'],
  ['bad', 'Access to AWS credential files', /\.aws\\credentials/i, 'seen first-hand'],
  ['bad', 'Reading ASP.NET\'s auto-generated machine keys (<code>AutoGenKeys</code>) or <code>findstr /c:machineKey</code>', /AutoGenKeys|findstr[^\n]*\/c:machineKey/i, 'Rapid7'],
  ['bad', 'A <code>NEMESIIS</code> marker echoed between commands', /echo NEMESIIS[a-z]{3,}\d{3}/i, 'Rapid7'],
  ['bad', 'The Cobalt Strike stager script <code>/Wmdrb</code>', /\/Wmdrb\b/, 'Bitdefender, Rapid7'],
  ['bad', 'The campaign\'s server range <code>38.33.137.0/24</code>', /38(\.|\[\.\])33(\.|\[\.\])137(\.|\[\.\])\d{1,3}/, 'Bitdefender, Rapid7'],
  ['bad', 'A server from the same loader on SQL Servers without IIS (<code>38.33.129.162</code>, <code>38.33.135.99</code>)', /38(\.|\[\.\])33(\.|\[\.\])(129(\.|\[\.\])162|135(\.|\[\.\])99)\b/, 'Bitdefender'],
  ['bad', 'The Cobalt Strike beacon\'s <code>/Swagger/</code> paths', /\/Swagger\/(Display|Define|Activate|Demonstrate)\/ver2\//, 'Bitdefender, Rapid7'],
  ['bad', 'The beacon\'s user agent (Firefox 3.6 on Windows XP, French)', /Windows NT 5\.1; fr; rv:1\.9\.2\) Gecko\/20100115 Firefox\/3\.6/, 'Rapid7'],
  ['bad', 'The encoded stager (<code>-NoProf -NonInterac -OutPutFormat Text -Encod</code>)', /-NoProf\s+-NonInterac\s+-OutPutFormat\s+Text\s+-Encod|PAAjACAAVgBhAGwAaQBkAGEAdABlACAAYwBsAHUAcwB0AGUAcgAg/i, 'Bitdefender'],
  ['bad', 'The dropper host <code>212.83.162.37</code> or <code>band.png</code>', /212(\.|\[\.\])83(\.|\[\.\])162(\.|\[\.\])37|\/band\.png/i, 'Bitdefender'],
  ['bad', 'A fake service host <code>svchost.?????.exe</code>: the Mallox ransomware\'s file name', /svchost\.[A-Za-z0-9]{5}\.exe/, 'Bitdefender'],
  ['bad', 'The dropper <code>C:\\Users\\Public\\nvm.exe</code> or batch file <code>C:\\ProgramData\\b.bat</code>', /\\Users\\Public\\nvm\.exe|\\ProgramData\\b\.bat/i, 'Bitdefender'],
  ['bad', 'A published payload hash (Mallox, the dropper, or the stager script)', /0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7|56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666|49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377|c130b2232e6b2370bb7cc4ebbb370421|1b6e36c446e222d12021ba6574096049|46c4c75c8187157b3ba1fdfa649a0ed0/i, 'Bitdefender, Rapid7'],
  ['bad', 'A <code>\\pipe\\spoolss</code> named pipe behind 32 hex characters: a print-spooler route to SYSTEM', /[0-9a-f]{32}[\\/]pipe[\\/]spoolss/i, 'Bitdefender'],
  ['bad', 'A shell or loader server from Huntress\'s second update (<code>129.226.91.205</code>, <code>38.102.85.181</code>, <code>45.39.198.18</code>)', /129(\.|\[\.\])226(\.|\[\.\])91(\.|\[\.\])205|38(\.|\[\.\])102(\.|\[\.\])85(\.|\[\.\])181|45(\.|\[\.\])39(\.|\[\.\])198(\.|\[\.\])18|45-39-198-18\.sslip/, 'Huntress'],
  ['bad', 'An interactive reverse shell (<code>Invoke-ConPtyShell</code>)', /Invoke-ConPtyShell/i, 'Huntress'],
  ['bad', 'Command output dressed up as an update: <code>C:\\Windows\\Temp\\KB&lt;digits&gt;.tmp</code>', /\\Temp\\KB\d+\.tmp/i, 'Huntress'],
  ['bad', 'A cryptominer posing as svchost: <code>C:\\Windows\\Temp\\svchost.exe</code> or <code>nm-helper.exe</code>', /\\Temp\\svchost\.exe|svchost\.exe\s+--bypass|nm-helper\.exe/i, 'Huntress'],
  ['mid', 'A request to the cloud metadata service (<code>169.254.169.254</code>): fine for apps that use managed identities, alarming from a shell', /169\.254\.169\.254/, 'Huntress'],
  ['mid', 'Cygwin, which Huntress saw attackers bring in', /\\cygwin(64)?\\|cygwin1\.dll/i, 'Huntress'],
  ['mid', 'The SQL Server PowerShell host <code>sqlps.exe</code>', /\bsqlps(\.exe)?\b/i, 'Bitdefender'],
  ['mid', 'A 404 for an 8.3 short name such as <code>WEB~1.CON</code>: an iis2bleed probe if a 206 follows for the same client', /\/[A-Z0-9_-]{1,6}~\d\.[A-Z0-9]{1,3}\s[^\n]*\s404\s/i, 'CERT-EU'],
  ['mid', 'Encoded PowerShell (<code>-EncodedCommand</code>)', /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}/i, 'Field Effect'],
  ['mid', 'A GET for an <code>o_??????.txt</code> file: the loader reading its output back', /\/o_[a-z0-9]{6}\.txt/i, 'Huntress'],
  ['mid', 'Three-dot path segments (<code>/.../</code>)', /\/\.{3,}\s*\//, 'Searchlight, Huntress'],
  ['mid', 'A <code>.. </code> segment with a trailing space, as in VulnCheck\'s proof of concept', /\/\.\.(\s|%20)+\//i, 'VulnCheck'],
  ['mid', 'A cookieless-session token such as <code>/(X(A))/</code>', /\/\([A-Z]\([^)/]*\)\)\//, 'Searchlight'],
  ['mid', 'A <code>WinSxS</code> path in a web request', /\/Windows\/WinSxS\//i, 'Huntress'],
  ['mid', 'A curly or full-width quote in the path', /[\u201C\u201D\uFF02]|%E2%80%9[CD]|%EF%BC%82/i, 'Microsoft, Corelight, Bitdefender'],
  ['mid', 'A Unicode line or paragraph separator (<code>%E2%80%A8</code>, <code>%E2%80%A9</code>)', /[\u2028\u2029]|%E2%80%A[89]/i, 'Bitdefender, CERT-EU'],
];

function decode(s) {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { /* malformed escapes: decode what we can */ }
  return s.replace(/(%[0-9A-F]{2})+/gi, m => { try { return decodeURIComponent(m); } catch { return m; } }).replace(/\+/g, ' ');
}

function check() {
  const raw = input.value.trim();
  if (!raw) { out.removeAttribute('data-level'); out.textContent = ''; return; }
  const dec = decode(raw);
  const hits = RULES.filter(([, , re]) => re.test(raw) || re.test(dec) || re.test(raw.replace(/\+/g, ' ')));

  // easter eggs
  const extra = [];
  if (/hackedhacked/i.test(dec)) extra.push('<b>hackedhacked</b> is the value Searchlight\'s proof of concept puts in an <code>X-Marker</code> response header. If your server ever sent that header back, it was, well, hacked hacked.');
  if (/^nemesis\b/i.test(raw)) extra.push('<b>Nemesis</b> was the Greek goddess of retribution for hubris. The hubris here: writing a file name into generated source code without escaping it.');
  if (/Firefox\/3\.6/.test(raw)) extra.push('<b>Firefox 3.6</b> came out in January 2010, the same month as the date in this user agent. Nobody on your network is still running it, which is what makes it such a good thing to search for.');
  if (/whoami/i.test(dec) && !hits.length) extra.push('A web server asking <code>whoami</code> is rarely having an identity crisis. Check what started it.');

  const long = dec.split('?')[0].length >= 250;
  if (long && hits.length) hits.push(['mid', `A path of ${dec.split('?')[0].length} characters: long paths skip ASP.NET's suspicious-path check`, null, 'Searchlight, Huntress']);

  if (!hits.length && !extra.length) {
    out.dataset.level = 'ok';
    out.innerHTML = 'No published indicator matched. That rules out the known shapes only: attackers change payloads, so keep the queries running.';
    return;
  }
  const bad = hits.some(h => h[0] === 'bad');
  out.dataset.level = bad ? 'bad' : (hits.length ? 'mid' : 'info');
  const lead = bad
    ? '<b>Matches known exploitation indicators.</b> In a request, that\'s an attempt; on a process, code ran. See <a href="#compromised">what to do</a>.'
    : (hits.length ? '<b>Worth a look.</b> These show up in the exploit, but also in some harmless traffic.' : '');
  out.innerHTML = lead +
    (hits.length ? '<ul>' + hits.map(([lvl, label, , src]) => `<li>${lvl === 'bad' ? '⚠ ' : ''}${label} <span class="muted-note">(${esc(src)})</span></li>`).join('') + '</ul>' : '') +
    extra.map(e => `<p>${e}</p>`).join('');
}

input?.addEventListener('input', check);

// three dots: Kevin Beaumont's verdict on the traversal trick, quoted from his 9 Dec 2026 Mastodon post
input?.addEventListener('input', () => {
  if (input.value.trim() === '/.../') {
    out.dataset.level = 'info';
    out.innerHTML = 'Three dots, treated as two by .NET\'s legacy path handling. Kevin Beaumont\'s verdict on the trick: "hello 1998 security".';
  }
});

console.log('%c// BREAKING', 'color:#ff3b5c;font:700 16px monospace');
console.log('Your w3wp.exe should never need to run whoami. It already knows who it is: look in the app pool settings. ' +
  'If it ran whoami anyway, start at #compromised.');
