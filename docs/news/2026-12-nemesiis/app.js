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
  ['bad', 'Exploit path start: <code>:</code>, a curly or full-width quote, then <code>,1)</code>, anywhere in the path', /:[\u201C\u201D\uFF02"],\d+\)/, 'Huntress, Field Effect'],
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
  ['bad', 'Reading ASP.NET\'s auto-generated machine keys (<code>AutoGenKeys</code>) or <code>findstr /c:machineKey</code>', /AutoGenKey|findstr[^\n]*\/c:machineKey/i, 'Rapid7'],
  ['bad', 'Searching for machine keys: <code>find</code>/<code>findstr</code> for <code>validationKey</code> or <code>decryptionKey</code>, <code>appcmd list config</code>, <code>aspnet_regiis -pd</code>, or <code>reg query</code> on the ASP.NET key', /\b(find|findstr)(\.exe)?\b[^\n]*(validationKey|decryptionKey)|appcmd(\.exe)?[^\n]*list\s+config[^\n]*machineKey|aspnet_regiis(\.exe)?[^\n]*-pdf?\s[^\n]*machineKey|reg(\.exe)?\s+query[^\n]*\\Microsoft\\ASP\.NET/i, 'Huntress'],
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
  ['bad', 'A payload, miner or staging server from Huntress\'s or Field Effect\'s later updates', /179(\.|\[\.\])43(\.|\[\.\])175(\.|\[\.\])22|45(\.|\[\.\])248(\.|\[\.\])9(\.|\[\.\])172|45(\.|\[\.\])86(\.|\[\.\])68(\.|\[\.\])64|134(\.|\[\.\])255(\.|\[\.\])225(\.|\[\.\])217|38(\.|\[\.\])242(\.|\[\.\])137(\.|\[\.\])130|180(\.|\[\.\])71(\.|\[\.\])194(\.|\[\.\])241|59(\.|\[\.\])96(\.|\[\.\])60(\.|\[\.\])100|104(\.|\[\.\])243(\.|\[\.\])43(\.|\[\.\])115|149(\.|\[\.\])56(\.|\[\.\])17(\.|\[\.\])168|132(\.|\[\.\])243(\.|\[\.\])175(\.|\[\.\])158/, 'Huntress, Field Effect'],
  ['bad', 'A host name from the later updates (TDGate\'s <code>888317.xyz</code>, the <code>nip.io</code> name, the Cloudflare Workers or R2 host, the Filebin folder)', /888317(\.|\[\.\])xyz|179(\.|\[\.\])43(\.|\[\.\])175(\.|\[\.\])22(\.|\[\.\])nip|f1push-eino|pub-9156483da38d45109355f96a7ae12cc1|filebin(\.|\[\.\])net\/nemesiis2026/i, 'Huntress, Field Effect'],
  ['bad', 'A published payload hash from Field Effect or Huntress', /f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41|848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259|64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb|a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01|0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3|1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0|1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96|29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa|30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2|3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb|5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257|7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe|904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9|90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64|92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd|99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820|9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28|9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b|a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636|a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0/i, 'Field Effect, Huntress'],
  ['bad', 'NemesIIS tooling markers (<code>ENDNMSS</code>, <code>NEMESIIS-END</code>, <code>NEMESIIS-CMD</code>, <code>__NEMESIIS_DONE__</code>, <code>@@…:B@@</code>, <code>NMT…</code>)', /ENDNMSS|NEMESIIS-END|NEMESIIS-CMD|__NEMESIIS_DONE__|@@[0-9a-f]{10}:\d+:[BE]@@|echo NMT\d+-\d+-\d/i, 'Field Effect, Sophos'],
  ['bad', 'The security-tool killer and its persistence (<code>ARTEX-P5-</code>, <code>avkiller</code>, <code>WinComponent</code>, <code>WinWatchdog</code>, <code>winsvc.exe</code>)', /ARTEX-P5-|avkiller|WinComponent|WinWatchdog|\\ProgramData\\winsvc\.exe|v8agent\.exe/i, 'Field Effect'],
  ['bad', 'A web shell file name: <code>_vti_??????.aspx</code>, or <code>w</code> and eight hex characters <code>.aspx</code> written by certutil', /_vti_[0-9a-f]{6}\.aspx|certutil[^\n]*\\w[0-9a-f]{8}\.aspx|\\wwwroot\\w[0-9a-f]{8}\.aspx/i, 'Huntress, Field Effect'],
  ['bad', 'The Python implant (<code>EdgeComponentStaging</code>, <code>MicrosoftEdgeUpdateTask</code>, <code>_svc.cmd</code>)', /EdgeComponentStaging|MicrosoftEdgeUpdateTask[0-9a-f]{4}|\\Startup\\MicrosoftEdgeUpdate\.cmd|\b[0-9a-f]{8}_svc\.cmd/i, 'Huntress'],
  ['bad', 'The machine-key stealer <code>m15.dll</code>, or the miner\'s Defender exclusion for <code>C:\\ProgramData\\netsvc</code>', /\bm15\.dll|ProgramData\\netsvc|\bnetsvc\.exe/i, 'Huntress'],
  ['bad', 'Payloads and output files: <code>svc.exe</code>, <code>p.ps1</code>, <code>s.b64</code>, <code>AGHelper_x64.exe</code>, <code>nmx_????????.txt</code>, <code>iis2.exe</code>', /(\\|%)Temp%?\\(svc\.exe|p\.ps1|s\.b64|hdbnljaf)|AGHelper_x64\.exe|nmx_[0-9a-f]{8}\.txt|\biis2\.exe|FinalNimAgent/i, 'Field Effect, Sophos'],
  ['bad', 'Arctic Wolf\'s markers and drops: <code>NEMESIISr1vuo</code>, <code>svchost.exe</code> under <code>mjPPoTab</code> or <code>wiLpaAn7</code>, <code>r399db.txt</code>, <code>n1407d89c.txt</code>, <code>.X83d322-u</code>, <code>ProgramData\\pwsh.exe</code>, <code>sb.bat</code>', /NEMESIISr1vuo|\\(mjPPoTab|wiLpaAn7)\\|r399db\.txt|n1407d89c\.txt|\.X83d322-u|\\ProgramData\\pwsh\.exe|\/sb\.bat/i, 'Arctic Wolf'],
  ['bad', 'A stager or download server from Bitdefender\'s 10 December list: <code>130.94.109.54</code>, <code>149.104.83.63</code>, <code>154.66.106.155</code>, <code>130.12.182.25</code>, <code>91.92.43.233</code> or <code>104.223.123.137</code>', /\b(130(\.|\[\.\])94(\.|\[\.\])109(\.|\[\.\])54|149(\.|\[\.\])104(\.|\[\.\])83(\.|\[\.\])63|154(\.|\[\.\])66(\.|\[\.\])106(\.|\[\.\])155|130(\.|\[\.\])12(\.|\[\.\])182(\.|\[\.\])25|91(\.|\[\.\])92(\.|\[\.\])43(\.|\[\.\])233|104(\.|\[\.\])223(\.|\[\.\])123(\.|\[\.\])137)\b/, 'Bitdefender'],
  ['bad', 'Newer stagers, markers and drops: <code>MARKEROK</code>, <code>echo M</code> plus ten digits and <code>k</code>, <code>cve.exe_N.b64</code>, <code>WinHost\\winhost.exe</code>, <code>Users\\Public\\updater.exe</code>, <code>client.exe</code>, <code>ws.b64</code> or <code>pot.ps1</code>, <code>Temp\\b.dat</code>, or a URL built with <code>-f[char]47</code>', /MARKEROK|echo M\d{10}k|cve\.exe_\d+\.b64|\\WinHost\\winhost\.exe|\\Users\\Public\\(updater\.exe|client\.exe|ws\.b64|pot\.ps1)|\\Temp\\b\.dat|\{0\}\{0\}[\d.]+\{0\}[^\n]*\[char\]47/i, 'Bitdefender, Kaseya'],
  ['bad', 'A <code>NEMESIIS</code> marker: five characters and two digits after it', /NEMESIIS[a-z0-9]{5}\d{2}\b/i, 'Kaseya, Arctic Wolf, Rapid7'],
  ['bad', 'A backdoor account named <code>svc_iis</code> plus more characters being created', /net1?(\.exe)?\s+user\s+svc_iis\S*\s[^\n]*\/add/i, 'Arctic Wolf, Bitdefender'],
  ['bad', 'A web shell name: <code>resp1a2b3.aspx</code> or <code>nms_k7p.aspx</code>', /\b(resp1a2b3|nms_k7p)\.aspx/i, 'Arctic Wolf'],
  ['bad', 'An exploit-check header: <code>X-NemesIIS</code> or <code>X-VulTriggered</code>', /X-NemesIIS|X-VulTriggered/i, 'Arctic Wolf'],
  ['mid', '<code>certutil</code> decoding or downloading a file', /certutil(\.exe)?[^\n]*-(decode|urlcache)/i, 'Field Effect'],
  ['mid', 'A file sent in pieces: <code>echo|set /p=</code> with Base64', /set \/p=[A-Za-z0-9+\/=]{20,}/i, 'Field Effect'],
  ['mid', 'Configuration harvest or web root lookup (<code>physicalPath</code>, <code>type …applicationHost.config</code>)', /physicalPath|type\s[^\n]*(applicationHost|administration|redirection)\.config|metabase\.xml/i, 'Field Effect'],
  ['mid', 'Wi-Fi or domain discovery (<code>netsh wlan show profiles</code>, <code>net user /domain</code>)', /netsh(\.exe)?\s+wlan\s+show\s+profiles?|net1?(\.exe)?\s+(user|view|group)\s[^\n]*\/domain/i, 'Field Effect'],
  ['mid', 'A request to the cloud metadata service (<code>169.254.169.254</code>): fine for apps that use managed identities, alarming from a shell', /169\.254\.169\.254|metadata\.google\.internal/, 'Huntress, Field Effect'],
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
  ['mid', 'A probe path from exploit requests: <code>nemesiis-probe.aspx</code>, <code>NonexistantProbe.aspx.js</code>, <code>Probe.ashx</code>, <code>iisstart.htm.js</code>', /nemesiis-probe\.aspx|NonexistantProbe\.aspx\.js|\bProbe\.ashx|iisstart\.htm\.js/i, 'Arctic Wolf'],
  ['mid', '<code>ant.aspx</code>, the name of an AntSword web shell Arctic Wolf saw written to the web root. Could be a real page: check it', /[\\\/]ant\.aspx\b/i, 'Arctic Wolf'],
  ['mid', '<code>webhook.site</code> or <code>ntfy.sh</code>: legitimate services, but Arctic Wolf saw them used to send data out', /webhook\.site|ntfy\.sh/i, 'Arctic Wolf'],
  ['mid', 'An <code>App_Web_*.vb</code> file: ASP.NET compiling VB.NET source, which every working exploit causes. Normal for sites written in VB.NET', /App_Web_[^\\\/\s]*\.vb\b/i, 'Arctic Wolf'],
  ['mid', '<code>xp_cmdshell</code>: Bitdefender saw stolen connection strings used to turn it on in SQL Server. Some admins use it on purpose', /xp_cmdshell/i, 'Bitdefender'],
  ['mid', '<code>mshta.exe</code> fetching a remote file, which Bitdefender saw ahead of the security-tool killer', /mshta(\.exe)?["']?\s+["']?https?:/i, 'Bitdefender'],
  ['mid', 'A web shell name from Kaseya\'s list: <code>health.aspx</code>, or <code>svc_</code> plus six characters <code>.aspx</code>. A real health-check page can share the first name', /[\\\/](health|svc_[a-z0-9]{6})\.aspx\b/i, 'Kaseya'],
  ['mid', 'Application settings files (<code>appsettings*.json</code>, <code>DefaultAppPool.config</code>): Bitdefender saw them compressed, encoded and taken', /appsettings[^\s\\\/"]*\.json|DefaultAppPool\.config/i, 'Bitdefender'],
  ['mid', 'A Unicode line or paragraph separator (<code>%E2%80%A8</code>, <code>%E2%80%A9</code>)', /[\u2028\u2029]|%E2%80%A[89]/i, 'Bitdefender, CERT-EU'],
  ['bad', 'A NemesIIS exploit tool\'s user agent: <code>NemesIIS-PoC</code>, <code>NemesIIS-Killworld-Go</code>, <code>NemesIIS-Key-Go</code> or <code>Nemesiis-cve-2026-142748-weaponized</code>', /NemesIIS-(PoC|Killworld-Go|Key-Go)|Nemesiis-cve-2026-142748-weaponized/i, 'Rapid7'],
  ['bad', 'Machine keys read from the running process (<code>ValidationKeyInternal</code>, <code>DecryptionKeyInternal</code>)', /ValidationKeyInternal|DecryptionKeyInternal/i, 'Field Effect, Guardz'],
  ['bad', 'A script relay or installer server: <code>infraestrutura-dab.workers.dev</code>, <code>relay.coral-86.eu.org</code> or <code>182.255.88.100</code>', /infraestrutura-dab(\.|\[\.\])workers(\.|\[\.\])dev|relay(\.|\[\.\])coral-86(\.|\[\.\])eu(\.|\[\.\])org|\b182(\.|\[\.\])255(\.|\[\.\])88(\.|\[\.\])100\b/i, 'Field Effect, Guardz'],
  ['bad', 'Markers and drops from Field Effect\'s and Guardz\'s reports: <code>==SITES==</code>, <code>NemesIISEND-</code>, <code>NEMESIIS-DL</code>, <code>lib_</code> web shells and <code>.b64</code> files, <code>nms</code> plus six digits <code>.txt</code>, <code>svchost.exe_N.b64</code>, <code>Temp\\i.bat</code>, <code>MinerMonitor</code> or <code>powershell.sys</code>', /==SITES==|NemesIISEND-|NEMESIIS-DL|[\\\/]lib_\w+\.(aspx|b64)\b|\bnms\d{6}\.txt|svchost\.exe_\d\.b64|\\Temp\\i\.bat\b|\\MinerMonitor\\|\\v1\.0\\powershell\.sys/i, 'Field Effect, Guardz'],
  ['mid', '<code>X-Marker</code> or <code>#If P=0</code> in a request: Field Effect\'s in-process probe, which can leave no child process behind', /X-Marker|(#|%23)If([+ ]|%20)P=0/i, 'Field Effect'],
  ['mid', 'A request for the Google Cloud metadata service (<code>metadata.google.internal</code>)', /metadata\.google\.internal/i, 'Field Effect'],
  ['mid', 'A <code>WINMM.dll</code> outside <code>C:\\Windows</code>: Field Effect saw a signed <code>zoom.exe</code> side-load one', /\b[a-z]:\\(?!windows\\)[^\s"]*\\WINMM\.dll/i, 'Field Effect'],
  ['bad', 'An ARTEX marker: <code>artex-</code> plus digits, or <code>ARTEX-FLEET-</code>', /\bartex-\d+|ARTEX-FLEET-/i, 'Microsoft, Cynet'],
  ['bad', 'Field Effect\'s domain discovery labels (<code>~~DA~~</code> and the rest)', /~~(D|DNS|W|DA|U|C|END)~~/, 'Field Effect'],
  ['bad', 'A URL whose host is written as a number, such as <code>http://3024601841:1999/c</code> (that one is 180.71.194.241)', /https?:\/\/(\d{8,10}|0x[0-9a-f]{8})(:\d+)?\//i, 'Field Effect'],
  ['bad', 'The ransomware launcher: a <code>ProgramData\\DeviceHealth_</code> folder or a task under <code>\\Microsoft\\Windows\\DeviceHealth\\</code>', /\\ProgramData\\DeviceHealth_|\\Microsoft\\Windows\\DeviceHealth\\/i, 'Huntress'],
  ['bad', 'The ransomware: <code>FileEncryptor20.dll</code>, mutex <code>Global\\WinSingle</code>, or files ending <code>.sorry</code>', /FileEncryptor20|Global\\WinSingle|\.sorry\b/i, 'Huntress, Arctic Wolf'],
  ['bad', 'TdAgent: <code>nw2.exe</code>, <code>nwt.exe</code>, <code>WinNetCacheSvc</code>, <code>TdAgentSingleInstance</code>, <code>td-enc-v1</code> or its <code>/Q1fc8a9OCb7AsC6f/</code> paths', /\bnw2\.exe|\bnwt\.exe|WinNetCacheSvc|TdAgentSingleInstance|td-enc-v1|\/Q1fc8a9OCb7AsC6f\//i, 'Arctic Wolf'],
  ['bad', 'A web shell from Field Effect\'s or Cynet\'s reports: <code>default_jsbg.ashx</code>, <code>nxw3b.aspx</code>, or <code>c.exe</code> in the web root', /default_jsbg\.ashx|nxw3b\.aspx|\\inetpub\\wwwroot\\c\.exe/i, 'Field Effect, Cynet'],
  ['bad', 'A payload, ransomware or command server from the newer reports: <code>149.104.111.81</code>, <code>130.94.37.220</code>, <code>167.172.148.209</code>, <code>198.211.104.54</code>, <code>194.36.178.241</code>, <code>193.239.166.54</code> or <code>64.204.80.111</code>', /\b(149(\.|\[\.\])104(\.|\[\.\])111(\.|\[\.\])81|130(\.|\[\.\])94(\.|\[\.\])37(\.|\[\.\])220|167(\.|\[\.\])172(\.|\[\.\])148(\.|\[\.\])209|198(\.|\[\.\])211(\.|\[\.\])104(\.|\[\.\])54|194(\.|\[\.\])36(\.|\[\.\])178(\.|\[\.\])241|193(\.|\[\.\])239(\.|\[\.\])166(\.|\[\.\])54|64(\.|\[\.\])204(\.|\[\.\])80(\.|\[\.\])111)\b/, 'Arctic Wolf, Huntress, SANS'],
  ['bad', 'The CVE-2026-105519 request shape: <code>..?\\..\\</code> (or a space instead of the <code>?</code>, as IIS logs it), then <code>WebResource.axd</code>', /\.\.(\?|\s+)(\\|%5C)\.\.(\\|%5C)[\s\S]*WebResource\.axd/i, 'Microsoft'],
  ['mid', '<code>notepad++.exe</code> started by <code>WmiPrvSE.exe</code> or running from ProgramData or Temp, or an <code>npp_</code> task: Field Effect cites a side-loaded backdoor', /WmiPrvSE\.exe[\s\S]*notepad\+\+\.exe|\\(ProgramData|Windows\\Temp)\\[^\s"]*notepad\+\+\.exe|\bnpp_\d+\b/i, 'Field Effect'],
  ['mid', 'Mallox leftovers: <code>RECOVERY INFORMATION.txt</code>, or files ending <code>.rox</code>', /RECOVERY INFORMATION\.txt|\.rox\b/i, 'Field Effect'],
  ['mid', 'A <code>.q7x</code> file or handler: a custom web shell extension that searches for <code>.aspx</code> miss', /\.q7x\b/i, 'Field Effect'],
  ['mid', '<code>tar</code> packing the web root, GodPotato saved as <code>grs.exe</code>, or its <code>nem_</code> output files', /\btar(\.exe)?\s+-c[a-z]*\s[^\r\n]*inetpub|\\Temp\\nem_[0-9a-f]{8}\.txt|\bgrs\.exe/i, 'Cynet'],
  ['mid', 'A <code>WinHost</code> implant check (<code>WIN_THERE</code>, <code>AGENT_THERE</code>, <code>WinHost\\agent.exe</code>): SANS saw an attacker check that earlier malware was still there', /WIN_THERE|AGENT_THERE|\\WinHost\\agent\.exe/i, 'SANS'],
  ['mid', '<code>PrintSpoofer</code>, a privilege escalation tool Microsoft saw ARTEX try', /PrintSpoofer/i, 'Microsoft'],
  ['bad', 'A payload or command server from the 13 and 14 December reports, for example <code>143.198.171.155</code>, <code>194.60.201.40</code>, <code>77.239.124.139</code> or <code>87.83.64.13</code>', /\b(143(\.|\[\.\])198(\.|\[\.\])171(\.|\[\.\])155|192(\.|\[\.\])163(\.|\[\.\])172(\.|\[\.\])224|193(\.|\[\.\])143(\.|\[\.\])1(\.|\[\.\])163|194(\.|\[\.\])60(\.|\[\.\])201(\.|\[\.\])40|2(\.|\[\.\])57(\.|\[\.\])122(\.|\[\.\])129|107(\.|\[\.\])149(\.|\[\.\])188(\.|\[\.\])45|113(\.|\[\.\])20(\.|\[\.\])3(\.|\[\.\])196|196(\.|\[\.\])251(\.|\[\.\])102(\.|\[\.\])210|77(\.|\[\.\])239(\.|\[\.\])124(\.|\[\.\])139|23(\.|\[\.\])148(\.|\[\.\])180(\.|\[\.\])192|137(\.|\[\.\])220(\.|\[\.\])129(\.|\[\.\])21|137(\.|\[\.\])220(\.|\[\.\])137(\.|\[\.\])164|208(\.|\[\.\])87(\.|\[\.\])206(\.|\[\.\])121|45(\.|\[\.\])67(\.|\[\.\])86(\.|\[\.\])85|87(\.|\[\.\])118(\.|\[\.\])88(\.|\[\.\])159|87(\.|\[\.\])83(\.|\[\.\])64(\.|\[\.\])13)\b/, 'Sophos, watchTowr, Datadog, HoneyLabs, Unit 42'],
  ['bad', 'A payload, command or mining host from the 13 and 14 December reports, such as <code>recorde.nameresolve.online</code> or <code>28ky.co</code>', /(recorde(\.|\[\.\])nameresolve(\.|\[\.\])online|ssl(\.|\[\.\])aaaaaaaa(\.|\[\.\])cyou|crossing-builder-alleged-cornwall(\.|\[\.\])trycloudflare(\.|\[\.\])com|28ky(\.|\[\.\])co|mine(\.|\[\.\])c3pool(\.|\[\.\])com|pool(\.|\[\.\])supportxmr(\.|\[\.\])com|alphaprod(\.|\[\.\])s3(\.|\[\.\])amazonaws(\.|\[\.\])com|files(\.|\[\.\])catbox(\.|\[\.\])moe\/coa1bx(\.|\[\.\])dll)/i, 'Datadog, HoneyLabs'],
  ['bad', '<code>MSBuild.exe</code> started by the IIS worker: the Sorry and Weaxor ransomware loaders build their encryptor this way', /w3wp\.exe[\s\S]*MSBuild\.exe|MSBuild\.exe[\s\S]*w3wp\.exe/i, 'Unit 42, Lupovis, Sophos'],
  ['mid', '<code>notepad.exe</code> with no arguments under the IIS worker: Sophos saw it host injected code, and treats a miner-only hit as a ransomware warning', /w3wp\.exe[\s\S]*notepad\.exe"?\s*$|^\s*"?[^\r\n"]*notepad\.exe"?\s*$[\s\S]*w3wp\.exe/im, 'Sophos'],
  ['bad', '<code>defauIt.aspx</code> (capital I): someone renamed <code>default.aspx</code> to lock other attackers out, which means they got in first', /defauIt\.aspx/, 'Unit 42'],
  ['bad', 'Ransomware preparation: an Image File Execution Options <code>MinimumStackCommitInBytes</code> value (stops backup agents starting), or <code>bootmgr.rox</code> or <code>rox.txt</code> (Weaxor)', /MinimumStackCommitInBytes|bootmgr\.rox|\brox\.txt/i, 'Sophos'],
  ['bad', 'Persistence and accounts from the 13 and 14 December reports: account <code>nmsadm</code>; tasks <code>IISCacheMaintenance</code>, <code>\\Network\\svcn</code>, <code>SysSh2</code>; Run value <code>GoogleUpdeter</code>; SQL Agent job <code>hwmjob</code>', /\bnmsadm\b|IISCacheMaintenance|\\Network\\svcn\b|\bSysSh2\b|GoogleUpdeter|\bhwmjob\b/i, 'Unit 42, Wiz, SOCRadar, Datadog'],
  ['bad', 'Tools and output from the 13 and 14 December reports, such as <code>nmx_</code> files, <code>NEMESIIS-CMD-BEGIN</code>, <code>cs_sync.exe</code>, <code>zcj_sam.hiv</code>, <code>recon2.bat</code>, <code>windows-check-tools.exe</code>, <code>iisexpress_worker.exe</code> or <code>WebGrease.Ext.dll</code>', /nmx_[0-9a-f]{8}\.txt|__NEMESIIS_DONE__|NEMESIIS-CMD-(BEGIN|END)-|nemesis_url\\main_|cs_sync\.exe|zcj_(sam|sys)\.hiv|recon2\.bat|windows-check-tools\.exe|watchdog\.vbs|iisexpress_worker\.exe|client_console\.exe|WebGrease\.Ext\.dll|poc_nemesiis_rce|\\ProgramData\\\.k-|e4241\.dll|pnp4409x\.b64|p4144\.bin|svcnet\.exe|\\svcd\\svcd\.exe/i, 'Sophos, SOCRadar, Datadog, HoneyLabs, Unit 42, watchTowr'],
  ['bad', 'The lock-out script and loader headers: mutex <code>NEMGUARD-</code>, <code>_useLegacyPathHandling</code> changed in memory, <code>X-ATOUXL</code>, <code>X-Marker: nemesiis-pwned</code> or <code>X-S: k7d2x</code>', /NEMGUARD-|_useLegacyPathHandling|X-ATOUXL|nemesiis-pwned|X-S:\s*k7d2x/i, 'HoneyLabs, Unit 42, watchTowr'],
  ['mid', 'An <code>Accept</code> header of three random characters and <code>/*</code> (such as <code>8Nz/*</code>): the Sorry loader kit sends one', /\bAccept:\s*[A-Za-z0-9]{3}\/\*\s*$/im, 'Lupovis'],
  ['bad', 'A <code>default_</code> plus four characters <code>.ashx</code> web shell, as in <code>default_jsbg.ashx</code> and <code>default_ojps.ashx</code>', /[\/\\]default_[a-z0-9]{4}\.ashx/i, 'Field Effect, HoneyLabs'],
  ['mid', 'A cookieless token other than <code>(X(</code>, such as <code>(S(</code>, <code>(A(</code> or <code>(F(</code>, in a path: Lupovis and watchTowr say exploits use them too', /\/\((S|A|F)\([^)\/\s]*\)\)\//, 'Lupovis, watchTowr'],
  ['bad', 'Renamed output markers: <code>KH-END</code>, <code>kh_of</code>/<code>kh_ef</code> files, <code>echo NMS-</code>, <code>NEMESIIS_OK</code>, <code>NMSXMARK</code>, <code>NEMESIIS-EXEC</code>, <code>NEMESIIS-RUN</code> or <code>RDP_READY</code>', /KH-END|\\kh_[oe]f|echo\s+NMS-|NEMESIIS_OK|NMSXMARK|NEMESIIS-EXEC|NEMESIIS-RUN|RDP_READY/i, 'Field Effect, Kaseya, Lupovis, Bitdefender'],
  ['bad', 'The output wrapper\'s shape: a command\'s output and errors sent to two files in a temp folder, then a marker echoed (catches renamed markers)', />\s*"?[^&|\r\n]*te?mp[^&|\r\n]*\s2>\s*"?[^&|\r\n]*te?mp[\s\S]*?echo\s/i, 'Field Effect'],
  ['mid', 'A request header the tools use: <code>X-C</code> or <code>X-Cmd</code> (commands), <code>X-NT</code>, <code>X-NemesIIS</code> or <code>X-NxD</code> (probe tokens). Standard IIS logs don\'t record headers', /^\s*X-(C|Cmd|NT|NemesIIS|NxD)\s*:/im, 'Field Effect'],
  ['bad', 'A probe\'s response marker: <code>X-Marker</code> with <code>PWNED-</code> and a user name, or the fixed value <code>LPGYVlacnaZM</code>, or <code>Nx-zD</code>', /PWNED-\S|LPGYVlacnaZM|Nx-zD/, 'Field Effect'],
  ['mid', 'A user agent naming a NemesIIS tool: <code>nemesiis-go</code>, <code>NemesIIS-PoC</code> or <code>NemesIIS-Audit</code>', /nemesiis-go|NemesIIS-PoC|NemesIIS-Audit/i, 'Field Effect'],
  ['bad', 'The RDP backdoor: accounts <code>svc32</code> or <code>system32</code> created, or the firewall rule <code>RDP-3389</code>', /net1?(\.exe)?\s+user\s+(svc32|system32)\s[^\n]*\/add|New-LocalUser[^\n]*-Name\s+"?(svc32|system32)\b|RDP-3389/i, 'Bitdefender'],
  ['bad', 'A payload or download server from the 14 December reports, such as <code>132.243.166.7</code>, <code>156.246.93.111</code> or <code>172.245.80.44</code>', /\b(156(\.|\[\.\])246(\.|\[\.\])93(\.|\[\.\])111|144(\.|\[\.\])208(\.|\[\.\])127(\.|\[\.\])163|162(\.|\[\.\])35(\.|\[\.\])108(\.|\[\.\])23|132(\.|\[\.\])243(\.|\[\.\])166(\.|\[\.\])7|144(\.|\[\.\])31(\.|\[\.\])6(\.|\[\.\])10|172(\.|\[\.\])245(\.|\[\.\])80(\.|\[\.\])44|198(\.|\[\.\])200(\.|\[\.\])58(\.|\[\.\])21)\b/, 'Bitdefender, Kaseya, ESET'],
  ['bad', 'A payload host from the 14 December reports, such as <code>downlsrv.com</code>, <code>exoticamart</code> on Alibaba Cloud or <code>x.trustx.cc</code>', /downlsrv(\.|\[\.\])com|neme(\.|\[\.\])excellentboy(\.|\[\.\])xyz|exoticamart(\.|\[\.\])oss-ap-southeast-1|i(\.|\[\.\])jiancai008(\.|\[\.\])com|i(\.|\[\.\])zhzy999(\.|\[\.\])net|x(\.|\[\.\])trustx(\.|\[\.\])cc/i, 'Bitdefender, ESET'],
  ['bad', 'Files from the 14 December reports: <code>%TEMP%\\v.exe</code> (saved from <code>VMware.exe</code>), <code>ml.ps1</code>, <code>Chrome-2.exe</code>, <code>Public\\Music\\6666.msi</code>, <code>Public\\Music\\sspicli.dll</code>, or <code>inject_memshell.aspx</code>', /\\Temp\\v\.exe|\/VMware\.exe|\\Temp\\ml\.ps1|Chrome-2\.exe|\\Public\\Music\\(6666\.msi|sspicli\.dll)|\/68\/sspicli\.dll|inject_memshell\.aspx/i, 'Bitdefender, Kaseya, Lupovis'],
  ['bad', 'A change to <code>AppContextSwitches</code> in memory: the NEMGUARD crew closes the hole behind itself this way', /AppContextSwitches/i, 'Lupovis, HoneyLabs'],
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
  if (/zoom\.exe/i.test(raw)) extra.push('<b>zoom.exe</b>: Zoom itself wasn\'t hacked. Field Effect saw attackers bring a genuine, signed copy along as a disguise, so Windows would load their <code>WINMM.dll</code> from the same folder. This meeting could have been an email.');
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

console.log('%c// INSTALLED IS NOT PATCHED. RESTARTED IS.', 'color:#00f0ff;font:700 16px monospace');
console.log('Your w3wp.exe should never need to run whoami. It already knows who it is: look in the app pool settings. ' +
  'If it ran whoami anyway, start at #compromised.');

// ------------------------------------------------------------------ folded sections
// Open a fold when a link (or the address bar) points inside it, open everything for printing,
// and give the long sections an "open all / close all" button.
const openTo = id => {
  const el = id && document.getElementById(decodeURIComponent(id));
  if (!el) return;
  for (let d = el.closest('details'); d; d = d.parentElement.closest('details')) d.open = true;
  el.scrollIntoView();
};
openTo(location.hash.slice(1));
addEventListener('hashchange', () => openTo(location.hash.slice(1)));
addEventListener('beforeprint', () => document.querySelectorAll('details').forEach(d => { d.dataset.wasOpen = d.open; d.open = true; }));
addEventListener('afterprint', () => document.querySelectorAll('details').forEach(d => { d.open = d.dataset.wasOpen === 'true'; }));
for (const id of ['seen', 'hunt']) {
  const sec = document.getElementById(id);
  const folds = sec ? [...sec.querySelectorAll(':scope > details.fold')] : [];
  if (folds.length < 2) continue;
  const p = document.createElement('p');
  p.className = 'fold-tools';
  const b = document.createElement('button');
  b.type = 'button';
  const label = () => { b.textContent = folds.every(d => d.open) ? 'Close all' : `Open all ${folds.length}`; };
  b.addEventListener('click', () => { const open = !folds.every(d => d.open); folds.forEach(d => { d.open = open; }); label(); });
  folds.forEach(d => d.addEventListener('toggle', label));
  label();
  p.append(b);
  folds[0].before(p);
}
