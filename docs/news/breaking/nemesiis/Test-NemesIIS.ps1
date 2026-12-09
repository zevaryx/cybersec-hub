<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) host check: patch state, legacy path handling,
  and the published signs of exploitation. Read-only; changes nothing.

.DESCRIPTION
  Seven checks, each reported separately:
    1. Patch   - the December 2026 .NET Framework update (Microsoft's KB list) and
                 System.Web.dll builds against Microsoft's fixed build numbers.
    2. Config  - sites that use legacy path handling, which the public exploits rely on.
    3. Files   - output files, tools and payloads named in Huntress's, Field Effect's,
                 Bitdefender's and Rapid7's reports (including the Mallox ransomware
                 file names and hashes), ASP.NET auto-generated machine keys, and
                 recently changed .aspx/.ashx/.asmx/.config files in each site.
    4. Logs    - IIS (W3C) and HTTP.sys (HTTPERR) logs since 8 Dec 2026, matched against
                 Huntress's published request patterns.
    5. Events  - process creation events (Security 4688 and Sysmon 1) where w3wp.exe
                 started a shell or a discovery tool, the Cobalt Strike stager from ANY
                 parent since -LoaderSince (Bitdefender saw it on SQL Servers without IIS
                 from late November), and PowerShell script blocks (4104) with the
                 stager's markers or AMSI tampering.
    6. Persistence - new local accounts (4720), scheduled tasks (4698) and services
                 (7045) since -Since, for you to review.
    7. Live    - current connections to the published servers and ports, werfault.exe
                 with an internet connection, and svchost.exe -k wksvc with the wrong
                 parent: how a Cobalt Strike beacon running in memory shows up.
  A clean result is not proof of a clean server: logs roll over, auditing may be off,
  and Field Effect has seen payloads that run only in memory.

.PARAMETER Since
  Start of the window for files, logs and events. Default: 8 Dec 2026, the patch date.

.PARAMETER LoaderSince
  Start of the window for the stager and script-block checks. Default: 25 Nov 2026,
  before Bitdefender first saw the loader. Reading weeks of 4688 and 4104 events can
  take several minutes on a busy server.

.NOTES
  Run elevated, in Windows PowerShell 5.1 or PowerShell 7, on each IIS server.
  Source: https://zevaryx.github.io/cybersec-hub/news/breaking/nemesiis/
  Patterns: Huntress, Field Effect, Bitdefender and Rapid7 (all 9 Dec 2026). Fixed builds: Microsoft's
  Security Update Guide for CVE-2026-142748, revision 2 (9 Dec 2026).
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-08',
    [datetime]$LoaderSince = '2026-11-25',
    [int]$MaxLogHitsShown = 20
)

$problems = New-Object System.Collections.Generic.List[string]
function Note([string]$m) { $problems.Add($m) }
function Head([string]$t) { Write-Host "`n== $t" -ForegroundColor Cyan }
function Bad([string]$t)  { Write-Host "  [!] $t" -ForegroundColor Red }
function Warn([string]$t) { Write-Host "  [?] $t" -ForegroundColor Yellow }
function Good([string]$t) { Write-Host "  [ok] $t" -ForegroundColor Green }
function Info([string]$t) { Write-Host "      $t" }

# ------------------------------------------------------------------ IIS configuration
$appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
$cfg = $null
if (Test-Path -LiteralPath $appHost) {
    try { [xml]$cfg = Get-Content -LiteralPath $appHost -Raw } catch { Note "Could not read applicationHost.config: $($_.Exception.Message)" }
} else {
    Write-Host 'IIS is not installed here (no applicationHost.config). NemesIIS needs IIS with ASP.NET on .NET Framework.'
}
$sites = @()
if ($cfg) {
    foreach ($s in @($cfg.configuration.'system.applicationHost'.sites.site)) {
        if (-not $s) { continue }
        $paths = @()
        foreach ($app in @($s.application)) {
            foreach ($vd in @($app.virtualDirectory)) {
                if ($vd.physicalPath) { $paths += [Environment]::ExpandEnvironmentVariables($vd.physicalPath) }
            }
        }
        $logDir = $null
        if ($s.logFile -and $s.logFile.directory) { $logDir = $s.logFile.directory }
        elseif ($cfg.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory) { $logDir = $cfg.configuration.'system.applicationHost'.sites.siteDefaults.logFile.directory }
        else { $logDir = '%SystemDrive%\inetpub\logs\LogFiles' }
        $logDir = Join-Path ([Environment]::ExpandEnvironmentVariables($logDir)) ("W3SVC" + $s.id)
        $sites += [pscustomobject]@{ Name = $s.name; Id = $s.id; Paths = ($paths | Select-Object -Unique); LogDir = $logDir }
    }
}

# ------------------------------------------------------------------ 1. Patch
Head '1. Patch: December 2026 .NET Framework update'
$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
Info "$($os.Caption), build $($os.Version)"

if ($build -le 9600) {
    Bad 'Windows Server 2012 / 2012 R2 (or older). Microsoft''s update table for CVE-2026-142748 lists no fix for these.'
    Info 'Searchlight Cyber says 2012 is vulnerable, and Field Effect saw 2012 R2 servers exploited. Take it off the internet and plan to retire it.'
}

# KBs from Microsoft's Security Update Guide (affected products, 9 Dec 2026). Later cumulative
# updates replace these, so "none found" can also mean a newer update is installed.
$netKbs = 'KB5134786','KB5137282','KB5137284','KB5137285','KB5137287','KB5137288','KB5137289','KB5137290','KB5137295','KB5137297','KB5137299','KB5138063'
try {
    $hot = @(Get-HotFix | Where-Object { $netKbs -contains $_.HotFixID })
    if ($hot.Count) { foreach ($h in $hot) { Good "Installed: $($h.HotFixID) ($($h.Description), $($h.InstalledOn))" } }
    else { Warn 'None of the December .NET Framework KBs show in Get-HotFix. Check the build numbers below, and Windows Update history.' }
} catch { Note "Get-HotFix failed: $($_.Exception.Message)" }

# Fixed builds from the same table. 4.8.1's fixed build is 4.8.10011 on Windows 11 26H2 (OS build 26300).
function Get-FixedBuild([version]$v) {
    if ($v.Major -eq 2) { if ($build -eq 14393) { return [version]'2.0.50727.8990' } elseif ($build -eq 17763) { return [version]'2.0.50727.9077' } else { return [version]'2.0.50727.9192' } }
    if ($v.Major -eq 4 -and ($v.Minor -eq 6 -or $v.Minor -eq 7)) { return [version]'4.7.4152.0' }   # Microsoft lists 4.7.4152 for the 4.6.2-4.7.2 row
    if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { if ($build -ge 26300 -and $build -lt 28000) { return [version]'4.8.10011.0' } else { return [version]'4.8.9366.0' } }
    if ($v.Major -eq 4 -and $v.Minor -eq 8) { return [version]'4.8.4813.0' }
    return $null
}
$dlls = @()
foreach ($fw in 'Framework', 'Framework64') {
    foreach ($ver in 'v2.0.50727', 'v4.0.30319') {
        $p = Join-Path $env:windir "Microsoft.NET\$fw\$ver\System.Web.dll"
        if (Test-Path -LiteralPath $p) { $dlls += $p }
    }
}
$unpatched = 0
foreach ($p in $dlls) {
    $fi = (Get-Item -LiteralPath $p).VersionInfo
    $v = [version]::new($fi.FileMajorPart, $fi.FileMinorPart, $fi.FileBuildPart, $fi.FilePrivatePart)
    $fixed = Get-FixedBuild $v
    if (-not $fixed) { Warn "$p is $v; no fixed build is listed for this branch. Check Microsoft's table."; continue }
    if ($v -ge $fixed) { Good "$p is $v (fixed build $fixed)" } else { Bad "$p is $v, below the fixed build $fixed"; $unpatched++ }
}
$pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
           (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if ($pending) { Bad 'A restart is pending. Until it happens, w3wp.exe can still have the old System.Web.dll loaded.' }
foreach ($w in @(Get-Process w3wp -ErrorAction SilentlyContinue)) {
    try {
        $m = $w.Modules | Where-Object { $_.ModuleName -ieq 'System.Web.dll' -or $_.ModuleName -ilike 'System.Web.ni.dll' } | Select-Object -First 1
        if ($m) { Info "w3wp.exe PID $($w.Id) has $($m.ModuleName) $($m.FileVersionInfo.FileVersion) loaded" }
    } catch { Note "Could not list modules of w3wp.exe PID $($w.Id)" }
}

# ------------------------------------------------------------------ 2. Config
Head '2. Config: legacy path handling'
Info 'The public exploits need legacy path handling. It is on when an app targets a framework older than 4.6.2 (or names none),'
Info 'unless Switch.System.IO.UseLegacyPathHandling is set to false. Turning it off is a stopgap, not a fix: patch.'
function Test-OldTarget([string]$tf) {
    if (-not $tf) { return $true }
    $p = @(($tf -replace '[^\d.]', '').Split('.') | Where-Object { $_ -ne '' }) + @('0', '0', '0')
    return ([version]('{0}.{1}.{2}' -f $p[0], $p[1], $p[2])) -lt [version]'4.6.2'
}
function Get-LegacySwitch([xml]$x) {
    # ASP.NET reads AppContext switches from appSettings ("AppContext.SetSwitch:<name>");
    # some guidance (Corelight) names <runtime><AppContextSwitchOverrides>, so check both.
    $v = $null
    foreach ($a in @($x.configuration.appSettings.add)) {
        if ($a -and $a.key -eq 'AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling') { $v = ([string]$a.value).Trim().ToLower() }
    }
    $o = [string]$x.configuration.runtime.AppContextSwitchOverrides.value
    foreach ($pair in $o.Split(';')) {
        $kv = $pair.Split('=')
        if ($kv.Count -eq 2 -and $kv[0].Trim() -eq 'Switch.System.IO.UseLegacyPathHandling') { $v = $kv[1].Trim().ToLower() }
    }
    return $v
}
foreach ($s in $sites) {
    foreach ($root in $s.Paths) {
        $wc = Join-Path $root 'web.config'
        if (-not (Test-Path -LiteralPath $wc)) { Warn "[$($s.Name)] $root has no web.config: legacy path handling is on by default"; continue }
        try { [xml]$x = Get-Content -LiteralPath $wc -Raw } catch { Note "[$($s.Name)] could not parse $wc"; continue }
        $tf = $x.configuration.'system.web'.httpRuntime.targetFramework
        $legacy = Get-LegacySwitch $x
        $old = Test-OldTarget $tf
        if ($legacy -eq 'true') { Bad "[$($s.Name)] $wc sets UseLegacyPathHandling to true" }
        elseif ($legacy -eq 'false') { Good "[$($s.Name)] $wc turns legacy path handling off" }
        elseif ($old) { Warn "[$($s.Name)] $wc targets '$tf' (older than 4.6.2, or none): legacy path handling is on" }
        else { Good "[$($s.Name)] $wc targets $tf" }
    }
}

# ------------------------------------------------------------------ 3. Files
Head "3. Files: published artifacts, and changes since $($Since.ToString('d MMM yyyy'))"
$temp = Join-Path $env:windir 'Temp'
$oFiles = @(Get-ChildItem -LiteralPath $temp -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^o_[a-z0-9]{6}\.txt$' })
if ($oFiles.Count) { Bad "$($oFiles.Count) command output file(s) like Huntress's o_[6 characters].txt in $temp. Copy them before cleaning up:"; $oFiles | ForEach-Object { Info "$($_.FullName)  $($_.LastWriteTime)" } }
else { Good "No o_??????.txt files in $temp" }
foreach ($n in 'gp.exe', 'GodPotato-NET4.exe') {
    $f = Join-Path $temp $n
    if (Test-Path -LiteralPath $f) { Bad "$f exists (Huntress saw GodPotato saved as C:\Windows\Temp\gp.exe)" }
}
# Bitdefender: Mallox ransomware as System32\svchost.<5 random characters>.exe, a dropper saved as
# C:\Users\Public\nvm.exe, and a self-deleting C:\ProgramData\b.bat.
$badHashes = @{
    '0C1ABD84493B0F6B8599C643FDFA448C3F48B50035F2DF16E09F4D1F803E39B7' = 'Mallox ransomware (Bitdefender)'
    '56813D5B3E613D332CB471B1A777C111A87CB16BFA568A23B639F7BC16B17666' = 'dropper nvm.exe (Bitdefender)'
}
$payloads = @(Get-ChildItem -LiteralPath (Join-Path $env:windir 'System32') -File -Force -Filter 'svchost.*.exe' -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -cmatch '^svchost\.[A-Za-z0-9]{5}\.exe$' })
$payloads += @(foreach ($f in (Join-Path $env:PUBLIC 'nvm.exe'), (Join-Path $env:ProgramData 'b.bat')) { if (Test-Path -LiteralPath $f) { Get-Item -LiteralPath $f -Force } })
foreach ($p in $payloads) {
    $h = (Get-FileHash -LiteralPath $p.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
    $what = if ($h -and $badHashes.ContainsKey($h)) { "hash matches $($badHashes[$h])" } else { 'name matches Bitdefender''s report; hash not on its list' }
    Bad "$($p.FullName)  $($p.LastWriteTime)  ($what)"
}
if (-not $payloads.Count) { Good 'No svchost.?????.exe in System32, no Public\nvm.exe, no ProgramData\b.bat' }
# Huntress, second update: whoami output in Temp\KB<digits>.tmp, and a cryptominer as Temp\svchost.exe with nm-helper.exe
$kbFiles = @(Get-ChildItem -LiteralPath $temp -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^KB\d+\.tmp$' })
foreach ($k in $kbFiles) {
    $first = (Get-Content -LiteralPath $k.FullName -TotalCount 1 -ErrorAction SilentlyContinue) -join ''
    Bad "$($k.FullName)  $($k.LastWriteTime): Huntress saw whoami output saved under this kind of name. First line: '$($first.Substring(0, [Math]::Min(80, $first.Length)))'"
}
$miner = @(foreach ($n in 'svchost.exe', 'nm-helper.exe') { $f = Join-Path $temp $n; if (Test-Path -LiteralPath $f) { Get-Item -LiteralPath $f -Force } })
foreach ($m in $miner) { Bad "$($m.FullName)  $($m.LastWriteTime): Huntress saw a cryptominer under this name. The real svchost.exe only runs from System32." }
$payloads += $kbFiles + $miner
if (-not ($kbFiles.Count + $miner.Count)) { Good "No KB<digits>.tmp output files, svchost.exe or nm-helper.exe in $temp" }
foreach ($c in 'C:\cygwin', 'C:\cygwin64') {
    if (Test-Path -LiteralPath $c) {
        $ci = Get-Item -LiteralPath $c -Force
        if ($ci.CreationTime -ge $Since) { Bad "$c was created $($ci.CreationTime). Huntress saw attackers install Cygwin." }
        else { Info "$c exists (created $($ci.CreationTime), before $($Since.ToString('d MMM'))): probably yours." }
    }
}
# Rapid7 saw attackers read the auto-generated machine key from here, to get back in after a patch.
$autoKeys = 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
if (Test-Path -LiteralPath $autoKeys) {
    $n = @(Get-ChildItem -LiteralPath $autoKeys -ErrorAction SilentlyContinue).Count
    Info "ASP.NET has auto-generated machine keys for $n account(s) under $autoKeys. Rapid7 saw attackers copy these; if this server was exploited, regenerate them."
}
foreach ($s in $sites) {
    foreach ($root in $s.Paths) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $errs = $null
        $changed = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable errs |
            Where-Object { $_.LastWriteTime -ge $Since -and $_.Extension -match '^\.(aspx|ashx|asmx|asax|config|cshtml|vbhtml|dll)$' })
        if ($errs) { Note "[$($s.Name)] $($errs.Count) folder(s) under $root could not be read" }
        $probe = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -Filter 'zz_probe.txt' -ErrorAction SilentlyContinue)
        if ($probe.Count) { Bad "[$($s.Name)] zz_probe.txt found (Field Effect's writable-directory probe): $($probe.FullName -join ', ')" }
        if ($changed.Count) { Warn "[$($s.Name)] $($changed.Count) code or config file(s) under $root changed since $($Since.ToString('d MMM')). Check each one is yours:"; $changed | Sort-Object LastWriteTime | Select-Object -First 25 | ForEach-Object { Info "$($_.LastWriteTime)  $($_.FullName)" } }
        else { Good "[$($s.Name)] no code or config changes under $root since $($Since.ToString('d MMM'))" }
    }
}

# ------------------------------------------------------------------ 4. Logs
Head "4. Logs: IIS and HTTP.sys since $($Since.ToString('d MMM yyyy'))"
Info 'Patterns from Huntress''s IoC table and Bitdefender''s report, widened to match URL-encoded HTTPERR lines. IIS logs spaces as +. Status codes do not tell you whether an attempt worked.'
$patterns = [ordered]@{
    'exploit path start (/: then a curly quote and ,1)' = '/:(\u201D|%E2%80%9D|\u00E2\u20AC.?),1\)'
    'VB initializer and Response object'              = 'Shared(?:[+\s]|%20)Sub(?:[+\s]|%20)New.*HttpContext\.Current\.Response'
    'payload wrapper tail'                            = 'Sub(?:[+\s]|%20)R\(__ctrl\)(?:[+\s]|%20|%E2%80%A8)(?:#|%23)Const(?:[+\s]|%20)P=1(?:[+\s]|%20|%E2%80%A8)(?:#|%23)EndIf'
    'dot segments to the WinSxS WebAdmin page'        = '(/\.\.\.){7,8}/Windows/WinSxS/[^/]*aspnet_webadmin_b03f5f7f11d50a3a[^/]*/default\.aspx'
    'read-back of an o_ output file'                  = 'o_[a-z0-9]{6}\.txt'
    'NEMESIIS-RCE marker'                             = 'NEMESIIS-RCE'
    'full-width quote or paragraph separator, encoded' = '%EF%BC%82|%E2%80%A9'
}
$logDirs = @($sites | ForEach-Object { $_.LogDir }) + (Join-Path $env:windir 'System32\LogFiles\HTTPERR') | Select-Object -Unique
$totalHits = 0
foreach ($d in $logDirs) {
    if (-not (Test-Path -LiteralPath $d)) { continue }
    $files = @(Get-ChildItem -LiteralPath $d -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })
    $hits = 0
    foreach ($f in $files) {
        foreach ($k in $patterns.Keys) {
            $m = @(Select-String -LiteralPath $f.FullName -Pattern $patterns[$k] -ErrorAction SilentlyContinue)
            foreach ($line in $m) {
                $hits++; $totalHits++
                if ($totalHits -le $MaxLogHitsShown) { Bad "$k  ($($f.Name):$($line.LineNumber))"; Info ($line.Line.Substring(0, [Math]::Min(300, $line.Line.Length))) }
            }
        }
    }
    if ($files.Count -eq 0) { Info "$d has no logs written since $($Since.ToString('d MMM'))" }
    elseif ($hits -eq 0) { Good "$d : $($files.Count) log file(s), no matches" }
}
if ($totalHits -gt $MaxLogHitsShown) { Warn "$totalHits matches in all; showing the first $MaxLogHitsShown. Raise -MaxLogHitsShown to see more." }
if (-not (Test-Path -LiteralPath (Join-Path $env:windir 'System32\LogFiles\HTTPERR'))) { Info 'No HTTPERR folder found. HTTP.sys rejects many malformed requests before IIS logs them.' }

# ------------------------------------------------------------------ 5. Events
Head "5. Events: w3wp.exe children since $($Since.ToString('d MMM yyyy')); the stager and script blocks since $($LoaderSince.ToString('d MMM yyyy'))"
$children = 'cmd.exe|powershell.exe|pwsh.exe|whoami.exe|hostname.exe|ipconfig.exe|tasklist.exe|netstat.exe|net.exe|net1.exe|route.exe|certutil.exe|systeminfo.exe|nltest.exe|findstr.exe|sqlps.exe'
$found = 0
$stagerHits = 0
# Bitdefender and Rapid7: the stager's script name, its PowerShell switches, and its encoded opening ("<# Validate cluster")
$stager = 'Wmdrb|-OutPutFormat\s+Text\s+-Encod|PAAjACAAVgBhAGwAaQBkAGEAdABlACAAYwBsAHUAcwB0AGUAcgAg'
# Huntress's second update: tools seen after exploitation, from any parent
$later = 'Invoke-ConPtyShell|\\Temp\\svchost\.exe|nm-helper\.exe|\\Temp\\KB\d+\.tmp'
$start = @($Since, $LoaderSince) | Sort-Object | Select-Object -First 1
$sources = @(
    @{ Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Child = 'NewProcessName'; Cmd = 'CommandLine' },
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Child = 'Image'; Cmd = 'CommandLine' }
)
foreach ($src in $sources) {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $src.Log; Id = $src.Id; StartTime = $start } -ErrorAction Stop)
    } catch {
        if ($_.Exception.Message -match 'No events were found') { Info "$($src.Log) $($src.Id): no events since $($Since.ToString('d MMM'))" }
        else { Info "$($src.Log) $($src.Id): not available ($($_.Exception.Message.Trim()))" }
        continue
    }
    $vbc = 0
    foreach ($e in $ev) {
        $data = @{}
        foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $data[$n.Name] = $n.'#text' }
        if ([string]$data[$src.Cmd] -match $stager) {
            $stagerHits++
            if ($stagerHits -le 25) { Bad "$($e.TimeCreated)  Cobalt Strike stager (Bitdefender, Rapid7), started by $(Split-Path -Leaf ([string]$data[$src.Parent])): $($data[$src.Cmd])" }
            continue
        }
        if (([string]$data[$src.Cmd] + ' ' + [string]$data[$src.Child]) -match $later) {
            $stagerHits++
            if ($stagerHits -le 25) { Bad "$($e.TimeCreated)  tool from Huntress's second update ('$($Matches[0])'), started by $(Split-Path -Leaf ([string]$data[$src.Parent])): $($data[$src.Cmd])" }
            continue
        }
        if ($e.TimeCreated -lt $Since) { continue }
        if ($data[$src.Parent] -notmatch '\\w3wp\.exe$') { continue }
        $child = Split-Path -Leaf ([string]$data[$src.Child])
        if ($child -ieq 'vbc.exe') { $vbc++; continue }
        if ($child -imatch "^($children)$") {
            $found++
            if ($found -le 25) { Bad "$($e.TimeCreated)  w3wp.exe -> $child  $($data[$src.Cmd])" }
        }
    }
    if ($vbc) { Warn "$($src.Log): w3wp.exe started vbc.exe $vbc time(s). Huntress saw two per exploit compile; a VB.NET site compiling pages does it too." }
}
if ($found -eq 0) { Good 'No shells or discovery tools started by w3wp.exe in the events available. Check your EDR too: process auditing is often off.' }
elseif ($found -gt 25) { Warn "$found in all; showing the first 25." }
if ($stagerHits -eq 0) { Good "No stager or later-tool command lines in process events since $($LoaderSince.ToString('d MMM'))" }
elseif ($stagerHits -gt 25) { Warn "$stagerHits stager events in all; showing the first 25." }

# PowerShell script block logging (4104) records the script even when it runs only in memory.
$sbHits = 0
$sbWarn = 0
try {
    $sb = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $start } -ErrorAction Stop)
    foreach ($e in $sb) {
        $msg = [string]$e.Message
        if ($msg -match 'Wmdrb|AmsiUtils|amsiInitFailed|AmsiScanBuffer|Invoke-ConPtyShell') {
            $sbHits++
            if ($sbHits -le 25) { Bad "$($e.TimeCreated)  script block with '$($Matches[0])' (stager name or AMSI tampering), event record $($e.RecordId)" }
        } elseif ($msg -match '<# Validate cluster') {
            $sbWarn++
            if ($sbWarn -le 25) { Warn "$($e.TimeCreated)  script block starting '<# Validate cluster', the stager's opening comment. Failover-cluster admin scripts can match; check it. Event record $($e.RecordId)" }
        }
    }
    if ($sbHits + $sbWarn -eq 0) { Good "No matching PowerShell script blocks in $($sb.Count) event(s) since $($start.ToString('d MMM'))" }
} catch {
    if ($_.Exception.Message -match 'No events were found') { Info 'PowerShell 4104: no script block events. Script block logging may be off; turn it on.' }
    else { Info "PowerShell 4104: not available ($($_.Exception.Message.Trim()))" }
}

# ------------------------------------------------------------------ 6. Persistence
Head "6. Persistence: new accounts, scheduled tasks and services since $($Since.ToString('d MMM yyyy'))"
Info 'Bitdefender says to check these after exploitation. Not every entry is bad: confirm each one is yours.'
$persist = 0
foreach ($q in @(
        @{ Log = 'Security'; Id = 4720; What = 'local account created'; Fields = 'TargetUserName', 'SubjectUserName' },
        @{ Log = 'Security'; Id = 4698; What = 'scheduled task created'; Fields = 'TaskName', 'SubjectUserName' },
        @{ Log = 'System'; Id = 7045; What = 'service installed'; Fields = 'ServiceName', 'ImagePath', 'AccountName' })) {
    try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $q.Log; Id = $q.Id; StartTime = $Since } -ErrorAction Stop) }
    catch {
        if ($_.Exception.Message -notmatch 'No events were found') { Info "$($q.Log) $($q.Id): not available ($($_.Exception.Message.Trim()))" }
        continue
    }
    foreach ($e in $ev) {
        $data = @{}
        foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $data[$n.Name] = $n.'#text' }
        $persist++
        if ($persist -le 25) { Warn "$($e.TimeCreated)  $($q.What): $(($q.Fields | ForEach-Object { "$_=$($data[$_])" }) -join '  ')" }
    }
}
if ($persist -eq 0) { Good 'No new local accounts, scheduled tasks or services recorded. 4698 needs "Audit Other Object Access Events" turned on.' }
elseif ($persist -gt 25) { Warn "$persist in all; showing the first 25." }

# ------------------------------------------------------------------ 7. Live
Head '7. Live: connections and processes right now'
$liveBad = 0
$iocHostIps = '38.33.129.162', '38.33.135.99', '212.83.162.37', '149.104.111.71', '129.226.91.205', '38.102.85.181', '45.39.198.18'
function Test-PublicIP([string]$ip) {
    if ($ip -match '^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0$|::1?$|fe80:|fc|fd)') { return $false }
    return $ip -match '^\d+\.\d+\.\d+\.\d+$|:'
}
$procs = @{}
foreach ($pr in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) { $procs[[int]$pr.ProcessId] = $pr }
foreach ($c in @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $_.State -in 'Established', 'SynSent' })) {
    $pn = if ($procs.ContainsKey([int]$c.OwningProcess)) { $procs[[int]$c.OwningProcess].Name } else { "PID $($c.OwningProcess)" }
    $why = $null
    if ($c.RemoteAddress -like '38.33.137.*' -or $c.RemoteAddress -in $iocHostIps) { $why = 'a published payload, shell or Cobalt Strike server' }
    elseif ($c.RemoteAddress -eq '169.254.169.254' -and $pn -match '^(w3wp|cmd|powershell|pwsh|curl)\.exe$') {
        Warn "$pn -> 169.254.169.254: the cloud metadata service. Huntress saw attackers ask it for credentials; sites that use a managed identity do this by design."
    }
    elseif ($c.RemotePort -eq 21053) { $why = 'port 21053, the Cobalt Strike port' }
    elseif ($c.RemotePort -eq 4999 -and $pn -match '^(powershell|pwsh|sqlps)\.exe$') { $why = 'PowerShell on port 4999' }
    elseif ($pn -ieq 'werfault.exe' -and (Test-PublicIP $c.RemoteAddress)) { $why = 'werfault.exe talking to the internet, where Rapid7 says the beacon runs' }
    if ($why) { $liveBad++; Bad "$pn -> $($c.RemoteAddress):$($c.RemotePort) ($($c.State)): $why" }
}
$services = ($procs.Values | Where-Object { $_.Name -ieq 'services.exe' } | Select-Object -First 1).ProcessId
foreach ($pr in $procs.Values) {
    if ($pr.ExecutablePath -match '\\Windows\\Temp\\(svchost|nm-helper)\.exe$') {
        $liveBad++; Bad "$($pr.ExecutablePath) is running (PID $($pr.ProcessId)): Huntress saw a cryptominer under this name. $($pr.CommandLine)"
        continue
    }
    if ($pr.Name -ieq 'svchost.exe' -and $pr.CommandLine -match '-k\s+wksvc' -and $pr.ParentProcessId -ne $services) {
        $liveBad++; Bad "svchost.exe -k wksvc (PID $($pr.ProcessId)) started by $(if ($procs.ContainsKey([int]$pr.ParentProcessId)) { $procs[[int]$pr.ParentProcessId].Name } else { "PID $($pr.ParentProcessId)" }), not services.exe: the beacon's 32-bit host"
    } elseif ($pr.Name -ieq 'svchost.exe' -and $pr.ExecutablePath -match '\\SysWOW64\\') {
        Warn "svchost.exe running from SysWOW64 (PID $($pr.ProcessId)): $($pr.CommandLine). Rapid7's beacon uses that path."
    } elseif ($pr.Name -ieq 'werfault.exe' -and $pr.CreationDate -and $pr.CreationDate -lt (Get-Date).AddMinutes(-10)) {
        Warn "werfault.exe (PID $($pr.ProcessId)) has been running since $($pr.CreationDate). Error reporting rarely runs that long; the beacon can hide in it. Command line: $($pr.CommandLine)"
    }
}
if ($liveBad -eq 0) { Good 'No connections to the published servers or ports, and no beacon-shaped processes, right now. A beacon that sleeps between check-ins can be missed: run this again later.' }

# ------------------------------------------------------------------ summary
Head 'Summary'
if ($unpatched) { Bad "$unpatched System.Web.dll file(s) below the fixed build: install the December 2026 .NET Framework update and restart." }
if ($totalHits -or $found -or $oFiles.Count -or $payloads.Count -or $stagerHits -or $sbHits -or $liveBad) { Bad 'Signs of exploitation. Treat the server as compromised: isolate it, keep the logs and o_ files, rotate secrets, regenerate machine keys (Rapid7 saw them stolen), and consider a rebuild.' }
if ($problems.Count) { Warn "$($problems.Count) check(s) could not run fully:"; $problems | ForEach-Object { Info $_ } }
Info 'Also install the December cumulative update for Windows: it fixes the separate HTTP.sys flaw CVE-2026-145705 ("iis2bleed").'
