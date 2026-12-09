<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) host check: patch state, legacy path handling,
  and the published signs of exploitation. Read-only; changes nothing.

.DESCRIPTION
  Five checks, each reported separately:
    1. Patch   - the December 2026 .NET Framework update (Microsoft's KB list) and
                 System.Web.dll builds against Microsoft's fixed build numbers.
    2. Config  - sites that use legacy path handling, which the public exploits rely on.
    3. Files   - output files and tools named in Huntress's and Field Effect's reports,
                 and recently changed .aspx/.ashx/.asmx/.config files in each site.
    4. Logs    - IIS (W3C) and HTTP.sys (HTTPERR) logs since 8 Dec 2026, matched against
                 Huntress's published request patterns.
    5. Events  - process creation events (Security 4688 and Sysmon 1) where w3wp.exe
                 started a shell or a discovery tool.
  A clean result is not proof of a clean server: logs roll over, auditing may be off,
  and Field Effect has seen payloads that run only in memory.

.PARAMETER Since
  Start of the window for files, logs and events. Default: 8 Dec 2026, the patch date.

.NOTES
  Run elevated, in Windows PowerShell 5.1 or PowerShell 7, on each IIS server.
  Source: https://zevaryx.github.io/cybersec-hub/news/breaking/nemesiis/
  Patterns: Huntress (9 Dec 2026), Field Effect (9 Dec 2026). Fixed builds: Microsoft's
  Security Update Guide for CVE-2026-142748, revision 2 (9 Dec 2026).
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-08',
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
Info 'Patterns from Huntress''s IoC table, widened to match URL-encoded HTTPERR lines. IIS logs spaces as +. Status codes do not tell you whether an attempt worked.'
$patterns = [ordered]@{
    'exploit path start (/: then a curly quote and ,1)' = '/:(\u201D|%E2%80%9D|\u00E2\u20AC.?),1\)'
    'VB initializer and Response object'              = 'Shared(?:[+\s]|%20)Sub(?:[+\s]|%20)New.*HttpContext\.Current\.Response'
    'payload wrapper tail'                            = 'Sub(?:[+\s]|%20)R\(__ctrl\)(?:[+\s]|%20|%E2%80%A8)(?:#|%23)Const(?:[+\s]|%20)P=1(?:[+\s]|%20|%E2%80%A8)(?:#|%23)EndIf'
    'dot segments to the WinSxS WebAdmin page'        = '(/\.\.\.){7,8}/Windows/WinSxS/[^/]*aspnet_webadmin_b03f5f7f11d50a3a[^/]*/default\.aspx'
    'read-back of an o_ output file'                  = 'o_[a-z0-9]{6}\.txt'
    'NEMESIIS-RCE marker'                             = 'NEMESIIS-RCE'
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
Head "5. Events: w3wp.exe starting shells or discovery tools since $($Since.ToString('d MMM yyyy'))"
$children = 'cmd.exe|powershell.exe|pwsh.exe|whoami.exe|hostname.exe|ipconfig.exe|tasklist.exe|netstat.exe|net.exe|net1.exe|route.exe|certutil.exe|systeminfo.exe|nltest.exe|findstr.exe'
$found = 0
$sources = @(
    @{ Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Child = 'NewProcessName'; Cmd = 'CommandLine' },
    @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Child = 'Image'; Cmd = 'CommandLine' }
)
foreach ($src in $sources) {
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $src.Log; Id = $src.Id; StartTime = $Since } -ErrorAction Stop)
    } catch {
        if ($_.Exception.Message -match 'No events were found') { Info "$($src.Log) $($src.Id): no events since $($Since.ToString('d MMM'))" }
        else { Info "$($src.Log) $($src.Id): not available ($($_.Exception.Message.Trim()))" }
        continue
    }
    $vbc = 0
    foreach ($e in $ev) {
        $data = @{}
        foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $data[$n.Name] = $n.'#text' }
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

# ------------------------------------------------------------------ summary
Head 'Summary'
if ($unpatched) { Bad "$unpatched System.Web.dll file(s) below the fixed build: install the December 2026 .NET Framework update and restart." }
if ($totalHits -or $found -or $oFiles.Count) { Bad 'Signs of exploitation. Treat the server as compromised: isolate it, keep the logs and o_ files, rotate secrets and machine keys, and consider a rebuild.' }
if ($problems.Count) { Warn "$($problems.Count) check(s) could not run fully:"; $problems | ForEach-Object { Info $_ } }
Info 'Also install the December cumulative update for Windows: it fixes the separate HTTP.sys flaw CVE-2026-145705 ("iis2bleed").'
