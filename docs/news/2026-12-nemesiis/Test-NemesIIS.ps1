<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) host check: patch state, legacy path handling,
  and the published signs of exploitation. Read-only; changes nothing.

.DESCRIPTION
  Seven checks, each reported separately:
    1. Patch   - the December 2026 .NET Framework update (Microsoft's KB list) and
                 System.Web.dll builds against Microsoft's fixed build numbers; then the
                 10 Dec out-of-band Windows update for the second exploited IIS flaw,
                 CVE-2026-105519 (KB list and the OS build against Microsoft's fixed builds).
    2. Config  - sites that use legacy path handling, which the public NemesIIS exploits
                 rely on, and sites that use ASP.NET Forms authentication with access
                 rules in web.config, which CVE-2026-105519 needs.
    3. Files   - output files, tools and payloads named in Huntress's, Field Effect's,
                 Bitdefender's and Rapid7's reports (including the Mallox ransomware,
                 the security-tool killer, the Python implant and their hashes), web
                 shell names (_vti_??????.aspx, w????????.aspx), ASP.NET auto-generated
                 machine keys, and recently changed .aspx/.ashx/.asmx/.config files.
    4. Logs    - IIS (W3C) and HTTP.sys (HTTPERR) logs since 8 Dec 2026, matched against
                 Huntress's published request patterns.
    5. Events  - process creation events (Security 4688 and Sysmon 1) where w3wp.exe
                 started a shell or a discovery tool, the Cobalt Strike stager from ANY
                 parent since -LoaderSince (Bitdefender saw it on SQL Servers without IIS
                 from late November), and PowerShell script blocks (4104) with the
                 stager's markers or AMSI tampering.
    6. Persistence - the published scheduled tasks, Run values and Defender exclusion,
                 then new local accounts (4720), scheduled tasks (4698) and services
                 (7045) since -Since, for you to review. Also whether Field Effect's
                 event 4663 detection is set up, and any hits.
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
  Source: https://zevaryx.github.io/cybersec-hub/news/2026-12-nemesiis/
  Patterns: Huntress (through Update 6 of 10 Dec, its machine-key guidance and its indicator file), Field Effect (through Update 6,
  10 Dec), Bitdefender and Rapid7 (9 Dec 2026). Fixed builds: Microsoft's Security Update Guide for
  CVE-2026-142748, revision 2.1 (9 Dec 2026), and CVE-2026-105519, revision 1 (10 Dec 2026).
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

# ------------------------------------------------------------------ 1b. Out-of-band update
Head '1b. Patch: 10 Dec 2026 out-of-band Windows update (CVE-2026-105519)'
Info 'A second exploited IIS flaw, patched in the Windows update, not the .NET one. Install both, then restart.'
# KBs and fixed builds from Microsoft's Security Update Guide for CVE-2026-105519 (revision 1, 10 Dec 2026).
# KB5143587 and KB5143588 are the Hotpatch versions, with lower build numbers than the regular update.
$oobKbs = 'KB5143578','KB5143579','KB5143580','KB5143581','KB5143582','KB5143583','KB5143584','KB5143587','KB5143588'
try {
    $hot2 = @(Get-HotFix | Where-Object { $oobKbs -contains $_.HotFixID })
    if ($hot2.Count) { foreach ($h in $hot2) { Good "Installed: $($h.HotFixID) ($($h.InstalledOn))" } }
    else { Info 'None of the out-of-band KBs show in Get-HotFix (a later cumulative update replaces them). Checking the build instead.' }
} catch { Note "Get-HotFix failed: $($_.Exception.Message)" }
$ubr = $null
try { $ubr = [int](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).UBR } catch { Note 'Could not read the OS revision (UBR) from the registry' }
$isServer = $os.ProductType -ne 1
# OS build -> @(regular fixed revision, Hotpatch fixed revision or $null)
$oobFixed = @{ 14393 = @(9784, $null); 17763 = @(9625, $null); 19044 = @(7943, $null); 19045 = @(7943, $null)
               20348 = @(6019, $null); 26200 = @(10251, 10187); 26300 = @(10251, 10187); 28000 = @(3782, $null) }
if ($isServer) { $oobFixed[26100] = @(34034, 33922) } else { $oobFixed[26100] = @(10251, 10187) }   # Server 2025 and Windows 11 24H2 share build 26100
$oobUnpatched = $false
if ($build -le 9600) {
    Bad 'Windows Server 2012 / 2012 R2: Microsoft lists no fix for CVE-2026-105519 either.'
    $oobUnpatched = $true
} elseif (-not $oobFixed.ContainsKey($build)) {
    Warn "Build $build isn't in Microsoft's table for CVE-2026-105519. Check the Security Update Guide."
} elseif ($null -ne $ubr) {
    $fix = $oobFixed[$build]
    if ($ubr -ge $fix[0]) { Good "OS build $build.$ubr (fixed build $build.$($fix[0]))" }
    elseif ($fix[1] -and $ubr -ge $fix[1]) { Warn "OS build $build.$ubr is fixed only if this machine gets Hotpatch updates (Hotpatch fixed build $build.$($fix[1]); regular $build.$($fix[0])). Confirm KB5143587 or KB5143588 is installed." }
    else { Bad "OS build $build.$ubr is below the fixed build $build.$($fix[0]): install the out-of-band update and restart."; $oobUnpatched = $true }
}
if ($pending) { Bad 'A restart is pending. Microsoft: "You are not protected until the restart is complete."' }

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
        # CVE-2026-105519 needs ASP.NET Forms authentication plus access rules set in configuration (Microsoft's FAQ).
        if ([string]$x.configuration.'system.web'.authentication.mode -eq 'Forms') {
            $ruleFiles = New-Object System.Collections.Generic.List[string]
            $hasRules = { param([xml]$c) [bool](@($c.configuration.'system.web'.authorization) + @($c.configuration.location | ForEach-Object { $_.'system.web'.authorization }) | Where-Object { $_ -and $_.deny }) }
            if (& $hasRules $x) { $ruleFiles.Add($wc) }
            foreach ($sub in @(Get-ChildItem -LiteralPath $root -Recurse -Depth 6 -Filter 'web.config' -File -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $wc } | Select-Object -First 200)) {
                try { [xml]$sx = Get-Content -LiteralPath $sub.FullName -Raw; if (& $hasRules $sx) { $ruleFiles.Add($sub.FullName) } } catch { }
            }
            if ($ruleFiles.Count) {
                Warn "[$($s.Name)] uses Forms authentication with access rules in web.config: the setup CVE-2026-105519 needs. Patch this server first."
                $ruleFiles | Select-Object -First 5 | ForEach-Object { Info "deny rules in $_" }
            } else { Info "[$($s.Name)] uses Forms authentication; no <deny> rules found in its web.config files" }
        }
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
    'F004643FE2538EAE4051661E0A567498D46C81C934BF0E0A8EA2ED454E39CC41' = 'TDGate nw.exe (Field Effect, Huntress)'
    '848B00A1917641C94C516F7DF6F76CD15430067227FDCB8DBEFB75645C8F2259' = 'cve.exe (Field Effect)'
    '64E12790CE9C2034A88F5AB07BBCE5FF7F44A0709E06B908A52DF239B0AB8CDB' = 'side-loaded WINMM.dll (Field Effect)'
    'A976F0D51770B827DC18A34203D5553D09C95834183E8A614B648CE5F8963E01' = 'config_oegzvp.tmp (Field Effect)'
    '0D3F761873A729132988C52770E8AA379724E582BF37FC917C07E05BED1A7FA3' = 'miner config tesst.json (Huntress)'
    '1A7E72BA208A6BF250530FF5B7796FDA7AA23FB7DB9DDCDE0F894675B48529C0' = 'recovery-stage.ps1 (Huntress)'
    '1E2D3265E4B6EB47F79A5B0AA7C81E809ACE78F302B328054DCE44BE4E11E96' = 'Administrator_svc.ps1 (Huntress)'
    '29034AFDC04C9BA19B0C14C4F62AC3ADECEBD161366F4DCB511F170B47BC4FAA' = 'netsrv.exe miner (Huntress)'
    '30F1D6969E87AFD2412BE26DCD1BF2327345A76F718C40BDDD5691F6123D28A2' = 'netsrv.exe miner (Huntress)'
    '3759C83512FB5E5012177285393A5DDCC3B221CA426373DA997D5DD7DC029ADB' = 'miner install script (Huntress)'
    '5CA0E85CCAE777EE3E0FFCF3588BC7FE03229753F4E9E49331426EF7A28C1257' = 'file from the NukeRAT host (Huntress)'
    '7AE476E5512CFC5A1B8E43047FFD4E9D04B0E5D4BA80DB5E1C0F3C99F655EBFE' = 'FinalNimAgent.exe (Huntress)'
    '904F2BA6D5A4D7D1987170F87D21B6D8C2CB32DC17BB2A3576E168EA2FD6DBB9' = 'EfsRuntime.cs.gz (Huntress)'
    '90A17FD47FE1042CD86AE32FBA8D9A5CCDEF6162578D9C384FE534112700FB64' = 'Invoke-ConPtyShell.ps1 (Huntress)'
    '92E0EF107B8F1091B57D552075417D246CB2ECE5ABEF48C85DA58D63C4BB7BBD' = 'TDGate loader script (Field Effect, Huntress)'
    '99D8CAC47B4375CC521D625FDBB3EF80DD735FB0B698C79B5D43DAC1FB974820' = 'ASPX web shell (Huntress)'
    '9A8E9D587B570D4074F1C8317B163AA8D0C566EFD88F294D9D85BC7776352A28' = 'GodPotato (Huntress)'
    '3203FBA3BB9AAE8E212B10DD67E6B03F1643CA4B27E6D4D16218A8F741AE0F3A' = 'w<8 hex>.aspx web shell (Field Effect)'
    '8C73AD1D52BC67B0FCB4B9A1B1B29EA242BA3FC8EFBE3E89230D9E106DA33863' = 'installer i.bat (Guardz)'
    'BFB26C32A47B6DDD438B9073067353A3B7DC8083402E7CB5B2330FF89FDE023D' = 'file.exe shellcode loader (Bitdefender)'
    '9B37D451A5FF56A337A5398713326E98B07F70C672E3A1FD642DFC68A016D97B' = 'Rust miner dropper (Huntress)'
    'A07B4C8CB8C9703EA2A93E02F8E37C18B2C1DED8A01C35061ABC8AAFD6749636' = 'payload (Huntress)'
    'A50D9954C0A50E5804065A8165B18571048160200249766BFA2F75D03C8CB6D0' = 'svchost.exe malware (Huntress)'
    '241E5259CE7F12E1B92D8CD6C60496DDD027BBB089955830415A561A1BB1119F' = 'TdAgent nw2.exe (Arctic Wolf)'
    '02C0FD66BEFA3EF31122FA7DCECF43510C1F067E93E43A0427EF98A72BCDECB0' = 'default_jsbg.ashx web shell (Field Effect)'
    '27B17A1EBE7CE651ECE0CB3A4992C8E696E0D83703613ADB97F9B1446BD65768' = 'GodPotato grs.exe (Cynet)'
    '65FD3E98119CDBBC9D47E6C521E35F3F382FADAD31A3053BC019BDBF57AD687A' = 'nms_stage.exe (Huntress)'
    '958313A5D79F9746DFC993F86B27F14A5B1AFDE8828C4CE6B1A250317EB2A93E' = 'v8agent.exe FleetAgent (Cynet)'
    'CE86B976FF582588A6F1E87B7F12C250B8952BB1954309A252CB1C1F0DC41D3B' = 'Miner before Weaxor (Sophos)'
    '651C19579D6448C72974C71E595FD5053E633A4FBD2CF03D8F6EB1814C51CC08' = 'Sorry payload.dat (Sophos)'
    'F7AD94DD80C54168EB486024DD143143543C0E930E4D6789D37B49C3D4088579' = 'avkiller_2d.zip (Blackpoint, via Field Effect)'
    '1124FD548BB00538FFC65F1F4C90BBF61ADEE6F029ABB3190B52A507576FB943' = 'v.exe, saved from VMware.exe (Bitdefender)'
    'D245E274640E14121FED06AE492CAE09832A07CF156DEB44690796F75E37BA08' = 'Chrome-1 miner loader (Bitdefender)'
    '30D8A30A0A9606CF7B4813EED6ED7F7E031B899718F608194A0A90364CAEFF8F' = 'Chrome-2.exe (Lupovis)'
    '5305D8D3EE9AA4B136662A890C3D9B723D5FD35355BADB4A32ADB7411425CEA1' = 'Sorry MSBuild project.xml (Sophos)'
    '942643275489F23ECA31386CDC522F5DC50FBA562FF2D1A04B374B04CCF0DCEA' = 'Sorry MSBuild project.xml (Sophos)'
    'C172CB49D6D903249D222772F912ABE5B8F0334D402EB0A7F8011AD4C949A7FE' = 'Sorry ransom note README.md (Unit 42)'
    'C41C842D9797EFA7F26197B5C878F4EAAD740F32EC482C0822578A3B8F36C112' = 'Blockchain-C2 backdoor (msedge.exe, svchost.exe) (Datadog)'
    'BA135902EAB767B17147F7B6352FEBB81EA40B624B1E7D89D82A86CB29A89F25' = 'Blockchain-C2 backdoor, later version (Datadog)'
    '3942C2478E7505D4BF14CBD6D7950AE80ECA21D4E074137FA564F769993391EC' = 'Blockchain-C2 backdoor, later version (Datadog)'
    '304C528554CBE9DC262DD40CD8D1C8AEAA7FCFC748F456EA5DD86F13E7C91DD1' = 'Go backdoor 1.exe / windows-check-tools.exe (Datadog)'
    'B67E9477A0ABEBE0D9EAFDB295C6F085DD8F003F368C138E5529F9E3E728EC6A' = 'Miner installer install-1.bat (Datadog)'
    '3268F269371A81DBDCE8C4EEDFFD8817C1EC2EADEC9BA4AB043CB779C2F8A5D2' = 'SweetPotato (s.exe) (Datadog)'
    '1F9C4147E4F47EFD381759BED6B84B9D058936A0E2D07846F3264837CC1D5B0F' = 'Miner dropper jer1.exe (Datadog)'
    '66B1BB67E80B9DB55F091D56F42C6E4B3C6886E928CB12A9E1F98730756C1C3A' = 'webshell.asp (Datadog)'
    '1F017B6C26FFC10FC4DBA80FD1156573D280C58BCB1F618A47A5F5C4B6EEE6E2' = 'Meterpreter DLL (Datadog)'
    '86C594CADD28BAE02A1E24E70B1DE54E0858CD0CDC6F54047FBA80A5924ED60B' = 'EfsPotato (SOCRadar)'
    '8524FBC0D73E711E69D60C64F1F1B7BEF35C986705880643DD4D5E17779E586D' = 'ps64.exe (SOCRadar)'
    'BE02AD3F4D5A213A1E081ED5760CC0F062DC1CD60D259C45CDE1B02F3D934BF4' = 'psp2.bin (SOCRadar)'
    'E899643CEFEFA49C8F330231789A5372E4A0DF767F4D080D00B6FDBE2DF5A85F' = 'PrintSpoofer build (SOCRadar)'
    '95B115038DEBCFF42C6FE6CF1A89E4072B3E03F360EF62460CFFCF7F5F4BDDA7' = 'pnp46.exe (SOCRadar)'
    '162E733B7FAACDDEB01319AD7A35C05ACA5954A2832E1B23AAD39EC49F6138B2' = 'i4610_pnp.dll (SOCRadar)'
    '00F186EE65275A66CD079F4E887F557BEDEE2898CC7EFC5840C62F7BD077557C' = 'CoercedPotato (SOCRadar)'
    '5291C6505D50E3D5797084929F250ADDDCC36F926BBE1BCF56AF46C3BDAE513C' = 'mrsx.exe (SOCRadar)'
    '32265DBA6092B3A07215CF747B4B74B5102C71121DBC517B536D1C8A2DC6E067' = 'd.exe (SOCRadar)'
    'FEDDB10673B1A06B53DE61FD871C66F13B199244AD3A58686A4D834674837838' = 'payload.ps1 (SOCRadar)'
    'F55DA5A1644F748D0FE6B7EE101A81DF3F6C061A6E45D887A31F0A33B3B2CB79' = 'sync_status.exe (SOCRadar)'
    '0B197845E99680FEA65F703410A63B44DFEE66341CA3EE240127F6D6CE27C2DC' = 's5b.dll / nso_s5b.dll (SOCRadar)'
    '768C0CDBDEB30C0A261EABEE8286FC673A6852D18AC920BC77B0EBA2C54E5075' = 's.dll (SOCRadar)'
    '9BBE13477917DE0D3DCC1DF205F8B0E02DC718C352535782AB0EFF4E4CAD5364' = 'nso_s2.dll (SOCRadar)'
    '9448ECDF33EE8EEC45A7F9B77419D33FC26BEDE73A0E91202767F4968584E6DD' = 'nso_s4.dll (SOCRadar)'
    '8F5017D7EF7275B104EB17FEB92A83B93CA3FB2288541E4489FA8E03211C12E7' = 'nso_s5.dll (SOCRadar)'
    'BC732CE1F66A627DC1F8C65E31E5BB032986694938A312171DE3A1594AF3246C' = 'cs26.exe (SOCRadar)'
    'E6C868B117119C29BEB7D369093F8EE9690EFACBA12A8F666CDC139CA757EF9C' = 'gh/x.bin (SOCRadar)'
    '9E684735A1345C850383ABFAFD7856D76AE00B0CC115B54E0E6A712A39BC41AB' = 'vcshell.jsp (vCenter) (SOCRadar)'
    '0736C6871A9076B9EFEDB334FB7786AA34CB0D598667703E3FE680C21E30B925' = 'XMRig saved as C:\Windows\Temp\svchost.exe (HoneyLabs)'
    'AD90A97CA1A0E3DBD12FB7EF43447904982168FC577DBC08FA466FABE97CFE17' = 'IIS backdoor module WebGrease.Ext.dll (HoneyLabs)'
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
# Arctic Wolf: a copy of PowerShell in ProgramData, a file left after the fake svchost.exe runs, discovery output in the
# default web root, and svchost.exe dropped under %TEMP%\mjPPoTab or %TEMP%\wiLpaAn7. The worker's %TEMP% depends on the
# pool identity, so look in Windows\Temp and in every profile's Temp.
$awFiles = @(foreach ($f in (Join-Path $env:ProgramData 'pwsh.exe'), (Join-Path $temp '.X83d322-u'),
        (Join-Path $env:SystemDrive 'inetpub\wwwroot\r399db.txt')) { if (Test-Path -LiteralPath $f) { Get-Item -LiteralPath $f -Force } })
$tempDirs = @($temp) + @(Get-ChildItem -Path (Join-Path $env:SystemDrive 'Users\*\AppData\Local\Temp'), (Join-Path $env:windir 'ServiceProfiles\*\AppData\Local\Temp') -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
foreach ($t in $tempDirs) { foreach ($n in 'mjPPoTab', 'wiLpaAn7') { $f = Join-Path $t "$n\svchost.exe"; if (Test-Path -LiteralPath $f) { $awFiles += Get-Item -LiteralPath $f -Force } } }
foreach ($a in $awFiles) { Bad "$($a.FullName)  $($a.LastWriteTime): a file name from Arctic Wolf's report" }
$payloads += $awFiles
if (-not $awFiles.Count) { Good 'None of Arctic Wolf''s file names (ProgramData\pwsh.exe, Temp\.X83d322-u, wwwroot\r399db.txt, Temp\mjPPoTab or wiLpaAn7\svchost.exe)' }
# Bitdefender (10 Dec update) and Kaseya: newer stager script, download targets and web shell staging; cve.exe rebuilt from Base64 pieces
$bkFiles = @(foreach ($f in (Join-Path $temp 'b.dat'), (Join-Path $env:ProgramData 'WinHost\winhost.exe'), (Join-Path $env:PUBLIC 'updater.exe'),
        (Join-Path $env:PUBLIC 'client.exe'), (Join-Path $env:PUBLIC 'ws.b64'), (Join-Path $env:PUBLIC 'pot.ps1')) { if (Test-Path -LiteralPath $f) { Get-Item -LiteralPath $f -Force } })
foreach ($t in $tempDirs) { $bkFiles += @(Get-ChildItem -LiteralPath $t -File -Force -Filter 'cve.exe_*.b64' -ErrorAction SilentlyContinue) }
# Field Effect (11 Dec) and Guardz: lib_ web shell staging, nms output, an executable uploaded in pieces, the installer, and Guardz's miner paths
foreach ($t in $tempDirs) { $bkFiles += @(Get-ChildItem -LiteralPath $t -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(lib_\w+\.b64|nms\d{6}\.txt|svchost\.exe_\d\.b64|i\.bat)$' }) }
$psSys = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.sys'
if (Test-Path -LiteralPath $psSys) { $bkFiles += Get-Item -LiteralPath $psSys -Force }
$minerDir = Join-Path $env:ProgramData 'MinerMonitor'
if (Test-Path -LiteralPath $minerDir) { Bad "$minerDir exists: Guardz saw a miner archive staged under it"; $bkFiles += @(Get-ChildItem -LiteralPath $minerDir -Recurse -File -Force -ErrorAction SilentlyContinue) }
foreach ($b in $bkFiles) { Bad "$($b.FullName)  $($b.LastWriteTime): a file name from Bitdefender's, Kaseya's, Field Effect's or Guardz's report" }
$payloads += $bkFiles
if (-not $bkFiles.Count) { Good 'None of Bitdefender''s, Kaseya''s, Field Effect''s or Guardz''s newer file names (Temp\b.dat, ProgramData\WinHost\winhost.exe, Public\updater.exe, client.exe, ws.b64, pot.ps1, cve.exe_N.b64, lib_*.b64, nms######.txt, svchost.exe_N.b64, Temp\i.bat, ProgramData\MinerMonitor, powershell.sys)' }
# Arctic Wolf: the worker writes the exploit's code as App_Web_*.vb under Temporary ASP.NET Files before compiling it.
# Sites written in VB.NET do this too, so this is a count to compare with what you expect, not a verdict.
$vbSrc = @(Get-ChildItem -Path (Join-Path $env:windir 'Microsoft.NET\Framework*\v*\Temporary ASP.NET Files') -Recurse -File -Force -Filter 'App_Web_*.vb' -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -ge $Since })
if ($vbSrc.Count) {
    Warn "$($vbSrc.Count) App_Web_*.vb source file(s) written since $($Since.ToString('d MMM')). Every working exploit compiles VB.NET; so do sites written in VB.NET. If none of your sites use VB, treat these as exploitation and read them:"
    $vbSrc | Sort-Object LastWriteTime | Select-Object -First 15 | ForEach-Object { Info "$($_.LastWriteTime)  $($_.FullName)" }
} else { Good "No App_Web_*.vb files written since $($Since.ToString('d MMM')) (the source ASP.NET compiles; a working exploit leaves one)" }
foreach ($c in 'C:\cygwin', 'C:\cygwin64') {
    if (Test-Path -LiteralPath $c) {
        $ci = Get-Item -LiteralPath $c -Force
        if ($ci.CreationTime -ge $Since) { Bad "$c was created $($ci.CreationTime). Huntress saw attackers install Cygwin." }
        else { Info "$c exists (created $($ci.CreationTime), before $($Since.ToString('d MMM'))): probably yours." }
    }
}
# Huntress's third and fourth updates and Field Effect's updates 4-6: payloads, persistence files and the Python implant.
$tempDirs = @($temp, (Join-Path $env:windir 'System32\config\systemprofile\AppData\Local\Temp')) +
    @(Get-ChildItem -LiteralPath (Split-Path $env:PUBLIC) -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })
$later = @()
foreach ($f in (Join-Path $env:ProgramData 'winsvc.exe'), (Join-Path $env:PUBLIC 'AGHelper_x64.exe'),
                (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk'),
                (Join-Path $env:ProgramData 'netsvc')) {
    if (Test-Path -LiteralPath $f) { $later += Get-Item -LiteralPath $f -Force }
}
foreach ($d in $tempDirs | Select-Object -Unique) {
    if (-not (Test-Path -LiteralPath $d)) { continue }
    $later += @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -in 'svc.exe', 'p.ps1', 's.b64', 'winsvc.exe', 'iis2.exe', 'm15.dll', 'netsvc.exe', 'EdgeComponentStaging', 'avkiller_2d.zip' -or
        $_.Name -like 'hdbnljaf*' -or $_.Name -match '^nmx_[0-9a-f]{8}\.txt$' })
    # Field Effect: zoom.exe and WINMM.dll in a W<number> folder under Temp (DLL side-loading)
    $later += @(Get-ChildItem -LiteralPath $d -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^W\d+$' } |
        ForEach-Object { Get-ChildItem -LiteralPath $_.FullName -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'zoom.exe', 'WINMM.dll' } })
}
# Huntress: the Python implant's Startup scripts, per user
foreach ($u in @(Get-ChildItem -LiteralPath (Split-Path $env:PUBLIC) -Directory -Force -ErrorAction SilentlyContinue)) {
    $st = Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    if (Test-Path -LiteralPath $st) {
        $later += @(Get-ChildItem -LiteralPath $st -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ieq 'MicrosoftEdgeUpdate.cmd' -or $_.Name -match '^[0-9a-f]{8}_svc\.cmd$' })
    }
}
foreach ($l in $later) {
    $h = if (-not $l.PSIsContainer) { (Get-FileHash -LiteralPath $l.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
    $what = if ($h -and $badHashes.ContainsKey($h)) { "hash matches $($badHashes[$h])" } else { 'name matches Huntress''s or Field Effect''s reports' }
    Bad "$($l.FullName)  $($l.LastWriteTime)  ($what)"
}
$payloads += $later
if (-not $later.Count) { Good 'None of the payload, persistence or implant files from Huntress''s and Field Effect''s later updates' }
# 11-12 Dec: Huntress's ransomware launcher, Arctic Wolf's TdAgent, Field Effect's and Cynet's web shells and staging,
# and the WinHost implant SANS saw an attacker check for (by exact size).
$dec12 = @(Get-ChildItem -LiteralPath $env:ProgramData -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^DeviceHealth_' })
foreach ($d in $tempDirs | Select-Object -Unique) {
    if (-not (Test-Path -LiteralPath $d)) { continue }
    $dec12 += @(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -in 'nwt.exe', 's.tar', 'grs.exe', 'nms_stage.exe', 'v.exe' -or $_.Name -match '^nem_[0-9a-f]{8}\.txt$' })
}
foreach ($f in (Join-Path $env:ProgramData 'nwt.exe'), (Join-Path $env:PUBLIC 'nwt.exe')) { if (Test-Path -LiteralPath $f) { $dec12 += Get-Item -LiteralPath $f -Force } }
$winHostSizes = @{ 'winhost.exe' = 5063680; 'agent.exe' = 11773952 }
foreach ($w in (Join-Path $env:ProgramData 'WinHost'), (Join-Path $temp 'WinHost'), (Join-Path $env:PUBLIC 'WinHost'),
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\WinHost'), $temp) {
    foreach ($n in $winHostSizes.Keys) {
        $f = Join-Path $w $n
        if ((Test-Path -LiteralPath $f) -and (Get-Item -LiteralPath $f -Force).Length -eq $winHostSizes[$n]) { $dec12 += Get-Item -LiteralPath $f -Force }
    }
}
foreach ($x in $dec12) {
    $h = if (-not $x.PSIsContainer) { (Get-FileHash -LiteralPath $x.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
    $what = if ($h -and $badHashes.ContainsKey($h)) { "hash matches $($badHashes[$h])" } else { 'name matches Huntress''s, Arctic Wolf''s, Cynet''s or SANS''s reports' }
    Bad "$($x.FullName)  $($x.LastWriteTime)  ($what)"
}
$payloads += $dec12
if (-not $dec12.Count) { Good 'None of the 11-12 Dec file names (ProgramData\DeviceHealth_*, nwt.exe, s.tar, grs.exe, nms_stage.exe, nem_*.txt, WinHost\winhost.exe or agent.exe at the reported sizes)' }
# 13-14 Dec: Unit 42, Sophos, Wiz, watchTowr, SOCRadar, Datadog, HoneyLabs and JPCERT/CC.
$dec14 = @()
$dec14Names = 'iisexpress_worker.exe', 'cs_sync.exe', 'cs.out', 'zcs.exe', 'recon2.bat', 'zcj_sam.hiv', 'zcj_sys.hiv', 'poc_nemesiis_rce.txt',
    'int.ps1', 'client_console.exe', 'Chrome-1.exe', 'Chrome-111.exe', 'e4241.dll', 'CSFalconService.exe',
    'v.exe', 'ml.ps1', 'Chrome-2.exe'   # 14 Dec: Bitdefender, Lupovis
foreach ($d in ($tempDirs + $env:ProgramData) | Select-Object -Unique) {
    if (-not (Test-Path -LiteralPath $d)) { continue }
    $dec14 += @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -in $dec14Names -or $_.Name -match '^(nmx_[0-9a-f]{8}\.txt|DeviceHealth_marker_[0-9a-f]{10}\.txt|kh_[oe]f\w+)$' -or
        ($_.PSIsContainer -and $_.Name -match '^(H_[0-9a-f]{6}|\.k-[\d.]+_80|MsEdge\d+)$') })
}
foreach ($f in 'svcd\svcd.exe', 'svcnet.exe', 'windows-check-tools.exe', 'watchdog.vbs', 'b\p.ps1') {
    $x = Join-Path $env:ProgramData $f
    if (Test-Path -LiteralPath $x) { $dec14 += Get-Item -LiteralPath $x -Force }
}
# Kaseya: payloads in C:\Users\Public\Music
foreach ($f in '6666.msi', 'sspicli.dll') {
    $x = Join-Path $env:PUBLIC "Music\$f"
    if (Test-Path -LiteralPath $x) { $dec14 += Get-Item -LiteralPath $x -Force }
}
$nu = Join-Path $env:windir 'SystemTemp\nemesis_url'
if (Test-Path -LiteralPath $nu) { $dec14 += Get-Item -LiteralPath $nu -Force }
$caches = Join-Path $env:ProgramData 'Microsoft\Windows\Caches'
$dec14 += @(Get-ChildItem -LiteralPath $caches -Filter '*.aspx' -File -Force -ErrorAction SilentlyContinue)
foreach ($s in $sites) {
    foreach ($root in $s.Paths) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($n in Get-ChildItem -LiteralPath $root -File -Force -ErrorAction SilentlyContinue) {
            if ($n.Name -ceq 'defauIt.aspx') { $dec14 += $n; Bad "$($n.FullName): default.aspx renamed with a capital I. Unit 42 saw attackers do this to lock others out after getting in themselves." }
            elseif ($n.Name -match '^(default_[a-z0-9]{4}\.ashx|iisstart\.aspx|z213807ede9\.aspx|\d{6,}\.aspx|inject_memshell\.aspx)$') { $dec14 += $n }
        }
        foreach ($n in 'bin\WebGrease.Ext.dll', 'bin\p4144.bin') {
            $x = Join-Path $root $n
            if (Test-Path -LiteralPath $x) { $dec14 += Get-Item -LiteralPath $x -Force }
        }
    }
}
foreach ($x in $dec14 | Where-Object { $_.Name -cne 'defauIt.aspx' }) {
    $h = if (-not $x.PSIsContainer) { (Get-FileHash -LiteralPath $x.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
    $what = if ($h -and $badHashes.ContainsKey($h)) { "hash matches $($badHashes[$h])" } else { 'name matches the 13-14 Dec reports' }
    Bad "$($x.FullName)  $($x.LastWriteTime)  ($what)"
}
$payloads += $dec14
if (-not $dec14.Count) { Good 'None of the 13-14 Dec file names (nmx_*.txt, kh_of/kh_ef, v.exe, ml.ps1, Chrome-2.exe, Public\Music\sspicli.dll, inject_memshell.aspx, H_<hex> folders, nemesis_url, iisexpress_worker.exe, cs_sync.exe, svcd.exe, svcnet.exe, defauIt.aspx, default_*.ashx, WebGrease.Ext.dll and others)' }
# Unit 42: a DLL listed in preStartInitList.web under Temporary ASP.NET Files loads on every application pool start.
# ASP.NET writes this file itself, so this lists recent ones for you to read rather than calling them bad.
$tanf = @(Get-ChildItem -Path (Join-Path $env:windir 'Microsoft.NET\Framework*\v4.0.30319\Temporary ASP.NET Files') -Directory -ErrorAction SilentlyContinue)
foreach ($t in $tanf) {
    foreach ($pl in @(Get-ChildItem -LiteralPath $t.FullName -Recurse -Force -Filter 'preStartInitList.web' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })) {
        $listed = (Get-Content -LiteralPath $pl.FullName -Raw -ErrorAction SilentlyContinue) -replace '\s+', ' '
        Warn "$($pl.FullName) changed $($pl.LastWriteTime). It lists: $listed. Unit 42 saw a miner persist by adding a DLL here; check each DLL belongs to your site."
    }
    foreach ($w in @(Get-ChildItem -LiteralPath $t.FullName -Recurse -Force -Filter 'iisexpress_worker.exe' -ErrorAction SilentlyContinue)) {
        Bad "$($w.FullName): Unit 42's renamed XMRig miner"
    }
}
# Ransom notes and encrypted files: the root of each fixed drive is enough to spot it
foreach ($drv in @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue)) {
    $r = "$($drv.DeviceID)\"
    if (Test-Path -LiteralPath (Join-Path $r 'rox.txt')) { Bad "$(Join-Path $r 'rox.txt'): Weaxor's ransom note (Sophos)" }
    foreach ($n in 'RECOVERY INFORMATION.txt') { if (Test-Path -LiteralPath (Join-Path $r $n)) { Bad "$(Join-Path $r $n): a Mallox ransom note name (Field Effect, citing other researchers)" } }
    $readme = Join-Path $r 'README.md'
    if ((Test-Path -LiteralPath $readme) -and (Select-String -LiteralPath $readme -Pattern 'qTox|Tox ID' -Quiet -ErrorAction SilentlyContinue)) { Bad "$readme mentions qTox: Huntress's ransom note" }
    $enc = @(Get-ChildItem -LiteralPath $r -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.sorry', '.rox', '.tmpab', '.tmpac' })
    if ($enc.Count) { Bad "$($enc.Count) file(s) in $r end .sorry, .rox, .tmpab or .tmpac: encrypted by ransomware (Huntress, Arctic Wolf, Field Effect)" }
}
# Rapid7 saw attackers read the auto-generated machine key from here, to get back in after a patch.
$autoKeys = 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
if (Test-Path -LiteralPath $autoKeys) {
    $n = @(Get-ChildItem -LiteralPath $autoKeys -ErrorAction SilentlyContinue).Count
    Info "ASP.NET has auto-generated machine keys for $n account(s) under $autoKeys. Rapid7 saw attackers copy these, and Huntress saw them stolen from memory; if this server was exploited, regenerate them, even after patching."
}
foreach ($s in $sites) {
    foreach ($root in $s.Paths) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $errs = $null
        $changed = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable errs |
            Where-Object { $_.LastWriteTime -ge $Since -and $_.Extension -match '^\.(aspx|ashx|asmx|asax|config|cshtml|vbhtml|dll)$' })
        if ($errs) { Note "[$($s.Name)] $($errs.Count) folder(s) under $root could not be read" }
        $probe = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -Filter 'zz_probe.txt' -ErrorAction SilentlyContinue)
        # Huntress: _vti_<6 hex>.aspx in subfolders; Field Effect: w<8 hex>.aspx in the web root. Patching doesn't remove them.
        # Arctic Wolf: resp1a2b3.aspx, nms_k7p.aspx, and ant.aspx in the web root (an AntSword shell)
        $shells = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -Filter '*.aspx' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^(_vti_[0-9a-f]{6}|w[0-9a-f]{8}|resp1a2b3|nms_k7p)\.aspx$' -or ($_.Name -match '^(ant|health|svc_[a-z0-9]{6}|lib_\w+)\.aspx$' -and $_.DirectoryName -eq $root.TrimEnd('\')) })
        $outFiles = @(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -in 'r399db.txt', 'n1407d89c.txt' })
        # Field Effect: default_jsbg.ashx (always answers 404) and .q7x shells; Cynet: nxw3b.aspx, and certutil copied in as c.exe
        $shells += @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -in 'default_jsbg.ashx', 'nxw3b.aspx', 'sh.aspx' -or $_.Extension -ieq '.q7x' -or ($_.Name -ieq 'c.exe' -and $_.DirectoryName -eq $root.TrimEnd('\')) })
        $q7x = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -Filter 'web.config' -ErrorAction SilentlyContinue | Where-Object { Select-String -LiteralPath $_.FullName -Pattern '\.q7x' -Quiet -ErrorAction SilentlyContinue })
        foreach ($c in $q7x) { Bad "[$($s.Name)] $($c.FullName) registers a .q7x handler: a custom web shell extension Field Effect cites"; $payloads += $c }
        foreach ($o in $outFiles) { Bad "[$($s.Name)] $($o.FullName)  $($o.LastWriteTime): discovery or command output named in Arctic Wolf's report"; $payloads += $o }
        foreach ($w in $shells) {
            $h = (Get-FileHash -LiteralPath $w.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            $note = if ($h -and $badHashes.ContainsKey($h)) { "hash matches $($badHashes[$h])" } else { 'name matches a published web shell pattern' }
            Bad "[$($s.Name)] possible web shell: $($w.FullName)  $($w.LastWriteTime)  ($note). Patching doesn't remove it."
            $payloads += $w
        }
        if ($probe.Count) { Bad "[$($s.Name)] zz_probe.txt found (Field Effect's writable-directory probe): $($probe.FullName -join ', ')" }
        if ($changed.Count) { Warn "[$($s.Name)] $($changed.Count) code or config file(s) under $root changed since $($Since.ToString('d MMM')). Check each one is yours:"; $changed | Sort-Object LastWriteTime | Select-Object -First 25 | ForEach-Object { Info "$($_.LastWriteTime)  $($_.FullName)" } }
        else { Good "[$($s.Name)] no code or config changes under $root since $($Since.ToString('d MMM'))" }
    }
}

# ------------------------------------------------------------------ 4. Logs
Head "4. Logs: IIS and HTTP.sys since $($Since.ToString('d MMM yyyy'))"
Info 'Patterns from Huntress''s IoC table and Bitdefender''s report, widened to match URL-encoded HTTPERR lines. IIS logs spaces as +. Status codes do not tell you whether an attempt worked.'
$patterns = [ordered]@{
    'exploit path start (: then a curly quote and ,1, anywhere in the path)' = ':(\u201D|%E2%80%9D|\u00E2\u20AC.?),1\)'
    'VB initializer and Response object'              = 'Shared(?:[+\s]|%20)Sub(?:[+\s]|%20)New.*HttpContext\.Current\.Response'
    'payload wrapper tail'                            = 'Sub(?:[+\s]|%20)R\(__ctrl\)(?:[+\s]|%20|%E2%80%A8)(?:#|%23)Const(?:[+\s]|%20)P=1(?:[+\s]|%20|%E2%80%A8)(?:#|%23)EndIf'
    'dot segments to the WinSxS WebAdmin page'        = '(/\.\.\.){7,8}/Windows/WinSxS/[^/]*aspnet_webadmin_b03f5f7f11d50a3a[^/]*/default\.aspx'
    'read-back of an o_ output file'                  = 'o_[a-z0-9]{6}\.txt'
    'NEMESIIS-RCE marker'                             = 'NEMESIIS-RCE'
    'full-width quote or paragraph separator, encoded' = '%EF%BC%82|%E2%80%A9'
    'request to a web shell name (_vti_ or w + hex)'  = '/(_vti_[0-9a-f]{6}|w[0-9a-f]{8})\.aspx'
    'Arctic Wolf probe path'                          = '(?i)/(nemesiis-probe\.aspx|NonexistantProbe\.aspx\.js|Probe\.ashx|iisstart\.htm\.js)'
    'Arctic Wolf web shell or output file'            = '(?i)/(resp1a2b3|nms_k7p)\.aspx|/(r399db|n1407d89c)\.txt'
    'NemesIIS tool user agent (Rapid7)'               = '(?i)NemesIIS-(PoC|Killworld-Go|Key-Go)|Nemesiis-cve-2026-142748-weaponized'
    'Field Effect in-process probe (X-Marker, #If P=0)' = '(?i)X-Marker|(#|%23)If(\+|%20)P=0'
    'Field Effect web shell (lib_*.aspx)'             = '(?i)/lib_\w+\.aspx'
    'cookieless token on an .ashx request (Equixly)'  = '(?i)/\([SXAF]\([^)/]*\)\)/[^ ?]*\.ashx'
    'CVE-2026-105519 request shape (Microsoft)'       = '(?i)/\.\.(\?|\s+)(\\|%5C)\.\.(\\|%5C).*WebResource\.axd'
    'Field Effect or Cynet web shell, copied tool or .q7x' = '(?i)/(default_jsbg\.ashx|nxw3b\.aspx|c\.exe)\b|\.q7x\b'
    'web shell from the 13-14 Dec reports (HoneyLabs, Wiz, JPCERT/CC)' = '(?i)/(default_[a-z0-9]{4}\.ashx|iisstart\.aspx|z213807ede9\.aspx)'
    'renamed default page defauIt.aspx (Unit 42)'      = '(?-i)defauIt\.aspx'
    'cookieless (S(, (A( or (F( token (Lupovis, watchTowr)' = '/\((S|A|F)\([^)/ ]*\)\)/'
    'NemesIIS tool user agent (HoneyLabs, SOCRadar, Lupovis)' = '(?i)nemesiis-(go|local-guard|cve-2026-142748-(poc|c/))'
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
$children = 'cmd.exe|powershell.exe|pwsh.exe|whoami.exe|hostname.exe|ipconfig.exe|tasklist.exe|netstat.exe|net.exe|net1.exe|route.exe|certutil.exe|systeminfo.exe|nltest.exe|findstr.exe|sqlps.exe|netsh.exe|curl.exe|schtasks.exe|arp.exe'
$found = 0
$stagerHits = 0
# Bitdefender and Rapid7: the stager's script name, its PowerShell switches, and its encoded opening ("<# Validate cluster")
$stager = 'Wmdrb|-OutPutFormat\s+Text\s+-Encod|PAAjACAAVgBhAGwAaQBkAGEAdABlACAAYwBsAHUAcwB0AGUAcgAg'
# Huntress's and Field Effect's later updates: tools and markers seen after exploitation, from any parent
$laterCmd = 'ValidationKeyInternal|DecryptionKeyInternal|==SITES==|NemesIISEND-|NEMESIIS-DL|infraestrutura-dab|coral-86\.eu\.org|182\.255\.88\.100|metadata\.google\.internal|AutoGenKey|\b(find|findstr)(\.exe)?\b[^\r\n]*(machineKey|validationKey|decryptionKey)|appcmd(\.exe)?[^\r\n]*list\s+config[^\r\n]*machineKey|aspnet_regiis(\.exe)?[^\r\n]*-pdf?\s[^\r\n]*machineKey|Invoke-ConPtyShell|\\Temp\\svchost\.exe|nm-helper\.exe|\\Temp\\KB\d+\.tmp|ENDNMSS|NEMESIIS-END|NEMESIIS-CMD|__NEMESIIS_DONE__|ARTEX-P5-|avkiller|WinWatchdog|WinComponent|EdgeComponentStaging|MicrosoftEdgeUpdateTask[0-9a-f]{4}|45\.86\.68\.64|45\.248\.9\.172|179\.43\.175\.22|nemesiis2026|ProgramData\\netsvc|\\ProgramData\\winsvc\.exe|AGHelper_x64\.exe|\biis2\.exe|certutil[^\r\n]*-decode[^\r\n]*\.aspx|set /p=[A-Za-z0-9+/=]{20,}|\bartex-\d+|ARTEX-FLEET-|~~(D|DNS|W|DA|U|C|END)~~|https?://(\d{8,10}|0x[0-9a-f]{8})(:\d+)?/|default_jsbg|nxw3b|\.q7x\b|nw2\.exe|\\nwt\.exe|WinNetCacheSvc|7d7f94ffc8|149\.104\.111\.81|167\.172\.148\.209|64\.204\.80\.111|PrintSpoofer|\\ProgramData\\DeviceHealth_|\\Temp\\nem_[0-9a-f]{8}\.txt|\bnpp_\d+|WIN_THERE|AGENT_THERE'
# 13-14 Dec reports (Unit 42, Sophos, Wiz, watchTowr, SOCRadar, Datadog, HoneyLabs)
$laterCmd += '|nmx_[0-9a-f]{8}\.txt|NEMESIIS-CMD-(BEGIN|END)-|nemesis_url\\main_|\\Temp\\H_[0-9a-f]{6}\\|MinimumStackCommitInBytes|IISCacheMaintenance|\\Network\\svcn\b|SysSh2|hwmjob|GoogleUpdeter|\bnmsadm\b|_useLegacyPathHandling|cs_sync\.exe|zcj_(sam|sys)\.hiv|recon2\.bat|windows-check-tools\.exe|watchdog\.vbs|poc_nemesiis_rce|\\ProgramData\\b\\p\.ps1|\\ProgramData\\\.k-|bootmgr\.rox|client_console\.exe|Chrome-1(11)?\.exe|WebGrease\.Ext\.dll|default_ojps|NEMGUARD-|X-ATOUXL|EfsPotato|iisexpress_worker\.exe'
# 14 Dec reports (Field Effect Update 10, Kaseya, Lupovis, Bitdefender)
$laterCmd += '|KH-END|\\kh_[oe]f|echo\s+NMS-|NEMESIIS_OK|NMSXMARK|NEMESIIS-EXEC|NEMESIIS-RUN|RDP_READY|RDP-3389|AppContextSwitches|PWNED-|LPGYVlacnaZM|Nx-zD'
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
        if ([string]$data[$src.Child] -match '\\notepad\+\+\.exe$' -and ([string]$data[$src.Parent] -match '\\WmiPrvSE\.exe$' -or [string]$data[$src.Child] -match '\\(ProgramData|Windows\\Temp)\\')) {
            $stagerHits++
            if ($stagerHits -le 25) { Bad "$($e.TimeCreated)  notepad++.exe started by $(Split-Path -Leaf ([string]$data[$src.Parent])) from $($data[$src.Child]): the side-loaded backdoor Field Effect cites" }
            continue
        }
        if (([string]$data[$src.Cmd] + ' ' + [string]$data[$src.Child]) -match $laterCmd) {
            $stagerHits++
            if ($stagerHits -le 25) { Bad "$($e.TimeCreated)  later tool or marker from Huntress or Field Effect ('$($Matches[0])'), started by $(Split-Path -Leaf ([string]$data[$src.Parent])): $($data[$src.Cmd])" }
            continue
        }
        if ($e.TimeCreated -lt $Since) { continue }
        if ($data[$src.Parent] -notmatch '\\w3wp\.exe$') { continue }
        $child = Split-Path -Leaf ([string]$data[$src.Child])
        if ($child -ieq 'vbc.exe') { $vbc++; continue }
        if ($child -ieq 'MSBuild.exe') { $found++; Bad "$($e.TimeCreated)  w3wp.exe -> MSBuild.exe  $($data[$src.Cmd])  (the Sorry and Weaxor ransomware loaders: Unit 42, Lupovis, Sophos)"; continue }
        if ($child -ieq 'notepad.exe' -and [string]$data[$src.Cmd] -match 'notepad(\.exe)?"?\s*$') { $found++; Bad "$($e.TimeCreated)  w3wp.exe -> notepad.exe with no arguments: Sophos saw this host injected code, and treats it as a ransomware warning"; continue }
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
        if ($msg -match 'Wmdrb|AmsiUtils|amsiInitFailed|AmsiScanBuffer|Invoke-ConPtyShell|ARTEX-P5-|avkiller|WinWatchdog|45\.86\.68\.64|nemesiis2026|EdgeComponentStaging|ValidationKeyInternal|DecryptionKeyInternal|artex-|PrintSpoofer|default_jsbg|WinNetCacheSvc|nw2\.exe|3024601841|_useLegacyPathHandling|NEMGUARD-|MinimumStackCommitInBytes|nmsadm|IISCacheMaintenance|preStartInitList') {
            $sbHits++
            if ($sbHits -le 25) { Bad "$($e.TimeCreated)  script block with '$($Matches[0])' (stager, AMSI tampering, or a later script from Huntress or Field Effect), event record $($e.RecordId)" }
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
$persistBad = 0
# Field Effect: tasks WinComponent, WinUpdate, WinWatchdog running winsvc.exe; Huntress: MicrosoftEdgeUpdateTask<4 hex>.
# Microsoft Edge's own tasks are named MicrosoftEdgeUpdateTaskMachineCore/UA, so they don't match.
try {
    foreach ($t in @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskName -in 'WinComponent', 'WinUpdate', 'WinWatchdog', 'WinNetCacheSvc', 'WinNetCacheSvcBoot' -or
            $_.TaskName -match '^(MicrosoftEdgeUpdateTask[0-9a-f]{4}|npp_\d+|IISCacheMaintenance|SysSh2)$' -or ($_.TaskPath -eq '\Microsoft\Network\' -and $_.TaskName -eq 'svcn') -or
            ($_.TaskPath -like '\Microsoft\Windows\DeviceHealth\*' -and $_.TaskName -match '^D[0-9a-f]{10}$') -or ($_.TaskPath -like '\Microsoft\Windows\DeviceHealth\*' -and "$($_.Actions.Execute)" -match 'MSBuild') })) {
        $act = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join '; '
        $persistBad++; Bad "Scheduled task $($t.TaskPath)$($t.TaskName) runs '$act': matches Field Effect's, Huntress's or Arctic Wolf's reports"
    }
} catch { Note "Could not list scheduled tasks: $($_.Exception.Message)" }
$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run') +
    @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run" })
foreach ($k in $runKeys) {
    foreach ($rn in 'WinComponent', 'WinNetCacheSvc', 'GoogleUpdeter') {
        $v = (Get-ItemProperty -LiteralPath $k -Name $rn -ErrorAction SilentlyContinue).$rn
        if ($v) { $persistBad++; Bad "Run value $rn = '$v' under $k (Field Effect's persistence script, Arctic Wolf's TdAgent, or Datadog's Go backdoor)" }
    }
}
try {
    $excl = @((Get-MpPreference -ErrorAction Stop).ExclusionPath) | Where-Object { $_ -match 'ProgramData\\netsvc|inetpub\\wwwroot' }
    if ($excl) { $persistBad++; Bad "Microsoft Defender excludes $($excl -join ', '): Huntress saw a miner exclude ProgramData\netsvc, and Wiz saw an attacker exclude the web root" }
} catch { Info "Could not read Defender exclusions ($($_.Exception.Message.Trim())). Check for C:\ProgramData\netsvc by hand." }
# Bitdefender: connection strings from an IIS server used to turn on xp_cmdshell on SQL Servers. On a SQL Server this
# shows as Application event 15457. Run this script on the SQL Servers your sites connect to, as well.
try {
    $xp = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 15457; StartTime = $Since } -ErrorAction Stop | Where-Object { $_.Message -match 'xp_cmdshell' })
    foreach ($e in $xp | Select-Object -First 10) { $persistBad++; Bad "$($e.TimeCreated)  $($e.ProviderName): $((($e.Message -split "`n")[0]).Trim()) Bitdefender saw attackers turn on xp_cmdshell with stolen connection strings." }
} catch { if ($_.Exception.Message -notmatch 'No events were found') { Info "Application 15457: not available ($($_.Exception.Message.Trim()))" } }
# Arctic Wolf and Bitdefender: a backdoor local account named svc_iis plus six hex characters, added to Administrators.
# Unit 42: a hidden local administrator named nmsadm. Bitdefender (14 Dec): svc32 and system32, added to Administrators and Remote Desktop Users.
try {
    foreach ($u in @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Name -like 'svc_iis*' -or $_.Name -in 'nmsadm', 'svc32', 'system32' })) {
        $persistBad++; Bad "Local account $($u.Name) (enabled: $($u.Enabled), last logon: $($u.LastLogon)): Arctic Wolf, Bitdefender and Unit 42 report backdoor accounts with these names"
    }
} catch { Info "Could not list local accounts ($($_.Exception.Message.Trim())). Check for names starting svc_iis by hand." }
# Sophos: Weaxor stops backup agents from starting with an Image File Execution Options MinimumStackCommitInBytes value.
foreach ($ik in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue)) {
    $v = (Get-ItemProperty -LiteralPath $ik.PSPath -Name MinimumStackCommitInBytes -ErrorAction SilentlyContinue).MinimumStackCommitInBytes
    if ($null -ne $v) { $persistBad++; Bad "Image File Execution Options\$($ik.PSChildName) has MinimumStackCommitInBytes = $v. Sophos saw Weaxor ransomware set this to stop backup agents starting." }
}
# SOCRadar: services named zc plus 14 or more digits.
foreach ($sv in @(Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^zc\d{14,}$' })) { $persistBad++; Bad "Service $($sv.Name) ($($sv.Status)): SOCRadar reports services with this kind of name" }
# Bitdefender (14 Dec): an inbound firewall rule named RDP-3389 opened Remote Desktop for the svc32 backdoor.
foreach ($fw in @(Get-NetFirewallRule -DisplayName 'RDP-3389' -ErrorAction SilentlyContinue)) { $persistBad++; Bad "Firewall rule $($fw.DisplayName) (enabled: $($fw.Enabled)): Bitdefender saw attackers add this name to open Remote Desktop" }
if (-not $persistBad) { Good 'No RDP-3389 firewall rule, no IISCacheMaintenance, svcn, SysSh2, DeviceHealth\D<hex>, WinComponent, WinUpdate, WinWatchdog, WinNetCacheSvc, npp_<n>, DeviceHealth MSBuild or MicrosoftEdgeUpdateTask<hex> tasks, no WinComponent or WinNetCacheSvc Run value, no netsvc Defender exclusion, no svc_iis* or nmsadm accounts, no IFEO MinimumStackCommitInBytes values, no zc<digits> services, no GoogleUpdeter Run value, no xp_cmdshell turned on' }
# Huntress (11 Dec): one toolkit created a hidden local admin and turned on WinRM and RDP. Report both so you can confirm they're meant to be on.
$rdpOff = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections
if ($rdpOff -eq 0) { Warn 'Remote Desktop is enabled. Huntress saw a toolkit turn it on with a hidden admin account; confirm it''s meant to be.' }
$winrm = Get-Service -Name WinRM -ErrorAction SilentlyContinue
if ($winrm -and $winrm.Status -eq 'Running') { Warn 'WinRM is running. Huntress saw a toolkit turn it on with a hidden admin account; confirm it''s meant to be.' }
try {
    $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Where-Object { $_.PrincipalSource -eq 'Local' })
    if ($admins.Count) { Info "Local accounts in Administrators: $(($admins | ForEach-Object { $_.Name }) -join ', '). Check each one is yours." }
} catch { Info "Could not list the Administrators group ($($_.Exception.Message.Trim()))." }

# Field Effect: event 4663 for w3wp.exe reading the WinSxS default.aspx the public exploit targets. Only exists if a
# ReadData audit entry was set on that file beforehand, so report whether it is.
$webAdmin = @(Get-ChildItem -LiteralPath (Join-Path $env:windir 'WinSxS') -Directory -Filter '*aspnet_webadmin*' -ErrorAction SilentlyContinue |
    ForEach-Object { Join-Path $_.FullName 'default.aspx' } | Where-Object { Test-Path -LiteralPath $_ })
$audited = @($webAdmin | Where-Object { try { @((Get-Acl -LiteralPath $_ -Audit -ErrorAction Stop).Audit).Count -gt 0 } catch { $false } })
if ($webAdmin.Count -and $audited.Count -lt $webAdmin.Count) {
    Info "Field Effect's event 4663 detection is not set up on $($webAdmin.Count - $audited.Count) of $($webAdmin.Count) WinSxS default.aspx file(s): no audit entry. See the article's 4663 section to set it up."
}
if ($audited.Count) {
    try {
        $a4663 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4663; StartTime = $Since } -ErrorAction Stop | Where-Object {
            $_.Message -match 'w3wp\.exe' -and $_.Message -match 'aspnet_webadmin' -and $_.Message -match 'default\.aspx' })
        foreach ($e in $a4663 | Select-Object -First 10) { $persistBad++; Bad "$($e.TimeCreated)  4663: w3wp.exe read the WinSxS default.aspx (Field Effect's exploit detection), event record $($e.RecordId)" }
        if (-not $a4663.Count) { Good "Audited WinSxS default.aspx: no 4663 reads by w3wp.exe since $($Since.ToString('d MMM'))" }
    } catch { if ($_.Exception.Message -notmatch 'No events were found') { Info "Security 4663: not available ($($_.Exception.Message.Trim()))" } else { Good 'Audited WinSxS default.aspx: no 4663 events' } }
}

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
$iocHostIps = '38.33.129.162', '38.33.135.99', '212.83.162.37', '149.104.111.71', '129.226.91.205', '38.102.85.181', '45.39.198.18',
    '179.43.175.22', '45.248.9.172', '45.86.68.64', '134.255.225.217', '38.242.137.130', '180.71.194.241', '59.96.60.100',
    '104.243.43.115', '149.56.17.168', '132.243.175.158', '130.94.109.54', '149.104.83.63', '154.66.106.155', '130.12.182.25', '91.92.43.233', '104.223.123.137', '182.255.88.100',
    '149.104.111.81', '130.94.37.220', '167.172.148.209', '198.211.104.54', '194.36.178.241', '193.239.166.54', '64.204.80.111',
    '143.198.171.155', '192.163.172.224', '193.143.1.163', '194.60.201.40', '2.57.122.129', '107.149.188.45', '113.20.3.196', '196.251.102.210',
    '77.239.124.139', '23.148.180.192', '137.220.129.21', '137.220.137.164', '208.87.206.121', '45.67.86.85', '87.118.88.159', '87.83.64.13',
    '156.246.93.111', '144.208.127.163', '162.35.108.23', '132.243.166.7', '144.31.6.10', '172.245.80.44', '198.200.58.21'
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
    elseif ($c.RemotePort -in 1999, 4999, 5999, 9999 -and $pn -match '^(powershell|pwsh|sqlps)\.exe$') { $why = "PowerShell on port $($c.RemotePort), which the reports' payload servers use" }
    elseif ($pn -ieq 'werfault.exe' -and (Test-PublicIP $c.RemoteAddress)) { $why = 'werfault.exe talking to the internet, where Rapid7 says the beacon runs' }
    if ($why) { $liveBad++; Bad "$pn -> $($c.RemoteAddress):$($c.RemotePort) ($($c.State)): $why" }
}
$services = ($procs.Values | Where-Object { $_.Name -ieq 'services.exe' } | Select-Object -First 1).ProcessId
foreach ($pr in $procs.Values) {
    if ($pr.ExecutablePath -match '\\Windows\\Temp\\(svchost|nm-helper)\.exe$') {
        $liveBad++; Bad "$($pr.ExecutablePath) is running (PID $($pr.ProcessId)): Huntress saw a cryptominer under this name. $($pr.CommandLine)"
        continue
    }
    if ($pr.ExecutablePath -match '\\EdgeComponentStaging\\|\\Temp\\W\d+\\zoom\.exe$|\\ProgramData\\winsvc\.exe$|\\netsvc\.exe$|\\Temp\\svc\.exe$|\\AGHelper_x64\.exe$|\\nwt\.exe$|\\(ProgramData|Windows\\Temp)\\[^\\]*\\?notepad\+\+\.exe$|\\grs\.exe$' -or
        ($pr.Name -ieq 'MSBuild.exe' -and $pr.CommandLine -match 'DeviceHealth_')) {
        $liveBad++; Bad "$($pr.ExecutablePath) is running (PID $($pr.ProcessId)): matches Huntress's, Field Effect's, Arctic Wolf's or Cynet's reports. $($pr.CommandLine)"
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
if ($oobUnpatched) { Bad 'The 10 Dec out-of-band Windows update for CVE-2026-105519 is missing (or there is no fix for this Windows version): install it and restart.' }
if ($totalHits -or $found -or $oFiles.Count -or $payloads.Count -or $stagerHits -or $sbHits -or $liveBad -or $persistBad) { Bad 'Signs of exploitation. Treat the server as compromised: isolate it, keep the logs and o_ files, rotate secrets, regenerate machine keys even if patched (Rapid7 and Huntress saw them stolen), sign everyone out, and consider a rebuild. Web shells and scheduled tasks survive the patch: remove them.' }
if ($problems.Count) { Warn "$($problems.Count) check(s) could not run fully:"; $problems | ForEach-Object { Info $_ } }
Info 'Also install the December cumulative update for Windows: it fixes the separate HTTP.sys flaw CVE-2026-145705 ("iis2bleed").'
