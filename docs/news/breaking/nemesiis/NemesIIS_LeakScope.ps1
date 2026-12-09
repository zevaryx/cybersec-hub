<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) leak scoping: which secrets could code running as an
  IIS application pool on THIS host have found? Read-only. Never prints a secret.

.DESCRIPTION
  Huntress published one attacker's search for secrets (9 Dec 2026):
    findstr /si /i /m "connectionString AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY machineKey
                       EncryptionKey DecryptionKey DATABASE_URL" C:\inetpub\wwwroot\*
  /m prints only the names of matching files, but anyone who can run findstr can then
  read those files. This script repeats that search, more widely, plus the other places
  attackers look for secrets:
    S1  the same keywords in every file under C:\inetpub and every IIS site's physical
        path, and in .NET's machine-wide config files
    S2  secret-looking environment variables a worker process inherits; anyone who can
        run a command can print their full values, so treat these as exposed
    S3  AWS credential files in user and service profiles
    S4  API tokens in recognisable formats (AWS access key IDs, Anthropic, OpenAI,
        Google, Hugging Face, GitHub and Slack) in the same files as S1
    MK  ASP.NET's auto-generated machine keys, and which app pool each belongs to.
        Rapid7 saw attackers dump them to get back in after a patch (9 Dec 2026)
    ID  the account each running app pool uses (Huntress saw attackers run whoami)
  It reports where a secret is and how long its value is. It never shows the value.

.NOTES
  Run elevated, in Windows PowerShell 5.1 or PowerShell 7. Adapted for zevaryx's
  cybersec hub from a reader's script (S2, S3 and S4 are its searches), with Huntress's
  published keywords added as S1.
  "LowPrivReaders" lists the accounts app pools commonly run as that the file's ACL
  lets read it. It is a guide, not proof: Deny entries and group memberships are not
  evaluated, and a pool running as LocalSystem can read almost everything.
  Output: NemesIIS_LeakScope_<host>_<time>.csv. It holds file paths, not secrets,
  but treat it as sensitive anyway.
  Source: https://zevaryx.github.io/cybersec-hub/news/breaking/nemesiis/
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$OutDir = (Get-Location).Path,
    [int]$MaxFileMB = 10
)

$results = New-Object System.Collections.Generic.List[object]
$problems = New-Object System.Collections.Generic.List[string]

$keywords = 'connectionString', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'machineKey', 'EncryptionKey', 'DecryptionKey', 'DATABASE_URL'
$keywordRegex = ($keywords | ForEach-Object { [regex]::Escape($_) }) -join '|'
$envRegex = 'AWS_|DATABASE_URL|CONNECTION_?STRING|SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|AZURE_|OPENAI|ANTHROPIC|GEMINI|HUGGING|HF_|GOOGLE_API|GITHUB_|STRIPE_|SENDGRID|TWILIO'
# S4: token formats, matched case-sensitively and by shape, so a stray "hf_" in a file name doesn't count
$tokenFormats = [ordered]@{
    'AWS access key ID'  = 'AKIA[0-9A-Z]{16}'
    'Anthropic API key'  = 'sk-ant-[A-Za-z0-9_-]{20,}'
    'OpenAI project key' = 'sk-proj-[A-Za-z0-9_-]{20,}'
    'Google API key'     = 'AIza[0-9A-Za-z_-]{35}'
    'Hugging Face token' = 'hf_[A-Za-z0-9]{30,}'
    'GitHub token'       = 'gh[pousr]_[A-Za-z0-9]{36,}'
    'Slack bot token'    = 'xoxb-[0-9A-Za-z-]{20,}'
}
$tokenRegex = ($tokenFormats.Values | ForEach-Object { "($_)" }) -join '|'
$lowPriv = 'IIS_IUSRS|IIS APPPOOL\\|\\IUSR$|\\Users$|^Everyone$|Authenticated Users|NETWORK SERVICE|LOCAL SERVICE'

function Add-Result($Check, $Location, $Item, $Detail, $Readers) {
    $results.Add([pscustomobject]@{ Check = $Check; Location = $Location; Item = $Item; Detail = $Detail; LowPrivReaders = $Readers })
}
function Describe-Value([string]$v) {
    if ([string]::IsNullOrEmpty($v)) { return 'empty' }
    return "set, $($v.Length) characters (value not shown)"
}
function Get-LowPrivReaders([string]$Path) {
    try { $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop } catch { return 'ACL unreadable' }
    $who = foreach ($ace in $acl.Access) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $r = [int]$ace.FileSystemRights
        # ReadData (1), or generic rights stored on the ACE: GenericAll 0x10000000, GenericRead 0x80000000 (negative as Int32)
        $canRead = (($r -band 1) -ne 0) -or (($r -band 0x10000000) -ne 0) -or ($r -lt 0)
        if ($canRead -and $ace.IdentityReference.Value -match $lowPriv) { $ace.IdentityReference.Value }
    }
    if ($who) { return (($who | Sort-Object -Unique) -join '; ') }
    return 'none listed (an ApplicationPoolIdentity pool probably cannot read it)'
}

# ------------------------------------------------------------------ IIS configuration
$appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
$cfg = $null
try { [xml]$cfg = Get-Content -LiteralPath $appHost -Raw -ErrorAction Stop }
catch { $problems.Add("Could not read $appHost ($($_.Exception.Message)). Is IIS installed?") }

$roots = @()
$pools = @()
if ($cfg) {
    $ah = $cfg.configuration.'system.applicationHost'
    foreach ($site in @($ah.sites.site)) {
        foreach ($app in @($site.application)) {
            foreach ($vd in @($app.virtualDirectory)) {
                if ($vd -and $vd.physicalPath) { $roots += [Environment]::ExpandEnvironmentVariables($vd.physicalPath) }
            }
        }
    }
    $defaultType = $ah.applicationPools.applicationPoolDefaults.processModel.identityType
    if (-not $defaultType) { $defaultType = 'ApplicationPoolIdentity' }
    foreach ($p in @($ah.applicationPools.add)) {
        if (-not $p) { continue }
        $type = $p.processModel.identityType
        if (-not $type) { $type = $defaultType }
        $pools += [pscustomobject]@{ Name = $p.name; Type = $type; User = $p.processModel.userName; Env = @($p.environmentVariables.add) }
    }
}
$roots += 'C:\inetpub'
$roots = @($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Sort-Object -Unique)

# ------------------------------------------------------------------ ID: app pool accounts
foreach ($p in $pools) {
    $acct = switch ($p.Type) {
        'ApplicationPoolIdentity' { "IIS APPPOOL\$($p.Name)" }
        'SpecificUser' { $p.User }
        default { $p.Type }
    }
    $note = switch ($p.Type) {
        'LocalSystem' { 'SYSTEM: code in this pool can read almost every file on the server. Treat every secret on it as exposed.' }
        'NetworkService' { 'NETWORK SERVICE: can read anything granted to NETWORK SERVICE, Users or Authenticated Users, and acts as the computer account on the network.' }
        'SpecificUser' { 'A named account: rotate its password, and check what that account can reach elsewhere.' }
        default { 'Low-privilege virtual account.' }
    }
    Add-Result 'ID' "App pool '$($p.Name)'" $acct $note 'n/a'
}
foreach ($w in @(Get-CimInstance Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction SilentlyContinue)) {
    $pool = '?'
    if ($w.CommandLine -match '-ap\s+"([^"]+)"') { $pool = $Matches[1] }
    try { $o = Invoke-CimMethod -InputObject $w -MethodName GetOwner -ErrorAction Stop; $owner = "$($o.Domain)\$($o.User)" } catch { $owner = 'unknown' }
    Add-Result 'ID' "Running w3wp.exe PID $($w.ProcessId)" $owner "app pool '$pool': this is what whoami would print" 'n/a'
}

# ------------------------------------------------------------------ S1: the published findstr keywords
$configFiles = foreach ($fw in 'Framework', 'Framework64') {
    foreach ($ver in 'v2.0.50727', 'v4.0.30319') {
        foreach ($n in 'machine.config', 'web.config') {
            $f = Join-Path $env:windir "Microsoft.NET\$fw\$ver\Config\$n"
            if (Test-Path -LiteralPath $f) { Get-Item -LiteralPath $f }
        }
    }
}
$scanned = 0
$skipped = 0
$files = @()
foreach ($r in $roots) {
    $errs = $null
    $files += Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable errs
    if ($errs) { $problems.Add("$($errs.Count) item(s) under $r could not be listed") }
}
$files += $configFiles
foreach ($f in ($files | Sort-Object FullName -Unique)) {
    if ($f.Length -gt $MaxFileMB * 1MB) { $skipped++; continue }
    $scanned++
    try {
        $hits = @(Select-String -LiteralPath $f.FullName -Pattern $keywordRegex -AllMatches -ErrorAction Stop)
        $tokens = @(Select-String -LiteralPath $f.FullName -Pattern $tokenRegex -AllMatches -CaseSensitive -ErrorAction Stop)
    }
    catch { $problems.Add("Could not read $($f.FullName)"); continue }
    if (-not ($hits.Count + $tokens.Count)) { continue }
    $readers = Get-LowPrivReaders $f.FullName
    foreach ($h in $tokens) {
        foreach ($m in $h.Matches) {
            $kind = 'token'
            foreach ($k in $tokenFormats.Keys) { if ($m.Value -cmatch "^$($tokenFormats[$k])$") { $kind = $k; break } }
            Add-Result 'S4' "$($f.FullName):$($h.LineNumber)" $kind "$($m.Value.Length) characters (value not shown): revoke and reissue if this server was exploited" $readers
        }
    }
    foreach ($h in $hits) {
        $found = ($h.Matches | ForEach-Object { $_.Value } | Sort-Object -Unique) -join ', '
        $detail = 'Keyword on this line; check whether a real secret follows it'
        if ($found -match 'machineKey' -and $h.Line -match 'AutoGenerate') { $detail = 'machineKey set to AutoGenerate (no fixed key in the file)' }
        elseif ($found -match 'machineKey' -and $h.Line -match '(validation|decryption)Key\s*=\s*"[0-9A-Fa-f]{16,}') { $detail = 'Explicit machine key in the file: rotate it if this server was exploited' }
        Add-Result 'S1' "$($f.FullName):$($h.LineNumber)" $found $detail $readers
    }
}

# ------------------------------------------------------------------ S2: environment variables
function Add-EnvHits($Where, $Pairs) {
    foreach ($kv in $Pairs) {
        if ($kv.Name -match $envRegex) { Add-Result 'S2' $Where $kv.Name (Describe-Value $kv.Value) 'n/a (every worker process inherits it)' }
    }
}
try {
    $m = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop
    Add-EnvHits 'Machine environment' ($m.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = [string]$_.Value } })
} catch { $problems.Add('Could not read the machine environment') }
foreach ($svc in 'WAS', 'W3SVC') {
    # REG_MULTI_SZ "Environment" on the services is passed to worker processes
    $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$svc" -Name Environment -ErrorAction SilentlyContinue).Environment
    foreach ($line in @($v)) {
        if ($line -match '^([^=]+)=(.*)$') { Add-EnvHits "$svc service environment" @([pscustomobject]@{ Name = $Matches[1]; Value = $Matches[2] }) }
    }
}
foreach ($p in $pools) {
    Add-EnvHits "App pool '$($p.Name)' (applicationHost.config)" ($p.Env | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Name = $_.name; Value = $_.value } })
}
Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -like 'S-1-5-82-*' -and $_.PSChildName -notlike '*_Classes' } | ForEach-Object {
    $sid = $_.PSChildName
    $u = Get-ItemProperty "Registry::HKEY_USERS\$sid\Environment" -ErrorAction SilentlyContinue
    if ($u) { Add-EnvHits "App pool profile $sid" ($u.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = [string]$_.Value } }) }
}

# ------------------------------------------------------------------ S3: AWS credential files
$awsDirs = @(Get-ChildItem 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName '.aws' })
$awsDirs += (Join-Path $env:windir 'ServiceProfiles\NetworkService\.aws'), (Join-Path $env:windir 'ServiceProfiles\LocalService\.aws'), (Join-Path $env:windir 'System32\config\systemprofile\.aws')
foreach ($d in $awsDirs) {
    foreach ($n in 'credentials', 'config') {
        $f = Join-Path $d $n
        if (-not (Test-Path -LiteralPath $f)) { continue }
        $profiles = (Select-String -LiteralPath $f -Pattern '^\s*\[([^\]]+)\]' -ErrorAction SilentlyContinue | ForEach-Object { $_.Matches[0].Groups[1].Value }) -join ', '
        $keys = @(Select-String -LiteralPath $f -Pattern '^\s*aws_secret_access_key\s*=' -ErrorAction SilentlyContinue).Count
        Add-Result 'S3' $f "profiles: $profiles" "$keys secret key line(s) (values not shown)" (Get-LowPrivReaders $f)
    }
}

# ------------------------------------------------------------------ MK: auto-generated machine keys
# Rapid7 (9 Dec 2026) saw attackers run "reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys /s".
# ASP.NET keeps one auto-generated key per account there, in a subkey named after the account's SID; accounts
# with a loaded profile keep theirs in HKU\<SID>\Software\Microsoft\ASP.NET\<version> instead. A site that sets
# its own <machineKey> in web.config doesn't use these (S1 finds those).
$poolBySid = @{}
foreach ($p in $pools) {
    $acct = switch ($p.Type) {
        'ApplicationPoolIdentity' { "IIS APPPOOL\$($p.Name)" }
        'SpecificUser' { $p.User }
        'LocalSystem' { 'NT AUTHORITY\SYSTEM' }
        'NetworkService' { 'NT AUTHORITY\NETWORK SERVICE' }
        'LocalService' { 'NT AUTHORITY\LOCAL SERVICE' }
        default { $null }
    }
    if (-not $acct) { continue }
    try { $psid = ([System.Security.Principal.NTAccount]$acct).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { continue }
    if ($poolBySid.ContainsKey($psid)) { $poolBySid[$psid] += ", $($p.Name)" } else { $poolBySid[$psid] = $p.Name }
}
function Get-KeyOwner([string]$Sid) {
    $who = try { ([System.Security.Principal.SecurityIdentifier]$Sid).Translate([System.Security.Principal.NTAccount]).Value } catch { 'unresolved: a deleted app pool or account?' }
    $use = if ($poolBySid.ContainsKey($Sid)) { "used by app pool(s): $($poolBySid[$Sid])" } else { 'no current app pool runs as this account' }
    return $who, $use
}
function Get-KeyAge($RegKey) {
    $v = $RegKey.GetValue('AutoGenKeyCreationTime')
    try {
        if ($v -is [byte[]] -and $v.Length -ge 8) { $v = [BitConverter]::ToInt64($v, 0) }
        if ($v -is [long] -or $v -is [int]) { return ', created ' + [DateTime]::FromFileTimeUtc([long]$v).ToString('yyyy-MM-dd HH:mm') + ' UTC' }
    } catch { }
    return ''
}
$mkFound = 0
foreach ($ver in '4.0.30319.0', '2.0.50727.0') {
    foreach ($hive in 'SOFTWARE', 'SOFTWARE\WOW6432Node') {
        $r = "HKLM:\$hive\Microsoft\ASP.NET\$ver\AutoGenKeys"
        foreach ($k in @(Get-ChildItem -LiteralPath $r -ErrorAction SilentlyContinue)) {
            $mkFound++
            $who, $use = Get-KeyOwner $k.PSChildName
            Add-Result 'MK' "$r\$($k.PSChildName)" $who "auto-generated machine key, $use$(Get-KeyAge $k) (value not shown)" 'n/a'
        }
    }
}
foreach ($u in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-' -and $_.PSChildName -notlike '*_Classes' })) {
    foreach ($ver in '4.0.30319.0', '2.0.50727.0') {
        $k = Get-Item -LiteralPath "Registry::HKEY_USERS\$($u.PSChildName)\Software\Microsoft\ASP.NET\$ver" -ErrorAction SilentlyContinue
        if (-not $k -or -not ($k.GetValueNames() -match '^AutoGenKey')) { continue }
        $mkFound++
        $who, $use = Get-KeyOwner $u.PSChildName
        Add-Result 'MK' "HKU\$($u.PSChildName)\Software\Microsoft\ASP.NET\$ver" $who "auto-generated machine key in a loaded profile, $use$(Get-KeyAge $k) (value not shown)" 'n/a'
    }
}
if (-not $mkFound) { $problems.Add('No auto-generated machine keys found. Profiles that are not loaded right now are not checked; S1 lists keys set in config files.') }

# ------------------------------------------------------------------ output
$name = 'NemesIIS_LeakScope_{0}_{1}.csv' -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd_HHmm')
$out = Join-Path $OutDir $name
$results | Export-Csv -NoTypeInformation -Path $out -Encoding UTF8
$results | Format-Table -AutoSize -Wrap
Write-Host "Scanned $scanned file(s) under $($roots.Count) site path(s) and the .NET config folders; skipped $skipped over $MaxFileMB MB."
if ($problems.Count) { Write-Host "$($problems.Count) problem(s):" -ForegroundColor Yellow; $problems | ForEach-Object { Write-Host "  $_" } }
Write-Host "`nSaved: $out" -ForegroundColor Green
Write-Host 'If this server was exploited: rotate every S2 secret, every S1/S3/S4 secret that a listed account can read,' -ForegroundColor Yellow
Write-Host 'and everything on a server whose pool runs as SYSTEM. Regenerate every MK machine key, and any set in config files,' -ForegroundColor Yellow
Write-Host 'after patching, not before: Rapid7 saw attackers steal them to get back in after a patch.' -ForegroundColor Yellow
