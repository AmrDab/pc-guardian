<#
.SYNOPSIS
  Optional deeper scans with free / open-source tools. Installs and downloads need -Confirmed.
.DESCRIPTION
  -Tool install  -Package autoruns|sigcheck|yara|clamav   winget install from the official winget source
  -Tool autoruns     Sysinternals autorunsc: every autostart location, non-Microsoft, unverified entries
  -Tool sigcheck     Sysinternals sigcheck: unsigned executables under -Path
  -Tool yara         YARA + YARA-Forge "core" rules (downloaded on first use) against -Path
  -Tool yara-procs   Same rules against the MEMORY of risky running processes (or -ProcessId): fileless malware
  -Tool clamav       ClamAV signatures (downloaded on first use, ~300 MB) against -Path
  -Tool outdated     winget list of apps with available updates (old versions = known bugs)
  Scans only read. Nothing found is deleted; use remediate.ps1 for fixes.
.EXAMPLE
  deep-scan.ps1 -Tool install -Package yara -Confirmed
  deep-scan.ps1 -Tool yara -Path "$env:USERPROFILE\Downloads" -Confirmed
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('install', 'autoruns', 'sigcheck', 'yara', 'yara-procs', 'clamav', 'outdated')][string]$Tool,
    [ValidateSet('autoruns', 'sigcheck', 'yara', 'clamav')][string]$Package,
    [string]$Path,
    [int]$ProcessId,       # yara-procs: scan just this process
    [string]$Rules,        # yara: use this .yar file instead of the YARA-Forge core set
    [switch]$VirusTotal,   # autoruns/sigcheck: also look hashes up on VirusTotal (hashes only, never uploads)
    [switch]$Confirmed
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false   # JSON on stdout as UTF-8 (non-English paths)
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$State = Join-Path $env:LOCALAPPDATA 'pc-guardian'
New-Item -ItemType Directory -Force -Path $State | Out-Null

$Pkgs = @{
    autoruns = @{ Id = 'Microsoft.Sysinternals.Autoruns'; Exe = @('autorunsc64', 'autorunsc'); License = 'Sysinternals EULA (free, Microsoft)' }
    sigcheck = @{ Id = 'Microsoft.Sysinternals.Sigcheck'; Exe = @('sigcheck64', 'sigcheck'); License = 'Sysinternals EULA (free, Microsoft)' }
    yara     = @{ Id = 'VirusTotal.YARA'; Exe = @('yara64', 'yara'); License = 'BSD-3-Clause' }
    clamav   = @{ Id = 'Cisco.ClamAV'; Exe = @('clamscan'); License = 'GPL-2.0' }
}

function Out-Json([string]$Status, [string]$Message, $Data) {
    [ordered]@{ action = $Tool; status = $Status; message = $Message; data = $Data } | ConvertTo-Json -Depth 6
}
function Stop-IfDryRun([string]$Plan) {
    if (-not $Confirmed) { Out-Json 'dry-run' "Would: $Plan. Ask the user; re-run with -Confirmed after they say yes." $null; exit 0 }
}
function Find-Tool([string[]]$Names) {
    foreach ($n in $Names) { $c = Get-Command $n -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($c) { return $c.Source } }
    foreach ($root in @("$env:LOCALAPPDATA\Microsoft\WinGet\Links", "$env:LOCALAPPDATA\Microsoft\WinGet\Packages", "$env:ProgramFiles\WinGet\Packages", "$env:ProgramFiles\ClamAV")) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($n in $Names) {
            $f = Get-ChildItem -LiteralPath $root -Filter "$n.exe" -Recurse -Depth 3 -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($f) { return $f.FullName }
        }
    }
    return $null
}
function Need-Tool([string]$Key) {
    $exe = Find-Tool $Pkgs[$Key].Exe
    if (-not $exe) { Out-Json 'missing' "$Key is not installed. Offer: deep-scan.ps1 -Tool install -Package $Key -Confirmed" $null; exit 2 }
    return $exe
}
# Sysinternals tools write UTF-16 when redirected; read the raw bytes and pick the encoding.
function Invoke-Captured([string]$Exe, [string[]]$Arguments) {
    $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
    $quoted = $Arguments | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } }
    $p = Start-Process -FilePath $Exe -ArgumentList $quoted -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
    $decode = {
        param($bytes)
        $t = if ($bytes.Length -gt 1 -and ($bytes[1] -eq 0 -or ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE))) { [Text.Encoding]::Unicode.GetString($bytes) } else { [Text.Encoding]::UTF8.GetString($bytes) }
        $t.TrimStart([char]0xFEFF)
    }
    $text = & $decode ([IO.File]::ReadAllBytes($out))
    $errText = & $decode ([IO.File]::ReadAllBytes($err))
    Remove-Item $out, $err -ErrorAction SilentlyContinue
    return @{ Code = $p.ExitCode; Text = $text; Err = $errText }
}
# YARA-Forge core rules, downloaded on first use (needs -Confirmed) and refreshed every 14 days; or -Rules <file>.
function Get-YaraRules {
    if ($Rules) { return Get-Item -LiteralPath $Rules }
    $dir = Join-Path $State 'yara'
    $f = Get-ChildItem -LiteralPath $dir -Filter '*.yar' -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($f -and $f.LastWriteTime -ge (Get-Date).AddDays(-14)) { return $f }
    Stop-IfDryRun 'download the YARA-Forge core rule set (~2 MB zip, github.com/YARAHQ/yara-forge, each rule under its own upstream license) and run the scan'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $zip = Join-Path $dir 'core.zip'
    Invoke-WebRequest -Uri 'https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip' -OutFile $zip -UseBasicParsing
    Expand-Archive -LiteralPath $zip -DestinationPath $dir -Force
    Remove-Item $zip
    $f = Get-ChildItem -LiteralPath $dir -Filter '*.yar' -Recurse | Select-Object -First 1
    $f.LastWriteTime = Get-Date
    return $f
}
function Need-Path { if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { throw '-Path <file or folder> is required and must exist' } }

try {
    switch ($Tool) {
        'install' {
            if (-not $Package) { throw '-Package is required' }
            $pk = $Pkgs[$Package]
            if (Find-Tool $pk.Exe) { Out-Json 'ok' "$Package is already installed." $null; break }
            if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'winget is not available (install "App Installer" from the Microsoft Store).' }
            Stop-IfDryRun "install $($pk.Id) with winget from the official winget source; this accepts its license ($($pk.License)). ClamAV shows a Windows admin prompt"
            $o = & winget install --id $pk.Id --exact --source winget --accept-package-agreements --accept-source-agreements --disable-interactivity 2>&1 | Out-String
            $exe = Find-Tool $pk.Exe
            if ($exe) { Out-Json 'done' "Installed $($pk.Id): $exe" $null } else { Out-Json 'error' "winget finished but $Package was not found." ($o -split "`n" | Select-Object -Last 8) }
        }

        'autoruns' {
            $exe = Need-Tool 'autoruns'
            if ($VirusTotal) { Stop-IfDryRun 'send autostart file hashes (not files) to VirusTotal' }
            $csv = Join-Path $env:TEMP "pcg-autoruns-$PID.csv"
            $a = @('-accepteula', '-nobanner', '-a', '*', '-c', '-h', '-s', '-m', '-t', '-o', $csv)
            if ($VirusTotal) { $a += @('-v', '-vt') }
            $a += '*'
            $null = Invoke-Captured $exe $a
            $rows = @(Get-Content -LiteralPath $csv | Where-Object { $_.Trim() } | ConvertFrom-Csv)
            Remove-Item $csv -ErrorAction SilentlyContinue
            $missing = @($rows | Where-Object { $_.'Image Path' -match '^File not found' })
            # Store (MSIX) apps show as "Not verified" because autorunsc checks per-file signatures, not the package's.
            $sus = @($rows | Where-Object { $_.'Image Path' -and $_.'Image Path' -notmatch '^File not found' -and
                    (($_.Signer -notmatch '^\(Verified\)' -and $_.Category -ne 'Packaged Apps') -or ($_.'VT detection' -match '^[1-9]')) } |
                Select-Object Category, 'Entry Location', Entry, Enabled, Signer, Company, 'Image Path', 'Launch String', 'SHA-256', 'VT detection')
            # Missing targets are mostly Windows placeholders (Known DLLs, old drivers) or uninstall leftovers; listed apart so they don't drown real hits.
            Out-Json 'done' "$($rows.Count) non-Microsoft autostart entries; $($sus.Count) not verified-signed (or VT hits); $($missing.Count) point to missing files." @{
                unverified = $sus; missing_targets = @($missing | Where-Object { $_.Category -notin 'Known DLLs', 'Drivers', 'Codecs' } | Select-Object Category, Entry, 'Image Path') }
        }

        'sigcheck' {
            Need-Path; $exe = Need-Tool 'sigcheck'
            if ($VirusTotal) { Stop-IfDryRun 'send file hashes (not files) under the path to VirusTotal' }
            $a = @('-accepteula', '-nobanner', '-s', '-e', '-u', '-h', '-c')
            if ($VirusTotal) { $a += @('-v', '-vt') }
            $r = Invoke-Captured $exe ($a + $Path)
            $rows = @($r.Text -split "`r?`n" | Where-Object { $_.Trim() } | ConvertFrom-Csv)
            Out-Json 'done' "$($rows.Count) unsigned executable(s) under $Path." @{ files = @($rows | Select-Object Path, Verified, Publisher, Company, Description, Product, SHA256, 'VT detection') }
        }

        'yara-procs' {
            # Memory scan: catches malware that lives only in RAM or unpacks itself after start (fileless / packed).
            $exe = Need-Tool 'yara'; $ruleFile = Get-YaraRules
            $procs = @(Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -gt 4 })
            if ($ProcessId) { $targets = @($procs | Where-Object { $_.ProcessId -eq $ProcessId }) }
            else {
                # Default: running programs without a valid signature (the risky ones). Memory scans cost ~10-40 s per
                # process, so cap the list; pass -ProcessId to scan a specific one.
                $seen = @{}
                $targets = @($procs | Where-Object {
                        $p = $_.ExecutablePath
                        $p -and $p -notlike "$env:ProgramFiles\WindowsApps\*" -and -not $seen.ContainsKey($p) -and
                        ($seen[$p] = 1) -and (Get-AuthenticodeSignature -LiteralPath $p).Status -ne 'Valid'
                    } | Select-Object -First 15)
            }
            $hits = New-Object System.Collections.Generic.List[object]; $denied = 0; $timedOut = 0
            foreach ($t in $targets) {
                $r = Invoke-Captured $exe @('-w', '-f', '-a', '20', $ruleFile.FullName, [string]$t.ProcessId)
                foreach ($l in ($r.Text -split "`r?`n" | Where-Object { $_ -match '^(\S+)\s+\d+$' })) {
                    $hits.Add([pscustomobject]@{ rule = ($l -split '\s+')[0]; pid = $t.ProcessId; process = $t.Name; path = $t.ExecutablePath })
                }
                if ($r.Err -match 'timeout|timed out') { $timedOut++ }
                elseif ($r.Err -match 'could not attach|access denied|error') { $denied++ }
            }
            $msg = "$($hits.Count) YARA match(es) in the memory of $($targets.Count) unsigned process(es)."
            if ($timedOut) { $msg += " $timedOut stopped at the 20 s limit (partly scanned)." }
            if ($denied) { $msg += " $denied process(es) could not be read (protected or another user's; run as admin for more)." }
            Out-Json 'done' $msg @{ matches = $hits; scanned = @($targets | ForEach-Object { "$($_.Name) ($($_.ProcessId))" }) }
        }

        'yara' {
            Need-Path; $exe = Need-Tool 'yara'
            $ruleFile = Get-YaraRules
            $note = ''
            if ((Get-Item -LiteralPath $Path).PSIsContainer) {
                # YARA does not unpack archives: byte-pattern rules hit random compressed data (false alarms) and big
                # archives make scans very slow. Cloud-only placeholders would be downloaded. Skip all three.
                $all = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { -not ([int]$_.Attributes -band 0x441000) })
                $list = @($all | Where-Object { $_.Extension -notmatch '^\.(zip|7z|rar|gz|tgz|bz2|xz|zst|cab|jar|apk|whl|nupkg)$' -and $_.Length -le 256MB })
                if ($all.Count -gt $list.Count) { $note = " Skipped $($all.Count - $list.Count) compressed archive(s) / files over 256 MB; scan archives with -Tool clamav, which unpacks them." }
                $lf = [IO.Path]::GetTempFileName()
                # yara on Windows reads --scan-list as UTF-16LE and treats a BOM as part of the first path: no BOM.
                $lines = (@($list | ForEach-Object { $_.FullName }) -join "`r`n") + "`r`n"
                [IO.File]::WriteAllBytes($lf, [Text.Encoding]::Unicode.GetBytes($lines))
                $r = Invoke-Captured $exe @('-w', '-p', '4', '--scan-list', $ruleFile.FullName, $lf)
                Remove-Item $lf -ErrorAction SilentlyContinue
            }
            else { $r = Invoke-Captured $exe @('-w', $ruleFile.FullName, $Path) }
            $hits = @($r.Text -split "`r?`n" | Where-Object { $_ -match '^(\S+)\s+(.+)$' } | ForEach-Object { $m = $_ -match '^(\S+)\s+(.+)$'; [pscustomobject]@{ rule = $Matches[1]; file = $Matches[2] } })
            $errs = @($r.Err -split "`r?`n" | Where-Object { $_.Trim() })
            $msg = "$($hits.Count) YARA match(es) in $Path using $($ruleFile.Name).$note"
            if ($errs.Count) { $msg += " $($errs.Count) file(s) could not be read (locked/in use)." }
            $status = 'done'
            if (($r.Code -ne 0 -and -not $hits.Count) -or ($list -and $errs.Count -ge $list.Count)) {
                $status = 'error'; $msg = "yara exited $($r.Code): $(($errs + ($r.Text -split "`n")) | Select-Object -First 3)"
            }
            Out-Json $status $msg @{ matches = $hits; read_errors = @($errs | Select-Object -First 10) }
        }

        'clamav' {
            Need-Path; $exe = Need-Tool 'clamav'
            $fresh = Join-Path (Split-Path $exe) 'freshclam.exe'
            $cdir = Join-Path $State 'clamav'; $db = Join-Path $cdir 'db'; $conf = Join-Path $cdir 'freshclam.conf'
            New-Item -ItemType Directory -Force -Path $db | Out-Null
            if (-not (Test-Path -LiteralPath $conf)) { Set-Content -LiteralPath $conf -Encoding ASCII -Value @("DatabaseDirectory $db", 'DatabaseMirror database.clamav.net') }
            $hasDb = Get-ChildItem -LiteralPath $db -Include *.cvd, *.cld -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $hasDb -or $hasDb.LastWriteTime -lt (Get-Date).AddDays(-2)) {
                Stop-IfDryRun 'download/refresh ClamAV virus signatures (~300 MB first time) from database.clamav.net, then scan the path'
                $u = Invoke-Captured $fresh @("--config-file=$conf")
                if ($u.Code -ne 0) { throw "freshclam failed: $(($u.Text -split "`n" | Select-Object -Last 3) -join ' ')" }
            }
            $r = Invoke-Captured $exe @("--database=$db", '-r', '-i', $Path)
            $hits = @($r.Text -split "`r?`n" | Where-Object { $_ -match ': (.+) FOUND$' } | ForEach-Object { $null = $_ -match '^(.*): (.+) FOUND$'; [pscustomobject]@{ file = $Matches[1]; signature = $Matches[2] } })
            Out-Json 'done' "$($hits.Count) ClamAV detection(s) in $Path." @{ detections = $hits; summary = @($r.Text -split "`r?`n" | Where-Object { $_ -match '^(Scanned files|Infected files|Time):' }) }
        }

        'outdated' {
            if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'winget is not available.' }
            $o = & winget upgrade --include-unknown --source winget --accept-source-agreements --disable-interactivity 2>&1 | Out-String
            $lines = @($o -split "`r?`n" | Where-Object { $_ -match '\S' -and $_ -notmatch '^[\s\-\\|/]+$' })
            Out-Json 'done' 'Apps with updates available (raw winget table). Updating fixes known bugs/vulnerabilities: winget upgrade --id <Id>' @{ table = $lines }
        }
    }
}
catch {
    Out-Json 'error' $_.Exception.Message $null
    exit 1
}
