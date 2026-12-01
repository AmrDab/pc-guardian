# pc-guardian launcher for Windows. Same commands and --options as pcg.sh on macOS/Linux;
# translates them to the PowerShell scripts' -Parameters (e.g. --recent-days 7 -> -RecentDays 7).
# Started by pcg.cmd (cmd/PowerShell) or pcg.sh (Git Bash). Run "pcg help" for usage.
$ErrorActionPreference = 'Stop'
$usage = @'
pc-guardian: free security check-up. Same commands on Windows, macOS and Linux.

  pcg scan [--checks a,b] [--path p] [--recent-days 30] [--out f.json] [--html f.html] [--elevate]
  pcg check <file-or-folder>...          check only these paths (is this download/app legit?)
  pcg fix <action> [--options] [--confirmed]
  pcg undo <id> [--confirmed]
  pcg list                               fixes made so far (ids for undo)
  pcg deep <tool> [--path p] [--package name] [--confirmed]
  pcg reputation <file>... [--sha256 h] [--confirmed]

Fixes, installs and lookups are dry runs until --confirmed. Quote lists in PowerShell: --checks "network,files".
'@

function ConvertTo-Pascal([string]$s) {
    -join ($s -split '-' | Where-Object { $_ } | ForEach-Object { $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) })
}

# --kebab-case options -> PowerShell parameters; bare words are returned as positionals.
function ConvertTo-Splat([object[]]$Words) {
    $switches = @('confirmed', 'elevate', 'virus-total')
    $rename = @{ pid = 'ProcessId'; out = 'OutFile' }
    $params = @{}
    $positional = @()
    for ($i = 0; $i -lt $Words.Count; $i++) {
        $w = [string]$Words[$i]
        if ($w -notmatch '^--([a-z][a-z0-9-]*)$') { $positional += $w; continue }
        $key = $Matches[1]
        $name = if ($rename.ContainsKey($key)) { $rename[$key] } else { ConvertTo-Pascal $key }
        if ($switches -contains $key) { $params[$name] = $true; continue }
        if ($i + 1 -ge $Words.Count) { throw "Option --$key needs a value." }
        $i++
        if ($params.ContainsKey($name)) { $params[$name] = @($params[$name]) + [string]$Words[$i] }   # repeated --path
        else { $params[$name] = [string]$Words[$i] }
    }
    @{ Params = $params; Positional = $positional }
}

$command = if ($args.Count) { [string]$args[0] } else { 'help' }
$parsed = ConvertTo-Splat @($args | Select-Object -Skip 1)
$p = $parsed.Params
$pos = @($parsed.Positional)

switch ($command) {
    'scan' { $target = 'scan' }
    'check' {
        $target = 'scan'
        $p['Path'] = @($p['Path']) + $pos | Where-Object { $_ }
        if (-not $p['Path']) { [Console]::Error.WriteLine('pcg check needs a file or folder.'); exit 2 }
        $pos = @()
    }
    'fix' {
        $target = 'remediate'
        if ($pos.Count) { $p['Action'] = $pos[0]; $pos = @($pos | Select-Object -Skip 1) }
        if (-not $p['Action']) { [Console]::Error.WriteLine('pcg fix needs an action, e.g. pcg fix quarantine --path <file>'); exit 2 }
        $p['Action'] = ConvertTo-Pascal ([string]$p['Action'])
    }
    'undo' {
        $target = 'remediate'; $p['Action'] = 'Undo'
        if ($pos.Count) { $p['Id'] = $pos[0]; $pos = @($pos | Select-Object -Skip 1) }
        if (-not $p['Id']) { [Console]::Error.WriteLine('pcg undo needs an id from "pcg list".'); exit 2 }
    }
    'list' { $target = 'remediate'; $p['Action'] = 'List' }
    'deep' {
        $target = 'deep-scan'
        if ($pos.Count) { $p['Tool'] = $pos[0]; $pos = @($pos | Select-Object -Skip 1) }
        if (-not $p['Tool']) { [Console]::Error.WriteLine('pcg deep needs a tool: install, yara, yara-procs, clamav, autoruns, sigcheck, outdated'); exit 2 }
    }
    'reputation' {
        $target = 'reputation'
        if ($pos.Count) { $p['Path'] = @($p['Path']) + $pos | Where-Object { $_ }; $pos = @() }
    }
    { $_ -in 'help', '-h', '--help' } { Write-Output $usage; exit 0 }
    default { [Console]::Error.WriteLine("Unknown command '$command'.`n`n$usage"); exit 2 }
}
if ($pos.Count) { [Console]::Error.WriteLine("Unexpected argument(s): $($pos -join ' ')"); exit 2 }

# In-process with real splatting: values are never re-parsed as a command line, so a scanned name
# such as 'x" -Confirmed "' stays one literal value and cannot turn a dry run into a change.
# No try/catch here: a caller's try makes every small per-file error inside the script fatal.
# The script runs exactly as it would on its own, and its own throws still end the run with exit 1.
$ErrorActionPreference = 'Continue'
$global:LASTEXITCODE = 0
& (Join-Path $PSScriptRoot "$target.ps1") @p
$ok = $?
# Success means 0, even if a native tool inside the script left another code behind.
if ($ok) { exit 0 }
if ($LASTEXITCODE) { exit $LASTEXITCODE }
exit 1
