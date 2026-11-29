<#
.SYNOPSIS
  Look up file hashes (SHA-256) in free reputation services. Sends ONLY hashes, never files.
.DESCRIPTION
  - CIRCL hashlookup (no key): is this a known-good file (NSRL / vendor sets)?
  - MalwareBazaar (free key in $env:ABUSECH_AUTH_KEY, from https://auth.abuse.ch/): is it known malware?
  - VirusTotal (free key in $env:VT_API_KEY): how many engines flag it? Free tier = 4 lookups/min.
  Dry run unless -Confirmed (the user should OK sending hashes to these services once).
.EXAMPLE
  reputation.ps1 -Path 'C:\Users\me\Downloads\setup.exe' -Confirmed
  reputation.ps1 -Sha256 498DB0F2...BE9 -Confirmed
#>
[CmdletBinding()]
param(
    [string[]]$Path,
    [string[]]$Sha256,
    [switch]$Confirmed
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false   # JSON on stdout as UTF-8 (non-English paths)
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
# powershell.exe -File hands lists over as one "a,b" string
$Path = @($Path | Where-Object { $_ } | ForEach-Object { if (Test-Path -LiteralPath $_) { $_ } else { $_ -split ',' } })
$hashes = @($Sha256 | ForEach-Object { $_ -split ',' } | Where-Object { $_ } | ForEach-Object { $_.Trim().ToUpperInvariant() })
function Out-Result($Status, $Message, $Data) { [ordered]@{ action = 'reputation'; status = $Status; message = $Message; data = $Data } | ConvertTo-Json -Depth 6 }
foreach ($p in $Path) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Out-Result 'error' "Cannot read file: $p" $null; exit 1 }
    $hashes += (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
}
$hashes = @($hashes | Where-Object { $_ -match '^[0-9A-F]{64}$' } | Select-Object -Unique)
if (-not $hashes.Count) { Out-Result 'error' 'Give -Path or -Sha256 (64 hex chars).' $null; exit 1 }

$services = @('CIRCL hashlookup')
if ($env:ABUSECH_AUTH_KEY) { $services += 'MalwareBazaar' }
if ($env:VT_API_KEY) { $services += 'VirusTotal' }
if (-not $Confirmed) {
    Out-Result 'dry-run' "Would send $($hashes.Count) SHA-256 hash(es) (not the files) to: $($services -join ', '). Ask the user, then re-run with -Confirmed." @{ hashes = $hashes }
    exit 0
}

function Get-Status($err) { try { [int]$err.Exception.Response.StatusCode } catch { 0 } }

$results = foreach ($h in $hashes) {
    $r = [ordered]@{ sha256 = $h }

    try {
        $c = Invoke-RestMethod -Uri "https://hashlookup.circl.lu/lookup/sha256/$h" -Headers @{ Accept = 'application/json' } -TimeoutSec 20
        $r.circl = [ordered]@{ known_good_set = $true; name = $c.FileName; product = $c.ProductCode.ProductName; source = $c.source; trust = $c.'hashlookup:trust' }
    }
    catch { $r.circl = if ((Get-Status $_) -eq 404) { @{ known_good_set = $false } } else { @{ error = $_.Exception.Message } } }

    if ($env:ABUSECH_AUTH_KEY) {
        try {
            $m = Invoke-RestMethod -Method Post -Uri 'https://mb-api.abuse.ch/api/v1/' -Headers @{ 'Auth-Key' = $env:ABUSECH_AUTH_KEY } -Body @{ query = 'get_info'; hash = $h } -TimeoutSec 20
            $r.malwarebazaar = if ($m.query_status -eq 'ok') {
                $d = $m.data[0]; [ordered]@{ known_malware = $true; signature = $d.signature; tags = $d.tags; first_seen = $d.first_seen; file_name = $d.file_name }
            } else { [ordered]@{ known_malware = $false; status = $m.query_status } }
        }
        catch { $r.malwarebazaar = @{ error = $_.Exception.Message } }
    }

    if ($env:VT_API_KEY) {
        try {
            $v = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$h" -Headers @{ 'x-apikey' = $env:VT_API_KEY } -TimeoutSec 30
            $s = $v.data.attributes.last_analysis_stats
            $r.virustotal = [ordered]@{ found = $true; malicious = $s.malicious; suspicious = $s.suspicious; harmless = $s.harmless; undetected = $s.undetected
                label = $v.data.attributes.popular_threat_classification.suggested_threat_label; name = $v.data.attributes.meaningful_name }
        }
        catch { $r.virustotal = if ((Get-Status $_) -eq 404) { @{ found = $false } } else { @{ error = $_.Exception.Message } } }
        if ($hashes.Count -gt 1) { Start-Sleep -Seconds 16 }   # free tier: 4 requests/minute
    }
    [pscustomobject]$r
}
Out-Result 'done' "Looked up $($hashes.Count) hash(es) in: $($services -join ', ')." ([ordered]@{ services = $services; results = @($results) })
