<#
.SYNOPSIS
  pc-guardian fixes. Every action is a DRY RUN unless -Confirmed is passed, and every
  confirmed action is logged and (except StopProcess) can be reversed with -Action Undo -Id <id>.
.DESCRIPTION
  Pass -Confirmed only after the user has said yes to that specific action.
  State lives in %LOCALAPPDATA%\pc-guardian (quarantine\, backups\, actions.log).
.EXAMPLE
  remediate.ps1 -Action Quarantine -Path 'C:\Users\me\Downloads\invoice.pdf.exe'            # shows what would happen
  remediate.ps1 -Action Quarantine -Path 'C:\Users\me\Downloads\invoice.pdf.exe' -Confirmed # does it
  remediate.ps1 -Action Undo -Id 20261128-101500-ab12 -Confirmed
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Quarantine', 'DisableRegValue', 'SetRegValue', 'DisableTask', 'DisableService', 'StopProcess',
        'DefenderScan', 'UpdateDefender', 'Undo', 'List')]
    [string]$Action,
    [string]$Path,
    [string]$RegPath,      # PowerShell form, e.g. HKCU:\Software\Microsoft\Windows\CurrentVersion\Run
    [string]$Name,         # registry value name or service name
    [string]$Value,        # for SetRegValue
    [string]$TaskName,
    [string]$TaskPath = '\',
    [int]$ProcessId,
    [ValidateSet('QuickScan', 'FullScan', 'CustomScan')][string]$ScanType = 'QuickScan',
    [string]$Id,
    [switch]$Confirmed
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false   # JSON on stdout as UTF-8 (non-English paths)
$State = Join-Path $env:LOCALAPPDATA 'pc-guardian'
$QDir = Join-Path $State 'quarantine'
$BDir = Join-Path $State 'backups'
$Log = Join-Path $State 'actions.log'
New-Item -ItemType Directory -Force -Path $QDir, $BDir | Out-Null

function Write-Result([string]$Status, [string]$Message, $Data) {
    [ordered]@{ action = $Action; status = $Status; message = $Message; data = $Data } | ConvertTo-Json -Depth 6
}
function Write-Log($Entry) {
    $Entry.time = (Get-Date).ToString('s')
    Add-Content -LiteralPath $Log -Value ($Entry | ConvertTo-Json -Compress -Depth 6) -Encoding UTF8
}
function New-Backup([hashtable]$Record) {
    $Record.id = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 4))
    $Record.time = (Get-Date).ToString('s')
    $Record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $BDir "$($Record.id).json") -Encoding UTF8
    return $Record.id
}
function Stop-IfDryRun([string]$Plan, $Data) {
    if (-not $Confirmed) {
        Write-Result 'dry-run' "Would: $Plan. Ask the user; re-run with -Confirmed only after they say yes." $Data
        exit 0
    }
}
function Get-RegValueBackup([string]$Key, [string]$ValueName) {
    $k = Get-Item -LiteralPath $Key
    if ($k.GetValueNames() -notcontains $ValueName) { return $null }
    $kind = $k.GetValueKind($ValueName).ToString()
    $data = $k.GetValue($ValueName, $null, 'DoNotExpandEnvironmentNames')
    if ($kind -eq 'Binary') { $data = [Convert]::ToBase64String($data) }
    return @{ existed = $true; kind = $kind; data = $data }
}
function Restore-RegValue([string]$Key, [string]$ValueName, $Old) {
    if (-not $Old.existed) { Remove-ItemProperty -LiteralPath $Key -Name $ValueName -ErrorAction SilentlyContinue; return }
    $data = $Old.data
    switch ($Old.kind) {
        'Binary' { $data = [Convert]::FromBase64String($data) }
        'MultiString' { $data = [string[]]@($data) }
        'DWord' { $data = [int]$data }
        'QWord' { $data = [long]$data }
    }
    if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
    New-ItemProperty -LiteralPath $Key -Name $ValueName -PropertyType $Old.kind -Value $data -Force | Out-Null
}

try {
    switch ($Action) {
        'List' {
            $items = @(Get-ChildItem -LiteralPath $BDir -Filter *.json | Sort-Object Name | ForEach-Object { Get-Content -LiteralPath $_.FullName -Raw -Encoding UTF8 | ConvertFrom-Json })
            Write-Result 'ok' "$($items.Count) reversible action(s) recorded. Undo with -Action Undo -Id <id>." $items
        }

        'Quarantine' {
            if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { throw "Path not found: $Path" }
            $item = Get-Item -LiteralPath $Path -Force
            $hash = if (-not $item.PSIsContainer) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash } else { $null }
            Stop-IfDryRun "move '$Path' into $QDir (renamed so it cannot run; restorable)" @{ path = $Path; sha256 = $hash }
            $id = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), ([guid]::NewGuid().ToString('N').Substring(0, 4))
            $dest = Join-Path $QDir $id
            New-Item -ItemType Directory -Force -Path $dest | Out-Null
            $target = Join-Path $dest ($item.Name + '.quarantine')
            Move-Item -LiteralPath $Path -Destination $target   # fails if the file is running: stop the process first
            $rec = @{ type = 'quarantine'; original = $item.FullName; stored = $target; sha256 = $hash }
            $rec.id = $id; $rec.time = (Get-Date).ToString('s')
            $rec | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $BDir "$id.json") -Encoding UTF8
            Write-Log @{ action = 'Quarantine'; id = $id; path = $item.FullName; sha256 = $hash }
            Write-Result 'done' "Quarantined. Undo: -Action Undo -Id $id" $rec
        }

        { $_ -in 'DisableRegValue', 'SetRegValue' } {
            if (-not $RegPath -or -not $Name) { throw '-RegPath and -Name are required' }
            $old = Get-RegValueBackup $RegPath $Name
            if (-not $old) {
                if ($Action -eq 'DisableRegValue') { throw "Value '$Name' not found under $RegPath" }
                $old = @{ existed = $false }
            }
            $plan = if ($Action -eq 'DisableRegValue') { "remove registry value '$Name' from $RegPath (backed up)" } else { "set '$Name' under $RegPath to '$Value' (old value backed up)" }
            Stop-IfDryRun $plan @{ key = $RegPath; name = $Name; current = $old.data }
            $id = New-Backup @{ type = 'registry'; key = $RegPath; name = $Name; old = $old }
            if ($Action -eq 'DisableRegValue') { Remove-ItemProperty -LiteralPath $RegPath -Name $Name }
            else {
                $kind = if ($old.existed) { $old.kind } else { 'String' }
                New-ItemProperty -LiteralPath $RegPath -Name $Name -PropertyType $kind -Value $Value -Force | Out-Null
            }
            Write-Log @{ action = $Action; id = $id; key = $RegPath; name = $Name; old = $old.data; new = $Value }
            Write-Result 'done' "Done. Undo: -Action Undo -Id $id" @{ id = $id }
        }

        'DisableTask' {
            if (-not $TaskName) { throw '-TaskName is required' }
            $t = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath
            Stop-IfDryRun "disable scheduled task '$TaskPath$TaskName' (not deleted)" @{ state = [string]$t.State; actions = @($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) }
            $id = New-Backup @{ type = 'task'; task = $TaskName; path = $TaskPath; old_state = [string]$t.State }
            Disable-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath | Out-Null
            Write-Log @{ action = 'DisableTask'; id = $id; task = "$TaskPath$TaskName" }
            Write-Result 'done' "Task disabled. Undo: -Action Undo -Id $id" @{ id = $id }
        }

        'DisableService' {
            if (-not $Name) { throw '-Name (service name) is required' }
            $s = Get-CimInstance Win32_Service -Filter "Name='$($Name -replace "'", "''")'"
            if (-not $s) { throw "Service not found: $Name" }
            Stop-IfDryRun "stop service '$Name' and set it to Disabled (needs admin)" @{ path = $s.PathName; start_mode = $s.StartMode; state = $s.State }
            $id = New-Backup @{ type = 'service'; name = $Name; old_start = [string]$s.StartMode; was_running = $s.State -eq 'Running' }
            Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue
            Set-Service -Name $Name -StartupType Disabled
            Write-Log @{ action = 'DisableService'; id = $id; service = $Name; path = $s.PathName }
            Write-Result 'done' "Service disabled. Undo: -Action Undo -Id $id" @{ id = $id }
        }

        'StopProcess' {
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId"
            if (-not $p) { throw "No process with PID $ProcessId" }
            Stop-IfDryRun "force-stop '$($p.Name)' (PID $ProcessId). Not reversible; unsaved work in it is lost" @{ path = $p.ExecutablePath; command_line = $p.CommandLine }
            Stop-Process -Id $ProcessId -Force
            Write-Log @{ action = 'StopProcess'; pid = $ProcessId; name = $p.Name; path = $p.ExecutablePath; command_line = $p.CommandLine }
            Write-Result 'done' "Stopped $($p.Name)." @{ path = $p.ExecutablePath }
        }

        'DefenderScan' {
            if ($ScanType -eq 'CustomScan' -and -not $Path) { throw '-Path is required for CustomScan' }
            Stop-IfDryRun "run a Defender $ScanType$(if ($Path) { " of $Path" }). Defender may quarantine what it finds, per its own settings" $null
            $start = Get-Date
            if ($ScanType -eq 'CustomScan') { Start-MpScan -ScanType CustomScan -ScanPath $Path } else { Start-MpScan -ScanType $ScanType }
            $new = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $start.AddMinutes(-1) } |
                ForEach-Object { @{ threat_id = $_.ThreatID; resources = $_.Resources; action_success = $_.ActionSuccess } })
            Write-Log @{ action = 'DefenderScan'; type = $ScanType; path = $Path; detections = $new.Count }
            Write-Result 'done' "Defender $ScanType finished in $([int]((Get-Date) - $start).TotalSeconds)s with $($new.Count) detection(s)." $new
        }

        'UpdateDefender' {
            Stop-IfDryRun 'download the latest Defender virus definitions from Microsoft' $null
            Update-MpSignature
            Write-Log @{ action = 'UpdateDefender' }
            Write-Result 'done' "Definitions updated: $((Get-MpComputerStatus).AntivirusSignatureLastUpdated)" $null
        }

        'Undo' {
            $f = Join-Path $BDir "$Id.json"
            if (-not $Id -or -not (Test-Path -LiteralPath $f)) { throw "No backup with id '$Id'. Use -Action List." }
            $b = Get-Content -LiteralPath $f -Raw -Encoding UTF8 | ConvertFrom-Json
            Stop-IfDryRun "reverse $($b.type) action $Id" $b
            switch ($b.type) {
                'quarantine' {
                    if (Test-Path -LiteralPath $b.original) { throw "Something already exists at $($b.original); not overwriting." }
                    Move-Item -LiteralPath $b.stored -Destination $b.original
                    Remove-Item -LiteralPath (Split-Path $b.stored -Parent) -ErrorAction SilentlyContinue
                }
                'registry' { Restore-RegValue $b.key $b.name $b.old }
                'task' { if ($b.old_state -ne 'Disabled') { Enable-ScheduledTask -TaskName $b.task -TaskPath $b.path | Out-Null } }
                'service' {
                    $mode = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }[$b.old_start]
                    if (-not $mode) { $mode = 'Manual' }
                    Set-Service -Name $b.name -StartupType $mode
                    if ($b.was_running) { Start-Service -Name $b.name }
                }
            }
            Move-Item -LiteralPath $f -Destination (Join-Path $BDir "$Id.undone") -Force
            Write-Log @{ action = 'Undo'; id = $Id; type = $b.type }
            Write-Result 'done' "Reversed $($b.type) action $Id." $b
        }
    }
}
catch {
    $msg = $_.Exception.Message
    if ($msg -match 'denied|unauthori|privilege|elevat|0x80070005') { $msg += ' -> Needs admin: ask the user to run this command from an elevated PowerShell (Run as administrator).' }
    Write-Result 'error' $msg $null
    exit 1
}
