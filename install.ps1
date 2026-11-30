<#
.SYNOPSIS
  Install the pc-guardian skill for Claude Code (or any agent that reads a skills folder) on Windows.
.EXAMPLE
  .\install.ps1                                  # -> %USERPROFILE%\.claude\skills\pc-guardian
  .\install.ps1 -Target 'D:\agent\skills'        # another agent's skills folder
  .\install.ps1 -Mcp                             # also register the MCP server with Claude Code (needs node + claude CLI)
#>
[CmdletBinding()]
param(
    [string]$Target = (Join-Path $env:USERPROFILE '.claude\skills'),
    [switch]$Mcp
)
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'skills\pc-guardian'
if (-not (Test-Path -LiteralPath (Join-Path $src 'SKILL.md'))) { throw "Run this from the repository root (pc-guardian\SKILL.md not found next to it)." }
$dest = Join-Path $Target 'pc-guardian'
New-Item -ItemType Directory -Force -Path $Target | Out-Null
if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
Copy-Item -LiteralPath $src -Destination $dest -Recurse
# Files from a downloaded zip carry Mark-of-the-Web, which blocks PowerShell scripts; clear it for our own files only.
Get-ChildItem -LiteralPath $dest -Recurse -File | Unblock-File
Write-Output "Installed skill: $dest"

if ($Mcp) {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'node (>= 18) is required for the MCP server.' }
    if (-not (Get-Command claude -ErrorAction SilentlyContinue)) { throw 'The claude CLI was not found; see mcp\README.md for other clients.' }
    $server = Join-Path $PSScriptRoot 'mcp\server.mjs'
    & claude mcp add pc-guardian --scope user -e "PCG_SKILL_DIR=$dest" -- node $server
    Write-Output "Registered MCP server 'pc-guardian' with Claude Code."
}
else {
    Write-Output "MCP (optional): node `"$(Join-Path $PSScriptRoot 'mcp\server.mjs')`"   see mcp\README.md"
}
