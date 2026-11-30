@echo off
rem pc-guardian launcher for Windows (cmd or PowerShell). Same commands as pcg.sh: pcg.cmd help
setlocal
rem A PowerShell 7 module path leaking into Windows PowerShell 5.1 hides built-in cmdlets.
set "PSModulePath="
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\pcg.ps1" %*
exit /b %ERRORLEVEL%
