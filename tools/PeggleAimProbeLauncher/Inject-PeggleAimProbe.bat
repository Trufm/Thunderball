@echo off
setlocal
set "SCRIPT=%~dp0PeggleAimProbeLauncher.ps1"
set "PS32=%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe"

if not exist "%PS32%" (
    set "PS32=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
)
if not exist "%PS32%" (
    echo 32-bit Windows PowerShell was not found.
    pause
    exit /b 1
)

start "" "%PS32%" -NoProfile -STA -ExecutionPolicy Bypass -File "%SCRIPT%"
