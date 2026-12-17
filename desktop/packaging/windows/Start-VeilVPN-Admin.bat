@echo off
setlocal
set "VEIL_DIR=%~dp0"
cd /d "%VEIL_DIR%"
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath (Join-Path $env:VEIL_DIR 'VeilVPN.exe') -ArgumentList 'gui' -WorkingDirectory $env:VEIL_DIR -Verb RunAs"
  exit /b
)
start "" "%VEIL_DIR%VeilVPN.exe" gui
