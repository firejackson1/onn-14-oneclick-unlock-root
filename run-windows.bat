@echo off
cd /d "%~dp0"

if not exist "cache\platform-tools\adb.exe" (
    powershell -ExecutionPolicy Bypass -File "%~dp0install-windows.ps1"
)

where py >nul 2>nul
if %ERRORLEVEL%==0 (
    py -3 "%~dp0onn_oneclick.py" %*
    exit /b %ERRORLEVEL%
)

python "%~dp0onn_oneclick.py" %*
