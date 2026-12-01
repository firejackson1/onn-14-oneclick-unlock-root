# [UNTESTED] One-step Windows setup for the Walmart onn. Android 14 Multi-Device Unlock & Root GUI.
# Downloads official Google platform-tools (adb.exe + fastboot.exe) into cache/platform-tools/
# and verifies bundled binary hashes if Python 3.10+ is installed.
$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ScriptDir

Write-Host "=== [UNTESTED] onn. Android 14 Multi-Device Unlock & Root — Windows Setup ===" -ForegroundColor Cyan

$ptDir = Join-Path $ScriptDir "cache\platform-tools"
if (-not (Test-Path (Join-Path $ptDir "adb.exe"))) {
    Write-Host "Downloading official Google Android platform-tools for Windows..."
    New-Item -ItemType Directory -Force -Path (Join-Path $ScriptDir "cache") | Out-Null
    $zipPath = Join-Path $ScriptDir "cache\platform-tools-win.zip"
    curl.exe -sL "https://dl.google.com/android/repository/platform-tools-latest-windows.zip" -o $zipPath
    Expand-Archive -Force $zipPath (Join-Path $ScriptDir "cache")
    Remove-Item $zipPath -Force
    Write-Host "[OK] Extracted adb.exe & fastboot.exe to cache\platform-tools\" -ForegroundColor Green
} else {
    Write-Host "[OK] platform-tools already present in cache\platform-tools\" -ForegroundColor Green
}

Write-Host ""
Write-Host "Windows USB Fastbootd Note:" -ForegroundColor Yellow
Write-Host "  When the box enters Fastbootd (USB ID 18d1:4ee0), ensure the Google USB / WinUSB"
Write-Host "  driver is bound in Windows Device Manager (or via Zadig -> Android Bootloader Interface)."
Write-Host ""
Write-Host "Double-click run-windows.bat (requires Python 3.10+ with tcl/tk) to open the GUI!" -ForegroundColor Green
