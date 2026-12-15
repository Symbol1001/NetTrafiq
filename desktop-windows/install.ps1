# Install NetTrafiq for the current user (Start Menu shortcut + optional autostart).
# Does not require Administrator. Run from the folder that contains NetTrafiq.exe.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$exe = Join-Path $PSScriptRoot "NetTrafiq.exe"
if (-not (Test-Path $exe)) { throw "NetTrafiq.exe not found beside install.ps1" }

$appData = Join-Path $env:LOCALAPPDATA "NetTrafiq"
$installDir = Join-Path $appData "app"
New-Item -ItemType Directory -Force -Path $installDir | Out-Null
Copy-Item $exe (Join-Path $installDir "NetTrafiq.exe") -Force
if (Test-Path (Join-Path $PSScriptRoot "uninstall.ps1")) {
    Copy-Item (Join-Path $PSScriptRoot "uninstall.ps1") (Join-Path $installDir "uninstall.ps1") -Force
}

$programs = [Environment]::GetFolderPath("Programs")
$shortcutDir = Join-Path $programs "NetTrafiq"
New-Item -ItemType Directory -Force -Path $shortcutDir | Out-Null
$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut((Join-Path $shortcutDir "NetTrafiq.lnk"))
$lnk.TargetPath = Join-Path $installDir "NetTrafiq.exe"
$lnk.WorkingDirectory = $installDir
$lnk.Description = "NetTrafiq — Real-Time Network Visibility & Control"
$lnk.Save()

Write-Host "Installed to $installDir"
Write-Host "Start Menu: $shortcutDir\NetTrafiq.lnk"
Write-Host "To enable autostart, copy the shortcut into:"
Write-Host "  $env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"
