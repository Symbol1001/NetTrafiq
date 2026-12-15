# Uninstall current-user NetTrafiq install: stop process, clear NetTrafiq_* firewall
# rules (UAC may prompt), remove Start Menu / Startup shortcuts and optional app copy.
# Keeps %LOCALAPPDATA%\NetTrafiq data by default; pass -PurgeData to delete databases.
param(
    [switch]$PurgeData
)
$ErrorActionPreference = "Continue"

Get-Process -Name "NetTrafiq" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

# Clear managed Windows Firewall rules (may prompt UAC if not elevated)
$exeCandidates = @(
    (Join-Path $PSScriptRoot "NetTrafiq.exe"),
    (Join-Path $env:LOCALAPPDATA "NetTrafiq\app\NetTrafiq.exe")
) | Where-Object { Test-Path $_ }

$cleared = $false
foreach ($exe in $exeCandidates) {
    try {
        # Reuse the elevate-helper path by writing a one-shot clear command via the app itself is heavy;
        # fall back to netsh name scan for NetTrafiq_*.
        $show = & netsh advfirewall firewall show rule name=all 2>$null | Out-String
        $names = [regex]::Matches($show, '(?m)^\s*(?:Rule Name|規則名稱)\s*:\s*(NetTrafiq_[^\r\n]+)') |
            ForEach-Object { $_.Groups[1].Value.Trim() } | Select-Object -Unique
        foreach ($n in $names) {
            & netsh advfirewall firewall delete rule name="$n" | Out-Null
            $cleared = $true
        }
        break
    } catch {}
}
if ($cleared) { Write-Host "Removed NetTrafiq_* firewall rules (best-effort)." }

$programs = [Environment]::GetFolderPath("Programs")
$shortcutDir = Join-Path $programs "NetTrafiq"
if (Test-Path $shortcutDir) { Remove-Item -Recurse -Force $shortcutDir }

$startupLnk = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup\NetTrafiq.lnk"
if (Test-Path $startupLnk) { Remove-Item -Force $startupLnk }

$installDir = Join-Path $env:LOCALAPPDATA "NetTrafiq\app"
if (Test-Path $installDir) { Remove-Item -Recurse -Force $installDir }

if ($PurgeData) {
    $data = Join-Path $env:LOCALAPPDATA "NetTrafiq"
    if (Test-Path $data) {
        Remove-Item -Recurse -Force $data
        Write-Host "Purged $data"
    }
} else {
    Write-Host "Kept user data under %LOCALAPPDATA%\NetTrafiq (use -PurgeData to delete)."
}

Write-Host "Uninstall finished."
