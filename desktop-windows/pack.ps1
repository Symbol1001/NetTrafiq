# Package portable single-file NetTrafiq.exe (+ ZIP archive) into dist\
# Optional Authenticode signing when NETTRAFIQ_SIGN_CERT (thumbprint or PFX path) is set.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$bin = "target\release\NetTrafiq.exe"
if (-not (Test-Path $bin)) { .\build.ps1 }
if (Test-Path "dist") { Remove-Item -Recurse -Force "dist" }
New-Item -ItemType Directory -Path "dist" | Out-Null
Copy-Item $bin "dist\NetTrafiq.exe"

function Invoke-OptionalSign {
    param([string]$Path)
    $cert = $env:NETTRAFIQ_SIGN_CERT
    if ([string]::IsNullOrWhiteSpace($cert)) {
        Write-Host "[pack] NETTRAFIQ_SIGN_CERT not set — skipping Authenticode signature."
        return
    }
    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if (-not $signtool) {
        $candidates = @(
            "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe",
            "${env:ProgramFiles}\Windows Kits\10\bin\*\x64\signtool.exe"
        ) | ForEach-Object { Get-Item $_ -ErrorAction SilentlyContinue } | Sort-Object FullName -Descending
        if ($candidates) { $signtool = $candidates[0] }
    }
    if (-not $signtool) {
        Write-Warning "[pack] signtool.exe not found — skipping signature."
        return
    }
    $tool = if ($signtool.Source) { $signtool.Source } else { $signtool.FullName }
    $ts = if ($env:NETTRAFIQ_TIMESTAMP_URL) { $env:NETTRAFIQ_TIMESTAMP_URL } else { "http://timestamp.digicert.com" }
    if (Test-Path $cert) {
        & $tool sign /fd SHA256 /td SHA256 /tr $ts /f $cert $(if ($env:NETTRAFIQ_SIGN_PASSWORD) { @("/p", $env:NETTRAFIQ_SIGN_PASSWORD) }) $Path
    } else {
        & $tool sign /fd SHA256 /td SHA256 /tr $ts /sha1 $cert $Path
    }
    if ($LASTEXITCODE -ne 0) { throw "signtool failed with exit $LASTEXITCODE" }
    Write-Host "[pack] Signed: $Path"
}

Invoke-OptionalSign "dist\NetTrafiq.exe"

# Portable ZIP
Compress-Archive -Path "dist\NetTrafiq.exe" -DestinationPath "dist\NetTrafiq-windows-x64-portable.zip" -Force

# Lightweight install / uninstall scripts shipped beside the exe
Copy-Item ".\install.ps1" "dist\install.ps1" -ErrorAction SilentlyContinue
Copy-Item ".\uninstall.ps1" "dist\uninstall.ps1" -ErrorAction SilentlyContinue

Get-ChildItem "dist" | Select-Object Name, Length, LastWriteTime
