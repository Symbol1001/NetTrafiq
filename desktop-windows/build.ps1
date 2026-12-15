# Build NetTrafiq — Real-Time Network Visibility & Control (Native Windows GPU App)
$ErrorActionPreference = "Stop"
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
    $env:PATH = "$cargoBin;$env:PATH"
}

Set-Location $PSScriptRoot

# Close any running NetTrafiq.exe before linking so Windows does not lock target\release\NetTrafiq.exe (os error 5)
$running = Get-Process -Name "NetTrafiq" -ErrorAction SilentlyContinue
if ($running) {
    Write-Host "Stopping running NetTrafiq.exe (PID: $($running.Id -join ', '))..." -ForegroundColor Yellow
    try {
        $running | Stop-Process -Force -ErrorAction Stop
        Start-Sleep -Milliseconds 400
    } catch {
        throw "Unable to stop NetTrafiq.exe (it may be running as Administrator). Right-click the NetTrafiq tray icon -> Quit, then run .\build.ps1 again."
    }
}

cargo build --release
if ($LASTEXITCODE -ne 0) {
    throw "cargo build --release failed with exit code $LASTEXITCODE (if NetTrafiq.exe is running, close it first)."
}
Get-Item "target\release\NetTrafiq.exe" | Select-Object FullName, Length, LastWriteTime
