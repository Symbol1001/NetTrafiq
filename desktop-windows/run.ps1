# Run NetTrafiq — Real-Time Network Visibility & Control
$ErrorActionPreference = "Stop"
$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
    $env:PATH = "$cargoBin;$env:PATH"
}

Set-Location $PSScriptRoot
$bin = Join-Path $PSScriptRoot "target\release\NetTrafiq.exe"
if (Test-Path $bin) {
    Start-Process -FilePath $bin -ArgumentList $args
} else {
    cargo run --release -- @args
}
