# Download free offline DB-IP City Lite + ASN Lite (.mmdb) databases into %LOCALAPPDATA%\NetTrafiq\geoip\
# Data Attribution: IP Geolocation by DB-IP (https://db-ip.com, CC BY 4.0)
$ErrorActionPreference = "Stop"

$destDir = Join-Path $env:LOCALAPPDATA "NetTrafiq\geoip"
New-Item -ItemType Directory -Force -Path $destDir | Out-Null

function Download-DbIp {
    param(
        [string]$Prefix,
        [string]$OutName
    )
    $now = Get-Date
    $months = @(
        $now.ToString("yyyy-MM"),
        $now.AddMonths(-1).ToString("yyyy-MM"),
        $now.AddMonths(-2).ToString("yyyy-MM")
    )
    foreach ($ym in $months) {
        $url = "https://download.db-ip.com/free/$Prefix-$ym.mmdb.gz"
        $gzPath = Join-Path $destDir "$OutName.gz"
        $outPath = Join-Path $destDir $OutName
        Write-Host "Trying $url ..."
        try {
            Invoke-WebRequest -Uri $url -OutFile $gzPath -UseBasicParsing
            $inStream = [System.IO.File]::OpenRead($gzPath)
            $gzip = New-Object System.IO.Compression.GZipStream($inStream, [System.IO.Compression.CompressionMode]::Decompress)
            $outStream = [System.IO.File]::Create($outPath)
            try {
                $gzip.CopyTo($outStream)
            } finally {
                $outStream.Dispose()
                $gzip.Dispose()
                $inStream.Dispose()
            }
            Remove-Item -Force $gzPath -ErrorAction SilentlyContinue
            $sizeMb = [Math]::Round((Get-Item $outPath).Length / 1MB, 1)
            Write-Host "Saved $outPath ($sizeMb MB)" -ForegroundColor Green
            return $true
        } catch {
            Remove-Item -Force $gzPath -ErrorAction SilentlyContinue
            Write-Host "  Not available for $ym, trying earlier month..." -ForegroundColor Yellow
        }
    }
    return $false
}

$okCity = Download-DbIp -Prefix "dbip-city-lite" -OutName "dbip-city-lite.mmdb"
$okAsn  = Download-DbIp -Prefix "dbip-asn-lite"  -OutName "dbip-asn-lite.mmdb"

if (-not $okCity) {
    Write-Warning "Could not download DB-IP City Lite automatically. You can manually place GeoLite2-City.mmdb or dbip-city-lite.mmdb into: $destDir"
}
if ($okCity -or $okAsn) {
    Write-Host "`nDone! If NetTrafiq is running, click: 工具 (T) -> 重新載入離線 GeoIP 資料庫" -ForegroundColor Cyan
}
