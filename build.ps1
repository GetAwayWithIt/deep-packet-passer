# bin\dpp.exe (komut satırı) ve bin\DeepPacketPasser.exe (pencere) derler ve WinDivert dosyalarını yanına kopyalar.
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
try {
    New-Item -ItemType Directory -Force bin | Out-Null
    go build -trimpath -ldflags "-s -w" -o bin\dpp.exe .
    if ($LASTEXITCODE -ne 0) { throw "derleme başarısız" }
    go build -trimpath -ldflags "-s -w -H windowsgui -X main.buildMode=gui" -o bin\DeepPacketPasser.exe .
    if ($LASTEXITCODE -ne 0) { throw "arayüz derlemesi başarısız" }
    $wd = 'third_party\WinDivert-2.2.2-A\x64'
    if (Test-Path $wd) {
        foreach ($f in 'WinDivert.dll', 'WinDivert64.sys') {
            # Sürücü yüklüyken dosya kilitli olur; aynıysa kopyalamaya gerek yok.
            $dst = "bin\$f"
            if (-not (Test-Path $dst) -or (Get-FileHash "$wd\$f").Hash -ne (Get-FileHash $dst).Hash) {
                Copy-Item "$wd\$f" bin -Force
            }
        }
    } else {
        Write-Warning "WinDivert yok: https://github.com/basil00/WinDivert/releases (v2.2.2-A) indirip third_party\ içine aç"
    }
    Write-Host "Hazır: bin\DeepPacketPasser.exe (çift tıkla) ve bin\dpp.exe (yönetici terminalinde)"
} finally { Pop-Location }
