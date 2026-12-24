# Gradle kullanmadan bin\DeepPacketPasser.apk üretir. Android SDK + NDK, JDK 17+ ve Go gerekir.
# İmza: varsayılan debug anahtarı. Kendi anahtarın için:
#   -Anahtar yol.jks -Takma ad   (şifre DPP_KS_PASS ortam değişkeninden okunur)
param(
    [string]$Surum = '0.2.0',
    [int]$SurumKodu = 2,
    [string]$Anahtar = "$env:USERPROFILE\.android\debug.keystore",
    [string]$Takma = 'androiddebugkey'
)
$ErrorActionPreference = 'Stop'
$kok = Split-Path $PSScriptRoot
$sdk = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { "$env:LOCALAPPDATA\Android\Sdk" }
$jdk = if (Test-Path "$env:LOCALAPPDATA\Android\jdk17") { "$env:LOCALAPPDATA\Android\jdk17" } else { $env:JAVA_HOME }
function Get-Son($yol) { (Get-ChildItem $yol -Directory | Sort-Object { [version]($_.Name -replace '[^\d.]', '' -replace '^(\d+)$', '$1.0') } | Select-Object -Last 1).FullName }
$bt = Get-Son "$sdk\build-tools"
$ndk = Get-Son "$sdk\ndk"
$jar = "$(Get-Son "$sdk\platforms")\android.jar"
$env:JAVA_HOME = $jdk
$env:PATH = "$jdk\bin;$env:PATH"
$ara = "$PSScriptRoot\build"
function Test-Cikis($ne) { if ($LASTEXITCODE -ne 0) { throw "$ne başarısız" } }

Push-Location $kok
$eski = $env:GOOS, $env:GOARCH, $env:CGO_ENABLED, $env:CC
try {
    if (Test-Path $ara) { Remove-Item $ara -Recurse -Force }
    New-Item -ItemType Directory -Force "$ara\apk\lib\arm64-v8a", "$ara\gen", "$ara\sinif", bin | Out-Null

    $env:GOOS = 'android'; $env:GOARCH = 'arm64'; $env:CGO_ENABLED = '1'
    $env:CC = "$ndk\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android26-clang.cmd"
    go build -trimpath -buildmode=c-shared -ldflags '-s -w -extldflags=-Wl,-z,max-page-size=16384' -o "$ara\apk\lib\arm64-v8a\libdpp.so" .
    Test-Cikis 'Go derlemesi'
    Remove-Item "$ara\apk\lib\arm64-v8a\libdpp.h"

    & "$bt\aapt2.exe" compile --dir "$PSScriptRoot\res" -o "$ara\res.zip"; Test-Cikis 'aapt2 compile'
    & "$bt\aapt2.exe" link -o "$ara\ham.apk" -I $jar --manifest "$PSScriptRoot\AndroidManifest.xml" --java "$ara\gen" `
        --min-sdk-version 26 --target-sdk-version 35 --version-code $SurumKodu --version-name $Surum "$ara\res.zip"
    Test-Cikis 'aapt2 link'
    $java = Get-ChildItem "$PSScriptRoot\java", "$ara\gen" -Recurse -Filter *.java | ForEach-Object FullName
    & "$jdk\bin\javac.exe" -nowarn -encoding UTF-8 -source 11 -target 11 -classpath $jar -d "$ara\sinif" $java; Test-Cikis 'javac'
    $sinif = Get-ChildItem "$ara\sinif" -Recurse -Filter *.class | ForEach-Object FullName
    & "$jdk\bin\java.exe" -cp "$bt\lib\d8.jar" com.android.tools.r8.D8 --release --min-api 26 --lib $jar --output "$ara\apk" $sinif; Test-Cikis 'd8'

    # .so sıkıştırılmadan (0) eklenir: extractNativeLibs=false bunu ister.
    Push-Location "$ara\apk"
    & "$jdk\bin\jar.exe" uf0 "$ara\ham.apk" classes.dex lib; $k = $LASTEXITCODE
    Pop-Location
    if ($k -ne 0) { throw 'paketleme başarısız' }
    & "$bt\zipalign.exe" -f -P 16 4 "$ara\ham.apk" "$ara\hizali.apk"; Test-Cikis 'zipalign'
    $sifre = if ($env:DPP_KS_PASS) { 'env:DPP_KS_PASS' } else { 'pass:android' }
    & "$jdk\bin\java.exe" -jar "$bt\lib\apksigner.jar" sign --ks $Anahtar --ks-key-alias $Takma --ks-pass $sifre --out bin\DeepPacketPasser.apk "$ara\hizali.apk"
    Test-Cikis 'imzalama'
    Remove-Item bin\DeepPacketPasser.apk.idsig -ErrorAction SilentlyContinue
    Write-Host "Hazır: bin\DeepPacketPasser.apk ($([math]::Round((Get-Item bin\DeepPacketPasser.apk).Length / 1MB, 1)) MB)"
} finally {
    $env:GOOS, $env:GOARCH, $env:CGO_ENABLED, $env:CC = $eski
    Pop-Location
}
