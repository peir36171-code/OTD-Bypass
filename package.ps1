param(
    [switch]$Dev,
    [switch]$SkipBuild,
    [switch]$SkipUiBuild,
    [switch]$Zip
)

# cargo пишет прогресс в stderr; в Windows PowerShell 5.1 это создаёт
# NativeCommandError при 'Stop'. Критичность определяем по $LASTEXITCODE.
$ErrorActionPreference = 'Continue'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:WINDIVERT_PATH = Join-Path $root 'vendor\WinDivert'
$buildProfile = if ($Dev) { 'debug' } else { 'release' }

$uiDir = Join-Path $root 'ui'
if (-not $SkipUiBuild) {
    if (-not (Test-Path (Join-Path $uiDir 'node_modules'))) {
        throw 'ui/node_modules is missing: run "npm ci" inside ui\ first.'
    }
    Push-Location -LiteralPath $uiDir
    try {
        & npm run build
        if ($LASTEXITCODE -ne 0) { throw 'ui build failed' }
    } finally {
        Pop-Location
    }
}
if (-not (Test-Path (Join-Path $uiDir 'dist\index.html'))) {
    throw 'ui/dist is missing: run "npm ci; npm run build" inside ui\ first.'
}

if (-not $SkipBuild) {
    $common = @('build')
    if (-not $Dev) { $common += '--release' }

    & cargo @common -p daemon
    if ($LASTEXITCODE -ne 0) { throw 'daemon build failed' }
    & cargo @common -p gui
    if ($LASTEXITCODE -ne 0) { throw 'gui build failed' }
}

$bin = Join-Path $root "target\$buildProfile"

# Подпись manifest.json ключом манифеста (Ed25519). Приватный ключ хранится
# только на машине сборки; без него сборка с неподписанным manifest запрещена.
$signerExe = Join-Path $bin 'release-signer.exe'
$manifestKey = Join-Path $root 'keys\manifest-private.key'
$manifestPath = Join-Path $root 'assets\manifest.json'
$manifestSig = Join-Path $root 'assets\manifest.sig'
if (-not (Test-Path -LiteralPath $signerExe)) {
    $toolArgs = @('build', '-p', 'release-signer')
    if (-not $Dev) { $toolArgs += '--release' }
    & cargo @toolArgs
    if ($LASTEXITCODE -ne 0) { throw 'release-signer build failed' }
}
if (Test-Path -LiteralPath $manifestKey) {
    & $signerExe sign-manifest --key $manifestKey --in $manifestPath --out $manifestSig
    if ($LASTEXITCODE -ne 0) { throw 'manifest signing failed' }
} elseif (-not (Test-Path -LiteralPath $manifestSig)) {
    throw 'assets\manifest.sig is missing: restore keys\manifest-private.key or ship a signed manifest'
}

    # Подпись, несовместимая с вкомпилированным ключом, должна падать здесь,
    # а не на компьютере пользователя после установки.
    & $signerExe verify-manifest --in $manifestPath --sig $manifestSig
    if ($LASTEXITCODE -ne 0) { throw 'manifest signature is not trusted by the embedded key' }

# Отдельный stage: не трогаем dist\OTD-Zapret-Frame, если служба уже запущена оттуда.
$stage = Join-Path $bin 'payload-stage'
if (Test-Path -LiteralPath $stage) {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction Stop
}
New-Item -ItemType Directory -Path $stage -Force -ErrorAction Stop | Out-Null

Copy-Item (Join-Path $bin 'daemon.exe') $stage -Force -ErrorAction Stop
Copy-Item (Join-Path $bin 'gui.exe') $stage -Force -ErrorAction Stop
Copy-Item (Join-Path $root 'assets') (Join-Path $stage 'assets') -Recurse -Force -ErrorAction Stop

# The daemon links WinDivert.dll at load time (passive SNI sniffer), so the DLL
# must also sit next to daemon.exe, not only inside assets\zapret\bin.
$sourceBin = Join-Path $stage 'assets\zapret\bin'
Copy-Item (Join-Path $sourceBin 'WinDivert.dll') $stage -Force -ErrorAction Stop
Copy-Item (Join-Path $sourceBin 'WinDivert64.sys') $stage -Force -ErrorAction Stop
Copy-Item (Join-Path $sourceBin 'cygwin1.dll') $stage -Force -ErrorAction Stop

foreach ($required in @('daemon.exe', 'gui.exe', 'WinDivert.dll', 'WinDivert64.sys', 'cygwin1.dll', 'assets\manifest.json', 'assets\manifest.sig')) {
    if (-not (Test-Path -LiteralPath (Join-Path $stage $required))) {
        throw "payload stage is incomplete: $required"
    }
}

# Embedded payload for the single-file launcher.
$payloadZip = Join-Path $bin 'payload.zip'
Get-ChildItem -LiteralPath $stage -Force | Compress-Archive -DestinationPath $payloadZip -Force -ErrorAction Stop
$env:OTD_PAYLOAD = $payloadZip

# payload.zip пересобирается при каждом запуске, поэтому launcher обязан
# встраивать именно текущий payload даже при -SkipBuild для daemon/gui.
$common = @('build', '-p', 'launcher')
if (-not $Dev) { $common += '--release' }
& cargo @common
if ($LASTEXITCODE -ne 0) { throw 'launcher build failed' }

$singleExe = Join-Path $root 'dist\OTD-Bypass.exe'
New-Item -ItemType Directory -Path (Split-Path -Parent $singleExe) -Force -ErrorAction Stop | Out-Null
try {
    Copy-Item (Join-Path $bin 'launcher.exe') $singleExe -Force -ErrorAction Stop
} catch {
    throw "не удалось обновить $singleExe (exe запущен? закройте окно установщика): $_"
}

# Отдельная копия по версии: сборка 2.0.1 не должна затирать пакет 2.0.0,
# а release.ps1 по-прежнему берёт общий dist\OTD-Bypass.exe.
$cargoToml = Get-Content -LiteralPath (Join-Path $root 'Cargo.toml') -Raw
if ($SkipBuild) {
    # daemon/gui не пересобирались: их свежесть неизвестна, поэтому помечать
    # пакет текущей версией из Cargo.toml нельзя.
    Write-Warning 'SkipBuild: versioned copy skipped because daemon/gui were not rebuilt.'
} elseif ($cargoToml -match '(?m)^version = "([^"]+)"\r?$') {
    $version = $Matches[1]
    $versionedDir = Join-Path $root "dist\OTD-Bypass-$version"
    New-Item -ItemType Directory -Path $versionedDir -Force -ErrorAction Stop | Out-Null
    $versionedExe = Join-Path $versionedDir 'OTD-Bypass.exe'
    Copy-Item -LiteralPath $singleExe -Destination $versionedExe -Force -ErrorAction Stop
    Write-Host "Versioned executable: $versionedExe"
} else {
    throw 'Cargo.toml: workspace version not found; versioned executable was not created.'
}

Write-Host "Single executable: $singleExe"
Write-Host 'Run OTD-Bypass.exe once — it installs the service and opens the GUI (UAC required).'

if ($Zip) {
    $archive = Join-Path $root "dist\OTD-Bypass-single-$buildProfile.zip"
    Compress-Archive -Path $singleExe -DestinationPath $archive -Force -ErrorAction Stop
    Write-Host "Archive: $archive"
}
