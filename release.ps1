param(
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [string]$Notes = '',
    [string]$NotesFile,
    # Минимальный протокол клиента, который может скачать и запустить этот
    # установщик. Не путать с протоколом нового exe (сейчас 13): обновление
    # должны получать и клиенты с протоколом 8.
    [int]$MinProtocol = 8,
    [switch]$SkipBuild,
    [switch]$Publish,
    [string]$Repo = 'peir36171-code/OTD-Bypass'
)

# В Windows PowerShell 5.1 вывод внешних утилит в stderr вызывает
# NativeCommandError при 'Stop'. Критичность определяем по $LASTEXITCODE.
$ErrorActionPreference = 'Continue'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$env:WINDIVERT_PATH = Join-Path $root 'vendor\WinDivert'

if ($Version.StartsWith('v')) { $Version = $Version.Substring(1) }
if ($Version -notmatch '^\d+\.\d+(\.\d+)?([-+][0-9A-Za-z.\-]+)?$') {
    throw "Version must look like 1.0.0 or 1.0.0-rc.1 (got '$Version')"
}

# Версия релиза должна совпадать с версией в Cargo.toml: иначе лаунчер
# отвергнет установку (он сверяет подпись с собственной версией файла).
$workspaceVersion = (Select-String -LiteralPath (Join-Path $root 'Cargo.toml') -Pattern '^version = "([^"]+)"$').Matches[0].Groups[1].Value
if ($Version -ne $workspaceVersion) {
    throw "Version $Version does not match Cargo.toml ($workspaceVersion): bump the workspace version first"
}

$signer = Join-Path $root 'target\release\release-signer.exe'
$key = Join-Path $root 'keys\release-private.key'
if (-not (Test-Path -LiteralPath $key)) {
    throw "Missing release signing key: $key (generate with 'release-signer keygen --out keys/release')"
}

if (-not $SkipBuild) {
    & (Join-Path $root 'package.ps1') -Zip
    if ($LASTEXITCODE -ne 0) { throw 'package.ps1 failed' }
    & cargo build --release -p release-signer
    if ($LASTEXITCODE -ne 0) { throw 'release-signer build failed' }
}
if (-not (Test-Path -LiteralPath $signer)) { throw "release-signer is missing: $signer" }

$exe = Join-Path $root 'dist\OTD-Bypass.exe'
if (-not (Test-Path -LiteralPath $exe)) { throw "Built exe is missing: $exe" }

$tag = "v$Version"
$outDir = Join-Path $root "dist\release-$tag"
if (Test-Path -LiteralPath $outDir) { Remove-Item -LiteralPath $outDir -Recurse -Force }
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

$asset = Join-Path $outDir 'OTD-Bypass.exe'
Copy-Item -LiteralPath $exe -Destination $asset -Force

$url = "https://github.com/$Repo/releases/download/$tag/OTD-Bypass.exe"

$signArgs = @('sign', '--key', $key, '--exe', $asset, '--version', $Version, '--url', $url, '--out', $outDir, '--min-protocol', $MinProtocol)
$notesPath = $null
if ($NotesFile) {
    $notesPath = (Resolve-Path -LiteralPath $NotesFile).Path
    $signArgs += @('--notes-file', $notesPath)
} elseif ($Notes) {
    $notesPath = Join-Path $outDir 'notes.txt'
    Set-Content -LiteralPath $notesPath -Value $Notes -Encoding utf8
    $signArgs += @('--notes-file', $notesPath)
}

& $signer @signArgs
if ($LASTEXITCODE -ne 0) { throw 'release signing failed' }

& $signer verify-release --in (Join-Path $outDir 'release.json') --sig (Join-Path $outDir 'release.json.sig')
if ($LASTEXITCODE -ne 0) { throw 'release signature is not trusted by the embedded key' }

Write-Host ''
Write-Host "Release folder: $outDir"
Get-ChildItem -LiteralPath $outDir | ForEach-Object { Write-Host ("  {0}  {1} bytes" -f $_.Name, $_.Length) }
Write-Host ''
$assets = @(
    (Join-Path $outDir 'OTD-Bypass.exe'),
    (Join-Path $outDir 'release.json'),
    (Join-Path $outDir 'release.json.sig'),
    (Join-Path $outDir 'rules-bundle.json'),
    (Join-Path $outDir 'rules-bundle.json.sig')
)
Write-Host 'Publish as a public GitHub Release with these five assets:'
foreach ($asset in $assets) { Write-Host "  $asset" }
Write-Host "  gh release create $tag $($assets -join ' ') --repo $Repo --title `"OTD-Bypass $Version`""

if ($Publish) {
    foreach ($asset in $assets) {
        if (-not (Test-Path -LiteralPath $asset)) { throw "Missing release asset: $asset (build rules bundle first)" }
    }
    $gh = Get-Command gh -ErrorAction SilentlyContinue
    if (-not $gh) { throw 'GitHub CLI (gh) is not installed: publish the assets manually' }
    & gh release create $tag @assets --repo $Repo --title "OTD-Bypass $Version"
    if ($LASTEXITCODE -ne 0) { throw 'gh release create failed' }
    Write-Host "Published: https://github.com/$Repo/releases/tag/$tag"
}
