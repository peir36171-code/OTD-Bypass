<#
.SYNOPSIS
  Собирает подписанный rules-bundle.json из базовых списков Flowseal.

.DESCRIPTION
  Скачивает только базовые *.txt из Flowseal/zapret-discord-youtube,
  подписывает текущий assets/manifest.json ключом манифеста, собирает бандл
  и проверяет его подпись перед публикацией в GitHub Releases.
  Пользовательские списки *-user.txt НЕ скачиваются и не попадают в бандл.

.EXAMPLE
  .\build-rules-bundle.ps1 -RulesVersion "2026.11-flowseal-22" -OutDir "dist\rules-v1"
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$RulesVersion,
  [string]$UpstreamRef = "",
  [string]$NotesFile = "",
  [string]$OutDir = "dist\rules-bundle",
  [string]$SignerPath = "target\release\release-signer.exe",
  [switch]$SkipBuild
)

# Windows PowerShell 5.1 превращает stderr внешних утилит (cargo, signer)
# в terminating error при 'Stop'. Критичность определяем по $LASTEXITCODE.
$ErrorActionPreference = "Continue"
Set-StrictMode -Version Latest

$root = Split-Path -Parent $MyInvocation.MyCommand.Path

# Web-вызовы обязаны падать при HTTP-ошибке: иначе непустая заглушка прокси
# может быть подписана как легитимный список Flowseal.
function Assert-ListContent {
  param([string]$Path, [string]$Name)
  $text = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($Path))
  if ($text -match '(?is)<\s*(html|!doctype|pre|body)\b') {
    throw "Похоже на HTML вместо списка: $Name"
  }
  $lines = @($text -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 })
  if ($lines.Count -eq 0) { throw "Список без записей: $Name" }
  foreach ($line in $lines) {
    if ($line.Length -gt 512 -or $line -match '[^\x20-\x7E]') {
      throw "Недопустимая строка в ${Name}: $line"
    }
  }
}

Push-Location $root
try {
  if (-not $SkipBuild) {
    Write-Host "Сборка release-signer..."
    & cargo build --release -p release-signer
    if ($LASTEXITCODE -ne 0) { throw "cargo build release-signer failed" }
  }
  if (-not (Test-Path $SignerPath)) { throw "Не найден $SignerPath" }
  $signer = (Resolve-Path $SignerPath).Path

  if (-not $UpstreamRef) {
    $release = Invoke-RestMethod -UseBasicParsing -ErrorAction Stop `
      -Uri "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest" `
      -Headers @{ "User-Agent" = "OTD-Bypass-rules-build" }
    $UpstreamRef = [string]$release.tag_name
  }
  if (-not $UpstreamRef) { throw "Не удалось определить тег Flowseal" }

  # Только базовые списки. Пользовательские файлы остаются на машине пользователя.
  $names = @(
    "ipset-all.txt",
    "ipset-exclude.txt",
    "list-exclude.txt",
    "list-general.txt",
    "list-google.txt"
  )

  $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("otd-rules-" + [guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $tmp -Force | Out-Null
  $listsDir = Join-Path $tmp "lists"
  New-Item -ItemType Directory -Path $listsDir -Force | Out-Null

  foreach ($name in $names) {
    $url = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/$UpstreamRef/lists/$name"
    $target = Join-Path $listsDir $name
    Invoke-WebRequest -UseBasicParsing -ErrorAction Stop -Uri $url -OutFile $target
    if (-not (Test-Path -LiteralPath $target)) { throw "Не скачан $name" }
    $size = (Get-Item -LiteralPath $target).Length
    if ($size -le 0) { throw "Пустой файл $name" }
    Assert-ListContent -Path $target -Name $name
    Write-Host ("{0}: {1} bytes" -f $name, $size)
  }

  $outFull = Join-Path $root $OutDir
  New-Item -ItemType Directory -Path $outFull -Force | Out-Null
  $manifest = Join-Path $root "assets\manifest.json"
  $manifestSig = Join-Path $tmp "manifest.sig"

  & $signer sign-manifest --key (Join-Path $root "keys\manifest-private.key") `
    --in $manifest --out $manifestSig
  if ($LASTEXITCODE -ne 0) { throw "Подпись manifest.json не удалась" }

  $bundle = Join-Path $outFull "rules-bundle.json"
  $signArgs = @(
    "sign-rules",
    "--key", (Join-Path $root "keys\manifest-private.key"),
    "--manifest", $manifest,
    "--manifest-sig", $manifestSig,
    "--lists-dir", $listsDir,
    "--rules-version", $RulesVersion,
    "--upstream-ref", $UpstreamRef,
    "--out", $bundle
  )
  if ($NotesFile) { $signArgs += @("--notes-file", (Join-Path $root $NotesFile)) }
  & $signer @signArgs
  if ($LASTEXITCODE -ne 0) { throw "Сборка бандла правил не удалась" }

  & $signer verify-rules --in $bundle
  if ($LASTEXITCODE -ne 0) { throw "Проверка бандла правил не удалась" }

  Write-Host ""
  Write-Host "Готово: $bundle и $bundle.sig"
  Write-Host "Опубликуйте оба файла как ассеты GitHub Release $UpstreamRef."
}
finally {
  Pop-Location
}
