# Сборка daemon: путь к WinDivert для windivert-sys
# (DLL и SYS из zapret-win-bundle, кладутся в vendor/WinDivert)
$env:WINDIVERT_PATH = Join-Path $PSScriptRoot "vendor\WinDivert"
cargo check --all-targets
