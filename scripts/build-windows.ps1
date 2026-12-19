#Requires -Version 7
# 编译 Relay 并打出 Windows 安装包：dist\RelaySetup-<版本>.exe
# 需要：Rust（cargo）、Inno Setup 6（winget install JRSoftware.InnoSetup）
#
#   scripts\build-windows.ps1          正式安装包
#   scripts\build-windows.ps1 -Test    本机测试用安装包（不可卸载、不写注册表、不建快捷方式）
param([switch]$Test)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

if ($env:RELAY_PRIVATE_FONT -eq "1") {
    throw "RELAY_PRIVATE_FONT=1 会把私有字体编进程序，这样的安装包不能发布。请先清除这个环境变量。"
}
$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"(.+)"' | Select-Object -First 1).Matches.Groups[1].Value
"Relay $version"

cargo build --release --locked
if ($LASTEXITCODE -ne 0) { throw "cargo build 失败" }

& "$PSScriptRoot\third-party-licenses.ps1" -Output "$root\target\release\THIRD-PARTY-LICENSES.txt"

$iscc = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $iscc) { $iscc = (Get-Command ISCC.exe -ErrorAction SilentlyContinue).Source }
if (-not $iscc) { throw "未找到 Inno Setup 6（ISCC.exe）。可用 winget install JRSoftware.InnoSetup 安装。" }

$defines = @("/DAppVersion=$version")
if ($Test) { $defines += "/DTest" }
& $iscc /Q @defines "$root\installer\relay.iss"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup 编译失败" }

$name = if ($Test) { "RelaySetup-$version-test.exe" } else { "RelaySetup-$version.exe" }
$setup = Get-Item "$root\dist\$name"
"安装包：{0}（{1:N1} MB）" -f $setup.FullName, ($setup.Length / 1MB)
