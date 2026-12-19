#Requires -Version 7
# 生成第三方许可证清单：编进程序里的每个 Rust 依赖的名称、版本、许可证与许可证全文。
# 用法：scripts\third-party-licenses.ps1 -Output <文件> [-Target x86_64-pc-windows-msvc]
param(
    [Parameter(Mandatory)][string]$Output,
    [string]$Target = "x86_64-pc-windows-msvc"
)
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot -Parent

$meta = cargo metadata --format-version 1 --locked --filter-platform $Target --manifest-path "$root\Cargo.toml" | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw "cargo metadata 失败" }
# metadata 的依赖解析会混入未启用的可选渲染器。按目标平台的实际普通依赖选择许可。
$tree = cargo tree --locked --target $Target --manifest-path "$root\Cargo.toml" --edges normal --prefix none --format '{p}'
if ($LASTEXITCODE -ne 0) { throw "cargo tree 失败" }
$used = [System.Collections.Generic.HashSet[string]]::new()
foreach ($line in $tree) {
    if ($line -notmatch '^(\S+) v(\S+)') { throw "无法解析 Cargo 依赖：$line" }
    [void]$used.Add("$($Matches[1]) $($Matches[2])")
}
$packages = $meta.packages | Where-Object { $used.Contains("$($_.name) $($_.version)") }
if ($packages.Count -lt $used.Count) { throw "Cargo 返回的许可元数据不完整" }

$sb = [System.Text.StringBuilder]::new()
[void]$sb.AppendLine("Relay 使用的第三方组件及其许可证")
[void]$sb.AppendLine("Third-party components used by Relay and their licenses")
[void]$sb.AppendLine("")
[void]$sb.AppendLine("界面字体均采用 SIL Open Font License 1.1，版权声明与许可全文见同目录的 OFL-SourceSerif4.txt、OFL-SarasaGothic.txt 和 OFL-CascadiaMono.txt。")
[void]$sb.AppendLine("安装器按需提供 Source Serif 4、Sarasa UI SC（Regular 和 SemiBold）和 Cascadia Mono。")
[void]$sb.AppendLine("Cascadia Mono 来自微软官方发行包 https://github.com/microsoft/cascadia-code/releases/tag/v2407.24（ttf/CascadiaMono.ttf）。")
[void]$sb.AppendLine("Slint 按 Slint Royalty-free License 2.0 使用，含 Relay 修改的文字渲染代码。")
[void]$sb.AppendLine((Get-Content -LiteralPath "$root\vendor\i-slint-renderer-software\LICENSES\LicenseRef-Slint-Royalty-free-2.0.md" -Raw -Encoding utf8))
[void]$sb.AppendLine("")

$seen = @{}   # 许可证全文 → 第一次出现的组件，相同全文只收录一次
$list = $packages | Where-Object { $_.id -ne $meta.resolve.root } | Sort-Object name, version
foreach ($p in $list) {
    [void]$sb.AppendLine("=" * 78)
    $license = if ($p.license) { $p.license } else { "见许可证文件" }
    [void]$sb.AppendLine("$($p.name) $($p.version)  —  $license")
    if ($p.repository) { [void]$sb.AppendLine($p.repository) }
    $dir = Split-Path $p.manifest_path -Parent
    $files = Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -match '^(licen[cs]e|copying|notice|copyright)' } | Sort-Object Name
    if (-not $files) {
        [void]$sb.AppendLine("（软件包未附带许可证文件）")
    }
    foreach ($f in $files) {
        $text = (Get-Content -LiteralPath $f.FullName -Raw -Encoding utf8) -replace "`r`n", "`n"
        $key = $text.Trim()
        [void]$sb.AppendLine("")
        if ($seen.ContainsKey($key)) {
            [void]$sb.AppendLine("[$($f.Name)] 全文与 $($seen[$key]) 相同")
        } else {
            $seen[$key] = "$($p.name) 的 $($f.Name)"
            [void]$sb.AppendLine("[$($f.Name)]")
            [void]$sb.AppendLine($key)
        }
    }
    [void]$sb.AppendLine("")
}
New-Item -ItemType Directory -Force (Split-Path $Output -Parent) | Out-Null
[System.IO.File]::WriteAllText($Output, $sb.ToString().Replace("`r`n", "`n").Replace("`n", "`r`n"), [System.Text.UTF8Encoding]::new($true))
"第三方许可证：$($list.Count) 个组件 → $Output"
