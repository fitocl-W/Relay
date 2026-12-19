#!/bin/bash
# Relay 的 macOS 构建脚本（Apple 芯片）：检查环境 → 编译 → 打包 Relay.app 与 .dmg → 启动
#
#   bash scripts/build-macos.sh            编译打包后用演示数据启动（不联网，不读写你的配置）
#   bash scripts/build-macos.sh --real     编译打包后用你自己的 ~/.ssh 配置启动
#   bash scripts/build-macos.sh --build    只编译打包，不启动
#   bash scripts/build-macos.sh --test     运行测试
#
# 产物：dist/Relay.app、dist/Relay-<版本>-arm64.dmg；完整日志：dist/build-macos.log
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

MODE=demo
case "${1:-}" in
    "" | --demo) MODE=demo ;;
    --real) MODE=real ;;
    --build) MODE=build ;;
    --test) MODE=test ;;
    -h | --help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "未知参数：${1}（可用 --real / --build / --test）"; exit 2 ;;
esac

mkdir -p dist
LOG="${ROOT}/dist/build-macos.log"
: > "${LOG}"
exec > >(tee -a "${LOG}") 2>&1

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
fail() {
    printf '\n\033[1;31m✗ %s\033[0m\n' "$*"
    echo "完整日志：${LOG}（出错时把这个文件发给我）"
    exit 1
}
trap 'fail "第 ${LINENO} 行的命令失败（退出码 ${?}）"' ERR

# ---------------------------------------------------------------- 环境
step "检查环境"
[ "$(uname -s)" = Darwin ] || fail "这个脚本只能在 macOS 上运行"
ARCH="$(uname -m)"
echo "macOS $(sw_vers -productVersion)，架构 ${ARCH}"
if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = 1 ]; then
    fail "当前终端运行在 Rosetta 转译下，请关闭终端的「使用 Rosetta 打开」后重试"
fi

if ! xcode-select -p > /dev/null 2>&1; then
    echo "需要 Xcode 命令行工具（提供编译器和链接器），正在打开系统的安装窗口……"
    xcode-select --install || true
    fail "请在弹出的窗口中点「安装」，完成后重新运行本脚本"
fi
echo "Xcode 命令行工具：$(xcode-select -p)"

if [ -f "${HOME}/.cargo/env" ]; then
    # shellcheck disable=SC1091
    . "${HOME}/.cargo/env"
fi
if ! command -v cargo > /dev/null 2>&1; then
    echo "没有找到 Rust。将用官方安装器 rustup 安装到 ~/.cargo 与 ~/.rustup（约 300 MB），"
    echo "安装器会在 shell 配置文件里加一行 Rust 的路径设置。"
    answer=n
    read -r -p "现在安装吗？[Y/n] " answer < /dev/tty || true
    case "${answer}" in
        "" | [yY]*) ;;
        *) fail "已取消。也可以手动安装：https://rustup.rs" ;;
    esac
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    # shellcheck disable=SC1091
    . "${HOME}/.cargo/env"
fi

# 以项目声明和当前依赖要求为准。保留 macOS 自带 Bash 3.2 的兼容性。
MIN_RUST="$(sed -n 's/^rust-version = "\([^"]*\)"/\1/p' Cargo.toml | head -n 1)"
check_rust() {
    rustc --version | awk -v minimum="$MIN_RUST" '{
        split($2, current, "[.]"); split(minimum, want, "[.]")
        exit !(current[1]+0 > want[1]+0 || (current[1]+0 == want[1]+0 && current[2]+0 >= want[2]+0))
    }'
}
if ! check_rust; then
    if command -v rustup > /dev/null 2>&1; then
        step "Rust 版本过旧（$(rustc --version)），正在更新"
        rustup update stable
    fi
    check_rust || fail "需要 Rust $MIN_RUST 或更新版本，当前是 $(rustc --version)"
fi
echo "$(rustc --version)"

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"

# ---------------------------------------------------------------- 测试
if [ "${MODE}" = test ]; then
    step "运行测试"
    cargo test --locked --release
    cargo test --locked --release -p i-slint-renderer-software --lib
    step "测试全部通过"
    exit 0
fi

# ---------------------------------------------------------------- 编译
step "编译 Relay ${VERSION}（第一次需要下载依赖，约 5–10 分钟）"
cargo build --release --locked

# ---------------------------------------------------------------- Relay.app
step "打包 Relay.app"
APP="${ROOT}/dist/Relay.app"
rm -rf "${APP}"
mkdir -p "${APP}/Contents/MacOS" "${APP}/Contents/Resources/licenses"
cp target/release/relay "${APP}/Contents/MacOS/Relay"
cp LICENSE "${APP}/Contents/Resources/licenses/LICENSE-Relay.txt"
cp assets/fonts/OFL-*.txt "${APP}/Contents/Resources/licenses/"

# 图标：从 1024×1024 的源图生成各尺寸，再合成 .icns
ICONSET="${ROOT}/target/Relay.iconset"
rm -rf "${ICONSET}"
mkdir -p "${ICONSET}"
for size in 16 32 128 256 512; do
    sips -z "${size}" "${size}" assets/macos/icon-1024.png --out "${ICONSET}/icon_${size}x${size}.png" > /dev/null
    double=$((size * 2))
    sips -z "${double}" "${double}" assets/macos/icon-1024.png --out "${ICONSET}/icon_${size}x${size}@2x.png" > /dev/null
done
iconutil -c icns "${ICONSET}" -o "${APP}/Contents/Resources/Relay.icns"

cat > "${APP}/Contents/Info.plist" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>                 <string>Relay</string>
    <key>CFBundleDisplayName</key>          <string>Relay</string>
    <key>CFBundleIdentifier</key>           <string>io.github.fitocl-w.relay</string>
    <key>CFBundleExecutable</key>           <string>Relay</string>
    <key>CFBundleIconFile</key>             <string>Relay</string>
    <key>CFBundlePackageType</key>          <string>APPL</string>
    <key>CFBundleShortVersionString</key>   <string>${VERSION}</string>
    <key>CFBundleVersion</key>              <string>${VERSION}</string>
    <key>CFBundleDevelopmentRegion</key>    <string>zh_CN</string>
    <key>LSMinimumSystemVersion</key>       <string>11.0</string>
    <key>LSApplicationCategoryType</key>    <string>public.app-category.developer-tools</string>
    <key>NSHighResolutionCapable</key>      <true/>
    <key>NSAppleEventsUsageDescription</key>
    <string>「打开终端」需要控制「终端」App，在新窗口中执行 ssh。</string>
    <key>NSHumanReadableCopyright</key>     <string>Copyright (c) 2026 fitocl-W · MIT License</string>
</dict>
</plist>
EOF
plutil -lint "${APP}/Contents/Info.plist" > /dev/null

# 本机临时签名（Apple 芯片要求程序带签名；这不是开发者签名，发给别人时仍会被系统拦截）
codesign --force --deep --sign - "${APP}"

# ---------------------------------------------------------------- dmg
step "生成 dmg"
DMG="${ROOT}/dist/Relay-${VERSION}-${ARCH}.dmg"
STAGE="${ROOT}/target/dmg"
rm -rf "${STAGE}" "${DMG}"
mkdir -p "${STAGE}"
ditto "${APP}" "${STAGE}/Relay.app"
ln -s /Applications "${STAGE}/Applications"
hdiutil create -volname "Relay ${VERSION}" -srcfolder "${STAGE}" -ov -format UDZO "${DMG}" > /dev/null

step "完成"
echo "程序：${APP}（$(du -sh "${APP}" | cut -f1)）"
echo "安装镜像：${DMG}（$(du -sh "${DMG}" | cut -f1)）"
echo "打开 dmg，把 Relay 拖进「应用程序」即可安装。"

# ---------------------------------------------------------------- 启动
# 直接运行 .app 里的程序：窗口和 Dock 图标照常显示，同时把出错信息打印在这个终端里
trap - ERR
case "${MODE}" in
    demo)
        step "用演示数据启动（不联网，不读写你的配置；关闭窗口即退出）"
        RELAY_SSH_DIR="${ROOT}/tests/demo" RELAY_DEMO=1 "${APP}/Contents/MacOS/Relay" || fail "Relay 异常退出（退出码 ${?}）"
        ;;
    real)
        step "用你的 ~/.ssh 配置启动（关闭窗口即退出）"
        "${APP}/Contents/MacOS/Relay" || fail "Relay 异常退出（退出码 ${?}）"
        ;;
esac
