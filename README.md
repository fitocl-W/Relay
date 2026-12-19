<p align="center">
  <img src="assets/icon-256.png" width="96" alt="Relay 图标">
</p>

<h1 align="center">Relay</h1>

<p align="center">通过 SSH 反向端口转发，让服务器借用本机代理上网。</p>

![Relay 总览](docs/images/overview.png)

## 功能

- 一键连接多台服务器，断线自动重连
- 自动检测本机代理（7890 / 7897 / 1080 / 10808 / 10809），生成服务器上用的 `export` 命令
- 实时网速、延迟和流量统计
- 服务器保存在 `~/.ssh/config`，与命令行 `ssh` 共用
- 浅色 / 深色模式，可收进系统托盘

## 安装

- **Windows 10 / 11（64 位）**：在 [Releases](https://github.com/fitocl-W/Relay/releases) 下载 `RelaySetup-<版本>.exe` 安装。可以选择安装位置，也能直接升级旧版。
- **macOS（Apple 芯片）**：暂不提供安装包，请[自行编译](#从源码构建)。

## 使用

1. 打开本机的代理软件，在 Relay「设置」中确认本地代理显示「可用」。
2. 添加服务器并打开开关。密码留空时，使用 `~/.ssh` 下的 `id_ed25519` / `id_ecdsa` / `id_rsa` 私钥。
3. 复制「环境变量命令」，在服务器终端执行：

   ```bash
   export http_proxy=http://127.0.0.1:10801 https_proxy=http://127.0.0.1:10801 all_proxy=socks5://127.0.0.1:10801
   ```

设置保存在 `~/.ssh/relay.json`，不写注册表；卸载时不会删除。

## 安全说明

- 密码以明文保存在 `~/.ssh/relay.json`，建议使用密钥登录。
- 目前不校验服务器主机密钥（`known_hosts`），在不可信的网络中有中间人风险。
- 在多人共用的服务器上，其他账号也能连接转发端口、使用你的代理。只在需要时连接即可降低风险。

## 从源码构建

需要 Rust 1.88 或更新版本。

```powershell
# Windows：另需 VS 2022 C++ 生成工具、PowerShell 7 和 Inno Setup 6
scripts\build-windows.ps1        # 生成 dist\RelaySetup-<版本>.exe
```

```bash
# macOS（Apple 芯片）：自动检查环境、编译并打包，生成的程序供本机使用
bash scripts/build-macos.sh
```

## 许可证

[MIT](LICENSE)。界面基于 [Slint](https://slint.dev)（Slint Royalty-free License 2.0），字体 Source Serif 4、更纱黑体 UI SC、Cascadia Mono 采用 SIL Open Font License 1.1。全部第三方许可证随安装包附在 `licenses` 文件夹中。
