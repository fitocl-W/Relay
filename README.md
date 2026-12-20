<h1 align="center">
  <img src="assets/icon-256.png" width="44" align="absmiddle" alt="Relay 图标">&nbsp;Relay
</h1>

<p align="center">通过 SSH 反向端口转发，让服务器借用本机代理上网。</p>

<p align="center">
  <a href="https://github.com/fitocl-W/Relay/releases/download/v4.1.4/RelaySetup-4.1.4.exe"><strong>下载 Relay 4.1.4 · Windows x64</strong></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/fitocl-W/Relay/releases/tag/v4.1.4">更新日志</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/fitocl-W/Relay/releases">历史版本</a>
</p>

![Relay 总览](docs/images/overview.png)

## 功能

- 一键连接多台服务器，断线自动重连
- 自动检测本机代理（7890 / 7897 / 1080 / 10808 / 10809），生成服务器上用的 `export` 命令
- 实时网速、延迟和流量统计
- 服务器保存在 `~/.ssh/config`，与命令行 `ssh` 共用
- 核验服务器身份，支持密码、私钥文件和 SSH Agent 登录
- 创建密钥、批量部署公钥、验证登录和轮换密钥
- 浅色 / 深色模式，可收进系统托盘

## 安装

- **Windows 10 / 11（64 位）** 下载 [RelaySetup-4.1.4.exe](https://github.com/fitocl-W/Relay/releases/download/v4.1.4/RelaySetup-4.1.4.exe)，运行安装程序即可全新安装或从 4.1.1、4.0.2 覆盖升级。升级前建议加密备份 `~/.ssh`，包括配置、主机记录和密钥。
- **macOS（Apple 芯片）** 请[自行编译](#从源码构建)。4.1.4 尚未在 macOS 实机验证。

从 4.0.2 升级后，首次启动会尝试将旧密码迁移到 Windows 凭据管理器。首次连接未记录的服务器时，请先核对主机指纹。详见[凭据与安全](#凭据与安全)。

## 使用

1. 打开本机的代理软件，在 Relay「设置」中确认本地代理显示「可用」。
2. 添加服务器，选择「自动」「密码」或「SSH 密钥」，打开连接开关。「自动」优先读取匹配的 `IdentityFile` 中首个存在的文件，未指定时尝试本机默认密钥。设置 `IdentityFile none` 且未提供其他路径时，请显式选择身份。升级后，已保存密码的服务器沿用密码登录。
3. 首次遇到未知主机时，通过管理员或服务器控制台核对完整的 SHA256 指纹，确认后写入 `~/.ssh/known_hosts`。密钥变更或已撤销时，Relay 会阻止连接。请先核实原因，勿直接删除记录。
4. 连接后复制「环境变量命令」，在服务器终端执行。

   ```bash
   export http_proxy=http://127.0.0.1:10801 https_proxy=http://127.0.0.1:10801 all_proxy=socks5://127.0.0.1:10801
   ```

如果运行期间其他编辑器修改了 SSH 配置，请重启 Relay 重新载入。Relay 会暂停基于旧配置的编辑、删除和新登录，流量统计仍可单独保存。

代理探测在本机执行。HTTP 测试要求代理能把 CONNECT 请求转到本机临时回环端口，不需要外网。若代理策略拒绝回环目标，HTTP 功能可能无法识别。SOCKS5 检测单独进行。

## 密钥登录

在服务器详情页点「配置密钥登录」，找到密钥后点「使用」即可进入「编辑服务器」。点右上角的 × 或「取消」会直接返回详情页。如果从编辑窗口进入，取消选择会保留已填写的内容。

1. **选择身份**　在「设置 → SSH 安全 → 管理密钥」查看本机密钥，选择已有私钥，或创建带口令的 Ed25519 密钥。也可先将密钥加载到 OpenSSH Agent，再按指纹选择身份。如果只有 Agent 身份且没有本地私钥，登录时需要保持 Agent 可用。
2. **部署并验证**　编辑服务器，选择「SSH 密钥」。已有授权可直接「验证并保存」。需要添加授权时，核对账号和公钥指纹，点「部署并验证」。Relay 只向目标账号追加公钥，再用新身份单独登录验证。验证成功后再移除已保存的密码。
3. **批量部署与轮换**　在密钥详情中查看关联服务器，勾选目标并逐台查看结果。「开始轮换」会创建新密钥并逐台验证，保留旧授权。确认新密钥可独立登录后，再手动清退远端旧公钥。解除关联不会删除本地密钥或撤销远端授权。

自动部署仅适用于你有权管理的 Linux 账号。服务器需允许公钥登录并能运行 Python 3。操作前请备份远端的 `~/.ssh/authorized_keys`。若授权由管理员统一管理，请使用「复制公钥」交由管理员配置。停止批量部署只会跳过后续服务器，已追加的公钥不会自动回滚。

### 在 Windows 上管理 SSH Agent（4.1.2 起）

在「设置 → SSH 安全 → 管理密钥」查看本机 OpenSSH Agent 的状态。

1. 如果服务已禁用，点「启用 SSH Agent」并核对 Windows 管理员授权。Relay 将服务改为手动启动并启动一次。服务只是停止时，点「启动 SSH Agent」即可，保留原来的启动类型。
2. 连接后点「添加私钥」选择本机私钥文件，或在已有密钥的「管理」中点「添加到 Agent」。加密私钥需要输入口令。核对文件名和公钥指纹后确认，已存在的密钥会跳过。
3. 在服务器的「SSH 密钥」列表里选中对应的密钥，验证并保存。添加到 Agent 不会修改服务器授权，也不会自动替换原来的密码登录方式。

### 同一指纹只显示一次（4.1.3 起）

本机私钥与 Agent 身份按完整指纹合并，显示「已添加到 SSH Agent」。Relay 建立连接时优先请求该身份签名。如果 Agent 不可用或找不到这把密钥，Relay 会尝试同指纹的本机私钥，必要时再提示输入口令。服务器拒绝公钥或用户拒绝签名时会停止本次尝试。

在「管理」中可以单独从 Agent 移除密钥，或永久删除选中的本地文件。前者会影响共用这个 Agent 的其他程序，后者无法在 Relay 中恢复，请先备份。存在同名且指纹匹配的 `.pub` 文件时，可选择是否一并删除。多份本地文件可以逐个切换查看。这两种操作都不会删除服务器上的公钥。

该功能只允许向本机 Windows OpenSSH 服务添加私钥。管理员授权步骤不包含私钥或口令。Agent 可能在 Relay 退出后继续持有密钥，同一账号下的应用可以请求签名。演示模式与隔离测试目录均不操作系统 Agent。

## 凭据与安全

- 默认配置下，服务器密码保存在 Windows 凭据管理器或 macOS 钥匙串。`~/.ssh/relay.json` 记录凭据引用、密钥关联、设置和流量，卸载时保留。仅复制该文件不能迁移密码。
- 首次运行会尝试迁移 `relay.json` 中的旧密码。系统凭据写入或校验失败时保留原文件，不回退到明文保存。旧版 `tunnel_manager.json` 只读导入，不会清除其中的明文。确认迁移成功后，请妥善处理旧文件和备份，避免用旧版重新保存密码。
- 私钥留在本机，可选择仅在本次运行期间保持解锁。私钥口令和部署时临时输入的密码不写入配置。使用 `RELAY_SSH_DIR` 指定测试目录时，Relay 隔离系统凭据，不持久化新密码。
- 在多人共用的服务器上，其他账号也能连接转发端口、使用你的代理。只在需要时连接即可降低风险。

## 从源码构建

需要 Rust 1.96 或更新版本，建议使用当前稳定版。

```powershell
# Windows：另需 VS 2022 C++ 生成工具、PowerShell 7 和 Inno Setup 6
scripts\build-windows.ps1        # 生成 dist\RelaySetup-<版本>.exe
```

```bash
# macOS（Apple 芯片）：自动检查环境、编译并打包，生成的程序供本机使用
bash scripts/build-macos.sh
```

## 回归测试

在 PowerShell 执行以下命令。端到端测试需要带 Paramiko 的 Python，设置 RELAY_TEST_PYTHON 后才会实际连接本机模拟服务器。Linux 文件测试使用独立临时目录，不接触登录用户的 SSH 文件。

```powershell
$env:RELAY_TEST_PYTHON = (Get-Command python.exe).Source
cargo test --locked --release -- --nocapture
cargo test --locked --release -p i-slint-renderer-software --lib
cargo clippy --locked --all-targets --all-features --no-deps -- -D warnings
```

在 Linux 或 WSL 中可单独运行 `python3 -I -B tests/authorized_keys_test.py`。

## 许可证

[MIT](LICENSE)。界面基于 [Slint](https://slint.dev)（Slint Royalty-free License 2.0），字体 Source Serif 4、更纱黑体 UI SC、Cascadia Mono 采用 SIL Open Font License 1.1。全部第三方许可证随安装包附在 `licenses` 文件夹中。

<a href="https://slint.dev/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/slint/MadeWithSlint-logo-dark.svg">
    <img src="assets/slint/MadeWithSlint-logo-light.svg" alt="Made with Slint" width="106">
  </picture>
</a>
