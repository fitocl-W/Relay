# Relay

让服务器借用本机代理上网的桌面工具。

Relay 通过 SSH 反向端口转发，把本机的代理端口映射到服务器上。服务器上执行一行 `export` 命令，`pip install`、`git clone`、下载模型等就会经由本机代理访问外网，适合没有外网或访问外网很慢的 GPU 服务器、实验室服务器。

*A desktop tool that lets remote servers use your local proxy through SSH reverse port forwarding.*

![总览](docs/images/overview.png)

![服务器详情（深色模式）](docs/images/server-dark.png)

## 功能

- **一键连接**：多台服务器可以同时转发，断线后自动重连（间隔从 5 秒逐步加长，最长 60 秒）。
- **自动检测本机代理**：依次探测 7890、7897、1080、10808、10809 端口，识别 HTTP、SOCKS5 或混合端口，生成对应的环境变量命令。
- **远程端口自动选择**：优先沿用上次的端口；被占用时从起始端口（默认 10801）往后找。
- **流量与网速**：实时网速曲线（1 分钟 / 10 分钟 / 1 小时）、延迟、今日 / 本次连接 / 累计流量、今日各服务器占比、最近 14 天每日流量。
- **与 SSH 共用配置**：服务器直接保存在 `~/.ssh/config`，命令行里 `ssh <名称>` 同样可用。
- **常用操作**：打开终端（Windows Terminal，自动复制密码）、复制 SSH 命令、复制密码。
- **外观**：浅色 / 深色 / 跟随系统，5 种主题色；关闭按钮可以设为收进系统托盘，隧道保持连接。
- **快捷键**：`Ctrl+N` 添加服务器，`Ctrl+F` / `Ctrl+K` 搜索。

## 工作原理

```mermaid
flowchart LR
    A["服务器上的程序<br/>pip / git / curl"] -->|"http_proxy=127.0.0.1:10801"| B["服务器 127.0.0.1:10801"]
    B -->|"SSH 反向端口转发"| C["Relay（本机）"]
    C --> D["本机代理<br/>127.0.0.1:7890"]
    D --> E["外网"]
```

Relay 登录服务器后，请求服务器在 `127.0.0.1:<远程端口>` 上监听。服务器上的程序连接这个端口时，连接经 SSH 通道转到本机，再交给本机代理。服务器端不需要安装任何软件，只要 sshd 允许端口转发（默认允许）。

## 安装

系统要求：Windows 10 / 11，64 位。

1. 在 [Releases](https://github.com/fitocl-W/Relay/releases) 下载最新的 `RelaySetup-<版本>.exe`。
2. 运行安装程序，选择安装位置，以及「仅为我安装」或「为所有用户安装」。
   - 安装程序会补装界面所需的字体：Source Serif 4、更纱黑体 UI SC、Cascadia Mono。系统里已有的字体不会重复安装；卸载 Relay 时字体会保留。
   - 已安装旧版（包括 3.x Python 版）时会自动识别，可以在原目录覆盖升级。
3. 本机需要先运行代理软件（Clash 等），并开启上面列出的任一端口。

macOS 版本尚未提供安装包，可以在 Apple 芯片的 Mac 上自行编译（实验性，见[下文](#macos实验性)）。

## 使用

1. 打开「设置」，确认「本地代理」显示「可用」。
2. 点「添加服务器」，填写名称、主机、端口、用户和密码。
   - 名称就是 `~/.ssh/config` 里的 `Host`。
   - 密码留空时，依次尝试 `~/.ssh` 下的 `id_ed25519`、`id_ecdsa`、`id_rsa` 私钥。暂不支持带口令的私钥和 ssh-agent。
3. 打开服务器旁的开关。连接成功后，在「环境变量命令」里复制命令，粘贴到服务器终端执行：

   ```bash
   export http_proxy=http://127.0.0.1:10801 https_proxy=http://127.0.0.1:10801 all_proxy=socks5://127.0.0.1:10801
   curl -I https://huggingface.co    # 验证
   ```

   不再需要代理时执行 `unset http_proxy https_proxy all_proxy`。

## 配置文件

| 文件 | 内容 |
| --- | --- |
| `~/.ssh/config` | 服务器列表（`Host`、`HostName`、`User`、`Port`）。只修改 Relay 管理的条目，其余内容原样保留。 |
| `~/.ssh/relay.json` | 设置、密码、各服务器上次使用的远程端口、流量统计（每日流量保留 60 天）。 |

- 程序不把设置写进注册表。
- 第一次运行时，如果没有 `relay.json`，会从旧版的 `tunnel_manager.json` 导入设置（旧文件只读不改）。
- 卸载 Relay 不会删除这两个文件。

## 安全说明

- 密码以**明文**保存在 `~/.ssh/relay.json`。建议使用密钥登录，或确保该文件只有自己能读取。
- 目前**不校验服务器的主机密钥**（不读取 `known_hosts`）。在不可信的网络中连接存在中间人攻击风险。
- 转发端口只绑定在服务器的 `127.0.0.1` 上，外部网络访问不到；但服务器上的端口不区分用户，**在多人共用的服务器上，其他账号也能连接这个端口、使用你的代理**（流量计入你的代理，还可能经代理访问你本机或局域网的服务）。只在需要时连接，或给代理端口设置密码，可以降低风险。

## 从源码构建

需要：

- Rust 1.88 或更新版本
- Windows：Visual Studio 2022 C++ 生成工具与 Windows SDK（嵌入 exe 图标需要 `rc.exe`）
- 打安装包时另需 PowerShell 7 和 [Inno Setup 6](https://jrsoftware.org/isinfo.php)（`winget install JRSoftware.InnoSetup`）

```powershell
cargo build --release --locked          # 程序：target\release\relay.exe
scripts\build-windows.ps1               # 安装包：dist\RelaySetup-<版本>.exe
scripts\build-windows.ps1 -Test         # 本机测试用安装包（不写注册表、不建快捷方式、不注册字体）
```

Windows 发布版不内嵌字体，由安装包提供；直接运行 `target\release\relay.exe` 时使用系统中已安装的字体。Debug 版会读取 `assets/fonts`。

### macOS（实验性）

在 Apple 芯片的 Mac 上运行：

```bash
git clone https://github.com/fitocl-W/Relay.git && cd Relay
bash scripts/build-macos.sh            # 编译、打包，然后用演示数据启动（不联网）
bash scripts/build-macos.sh --real     # 编译、打包，然后用自己的 ~/.ssh 配置启动
bash scripts/build-macos.sh --build    # 只编译打包
```

脚本会检查并引导安装 Xcode 命令行工具和 Rust，生成 `dist/Relay.app` 与 `dist/Relay-<版本>-arm64.dmg`，日志在 `dist/build-macos.log`。生成的程序只做了本机临时签名，在自己的电脑上可以直接运行；发给别人时会被系统拦截，需要右键「打开」放行。

### 测试

```powershell
cargo test --locked --release
cargo test --locked --release -p i-slint-renderer-software --lib

# 端到端测试：本机模拟的 SSH 服务器（tests/fake_sshd.py），不连接任何真实服务器
$env:RELAY_TEST_PYTHON = "<装有 paramiko 的 python.exe>"
cargo test --locked --release --test tunnel_e2e
```

### 演示模式

使用模拟数据运行界面，不连接网络，也不写入任何配置：

```powershell
$env:RELAY_SSH_DIR = "$PWD\tests\demo"; $env:RELAY_DEMO = "1"; cargo run --release
```

### 开发用的环境变量与参数

| 名称 | 作用 |
| --- | --- |
| `RELAY_SSH_DIR` | 用指定目录代替 `~/.ssh`（单实例检测也与正式版分开） |
| `RELAY_DEMO=1` | 模拟数据，不连接网络 |
| `RELAY_SELECT=<名称>` / `RELAY_OPEN=settings\|add` | 启动后打开指定服务器 / 设置或添加对话框 |
| `RELAY_AUTOCONNECT=<名称>` | 启动后自动连接该服务器（配合 `tests/fake_sshd.py`） |
| `RELAY_SNAPSHOT=<png>` | 启动 `RELAY_SNAPSHOT_DELAY` 毫秒（默认 2500）后截图并退出 |
| `RELAY_RENDERER=femtovg` | 改用 OpenGL 渲染对比（需以 `--features gpu` 编译） |
| `--quit` | 通知正在运行的 Relay 保存数据后退出（安装 / 卸载程序使用） |
| `--font-status` | 检测界面字体是否已安装（安装程序使用） |

## 项目结构

```
src/
  main.rs            启动、单实例、渲染器选择
  app.rs, app/       界面调度：连接与重连、每秒统计、流量结算
  tunnel.rs          SSH 反向隧道（russh）
  proxy.rs           本机代理检测与 export 命令
  sshconfig.rs       ~/.ssh/config 的读取与修改
  config.rs          relay.json 的读写与旧版导入
  charts.rs          图表几何计算
  theme.rs, fonts.rs 配色与字体
  platform.rs        剪贴板、打开终端、单实例通信
ui/                  Slint 界面
installer/           Inno Setup 安装脚本
scripts/             构建与许可证清单脚本
vendor/              修改过字形渲染的 Slint 软件渲染器（见 vendor/README.md）
tests/               端到端测试、模拟 sshd、演示配置
```

## 许可证

Relay 以 [MIT 许可证](LICENSE) 发布。

第三方组件：

- [Slint](https://slint.dev) 按 Slint Royalty-free License 2.0 使用，署名见「设置 → 关于」。`vendor/i-slint-renderer-software` 的许可证见其 `LICENSES/` 目录。
- 字体 Source Serif 4、更纱黑体 UI SC、Cascadia Mono 均采用 SIL Open Font License 1.1，许可证见 `assets/fonts/`。
- 安装包的 `licenses` 目录附有全部 Rust 依赖的许可证清单（`THIRD-PARTY-LICENSES.txt`）。
