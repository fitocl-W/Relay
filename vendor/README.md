# Relay 的字体渲染改动

这里的 `i-slint-renderer-software` 来自 crates.io 的同名包 1.19.1，源码版本对应 Slint 提交 `5d235f5fbf237c74d18c1c6af4dd1821fe46acd0`。上游包的 SHA-256 为 `5ec483856c0dc16a6ad3d9048162231db2e018a389625967ce975ad8025d9b33`。原始版权与许可见包内各文件和 `LICENSES/`。

项目使用 Cargo 的 `[patch.crates-io]`，无须修改电脑上其他项目共享的 Cargo 缓存。Windows 桌面版默认选择这个渲染器。在 Windows 上先用 `cargo build --release --features gpu` 编入可选的 OpenGL 后端，再用环境变量 `RELAY_RENDERER=femtovg` 可比较未采用此改动的 OpenGL 后端。

## 本地改动

- `lib.rs` 将排版引擎提供的物理字号传到矢量字形渲染器。
- `fonts/vectorfont.rs` 以 1/64 物理像素为步长记录渲染字号并区分缓存。对小于 32 物理像素的填充字形启用 Swash 微调。更纱黑体 UI SC 使用含 TrueType 微调指令的常规及半粗字重。是否实际调整取决于字体。
- `fonts.rs` 引入 `fonts/coverage.rs`。32 至 256 物理像素的单色填充轮廓按宽高各两倍栅格化，按像素覆盖率降采样，保持字距和基线。仅在首次生成字形或缓存失效后执行，缓存保存最终尺寸。彩色字体、描边和位图不参与超采样。

## 维护与测试

更新 Slint 时同步更新主项目的精确版本约束和渲染器源码。将上述改动与新版的缓存键、字形坐标、微调策略逐一对照。保留上游许可证以及设置页的 Slint 署名。

从项目根目录运行以下测试。

```powershell
cargo test --locked --release -p i-slint-renderer-software --lib
cargo test --locked --release
```

项目端到端测试需要将 `RELAY_TEST_PYTHON` 指向带有 Paramiko 的 Python 解释器。检查界面时可同时设置 `RELAY_DEMO=1` 和指向演示配置的 `RELAY_SSH_DIR`，用 `SLINT_SCALE_FACTOR` 依次测试 1、1.25、1.5、2。字体变更还应检查中英文混排、动态网速、服务器名称和弹窗布局。

## Windows 安装和字体

使用 `scripts/build-windows.ps1` 生成 `dist/RelaySetup-<版本>.exe`。发布脚本仅生成安装包，Windows 主程序不再内嵌压缩字库。使用 Inno Setup 6.7.3 验证。安装包携带三种字体的四个完整文件、版权声明和 OFL 许可。

- 安装程序解压主程序到临时目录，在关闭旧实例前执行 `--font-status` 或 `--font-status-machine`。此操作不打开窗口或读取 SSH 配置。成功返回码为 64 加上已安装字体的位掩码。Source Serif 4 的常规字形为 1，更纱黑体 UI SC 常规为 2、半粗为 4，Cascadia Mono 为 8。安装时还检查相应的 Windows 字体注册项，已有目标文件不会被覆盖。
- 在 Windows 10 1803 或更新的系统上，选择“仅为我安装”会为当前用户注册缺少的字体。选择“为所有用户安装”需要管理员权限，按机器范围判断。卸载 Relay 时保留共享字体。在不支持按用户安装字体的旧系统上，非管理员模式使用应用目录下的 `fonts`。
- 请勿将旧版的 `SarasaUiSC-SemiBold-UI.ttf` 注册为系统字体。该子集与完整版同名，只适用于此前的内嵌版本。新版不读取该子集。
- `src/fonts.rs` 使用 Fontique 查找符合要求的字族和实际字重，通过文件路径按需映射。更纱黑体的两个字重按排印字族名归组。启动时不会把完整 TTF 解压到进程私有堆。内存占用仍包括已访问的字体页面、字形缓存和窗口缓冲区。
- 使用 `scripts/build-windows.ps1 -Test` 编译隔离测试包。该包不会注册字体、关闭现有程序、创建快捷方式或执行正式版清理。测试时指定新的临时目录，可用 `/TestFontMask=0` 至 `/TestFontMask=15` 模拟各组合。只有测试包识别此参数。未跳过的字体会写至该目录的 `fonts`。模拟已安装状态的测试只验证文件选择，实际显示应使用完整的四份字体。
