// 发布版不显示控制台窗口
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

slint::include_modules!();

mod app;
mod charts;
mod demo;
mod fonts;
mod format;
mod platform;
mod theme;

use std::path::PathBuf;
use std::time::Duration;

use relay::config::ConfigStore;
use slint::ComponentHandle;
use slint::winit_030::{WinitWindowAccessor, winit};

use app::{App, Event, post, with_app};

/// 开发 / 调试用的环境变量：
/// - RELAY_SSH_DIR：用别的目录代替 ~/.ssh（单实例也与正式版分开）
/// - RELAY_DEMO=1：模拟数据，不连接网络
/// - RELAY_SELECT=<服务器名>、RELAY_OPEN=settings|add：启动后打开指定页面 / 对话框
/// - RELAY_AUTOCONNECT=<服务器名>：启动后自动打开该服务器的连接（配合 tests/fake_sshd.py 测试）
/// - 命令行参数 --quit：通知正在运行的 Relay 退出（安装 / 卸载程序使用）
/// - RELAY_SNAPSHOT=<png 路径>：启动 RELAY_SNAPSHOT_DELAY 毫秒（默认 2500）后截图并退出
fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn select_backend() {
    let selector = slint::BackendSelector::new().with_winit_window_attributes_hook(|attrs| {
        #[cfg(target_os = "windows")]
        {
            // 无边框窗口也保留系统阴影
            use winit::platform::windows::WindowAttributesExtWindows;
            attrs.with_undecorated_shadow(true)
        }
        #[cfg(target_os = "macos")]
        {
            // 标题栏透明、内容延伸到顶部，保留系统的红绿灯按钮
            use winit::platform::macos::WindowAttributesExtMacOS;
            attrs.with_titlebar_transparent(true).with_fullsize_content_view(true).with_title_hidden(true)
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        attrs
    });
    // Windows 用带字形微调和大字抗锯齿的 CPU 渲染器。
    // Only builds with --features gpu include the optional OpenGL comparison path on Windows.
    let renderer = if cfg!(all(windows, not(feature = "gpu"))) {
        Some("software".to_string())
    } else {
        env("RELAY_RENDERER").or_else(|| cfg!(windows).then(|| "software".to_string()))
    };
    let selector = match renderer {
        Some(name) => selector.renderer_name(name),
        None => selector,
    };
    if let Err(e) = selector.select() {
        eprintln!("无法初始化窗口系统：{e}");
    }
}

/// 窗口大小：默认 1240×880，屏幕放不下时缩小，并居中
fn fit_to_screen(ui: &AppWindow) {
    let monitor = ui.window().with_winit_window(|w| w.current_monitor().or_else(|| w.primary_monitor())).flatten();
    let Some(m) = monitor else { return };
    let scale = m.scale_factor();
    let (sw, sh) = (m.size().width as f64 / scale, m.size().height as f64 / scale);
    let (ox, oy) = (m.position().x as f64 / scale, m.position().y as f64 / scale);
    let width = 1240f64.min(sw - 40.0);
    let height = 880f64.min(sh - 88.0); // 留出任务栏 / 菜单栏
    ui.window().set_size(slint::LogicalSize::new(width as f32, height as f32));
    let top = oy + ((sh - 48.0 - height) / 2.0).max(0.0);
    ui.window().set_position(slint::LogicalPosition::new((ox + (sw - width) / 2.0) as f32, top as f32));
}

fn save_png(path: &str, ui: &AppWindow) -> Result<(), String> {
    let shot = ui.window().take_snapshot().map_err(|e| e.to_string())?;
    let file = std::fs::File::create(path).map_err(|e| e.to_string())?;
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), shot.width(), shot.height());
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
    writer.write_image_data(shot.as_bytes()).map_err(|e| e.to_string())
}

fn main() {
    // 安装程序先探测字体。此分支不创建窗口、不访问 SSH 配置，也不触发单实例逻辑。
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "--font-status" => std::process::exit(fonts::status(false)),
            "--font-status-machine" => std::process::exit(fonts::status(true)),
            _ => {}
        }
    }
    let ssh_dir = env("RELAY_SSH_DIR").map(PathBuf::from);
    let dev = ssh_dir.is_some();
    // relay --quit：让正在运行的 Relay 保存数据、断开连接后退出（安装 / 卸载程序使用），最多等 5 秒
    if std::env::args().any(|a| a == "--quit") {
        platform::send_command(dev, b"quit", Duration::from_secs(5));
        return;
    }
    let listener = match platform::single_instance(dev) {
        platform::Instance::Primary(listener) => Some(listener),
        platform::Instance::Secondary => return, // 已在运行：已通知它显示窗口
        platform::Instance::Standalone => None,
    };
    platform::set_app_id();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("relay-net")
        .enable_all()
        .build()
        .expect("无法启动网络线程");

    select_backend();
    fonts::configure();
    let ui = AppWindow::new().expect("无法创建窗口");
    let tray = RelayTray::new().expect("无法创建托盘图标");
    if cfg!(target_os = "macos") {
        ui.global::<Theme>().set_mono_font("Menlo".into());
        ui.set_frameless(false);
    }

    let store = ConfigStore::open(ssh_dir);
    app::wire(&ui, &tray);
    App::install(App::new(
        ui.clone_strong(),
        tray.clone_strong(),
        store,
        runtime.handle().clone(),
        env("RELAY_DEMO").is_some(),
    ));
    with_app(|a| a.demo_fill());
    if let Some(listener) = listener {
        platform::listen(listener, |command| {
            post(match command {
                platform::InstanceCommand::Show => Event::Show,
                platform::InstanceCommand::Quit => Event::Quit,
            })
        });
    }

    ui.show().expect("无法显示窗口");
    fit_to_screen(&ui);
    let _timers = app::start_timers();

    if let Some(alias) = env("RELAY_SELECT") {
        with_app(move |a| a.select(&alias));
    }
    if let Some(alias) = env("RELAY_AUTOCONNECT") {
        with_app(move |a| a.toggle(&alias, true));
    }
    match env("RELAY_OPEN").as_deref() {
        Some("settings") => with_app(|a| a.open_settings()),
        Some("add") => with_app(|a| a.add_server()),
        _ => {}
    }
    if let Some(path) = env("RELAY_SNAPSHOT") {
        let delay = env("RELAY_SNAPSHOT_DELAY").and_then(|v| v.parse().ok()).unwrap_or(2500);
        let weak = ui.as_weak();
        slint::Timer::single_shot(Duration::from_millis(delay), move || {
            if let Some(ui) = weak.upgrade()
                && let Err(e) = save_png(&path, &ui)
            {
                eprintln!("截图失败：{e}");
            }
            with_app(|a| a.quit());
        });
    }

    if let Err(e) = slint::run_event_loop_until_quit() {
        eprintln!("{e}");
    }
    // 隧道已在 quit() 里通知断开；给它们一点时间把断开消息发给服务器
    runtime.block_on(async { tokio::time::sleep(Duration::from_millis(300)).await });
    runtime.shutdown_timeout(Duration::from_millis(500));
}
