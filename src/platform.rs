//! 平台相关：剪贴板、打开终端、单实例。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use relay::config::ServerProfile;

pub fn copy_text(text: &str) -> bool {
    arboard::Clipboard::new().and_then(|mut c| c.set_text(text.to_string())).is_ok()
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|dir| dir.join(name)).find(|p| p.is_file())
}

/// 「打开终端」那一行的小字说明
pub fn terminal_hint() -> &'static str {
    if cfg!(target_os = "macos") { "终端 · 自动复制密码" } else { "Windows Terminal · 自动复制密码" }
}

/// 新开一个终端窗口 / 标签页执行 ssh
pub fn open_terminal(profile: &ServerProfile, title: &str) -> Result<(), String> {
    let target = format!("{}@{}", profile.username, profile.hostname);
    let port = profile.port.to_string();
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let ssh = find_in_path("ssh.exe").ok_or("系统中没有找到 OpenSSH 客户端")?;
        let result = match find_in_path("wt.exe") {
            Some(wt) => Command::new(wt).args(["new-tab", "--title", title]).arg(&ssh).args(["-p", &port, &target]).spawn(),
            None => Command::new(&ssh).args(["-p", &port, &target]).creation_flags(CREATE_NEW_CONSOLE).spawn(),
        };
        result.map(|_| ()).map_err(|e| format!("启动终端失败：{e}").chars().take(40).collect())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = title;
        let script = format!("ssh -p {port} {target}");
        Command::new("osascript")
            .args(["-e", "tell application \"Terminal\"", "-e", "activate"])
            .args(["-e", &format!("do script \"{script}\""), "-e", "end tell"])
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("启动终端失败：{e}").chars().take(40).collect())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = title;
        let term = find_in_path("x-terminal-emulator").ok_or("没有找到终端程序")?;
        Command::new(term)
            .args(["-e", "ssh", "-p", &port, &target])
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("启动终端失败：{e}").chars().take(40).collect())
    }
}

/// 单实例：占用本机回环地址上的一个固定端口，后启动的实例通过它给先启动的实例发命令。
/// 协议：客户端发 4 字节命令（show / quit），Relay 回复 "ok"；quit 的连接会一直保持到进程退出。
fn instance_port(dev: bool) -> u16 {
    if dev { 47817 } else { 47816 }
}

pub enum Instance {
    /// 第一个实例：持有监听端口
    Primary(TcpListener),
    /// 已有 Relay 在运行，已通知它显示窗口
    Secondary,
    /// 端口被别的程序占用：照常运行，只是没有单实例
    Standalone,
}

pub fn single_instance(dev: bool) -> Instance {
    match TcpListener::bind((Ipv4Addr::LOCALHOST, instance_port(dev))) {
        Ok(listener) => Instance::Primary(listener),
        Err(_) if send_command(dev, b"show", Duration::ZERO) => Instance::Secondary,
        Err(_) => Instance::Standalone,
    }
}

/// 给正在运行的 Relay 发命令，对方确认收到返回 true。wait 非零时等对方退出（连接关闭），最多等 wait。
pub fn send_command(dev: bool, command: &[u8; 4], wait: Duration) -> bool {
    let addr = (Ipv4Addr::LOCALHOST, instance_port(dev)).into();
    let Ok(mut conn) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else { return false };
    let _ = conn.set_read_timeout(Some(Duration::from_millis(1000)));
    let mut reply = [0u8; 2];
    if conn.write_all(command).is_err() || conn.read_exact(&mut reply).is_err() || &reply != b"ok" {
        return false;
    }
    if !wait.is_zero() {
        let _ = conn.set_read_timeout(Some(wait));
        let _ = conn.read(&mut [0u8; 1]); // 对方退出时系统关闭连接，read 立即返回
    }
    true
}

pub enum InstanceCommand {
    Show,
    Quit,
}

/// 在后台线程接收其他实例发来的命令
pub fn listen(listener: TcpListener, on_command: impl Fn(InstanceCommand) + Send + 'static) {
    std::thread::spawn(move || {
        for mut conn in listener.incoming().flatten() {
            let mut buf = [0u8; 4];
            let _ = conn.set_read_timeout(Some(Duration::from_millis(500)));
            if conn.read_exact(&mut buf).is_err() {
                continue;
            }
            let command = match &buf {
                b"show" => InstanceCommand::Show,
                b"quit" => InstanceCommand::Quit,
                _ => continue,
            };
            let _ = conn.write_all(b"ok");
            let quit = matches!(command, InstanceCommand::Quit);
            on_command(command);
            if quit {
                std::mem::forget(conn); // 连接留到进程退出时由系统关闭，发 quit 的一方据此知道已退出
            }
        }
    });
}

/// Windows：任务栏应用 ID，与旧版（Python 版）相同，升级后固定在任务栏的图标仍能对应上
pub fn set_app_id() {
    #[cfg(windows)]
    {
        let id: Vec<u16> = "Fitoc.TunnelProxy.2".encode_utf16().chain([0]).collect();
        unsafe {
            windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(id.as_ptr());
        }
    }
}
