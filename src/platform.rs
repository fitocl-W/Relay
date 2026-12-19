//! 平台相关：剪贴板、打开终端、单实例。

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use relay::config::ServerProfile;

pub fn copy_text(text: &str) -> bool {
    arboard::Clipboard::new().and_then(|mut c| c.set_text(text.to_string())).is_ok()
}

/// 只返回路径。取消不等同于清空已有的密钥关联。
pub fn choose_private_key() -> Result<Option<PathBuf>, String> {
    #[cfg(any(windows, target_os = "macos"))]
    let dir = std::env::var_os("RELAY_SSH_DIR")
        .map(PathBuf::from)
        .or_else(|| dirs::home_dir().map(|home| home.join(".ssh")))
        .filter(|p| p.is_dir());
    #[cfg(windows)]
    {
        use std::ffi::OsString;
        use std::os::windows::ffi::{OsStrExt, OsStringExt};
        use windows_sys::Win32::UI::Controls::Dialogs::{
            CommDlgExtendedError, GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST,
            OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
        };
        #[link(name = "user32")]
        unsafe extern "system" {
            fn GetActiveWindow() -> windows_sys::Win32::Foundation::HWND;
        }
        let mut path = vec![0u16; 32768];
        let initial = dir.map(|p| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>());
        let mut dialog = OPENFILENAMEW {
            lStructSize: std::mem::size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: unsafe { GetActiveWindow() },
            lpstrTitle: windows_sys::w!("选择 SSH 私钥"),
            lpstrFile: path.as_mut_ptr(),
            nMaxFile: path.len() as u32,
            lpstrInitialDir: initial.as_ref().map_or(std::ptr::null(), |p| p.as_ptr()),
            Flags: OFN_EXPLORER
                | OFN_PATHMUSTEXIST
                | OFN_FILEMUSTEXIST
                | OFN_HIDEREADONLY
                | OFN_NOCHANGEDIR
                | OFN_DONTADDTORECENT,
            ..Default::default()
        };
        // 对话框同步返回，输入和输出缓冲区在整个调用期间均有效。
        if unsafe { GetOpenFileNameW(&mut dialog) } == 0 {
            let code = unsafe { CommDlgExtendedError() };
            return if code == 0 { Ok(None) } else { Err(format!("无法选择私钥文件（{code}）")) };
        }
        let len = path.iter().position(|&c| c == 0).ok_or("私钥路径过长")?;
        Ok(Some(PathBuf::from(OsString::from_wide(&path[..len]))))
    }
    #[cfg(target_os = "macos")]
    {
        let script = r#"on run argv
            try
                if (count of argv) > 0 then
                    set folderPath to POSIX file (item 1 of argv)
                    set keyFile to choose file with prompt "选择 SSH 私钥" default location folderPath with invisibles
                else
                    set keyFile to choose file with prompt "选择 SSH 私钥" with invisibles
                end if
                return POSIX path of keyFile
            on error number -128
                return ""
            end try
        end run"#;
        let output = Command::new("/usr/bin/osascript")
            .args(["-e", script])
            .args(dir)
            .output()
            .map_err(|e| format!("无法选择私钥文件：{e}"))?;
        if !output.status.success() {
            return Err("无法选择私钥文件，请手动输入路径".into());
        }
        let path = String::from_utf8(output.stdout).map_err(|_| "私钥路径不是有效的 Unicode 文本")?;
        let path = path.strip_suffix('\n').unwrap_or(&path);
        Ok((!path.is_empty()).then(|| PathBuf::from(path)))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Err("请手动输入私钥路径".into())
    }
}

#[cfg(not(target_os = "macos"))]
fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|dir| dir.join(name)).find(|p| p.is_file())
}

/// 「打开终端」那一行的小字说明
pub fn terminal_hint() -> &'static str {
    if cfg!(target_os = "macos") { "终端 · 自动复制密码" } else { "Windows Terminal · 自动复制密码" }
}

/// 终端和剪贴板共用一组参数。指定密钥时禁止加载额外的 IdentityFile 或回退到密码。
fn ssh_args(profile: &ServerProfile, identity: Option<&Path>) -> Result<Vec<String>, String> {
    for s in [&profile.username, &profile.hostname] {
        if s.is_empty() || s.starts_with('-') || s.chars().any(|c| !c.is_alphanumeric() && !"._-:@[]%+".contains(c)) {
            return Err("SSH 用户名或主机地址含不安全字符".into());
        }
    }
    let mut args = vec!["-p".to_string(), profile.port.to_string()];
    if let Some(identity) = identity {
        let path = identity.to_str().ok_or("密钥路径不是有效的 Unicode 文本")?;
        if path.is_empty() || path.chars().any(char::is_control) || path.contains('%') || path.contains("${") {
            return Err("密钥路径为空或含 OpenSSH 无法按原样使用的字符".into());
        }
        args.extend(
            [
                "-F",
                "none",
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "PreferredAuthentications=publickey",
                "-o",
                "IdentityFile=none",
                "-i",
                path,
            ]
            .map(str::to_owned),
        );
    }
    args.push("--".into());
    args.push(format!("{}@{}", profile.username, profile.hostname));
    Ok(args)
}

fn shell_argument(s: &str, windows: bool) -> Option<String> {
    if s.chars().all(|c| c.is_alphanumeric() || "_@-.:/+=".contains(c)) {
        return Some(s.into());
    }
    if windows {
        // 同一行可粘贴到 PowerShell 或 cmd。拒绝变量展开、控制符与破坏引号的输入。
        if s.contains(['"', '“', '”', '„', '‟', '$', '%', '!', '\x60'])
            || s.ends_with('\\')
            || s.chars().any(char::is_control)
        {
            return None;
        }
        Some(format!("\"{s}\""))
    } else {
        Some(format!("'{}'", s.replace('\'', "'\\''")))
    }
}

pub fn ssh_command(profile: &ServerProfile, identity: Option<&Path>) -> String {
    let Ok(args) = ssh_args(profile, identity) else { return String::new() };
    let Some(quoted) = args.iter().map(|arg| shell_argument(arg, cfg!(windows))).collect::<Option<Vec<_>>>() else {
        return String::new();
    };
    format!("ssh {}", quoted.join(" "))
}

/// 新开一个终端窗口 / 标签页执行 ssh
pub fn open_terminal(profile: &ServerProfile, title: &str, identity: Option<&Path>) -> Result<(), String> {
    #[cfg(not(target_os = "macos"))]
    let args = ssh_args(profile, identity)?;
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
        let ssh = find_in_path("ssh.exe").ok_or("系统中没有找到 OpenSSH 客户端")?;
        // wt 会自行拆分分号并展开环境变量。遇到特殊字符就直接启动 OpenSSH。
        let safe = |arg: &str| !arg.contains([';', '"', '%']) && !arg.chars().any(char::is_control);
        let use_wt =
            safe(title) && !title.starts_with('-') && safe(&ssh.to_string_lossy()) && args.iter().all(|s| safe(s));
        let result = match find_in_path("wt.exe").filter(|_| use_wt) {
            Some(wt) => Command::new(wt).args(["new-tab", "--title", title]).arg(&ssh).args(&args).spawn(),
            None => Command::new(&ssh).args(&args).creation_flags(CREATE_NEW_CONSOLE).spawn(),
        };
        result.map(|_| ()).map_err(|e| format!("启动终端失败：{e}").chars().take(40).collect())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = title;
        let command = ssh_command(profile, identity);
        if command.is_empty() {
            return Err("请检查 SSH 地址和密钥路径".into());
        }
        // AppleScript 代码保持固定，已做 shell 引用的命令通过独立参数传递。
        Command::new("/usr/bin/osascript")
            .args(["-e", "on run argv", "-e", "tell application \"Terminal\"", "-e", "activate"])
            .args(["-e", "do script (item 1 of argv)", "-e", "end tell", "-e", "end run"])
            .arg(command)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("启动终端失败：{e}").chars().take(40).collect())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = title;
        let term = find_in_path("x-terminal-emulator").ok_or("没有找到终端程序")?;
        Command::new(term)
            .args(["-e", "ssh"])
            .args(&args)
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

#[cfg(test)]
mod terminal_tests {
    use super::*;

    fn sample() -> ServerProfile {
        ServerProfile { alias: "server".into(), hostname: "example.test".into(), username: "bob".into(), port: 2222 }
    }

    #[test]
    fn command_and_terminal_use_one_explicit_identity() {
        let p = sample();
        let path = Path::new("keys/team key.pub");
        let args = ssh_args(&p, Some(path)).unwrap();
        assert!(args.windows(2).any(|w| w == ["-i", "keys/team key.pub"]));
        assert!(args.windows(2).any(|w| w == ["-F", "none"]));
        let text = ssh_command(&p, Some(path));
        for field in [
            "-p 2222",
            "IdentitiesOnly=yes",
            "PreferredAuthentications=publickey",
            "keys/team key.pub",
            "-- bob@example.test",
        ] {
            assert!(text.contains(field));
        }
        assert!(!ssh_command(&p, None).contains("-i"));
    }

    #[test]
    fn no_option_or_shell_injection() {
        for bad in ["-oProxyCommand=test", "a;test", "ab\ncd", "$(test)", "a\"b"] {
            assert!(ssh_command(&ServerProfile { username: bad.into(), ..sample() }, None).is_empty());
        }
        assert_eq!(shell_argument("it's a;test", false).unwrap(), "'it'\\''s a;test'");
        assert_eq!(shell_argument("C:\\ssh keys\\a&b", true).unwrap(), "\"C:\\ssh keys\\a&b\"");
        for bad in ["a\"b", "a”;test", "$v", "%PATH%", "a\nb", "!test!"] {
            assert!(shell_argument(bad, true).is_none());
        }
    }
}
