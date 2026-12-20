//! Windows OpenSSH Authentication Agent. 仅在用户确认后启用固定的系统服务。
//! 管理员进程没有文件名、密钥或口令参数。密钥只在原用户进程中处理。
use std::{io, mem::size_of, os::windows::io::AsRawHandle, ptr};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_CANCELLED, ERROR_PIPE_BUSY, ERROR_SERVICE_DOES_NOT_EXIST, WAIT_OBJECT_0},
    Storage::FileSystem::SECURITY_IMPERSONATION,
    System::{
        Pipes::GetNamedPipeServerProcessId,
        Services::*,
        SystemInformation::GetSystemDirectoryW,
        Threading::{GetExitCodeProcess, WaitForSingleObject},
    },
    UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
};
use windows_sys::w;

use super::{TunnelError, err};
use russh::keys::agent::client::AgentClient;
use tokio::net::windows::named_pipe::ClientOptions;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Disabled,
    Stopped,
    Running(u32),
    Pending,
    Missing,
    Unavailable,
}

struct Service(SC_HANDLE);
impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: 只包装 OpenSCManagerW/OpenServiceW 成功返回的非空句柄。
        unsafe {
            CloseServiceHandle(self.0);
        }
    }
}

fn state(status: &SERVICE_STATUS_PROCESS, mode: Option<u32>) -> ServiceState {
    match status.dwCurrentState {
        SERVICE_RUNNING if status.dwProcessId != 0 => ServiceState::Running(status.dwProcessId),
        SERVICE_STOPPED if mode == Some(SERVICE_DISABLED) => ServiceState::Disabled,
        SERVICE_STOPPED => ServiceState::Stopped,
        _ => ServiceState::Pending,
    }
}

/// 状态查询只有读权限，不触发 UAC，不启动服务。
pub fn agent_service() -> ServiceState {
    // SAFETY: 固定 UTF-16 常量均以 NUL 结尾，输出缓冲区按实际大小传递。
    unsafe {
        let h = OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT);
        if h.is_null() {
            return ServiceState::Unavailable;
        }
        let manager = Service(h);
        let h = OpenServiceW(manager.0, w!("ssh-agent"), SERVICE_QUERY_STATUS);
        if h.is_null() {
            return if io::Error::last_os_error().raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                ServiceState::Missing
            } else {
                ServiceState::Unavailable
            };
        }
        let svc = Service(h);
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        if QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            ptr::from_mut(&mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        ) == 0
        {
            return ServiceState::Unavailable;
        }
        if status.dwCurrentState != SERVICE_STOPPED {
            return state(&status, None);
        }
        let h = OpenServiceW(manager.0, w!("ssh-agent"), SERVICE_QUERY_CONFIG);
        if h.is_null() {
            return ServiceState::Unavailable;
        }
        let settings = Service(h);
        // QueryServiceConfigW 最多返回 8 KiB，usize 数组提供正确的指针对齐。
        let mut data = [0usize; 8192 / size_of::<usize>()];
        let cfg = data.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        if QueryServiceConfigW(settings.0, cfg, 8192, &mut needed) == 0 {
            return ServiceState::Unavailable;
        }
        state(&status, Some((*cfg).dwStartType))
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

// 固定系统目录和命令。禁用状态改为手动，其余启动类型保持不变。
// 模块从 Windows PowerShell 安装目录加载，避免从用户路径搜索脚本。
const ENABLE: &str = r#"-NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; Import-Module ($PSHOME+'\Modules\Microsoft.PowerShell.Management\Microsoft.PowerShell.Management.psd1'); $s=Get-Service -Name ssh-agent; if ($s.StartType -eq 'Disabled') { Set-Service -Name ssh-agent -StartupType Manual }; Start-Service -Name ssh-agent""#;
const START: &str = r#"-NoLogo -NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; Import-Module ($PSHOME+'\Modules\Microsoft.PowerShell.Management\Microsoft.PowerShell.Management.psd1'); Start-Service -Name ssh-agent""#;

fn start_args(approved_disabled: bool, status: ServiceState) -> Result<Option<&'static str>, String> {
    match status {
        ServiceState::Disabled if approved_disabled => Ok(Some(ENABLE)),
        ServiceState::Disabled => Err("服务已被禁用，请刷新后重新确认。".into()),
        ServiceState::Stopped => Ok(Some(START)),
        ServiceState::Running(_) => Ok(None),
        ServiceState::Pending => Err("服务状态正在变化，请稍后刷新。".into()),
        ServiceState::Missing => Err("请先在 Windows 可选功能中安装 OpenSSH 客户端。".into()),
        ServiceState::Unavailable => Err("无法查询 SSH Agent，请检查系统服务权限。".into()),
    }
}

pub fn start_agent_service(approved_disabled: bool) -> Result<(), String> {
    if std::env::var_os("RELAY_SSH_DIR").is_some() || std::env::var_os("RELAY_DEMO").is_some() {
        return Err("当前模式不允许修改系统服务。".into());
    }
    let Some(args) = start_args(approved_disabled, agent_service())? else { return Ok(()) };
    let mut buf = [0u16; 1024];
    // SAFETY: buf 在调用期间可写，长度以 UTF-16 单元计。
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return Err("找不到 Windows 系统目录。".into());
    }
    let sys = String::from_utf16(&buf[..n]).map_err(|_| "系统路径无效")?;
    let file = wide(&format!(r"{sys}\WindowsPowerShell\v1.0\powershell.exe"));
    let args = wide(args);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: file.as_ptr(),
        lpDirectory: buf.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: 0,
        ..Default::default()
    };
    // SAFETY: 各字符串覆盖整个调用期，启动后只等待并关闭本次返回的进程句柄。
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            return Err(if io::Error::last_os_error().raw_os_error() == Some(ERROR_CANCELLED as i32) {
                "已取消管理员授权，未启动 SSH Agent。"
            } else {
                "无法启动管理员操作，请检查系统策略。"
            }
            .into());
        }
        if info.hProcess.is_null() {
            return Err("无法确认启动结果，请刷新。".into());
        }
        let mut code = 1;
        let done = WaitForSingleObject(info.hProcess, 30000) == WAIT_OBJECT_0
            && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        CloseHandle(info.hProcess);
        if !done {
            return Err("等待服务启动超时，请稍后刷新。".into());
        }
        if code != 0 {
            return Err("启动失败，请检查 Windows OpenSSH 服务和管理员权限。".into());
        }
    }
    Ok(())
}

/// 只向本机服务管理器确认的 OpenSSH 进程发送密钥。验证失败时禁止回退。
fn same_server(state: ServiceState, pid: u32) -> bool {
    pid != 0 && state == ServiceState::Running(pid)
}
pub(super) async fn verified_client() -> Result<super::auth::Agent, TunnelError> {
    let denied = || err("无法确认本机 OpenSSH 服务身份，已停止添加。");
    let pid = match agent_service() {
        ServiceState::Running(pid) => pid,
        _ => return Err(err("SSH Agent 未运行，请先启动服务。")),
    };
    let pipe = loop {
        // Windows OpenSSH 需要按调用者身份保存密钥。在核实服务 PID 之前不写入任何数据。
        match ClientOptions::new().security_qos_flags(SECURITY_IMPERSONATION).open(r"\\.\pipe\openssh-ssh-agent") {
            Ok(pipe) => break pipe,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await
            }
            Err(_) => return Err(err("无法打开 SSH Agent，请刷新后重试。")),
        }
    };
    let mut actual = 0;
    // SAFETY: 借用有效的管道句柄，同步写入一个 u32。
    if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut actual) } == 0
        || actual != pid
        || !same_server(agent_service(), actual)
    {
        return Err(denied());
    }
    Ok(AgentClient::connect(pipe).dynamic())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_explicit_enable_can_change_disabled_mode() {
        assert!(start_args(false, ServiceState::Disabled).is_err());
        assert_eq!(start_args(true, ServiceState::Disabled), Ok(Some(ENABLE)));
        assert_eq!(start_args(true, ServiceState::Stopped), Ok(Some(START)));
        assert_eq!(start_args(false, ServiceState::Running(41)), Ok(None));
        for st in [ServiceState::Missing, ServiceState::Pending, ServiceState::Unavailable] {
            assert!(start_args(true, st).is_err());
        }
        assert!(!START.contains("Set-Service") && !ENABLE.contains("Automatic"));
    }
    #[test]
    fn refuses_unverified_agent_process() {
        assert!(same_server(ServiceState::Running(23), 23));
        assert!(!same_server(ServiceState::Running(23), 24));
        assert!(!same_server(ServiceState::Running(0), 0));
        assert!(!same_server(ServiceState::Stopped, 23));
        assert!(!same_server(ServiceState::Unavailable, 23));
    }
}
