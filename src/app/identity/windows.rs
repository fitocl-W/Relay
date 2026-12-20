//! Windows 专用的服务确认与密钥导入。只对用户主动选中的单个文件操作。
use super::*;
use relay::tunnel::ServiceState;
use russh::keys::HashAlg;

fn isolated() -> bool {
    std::env::var_os("RELAY_SSH_DIR").is_some() || std::env::var_os("RELAY_DEMO").is_some()
}

pub(super) fn service_hint(s: ServiceState) -> (&'static str, &'static str) {
    match s {
        ServiceState::Disabled => ("Windows 服务已禁用，可继续使用本机私钥文件", "启用 SSH Agent"),
        ServiceState::Stopped => ("Windows 服务已停止，可继续使用本机私钥文件", "启动 SSH Agent"),
        ServiceState::Missing => ("请在 Windows 可选功能中安装 OpenSSH 客户端", ""),
        ServiceState::Pending => ("服务正在切换状态，请稍后刷新", ""),
        ServiceState::Running(_) => ("服务已运行，但无法读取密钥列表，请刷新", ""),
        ServiceState::Unavailable => ("无法查询服务状态，可使用本机私钥文件", ""),
    }
}

impl App {
    pub(super) fn show_service(&mut self) {
        if isolated() || self.identity().get_page() != "library" {
            return;
        }
        let state = tunnel::agent_service();
        let disabled = state == ServiceState::Disabled;
        if !matches!(state, ServiceState::Disabled | ServiceState::Stopped) {
            self.library(self.identity().get_choosing());
            return;
        }
        self.keys.approve_enable = disabled;
        self.panel("agent-start",if disabled {"启用 SSH Agent？"} else {"启动 SSH Agent？"},
            "Windows OpenSSH Authentication Agent",
            if disabled {"Windows 将请求管理员授权，把 ssh-agent 从「禁用」改为「手动」并启动。不会自动导入私钥。重启电脑后，可能需要重新启动服务。"}
            else {"Windows 将请求管理员授权并启动 ssh-agent，保留原来的启动方式。不会自动导入私钥。"},
            if disabled {"启用并启动"} else {"启动服务"});
    }

    pub(super) fn start_service(&mut self) {
        if isolated() {
            return;
        }
        let approve = std::mem::take(&mut self.keys.approve_enable);
        self.identity().set_busy(true);
        self.identity().set_message("请在 Windows 授权窗口中确认。此操作只涉及 SSH Agent 服务。".into());
        self.runtime.spawn(async move {
            let result = tokio::task::spawn_blocking(move || tunnel::start_agent_service(approve))
                .await
                .unwrap_or_else(|_| Err("服务操作中断，请刷新。".into()));
            let result = match result {
                Err(e) => Err(e),
                Ok(()) => tokio::time::timeout(Duration::from_secs(6), async {
                    loop {
                        if tunnel::agent_keys().await.is_ok() {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(180)).await;
                    }
                })
                .await
                .map_err(|_| "暂时无法连接 SSH Agent，请稍后刷新。".to_string()),
            };
            later(move |a| {
                if a.closing || a.identity().get_page() != "agent-start" {
                    return;
                }
                a.library(a.identity().get_choosing());
                match result {
                    Ok(()) => a.toast("SSH Agent 已启动，可在密钥详情中添加私钥"),
                    Err(e) => a.feedback(&e),
                }
            });
        });
    }

    pub(in crate::app) fn agent_file_chosen(&mut self, result: Result<Option<PathBuf>, String>) {
        if isolated()
            || self.demo.is_some()
            || self.closing
            || self.identity().get_page() != "library"
            || !self.identity().get_agent_ready()
            || self.identity().get_busy()
        {
            return;
        }
        let path = match result {
            Ok(Some(p)) => p,
            Ok(None) => return,
            Err(e) => return self.feedback(&e),
        };
        match keyring::inspect(&path) {
            Ok(info) if info.public_only => self.feedback("请选择私钥文件，不能添加 .pub 公钥。"),
            Ok(info) => {
                self.details(Choice::file(info));
                if self.identity().get_agent_added() {
                    self.toast("这把密钥已在 SSH Agent 中");
                } else {
                    self.begin_import();
                }
            }
            Err(e) => self.feedback(&e),
        }
    }

    pub(super) fn begin_import(&mut self) {
        if isolated() || self.identity().get_page() != "details" {
            return;
        }
        let Some(c) = self.keys.active.as_ref() else { return };
        if c.agent.is_some() || c.info.public_only {
            return self.feedback("请选择私钥文件。");
        }
        if !matches!(tunnel::agent_service(), ServiceState::Running(_)) {
            self.feedback("请返回密钥列表，先启动 Windows SSH Agent。");
            return;
        }
        self.keys.import_key = None;
        let encrypted = c.info.encrypted;
        let name = c.name();
        self.panel(
            "agent-unlock",
            "添加到 SSH Agent",
            &name,
            "在本机读取私钥，核对指纹并确认后才会加入 Agent。口令不会保存或传给管理员进程。",
            "下一步",
        );
        if !encrypted {
            self.prepare_import();
        }
    }

    pub(super) fn prepare_import(&mut self) {
        if isolated() {
            return;
        }
        let Some(c) = self.keys.active.as_ref() else {
            return;
        };
        let phrase = Secret::new(self.identity().get_secret().to_string());
        self.identity().set_secret("".into());
        if c.info.encrypted && phrase.is_empty() {
            return self.feedback("请输入这把私钥的口令。");
        }
        let path = c.info.path.clone();
        let expected = c.info.fingerprint.clone();
        let name = c.name();
        self.identity().set_busy(true);
        self.runtime.spawn_blocking(move||{
            let result=keyring::unlock(&path,(!phrase.is_empty()).then_some(phrase.as_str()));
            drop(phrase);
            later(move |a| {
                if a.closing || a.identity().get_page()!="agent-unlock"{return;}
                a.identity().set_busy(false);
                let key=match result{Ok(k)=>k,Err(e)=>return a.feedback(&e)};
                let fingerprint=key.public_key().fingerprint(HashAlg::Sha256).to_string();
                if !expected.is_empty() && fingerprint!=expected{
                    a.restore_details();
                    return a.feedback("文件指纹已变化，未添加。请刷新密钥列表后重新选择。");
                }
                a.panel("agent-add","将这把私钥加入 SSH Agent？",&name,
                "同一 Windows 账号下的其他程序也可以请求它签名。Agent 可能在 Relay 退出后继续保存密钥。原文件和服务器登录方式保持不变。","确认添加");
                a.identity().set_fingerprint(fingerprint.as_str().into());
                a.keys.import_key=Some((key,fingerprint));
            });
        });
    }

    pub(super) fn finish_import(&mut self) {
        if isolated() {
            return;
        }
        let Some((key, fp)) = self.keys.import_key.take() else { return };
        self.identity().set_busy(true);
        self.runtime.spawn(async move {
            let result = tunnel::add_to_agent(&key, &fp).await;
            drop(key);
            later(move |a| {
                if a.closing || a.identity().get_page() != "agent-add" {
                    return;
                }
                match result {
                    Ok(added) => {
                        a.library(a.identity().get_choosing());
                        a.toast(if added {
                            "已添加，可在服务器登录设置中选择 SSH Agent 身份"
                        } else {
                            "SSH Agent 已有这把密钥，未重复添加"
                        });
                    }
                    Err(e) => {
                        a.restore_details();
                        a.feedback(&e.0);
                    }
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_disabled_or_stopped_service_offers_start() {
        assert_eq!(service_hint(ServiceState::Disabled).1, "启用 SSH Agent");
        assert_eq!(service_hint(ServiceState::Stopped).1, "启动 SSH Agent");
        for status in
            [ServiceState::Missing, ServiceState::Unavailable, ServiceState::Pending, ServiceState::Running(1)]
        {
            assert!(service_hint(status).1.is_empty());
        }
    }
}
