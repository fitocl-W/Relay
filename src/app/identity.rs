//! 主机信任、登录方式与本机身份选择。SSH 操作只由用户动作触发。
use super::*;
use crate::{Identity, IdentityRow, TargetRow};
use relay::keyring::{self, KeyInfo};
use relay::tunnel::{self, Access, Auth, TunnelError};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

mod deploy;
mod manage;
#[cfg(test)]
mod navigation;
#[cfg(windows)]
mod windows;
use deploy::Job;

type Secret = Zeroizing<String>;
fn later(f: impl FnOnce(&mut App) + Send + 'static) {
    let _ = slint::invoke_from_event_loop(move || with_app(f));
}

#[derive(Clone)]
pub(super) struct Choice {
    info: KeyInfo,
    // Agent 仅提供公钥。绑定后另存公开部分，让系统终端选中相同身份。
    agent: Option<String>,
    others: Vec<KeyInfo>,
}

impl Choice {
    fn file(info: KeyInfo) -> Self {
        Self { info, agent: None, others: Vec::new() }
    }

    fn agent(line: String, fingerprint: String) -> Self {
        let public = public_info(&line);
        let name = line.split_whitespace().skip(2).collect::<Vec<_>>().join(" ");
        let info = KeyInfo {
            path: PathBuf::new(),
            fingerprint,
            algorithm: public.0,
            comment: name,
            public_only: false,
            encrypted: false,
        };
        Self { info, agent: Some(line), others: Vec::new() }
    }

    fn local(&self) -> bool {
        !self.info.path.as_os_str().is_empty()
    }
    fn private(&self) -> bool {
        self.local() && !self.info.public_only
    }
    fn usable(&self) -> bool {
        self.private() || self.agent.is_some()
    }
    fn same(&self, other: &Choice) -> bool {
        if self.info.fingerprint.is_empty() || other.info.fingerprint.is_empty() {
            return self.local() && other.local() && self.info.path == other.info.path;
        }
        self.info.fingerprint == other.info.fingerprint
    }

    fn merge_into(entries: &mut Vec<Self>, mut c: Self) {
        let Some(row) = entries.iter_mut().find(|r| r.same(&c)) else {
            entries.push(c);
            return;
        };
        if c.agent.is_some() {
            row.agent = c.agent.take();
        }
        if !c.local() || c.info.path == row.info.path || row.others.iter().any(|k| k.path == c.info.path) {
            return;
        }
        if !row.local() {
            row.info = c.info;
        } else if !row.private() && c.private() {
            row.others.push(std::mem::replace(&mut row.info, c.info));
        } else {
            row.others.push(c.info);
        }
    }

    fn select_path(&mut self, path: &Path) {
        if let Some(i) = self.others.iter().position(|k| k.path == path) {
            std::mem::swap(&mut self.info, &mut self.others[i]);
        }
    }
    fn name(&self) -> String {
        if !self.local() {
            return if self.info.comment.is_empty() { "SSH Agent".into() } else { self.info.comment.clone() };
        }
        self.info.path.file_name().unwrap_or_default().to_string_lossy().into_owned()
    }

    fn meta(&self) -> String {
        let source = if !self.local() {
            "已添加到 SSH Agent"
        } else if self.info.public_only {
            "仅公钥"
        } else if self.info.encrypted {
            "已加密"
        } else {
            "未加密"
        };
        let extra = if self.local() && self.agent.is_some() { "  ·  已添加到 SSH Agent" } else { "" };
        format!("{}  ·  {source}{extra}", self.info.algorithm)
    }

    fn auth(&self, manager: &Manager) -> Auth {
        let fingerprint = self.info.fingerprint.clone();
        if !self.private() {
            Auth::Agent { fingerprint }
        } else {
            let path = self.info.path.clone();
            let passphrase = manager.pass(&path);
            Auth::PinnedFile { path, passphrase, fingerprint }
        }
    }

    pub(super) fn bind(&self, store: &mut ConfigStore, alias: &str) -> Result<(), String> {
        let info = &self.info;
        if !self.usable() || info.fingerprint.is_empty() {
            return Err("请选择可用于登录的密钥".into());
        }
        if !self.private()
            && let Some(line) = &self.agent
        {
            let path = keyring::agent_identity(&store.ssh_dir, line, &info.fingerprint)?;
            store.set_login(alias, "agent", Some(&path), &info.fingerprint);
        } else {
            store.set_login(alias, "file", Some(&info.path), &info.fingerprint);
        }
        Ok(())
    }
}

fn public_info(line: &str) -> (String, String) {
    use russh::keys::{HashAlg, PublicKey};
    match PublicKey::from_openssh(line) {
        Ok(k) => {
            let alg = match k.algorithm() {
                russh::keys::Algorithm::Ed25519 => "Ed25519".into(),
                russh::keys::Algorithm::Rsa { .. } => "RSA".into(),
                other => other.to_string(),
            };
            (alg, k.fingerprint(HashAlg::Sha256).to_string())
        }
        Err(_) => (String::new(), String::new()),
    }
}

fn short(s: &str, limit: usize) -> String {
    if s.chars().count() <= limit {
        return s.into();
    }
    format!("{}…", s.chars().take(limit).collect::<String>())
}

fn new_name(dir: &Path) -> String {
    (1..)
        .map(|i| if i == 1 { "relay_ed25519".into() } else { format!("relay_ed25519_{i}") })
        .find(|n| {
            let path = dir.join(n);
            !path.exists() && !path.with_added_extension("pub").exists()
        })
        .unwrap()
}

#[derive(Clone)]
enum Work {
    Connect(ServerProfile, Option<Access>),
    Copy(Choice, bool),
    Delete(Choice),
    Start(Job),
    Advance,
}

#[derive(Default)]
pub(super) struct Manager {
    choices: Vec<Choice>,
    picked: Option<Choice>,
    // 详情页的快捷入口只记住目标。明确选择密钥之后才创建编辑器。
    setup_target: Option<ServerProfile>,
    active: Option<Choice>,
    rotation: Option<String>,
    scan: u64,
    #[cfg(windows)]
    approve_enable: bool,
    #[cfg(windows)]
    import_key: Option<(russh::keys::PrivateKey, String)>,
    remembered: HashMap<PathBuf, Secret>,
    temporary: HashMap<PathBuf, Secret>,
    unlock: Option<(PathBuf, Work)>,
    trust: Option<(ServerProfile, String, Work)>,
    job: Option<Job>,
    remove: Vec<String>,
    returning: String,
    deletion: Option<keyring::LocalRemoval>,
}

impl Manager {
    fn pass(&self, path: &Path) -> Option<String> {
        self.remembered.get(path).or_else(|| self.temporary.get(path)).map(|s| s.to_string())
    }
}

impl App {
    fn identity(&self) -> Identity<'_> {
        self.ui.global::<Identity>()
    }

    fn panel(&self, page: &str, title: &str, sub: &str, msg: &str, ok: &str) {
        let g = self.identity();
        g.set_busy(false);
        g.set_done(false);
        g.set_issue("".into());
        g.set_heading(title.into());
        g.set_subtitle(sub.into());
        g.set_message(msg.into());
        g.set_confirm_label(ok.into());
        g.set_secret("".into());
        g.set_repeat("".into());
        g.set_page(page.into());
    }

    fn feedback(&mut self, msg: &str) {
        if !self.identity().get_page().is_empty() {
            self.identity().set_issue(msg.into());
        } else if self.ui.get_sd_open() {
            self.ui.set_sd_error(msg.into());
        } else {
            self.error(msg);
        }
    }

    fn hide_panel(&mut self) {
        self.keys.scan = 0;
        if self.keys.setup_target.take().is_some() {
            self.keys.picked = None;
        }
        self.identity().set_choosing(false);
        self.keys.deletion = None;
        #[cfg(windows)]
        {
            self.keys.approve_enable = false;
            self.keys.import_key = None;
        }
        self.keys.unlock = None;
        self.keys.trust = None;
        self.keys.temporary.clear();
        self.keys.rotation = None;
        self.panel("", "", "", "", "");
    }

    pub(super) fn close_editor(&mut self) {
        self.ui.set_sd_open(false);
        self.ui.set_sd_password("".into());
        self.keys.picked = None;
        self.keys.temporary.clear();
    }

    pub(super) fn update_identity_hint(&self) {
        let mode = self.store.login_mode(&self.current);
        let key = mode != "password";
        self.identity().set_key_mode(key);
        let hint = match mode.as_str() {
            "agent" | "file" => "终端 · 优先使用 SSH Agent",
            "auto" => "终端 · SSH 自动选择",
            "invalid" => "请重新设置认证方式",
            _ => platform::terminal_hint(),
        };
        self.ui.set_terminal_hint(hint.into());
    }

    fn bound(&self, alias: &str) -> Option<Choice> {
        let path = self.preferred_local(alias).or_else(|| self.store.key_path(alias))?;
        let mode = self.store.login_mode(alias);
        let mut info = keyring::inspect(&path).ok()?;
        let saved = self.store.key_fingerprint(alias);
        if !saved.is_empty() && !info.fingerprint.is_empty() && info.fingerprint != saved {
            return None;
        }
        if info.fingerprint.is_empty() {
            info.fingerprint = saved.clone();
        }
        if mode == "agent" && info.public_only {
            let line = keyring::public_line(&path, None).ok()?;
            return Some(Choice::agent(line, saved));
        }
        (!info.public_only).then(|| self.with_agent(Choice::file(info)))
    }

    fn pick_for_editor(&mut self, choice: Option<Choice>) {
        let g = self.identity();
        g.set_edit_name(choice.as_ref().map(|c| short(&c.name(), 26)).unwrap_or_default().into());
        g.set_edit_meta(
            choice.as_ref().map(Choice::meta).unwrap_or_else(|| "选择已有身份，或创建一对新密钥".into()).into(),
        );
        self.keys.picked = choice;
    }

    pub(super) fn init_editor(&mut self, alias: Option<&str>) {
        self.ui.set_sd_password("".into());
        let mode = alias.map(|a| self.store.login_mode(a)).unwrap_or_else(|| "password".into());
        let selected = match mode.as_str() {
            "file" | "agent" => 2,
            "password" => 1,
            "auto" => 0,
            _ => -1,
        };
        self.identity().set_method(selected);
        self.identity().set_saved_key(selected == 2);
        self.identity().set_has_password(alias.is_some_and(|a| self.store.has_password(a)));
        let chosen = if self.demo.is_some() { None } else { alias.and_then(|a| self.bound(a)) };
        self.pick_for_editor(chosen);
    }

    fn change_method(&mut self, method: i32) {
        self.ui.set_sd_error("".into());
        self.identity().set_method(method);
        if method != 2 || self.keys.picked.is_some() {
            return;
        }
        let path =
            self.editing.as_ref().and_then(|a| self.store.configured_key(a)).or_else(|| self.store.default_key());
        if let Some(path) = path
            && let Ok(info) = keyring::inspect(&path)
            && !info.public_only
        {
            self.pick_for_editor(Some(Choice::file(info)));
        } else {
            self.library(true);
        }
    }

    pub(super) fn identity_action(&mut self, action: &str, index: i32) {
        if self.demo.is_some() {
            self.error("演示模式下不访问本机密钥或服务器");
            return;
        }
        if self.identity().get_busy() && !matches!(action, "back" | "dismiss") {
            return;
        }
        if self.closing {
            return;
        }
        self.identity().set_issue("".into());
        let item = if index >= 0 { self.keys.choices.get(index as usize) } else { self.keys.active.as_ref() }.cloned();
        match action {
            "library" => self.library(false),
            "setup" => self.open_key_setup(),
            "choose" => self.library(true),
            "method" => self.change_method(index),
            "refresh" => self.library(self.identity().get_choosing()),
            #[cfg(windows)]
            "agent-start" => self.show_service(),
            #[cfg(windows)]
            "agent-add" => self.begin_import(),
            "browse" => {
                self.identity().set_path("".into());
                self.panel(
                    "path",
                    "选择本地密钥",
                    "使用现有文件，私钥保留在原位置。",
                    "可输入绝对路径或 ~/.ssh 下的路径。仅有 .pub 文件时可以查看和复制公钥。",
                    "打开",
                );
            }
            "new" => self.create_key(false),
            "next-file" => self.next_local_file(),
            "remove-agent" => self.confirm_agent_removal(),
            "delete-local" => self.plan_local_removal(),
            "rotate" => self.create_key(true),
            "details" => {
                if let Some(c) = item {
                    self.details(c);
                }
            }
            "use" => {
                if let Some(c) = item {
                    self.select_key(c);
                }
            }
            "copy" | "export" => {
                if let Some(c) = item {
                    self.resume(Work::Copy(c, action == "export"));
                }
            }
            "default" => {
                if let Some(c) = item
                    && c.private()
                    && self.setting(|s| s.set_default_key(Some(&c.info.path)))
                {
                    self.library(self.identity().get_choosing());
                    self.toast("已设为默认密钥");
                }
            }
            "batch" => self.batch(false),
            "single" => self.single(true),
            "forget" => {
                if let Some(alias) = self.editing.clone() {
                    self.ask_forget(vec![alias]);
                }
            }
            "result" => {
                if let Some(t) = self.keys.job.as_ref().and_then(|j| j.result_detail(index as usize)) {
                    self.identity().set_message(t.into());
                }
            }
            "toggle" | "all" | "none" => self.select_targets(action, index),
            "dismiss" | "back" => self.back(action == "dismiss"),
            "confirm" => self.confirm_panel(),
            _ => {}
        }
    }

    fn confirm_panel(&mut self) {
        match self.identity().get_page().as_str() {
            "library" => self.hide_panel(),
            "path" => {
                let input = self.identity().get_path().trim().to_string();
                let path = input
                    .strip_prefix("~/.ssh/")
                    .map(|s| self.store.ssh_dir.join(s))
                    .unwrap_or_else(|| PathBuf::from(input));
                if !path.is_absolute() {
                    self.feedback("请输入完整的绝对路径");
                    return;
                }
                self.file_chosen(Ok(Some(path)));
            }
            "details" => {
                if let Some(c) = self.keys.active.clone() {
                    self.select_key(c);
                }
            }
            "create" => self.generate_key(false),
            "unprotected" => self.generate_key(true),
            "unlock" => self.accept_passphrase(),
            "remove-agent" => self.remove_agent_key(),
            "delete-local" => self.delete_local(),
            #[cfg(windows)]
            "agent-start" => self.start_service(),
            #[cfg(windows)]
            "agent-unlock" => self.prepare_import(),
            #[cfg(windows)]
            "agent-add" => self.finish_import(),
            "host" => self.trust_host(),
            "batch" => self.batch_confirm(),
            "deploy" => self.run_confirmed(),
            "forget" => self.remove_passwords(),
            _ => {}
        }
    }

    pub(super) fn file_chosen(&mut self, result: Result<Option<PathBuf>, String>) {
        if self.identity().get_page() != "path" || self.demo.is_some() {
            return;
        }
        let path = match result {
            Ok(Some(p)) => p,
            Ok(None) => return,
            Err(e) => return self.feedback(&e),
        };
        let info = match keyring::inspect(&path) {
            Ok(i) => i,
            Err(e) => return self.feedback(&e),
        };
        let c = self.with_agent(Choice::file(info));
        if self.identity().get_choosing() && c.usable() {
            self.select_key(c);
        } else {
            self.details(c);
        }
    }

    fn open_key_setup(&mut self) {
        if !self.free_for_prompt() {
            return;
        }
        let Some(target) = self.servers.get(&self.current).cloned() else { return };
        let bound = self.bound(&target.alias);
        self.keys.setup_target = Some(target);
        self.keys.picked = bound.clone();
        self.library(true);
        if let Some(key) = bound {
            self.details(key);
        }
    }

    fn select_key(&mut self, c: Choice) {
        if !c.usable() {
            return;
        }
        if let Some(target) = self.keys.setup_target.take() {
            // 等待文件选择或密钥创建时，不能把结果应用到另一台服务器。
            if self.current != target.alias || self.servers.get(&target.alias) != Some(&target) {
                self.keys.picked = None;
                self.hide_panel();
                self.error("当前服务器已变化，请重新选择密钥");
                return;
            }
            self.edit_server();
            self.identity().set_method(2);
        }
        if !self.ui.get_sd_open() {
            return;
        }
        self.pick_for_editor(Some(self.with_agent(c)));
        self.ui.set_sd_error("".into());
        self.hide_panel();
    }

    fn back(&mut self, dismiss: bool) {
        let g = self.identity();
        let choosing = g.get_choosing();
        let p = g.get_page();
        if g.get_busy() {
            if p == "batch" {
                if let Some(job) = self.keys.job.as_mut() {
                    job.stop = true;
                }
                self.identity().set_message("当前服务器处理完成后停止，已验证的关联会保留。".into());
            }
            return;
        }
        match p.as_str() {
            #[cfg(windows)]
            "agent-start" => {
                self.keys.approve_enable = false;
                self.library(choosing);
            }
            #[cfg(windows)]
            "agent-add" | "agent-unlock" => {
                self.keys.import_key = None;
                self.restore_details();
            }
            "remove-agent" | "delete-local" => {
                self.keys.deletion = None;
                self.restore_details();
            }
            "host" | "unlock" => {
                let work = self.keys.trust.take().map(|t| t.2).or_else(|| self.keys.unlock.take().map(|t| t.1));
                match work {
                    Some(Work::Advance) => self.job_result(Err(TunnelError("已取消".into()))),
                    Some(Work::Start(job)) if job.batch => {
                        self.keys.job = Some(job);
                        self.show_batch();
                    }
                    Some(Work::Copy(..)) => self.restore_panel(),
                    Some(Work::Delete(_)) => self.restore_details(),
                    _ => self.hide_panel(),
                }
            }
            "details" if dismiss && self.keys.setup_target.is_some() => self.hide_panel(),
            "path" | "details" | "create" => {
                self.keys.rotation = None;
                self.library(choosing);
            }
            "unprotected" => {
                let name = g.get_name();
                self.create_key(self.keys.rotation.is_some());
                self.identity().set_name(name);
            }
            "deploy" if self.keys.job.as_ref().is_some_and(|j| j.batch) => self.show_batch(),
            "batch" => {
                self.keys.job = None;
                self.restore_details();
            }
            _ => {
                self.keys.job = None;
                self.keys.remove.clear();
                self.hide_panel();
            }
        }
    }

    fn library(&mut self, choosing: bool) {
        self.panel(
            "library",
            if choosing { "选择 SSH 密钥" } else { "SSH 密钥" },
            "管理本机密钥，选择登录身份或部署公钥。",
            "",
            if choosing { "取消" } else { "完成" },
        );
        self.identity().set_choosing(choosing);
        self.identity().set_agent_note("正在检测 SSH Agent…".into());
        self.identity().set_agent_action("".into());
        self.identity().set_agent_ready(false);
        self.identity().set_agent_added(false);
        self.keys.scan = next_attempt();
        let scan = self.keys.scan;
        self.keys.choices.clear();
        self.render_keys();
        let dir = self.store.ssh_dir.clone();
        let mut extra: Vec<_> = self.servers.keys().filter_map(|a| self.store.key_path(a)).collect();
        extra.extend(self.store.default_key());
        extra.extend(self.keys.picked.as_ref().filter(|c| c.local()).map(|c| c.info.path.clone()));
        extra.extend(self.keys.active.as_ref().filter(|c| c.local()).map(|c| c.info.path.clone()));
        self.runtime.spawn(async move {
            let files = tokio::task::spawn_blocking(move || {
                let mut files = keyring::discover(&dir);
                for path in extra {
                    if !files.iter().any(|i| i.path == path)
                        && let Ok(item) = keyring::inspect(&path)
                        && !item.public_only
                    {
                        files.push(item);
                    }
                }
                let mut all = vec![];
                for file in files {
                    Choice::merge_into(&mut all, Choice::file(file));
                }
                all
            })
            .await
            .unwrap_or_default();
            later(move |a| {
                if a.keys.scan == scan {
                    let mut files = files;
                    for row in &mut files {
                        if let Some(default) = a.store.default_key() {
                            row.select_path(&default);
                        }
                        if let Some(p) = &a.keys.picked
                            && p.private()
                        {
                            row.select_path(&p.info.path);
                        }
                    }
                    a.keys.choices = files;
                    a.render_keys();
                }
            });
            if std::env::var_os("RELAY_SSH_DIR").is_some() {
                later(move |a| {
                    if a.keys.scan == scan {
                        a.identity().set_agent_note("隔离模式下不访问系统 SSH Agent".into());
                    }
                });
                return;
            }
            #[cfg(windows)]
            let state = tunnel::agent_service();
            let agent = tunnel::agent_keys().await;
            later(move |a| {
                if a.keys.scan == scan {
                    let note = match agent {
                        Ok(keys) => {
                            let n = keys.len();
                            #[cfg(windows)]
                            a.identity().set_agent_ready(matches!(state, tunnel::ServiceState::Running(_)));
                            for (line, fp) in keys {
                                let mut entry = Choice::agent(line, fp);
                                if entry.info.comment.is_empty() {
                                    if let Some(file) = a.keys.choices.iter().find(|f| {
                                        f.agent.is_none()
                                            && !f.info.public_only
                                            && f.info.fingerprint == entry.info.fingerprint
                                    }) {
                                        entry.info.comment = file.name();
                                    } else {
                                        entry.info.comment =
                                            format!("SSH Agent · {}", short(&entry.info.fingerprint, 19));
                                    }
                                }
                                Choice::merge_into(&mut a.keys.choices, entry);
                            }
                            if n == 0 {
                                "已连接，尚未加载密钥".to_string()
                            } else {
                                format!("已连接，提供 {n} 个身份")
                            }
                        }
                        #[cfg(windows)]
                        Err(_) => {
                            let (hint, action) = windows::service_hint(state);
                            a.identity().set_agent_action(action.into());
                            hint.into()
                        }
                        #[cfg(not(windows))]
                        Err(_) => "未连接，可使用本机私钥文件".into(),
                    };
                    a.identity().set_agent_note(note.into());
                    a.sync_agent_badge();
                    a.render_keys();
                }
            });
        });
    }

    fn linked(&self, c: &Choice) -> Vec<String> {
        if c.info.fingerprint.is_empty() {
            return Vec::new();
        }
        lower_sorted(self.servers.keys().filter(|a| self.store.key_fingerprint(a) == c.info.fingerprint))
    }

    fn describe(&self, c: &Choice) -> String {
        let n = self.linked(c).len();
        if n > 0 {
            format!("{}  ·  已关联 {n} 台服务器", c.meta())
        } else {
            format!("{}  ·  暂未关联", c.meta())
        }
    }

    fn sync_agent_badge(&mut self) {
        if let Some(c) = self.keys.active.as_mut()
            && let Some(row) = self.keys.choices.iter().find(|row| row.same(c))
        {
            c.agent = row.agent.clone();
        }
        let added = self.keys.active.as_ref().is_some_and(|c| c.agent.is_some());
        self.identity().set_agent_added(added);
        if self.identity().get_page() == "details"
            && let Some(c) = self.keys.active.as_ref()
        {
            self.identity().set_key_meta(self.describe(c).into());
            self.identity().set_can_use(c.usable());
        }
        if self.ui.get_sd_open()
            && let Some(p) = self.keys.picked.as_ref()
            && let Some(row) = self.keys.choices.iter().find(|i| i.same(p))
        {
            self.pick_for_editor(Some(row.clone()));
        }
    }

    fn render_keys(&self) {
        let default = self.store.default_key();
        let rows = self
            .keys
            .choices
            .iter()
            .map(|c| {
                let badge = if !c.usable() {
                    "仅公钥"
                } else if Some(&c.info.path) == default.as_ref() {
                    "默认"
                } else if self.keys.picked.as_ref().is_some_and(|p| p.same(c)) {
                    "已选"
                } else {
                    ""
                };
                IdentityRow {
                    name: c.name().into(),
                    detail: self.describe(c).into(),
                    fingerprint: c.info.fingerprint.as_str().into(),
                    badge: badge.into(),
                    agent: !c.private() && c.agent.is_some(),
                    usable: c.usable(),
                }
            })
            .collect::<Vec<_>>();
        self.identity().set_items(ModelRc::new(VecModel::from(rows)));
    }

    fn details(&mut self, c: Choice) {
        let c = self.with_agent(c);
        let path = if !c.local() {
            "SSH Agent 提供签名，私钥由代理管理。".into()
        } else {
            c.info.path.to_string_lossy().into_owned()
        };
        let note = if !c.usable() {
            "仅有公钥。登录时请选择对应的私钥文件或 SSH Agent 身份。"
        } else if c.private() && c.agent.is_some() {
            "移除 Agent 身份与删除本地文件是两个独立操作。"
        } else {
            "删除服务器只会解除关联，本地密钥文件会保留。"
        };
        self.panel("details", "密钥详情", &path, note, "使用此密钥");
        let g = self.identity();
        g.set_key_name(c.name().into());
        g.set_fingerprint(c.info.fingerprint.as_str().into());
        g.set_key_meta(self.describe(&c).into());
        g.set_can_use(c.usable());
        g.set_is_agent(!c.private());
        g.set_has_local(c.local());
        g.set_multiple(!c.others.is_empty());
        g.set_file_count((1 + c.others.len()) as i32);
        g.set_is_public(c.info.public_only);
        let links = self.linked(&c);
        g.set_linked(if links.is_empty() { "暂未关联".into() } else { short(&links.join("、"), 35).into() });
        self.keys.active = Some(c);
        self.sync_agent_badge();
    }

    fn restore_details(&mut self) {
        self.keys.temporary.clear();
        self.keys.rotation = None;
        if let Some(c) = self.keys.active.clone() {
            self.details(c);
        } else {
            self.library(false);
        }
    }

    fn create_key(&mut self, rotate: bool) {
        self.keys.rotation = if rotate { self.keys.active.as_ref().map(|c| c.info.fingerprint.clone()) } else { None };
        let name = new_name(&self.store.ssh_dir);
        self.panel(
            "create",
            if rotate { "轮换 SSH 密钥" } else { "创建 SSH 密钥" },
            "Ed25519  ·  OpenSSH 格式",
            "密钥将保存在 SSH 目录中，已有文件不会被覆盖。请妥善保存口令，遗忘后无法找回。",
            "创建密钥",
        );
        self.identity().set_name(name.into());
    }

    fn generate_key(&mut self, allow_empty: bool) {
        let g = self.identity();
        if g.get_secret() != g.get_repeat() {
            self.feedback("两次输入的口令不一致");
            return;
        }
        if g.get_secret().is_empty() && !allow_empty {
            self.panel(
                "unprotected",
                "创建未加密的私钥？",
                &g.get_name(),
                "能读取这个文件的人可以直接使用它登录。建议返回设置口令，或确认在受保护的设备上使用。",
                "仍然创建",
            );
            return;
        }
        let name = g.get_name().trim().to_string();
        let phrase = Secret::new(g.get_secret().to_string());
        let dir = self.store.ssh_dir.clone();
        g.set_secret("".into());
        g.set_repeat("".into());
        g.set_busy(true);
        self.runtime.spawn_blocking(move || {
            let result = keyring::generate(&dir, &name, (!phrase.is_empty()).then_some(phrase.as_str()));
            later(move |a| {
                a.identity().set_busy(false);
                match result {
                    Ok(info) => {
                        let c = Choice::file(info);
                        if a.keys.rotation.is_some() {
                            a.keys.active = Some(c);
                            a.batch(true);
                        } else if a.identity().get_choosing() {
                            a.select_key(c);
                        } else {
                            a.details(c);
                        }
                        a.toast("已创建密钥对");
                    }
                    Err(e) => a.feedback(&e),
                }
            });
        });
    }

    // 连接、解锁及首次主机确认共享一个可恢复的用户操作。口令不进入持久配置。
    fn ask_unlock(&mut self, path: PathBuf, work: Work) {
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        self.keys.unlock = Some((path, work));
        self.panel(
            "unlock",
            "解锁 SSH 私钥",
            &name,
            "口令只在本机用于解锁私钥。开启保持解锁后，自动重连也能使用这把密钥，退出 Relay 后清除。",
            "解锁",
        );
        self.identity().set_remember(false);
    }

    fn accept_passphrase(&mut self) {
        let Some((path, _)) = &self.keys.unlock else { return };
        let path = path.clone();
        let phrase = Secret::new(self.identity().get_secret().to_string());
        let remember = self.identity().get_remember();
        if phrase.is_empty() {
            self.feedback("请输入私钥口令");
            return;
        }
        self.identity().set_secret("".into());
        self.identity().set_busy(true);
        self.runtime.spawn_blocking(move || {
            let result = keyring::unlock(&path, Some(&phrase)).map(drop);
            later(move |app| {
                app.identity().set_busy(false);
                if let Err(e) = result {
                    app.feedback(&e);
                    return;
                }
                let Some((_, work)) = app.keys.unlock.take() else { return };
                if remember {
                    app.keys.remembered.insert(path, phrase);
                } else {
                    app.keys.temporary.insert(path, phrase);
                }
                app.resume(work);
            });
        });
    }

    fn restore_panel(&mut self) {
        match self.keys.returning.as_str() {
            "library" => self.library(self.identity().get_choosing()),
            "details" => self.restore_details(),
            "batch" => self.show_batch(),
            _ => self.hide_panel(),
        }
    }

    fn resume(&mut self, work: Work) {
        match work {
            Work::Connect(profile, prepared) => {
                self.panel("", "", "", "", "");
                if self.servers.get(&profile.alias) == Some(&profile) {
                    if let Some(st) = self.states.get_mut(&profile.alias) {
                        st.desired = true;
                    }
                    let access = prepared.map_or_else(|| self.access(&profile.alias, None, true), Ok);
                    self.keys.temporary.clear();
                    match access {
                        Ok(a) => self.connect_trusted(&profile.alias, Some(a)),
                        Err(e) => {
                            if let Some(st) = self.states.get_mut(&profile.alias) {
                                st.fail(e.clone(), true);
                            }
                            self.error(&e);
                        }
                    }
                    self.refresh_all();
                }
            }
            Work::Delete(c) => self.prepare_local_removal(c),
            Work::Copy(c, export) => {
                if self.identity().get_page() != "unlock" {
                    self.keys.returning = self.identity().get_page().to_string();
                }
                if !export && let Some(line) = &c.agent {
                    if self.identity().get_page() == "unlock" {
                        self.restore_panel();
                    }
                    self.copy(line, "已复制公钥");
                    return;
                }
                if c.info.encrypted && self.keys.pass(&c.info.path).is_none() {
                    self.ask_unlock(c.info.path.clone(), Work::Copy(c, export));
                    return;
                }
                let phrase = self.keys.pass(&c.info.path).map(Secret::new);
                self.keys.temporary.clear();
                self.identity().set_busy(true);
                self.runtime.spawn_blocking(move || {
                    let pass = phrase.as_ref().map(|s| s.as_str());
                    let out = if export {
                        keyring::export_public(&c.info.path, pass).map(|p| p.display().to_string())
                    } else {
                        keyring::public_line(&c.info.path, pass)
                    };
                    later(move |a| {
                        a.identity().set_busy(false);
                        if a.identity().get_page() == "unlock" {
                            a.restore_panel();
                        }
                        match out {
                            Err(e) => a.feedback(&e),
                            Ok(s) if export => a.toast(&format!("公钥已保存至 {s}")),
                            Ok(s) if !c.info.fingerprint.is_empty() && public_info(&s).1 != c.info.fingerprint => {
                                a.feedback("密钥文件已变化，请刷新后重新选择")
                            }
                            Ok(s) => a.copy(&s, "已复制公钥"),
                        }
                    });
                });
            }
            Work::Start(job) => self.prepare_job(job),
            Work::Advance => self.advance(),
        }
    }

    fn ask_host(&mut self, profile: ServerProfile, fp: String, work: Work) {
        self.panel(
            "host",
            "首次连接，请核对服务器指纹",
            &profile.address(),
            "请通过服务器控制台或管理员核对该指纹。确认后将记录到 known_hosts，以后若密钥变化，Relay 会阻止连接。",
            "确认并信任",
        );
        self.identity().set_fingerprint(fp.as_str().into());
        self.keys.trust = Some((profile, fp, work));
    }

    fn trust_host(&mut self) {
        let Some((profile, fp, work)) = self.keys.trust.take() else {
            return;
        };
        match work {
            Work::Connect(_, Some(mut access)) => {
                access.trust = Some(fp);
                self.resume(Work::Connect(profile, Some(access)));
            }
            Work::Advance => {
                if let Some(job) = self.keys.job.as_mut()
                    && job.current() == Some(&profile)
                {
                    job.trust = Some(fp);
                    self.advance();
                } else {
                    self.hide_panel();
                }
            }
            _ => self.hide_panel(),
        }
    }

    fn free_for_prompt(&self) -> bool {
        self.identity().get_page().is_empty()
            && !self.ui.get_sd_open()
            && !self.ui.get_st_open()
            && !self.ui.get_cf_open()
            && !self.closing
    }

    fn access(&self, alias: &str, trust: Option<String>, interactive: bool) -> Result<Access, String> {
        let dir = self.store.ssh_dir.clone();
        let mode = self.store.login_mode(alias);
        let fingerprint = self.store.key_fingerprint(alias);
        let fallback = if matches!(mode.as_str(), "agent" | "file") { self.preferred_local(alias) } else { None };
        let auth = match mode.as_str() {
            "invalid" => return Err("登录设置不完整，请重新选择认证方式".into()),
            "password" => {
                let secret = self.store.read_password(alias)?;
                if secret.is_empty() {
                    return Err("没有已保存的密码，请编辑服务器".into());
                }
                Auth::Password(secret)
            }
            "agent" if fallback.is_none() && !fingerprint.is_empty() => Auth::Agent { fingerprint },
            "agent" if fallback.is_none() => return Err("请重新选择 SSH Agent 身份".into()),
            _ => match fallback.or(self.store.login_key(alias).map_err(|e| e.to_string())?) {
                Some(path) => {
                    let passphrase = if interactive {
                        self.keys.pass(&path)
                    } else {
                        self.keys.remembered.get(&path).map(|p| p.to_string())
                    };
                    if fingerprint.is_empty() {
                        Auth::File { path, passphrase }
                    } else {
                        Auth::PinnedFile { path, passphrase, fingerprint }
                    }
                }
                None if mode == "auto" => {
                    let selected =
                        ["id_ed25519", "id_ecdsa", "id_rsa"].iter().map(|name| dir.join(name)).find_map(|path| {
                            let phrase = if interactive {
                                self.keys.pass(&path)
                            } else {
                                self.keys.remembered.get(&path).map(|s| s.to_string())
                            }?;
                            Some(Auth::File { path, passphrase: Some(phrase) })
                        });
                    selected.unwrap_or(Auth::Auto)
                }
                None => return Err("未指定私钥文件，请编辑服务器".into()),
            },
        };
        Ok(Access { dir, auth, trust })
    }

    pub(super) fn connect_access(&mut self, profile: &ServerProfile) -> Result<Access, String> {
        self.access(&profile.alias, None, false)
    }

    pub(super) fn connection_error(&mut self, alias: &str, token: u64, e: TunnelError, retry: Option<Access>) {
        if self.closing || !self.states.get(alias).is_some_and(|s| s.token == token && s.desired && s.connecting) {
            return;
        }
        if let Some(fp) = e.unlock_fingerprint() {
            let local = self.unlock_path(alias, fp);
            self.on_failed(alias, token, "请解锁本地私钥后连接".into(), true);
            if self.free_for_prompt()
                && let (Some(p), Some(path)) = (self.servers.get(alias).cloned(), local)
            {
                self.ask_unlock(path, Work::Connect(p, None));
            }
            return;
        }
        let host_error = e.is_host_error();
        let unknown = e.untrusted_fingerprint();
        let msg = if unknown.is_some() { "待核对主机指纹，请重新连接".to_string() } else { e.0.clone() };
        self.on_failed(alias, token, msg, e.is_auth_denied() || host_error);
        if let Some(fp) = unknown
            && self.free_for_prompt()
            && let Some(p) = self.servers.get(alias).cloned()
        {
            self.ask_host(p.clone(), fp, Work::Connect(p, retry));
        } else if host_error {
            self.error(&e.0);
        }
    }

    pub(super) fn update_key_action(&self, link: Option<&Link>) {
        let title = match self.store.login_mode(&self.current).as_str() {
            "password" => "复制密码",
            "invalid" => "修复登录设置",
            "auto" if link.and_then(|l| l.tunnel.as_ref()?.authenticated_key.as_ref()).is_none() => "查看可用公钥",
            _ => "复制公钥",
        };
        self.identity().set_key_action(title.into());
    }

    pub(super) fn bound_public(&mut self) {
        // 自动模式可能有多个默认文件。在线时只复制真正通过认证的那把公钥。
        if self.store.login_mode(&self.current) == "auto" {
            let active = self
                .states
                .get(&self.current)
                .and_then(ServerState::online)
                .and_then(|l| l.tunnel.as_ref()?.authenticated_key.clone());
            if let Some(line) = active {
                self.copy(&line, "已复制当前连接的公钥");
            } else {
                self.library(false);
            }
        } else if let Some(c) = self.bound(&self.current) {
            self.resume(Work::Copy(c, false));
        } else {
            self.error("已绑定的密钥文件缺失或指纹变化，请先重新核对");
        }
    }

    pub(super) fn terminal_key(&self, alias: &str) -> Result<Option<PathBuf>, String> {
        self.store.check_ssh_current().map_err(|e| e.to_string())?;
        if self.store.login_mode(alias) == "invalid" {
            return Err("请重新选择认证方式".into());
        }
        let path = self.preferred_local(alias).or(self.store.login_key(alias).map_err(|e| e.to_string())?);
        let expected = self.store.key_fingerprint(alias);
        if path.is_none() && matches!(self.store.login_mode(alias).as_str(), "file" | "agent") {
            return Err("找不到已绑定的 SSH 密钥，请重新选择".into());
        }
        if let Some(p) = &path
            && !expected.is_empty()
        {
            let info = keyring::inspect(p)?;
            if info.fingerprint.is_empty() && info.encrypted {
                let pass = self.keys.remembered.get(p).ok_or("请先解锁私钥，选择本次运行期间保持解锁")?;
                if public_info(&keyring::public_line(p, Some(pass))?).1 != expected {
                    return Err("密钥文件已变化，请重新核对".into());
                }
            } else if info.fingerprint != expected {
                return Err("密钥文件已变化，请重新核对".into());
            }
        }
        Ok(path)
    }
}
