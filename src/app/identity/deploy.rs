//! 部署前明确确认目标，串行处理。只有独立 SSH 验证成功才提交相应服务器的本地身份。
use super::*;

#[derive(Clone)]
struct Target {
    profile: ServerProfile,
    checked: bool,
    state: String,
    tone: &'static str,
}

#[derive(Clone)]
pub(super) struct Job {
    key: Choice,
    targets: Vec<Target>,
    cursor: usize,
    source: Option<String>,
    pub(super) batch: bool,
    deploy: bool,
    pub(super) stop: bool,
    pub(super) trust: Option<String>,
    public: String,
    password: Option<Secret>,
    completed: Vec<String>,
}

impl Job {
    fn new(key: Choice, targets: Vec<Target>, batch: bool, deploy: bool) -> Self {
        Self {
            key,
            targets,
            batch,
            deploy,
            cursor: 0,
            stop: false,
            source: None,
            trust: None,
            public: String::new(),
            password: None,
            completed: vec![],
        }
    }

    pub(super) fn current(&self) -> Option<&ServerProfile> {
        self.targets.get(self.cursor).map(|t| &t.profile)
    }

    pub(super) fn result_detail(&self, index: usize) -> Option<String> {
        let row = self.targets.get(index)?;
        Some(format!("{} · {}", short(&row.profile.alias, 25), row.state))
    }

    fn count(&self) -> usize {
        self.targets.iter().filter(|t| t.checked).count()
    }

    fn next_checked(&mut self) -> Option<ServerProfile> {
        while self.targets.get(self.cursor).is_some_and(|t| !t.checked) {
            self.cursor += 1;
        }
        self.current().cloned()
    }

    fn result(&mut self, result: Result<(), String>) {
        if let Some(target) = self.targets.get_mut(self.cursor) {
            match result {
                Ok(()) => {
                    self.completed.push(target.profile.alias.clone());
                    target.state = "已验证并切换".into();
                    target.tone = "green";
                }
                Err(e) => {
                    target.state = e;
                    target.tone = "red";
                }
            }
            self.cursor += 1;
        }
        self.trust = None;
    }
}

impl App {
    pub(in crate::app) fn single(&mut self, deploy: bool) {
        if self.demo.is_some() {
            self.feedback("演示模式不连接服务器");
            return;
        }
        let p = match self.validate() {
            Ok(p) => p,
            Err(e) => return self.feedback(e),
        };
        let Some(c) = self.keys.picked.clone() else {
            self.library(true);
            return;
        };
        let source = self
            .editing
            .as_ref()
            .filter(|a| {
                self.servers
                    .get(*a)
                    .is_some_and(|old| old.username == p.username && old.hostname == p.hostname && old.port == p.port)
            })
            .cloned();
        let target = Target { profile: p, checked: true, state: String::new(), tone: "gray" };
        let mut job = Job::new(c, vec![target], false, deploy);
        job.source = source;
        if deploy {
            self.keys.job = Some(job);
            self.deploy_confirmation();
        } else {
            self.prepare_job(job);
        }
    }

    pub(super) fn batch(&mut self, rotate: bool) {
        let Some(key) = self.keys.active.clone() else {
            return;
        };
        let targets = lower_sorted(self.servers.keys())
            .into_iter()
            .filter_map(|a| {
                let p = self.servers.get(&a)?.clone();
                let fp = self.store.key_fingerprint(&a);
                let rotating = !fp.is_empty() && self.keys.rotation.as_ref() == Some(&fp);
                if rotate && !rotating {
                    return None;
                }
                let linked = !fp.is_empty() && fp == key.info.fingerprint;
                let label = if linked {
                    "已关联"
                } else {
                    match self.store.login_mode(&a).as_str() {
                        "password" => "密码登录",
                        "file" => "SSH 密钥",
                        "agent" => "SSH Agent",
                        _ => "自动选择",
                    }
                };
                Some(Target {
                    profile: p,
                    checked: rotating,
                    state: label.into(),
                    tone: if linked { "green" } else { "gray" },
                })
            })
            .collect::<Vec<_>>();
        if targets.is_empty() {
            self.restore_details();
            self.feedback(if rotate {
                "原密钥尚未关联服务器，新密钥已保存"
            } else {
                "请先添加服务器"
            });
            return;
        }
        self.keys.job = Some(Job::new(key, targets, true, true));
        self.show_batch();
    }

    fn render_targets(&self) {
        let Some(job) = &self.keys.job else { return };
        let g = self.identity();
        g.set_selection(
            if g.get_done() {
                format!("已切换 {} / {} 台服务器", job.completed.len(), job.count())
            } else {
                format!("已选择 {} 台服务器", job.count())
            }
            .into(),
        );
        g.set_targets(ModelRc::new(VecModel::from(
            job.targets
                .iter()
                .map(|t| TargetRow {
                    title: t.profile.alias.as_str().into(),
                    address: t.profile.address().into(),
                    state: t.state.as_str().into(),
                    checked: t.checked,
                    tone: t.tone.into(),
                })
                .collect::<Vec<_>>(),
        )));
    }

    pub(super) fn show_batch(&self) {
        let Some(job) = &self.keys.job else { return };
        let rotating = self.keys.rotation.is_some();
        self.panel(
            "batch",
            if rotating { "轮换密钥" } else { "批量部署公钥" },
            if rotating {
                "仅列出绑定原密钥的服务器。成功后请按需在服务器撤销旧公钥。"
            } else {
                "选择要切换到此密钥的服务器，逐台验证登录。"
            },
            "仅向所选 Linux 账号追加公钥，需要 Python 3。验证失败时保留原登录方式。",
            "下一步",
        );
        let g = self.identity();
        g.set_key_name(job.key.name().into());
        g.set_key_meta(self.describe(&job.key).into());
        g.set_fingerprint(job.key.info.fingerprint.as_str().into());
        self.render_targets();
    }

    pub(super) fn select_targets(&mut self, action: &str, index: i32) {
        if self.identity().get_page() != "batch" || self.identity().get_done() {
            return;
        }
        if let Some(job) = &mut self.keys.job {
            for (i, t) in job.targets.iter_mut().enumerate() {
                match action {
                    "toggle" if index == i as i32 => t.checked = !t.checked,
                    "all" => t.checked = true,
                    "none" => t.checked = false,
                    _ => {}
                }
            }
            self.render_targets();
        }
    }

    pub(super) fn batch_confirm(&mut self) {
        if self.identity().get_done() {
            let remove = self
                .keys
                .job
                .take()
                .map(|j| j.completed)
                .unwrap_or_default()
                .into_iter()
                .filter(|a| self.store.has_password(a))
                .collect::<Vec<_>>();
            if remove.is_empty() {
                self.restore_details();
            } else {
                self.ask_forget(remove);
            }
            return;
        }
        if self.keys.job.as_ref().is_none_or(|j| j.count() == 0) {
            self.feedback("请先选择服务器");
            return;
        }
        self.deploy_confirmation();
    }

    fn deploy_confirmation(&self) {
        let Some(job) = self.keys.job.as_ref() else {
            return;
        };
        let accounts = job.targets.iter().filter(|t| t.checked).map(|t| t.profile.address()).collect::<Vec<_>>();
        let title = if job.batch {
            format!("向 {} 台服务器部署公钥？", accounts.len())
        } else {
            "部署公钥并验证登录？".into()
        };
        let sub = if accounts.len() <= 1 { accounts.join("") } else { short(&accounts.join("、"), 65) };
        let needs = !job.batch && job.source.as_ref().is_none_or(|a| self.store.login_mode(a) == "auto");
        self.panel("deploy", &title, &sub, "请确认你有权管理所选账号。若尚未授权，将使用原登录方式向 Linux 账号的 authorized_keys 追加此公钥（需 Python 3）。用新身份重新登录成功后才切换，原有授权会保留。", "确认部署");
        self.identity().set_fingerprint(job.key.info.fingerprint.as_str().into());
        self.identity().set_need_password(needs);
        if needs {
            self.identity().set_secret(self.ui.get_sd_password());
        }
    }

    pub(super) fn run_confirmed(&mut self) {
        if let Err(e) = self.store.check_writable() {
            self.feedback(&format!("未部署，{e}"));
            return;
        }
        let Some(mut job) = self.keys.job.take() else { return };
        if self.identity().get_need_password() {
            let password = self.identity().get_secret().to_string();
            if password.is_empty() && job.source.is_none() {
                self.keys.job = Some(job);
                self.feedback("首次部署请输入此账号的密码。已有授权可直接使用“验证并保存”。");
                return;
            }
            if !password.is_empty() {
                job.password = Some(Secret::new(password));
                job.source = None;
            }
        }
        self.identity().set_secret("".into());
        self.prepare_job(job);
    }

    fn progress(&self, msg: &str) {
        if self.keys.job.as_ref().is_some_and(|j| j.batch) {
            self.show_batch();
            self.identity().set_message(msg.into());
        } else {
            self.panel("working", "验证 SSH 登录", "", msg, "");
        }
        self.identity().set_busy(true);
    }

    pub(super) fn prepare_job(&mut self, job: Job) {
        let c = &job.key;
        if !c.usable() {
            self.feedback("仅有公钥，无法验证登录");
            return;
        }
        if c.agent.is_none()
            && c.info.encrypted
            && c.info.fingerprint.is_empty()
            && self.keys.pass(&c.info.path).is_none()
        {
            self.ask_unlock(c.info.path.clone(), Work::Start(job));
            return;
        }
        let key = job.key.clone();
        let phrase = self.keys.pass(&key.info.path).map(Secret::new);
        self.keys.job = Some(job);
        self.progress("正在检查密钥及指纹…");
        self.runtime.spawn_blocking(move || {
            let result = match key.agent {
                Some(line) => Ok(line),
                None if key.info.encrypted && phrase.is_none() => keyring::public_header(&key.info.path),
                None => keyring::public_line(&key.info.path, phrase.as_ref().map(|p| p.as_str())),
            };
            later(move |a| {
                let Some(job) = a.keys.job.as_mut() else { return };
                let line = match result {
                    Ok(s) => s,
                    Err(e) => return a.cancel_job(&e),
                };
                let (alg, fp) = public_info(&line);
                if fp.is_empty() || (!job.key.info.fingerprint.is_empty() && fp != job.key.info.fingerprint) {
                    a.cancel_job("密钥指纹已变化，请重新选择");
                    return;
                }
                let missing = job.key.info.fingerprint.is_empty();
                job.key.info.fingerprint = fp;
                job.key.info.algorithm = alg;
                job.public = line;
                if missing && job.deploy {
                    a.deploy_confirmation();
                } else {
                    a.advance();
                }
            });
        });
    }

    fn cancel_job(&mut self, e: &str) {
        let batch = self.keys.job.take().is_some_and(|j| j.batch);
        if batch {
            self.restore_details();
        } else {
            self.hide_panel();
        }
        self.feedback(e);
    }

    pub(super) fn advance(&mut self) {
        let Some(job) = self.keys.job.as_mut() else { return };
        let Some(profile) = job.next_checked().filter(|_| !job.stop) else {
            if let Some(j) = self.keys.job.as_mut() {
                for t in j.targets.iter_mut().skip(j.cursor).filter(|t| t.checked) {
                    t.state = "已跳过".into();
                    t.tone = "gray";
                }
            }
            let g = self.identity();
            self.show_batch();
            g.set_busy(false);
            g.set_done(true);
            g.set_confirm_label("完成".into());
            g.set_message("点选服务器查看处理结果。未通过验证的账号保留原登录方式，旧授权请在确认后手动撤销。".into());
            self.render_targets();
            self.keys.temporary.clear();
            return;
        };
        if let Err(e) = self.store.check_ssh_current() {
            job.stop = true;
            return self.job_result(Err(TunnelError(e.to_string())));
        }
        let source = if job.batch { Some(profile.alias.clone()) } else { job.source.clone() };
        let deploy = job.deploy;
        let job = self.keys.job.as_ref().unwrap();
        let current = if !deploy {
            None
        } else if let Some(alias) = source {
            match self.access(&alias, job.trust.clone(), true) {
                Ok(a) => Some(a),
                Err(e) => return self.job_result(Err(TunnelError(e))),
            }
        } else {
            Some(Access {
                auth: Auth::Password(job.password.as_deref().cloned().unwrap_or_default()),
                dir: self.store.ssh_dir.clone(),
                trust: job.trust.clone(),
            })
        };
        let target =
            Access { dir: self.store.ssh_dir.clone(), auth: job.key.auth(&self.keys), trust: job.trust.clone() };
        let line = job.public.clone();
        let job = self.keys.job.as_mut().unwrap();
        let row = &mut job.targets[job.cursor];
        row.state = "正在验证…".into();
        row.tone = "accent";
        self.progress(&format!("正在处理 {}，请稍候…", profile.address()));
        self.runtime.spawn(async move {
            let result = match current {
                Some(old) => tunnel::provision(&profile, &old, &target, &line).await,
                None => tunnel::verify_login(&profile, &target).await,
            };
            later(move |a| a.job_result(result));
        });
    }

    pub(super) fn job_result(&mut self, result: Result<(), TunnelError>) {
        let Some(job) = self.keys.job.as_ref() else { return };
        let Some(p) = job.current().cloned() else { return };
        if let Err(e) = &result
            && let Some(fp) = e.untrusted_fingerprint()
            && job.trust.is_none()
        {
            self.ask_host(p, fp, Work::Advance);
            return;
        }
        if let Err(e) = &result
            && let Some(fp) = e.unlock_fingerprint()
        {
            let source = if job.batch { Some(p.alias.as_str()) } else { job.source.as_deref() };
            let path = if job.key.private() && job.key.info.fingerprint == fp {
                Some(job.key.info.path.clone())
            } else {
                source.and_then(|a| self.unlock_path(a, fp))
            };
            if let Some(path) = path
                && self.keys.pass(&path).is_none()
            {
                self.ask_unlock(path, Work::Advance);
                return;
            }
        }
        let c = job.key.clone();
        if !job.batch {
            let prepared = Access { dir: self.store.ssh_dir.clone(), auth: c.auth(&self.keys), trust: None };
            self.keys.job = None;
            self.hide_panel();
            if let Err(e) = result {
                self.feedback(&e.0);
                return;
            }
            if self.validate().as_ref() != Ok(&p) {
                self.feedback("服务器信息已变化，请重新验证");
                return;
            }
            if self.commit_editor(Some(&c), Some(prepared)) {
                self.toast("密钥登录已验证并保存");
                if self.store.has_password(&p.alias) {
                    self.ask_forget(vec![p.alias]);
                }
            }
            return;
        }
        let status = result.map_err(|e| e.0).and_then(|_| {
            self.store.check_ssh_current().map_err(|e| e.to_string())?;
            if self.servers.get(&p.alias) != Some(&p) {
                return Err("目标发生变化，请重新验证".into());
            }
            let mut copy = self.store.clone();
            c.bind(&mut copy, &p.alias)?;
            let path = copy.key_path(&p.alias);
            let mode = copy.login_mode(&p.alias);
            if !self.setting(|s| s.set_login(&p.alias, &mode, path.as_deref(), &c.info.fingerprint)) {
                return Err("登录已验证，本地保存失败".into());
            }
            if self.current == p.alias {
                self.update_identity_hint();
            }
            Ok(())
        });
        if let Some(job) = self.keys.job.as_mut() {
            job.result(status);
        }
        // 让出本轮事件循环，避免连续失败堆叠调用。
        later(|app| app.advance());
    }

    pub(super) fn ask_forget(&mut self, aliases: Vec<String>) {
        let title = if aliases.len() == 1 {
            "移除已保存的密码？".into()
        } else {
            format!("移除 {} 个已保存的密码？", aliases.len())
        };
        self.panel(
            "forget",
            &title,
            &short(&aliases.join("、"), 55),
            "仅从本机 Relay 的系统凭据库移除这些账号的密码。服务器密码和 SSH 密钥不会改变。取消可保留原密码。",
            "移除密码",
        );
        self.keys.remove = aliases;
    }

    pub(super) fn remove_passwords(&mut self) {
        let aliases = self.keys.remove.clone();
        if aliases.iter().any(|a| !matches!(self.store.login_mode(a).as_str(), "file" | "agent")) {
            self.feedback("请先验证并保存密钥登录");
            return;
        }
        if self.setting(|s| {
            for a in &aliases {
                s.set_password(a, "");
            }
        }) {
            self.keys.remove.clear();
            self.identity().set_has_password(false);
            self.hide_panel();
            self.toast("已移除本机保存的密码");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> Job {
        let key = Choice::file(KeyInfo {
            path: "relay_test".into(),
            algorithm: "Ed25519".into(),
            fingerprint: "example".into(),
            public_only: false,
            encrypted: true,
            comment: String::new(),
        });
        let targets = (0..4)
            .map(|i| Target {
                profile: ServerProfile {
                    alias: format!("demo-{i}"),
                    hostname: "localhost".into(),
                    port: 22,
                    username: "tester".into(),
                },
                checked: i == 1 || i == 3,
                state: String::new(),
                tone: "gray",
            })
            .collect();
        Job::new(key, targets, true, true)
    }

    #[test]
    fn batch_only_commits_verified_selections_and_clears_host_approval() {
        let mut j = job();
        assert_eq!(j.count(), 2);
        assert_eq!(j.next_checked().unwrap().alias, "demo-1");
        j.trust = Some("first-host-only".into());
        j.result(Err("复验失败".into()));
        assert!(j.trust.is_none() && j.completed.is_empty());
        assert_eq!(j.targets[1].tone, "red");
        assert!(j.result_detail(1).unwrap().contains("复验失败"));
        assert_eq!(j.next_checked().unwrap().alias, "demo-3");
        j.result(Ok(()));
        assert_eq!(j.completed, ["demo-3"]);
        assert!(j.next_checked().is_none());
    }

    #[test]
    fn generation_skips_both_occupied_private_and_public_paths() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("relay_ed25519.pub"), "existing").unwrap();
        std::fs::write(dir.path().join("relay_ed25519_2"), "existing").unwrap();
        assert_eq!(new_name(dir.path()), "relay_ed25519_3");
    }
}
