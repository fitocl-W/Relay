//! 单个指纹可以同时有 Agent 身份和多份本地文件。删除始终绑定到明确选中的来源。
use super::*;

fn matches_private(path: &Path, fp: &str) -> bool {
    !fp.is_empty() && keyring::inspect(path).is_ok_and(|i| !i.public_only && i.fingerprint == fp)
}

/// 兼容旧版只记录 Agent 公钥缓存路径的绑定。绝不按文件名猜测另一把密钥。
fn fallback_file(store: &ConfigStore, alias: &str, entries: &[Choice]) -> Option<PathBuf> {
    let mode = store.login_mode(alias);
    if !matches!(mode.as_str(), "file" | "agent") {
        return None;
    }
    let saved = store.key_fingerprint(alias);
    if saved.is_empty() {
        return None;
    }
    if mode == "file"
        && let Some(path) = store.key_path(alias)
        && path.is_file()
    {
        return Some(path);
    }
    let choices = entries
        .iter()
        .flat_map(|c| std::iter::once(&c.info).chain(&c.others))
        .filter(|i| !i.public_only && i.fingerprint == saved && !i.path.as_os_str().is_empty())
        .map(|i| i.path.clone());
    store
        .configured_key(alias)
        .into_iter()
        .chain(store.default_key())
        .chain(choices)
        .find(|path| matches_private(path, &saved))
        .or_else(|| {
            keyring::discover(&store.ssh_dir)
                .into_iter()
                .find(|k| !k.public_only && k.fingerprint == saved)
                .map(|k| k.path)
        })
}

impl App {
    pub(super) fn with_agent(&self, mut c: Choice) -> Choice {
        if let Some(row) = self.keys.choices.iter().find(|i| i.same(&c)) {
            if !c.local() && row.private() {
                return row.clone();
            }
            c.agent = row.agent.clone();
            if c.local() && c.others.is_empty() {
                c.others = std::iter::once(&row.info)
                    .chain(&row.others)
                    .filter(|k| k.path != c.info.path && !k.path.as_os_str().is_empty())
                    .cloned()
                    .collect();
            }
        }
        c
    }

    pub(super) fn preferred_local(&self, alias: &str) -> Option<PathBuf> {
        fallback_file(&self.store, alias, &self.keys.choices)
    }

    pub(super) fn unlock_path(&self, alias: &str, fp: &str) -> Option<PathBuf> {
        let explicit = self.preferred_local(alias).or_else(|| self.store.key_path(alias));
        if let Some(path) = explicit {
            return keyring::inspect(&path)
                .ok()
                .filter(|k| {
                    k.encrypted
                        && (k.fingerprint == fp
                            || (k.fingerprint.is_empty() && self.store.key_fingerprint(alias) == fp))
                })
                .map(|_| path);
        }
        if self.store.login_mode(alias) != "auto" || fp.is_empty() {
            return None;
        }
        ["id_ed25519", "id_ecdsa", "id_rsa"].iter().map(|n| self.store.ssh_dir.join(n)).find(|p| matches_private(p, fp))
    }

    pub(super) fn next_local_file(&mut self) {
        let Some(mut c) = self.keys.active.clone() else { return };
        if !c.others.is_empty() {
            let other = c.others.remove(0);
            c.others.push(std::mem::replace(&mut c.info, other));
            self.details(c);
        }
    }

    pub(super) fn confirm_agent_removal(&mut self) {
        let Some(c) = self.keys.active.as_ref() else { return };
        if c.agent.is_none() || !self.identity().get_agent_added() || self.identity().get_page() != "details" {
            return;
        }
        let n = self.linked(c).len();
        let fallback = if c.private() {
            "下次连接将使用本地私钥，可能需要输入口令。"
        } else {
            "本机未找到对应私钥，移除后可能无法再次登录。"
        };
        self.panel("remove-agent","从 SSH Agent 移除密钥？",&c.name(),
            &format!("已关联 {n} 台服务器。同一账号下的其他应用也会失去此 Agent 身份。{fallback}本地文件和服务器上的公钥均保留。"),"确认移除");
        self.identity().set_fingerprint(c.info.fingerprint.as_str().into());
    }

    pub(super) fn remove_agent_key(&mut self) {
        let Some(c) = self.keys.active.as_ref() else { return };
        if c.agent.is_none() || self.identity().get_fingerprint() != c.info.fingerprint || c.info.fingerprint.is_empty()
        {
            return;
        }
        let fp = c.info.fingerprint.clone();
        self.identity().set_busy(true);
        self.runtime.spawn(async move {
            let result = tunnel::remove_from_agent(&fp).await;
            later(move |a| {
                if a.closing || a.identity().get_page() != "remove-agent" {
                    return;
                }
                match result {
                    Ok(removed) => {
                        if let Some(p) = a.keys.picked.as_mut()
                            && p.info.fingerprint == fp
                        {
                            p.agent = None;
                            if !p.private() {
                                a.pick_for_editor(None);
                            }
                        }
                        a.keys.active = None;
                        a.library(a.identity().get_choosing());
                        a.toast(if removed {
                            "已从 SSH Agent 移除，本地文件已保留"
                        } else {
                            "Agent 已无此密钥，已刷新"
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

    pub(super) fn plan_local_removal(&mut self) {
        let Some(c) = self.keys.active.clone() else { return };
        if !c.local() || self.identity().get_page() != "details" {
            return;
        }
        if c.info.fingerprint.is_empty() && self.keys.pass(&c.info.path).is_none() {
            self.ask_unlock(c.info.path.clone(), Work::Delete(c));
            return;
        }
        self.prepare_local_removal(c);
    }

    pub(super) fn prepare_local_removal(&mut self, mut c: Choice) {
        let phrase = self.keys.pass(&c.info.path).map(Secret::new);
        self.keys.temporary.clear();
        self.identity().set_busy(true);
        self.runtime.spawn_blocking(move || {
            let pass = phrase.as_ref().map(|s| s.as_str());
            let result = (|| {
                if c.info.fingerprint.is_empty() {
                    c.info.fingerprint = public_info(&keyring::public_line(&c.info.path, pass)?).1;
                }
                keyring::LocalRemoval::prepare(&c.info, pass)
            })();
            drop(phrase);
            later(move |a| {
                if a.closing {
                    return;
                }
                a.identity().set_busy(false);
                let plan = match result {
                    Ok(plan) => plan,
                    Err(e) => {
                        a.restore_details();
                        return a.feedback(&e);
                    }
                };
                let count = a.linked(&c).len();
                let path = c.info.path.to_string_lossy().into_owned();
                let name = if c.info.public_only { "公钥文件" } else { "私钥文件" };
                let warning = if c.info.public_only {
                    "只删除所选公钥文件。"
                } else {
                    "请先确认已有安全备份，删除后无法从 Relay 恢复私钥。"
                };
                a.panel(
                    "delete-local",
                    &format!("永久删除本地{name}？"),
                    &c.name(),
                    &format!("此密钥已关联 {count} 台服务器。{warning}不会移除 Agent 中的身份或撤销服务器授权。"),
                    "永久删除",
                );
                let g = a.identity();
                g.set_path(path.into());
                g.set_fingerprint(c.info.fingerprint.as_str().into());
                g.set_can_delete_pub(plan.has_companion());
                g.set_delete_pub(plan.has_companion());
                a.keys.deletion = Some(plan);
            });
        });
    }

    pub(super) fn delete_local(&mut self) {
        let Some(plan) = self.keys.deletion.take() else {
            return;
        };
        let path = plan.path().to_owned();
        if self.keys.active.as_ref().is_none_or(|c| c.info.path != path) {
            self.restore_details();
            return;
        }
        let include = self.identity().get_delete_pub();
        let was_default = self.store.default_key().as_ref() == Some(&path);
        let result = plan.confirm(include);
        let warning = match result {
            Ok(w) => w,
            Err(e) => {
                self.restore_details();
                return self.feedback(&e);
            }
        };
        self.keys.remembered.remove(&path);
        self.keys.temporary.remove(&path);
        if self.keys.picked.as_ref().is_some_and(|c| c.info.path == path) {
            self.pick_for_editor(None);
        }
        self.keys.active = None;
        if was_default && !self.setting(|s| s.set_default_key(None)) {
            self.library(self.identity().get_choosing());
            return self.feedback("文件已删除，但未能清除默认密钥设置。");
        }
        self.library(self.identity().get_choosing());
        if let Some(msg) = warning {
            self.feedback(&msg);
        } else {
            self.toast("已删除选中的本地文件");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_row_per_fingerprint_preserves_private_and_agent_in_any_order() {
        let dir = tempfile::tempdir().unwrap();
        let file = keyring::generate(dir.path(), "relay_test", Some("fixture")).unwrap();
        let agent = Choice::agent(keyring::public_header(&file.path).unwrap(), file.fingerprint.clone());
        let mut second = file.clone();
        second.path = dir.path().join("copy");
        let pubfile = keyring::inspect(&file.path.with_added_extension("pub")).unwrap();
        for order in [
            vec![Choice::file(file.clone()), agent.clone()],
            vec![agent.clone(), Choice::file(file.clone())],
            vec![Choice::file(pubfile), agent.clone(), Choice::file(file.clone())],
        ] {
            let mut entries = vec![];
            for item in order {
                Choice::merge_into(&mut entries, item);
            }
            Choice::merge_into(&mut entries, agent.clone());
            Choice::merge_into(&mut entries, Choice::file(second.clone()));
            assert_eq!(entries.len(), 1);
            let row = &mut entries[0];
            assert_eq!(row.name(), "relay_test");
            assert!(row.meta().contains("已加密") && row.meta().contains("已添加到 SSH Agent"));
            assert!(row.private() && row.usable() && row.agent.is_some());
            assert!(matches!(row.auth(&Manager::default()), Auth::PinnedFile { .. }));
            let mut cfg = ConfigStore::open(Some(dir.path().into()));
            row.bind(&mut cfg, "server").unwrap();
            assert_eq!(cfg.key_path("server"), Some(file.path.clone()));
            assert_eq!(cfg.key_fingerprint("server"), file.fingerprint);
            row.select_path(&second.path);
            assert_eq!(row.info.path, second.path);
            assert!(row.same(&agent));
        }
    }

    #[test]
    fn unknown_fingerprints_never_merge_and_public_only_cannot_login() {
        let item = |path: &str, fp: &str| {
            Choice::file(KeyInfo {
                path: path.into(),
                fingerprint: fp.into(),
                comment: String::new(),
                public_only: true,
                algorithm: "Ed25519".into(),
                encrypted: false,
            })
        };
        let mut keys = Vec::new();
        for one in [item("a", ""), item("b", ""), item("x", "fp1"), item("y", "fp2"), item("z", "fp1")] {
            Choice::merge_into(&mut keys, one);
        }
        assert_eq!(keys.len(), 4);
        assert!(keys.iter().all(|k| !k.usable()));
    }

    #[test]
    fn legacy_agent_binding_recovers_only_a_matching_local_private_key() {
        let d = tempfile::tempdir().unwrap();
        let first = keyring::generate(d.path(), "relay_user", None).unwrap();
        let other = keyring::generate(d.path(), "id_ed25519", None).unwrap();
        let mut store = ConfigStore::open(Some(d.path().into()));
        let line = keyring::public_line(&first.path, None).unwrap();
        Choice::agent(line, first.fingerprint.clone()).bind(&mut store, "one").unwrap();
        store.set_default_key(Some(&other.path));
        assert_eq!(store.login_mode("one"), "agent");
        assert_eq!(fallback_file(&store, "one", &[]), Some(first.path.clone()));
        std::fs::remove_file(&first.path).unwrap();
        assert!(fallback_file(&store, "one", &[]).is_none());
        assert!(other.path.is_file());
    }
}
