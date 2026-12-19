//! 服务器配置（`~/.ssh/config`）与程序设置（`~/.ssh/relay.json`）。
//!
//! 第一次运行时如果没有 relay.json，会读取旧版的 tunnel_manager.json 导入设置
//! （旧文件只读不改），之后只读写 relay.json。

mod credentials;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::sshconfig;

pub const SETTINGS_FILE: &str = "relay.json";
pub const LEGACY_FILE: &str = "tunnel_manager.json";
pub const DEFAULT_REMOTE_PORT: u16 = 10801;
pub const TINTS: [&str; 5] = ["default", "lavender", "matcha", "apricot", "sakura"];
pub const APPEARANCES: [&str; 3] = ["light", "dark", "system"];
pub const CLOSE_ACTIONS: [&str; 2] = ["tray", "exit"];
const PASSWORD_PLACEHOLDER: &str = "PASSWORD";
const DAY_HISTORY: usize = 60; // 每日流量保留的天数

pub fn today_str() -> String {
    chrono::Local::now().format("%Y-%m-%d").to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerProfile {
    pub alias: String,
    pub hostname: String,
    pub username: String,
    pub port: u16,
}

impl ServerProfile {
    pub fn address(&self) -> String {
        format!("{}@{}:{}", self.username, self.hostname, self.port)
    }
}

/// 端口可能以数字或字符串保存；无效时返回 fallback
pub fn valid_port(value: Option<&Value>, fallback: u16) -> u16 {
    let n = match value {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    match n {
        Some(p) if (1..=65535).contains(&p) => p as u16,
        _ => fallback,
    }
}

fn as_u64(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)).unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn object_mut<'a>(data: &'a mut Map<String, Value>, key: &str) -> &'a mut Map<String, Value> {
    if !data.get(key).is_some_and(Value::is_object) {
        data.insert(key.to_string(), json!({}));
    }
    data.get_mut(key).and_then(Value::as_object_mut).expect("刚刚确保是对象")
}

// SSH 配置可能由终端或编辑器独立写入。只记录指纹，不额外留存文件内容。
// 未加载、文件不存在及空文件是三种不同的状态。
#[derive(Clone, Copy, PartialEq, Eq)]
enum SshRevision {
    Unloaded,
    Absent,
    File([u8; 32]),
}

impl SshRevision {
    fn of(text: Option<&str>) -> Self {
        match text {
            None => Self::Absent,
            Some(text) => {
                let hash = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
                Self::File(hash.as_ref().try_into().expect("SHA-256 固定为 32 字节"))
            }
        }
    }
}

#[derive(Clone)]
pub struct ConfigStore {
    ssh_revision: Cell<SshRevision>,
    pub ssh_dir: PathBuf,
    pub settings_path: PathBuf,
    pub ssh_config_path: PathBuf,
    data: Map<String, Value>,
    vault: credentials::Vault,
    pending: BTreeMap<String, Zeroizing<String>>,
    retired: BTreeSet<String>,
    imported: bool,
    // 只有成功读到的版本可被覆盖。外部改动时保留两边数据供用户处理。
    original: Option<Zeroizing<String>>,
    read_error: Option<String>,
}

impl ConfigStore {
    /// ssh_dir 为空时使用 `~/.ssh`。启动时只读取，不创建任何文件或目录。
    pub fn open(ssh_dir: Option<PathBuf>) -> Self {
        let vault = credentials::Vault::new(ssh_dir.is_some());
        let ssh_dir = ssh_dir.unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".ssh"));
        let settings_path = ssh_dir.join(SETTINGS_FILE);
        let (mut raw, original, imported, mut read_error) = match read_json(&settings_path) {
            Ok(Some((data, text))) => (data, Some(text), false, None),
            Ok(None) => match read_json(&ssh_dir.join(LEGACY_FILE)) {
                Ok(Some((data, _))) => (data, None, true, None),
                Ok(None) => (Map::new(), None, false, None),
                Err(e) => (Map::new(), None, false, Some(e.to_string())),
            },
            Err(e) => (Map::new(), None, false, Some(e.to_string())),
        };
        // 旧密码立即移出可序列化的数据。持久化只允许写入凭据引用。
        let mut pending = BTreeMap::new();
        if let Some(Value::Object(passwords)) = raw.remove("passwords") {
            for (alias, value) in passwords {
                if let Value::String(secret) = value
                    && !secret.is_empty()
                    && secret != PASSWORD_PLACEHOLDER
                {
                    if raw.get("credentials").and_then(|v| v.get(&alias)).is_some() {
                        read_error = Some("同一服务器同时存在旧密码和系统凭据，请检查设置文件后重启".into());
                    }
                    pending.insert(alias, Zeroizing::new(secret));
                }
            }
        }
        Self {
            ssh_revision: Cell::new(SshRevision::Unloaded),
            ssh_config_path: ssh_dir.join("config"),
            ssh_dir,
            settings_path,
            data: normalize(raw),
            imported,
            vault,
            pending,
            retired: BTreeSet::new(),
            original: original.map(Zeroizing::new),
            read_error,
        }
    }

    pub fn startup_error(&self) -> Option<String> {
        self.read_error.clone().or_else(|| self.read_ssh().err().map(|e| e.to_string())).or_else(|| {
            let records = self.data["logins"].as_object()?;
            records
                .keys()
                .find(|a| self.login_mode(a) == "invalid")
                .map(|a| format!("「{a}」登录设置无效，已停止自动登录，请重新选择认证方式"))
        })
    }

    /// 本次启动是否从旧版 tunnel_manager.json 导入了设置（尚未保存成 relay.json）
    pub fn imported_legacy(&self) -> bool {
        self.imported
    }

    fn verify_ssh_revision(&self, current: Option<&str>) -> io::Result<()> {
        let saved = self.ssh_revision.get();
        if saved != SshRevision::Unloaded && saved != SshRevision::of(current) {
            return Err(io::Error::other("SSH 配置已被外部修改，未覆盖原文件。请重启 Relay 重新读取后再试"));
        }
        Ok(())
    }

    /// 登录、复制命令和部署不能把旧主机信息与新身份混用。
    /// 允许只读配置用于连接，禁止读取失败时悄悄改用默认身份。
    pub fn check_ssh_current(&self) -> io::Result<()> {
        if self.read_error.is_some() {
            return Err(io::Error::other("设置文件读取失败，请修复后重启 Relay"));
        }
        let current = read_optional(&self.ssh_config_path)?;
        self.verify_ssh_revision(current.as_deref())
    }

    fn verify_settings(&self) -> io::Result<()> {
        if let Some(error) = &self.read_error {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{error}。请修复后重启 Relay")));
        }
        fs::create_dir_all(&self.ssh_dir).map_err(|e| at(&self.ssh_dir, e))?;
        verify_original(&self.settings_path, self.original.as_ref().map(|s| s.as_str()))
    }

    /// 在修改状态之前探测临时文件是否能安全创建。提交时仍会再次核对两份原件。
    pub fn check_writable(&self) -> io::Result<()> {
        self.check_ssh_current()?;
        self.verify_settings()?;
        StagedFile::prepare(&self.settings_path, ".tmp", "").map(drop)
    }

    pub fn save(&mut self) -> io::Result<()> {
        self.commit(None)
    }

    /// 应用启动时主动迁移，失败仍可读取原密码；后续保存也走同一事务。
    pub fn migrate_passwords(&mut self) -> io::Result<usize> {
        let count = self.pending.len();
        if count != 0 {
            self.save()?;
        }
        Ok(count)
    }

    /// 在已填好密码和统计的副本上调用。成功后再替换当前使用的 ConfigStore。
    pub fn commit_upsert(&mut self, profile: &ServerProfile, old_alias: Option<&str>) -> io::Result<()> {
        self.commit(Some(self.edit_ssh(&profile.alias, old_alias, Some(profile))?))
    }

    pub fn commit_delete(&mut self, alias: &str) -> io::Result<()> {
        self.commit(Some(self.edit_ssh(alias, Some(alias), None)?))
    }

    fn commit(&mut self, edit: Option<SshEdit>) -> io::Result<()> {
        self.verify_settings()?;
        let new_revision = edit.as_ref().map(|e| SshRevision::of(Some(&e.updated)));
        let mut transaction = self.vault.transaction();
        let mut data = self.data.clone();
        for (alias, password) in &self.pending {
            let id = transaction
                .add(password)
                .map_err(|e| io::Error::other(format!("无法保存系统凭据，未修改原配置：{e}")))?;
            object_mut(&mut data, "credentials").insert(alias.clone(), json!(id));
        }
        let text = serde_json::to_string_pretty(&data).map_err(io::Error::other)? + "\n";
        let settings = StagedFile::prepare(&self.settings_path, ".tmp", &text)?;
        let path = &self.ssh_config_path;
        let expected = self.original.as_ref().map(|s| s.as_str());
        if let Some(e) = edit.as_ref()
            && e.original.as_deref() == Some(&e.updated)
        {
            self.verify_ssh_revision(read_optional(path)?.as_deref())?;
        }
        if let Some(edit) = edit.filter(|e| e.original.as_deref() != Some(&e.updated)) {
            // 两份临时文件及回滚副本全部就绪后才替换原件。第二次替换失败时还原 SSH。
            let ssh = StagedFile::prepare(path, ".tmp", &edit.updated)?;
            let backup = edit.original.as_deref().map(|s| StagedFile::prepare(path, ".rollback.tmp", s)).transpose()?;
            verify_original(path, edit.original.as_deref())?;
            ssh.replace(path)?;
            let result =
                verify_original(&self.settings_path, expected).and_then(|_| settings.replace(&self.settings_path));
            if let Err(e) = result {
                if let Err(rollback) = rollback_ssh(path, backup, &edit.updated) {
                    return Err(io::Error::other(format!("{e}。SSH 配置回滚失败：{rollback}")));
                }
                return Err(e);
            }
        } else {
            verify_original(&self.settings_path, expected)?;
            settings.replace(&self.settings_path)?;
        }
        transaction.commit();
        if let Some(revision) = new_revision {
            self.ssh_revision.set(revision);
        }
        self.data = data;
        self.pending.clear();
        self.original = Some(Zeroizing::new(text));
        self.imported = false;
        // 仅在磁盘已不再引用时回收旧凭据。不可因清理失败回滚已提交的配置。
        let ids = self.data["credentials"].as_object().unwrap();
        self.retired.retain(|id| !ids.values().any(|v| v.as_str() == Some(id)) && self.vault.remove(id).is_err());
        Ok(())
    }

    // ---------- 设置 ----------
    pub fn base_port(&self) -> u16 {
        valid_port(self.data.get("remote_port"), DEFAULT_REMOTE_PORT)
    }

    pub fn set_base_port(&mut self, port: u16) {
        self.data.insert("remote_port".into(), json!(port));
    }

    fn choice(&self, key: &str, allowed: &[&str], fallback: &'static str) -> String {
        match self.data.get(key).and_then(Value::as_str) {
            Some(v) if allowed.contains(&v) => v.to_string(),
            _ => fallback.to_string(),
        }
    }

    pub fn appearance(&self) -> String {
        self.choice("appearance", &APPEARANCES, "system")
    }

    pub fn set_appearance(&mut self, mode: &str) {
        self.data.insert("appearance".into(), json!(mode));
    }

    pub fn tint(&self) -> String {
        self.choice("tint", &TINTS, "default")
    }

    pub fn set_tint(&mut self, tint: &str) {
        self.data.insert("tint".into(), json!(tint));
    }

    pub fn close_action(&self) -> String {
        self.choice("close_action", &CLOSE_ACTIONS, "exit")
    }

    pub fn set_close_action(&mut self, action: &str) {
        self.data.insert("close_action".into(), json!(action));
    }

    pub fn password(&self, alias: &str) -> String {
        self.read_password(alias).unwrap_or_default()
    }

    pub fn read_password(&self, alias: &str) -> Result<String, String> {
        if let Some(password) = self.pending.get(alias) {
            return Ok(password.to_string());
        }
        let Some(id) = self.data["credentials"].get(alias).and_then(Value::as_str) else {
            return Ok(String::new());
        };
        self.vault.read(id).map_err(|e| format!("无法读取系统保存的密码：{e}"))
    }

    /// 判断是否有关联凭据，不触发钥匙串授权或将密码读入界面。
    pub fn has_password(&self, alias: &str) -> bool {
        self.pending.contains_key(alias) || self.data["credentials"].get(alias).is_some()
    }

    pub fn set_password(&mut self, alias: &str, password: &str) {
        if let Some(Value::String(id)) = object_mut(&mut self.data, "credentials").remove(alias) {
            self.retired.insert(id);
        }
        if password.is_empty() {
            self.pending.remove(alias);
        } else {
            self.pending.insert(alias.to_string(), Zeroizing::new(password.to_string()));
        }
    }

    pub fn login_mode(&self, alias: &str) -> String {
        let Some(record) = self.data["logins"].get(alias) else {
            return if self.has_password(alias) { "password" } else { "auto" }.into();
        };
        let nonempty = |k: &str| record.get(k).and_then(Value::as_str).is_some_and(|s| !s.trim().is_empty());
        match record.get("mode").and_then(Value::as_str) {
            Some(mode @ ("auto" | "password")) => mode.into(),
            Some(mode @ ("file" | "agent")) if nonempty("path") && nonempty("fingerprint") => mode.into(),
            _ => "invalid".into(),
        }
    }

    pub fn set_login(&mut self, alias: &str, mode: &str, path: Option<&Path>, fingerprint: &str) {
        let logins = object_mut(&mut self.data, "logins");
        match mode {
            "auto" | "password" => {
                logins.insert(alias.into(), json!({"mode": mode}));
            }
            "file" | "agent" => {
                logins.insert(
                    alias.into(),
                    json!({"mode": mode, "path": path.and_then(Path::to_str), "fingerprint": fingerprint}),
                );
            }
            _ => {
                logins.remove(alias);
            }
        }
    }

    pub fn key_fingerprint(&self, alias: &str) -> String {
        self.data["logins"][alias]["fingerprint"].as_str().unwrap_or_default().into()
    }

    pub fn default_key(&self) -> Option<PathBuf> {
        self.data.get("default_key").and_then(Value::as_str).filter(|s| !s.is_empty()).map(PathBuf::from)
    }

    pub fn set_default_key(&mut self, path: Option<&Path>) {
        match path.and_then(Path::to_str) {
            Some(s) if !s.is_empty() => {
                self.data.insert("default_key".into(), json!(s));
            }
            _ => {
                self.data.remove("default_key");
            }
        }
    }

    pub fn key_path(&self, alias: &str) -> Option<PathBuf> {
        self.login_key(alias).ok().flatten()
    }

    /// 认证不能把 SSH 文件读取失败、禁止默认身份或损坏的绑定当成“没有指定”。
    pub fn login_key(&self, alias: &str) -> io::Result<Option<PathBuf>> {
        match self.login_mode(alias).as_str() {
            "password" => Ok(None),
            "file" | "agent" => Ok(self.data["logins"][alias]["path"].as_str().map(PathBuf::from)),
            "auto" => self.ssh_identity(alias),
            _ => Err(io::Error::other("登录设置不完整，请重新选择认证方式")),
        }
    }

    /// 从密码改用密钥时，仍可推荐此 Host 配置的密钥文件。
    pub fn configured_key(&self, alias: &str) -> Option<PathBuf> {
        self.ssh_identity(alias).ok().flatten()
    }

    fn ssh_identity(&self, alias: &str) -> io::Result<Option<PathBuf>> {
        let (original, blocks) = self.read_ssh()?;
        self.verify_ssh_revision(original.as_deref())?;
        let Some(paths) = sshconfig::identity_selection(&blocks, alias, &self.ssh_dir) else { return Ok(None) };
        paths
            .iter()
            .find(|p| p.is_file())
            .or_else(|| paths.first())
            .cloned()
            .map(Some)
            .ok_or_else(|| io::Error::other("SSH 配置未允许使用默认私钥，请明确选择登录方式"))
    }

    pub fn last_port(&self, alias: &str) -> Option<u16> {
        match valid_port(self.data["ports"].get(alias), 0) {
            0 => None,
            p => Some(p),
        }
    }

    pub fn set_last_port(&mut self, alias: &str, port: u16) {
        object_mut(&mut self.data, "ports").insert(alias.to_string(), json!(port));
    }

    // ---------- 流量 ----------
    pub fn today_bytes(&self) -> u64 {
        self.day_total(&today_str())
    }

    pub fn day_total(&self, day: &str) -> u64 {
        let traffic = &self.data["traffic"];
        let legacy =
            if traffic.get("date").and_then(Value::as_str) == Some(day) { as_u64(traffic.get("bytes")) } else { 0 };
        as_u64(self.data["traffic_days"].get(day)).max(legacy)
    }

    pub fn set_today_bytes(&mut self, value: u64, date: &str) {
        self.data.insert("traffic".into(), json!({ "date": date, "bytes": value }));
    }

    pub fn total_bytes(&self) -> u64 {
        as_u64(self.data["traffic_total"].get("bytes"))
    }

    pub fn set_total_bytes(&mut self, value: u64) {
        object_mut(&mut self.data, "traffic_total").insert("bytes".into(), json!(value));
    }

    /// (今日, 累计) 字节数
    pub fn server_traffic(&self, alias: &str) -> (u64, u64) {
        self.server_traffic_on(alias, &today_str())
    }

    pub fn server_traffic_on(&self, alias: &str, day: &str) -> (u64, u64) {
        let Some(entry) = self.data["traffic_servers"].get(alias).filter(|v| v.is_object()) else { return (0, 0) };
        let legacy =
            if entry.get("date").and_then(Value::as_str) == Some(day) { as_u64(entry.get("today")) } else { 0 };
        let today = as_u64(entry["days"].get(day)).max(legacy);
        (today, as_u64(entry.get("total")))
    }

    pub fn set_server_traffic(&mut self, alias: &str, today: u64, total: u64, date: &str) {
        let entry = object_mut(object_mut(&mut self.data, "traffic_servers"), alias);
        // 原版只保留一个日期，首次跨天时先将旧值迁入日记录。
        if let Some(previous) = entry.get("date").and_then(Value::as_str).filter(|d| *d != date).map(str::to_owned) {
            let old = as_u64(entry.get("today"));
            let days = object_mut(entry, "days");
            let bytes = old.max(as_u64(days.get(&previous)));
            days.insert(previous, json!(bytes));
        }
        record_day(object_mut(entry, "days"), date, today);
        entry.insert("date".into(), json!(date));
        entry.insert("today".into(), json!(today));
        entry.insert("total".into(), json!(total));
    }

    /// 每日流量：日期 (YYYY-MM-DD) → 字节数
    pub fn day_bytes(&self) -> Vec<(String, u64)> {
        self.data["traffic_days"]
            .as_object()
            .map(|m| m.iter().map(|(k, v)| (k.clone(), as_u64(Some(v)))).collect())
            .unwrap_or_default()
    }

    pub fn set_day_bytes(&mut self, date: &str, value: u64) {
        record_day(object_mut(&mut self.data, "traffic_days"), date, value);
    }

    pub fn rename_alias(&mut self, old: &str, new: &str) {
        if old == new {
            return;
        }
        self.set_password(new, "");
        if let Some(password) = self.pending.remove(old) {
            self.pending.insert(new.into(), password);
        }
        for key in ["credentials", "logins", "ports", "traffic_servers"] {
            let bucket = object_mut(&mut self.data, key);
            bucket.remove(new);
            if let Some(value) = bucket.remove(old) {
                bucket.insert(new.to_string(), value);
            }
        }
    }

    pub fn forget_alias(&mut self, alias: &str) {
        self.set_password(alias, "");
        for key in ["logins", "ports", "traffic_servers"] {
            object_mut(&mut self.data, key).remove(alias);
        }
    }

    // ---------- 服务器（~/.ssh/config） ----------
    fn read_ssh(&self) -> io::Result<(Option<String>, Vec<sshconfig::Block>)> {
        let original = read_optional(&self.ssh_config_path)?;
        let blocks = sshconfig::parse(original.as_deref().unwrap_or_default());
        if blocks.iter().any(|b| {
            b.kind == sshconfig::Kind::Host && (b.patterns.is_empty() || b.patterns.iter().any(String::is_empty))
        }) {
            return Err(invalid(&self.ssh_config_path, "Host 缺少主机名"));
        }
        Ok((original, blocks))
    }

    pub fn load_servers(&self) -> Vec<ServerProfile> {
        // 界面通过 startup_error 显示错误。编辑时必须重新检查，不能将读取失败当成空文件。
        let Ok((original, blocks)) = self.read_ssh() else { return vec![] };
        self.ssh_revision.set(SshRevision::of(original.as_deref()));
        sshconfig::list_hosts(&blocks)
            .into_iter()
            .map(|alias| {
                let values = sshconfig::resolve(&blocks, &alias);
                ServerProfile {
                    hostname: values.get("hostname").cloned().unwrap_or_else(|| alias.clone()),
                    username: values.get("user").cloned().unwrap_or_else(|| "root".into()),
                    port: valid_port(values.get("port").map(|p| Value::String(p.clone())).as_ref(), 22),
                    alias,
                }
            })
            .collect()
    }

    pub fn upsert_server(&self, profile: &ServerProfile, old_alias: Option<&str>) -> io::Result<()> {
        self.write_ssh(self.edit_ssh(&profile.alias, old_alias, Some(profile))?)
    }

    pub fn delete_server(&self, alias: &str) -> io::Result<()> {
        self.write_ssh(self.edit_ssh(alias, Some(alias), None)?)
    }

    fn write_ssh(&self, edit: SshEdit) -> io::Result<()> {
        self.check_writable()?;
        let path = &self.ssh_config_path;
        let ssh = StagedFile::prepare(path, ".tmp", &edit.updated)?;
        verify_original(path, edit.original.as_deref())?;
        ssh.replace(path)?;
        self.ssh_revision.set(SshRevision::of(Some(&edit.updated)));
        Ok(())
    }

    fn edit_ssh(&self, alias: &str, old_alias: Option<&str>, profile: Option<&ServerProfile>) -> io::Result<SshEdit> {
        let (original, mut blocks) = self.read_ssh()?;
        self.verify_ssh_revision(original.as_deref())?;
        let path = &self.ssh_config_path;
        let old = old_alias.unwrap_or(alias);
        let count = sshconfig::definition_count(&blocks, old);
        if count > 1 {
            return Err(invalid(path, &format!("「{old}」由多个 Host 块定义，请先合并后再编辑")));
        }
        if old_alias.is_some() && count == 0 {
            return Err(invalid(path, "原 Host 已被移除，请重启后再编辑"));
        }
        if old_alias.is_none_or(|o| !o.eq_ignore_ascii_case(alias)) && sshconfig::definition_count(&blocks, alias) > 0 {
            return Err(invalid(path, "该主机名已存在，请重新加载配置"));
        }
        if let Some(p) = profile {
            for field in [alias, &p.hostname, &p.username] {
                if field.is_empty()
                    || field.starts_with('=')
                    || field.contains(['"', '#'])
                    || field.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    return Err(invalid(path, "名称、主机和用户不可为空、以等号开头或含空白、双引号、井号"));
                }
            }
            if alias.contains(['*', '?', '!']) || p.port == 0 {
                return Err(invalid(path, "名称不能包含通配符，端口必须在 1–65535 之间"));
            }
            sshconfig::upsert(&mut blocks, alias, &p.hostname, &p.username, p.port, old_alias);
        } else {
            sshconfig::remove(&mut blocks, alias);
        }
        let updated = sshconfig::render(&blocks);
        let check = sshconfig::parse(&updated);
        if (profile.is_none() || !alias.eq_ignore_ascii_case(old)) && sshconfig::definition_count(&check, old) != 0 {
            return Err(invalid(path, "旧主机名未能完整移除，未写入修改"));
        }
        if let Some(p) = profile {
            let values = sshconfig::resolve(&check, alias);
            if sshconfig::definition_count(&check, alias) != 1
                || values.get("hostname") != Some(&p.hostname)
                || values.get("user") != Some(&p.username)
                || values.get("port").and_then(|v| v.parse::<u16>().ok()) != Some(p.port)
            {
                return Err(invalid(path, "全局设置或其他 Host 规则会覆盖本次输入，未写入修改"));
            }
        }
        Ok(SshEdit { original, updated })
    }
}

struct SshEdit {
    original: Option<String>,
    updated: String,
}

fn record_day(days: &mut Map<String, Value>, date: &str, bytes: u64) {
    days.insert(date.into(), json!(bytes));
    trim_days(days);
}

fn trim_days(days: &mut Map<String, Value>) {
    if days.len() <= DAY_HISTORY {
        return;
    }
    let mut ordered: Vec<_> = days.keys().cloned().collect();
    ordered.sort_unstable();
    for day in &ordered[..ordered.len() - DAY_HISTORY] {
        days.remove(day);
    }
}

fn at(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}：{e}", path.display()))
}

fn invalid(path: &Path, message: &str) -> io::Error {
    at(path, io::Error::new(io::ErrorKind::InvalidData, message.to_owned()))
}

fn read_optional(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(s) if s.contains('\0') || s.starts_with("\u{feff}\u{feff}") => {
            Err(invalid(path, "文本编码异常，请检查是否为 UTF-8"))
        }
        Ok(s) => Ok(Some(s)),
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                && fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(e) if e.kind() == io::ErrorKind::InvalidData => Err(invalid(path, "文件不是有效的 UTF-8 文本")),
        Err(e) => Err(at(path, e)),
    }
}

fn read_json(path: &Path) -> io::Result<Option<(Map<String, Value>, String)>> {
    let Some(text) = read_optional(path)? else { return Ok(None) };
    let data = serde_json::from_str::<Value>(text.strip_prefix('\u{feff}').unwrap_or(&text))
        .map_err(|e| invalid(path, &format!("JSON 解析失败：{e}")))?;
    match data {
        Value::Object(map) => {
            if map.get("logins").is_some_and(|v| !v.is_object()) {
                return Err(invalid(path, "登录方式格式无效，已保留原文件"));
            }
            if map.get("passwords").is_some_and(|v| {
                !v.is_null() && v.as_object().is_none_or(|m| m.values().any(|p| !p.is_string() && !p.is_null()))
            }) || map.get("credentials").is_some_and(|v| {
                v.as_object().is_none_or(|m| m.values().any(|id| !id.as_str().is_some_and(credentials::valid_id)))
            }) {
                return Err(invalid(path, "密码字段格式无效，未覆盖原文件"));
            }
            Ok(Some((map, text)))
        }
        _ => Err(invalid(path, "JSON 顶层必须为对象")),
    }
}

/// 补全缺失字段、修正无效值（与 Python 版的兼容逻辑一致）
fn normalize(mut data: Map<String, Value>) -> Map<String, Value> {
    let port = valid_port(data.get("remote_port"), DEFAULT_REMOTE_PORT);
    data.insert("remote_port".into(), json!(port));
    for key in ["credentials", "logins", "ports", "traffic_servers", "traffic_days", "traffic"] {
        object_mut(&mut data, key);
    }
    let totals = object_mut(&mut data, "traffic_total");
    if totals
        .get("since")
        .and_then(Value::as_str)
        .and_then(|s| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
        .is_none()
    {
        totals.insert("since".into(), json!(today_str()));
    }
    let last = as_u64(data["traffic"].get("bytes"));
    // 上次记录的「今日」流量计入每日历史
    if let Some(date) = data["traffic"].get("date").and_then(Value::as_str).map(str::to_string) {
        let bytes = as_u64(data["traffic_days"].get(&date)).max(last);
        record_day(object_mut(&mut data, "traffic_days"), &date, bytes);
    }
    repair_traffic(&mut data);
    data.remove("theme"); // 旧版多主题设置
    if data.get("close_action").and_then(Value::as_str) == Some("minimize") {
        data.insert("close_action".into(), json!("tray"));
    }
    data
}

// 旧格式或不完整设置可能只有历史记录。以可验证的下界修复累计值。
// 同一天的旧字段、日记录和分机合计取最大值，避免重复累加。
fn repair_traffic(data: &mut Map<String, Value>) {
    fn valid(day: &str) -> bool {
        day.len() == 10 && chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d").is_ok()
    }
    fn day_sum(days: &Map<String, Value>) -> u64 {
        days.iter().filter(|(date, _)| valid(date)).fold(0_u64, |sum, (_, n)| sum.saturating_add(as_u64(Some(n))))
    }

    let mut by_day: BTreeMap<String, u64> = BTreeMap::new();
    let mut server_sum = 0_u64;
    for server in object_mut(data, "traffic_servers").values_mut().filter_map(Value::as_object_mut) {
        let last = as_u64(server.get("today"));
        let date = server.get("date").and_then(Value::as_str).filter(|d| valid(d)).map(str::to_owned);
        let previous_total = as_u64(server.get("total"));
        let days = object_mut(server, "days");
        if let Some(date) = date {
            let value = last.max(as_u64(days.get(&date)));
            days.insert(date, json!(value));
        }
        let total = previous_total.max(last).max(day_sum(days));
        for (day, n) in days.iter().filter(|(d, _)| valid(d)) {
            let sum = by_day.entry(day.clone()).or_default();
            *sum = sum.saturating_add(as_u64(Some(n)));
        }
        trim_days(days);
        server.insert("total".into(), json!(total));
        server_sum = server_sum.saturating_add(total);
    }
    let last = as_u64(data["traffic"].get("bytes"));
    let previous_total = as_u64(data["traffic_total"].get("bytes"));
    let days = object_mut(data, "traffic_days");
    for (day, count) in by_day {
        let best = count.max(as_u64(days.get(&day)));
        days.insert(day, json!(best));
    }
    let total = previous_total.max(last).max(server_sum).max(day_sum(days));
    trim_days(days);
    object_mut(data, "traffic_total").insert("bytes".into(), json!(total));
}

fn verify_original(path: &Path, expected: Option<&str>) -> io::Result<()> {
    if read_optional(path)?.as_deref() != expected {
        return Err(invalid(path, "文件已被外部修改，请重新加载，未覆盖原件"));
    }
    if expected.is_some() {
        let meta = fs::symlink_metadata(path).map_err(|e| at(path, e))?;
        if !meta.is_file() || meta.permissions().readonly() {
            return Err(invalid(path, "只读文件或链接，无法安全替换"));
        }
    }
    Ok(())
}

// create_new 保证不会覆盖已有临时文件。失败只清理本次创建的文件。
struct StagedFile {
    path: PathBuf,
    cleanup: bool,
}

impl StagedFile {
    fn prepare(path: &Path, suffix: &str, text: &str) -> io::Result<Self> {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        let path = PathBuf::from(name);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path).map_err(|e| at(&path, e))?;
        let stage = Self { path, cleanup: true };
        let result = file.write_all(text.as_bytes()).and_then(|_| file.sync_all());
        drop(file);
        result.map_err(|e| at(&stage.path, e))?;
        Ok(stage)
    }

    fn replace(mut self, path: &Path) -> io::Result<()> {
        fs::rename(&self.path, path).map_err(|e| at(path, e))?;
        self.cleanup = false;
        Ok(())
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn rollback_ssh(path: &Path, mut backup: Option<StagedFile>, updated: &str) -> io::Result<()> {
    if let Some(previous) = backup.as_mut() {
        previous.cleanup = false; // 回滚失败时保留原始内容供恢复。
    }
    verify_original(path, Some(updated))?;
    match backup {
        Some(previous) => previous.replace(path),
        None => fs::remove_file(path).map_err(|e| at(path, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("relay-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn open_creates_nothing() {
        let dir = temp_dir("empty");
        let store = ConfigStore::open(Some(dir.clone()));
        assert_eq!(store.base_port(), DEFAULT_REMOTE_PORT);
        assert_eq!(store.appearance(), "system");
        assert!(store.load_servers().is_empty());
        assert!(!dir.exists(), "启动时不应创建 .ssh 目录");
    }

    #[test]
    fn imports_legacy_and_saves_relay_json() {
        let dir = temp_dir("legacy");
        fs::create_dir_all(&dir).unwrap();
        let legacy = json!({
            "remote_port": "10802",
            "passwords": { "gpu": "secret", "old": "PASSWORD" },
            "ports": { "gpu": "10805" },
            "traffic": { "date": "2026-01-02", "bytes": 500 },
            "traffic_total": { "since": "2026-01-01", "bytes": 100 },
            "close_action": "minimize",
            "theme": "blanc",
            "tint": "matcha"
        });
        fs::write(dir.join(LEGACY_FILE), legacy.to_string()).unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert!(store.imported_legacy());
        assert_eq!(store.base_port(), 10802);
        assert_eq!(store.password("gpu"), "secret");
        assert_eq!(store.password("old"), "", "占位密码视为空");
        assert_eq!(store.last_port("gpu"), Some(10805));
        assert_eq!(store.close_action(), "tray");
        assert_eq!(store.tint(), "matcha");
        assert!(store.day_bytes().contains(&("2026-01-02".to_string(), 500)), "旧的今日流量计入每日历史");
        store.save().unwrap();
        assert!(dir.join(SETTINGS_FILE).exists());
        let legacy_after = fs::read_to_string(dir.join(LEGACY_FILE)).unwrap();
        assert_eq!(legacy_after, legacy.to_string(), "旧文件不应被修改");
        let reopened = ConfigStore::open(Some(dir.clone()));
        assert!(!reopened.imported_legacy());
        assert_eq!(reopened.password("gpu"), "secret");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_migration_is_atomic_and_retryable() {
        use credentials::backend::{FAIL_AFTER, count};
        let dir = temp_dir("credential-migration");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(SETTINGS_FILE);
        let old =
            json!({"passwords": {"a": "test-秘密", "b": "test second", "skip": "PASSWORD"}, "extra": 42}).to_string();
        fs::write(&path, &old).unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert_eq!(store.read_password("a").unwrap(), "test-秘密");
        assert_eq!(store.login_mode("a"), "password");
        assert!(!store.has_password("skip"));
        assert!(!store.data.contains_key("passwords"));
        let before = count();
        FAIL_AFTER.set(Some(1));
        assert!(store.migrate_passwords().is_err());
        assert_eq!(count(), before);
        assert!(store.save().is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
        assert_eq!(store.read_password("b").unwrap(), "test second");
        FAIL_AFTER.set(None);
        fs::create_dir(dir.join("relay.json.tmp")).unwrap();
        assert!(store.migrate_passwords().is_err());
        assert_eq!(count(), before);
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
        fs::remove_dir(dir.join("relay.json.tmp")).unwrap();
        assert_eq!(store.migrate_passwords().unwrap(), 2);
        assert_eq!(store.migrate_passwords().unwrap(), 0);
        assert_eq!(count(), before + 2);
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("passwords") && !text.contains("test-秘密") && !text.contains("test second"));
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert_eq!(store.data["extra"], 42);
        assert_eq!(store.read_password("a").unwrap(), "test-秘密");
        assert_eq!(store.login_mode("a"), "password");
        store.set_login("a", "auto", None, "");
        store.set_password("a", "new value");
        fs::create_dir(dir.join("config.tmp")).unwrap();
        assert!(store.commit_upsert(&sample(), None).is_err());
        assert_eq!(count(), before + 2);
        assert_eq!(ConfigStore::open(Some(dir.clone())).read_password("a").unwrap(), "test-秘密");
        fs::remove_dir(dir.join("config.tmp")).unwrap();
        store.save().unwrap();
        assert_eq!(count(), before + 2);
        assert_eq!(store.read_password("a").unwrap(), "new value");
        assert_eq!(ConfigStore::open(Some(dir.clone())).login_mode("a"), "auto");
        store.set_password("a", "");
        store.forget_alias("b");
        store.save().unwrap();
        assert_eq!(count(), before);
        assert!(!store.has_password("a"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn malformed_or_missing_credentials_never_fall_back_to_writing_plaintext() {
        let dir = temp_dir("bad-credential");
        fs::create_dir_all(&dir).unwrap();
        for old in [
            json!({"credentials": {"gpu": "../other"}}),
            json!({"passwords": {"gpu": {"unknown": true}}}),
            json!({"passwords": {"gpu": "abc"}, "credentials": {"gpu": "1".repeat(32)}}),
        ] {
            let path = dir.join(SETTINGS_FILE);
            fs::write(&path, old.to_string()).unwrap();
            let mut store = ConfigStore::open(Some(dir.clone()));
            assert!(store.startup_error().is_some());
            assert!(store.save().is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), old.to_string());
        }
        fs::write(dir.join(SETTINGS_FILE), json!({"credentials": {"gpu": "0".repeat(32)}}).to_string()).unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert!(store.read_password("gpu").is_err());
        store.save().unwrap();
        assert!(ConfigStore::open(Some(dir.clone())).read_password("gpu").is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn key_links_survive_rename_and_only_unlink_on_delete() {
        let dir = temp_dir("key-links");
        fs::create_dir_all(&dir).unwrap();
        let key = dir.join("my key");
        let explicit = dir.join("team.pub");
        fs::write(&key, "test key").unwrap();
        fs::write(&explicit, "test public").unwrap();
        fs::write(
            dir.join("config"),
            "Host old shared\n IdentityFile absent\n IdentityFile \"~/.ssh/my key\" # keep\n ProxyJump gateway\n",
        )
        .unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert_eq!(store.login_mode("old"), "auto");
        assert_eq!(store.key_path("old"), Some(key.clone()));
        store.set_password("old", "kept");
        store.set_default_key(Some(&key));
        store.set_login("old", "agent", Some(&explicit), "SHA256:test");
        store.save().unwrap();
        store.rename_alias("old", "new");
        store.commit_upsert(&sample(), Some("old")).unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert!(!store.has_password("old"));
        assert_eq!(store.read_password("new").unwrap(), "kept");
        assert_eq!(store.default_key(), Some(key.clone()));
        assert_eq!(store.login_mode("new"), "agent");
        assert_eq!(store.key_fingerprint("new"), "SHA256:test");
        assert_eq!(store.key_path("new"), Some(explicit.clone()));
        assert_eq!(store.key_path("shared"), Some(key.clone()));
        let text = fs::read_to_string(dir.join("config")).unwrap();
        assert_eq!(text.matches("IdentityFile \"~/.ssh/my key\" # keep").count(), 2);
        assert_eq!(text.matches("ProxyJump gateway").count(), 2);
        store.set_login("new", "password", None, "");
        assert!(store.key_path("new").is_none());
        store.set_login("new", "file", Some(&key), "SHA256:file");
        store.forget_alias("new");
        store.commit_delete("new").unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert!(!store.has_password("new"));
        assert!(store.key_path("new").is_none());
        assert_eq!(store.key_fingerprint("new"), "");
        assert_eq!(store.default_key(), Some(key.clone()));
        store.set_default_key(None);
        assert!(store.default_key().is_none());
        assert_eq!(fs::read_to_string(&key).unwrap(), "test key");
        assert_eq!(fs::read_to_string(&explicit).unwrap(), "test public");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn traffic_and_aliases() {
        let dir = temp_dir("traffic");
        let mut store = ConfigStore::open(Some(dir.clone()));
        let today = today_str();
        store.set_today_bytes(1234, &today);
        store.set_server_traffic("gpu", 10, 99, &today);
        store.set_password("gpu", "pw");
        store.set_last_port("gpu", 10803);
        store.rename_alias("gpu", "gpu-new");
        assert_eq!(store.server_traffic("gpu-new"), (10, 99));
        assert_eq!(store.password("gpu-new"), "pw");
        assert_eq!(store.today_bytes(), 1234);
        for day in 1..=70 {
            store.set_day_bytes(&format!("2026-01-{day:02}"), day);
        }
        assert_eq!(store.day_bytes().len(), DAY_HISTORY);
        store.forget_alias("gpu-new");
        assert_eq!(store.server_traffic("gpu-new"), (0, 0));
        assert_eq!(store.last_port("gpu-new"), None);
    }

    #[test]
    fn servers_roundtrip() {
        let dir = temp_dir("servers");
        let store = ConfigStore::open(Some(dir.clone()));
        let profile =
            ServerProfile { alias: "a".into(), hostname: "1.2.3.4".into(), username: "root".into(), port: 2222 };
        store.upsert_server(&profile, None).unwrap();
        assert_eq!(store.load_servers(), vec![profile.clone()]);
        let renamed = ServerProfile { alias: "b".into(), ..profile };
        store.upsert_server(&renamed, Some("a")).unwrap();
        assert_eq!(store.load_servers(), vec![renamed]);
        store.delete_server("b").unwrap();
        assert!(store.load_servers().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    fn sample() -> ServerProfile {
        ServerProfile { alias: "new".into(), hostname: "one.example".into(), username: "bob".into(), port: 2201 }
    }

    #[test]
    fn invalid_input_never_replaces_files_or_falls_back_to_legacy() {
        let dir = temp_dir("invalid-source");
        fs::create_dir_all(&dir).unwrap();
        let ssh = dir.join("config");
        for broken in [b"Host existing\n# \xff\n".as_slice(), b"\xef\xbb", b"H\x00o\x00s\x00t\x00"] {
            fs::write(&ssh, broken).unwrap();
            let mut store = ConfigStore::open(Some(dir.clone()));
            assert!(store.startup_error().unwrap().contains("UTF-8"));
            assert!(store.upsert_server(&sample(), None).is_err());
            assert!(store.commit_delete("existing").is_err());
            assert_eq!(fs::read(&ssh).unwrap(), broken);
        }
        let bare = "Host\n HostName first.local\nHost b\n HostName second.local\n";
        fs::write(&ssh, bare).unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert!(store.startup_error().unwrap().contains("Host"));
        assert!(store.commit_upsert(&sample(), None).is_err());
        assert_eq!(fs::read_to_string(&ssh).unwrap(), bare);
        let original = "Host existing\n User alice\n";
        fs::write(&ssh, original).unwrap();
        fs::write(dir.join(LEGACY_FILE), r#"{"remote_port":29400}"#).unwrap();
        for broken in ["{", "[]", "null", ""] {
            fs::write(dir.join(SETTINGS_FILE), broken).unwrap();
            let mut store = ConfigStore::open(Some(dir.clone()));
            assert!(store.startup_error().unwrap().contains(SETTINGS_FILE));
            assert!(!store.imported_legacy());
            assert!(store.check_writable().is_err());
            assert!(store.save().is_err());
            assert!(store.commit_upsert(&sample(), None).is_err());
            assert!(store.commit_delete("existing").is_err());
            assert_eq!(fs::read_to_string(&ssh).unwrap(), original);
            assert_eq!(fs::read_to_string(&store.settings_path).unwrap(), broken);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn two_file_commit_checks_both_sources_and_roundtrips() {
        let dir = temp_dir("both-files");
        let mut store = ConfigStore::open(Some(dir.clone()));
        fs::create_dir_all(dir.join("relay.json.tmp")).unwrap();
        let original = "\u{feff}Host *\r\n User carol\r\n Port 22\r\n";
        fs::write(&store.ssh_config_path, original).unwrap();
        store.set_password("new", "example");
        assert!(store.check_writable().is_err());
        assert!(store.commit_upsert(&sample(), None).is_err());
        assert_eq!(fs::read_to_string(&store.ssh_config_path).unwrap(), original);
        fs::remove_dir(dir.join("relay.json.tmp")).unwrap();
        store.check_writable().unwrap();
        store.commit_upsert(&sample(), None).unwrap();
        let text = fs::read_to_string(&store.ssh_config_path).unwrap();
        assert!(text.starts_with("\u{feff}Host new\r\n"));
        assert!(!text.replace("\r\n", "").contains('\n'));
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert_eq!(store.load_servers(), vec![sample()]);
        assert_eq!(store.password("new"), "example");
        let mut deleted = store.clone();
        deleted.forget_alias("new");
        fs::create_dir(dir.join("config.tmp")).unwrap();
        assert!(deleted.commit_delete("new").is_err());
        assert_eq!(ConfigStore::open(Some(dir.clone())).password("new"), "example");
        fs::remove_dir(dir.join("config.tmp")).unwrap();
        deleted.commit_delete("new").unwrap();
        assert!(deleted.load_servers().is_empty());
        assert!(ConfigStore::open(Some(dir.clone())).password("new").is_empty());
        assert!(store.save().is_err(), "旧快照不可覆盖较新的设置");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn second_rename_failure_restores_first_file() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = temp_dir("rollback");
        let mut store = ConfigStore::open(Some(dir.clone()));
        store.save().unwrap();
        let settings = fs::read(&store.settings_path).unwrap();
        // 允许另一个句柄读取 JSON，但 Windows 会拒绝替换打开的文件。
        let lock = fs::OpenOptions::new().read(true).share_mode(1).open(&store.settings_path).unwrap();
        store.set_base_port(25000);
        assert!(store.commit_upsert(&sample(), None).is_err());
        assert!(!store.ssh_config_path.exists());
        let original = "\u{feff}Host previous\r\n User guest\r\n";
        fs::write(&store.ssh_config_path, original).unwrap();
        assert!(store.commit_upsert(&sample(), None).is_err());
        assert_eq!(fs::read_to_string(&store.ssh_config_path).unwrap(), original);
        assert_eq!(fs::read(&store.settings_path).unwrap(), settings);
        assert!(!dir.join("config.rollback.tmp").exists());
        drop(lock);
        store.commit_upsert(&sample(), None).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ambiguous_hosts_and_unrepresentable_values_leave_original_intact() {
        let dir = temp_dir("ambiguous");
        fs::create_dir_all(&dir).unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        let path = dir.join("config");
        let duplicate = "Host old\n HostName old.example\nHost OLD\n User guest\n";
        fs::write(&path, duplicate).unwrap();
        assert!(store.commit_upsert(&sample(), Some("old")).is_err());
        assert!(store.commit_delete("old").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), duplicate);
        let global = "User carol\nHost old\n HostName old.example\n";
        fs::write(&path, global).unwrap();
        assert!(store.commit_upsert(&sample(), None).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), global);
        fs::write(&path, "").unwrap();
        for alias in ["=name", "\"\"", "#tag", "with space", "a*b"] {
            assert!(store.commit_upsert(&ServerProfile { alias: alias.into(), ..sample() }, None).is_err());
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), "");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn normalize_only_repairs_missing_or_invalid_fields() {
        for since in [json!(null), json!(3), json!("not-a-date"), json!("2026-02-29")] {
            let mut data = json!({"traffic_total":{"bytes":5000,"since":since,"other":7}}).as_object().unwrap().clone();
            if since.is_null() {
                data["traffic_total"].as_object_mut().unwrap().remove("since");
            }
            let normalized = normalize(data);
            assert_eq!(normalized["traffic_total"]["since"], today_str());
            assert_eq!(normalized["traffic_total"]["bytes"], 5000);
            assert_eq!(normalized["traffic_total"]["other"], 7);
        }
        let data = json!({"traffic":{"date":today_str(),"bytes":300}});
        assert_eq!(normalize(data.as_object().unwrap().clone())["traffic_total"]["bytes"], 300);
    }

    #[test]
    fn external_ssh_edit_survives_stale_edit_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let external = "Host one\n HostName updated.invalid\n User changed\n Port 2222\n";
        for delete in [false, true] {
            fs::write(&path, "Host one\n HostName before.invalid\n User tester\n").unwrap();
            let mut store = ConfigStore::open(Some(dir.path().into()));
            let mut p = store.load_servers().pop().unwrap();
            p.port = 1234;
            fs::write(&path, external).unwrap();
            assert!(store.check_ssh_current().is_err());
            let result = if delete { store.commit_delete("one") } else { store.commit_upsert(&p, Some("one")) };
            assert!(result.unwrap_err().to_string().contains("外部修改"));
            assert_eq!(fs::read_to_string(&path).unwrap(), external);
            store.set_total_bytes(120);
            store.save().unwrap();
            assert!(store.check_ssh_current().is_err());
            let refreshed = store.load_servers().pop().unwrap();
            assert_eq!(refreshed.username, "changed");
            store.commit_upsert(&refreshed, Some("one")).unwrap();
            assert!(store.check_ssh_current().is_ok());
        }
    }

    #[test]
    fn identity_none_never_falls_back_to_implicit_personal_keys() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("config"), "Host explicit\n IdentityFile none\nHost auto\n User tester\n").unwrap();
        let mut s = ConfigStore::open(Some(dir.path().into()));
        s.load_servers();
        assert!(s.login_key("explicit").is_err());
        assert_eq!(s.login_key("auto").unwrap(), None);
        s.set_login("explicit", "file", Some(&dir.path().join("selected")), "SHA256:test");
        assert_eq!(s.login_key("explicit").unwrap(), Some(dir.path().join("selected")));
    }

    #[test]
    fn invalid_binding_does_not_silently_select_a_default() {
        let dir = tempfile::tempdir().unwrap();
        for record in [json!({"mode":"typo"}), json!({"mode":"file"}), json!({"mode":"agent","path":"x"}), json!(null)]
        {
            fs::write(dir.path().join(SETTINGS_FILE), json!({"logins":{"demo":record}}).to_string()).unwrap();
            let store = ConfigStore::open(Some(dir.path().into()));
            assert_eq!(store.login_mode("demo"), "invalid");
            assert!(store.startup_error().is_some());
            assert!(store.key_path("demo").is_none());
            assert_eq!(store.login_mode("other"), "auto");
        }
    }

    #[test]
    fn incomplete_totals_recover_from_distinct_days_and_dont_double_count() {
        let input = json!({
            "traffic": {"date":"2026-01-02","bytes":25},
            "traffic_days": {"2026-01-01":300,"2026-01-02":100},
            "traffic_total":{"bytes":25,"note":"keep"},
            "traffic_servers": {
                "a":{"date":"2026-01-02","today":50,"days":{"2026-01-02":45,"2026-01-01":110},"total":1},
                "b":{"date":"2026-01-02","today":55,"total":100}
            }
        });
        let data = normalize(input.as_object().unwrap().clone());
        assert_eq!(data["traffic_servers"]["a"]["total"], 160);
        assert_eq!(data["traffic_servers"]["b"]["total"], 100);
        assert_eq!(data["traffic_days"]["2026-01-02"], 105);
        assert_eq!(data["traffic_total"]["bytes"], 405);
        assert_eq!(data["traffic_total"]["note"], "keep");
        assert_eq!(normalize(data.clone()), data);
    }

    #[test]
    fn date_revisit_recovers_global_and_per_host_history_after_restart() {
        let dir = temp_dir("revisit");
        fs::create_dir_all(&dir).unwrap();
        let a = today_str();
        let b = (chrono::Local::now().date_naive() + chrono::Duration::days(1)).to_string();
        let legacy = json!({
            "traffic":{"date":a,"bytes":100},
            "traffic_servers":{"a":{"date":a,"today":100,"total":100}}
        });
        fs::write(dir.join(SETTINGS_FILE), legacy.to_string()).unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        store.set_today_bytes(70, &b);
        store.set_day_bytes(&b, 70);
        store.set_server_traffic("a", 70, 170, &b);
        store.set_total_bytes(170);
        store.save().unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert_eq!(store.today_bytes(), 100);
        assert_eq!(store.server_traffic("a"), (100, 170));
        store.set_day_bytes(&a, store.day_total(&a) + 33);
        store.set_server_traffic("a", store.server_traffic_on("a", &a).0 + 33, 203, &a);
        store.rename_alias("a", "new");
        store.save().unwrap();
        let mut store = ConfigStore::open(Some(dir.clone()));
        assert_eq!(store.day_total(&a), 133);
        assert_eq!(store.day_total(&b), 70);
        assert_eq!(store.server_traffic_on("new", &a), (133, 203));
        assert_eq!(store.server_traffic_on("new", &b), (70, 203));
        for i in 0..70 {
            let day = chrono::Local::now().date_naive() + chrono::Duration::days(i);
            store.set_server_traffic("new", 1, 300, &day.to_string());
        }
        assert_eq!(store.data["traffic_servers"]["new"]["days"].as_object().unwrap().len(), DAY_HISTORY);
        assert_eq!(store.server_traffic_on("new", &a), (0, 300));
        fs::remove_dir_all(dir).unwrap();
    }
}
