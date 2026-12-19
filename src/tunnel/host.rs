//! 主机身份校验发生在用户认证之前。仅允许确认本次握手中看到的完整指纹。
use super::{Access, ServerProfile, TunnelError, err};
use ring::hmac;
use russh::keys::ssh_key::known_hosts::HostPatterns;
use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub(super) const UNKNOWN: &str = "SSH 主机首次连接，请核对指纹 ";
const UNREADABLE: &str = "SSH 主机记录无法读取，请检查 known_hosts";
const INVALID: &str = "SSH 主机记录格式有误，请检查 known_hosts";
const LOCKED: &str = "SSH 主机记录正在使用，请稍后重试";
const WRITE_ERROR: &str = "SSH 主机指纹未保存，请检查 known_hosts 权限";
const CHANGED: &str = "SSH 主机密钥已变化，已阻止连接，请向管理员核对";
const REVOKED: &str = "SSH 主机密钥已撤销，已阻止连接";

pub(super) struct HostCheck {
    dir: PathBuf,
    address: String,
    trust: Option<String>,
}

impl HostCheck {
    pub(super) fn new(profile: &ServerProfile, access: &Access) -> Result<Self, TunnelError> {
        let name = profile.hostname.to_ascii_lowercase();
        // 不允许把主机名作为 known_hosts 通配符、标记或额外记录写入。
        if name.is_empty()
            || !name.chars().all(|ch| ch.is_alphanumeric() || "-_.:%".contains(ch))
            || profile.port == 0
            || access.dir.as_os_str().is_empty()
        {
            return Err(err("SSH 主机地址、端口或配置目录无效"));
        }
        let address = if profile.port == 22 { name } else { format!("[{name}]:{}", profile.port) };
        Ok(Self { address, dir: access.dir.clone(), trust: access.trust.clone() })
    }

    pub(super) async fn check(&mut self, host: &PublicKeyOrCertificate) -> Result<(), TunnelError> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = host else {
            return Err(err("SSH 主机证书需要 CA 校验，本版本暂不支持"));
        };
        let check = Self { address: self.address.clone(), dir: self.dir.clone(), trust: self.trust.take() };
        let key = key.clone();
        tokio::task::spawn_blocking(move || check.verify(&key)).await.map_err(|_| err(UNREADABLE))?
    }

    fn verify(&self, key: &PublicKey) -> Result<(), TunnelError> {
        // 同进程内排队，跨进程使用文件锁；不在异步线程持锁或执行磁盘 I/O。
        static CHECK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = CHECK_LOCK.lock().map_err(|_| err(LOCKED))?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        if let Some(expected) = &self.trust
            && expected != &fingerprint
        {
            return Err(err(CHANGED));
        }
        let path = self.dir.join("known_hosts");
        let mut records = Records::default();
        // 隔离配置和测试目录不访问系统或真实账号的 SSH 文件。
        if dirs::home_dir().is_some_and(|home| self.dir == home.join(".ssh")) {
            #[cfg(windows)]
            let global = std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join("ssh/ssh_known_hosts"));
            #[cfg(not(windows))]
            let global = Some(PathBuf::from("/etc/ssh/ssh_known_hosts"));
            if let Some(file) = global {
                records.read(&file, &self.address, key)?;
            }
        }
        if self.trust.is_none() {
            records.read(&path, &self.address, key)?;
            return if records.accepted()? { Ok(()) } else { Err(err(&format!("{UNKNOWN}{fingerprint}"))) };
        }

        // 用同一文件句柄锁定、重新核对和追加。并发审批不覆盖或重复添加其他已有记录。
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            builder.mode(0o700);
            options.mode(0o600);
        }
        builder.create(&self.dir).map_err(|_| err(WRITE_ERROR))?;
        let mut file = options.open(&path).map_err(|_| err(WRITE_ERROR))?;
        file.try_lock().map_err(|_| err(LOCKED))?;
        let content = read_text(&mut file)?;
        records.inspect(&content, &self.address, key)?;
        if records.accepted()? {
            return Ok(());
        }
        let newline = if content.is_empty() || content.ends_with('\n') { "" } else { "\n" };
        let line = key.to_openssh().map_err(|_| err(INVALID))?;
        let append = format!("{newline}{} {line}\n", self.address);
        file.seek(SeekFrom::End(0)).map_err(|_| err(WRITE_ERROR))?;
        file.write_all(append.as_bytes()).and_then(|_| file.sync_data()).map_err(|_| err(WRITE_ERROR))
    }
}

fn read_text(file: &mut File) -> Result<String, TunnelError> {
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|_| err(UNREADABLE))?;
    Ok(text)
}

#[derive(Default)]
struct Records {
    seen: bool,
    matched: bool,
    ca_only: bool,
}

impl Records {
    fn read(&mut self, path: &Path, address: &str, key: &PublicKey) -> Result<(), TunnelError> {
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(err(UNREADABLE)),
        };
        file.try_lock_shared().map_err(|_| err(LOCKED))?;
        self.inspect(&read_text(&mut file)?, address, key)
    }

    fn inspect(&mut self, text: &str, address: &str, key: &PublicKey) -> Result<(), TunnelError> {
        for line in text.trim_start_matches('\u{feff}').lines() {
            let mut fields = line.split_whitespace();
            let Some(first) = fields.next() else { continue };
            if first.starts_with('#') {
                continue;
            }
            let (marker, host) =
                if first.starts_with('@') { (first, fields.next().ok_or_else(|| err(INVALID))?) } else { ("", first) };
            if !matches_host(host, address)? {
                continue;
            }
            let kind = fields.next().ok_or_else(|| err(INVALID))?;
            let encoded = fields.next().ok_or_else(|| err(INVALID))?;
            let recorded = PublicKey::from_openssh(&format!("{kind} {encoded}")).map_err(|_| err(INVALID))?;
            let same = key.key_data() == recorded.key_data();
            match marker {
                "@revoked" if same => return Err(err(REVOKED)),
                "@revoked" => {}
                "@cert-authority" => self.ca_only = true,
                "" => {
                    self.seen = true;
                    self.matched |= same;
                }
                _ => return Err(err(INVALID)),
            }
        }
        Ok(())
    }

    fn accepted(&self) -> Result<bool, TunnelError> {
        if self.matched {
            return Ok(true);
        }
        if self.seen {
            return Err(err(CHANGED));
        }
        if self.ca_only {
            return Err(err("SSH 主机要求 CA 证书，无法接受普通主机密钥"));
        }
        Ok(false)
    }
}

fn matches_host(host: &str, address: &str) -> Result<bool, TunnelError> {
    if host.starts_with('|') {
        let HostPatterns::HashedName { salt, hash } = host.parse().map_err(|_| err(INVALID))? else {
            return Err(err(INVALID));
        };
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &salt);
        return Ok(hmac::verify(&key, address.as_bytes(), &hash).is_ok());
    }
    let mut positive = false;
    for item in host.split(',') {
        let pat = item.strip_prefix('!').unwrap_or(item);
        if glob(pat.as_bytes(), address.as_bytes()) {
            if pat != item {
                return Ok(false);
            }
            positive = true;
        }
    }
    Ok(positive)
}

// 迭代匹配已知主机中的星号和问号，方括号按端口表示法逐字匹配。
fn glob(pattern: &[u8], name: &[u8]) -> bool {
    let (mut i, mut j, mut star) = (0, 0, None);
    while j < name.len() {
        if pattern.get(i) == Some(&b'*') {
            i += 1;
            star = Some((i, j));
        } else if pattern.get(i).is_some_and(|b| *b == b'?' || b.eq_ignore_ascii_case(&name[j])) {
            i += 1;
            j += 1;
        } else if let Some((after, from)) = star {
            i = after;
            j = from + 1;
            star = Some((i, j));
        } else {
            return false;
        }
    }
    pattern[i..].iter().all(|b| *b == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey, key::safe_rng};
    use std::sync::Arc;

    fn public() -> PublicKey {
        PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap().public_key().clone()
    }

    #[test]
    fn port_hash_and_negation_are_observed() {
        assert!(matches_host("!db.*,*.TEST,secure", "web.test").unwrap());
        assert!(!matches_host("*.test,!db.????", "db.test").unwrap());
        assert!(matches_host("[*.test]:2222", "[db.test]:2222").unwrap());
        assert!(!matches_host("db.test", "[db.test]:2222").unwrap());
        // OpenSSH 已知主机格式样例（与 russh 测试使用相同的 example.com 记录）。
        let hash = "|1|O33ESRMWPVkMYIwJ1Uw+n877jTo=|nuuC5vEqXlEZ/8BXQR7m619W6Ak=";
        assert!(matches_host(hash, "example.com").unwrap());
        assert!(!matches_host(hash, "[example.com]:2200").unwrap());
    }

    #[test]
    fn known_key_changed_key_revocation_and_invalid_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        let mut host = HostCheck { dir: dir.path().to_owned(), address: "db.test".into(), trust: None };
        let key = public();
        let other = public();
        let line = key.to_openssh().unwrap();
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        assert_eq!(host.verify(&key).unwrap_err().untrusted_fingerprint().unwrap(), fp);
        assert!(!path.exists());
        host.trust = Some(fp);
        assert_eq!(host.verify(&other).unwrap_err().0, CHANGED);
        assert!(!path.exists());
        fs::write(&path, "# keep without newline").unwrap();
        host.verify(&key).unwrap();
        host.trust = None;
        host.verify(&key).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("# keep without newline\ndb.test {line}\n"));
        host.trust = Some(other.fingerprint(HashAlg::Sha256).to_string());
        assert_eq!(host.verify(&other).unwrap_err().0, CHANGED);
        host.trust = None;
        fs::write(&path, format!("db.test\t{line} another comment\n@revoked\t*.test {line}\n")).unwrap();
        assert_eq!(host.verify(&key).unwrap_err().0, REVOKED);
        fs::write(&path, format!("@cert-authority *.test {line}\n")).unwrap();
        assert!(host.verify(&key).unwrap_err().untrusted_fingerprint().is_none());
        fs::write(&path, "db.test invalid").unwrap();
        assert_eq!(host.verify(&key).unwrap_err().0, INVALID);
    }

    #[test]
    fn concurrent_approvals_do_not_duplicate_or_clobber_records() {
        let dir = tempfile::tempdir().unwrap();
        let key = Arc::new(public());
        std::thread::scope(|scope| {
            for i in 0..16 {
                let key = key.clone();
                let host = HostCheck {
                    dir: dir.path().to_owned(),
                    address: format!("[example.test]:{}", 2200 + i % 4),
                    trust: Some(key.fingerprint(HashAlg::Sha256).to_string()),
                };
                scope.spawn(move || host.verify(&key).unwrap());
            }
        });
        let text = fs::read_to_string(dir.path().join("known_hosts")).unwrap();
        assert_eq!(text.lines().count(), 4);
        for i in 0..4 {
            assert!(text.contains(&format!("[example.test]:{} ", 2200 + i)));
        }
    }
}
