//! 本机 SSH 密钥。扫描只看指定目录，不递归，不启动外部进程，不缓存口令。
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey, decode_secret_key, key::safe_rng, ssh_key::LineEnding};
mod removal;
pub use removal::LocalRemoval;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Clone, Debug)]
pub struct KeyInfo {
    pub path: PathBuf,
    pub algorithm: String,
    pub fingerprint: String,
    pub encrypted: bool,
    pub public_only: bool,
    pub comment: String,
}

const NEED_PASSWORD: &str = "此私钥已加密，请输入私钥口令。";
const BAD_PASSWORD: &str = "私钥口令不正确，或密钥文件已损坏。";
const BAD_KEY: &str = "无法识别私钥，文件已损坏或格式不受支持。";
const PUBLIC_ONLY: &str = "这是公钥文件，登录需要对应的私钥。";

fn is_pub(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("pub"))
}

fn rank(path: &Path) -> u8 {
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    match name.as_str() {
        n if ["relay_", "relay-", "id_relay_", "id_relay-"].iter().any(|p| n.starts_with(p)) => 0,
        "id_ed25519" => 1,
        "id_ecdsa" => 2,
        "id_rsa" => 3,
        _ => 4,
    }
}

/// 优先列出 Relay 专用私钥，然后是 OpenSSH 默认私钥、自定义密钥和独立公钥。
/// 不跟随目录中的符号链接，也不对无关文件（配置、known_hosts 等）逐一尝试解码。
pub fn discover(dir: &Path) -> Vec<KeyInfo> {
    let Ok(entries) = fs::read_dir(dir) else { return Vec::new() };
    let files: BTreeSet<_> =
        entries.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_file())).map(|e| e.path()).collect();
    let mut keys = Vec::new();
    for path in &files {
        if is_pub(path) {
            let private = path.with_extension("");
            if files.contains(&private)
                && !is_pub(&private)
                && let Ok(key) = inspect(&private)
            {
                keys.push(key);
                continue;
            }
        } else if rank(path) == 4 || files.contains(&path.with_added_extension("pub")) {
            continue;
        }
        if let Ok(key) = inspect(path) {
            keys.push(key);
        }
    }
    keys.sort_by_cached_key(|k| (k.public_only, rank(&k.path), k.path.clone()));
    keys.dedup_by(|a, b| a.path == b.path);
    keys
}

fn read_key(path: &Path) -> Result<Zeroizing<String>, String> {
    const LIMIT: u64 = 1 << 20;
    let error = |e: io::Error| format!("无法读取密钥文件 {}，{e}", path.display());
    let meta = fs::metadata(path).map_err(error)?;
    if !meta.is_file() || meta.len() > LIMIT {
        return Err("请选择不超过 1 MiB 的普通密钥文件。".into());
    }
    let mut text = Zeroizing::new(String::with_capacity(meta.len() as usize));
    File::open(path).map_err(error)?.take(LIMIT + 1).read_to_string(&mut text).map_err(error)?;
    if text.len() as u64 > LIMIT {
        return Err("密钥文件过大。".into());
    }
    Ok(text)
}

fn read_public(path: &Path) -> Result<PublicKey, String> {
    let text = read_key(path)?;
    let mut lines = text.lines().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('#'));
    let line = lines.next().ok_or("公钥文件为空。")?;
    if lines.next().is_some() {
        return Err("请选择只包含一条公钥的文件。".into());
    }
    PublicKey::from_openssh(line).map_err(|_| "无法识别 OpenSSH 公钥。".into())
}

// 私钥内的备注可以是任意字节，不能让换行或控制字符变成额外的授权记录。
fn comment(key: &PublicKey) -> String {
    String::from_utf8_lossy(key.comment().as_bytes())
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}

fn info(path: &Path, key: &PublicKey, encrypted: bool, public_only: bool) -> KeyInfo {
    let algorithm = match key.algorithm() {
        Algorithm::Ed25519 => "Ed25519".into(),
        Algorithm::Ecdsa { curve } => format!("ECDSA ({curve})"),
        Algorithm::Rsa { .. } => "RSA".into(),
        other => other.to_string(),
    };
    KeyInfo {
        path: path.to_owned(),
        algorithm,
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        encrypted,
        public_only,
        comment: comment(key),
    }
}

fn legacy_encrypted(text: &str) -> bool {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    let second = lines.next().unwrap_or_default();
    match first {
        "-----BEGIN ENCRYPTED PRIVATE KEY-----" => {
            !second.is_empty() && text.ends_with("-----END ENCRYPTED PRIVATE KEY-----")
        }
        "-----BEGIN RSA PRIVATE KEY-----" | "-----BEGIN EC PRIVATE KEY-----" => second == "Proc-Type: 4,ENCRYPTED",
        n if n.starts_with("PuTTY-User-Key-File-") => {
            second.starts_with("Encryption: ") && second != "Encryption: none"
        }
        _ => false,
    }
}

/// 用户明确选择的文件可位于 SSH 目录以外。OpenSSH 即使加密也能读取公钥头。
pub fn inspect(path: &Path) -> Result<KeyInfo, String> {
    if is_pub(path) {
        return Ok(info(path, &read_public(path)?, false, true));
    }
    let text = read_key(path)?;
    let text = text.trim();
    let key = if text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        PrivateKey::from_openssh(text).map_err(|_| BAD_KEY)?
    } else if legacy_encrypted(text) {
        // PKCS#8 等格式没有可验证的明文公钥。不能把旁边的 .pub 当作它的指纹。
        return Ok(KeyInfo {
            path: path.to_owned(),
            algorithm: "加密私钥".into(),
            fingerprint: String::new(),
            encrypted: true,
            public_only: false,
            comment: String::new(),
        });
    } else {
        decode_secret_key(text, None).map_err(|_| BAD_KEY)?
    };
    Ok(info(path, key.public_key(), key.is_encrypted(), false))
}

/// 只为当前操作解锁。不将口令交给命令行、日志或配置文件。
pub fn unlock(path: &Path, passphrase: Option<&str>) -> Result<PrivateKey, String> {
    if is_pub(path) {
        return Err(PUBLIC_ONLY.into());
    }
    let text = read_key(path)?;
    let text = text.trim();
    let passphrase = passphrase.filter(|p| !p.is_empty());
    if text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        let key = PrivateKey::from_openssh(text).map_err(|_| BAD_KEY)?;
        if key.is_encrypted() {
            return key.decrypt(passphrase.ok_or(NEED_PASSWORD)?).map_err(|_| BAD_PASSWORD.into());
        }
        return Ok(key);
    }
    if legacy_encrypted(text) {
        decode_secret_key(text, Some(passphrase.ok_or(NEED_PASSWORD)?)).map_err(|_| BAD_PASSWORD.into())
    } else {
        decode_secret_key(text, None).map_err(|_| BAD_KEY.into())
    }
}

/// 只取 OpenSSH 文件自身的公钥头，不依赖同名 .pub。签名时另外核对指纹。
pub fn public_header(path: &Path) -> Result<String, String> {
    if is_pub(path) {
        return public_text(read_public(path)?);
    }
    let text = read_key(path)?;
    let key = PrivateKey::from_openssh(text.trim()).map_err(|_| BAD_KEY)?;
    public_text(key.public_key().clone())
}

fn public_text(mut key: PublicKey) -> Result<String, String> {
    key.set_comment(comment(&key));
    key.to_openssh().map_err(|_| "公钥编码失败。".into())
}

/// 明确选择 .pub 时可查看独立公钥。选择私钥时只从解锁后的私钥派生，
/// 不信任同名 .pub，即使同名文件已被替换，也不会误部署别人的公钥。
pub fn public_line(path: &Path, passphrase: Option<&str>) -> Result<String, String> {
    if is_pub(path) {
        return public_text(read_public(path)?);
    }
    public_text(unlock(path, passphrase)?.public_key().clone())
}

pub fn export_public(path: &Path, passphrase: Option<&str>) -> Result<PathBuf, String> {
    if is_pub(path) {
        return Err("所选文件已经是公钥。".into());
    }
    let line = public_line(path, passphrase)?;
    let dest = path.with_added_extension("pub");
    create_new(&dest, false, |file| save(file, format!("{line}\n").as_bytes()))?;
    Ok(dest)
}

fn ensure_dir(dir: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.recursive(true).create(dir).map_err(|e| format!("创建 SSH 目录失败，{e}"))
}

fn linked(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    meta.is_symlink()
}

/// OpenSSH 终端可通过 -i 指定 Agent 中私钥对应的公钥。缓存文件只含公钥，
/// 文件名只取自重新计算的指纹，和外部输入的备注、路径或指纹字符串无关。
pub fn agent_identity(dir: &Path, line: &str, fingerprint: &str) -> Result<PathBuf, String> {
    let line = line.trim();
    if line.len() > 1 << 20 || line.contains(['\r', '\n', '\0']) {
        return Err("SSH Agent 必须提供一条有效的公钥。".into());
    }
    let mut key = PublicKey::from_openssh(line).map_err(|_| "无法识别 SSH Agent 公钥。")?;
    let digest = key.fingerprint(HashAlg::Sha256);
    if digest.to_string() != fingerprint {
        return Err("SSH Agent 公钥与所选指纹不匹配。".into());
    }
    key.set_comment("");
    let canonical = public_text(key)?;
    let mut name = String::from("sha256-");
    for byte in digest.as_bytes() {
        write!(&mut name, "{byte:02x}").expect("writing to String");
    }
    let cache = dir.join("relay-agent");
    ensure_dir(&cache)?;
    if !fs::symlink_metadata(&cache).is_ok_and(|m| m.is_dir() && !linked(&m)) {
        return Err("SSH Agent 公钥目录无效，不能使用链接或重定向目录。".into());
    }
    let path = cache.join(name).with_extension("pub");
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.is_file() || linked(&meta) || read_key(&path)?.trim_end() != canonical {
                return Err("已有 SSH Agent 公钥文件不匹配，未覆盖原文件。".into());
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            create_new(&path, false, |file| save(file, format!("{canonical}\n").as_bytes()))?;
        }
        Err(e) => return Err(format!("检查 SSH Agent 公钥文件失败，{e}")),
    }
    Ok(path)
}

fn valid_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let stem = name.split('.').next().unwrap_or_default();
    !stem.is_empty()
        && !name.ends_with('.')
        && !name.ends_with(".pub")
        && name.chars().all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && !matches!(
            stem,
            "con"
                | "prn"
                | "aux"
                | "nul"
                | "config"
                | "authorized_keys"
                | "authorized_keys2"
                | "known_hosts"
                | "known_hosts2"
                | "environment"
                | "rc"
        )
        && !(stem.len() == 4
            && (stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.as_bytes()[3].is_ascii_digit())
        && !matches!(name.as_str(), "relay.json" | "tunnel_manager.json" | "relay-agent")
}

/// 生成和轮换都使用新文件名。任何一方已存在时均不覆盖。
pub fn generate(dir: &Path, name: &str, passphrase: Option<&str>) -> Result<KeyInfo, String> {
    if !valid_name(name) {
        return Err("请输入有效的密钥文件名，不要包含目录、保留名称或 .pub 后缀。".into());
    }
    let path = dir.join(name);
    let public_path = path.with_added_extension("pub");
    ensure_dir(dir)?;

    let mut rng = safe_rng();
    let mut key = PrivateKey::random(&mut rng, Algorithm::Ed25519).map_err(|_| "生成 Ed25519 密钥失败。")?;
    key.set_comment(format!("Relay {name}"));
    let public = public_text(key.public_key().clone())?;
    let passphrase = passphrase.filter(|p| !p.is_empty());
    let result = info(&path, key.public_key(), passphrase.is_some(), false);
    if let Some(pass) = passphrase {
        key = key.encrypt(&mut rng, pass).map_err(|_| "加密私钥失败，未写入文件。")?;
    }
    let pem = key.to_openssh(LineEnding::LF).map_err(|_| "私钥编码失败。")?;
    // 先独占创建两个空文件，权限设置成功后才写入密钥。
    create_new(&path, true, |private| {
        create_new(&public_path, false, |file| {
            save(private, pem.as_bytes())?;
            save(file, format!("{public}\n").as_bytes())
        })
    })?;
    Ok(result)
}

fn save(file: &mut File, bytes: &[u8]) -> Result<(), String> {
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|e| format!("保存密钥失败，{e}"))
}

fn create_new(path: &Path, private: bool, write: impl FnOnce(&mut File) -> Result<(), String>) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, if private { 0o600 } else { 0o644 });
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::{
            Foundation::GENERIC_WRITE,
            Storage::FileSystem::{READ_CONTROL, WRITE_DAC},
        };
        options.share_mode(0);
        if private {
            options.access_mode(GENERIC_WRITE | WRITE_DAC | READ_CONTROL);
        }
    }
    let mut file = options.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!("{} 已存在，请使用新的文件名。", path.display())
        } else {
            format!("无法创建 {}，{e}", path.display())
        }
    })?;
    let result = (|| {
        #[cfg(windows)]
        if private {
            protect_private(&file).map_err(|e| format!("无法限制私钥访问权限，未写入密钥。{e}"))?;
        }
        write(&mut file)
    })();
    drop(file);
    if result.is_err() {
        // 只清理本次 create_new 独占创建的文件。
        let _ = fs::remove_file(path);
    }
    result
}

/// 对仍为空、禁止共享的文件句柄设置受保护 DACL。仅授予当前用户访问权，
/// 不继承父目录权限。文件系统不支持 ACL 时停止，不回退到宽松权限。
#[cfg(windows)]
fn protect_private(file: &File) -> io::Result<()> {
    use std::mem::size_of_val;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, AddAccessAllowedAce,
            Authorization::{GetSecurityInfo, SE_FILE_OBJECT, SetSecurityInfo},
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl, GetTokenInformation,
            InitializeAcl, PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::FILE_ALL_ACCESS,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    let handle = file.as_raw_handle();
    // SAFETY: 句柄由 File / OwnedHandle 保持有效。两个缓冲区按指针宽度对齐，
    // 足以容纳 TOKEN_USER 及 SID、一个 ACL 及单条 ACE。各 API 调用均传入实际字节数。
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        let mut user = [0usize; 32];
        let mut needed = 0;
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut needed,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut buffer = [0u32; 32];
        let acl = buffer.as_mut_ptr().cast::<ACL>();
        if InitializeAcl(acl, size_of_val(&buffer) as u32, ACL_REVISION) == 0
            || AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, sid) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let code = SetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null(),
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        // 有的文件系统会忽略 ACL 设置却返回成功，写入前从原句柄回读实际权限。
        let (mut actual, mut descriptor, mut ace) = (null_mut(), null_mut(), null_mut());
        let code = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut actual,
            null_mut(),
            &mut descriptor,
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let (mut control, mut revision) = (0, 0);
        let secure = !descriptor.is_null()
            && !actual.is_null()
            && GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) != 0
            && control & SE_DACL_PROTECTED != 0
            && (*actual).AceCount == 1
            && GetAce(actual, 0, &mut ace) != 0
            && !ace.is_null()
            && (*ace.cast::<ACE_HEADER>()).AceType == 0
            && {
                let entry = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                entry.Mask == FILE_ALL_ACCESS
                    && EqualSid(sid, std::ptr::addr_of!(entry.SidStart).cast_mut().cast()) != 0
            };
        LocalFree(descriptor);
        if !secure {
            return Err(io::Error::other("未能确认仅当前用户可以访问此文件。"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn agent_identity_verifies_fingerprint_and_reuses_only_a_matching_public_file() {
        let temp = tempdir().unwrap();
        let dir = temp.path().join("ssh");
        let private = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let line = private.public_key().to_openssh().unwrap();
        let fp = private.fingerprint(HashAlg::Sha256).to_string();
        assert!(agent_identity(&dir, &line, "../untrusted").is_err());
        assert!(agent_identity(&dir, &format!("{line}\n{line}"), &fp).is_err());
        assert!(agent_identity(&dir, "not a public key", &fp).is_err());
        assert!(!dir.exists());
        let path = agent_identity(&dir, &format!("{line} ../comment"), &fp).unwrap();
        assert_eq!(path.parent(), Some(dir.join("relay-agent").as_path()));
        assert!(is_pub(&path));
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{line}\n"));
        assert_eq!(agent_identity(&dir, &line, &fp).unwrap(), path);
        assert_eq!(inspect(&path).unwrap().fingerprint, fp);
        assert!(discover(&dir).is_empty());
        let different = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let other = different.public_key().to_openssh().unwrap();
        assert!(agent_identity(&dir, &other, &fp).is_err());
        fs::write(&path, &other).unwrap();
        assert!(agent_identity(&dir, &line, &fp).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), other);
    }

    #[test]
    fn generate_export_rotate_and_keep_existing_files() {
        let temp = tempdir().unwrap();
        let dir = temp.path().join("ssh");
        assert!(discover(&dir).is_empty());
        assert!(!dir.exists());
        let first = generate(&dir, "relay_work.v1", None).unwrap();
        assert_eq!(first.algorithm, "Ed25519");
        assert!(first.fingerprint.starts_with("SHA256:"));
        assert!(!first.encrypted && !first.public_only);
        let line = public_line(&first.path, None).unwrap();
        let public = dir.join("relay_work.v1.pub");
        assert_eq!(public_line(&public, None).unwrap(), line);
        assert!(inspect(&public).unwrap().public_only);
        assert_eq!(inspect(&public).unwrap().fingerprint, first.fingerprint);
        assert!(unlock(&public, None).is_err());
        assert!(export_public(&first.path, None).is_err());
        assert!(generate(&dir, "relay_work.v1", None).is_err());
        fs::remove_file(&public).unwrap();
        assert_eq!(discover(&dir)[0].fingerprint, first.fingerprint);
        assert_eq!(export_public(&first.path, None).unwrap(), public);
        assert_eq!(fs::read_to_string(&public).unwrap(), format!("{line}\n"));

        let next = generate(&dir, "relay_work.v2", None).unwrap();
        assert_ne!(next.fingerprint, first.fingerprint);
        let other = public_line(&next.path, None).unwrap();
        fs::write(&public, &other).unwrap();
        assert_eq!(public_line(&first.path, None).unwrap(), line);
        assert_eq!(inspect(&first.path).unwrap().fingerprint, first.fingerprint);
        assert!(export_public(&first.path, None).is_err());
        assert_eq!(fs::read_to_string(&public).unwrap(), other);
        fs::remove_file(&first.path).unwrap();
        assert!(generate(&dir, "relay_work.v1", None).is_err());
        assert!(!first.path.exists());
        assert_eq!(fs::read_to_string(&public).unwrap(), other);
        assert!(discover(&dir).last().unwrap().public_only);
    }

    #[test]
    fn encrypted_openssh_needs_a_correct_passphrase_even_with_public_file() {
        let temp = tempdir().unwrap();
        let pass = "测试口令 with spaces";
        let key = generate(temp.path(), "relay_locked", Some(pass)).unwrap();
        let scan = inspect(&key.path).unwrap();
        assert!(scan.encrypted && !scan.public_only);
        assert_eq!(scan.fingerprint, key.fingerprint);
        assert_eq!(public_line(&key.path, None).unwrap_err(), NEED_PASSWORD);
        assert_eq!(public_line(&key.path, Some("incorrect")).unwrap_err(), BAD_PASSWORD);
        let public = key.path.with_added_extension("pub");
        let line = fs::read_to_string(&public).unwrap();
        fs::remove_file(&public).unwrap();
        assert_eq!(inspect(&key.path).unwrap().fingerprint, key.fingerprint);
        assert_eq!(public_line(&key.path, Some(pass)).unwrap(), line.trim());
    }

    #[test]
    fn discover_only_candidates_and_inspect_explicit_files() {
        let temp = tempdir().unwrap();
        let dir = temp.path();
        for name in ["aaa", "id_rsa", "id_ecdsa", "id_ed25519", "relay_local"] {
            generate(dir, name, None).unwrap();
        }
        fs::remove_file(dir.join("id_ecdsa.pub")).unwrap();
        fs::copy(dir.join("aaa"), dir.join("unrelated")).unwrap();
        fs::copy(dir.join("aaa.pub"), dir.join("only.pub")).unwrap();
        fs::write(dir.join("only"), "bad private file").unwrap();
        fs::write(dir.join("relay_bad"), "invalid").unwrap();
        let outside = generate(&dir.join("nested"), "custom", None).unwrap();
        let keys = discover(dir);
        let names: Vec<_> = keys.iter().map(|k| k.path.file_name().unwrap().to_str().unwrap()).collect();
        assert_eq!(names, ["relay_local", "id_ed25519", "id_ecdsa", "id_rsa", "aaa", "only.pub"]);
        assert!(keys.last().unwrap().public_only);
        assert_eq!(inspect(&outside.path).unwrap().fingerprint, outside.fingerprint);
        assert!(inspect(&dir.join("only")).is_err());
        assert!(inspect(&dir.join("missing")).is_err());
        assert!(inspect(dir).is_err());
    }

    #[test]
    fn rejects_invalid_names_and_multiple_public_keys() {
        let temp = tempdir().unwrap();
        let dir = temp.path().join("ssh");
        for name in [
            "",
            ".",
            "..",
            "../evil",
            "a/b",
            r"c:\key",
            "foo:bar",
            "new.PUB",
            "config",
            "authorized_keys",
            "NUL",
            "COM1.foo",
            "name.",
            "relay.json",
        ] {
            assert!(generate(&dir, name, None).is_err(), "invalid name {name}");
        }
        assert!(!dir.exists());
        let key = generate(&dir, "relay_中文", None).unwrap();
        let line = public_line(&key.path, None).unwrap();
        let path = dir.join("extra.pub");
        fs::write(&path, format!("{line}\n{line}")).unwrap();
        assert!(public_line(&path, None).is_err());
        let mut public = read_public(&key.path.with_added_extension("pub")).unwrap();
        public.set_comment("comment\r\nanother record\0");
        let canonical = public_text(public).unwrap();
        assert!(!canonical.chars().any(char::is_control));
    }

    #[cfg(unix)]
    #[test]
    fn generated_permissions_and_no_symlink_following() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let temp = tempdir().unwrap();
        let dir = temp.path().join("ssh");
        let key = generate(&dir, "relay_local", None).unwrap();
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o077, 0);
        assert_eq!(fs::metadata(&key.path).unwrap().permissions().mode() & 0o077, 0);
        symlink(&key.path, dir.join("relay_other")).unwrap();
        assert_eq!(discover(&dir).len(), 1);
        assert!(generate(&dir, "relay_other", None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn generated_private_file_has_a_single_protected_acl_entry() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Security::{
            DACL_SECURITY_INFORMATION, GetFileSecurityW, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
            SE_DACL_PROTECTED,
        };
        let temp = tempdir().unwrap();
        let key = generate(temp.path(), "relay_acl", None).unwrap();
        let path: Vec<_> = key.path.as_os_str().encode_wide().chain([0]).collect();
        let mut buffer = [0usize; 128];
        let descriptor = buffer.as_mut_ptr().cast();
        let mut acl = std::ptr::null_mut();
        let (mut size, mut control, mut rev, mut present, mut defaulted) = (0, 0, 0, 0, 0);
        // SAFETY: 仅查询测试目录下刚生成的密钥，描述符在读取 ACL 期间一直有效。
        unsafe {
            assert_ne!(
                GetFileSecurityW(
                    path.as_ptr(),
                    DACL_SECURITY_INFORMATION,
                    descriptor,
                    std::mem::size_of_val(&buffer) as u32,
                    &mut size
                ),
                0
            );
            assert_ne!(GetSecurityDescriptorControl(descriptor, &mut control, &mut rev), 0);
            assert_ne!(control & SE_DACL_PROTECTED, 0);
            assert_ne!(GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted), 0);
            assert!(present != 0 && !acl.is_null());
            assert_eq!((*acl).AceCount, 1);
        }
    }
}
