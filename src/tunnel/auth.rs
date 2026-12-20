//! 每个连接只使用指定的登录方式。仅旧版「自动」配置依次尝试默认密钥。
use super::{AUTH_DENIED, Client, Handle, TIMEOUT, TunnelError, err};
use russh::keys::{
    Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey,
    agent::{
        AgentIdentity,
        client::{AgentClient, AgentStream},
    },
};
use std::{path::PathBuf, sync::Arc};
use tokio::time::timeout;
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone)]
pub enum Auth {
    Password(String),
    File { path: PathBuf, passphrase: Option<String> },
    PinnedFile { path: PathBuf, passphrase: Option<String>, fingerprint: String },
    Agent { fingerprint: String },
    Auto,
}

impl Zeroize for Auth {
    fn zeroize(&mut self) {
        match self {
            Self::Password(secret) => secret.zeroize(),
            Self::File { passphrase, .. } | Self::PinnedFile { passphrase, .. } => passphrase.zeroize(),
            Self::Agent { .. } | Self::Auto => {}
        }
    }
}

impl Drop for Auth {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone)]
pub struct Access {
    pub dir: PathBuf,
    pub auth: Auth,
    /// 仅供前台确认后的这一次握手使用，不能持久化为跳过检查的选项。
    pub trust: Option<String>,
}

pub(super) type Agent = AgentClient<Box<dyn AgentStream + Send + Unpin>>;

async fn agent() -> Result<Agent, TunnelError> {
    if std::env::var_os("RELAY_SSH_DIR").is_some() || std::env::var_os("RELAY_DEMO").is_some() {
        return Err(err("认证失败，当前模式不访问系统 SSH Agent"));
    }
    #[cfg(windows)]
    if matches!(super::windows_agent::agent_service(), super::windows_agent::ServiceState::Running(_)) {
        return super::windows_agent::verified_client().await;
    }
    #[cfg(windows)]
    let result = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await;
    #[cfg(unix)]
    let result = AgentClient::connect_env().await;
    result.map(|a| a.dynamic()).map_err(|_| err("认证失败，无法连接 OpenSSH Agent，请检查服务"))
}

async fn identities(agent: &mut Agent) -> Result<Vec<PublicKey>, TunnelError> {
    let keys = agent.request_identities().await.map_err(|_| err("认证失败，无法读取 SSH Agent 公钥"))?;
    Ok(keys
        .into_iter()
        .filter_map(|item| match item {
            AgentIdentity::PublicKey { mut key, comment } => {
                let label: String = comment
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .chars()
                    .filter(|ch| !ch.is_control())
                    .take(128)
                    .collect();
                key.set_comment(label);
                Some(key)
            }
            // 证书不能降格成无约束的裸公钥。
            AgentIdentity::Certificate { .. } => None,
        })
        .collect())
}

async fn agent_identity(client: &mut Agent, expected: &str) -> Result<PublicKey, TunnelError> {
    identities(client)
        .await?
        .into_iter()
        .find(|key| fingerprint(key) == expected)
        .ok_or_else(|| err("认证失败，SSH Agent 中没有所选密钥"))
}

pub async fn agent_keys() -> Result<Vec<(String, String)>, TunnelError> {
    timeout(TIMEOUT, async {
        let mut client = agent().await?;
        identities(&mut client)
            .await?
            .into_iter()
            .map(|key| {
                let line = key.to_openssh().map_err(|_| err("SSH Agent 公钥无法解析"))?;
                Ok((line, fingerprint(&key)))
            })
            .collect()
    })
    .await
    .map_err(|_| err("连接 SSH Agent 超时"))?
}

/// 返回 true 表示刚加入，false 表示已存在。写入后重新枚举核对指纹。
#[cfg(windows)]
pub async fn add_to_agent(key: &PrivateKey, expected: &str) -> Result<bool, TunnelError> {
    if std::env::var_os("RELAY_SSH_DIR").is_some() || std::env::var_os("RELAY_DEMO").is_some() {
        return Err(err("当前模式不允许向系统 Agent 添加密钥。"));
    }
    timeout(TIMEOUT, async {
        let mut client = super::windows_agent::verified_client().await?;
        add_verified(&mut client, key, expected).await
    })
    .await
    .map_err(|_| err("Agent 等待超时，请刷新查看添加结果。"))?
}

#[cfg(any(windows, test))]
async fn add_verified(client: &mut Agent, key: &PrivateKey, expected: &str) -> Result<bool, TunnelError> {
    if key.is_encrypted() || expected.is_empty() || fingerprint(key.public_key()) != expected {
        return Err(err("私钥未解锁或指纹已变化，请重新选择。"));
    }
    if identities(client).await?.iter().any(|k| fingerprint(k) == expected) {
        return Ok(false);
    }
    client.add_identity(key, &[]).await.map_err(|_| err("SSH Agent 拒绝添加，请检查密钥格式和服务状态。"))?;
    if !identities(client).await?.iter().any(|k| fingerprint(k) == expected) {
        return Err(err("未在 SSH Agent 中找到新密钥，请刷新核对。"));
    }
    Ok(true)
}

pub(super) fn fingerprint(key: &PublicKey) -> String {
    key.fingerprint(HashAlg::Sha256).to_string()
}

async fn load(path: PathBuf, phrase: Option<&str>) -> Result<PrivateKey, TunnelError> {
    let passphrase = phrase.map(|s| Zeroizing::new(s.to_string()));
    tokio::task::spawn_blocking(move || {
        crate::keyring::unlock(&path, passphrase.as_ref().map(|p| p.as_str()))
            .map_err(|e| err(&format!("认证失败，{e}")))
    })
    .await
    .map_err(|_| err("认证失败，私钥读取中断"))?
}

async fn rsa_hash(handle: &Handle<Client>, key: &PublicKey) -> Result<Option<HashAlg>, TunnelError> {
    if !matches!(key.algorithm(), Algorithm::Rsa { .. }) {
        return Ok(None);
    }
    match handle.best_supported_rsa_hash().await? {
        Some(None) => Err(err("认证失败，服务器不支持 RSA SHA-2 签名")),
        Some(hash) => Ok(hash),
        None => Ok(Some(HashAlg::Sha256)),
    }
}

pub(super) const DENIED_KEY: &str = "认证失败，服务器未接受此公钥";
const MISMATCH: &str = "认证失败，所选公钥与登录密钥不匹配";

fn key_result(result: russh::client::AuthResult) -> Result<(), TunnelError> {
    use russh::client::AuthResult;
    match result {
        AuthResult::Success => Ok(()),
        AuthResult::Failure { partial_success: true, .. } => Err(err("认证失败，服务器还需要额外验证")),
        AuthResult::Failure { remaining_methods, .. } if !remaining_methods.contains(&russh::MethodKind::PublicKey) => {
            Err(err("认证失败，服务器不允许公钥登录或连接已关闭"))
        }
        _ => Err(err(DENIED_KEY)),
    }
}

async fn sign_file(
    handle: &mut Handle<Client>,
    user: &str,
    key: PrivateKey,
    expected: Option<&str>,
) -> Result<PublicKey, TunnelError> {
    let public = key.public_key().clone();
    if expected.is_some_and(|fp| fp != fingerprint(&public)) {
        return Err(err(MISMATCH));
    }
    let hash = rsa_hash(handle, &public).await?;
    let identity = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
    key_result(handle.authenticate_publickey(user, identity).await?)?;
    Ok(public)
}

/// 只移除明确选择且在 Agent 中再次核实过的公钥。绝不使用 remove_all。
pub async fn remove_from_agent(expected: &str) -> Result<bool, TunnelError> {
    if expected.is_empty() || std::env::var_os("RELAY_SSH_DIR").is_some() || std::env::var_os("RELAY_DEMO").is_some() {
        return Err(err("无法在当前模式下移除 SSH Agent 密钥。"));
    }
    timeout(TIMEOUT, async {
        #[cfg(windows)]
        let mut client = super::windows_agent::verified_client().await?;
        #[cfg(not(windows))]
        let mut client = agent().await?;
        remove_verified(&mut client, expected).await
    })
    .await
    .map_err(|_| err("Agent 超时，请刷新后检查移除结果。"))?
}

async fn remove_verified(client: &mut Agent, expected: &str) -> Result<bool, TunnelError> {
    let Some(key) = identities(client).await?.into_iter().find(|key| fingerprint(key) == expected) else {
        return Ok(false);
    };
    client.remove_identity(&key).await.map_err(|_| err("SSH Agent 拒绝移除该密钥。"))?;
    if identities(client).await?.iter().any(|key| fingerprint(key) == expected) {
        return Err(err("SSH Agent 中仍有此密钥，请刷新后检查。"));
    }
    Ok(true)
}

async fn agent_for(handle: &Handle<Client>, dir: &std::path::Path, fp: &str) -> Option<(Agent, PublicKey)> {
    // 隔离的配置和测试不能访问真实账户的 Agent。只限制查找时间，不缩短签名确认时间。
    if fp.is_empty() || !dirs::home_dir().is_some_and(|h| h.join(".ssh") == dir) {
        return None;
    }
    timeout(std::time::Duration::from_millis(1400), async {
        let mut client = agent().await.ok()?;
        if let Some(binding) = handle.agent_session_binding() {
            let _ = client.bind_session(binding, false).await;
        }
        let key = agent_identity(&mut client, fp).await.ok()?;
        Some((client, key))
    })
    .await
    .ok()
    .flatten()
}

async fn sign_agent(
    handle: &mut Handle<Client>,
    user: &str,
    mut client: Agent,
    key: PublicKey,
) -> Result<PublicKey, TunnelError> {
    let hash = rsa_hash(handle, &key).await?;
    let result = handle
        .authenticate_publickey_with(user, key.clone(), hash, &mut client)
        .await
        .map_err(|_| err("认证失败，SSH Agent 未同意签名或连接已中断"))?;
    key_result(result)?;
    Ok(key)
}

async fn prefer_agent(
    handle: &mut Handle<Client>,
    user: &str,
    dir: &std::path::Path,
    path: &std::path::Path,
    passphrase: Option<&str>,
    pin: Option<&str>,
) -> Result<PublicKey, TunnelError> {
    // 每次认证重新核对 Agent，不复用打开管理窗口时的状态。
    // 已绑定指纹时，Agent 可用便不读取或解锁本地文件。
    let mut file_info = None;
    if pin.is_none() {
        file_info = crate::keyring::inspect(path).ok();
    }
    let fp = pin.or_else(|| file_info.as_ref().map(|f| f.fingerprint.as_str())).filter(|s| !s.is_empty());
    if let Some(expected) = fp
        && let Some((client, key)) = agent_for(handle, dir, expected).await
    {
        // 同一公钥被服务器拒绝、用户拒绝签名或需要第二因素时，不以文件绕开。
        return sign_agent(handle, user, client, key).await;
    }
    if passphrase.is_none() {
        let info = file_info.or_else(|| crate::keyring::inspect(path).ok());
        if let Some(info) = info {
            if let Some(expected) = pin
                && !info.fingerprint.is_empty()
                && info.fingerprint != expected
            {
                return Err(err(MISMATCH));
            }
            if info.encrypted {
                return Err(err(&format!("{}{}", super::UNLOCK_NEEDED, pin.unwrap_or(&info.fingerprint))));
            }
        }
    }
    let key = load(path.to_owned(), passphrase).await?;
    sign_file(handle, user, key, pin).await
}

pub(super) async fn authenticate(
    handle: &mut Handle<Client>,
    user: &str,
    access: &Access,
    expected: Option<&str>,
) -> Result<Option<PublicKey>, TunnelError> {
    if expected.is_some() && matches!(access.auth, Auth::Password(_) | Auth::Auto) {
        return Err(err(MISMATCH));
    }
    match &access.auth {
        Auth::Password(password) => {
            if password.is_empty() || !handle.authenticate_password(user, password).await?.success() {
                return Err(err(AUTH_DENIED));
            }
            Ok(None)
        }
        Auth::File { path, passphrase } | Auth::PinnedFile { path, passphrase, .. } => {
            let pin = if let Auth::PinnedFile { fingerprint: fp, .. } = &access.auth {
                if expected.is_some_and(|id| id != fp) {
                    return Err(err(MISMATCH));
                }
                Some(fp.as_str())
            } else {
                expected
            };
            prefer_agent(handle, user, &access.dir, path, passphrase.as_deref(), pin).await.map(Some)
        }
        Auth::Agent { fingerprint: fp } => {
            if expected.is_some_and(|id| id != fp) {
                return Err(err(MISMATCH));
            }
            let (client, key) = agent_for(handle, &access.dir, fp)
                .await
                .ok_or_else(|| err("认证失败，SSH Agent 不可用且未找到同指纹的本地私钥"))?;
            sign_agent(handle, user, client, key).await.map(Some)
        }
        Auth::Auto => {
            let mut last = err("认证失败，未找到默认私钥，请选择密钥或密码登录");
            let mut unlock = None;
            for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
                let path = access.dir.join(name);
                if !path.is_file() {
                    continue;
                }
                match prefer_agent(handle, user, &access.dir, &path, None, None).await {
                    Ok(public) => return Ok(Some(public)),
                    Err(e) if e.unlock_fingerprint().is_some() => {
                        unlock.get_or_insert(e);
                    }
                    Err(e) if e.0 == DENIED_KEY || e.0.contains("私钥") => last = e,
                    Err(e) => return Err(e),
                }
            }
            if let Some(e) = unlock {
                return Err(e);
            }
            Err(last)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_the_selected_agent_identity_can_be_used() {
        use russh::keys::{PublicKeyBase64, key::safe_rng};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client, mut mock) = tokio::io::duplex(1024);
        let mut agent = AgentClient::connect(client).dynamic();
        let keys = [0, 1].map(|_| PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap());
        let mut frame = vec![12, 0, 0, 0, 2]; // SSH_AGENT_IDENTITIES_ANSWER，两条测试公钥
        for key in &keys {
            let public = key.public_key_bytes();
            frame.extend_from_slice(&(public.len() as u32).to_be_bytes());
            frame.extend_from_slice(&public);
            frame.extend_from_slice(&9u32.to_be_bytes());
            frame.extend_from_slice(b"demo\nkey\n");
        }
        let simulated = async {
            for _ in 0..2 {
                assert_eq!(mock.read_u32().await.unwrap(), 1);
                assert_eq!(mock.read_u8().await.unwrap(), 11);
                mock.write_u32(frame.len() as u32).await.unwrap();
                mock.write_all(&frame).await.unwrap();
            }
        };
        let check = async {
            let target = keys[1].public_key();
            let found = agent_identity(&mut agent, &fingerprint(target)).await.unwrap();
            assert_eq!(found.key_data(), target.key_data());
            assert!(found.to_openssh().unwrap().ends_with(" demo key"));
            assert!(agent_identity(&mut agent, "missing").await.unwrap_err().is_auth_denied());
        };
        tokio::join!(simulated, check);
    }

    // 仅在进程内生成临时密钥，使用双向内存流。测试不访问系统 Agent。
    async fn simulate_import(mode: &str) -> Result<bool, TunnelError> {
        use russh::keys::{PublicKeyBase64, key::safe_rng};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut server) = tokio::io::duplex(4096);
        let mut client = AgentClient::connect(client).dynamic();
        let key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let expected = fingerprint(key.public_key());
        let blob = key.public_key_bytes();
        let mut listed = vec![12, 0, 0, 0, 1];
        listed.extend_from_slice(&(blob.len() as u32).to_be_bytes());
        listed.extend_from_slice(&blob);
        listed.extend_from_slice(&[0, 0, 0, 0]);
        let empty = [12, 0, 0, 0, 0];
        let exchange = async {
            let mut steps: Vec<(u8, &[u8])> = vec![(11, if mode == "exists" { &listed } else { &empty })];
            if mode != "exists" {
                steps.push((17, if mode == "refused" { &[5] } else { &[6] }));
                if mode != "refused" {
                    steps.push((11, if mode == "lost" { &empty } else { &listed }));
                }
            }
            for (kind, reply) in steps {
                let len = server.read_u32().await.unwrap() as usize;
                assert!((1..4096).contains(&len));
                let mut data = Zeroizing::new(vec![0; len]);
                server.read_exact(&mut data).await.unwrap();
                assert_eq!(data[0], kind);
                if kind == 17 {
                    assert!(data[1..].starts_with(&blob));
                }
                server.write_u32(reply.len() as u32).await.unwrap();
                server.write_all(reply).await.unwrap();
            }
        };
        let (_, result) = tokio::join!(exchange, add_verified(&mut client, &key, &expected));
        result
    }

    #[tokio::test]
    async fn adds_only_once_then_verifies_the_fingerprint() {
        assert_eq!(simulate_import("add").await, Ok(true));
        assert_eq!(simulate_import("exists").await, Ok(false));
        assert!(simulate_import("lost").await.unwrap_err().0.contains("未在"));
        assert!(simulate_import("refused").await.unwrap_err().0.contains("拒绝"));
    }

    #[tokio::test]
    async fn changed_or_locked_key_never_reaches_agent() {
        use russh::keys::key::safe_rng;
        use tokio::io::AsyncReadExt;
        let (client, mut server) = tokio::io::duplex(1024);
        let mut client = AgentClient::connect(client).dynamic();
        let key = PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap();
        let fp = fingerprint(key.public_key());
        assert!(add_verified(&mut client, &key, "other").await.is_err());
        assert!(add_verified(&mut client, &key, "").await.is_err());
        let locked = key.encrypt(&mut safe_rng(), "temporary").unwrap();
        assert!(add_verified(&mut client, &locked, &fp).await.is_err());
        drop(client);
        assert_eq!(server.read(&mut [0; 4]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn agent_removal_targets_only_the_selected_fingerprint() {
        use russh::keys::{PublicKeyBase64, key::safe_rng};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let keys = [0, 1].map(|_| PrivateKey::random(&mut safe_rng(), Algorithm::Ed25519).unwrap());
        let first = keys[0].public_key_bytes();
        let selected = keys[1].public_key_bytes();
        let list = |count: usize| {
            let mut f = vec![12, 0, 0, 0, count as u8];
            for blob in [&first, &selected].into_iter().take(count) {
                f.extend_from_slice(&(blob.len() as u32).to_be_bytes());
                f.extend_from_slice(blob);
                f.extend_from_slice(&0u32.to_be_bytes());
            }
            f
        };
        let (client, mut other) = tokio::io::duplex(4096);
        let mut agent = AgentClient::connect(client).dynamic();
        let expected = fingerprint(keys[1].public_key());
        let mock = async {
            for (command, reply) in [(11, list(2)), (18, vec![6]), (11, list(1)), (11, list(1))] {
                let n = other.read_u32().await.unwrap() as usize;
                let mut data = vec![0; n];
                other.read_exact(&mut data).await.unwrap();
                assert_eq!(data[0], command);
                if command == 18 {
                    assert_eq!(&data[5..], selected.as_slice());
                }
                other.write_u32(reply.len() as u32).await.unwrap();
                other.write_all(&reply).await.unwrap();
            }
        };
        let verify = async {
            assert_eq!(remove_verified(&mut agent, &expected).await, Ok(true));
            assert_eq!(remove_verified(&mut agent, &expected).await, Ok(false));
        };
        tokio::join!(mock, verify);
    }

    #[test]
    fn credentials_are_zeroized_before_drop() {
        let mut modes = [
            Auth::Password("temporary".into()),
            Auth::File { path: "id".into(), passphrase: Some("secret".into()) },
            Auth::PinnedFile { path: "id".into(), passphrase: Some("phrase".into()), fingerprint: "fp".into() },
        ];
        for mode in &mut modes {
            mode.zeroize();
            match mode {
                Auth::Password(password) => assert!(password.is_empty()),
                Auth::File { passphrase, .. } | Auth::PinnedFile { passphrase, .. } => assert!(passphrase.is_none()),
                _ => unreachable!(),
            }
        }
    }
}
