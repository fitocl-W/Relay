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

type Agent = AgentClient<Box<dyn AgentStream + Send + Unpin>>;

async fn agent() -> Result<Agent, TunnelError> {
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
            let key = load(path.clone(), passphrase.as_deref()).await?;
            sign_file(handle, user, key, pin).await.map(Some)
        }
        Auth::Agent { fingerprint: fp } => {
            if expected.is_some_and(|id| id != fp) {
                return Err(err(MISMATCH));
            }
            let mut client = agent().await?;
            if let Some(binding) = handle.agent_session_binding() {
                // 旧版 Agent 可能不支持 session-bind。受目的地约束的密钥由 Agent 自行过滤。
                let _ = client.bind_session(binding, false).await;
            }
            let key = agent_identity(&mut client, fp).await?;
            let hash = rsa_hash(handle, &key).await?;
            let result = handle
                .authenticate_publickey_with(user, key.clone(), hash, &mut client)
                .await
                .map_err(|_| err("认证失败，SSH Agent 未签名"))?;
            key_result(result)?;
            Ok(Some(key))
        }
        Auth::Auto => {
            let mut last = err("认证失败，未找到默认私钥，请选择密钥或密码登录");
            for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
                let path = access.dir.join(name);
                if !path.exists() {
                    continue;
                }
                let key = match load(path, None).await {
                    Ok(key) => key,
                    Err(e) => {
                        last = e;
                        continue;
                    }
                };
                match sign_file(handle, user, key, None).await {
                    Ok(public) => return Ok(Some(public)),
                    Err(e) if e.0 == DENIED_KEY => last = e,
                    Err(e) => return Err(e),
                }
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
