//! 仅用于操作者已确认的受管 Linux 登录账号。命令固定，所有输入均经 SSH 标准输入传递。
//! 不写其他账号、不改现有权限、不删除或替换任何已授权的公钥。
use super::{
    Access, Auth, Client, Disconnect, Handle, PublicKey, ServerProfile, TIMEOUT, TunnelError, auth, err, login,
};
use russh::{ChannelMsg, keys::PublicKeyBase64};
use tokio::time::timeout;

// Python 隔离模式禁用用户 site、环境变量及当前目录导入。无 sudo、无可选路径。
// 按登录账号的实际家目录打开文件，文件锁内再次检查已有授权（包括带选项的行）。
const MANAGE: &str = r##"python3 -I -S -c '
import errno, fcntl, json, os, pwd, stat, sys, time
if sys.platform != "linux":
    sys.exit(20)
request = json.load(sys.stdin)
uid = os.geteuid()
user = pwd.getpwuid(uid)
if user.pw_name != request["user"] or uid != os.getuid() or not os.path.isabs(user.pw_dir):
    sys.exit(21)
os.umask(0o077)
def open_checked(*args, **kwargs):
    try:
        return os.open(*args, **kwargs)
    except OSError as e:
        if e.errno in (errno.EACCES, errno.EPERM, errno.ELOOP, errno.ENOTDIR, errno.EISDIR):
            sys.exit(22)
        if e.errno == errno.EEXIST:
            sys.exit(25)
        raise
def safe(fd, directory):
    s = os.fstat(fd)
    if s.st_uid != uid or s.st_mode & 0o022:
        sys.exit(22)
    if not directory and (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1):
        sys.exit(22)
    return fd
flags = os.O_NOFOLLOW | os.O_DIRECTORY | os.O_RDONLY
home = safe(open_checked(user.pw_dir, flags), True)
try:
    os.mkdir(".ssh", 0o700, dir_fd=home)
except FileExistsError:
    pass
folder = safe(open_checked(".ssh", flags, dir_fd=home), True)
for attempt in range(40):
    try:
        fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        time.sleep(0.025)
else:
    sys.exit(25)
line = request["line"].encode("ascii")
wanted_type, wanted = line.split()[:2]
wanted = wanted.rstrip(b"=")
old = request["old"].encode("ascii").rstrip(b"=")
old_allowed = not old
def key_fields(row):
    # Only the first field may contain quoted spaces. Never match a comment.
    escaped = quoted = False
    for i, c in enumerate(row):
        if escaped:
            escaped = False
        elif c == 92 and quoted:
            escaped = True
        elif c == 34:
            quoted = not quoted
        elif c in (9, 32) and not quoted:
            break
    else:
        return None
    first = row[:i]
    rest = row[i:].split(None, 2)
    if first.startswith((b"ssh-", b"ecdsa-", b"sk-")):
        return (first, rest[0].rstrip(b"="), False) if rest else None
    if len(rest) >= 2:
        return rest[0], rest[1].rstrip(b"="), True
    return None
def inspect(data):
    global old_allowed
    for row in data.split(b"\n"):
        row = row.strip()
        if not row or row.startswith(b"#"):
            continue
        fields = key_fields(row)
        if fields is None:
            continue
        kind, blob, restricted = fields
        if kind == wanted_type and blob == wanted:
            sys.exit(23)
        if old and blob == old:
            if restricted:
                sys.exit(24)
            old_allowed = True
def snapshot(name):
    try:
        fd = safe(open_checked(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=folder), False)
    except FileNotFoundError:
        return b"", None
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(fd)
        data = f.read(16777217)
        if len(data) > 16777216:
            sys.exit(22)
        inspect(data)
        return data, before
snapshot("authorized_keys2")
data, before = snapshot("authorized_keys")
if not old_allowed:
    sys.exit(24)
flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
if before is None:
    flags |= os.O_CREAT | os.O_EXCL
fd = safe(open_checked("authorized_keys", flags, 0o600, dir_fd=folder), False)
current = os.fstat(fd)
if current.st_size != len(data) or before is not None and (
    not os.path.samestat(before, current) or before.st_ctime_ns != current.st_ctime_ns
):
    sys.exit(25)
record = (b"\n" if data and not data.endswith(b"\n") else b"") + line + b"\n"
if os.write(fd, record) != len(record):
    sys.exit(26)
os.fsync(fd)
os.close(fd)
print("relay-key-added")
'"##;

fn canonical(public: &str) -> Result<(String, String), TunnelError> {
    let invalid = || err("请选择一条有效的 SSH 公钥");
    let line = public.trim_end_matches(['\n', '\r']);
    if line.len() > 16384 || line.chars().any(char::is_control) {
        return Err(invalid());
    }
    let parsed = PublicKey::from_openssh(line).map_err(|_| invalid())?;
    let clean = PublicKey::new(parsed.key_data().clone(), "Relay");
    let encoded = clean.to_openssh().map_err(|_| invalid())?;
    Ok((encoded, auth::fingerprint(&clean)))
}

enum RemoteState {
    Added,
    Existing,
}

async fn append(handle: &Handle<Client>, input: Vec<u8>) -> Result<RemoteState, TunnelError> {
    let mut channel = handle.channel_open_session().await?;
    channel.exec(true, MANAGE).await?;
    let mut reply = Vec::new();
    while let Some(event) = channel.wait().await {
        match event {
            ChannelMsg::Success => {
                channel.data(input.as_slice()).await?;
                channel.eof().await?;
            }
            ChannelMsg::Data { data } if reply.len() + data.len() <= 256 => reply.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status } => {
                return match exit_status {
                    0 if reply == b"relay-key-added\n" => Ok(RemoteState::Added),
                    20 | 127 => Err(err("自动配置需要 Linux 和 Python 3，请改为手动安装公钥")),
                    21 => Err(err("登录账号与选定账号不符，已停止配置")),
                    22 => Err(err("远程 SSH 目录或授权文件权限异常，请手动检查")),
                    23 => Ok(RemoteState::Existing),
                    24 => Err(err("原公钥含限制或由外部管理，请管理员手动轮换")),
                    25 => Err(err("远端授权已变更，请重新确认")),
                    _ => Err(err("无法确认公钥已写入，请检查远端权限和 Python 3")),
                };
            }
            ChannelMsg::Failure | ChannelMsg::ExitSignal { .. } => break,
            _ => {}
        }
    }
    Err(err("无法确认公钥已写入，请检查服务器是否允许远程配置"))
}

/// 调用前需向操作者展示并确认账号、主机、端口和公钥指纹。
/// 先尝试新身份。只有服务器明确拒绝该公钥时才使用原登录方式配置并独立复验。
pub async fn provision(
    profile: &ServerProfile,
    current: &Access,
    target: &Access,
    public_key: &str,
) -> Result<(), TunnelError> {
    if !matches!(target.auth, Auth::File { .. } | Auth::PinnedFile { .. } | Auth::Agent { .. })
        || target.dir != current.dir
    {
        return Err(err("请选择本机密钥或 SSH Agent 身份"));
    }
    if profile.username.is_empty() || profile.username.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(err("请先确认要配置的登录账号"));
    }
    let (line, fp) = canonical(public_key)?;
    let mut target = target.clone();
    target.trust = current.trust.clone().or(target.trust);
    match login(profile, &target, Some(&fp)).await {
        Ok((handle, _)) => {
            let _ = handle.disconnect(Disconnect::ByApplication, "", "zh").await;
            return Ok(());
        }
        Err(e) if e.0 == auth::DENIED_KEY => {}
        Err(e) => return Err(e),
    }
    let mut current = current.clone();
    current.trust = None;
    target.trust = None;
    let (handle, old_key) = login(profile, &current, None).await?;
    let old = old_key.as_ref().map(PublicKeyBase64::public_key_base64).unwrap_or_default();
    let input = serde_json::to_vec(&serde_json::json!({
        "user": profile.username,
        "line": line,
        "old": old,
    }))
    .map_err(|_| err("无法编码公钥"))?;
    let result = timeout(TIMEOUT, append(&handle, input)).await;
    let _ = handle.disconnect(Disconnect::ByApplication, "", "zh").await;
    let state = result.map_err(|_| err("配置超时，请检查远端授权后再试"))??;
    let (verified, _) = login(profile, &target, Some(&fp)).await.map_err(|e| {
        if e.is_host_error() || e.unlock_fingerprint().is_some() {
            return e;
        }
        match state {
            RemoteState::Added => err(&format!("公钥已写入，复验未通过，保留原登录方式。{e}")),
            RemoteState::Existing => err(&format!("公钥已存在，未重复添加，请检查授权限制。{e}")),
        }
    })?;
    let _ = verified.disconnect(Disconnect::ByApplication, "", "zh").await;
    Ok(())
}
