//! SSH 反向隧道：在服务器的 127.0.0.1:<远程端口> 上监听，转发到本机代理端口。
//!
//! - 一条 SSH 连接完成登录、端口绑定和转发；
//! - 优先复用上次的远程端口，环境变量命令保持不变；
//! - 记录收发字节数，每 3 秒测量一次 SSH 往返延迟；连接断开时回调通知。

use chrono::NaiveDate;
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use russh::client::{self, ChannelOpenHandle, Handle, Msg, Session};
use russh::keys::{PublicKey, PublicKeyOrCertificate};
use russh::{Channel, ChannelOpenFailure, Disconnect};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::timeout;

use crate::config::ServerProfile;

mod auth;
mod host;
mod provision;
#[cfg(windows)]
mod windows_agent;
#[cfg(windows)]
pub use auth::add_to_agent;
pub use auth::{Access, Auth, agent_keys, remove_from_agent};
pub use provision::provision;
#[cfg(windows)]
pub use windows_agent::{ServiceState, agent_service, start_agent_service};

pub const BIND_HOST: &str = "127.0.0.1";
const TIMEOUT: Duration = Duration::from_secs(10);
const PING_EVERY: Duration = Duration::from_secs(3);
const BUFFER: usize = 64 * 1024;

/// 面向用户的错误信息（已经是中文短句）
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelError(pub String);

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TunnelError {}

const UNLOCK_NEEDED: &str = "认证失败，请解锁对应的本地私钥 ";
const AUTH_DENIED: &str = "认证失败，请检查用户名或密码";
impl TunnelError {
    pub fn is_auth_denied(&self) -> bool {
        self.0.starts_with("认证失败")
    }

    pub fn unlock_fingerprint(&self) -> Option<&str> {
        self.0.strip_prefix(UNLOCK_NEEDED)
    }

    pub fn untrusted_fingerprint(&self) -> Option<String> {
        self.0.strip_prefix(host::UNKNOWN).map(str::to_owned)
    }

    pub fn is_host_error(&self) -> bool {
        self.0.starts_with("SSH 主机")
    }
}

impl From<russh::Error> for TunnelError {
    fn from(e: russh::Error) -> Self {
        ssh_error(e)
    }
}

fn err(message: &str) -> TunnelError {
    TunnelError(message.to_string())
}

fn io_error(e: &std::io::Error) -> TunnelError {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => err("连接被拒绝"),
        TimedOut => err("连接超时"),
        ConnectionReset | ConnectionAborted | UnexpectedEof | BrokenPipe => err("连接被服务器断开"),
        _ => err("无法连接到服务器"),
    }
}

fn ssh_error(e: russh::Error) -> TunnelError {
    use russh::Error::*;
    match e {
        IO(ref io) => io_error(io),
        ConnectionTimeout | KeepaliveTimeout | InactivityTimeout => err("连接超时"),
        Disconnect | SendError => err("连接被服务器断开"),
        NoCommonAlgo { .. } => err("与服务器没有共同支持的加密算法"),
        UnknownKey => err("SSH 主机密钥未通过校验"),
        _ => err("SSH 通信失败"),
    }
}

/// 日期以成功写出时间为准。与采样游标分离，保存或结束隧道都可以安全取走增量。
#[derive(Default)]
struct Pending {
    sealed: bool,
    days: Vec<(NaiveDate, u64)>,
}

impl Pending {
    fn add(&mut self, day: NaiveDate, amount: u64) {
        if amount == 0 {
            return;
        }
        if let Some((_, bytes)) = self.days.iter_mut().find(|(d, _)| *d == day) {
            *bytes = bytes.saturating_add(amount);
        } else {
            self.days.push((day, amount));
        }
    }
}

/// 隧道的实时数据，界面线程每秒读取一次
#[derive(Default)]
pub struct Stats {
    bytes_up: AtomicU64,   // 服务器 → 本机代理（请求）
    bytes_down: AtomicU64, // 本机代理 → 服务器（响应）
    latency_us: AtomicU64, // 0 表示还没测到
    connections: AtomicU32,
    pending: Mutex<Pending>,
    sealed: Notify,
}

impl Stats {
    /// 写入模拟数据：仅供演示 / 截图模式使用，不涉及任何网络连接
    pub fn simulate(&self, up: u64, down: u64, latency_ms: f64) {
        let mut pending = self.pending.lock().unwrap();
        if pending.sealed {
            return;
        }
        pending.add(chrono::Local::now().date_naive(), up.saturating_add(down));
        self.bytes_up.fetch_add(up, Ordering::Relaxed);
        self.bytes_down.fetch_add(down, Ordering::Relaxed);
        self.latency_us.store((latency_ms * 1000.0) as u64, Ordering::Relaxed);
    }

    /// 一份字节增量只能被一个结算点消费。
    pub fn take_traffic(&self) -> Vec<(NaiveDate, u64)> {
        std::mem::take(&mut self.pending.lock().unwrap().days)
    }

    /// 与 poll_write 共用同一把短锁，返回后不会再有迟到的写入或计数。
    pub fn seal(&self) {
        self.pending.lock().unwrap().sealed = true;
        self.sealed.notify_waiters();
    }

    async fn cancelled(&self) {
        let notified = self.sealed.notified();
        if !self.pending.lock().unwrap().sealed {
            notified.await;
        }
    }

    pub fn bytes_up(&self) -> u64 {
        self.bytes_up.load(Ordering::Relaxed)
    }

    pub fn bytes_down(&self) -> u64 {
        self.bytes_down.load(Ordering::Relaxed)
    }

    pub fn latency_ms(&self) -> Option<f64> {
        match self.latency_us.load(Ordering::Relaxed) {
            0 => None,
            us => Some(us as f64 / 1000.0),
        }
    }

    pub fn connections(&self) -> u32 {
        self.connections.load(Ordering::Relaxed)
    }
}

struct Client {
    host: host::HostCheck,
    stats: Arc<Stats>,
    local_port: Arc<AtomicU16>,
}

impl client::Handler for Client {
    type Error = TunnelError;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        self.host.check(key).await?;
        Ok(true)
    }

    /// 服务器上有程序连到远程端口：先连本机代理，连上了才接受这条转发
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let port = self.local_port.load(Ordering::Relaxed);
        let stats = self.stats.clone();
        tokio::spawn(async move {
            if port == 0 {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
                return;
            }
            let local = tokio::select! {
                _ = stats.cancelled() => return,
                result = timeout(TIMEOUT, TcpStream::connect((BIND_HOST, port))) => result,
            };
            match local {
                Ok(Ok(local)) => {
                    reply.accept().await;
                    relay(channel, local, &stats).await;
                }
                _ => reply.reject(ChannelOpenFailure::ConnectFailed).await,
            }
        });
        Ok(())
    }
}

async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: &mut R,
    writer: &mut W,
    stats: &Stats,
    counter: &AtomicU64,
) {
    let mut buf = vec![0u8; BUFFER];
    'stream: while let Ok(n) = reader.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let mut offset = 0;
        while offset < n {
            // 不持锁跨越 await。只结算本次成功写入的部分，即使下一次写失败也不丢。
            let written = std::future::poll_fn(|cx| {
                let mut pending = stats.pending.lock().unwrap();
                if pending.sealed {
                    return Poll::Ready(Ok(0));
                }
                let result = Pin::new(&mut *writer).poll_write(cx, &buf[offset..n]);
                if let Poll::Ready(Ok(sent)) = &result {
                    pending.add(chrono::Local::now().date_naive(), *sent as u64);
                    counter.fetch_add(*sent as u64, Ordering::Relaxed);
                }
                result
            })
            .await;
            match written {
                Ok(0) | Err(_) => break 'stream,
                Ok(sent) => offset += sent,
            }
        }
    }
    let _ = writer.shutdown().await;
}

async fn relay(channel: Channel<Msg>, local: TcpStream, stats: &Stats) {
    let _ = local.set_nodelay(true);
    stats.connections.fetch_add(1, Ordering::Relaxed);
    let (mut remote_r, mut remote_w) = tokio::io::split(channel.into_stream());
    let (mut local_r, mut local_w) = local.into_split();
    tokio::select! {
        _ = stats.cancelled() => {}
        _ = async {
            tokio::join!(
                pump(&mut remote_r, &mut local_w, stats, &stats.bytes_up),
                pump(&mut local_r, &mut remote_w, stats, &stats.bytes_down),
            );
        } => {}
    }
    stats.connections.fetch_sub(1, Ordering::Relaxed);
}

/// 一条正在运行的隧道。stop() 或被丢弃时断开连接。
pub struct Tunnel {
    /// 实际通过认证的公钥，不含私钥、口令或文件备注。
    pub authenticated_key: Option<String>,
    pub remote_port: u16,
    pub stats: Arc<Stats>,
    stop: Arc<Notify>,
    stopped: Arc<AtomicBool>,
}

impl Tunnel {
    /// 登录服务器并绑定远程端口。local_port 是本机代理端口（0 表示暂无代理），
    /// 由调用方随代理检测结果更新。连接意外断开时调用 on_closed(原因)。
    pub async fn start(
        profile: &ServerProfile,
        access: &Access,
        local_port: Arc<AtomicU16>,
        base_port: u16,
        preferred: Option<u16>,
        on_closed: impl FnOnce(String) + Send + 'static,
    ) -> Result<Tunnel, TunnelError> {
        Self::start_with_stats(profile, access, local_port, base_port, preferred, Arc::new(Stats::default()), on_closed)
            .await
    }

    /// 调用方在启动前持有计数器，转发开始到 UI 收到成功事件期间也能结算流量。
    pub async fn start_with_stats(
        profile: &ServerProfile,
        access: &Access,
        local_port: Arc<AtomicU16>,
        base_port: u16,
        preferred: Option<u16>,
        stats: Arc<Stats>,
        on_closed: impl FnOnce(String) + Send + 'static,
    ) -> Result<Tunnel, TunnelError> {
        let (handle, used) = connect(profile, access, stats.clone(), local_port, None).await?;
        let authenticated_key = used.and_then(|k| PublicKey::new(k.key_data().clone(), "Relay").to_openssh().ok());
        let remote_port = match bind(&handle, base_port, preferred).await {
            Ok(port) => port,
            Err(e) => {
                let _ = handle.disconnect(Disconnect::ByApplication, "", "zh").await;
                return Err(e);
            }
        };
        let stop = Arc::new(Notify::new());
        let stopped = Arc::new(AtomicBool::new(false));
        tokio::spawn(monitor(handle, remote_port, stats.clone(), stop.clone(), stopped.clone(), on_closed));
        Ok(Tunnel { authenticated_key, remote_port, stats, stop, stopped })
    }

    pub fn stop(&self) {
        if !self.stopped.swap(true, Ordering::SeqCst) {
            self.stats.seal();
            self.stop.notify_one();
        }
    }

    pub fn alive(&self) -> bool {
        !self.stopped.load(Ordering::SeqCst)
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn connect(
    profile: &ServerProfile,
    access: &Access,
    stats: Arc<Stats>,
    local_port: Arc<AtomicU16>,
    expected: Option<&str>,
) -> Result<(Handle<Client>, Option<PublicKey>), TunnelError> {
    let handler = Client { host: host::HostCheck::new(profile, access)?, stats, local_port };
    let addrs: Vec<SocketAddr> =
        match timeout(TIMEOUT, tokio::net::lookup_host((profile.hostname.as_str(), profile.port))).await {
            Ok(Ok(addrs)) => addrs.collect(),
            Ok(Err(_)) => return Err(err("无法解析主机地址")),
            Err(_) => return Err(err("连接超时")),
        };
    let mut last = err("无法解析主机地址");
    let mut stream = None;
    for addr in addrs {
        match timeout(TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                stream = Some(s);
                break;
            }
            Ok(Err(e)) => last = io_error(&e),
            Err(_) => last = err("连接超时"),
        }
    }
    let stream = stream.ok_or(last)?;
    let _ = stream.set_nodelay(true);
    let config = Arc::new(client::Config {
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        inactivity_timeout: None,
        nodelay: true,
        ..Default::default()
    });
    let mut handle =
        timeout(TIMEOUT, client::connect_stream(config, stream, handler)).await.map_err(|_| err("连接超时"))??;
    let used = timeout(TIMEOUT, auth::authenticate(&mut handle, &profile.username, access, expected))
        .await
        .map_err(|_| err("认证超时"))??;
    Ok((handle, used))
}

/// 校验或配置身份的连接不需要本机代理，不申请端口，也不接受服务器的转发。
async fn login(
    profile: &ServerProfile,
    access: &Access,
    expected: Option<&str>,
) -> Result<(Handle<Client>, Option<PublicKey>), TunnelError> {
    connect(profile, access, Arc::default(), Arc::new(AtomicU16::new(0)), expected).await
}

pub async fn verify_login(profile: &ServerProfile, access: &Access) -> Result<(), TunnelError> {
    let (handle, _) = login(profile, access, None).await?;
    let _ = handle.disconnect(Disconnect::ByApplication, "", "zh").await;
    Ok(())
}

/// 依次尝试：上次的端口 → 起始端口往后 20 个 → 5 个随机端口
async fn bind(handle: &Handle<Client>, base_port: u16, preferred: Option<u16>) -> Result<u16, TunnelError> {
    let mut candidates: Vec<u16> = preferred.into_iter().collect();
    let end = (base_port as u32 + 20).min(65536);
    candidates.extend((base_port as u32..end).map(|p| p as u16).filter(|&p| Some(p) != preferred));
    candidates.extend((0..5).map(|_| fastrand::u16(20000..60000)));
    for port in candidates {
        match timeout(TIMEOUT, handle.tcpip_forward(BIND_HOST, port as u32)).await {
            Ok(Ok(_)) => return Ok(port),
            Ok(Err(_)) if handle.is_closed() => return Err(err("连接被服务器断开")),
            Ok(Err(_)) => continue,
            Err(_) => return Err(err("连接超时")),
        }
    }
    Err(err("服务器上没有可用端口"))
}

async fn monitor(
    handle: Handle<Client>,
    port: u16,
    stats: Arc<Stats>,
    stop: Arc<Notify>,
    stopped: Arc<AtomicBool>,
    on_closed: impl FnOnce(String),
) {
    let reason = loop {
        let started = Instant::now();
        tokio::select! {
            _ = stop.notified() => break None,
            ping = timeout(TIMEOUT, handle.send_ping()) => {
                if handle.is_closed() {
                    break Some("连接已断开");
                }
                if matches!(ping, Ok(Ok(()))) {
                    let us = started.elapsed().as_micros().max(1) as u64;
                    stats.latency_us.store(us, Ordering::Relaxed);
                }
            }
        }
        tokio::select! {
            _ = stop.notified() => break None,
            _ = tokio::time::sleep(PING_EVERY) => {}
        }
    };
    stats.seal();
    let _ = timeout(Duration::from_secs(2), handle.cancel_tcpip_forward(BIND_HOST, port as u32)).await;
    let _ = timeout(Duration::from_secs(2), handle.disconnect(Disconnect::ByApplication, "", "zh")).await;
    if let Some(reason) = reason {
        stopped.store(true, Ordering::SeqCst);
        on_closed(reason.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_traffic_is_partitioned_by_actual_day() {
        let a = NaiveDate::from_ymd_opt(2026, 12, 19).unwrap();
        let b = a.succ_opt().unwrap();
        let mut p = Pending::default();
        p.add(a, 100);
        p.add(a, 20);
        p.add(b, 70);
        p.add(a, 33);
        assert_eq!(p.days, vec![(a, 153), (b, 70)]);
    }

    #[test]
    fn last_bytes_are_collected_once_and_late_writes_are_stopped() {
        let stats = Stats::default();
        stats.simulate(23, 1001, 10.);
        assert_eq!(stats.take_traffic()[0].1, 1024);
        stats.simulate(400, 100, 10.);
        stats.seal();
        stats.simulate(999, 999, 20.);
        assert_eq!(stats.take_traffic()[0].1, 500);
        assert!(stats.take_traffic().is_empty());
        assert_eq!(stats.bytes_up() + stats.bytes_down(), 1524);
    }

    #[tokio::test]
    async fn partial_writes_survive_peer_close() {
        let stats = Stats::default();
        let (mut tx, mut rx) = tokio::io::duplex(4);
        let mut input: &[u8] = b"abcdefghij";
        let read_prefix = async move {
            let mut received = [0; 4];
            rx.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"abcd");
            drop(rx);
        };
        tokio::join!(pump(&mut input, &mut tx, &stats, &stats.bytes_up), read_prefix);
        assert_eq!(stats.bytes_up(), 4);
        assert_eq!(stats.take_traffic()[0].1, 4);
    }
}
