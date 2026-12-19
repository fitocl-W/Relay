//! 端到端测试：本机模拟的 SSH 服务器（tests/fake_sshd.py）+ 本机回显「代理」。
//! 不连接任何真实服务器。需要装有 paramiko 的 Python，通过 RELAY_TEST_PYTHON 指定：
//!
//!     $env:RELAY_TEST_PYTHON = (Get-Command python.exe).Source
//!     cargo test --test tunnel_e2e
//!
//! 未设置时跳过。

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicU16;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use relay::config::ServerProfile;
use relay::tunnel::Tunnel;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct FakeSshd {
    child: Child,
    port: u16,
}

impl FakeSshd {
    fn start(python: &str) -> Self {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fake_sshd.py");
        let mut child = Command::new(python)
            .arg("-u")
            .arg(script)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("无法启动 fake_sshd.py");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let port = line.trim().strip_prefix("PORT ").expect("应打印 PORT").parse().unwrap();
        FakeSshd { child, port }
    }
}

impl Drop for FakeSshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// 本机「代理」：原样回显收到的数据
async fn echo_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = conn.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

fn profile(port: u16) -> ServerProfile {
    ServerProfile { alias: "local".into(), hostname: "127.0.0.1".into(), username: "tester".into(), port }
}

#[tokio::test(flavor = "multi_thread")]
async fn reverse_forward_end_to_end() {
    let Ok(python) = std::env::var("RELAY_TEST_PYTHON") else {
        eprintln!("未设置 RELAY_TEST_PYTHON，跳过端到端测试");
        return;
    };
    let mut sshd = FakeSshd::start(&python);
    let echo_port = echo_server().await;
    let local_port = Arc::new(AtomicU16::new(echo_port));

    // 1. 密码错误
    let wrong = Tunnel::start(&profile(sshd.port), "wrong", local_port.clone(), 20801, None, |_| {}).await;
    assert!(wrong.as_ref().is_err_and(|e| e.is_auth_denied()));
    assert_eq!(wrong.err().map(|e| e.0), Some("认证失败，请检查用户名或密码".to_string()));
    println!("PASS 密码错误时报认证失败");

    // 2. 起始端口被占用时换下一个
    let base = 20000 + fastrand::u16(0..20000);
    let blocker = std::net::TcpListener::bind(("127.0.0.1", base)).unwrap();
    let closed: Arc<Mutex<Option<String>>> = Arc::default();
    let closed_cb = closed.clone();
    let tunnel = Tunnel::start(&profile(sshd.port), "secret", local_port.clone(), base, None, move |r| {
        *closed_cb.lock().unwrap() = Some(r);
    })
    .await
    .expect("应能建立隧道");
    assert_eq!(tunnel.remote_port, base + 1, "起始端口被占用，应使用下一个");
    drop(blocker);
    println!("PASS 隧道建立，远程端口 {}（起始端口被占用后顺延）", tunnel.remote_port);

    // 3. 服务器上的程序连接远程端口 → 经隧道到达本机代理 → 原样返回
    let payload: Vec<u8> = (0..600_000u32).map(|i| (i % 251) as u8).collect();
    let mut conn = TcpStream::connect(("127.0.0.1", tunnel.remote_port)).await.unwrap();
    let (mut r, mut w) = conn.split();
    let send = w.write_all(&payload);
    let mut echoed = vec![0u8; payload.len()];
    let recv = tokio::time::timeout(Duration::from_secs(20), r.read_exact(&mut echoed));
    let (sent, received) = tokio::join!(send, recv);
    sent.unwrap();
    received.expect("20 秒内应收到全部回显").unwrap();
    assert!(echoed == payload, "数据应原样往返");
    drop(conn);
    println!("PASS 600 KB 数据经隧道原样往返");

    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(tunnel.stats.bytes_up() >= 600_000 && tunnel.stats.bytes_down() >= 600_000);
    println!("PASS 流量计数 上行 {} / 下行 {}", tunnel.stats.bytes_up(), tunnel.stats.bytes_down());

    // 4. 延迟测量
    for _ in 0..50 {
        if tunnel.stats.latency_ms().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let latency = tunnel.stats.latency_ms().expect("应测到延迟");
    println!("PASS 延迟 {latency:.2} ms");

    // 5. 主动停止：远程端口关闭，且不触发断线回调
    let port = tunnel.remote_port;
    tunnel.stop();
    let delivered: u64 = tunnel.stats.take_traffic().iter().map(|d| d.1).sum();
    assert_eq!(delivered, 1_200_000);
    assert!(tunnel.stats.take_traffic().is_empty(), "结束流量只结算一次");
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err(), "停止后远程端口应关闭");
    assert!(closed.lock().unwrap().is_none(), "主动停止不应触发断线回调");
    println!("PASS 主动停止后远程端口关闭");

    // 6. 复用上次的端口
    let again = Tunnel::start(&profile(sshd.port), "secret", local_port.clone(), base, Some(port), |_| {})
        .await
        .unwrap();
    assert_eq!(again.remote_port, port, "应优先复用上次的端口");
    println!("PASS 重连时复用上次的远程端口 {port}");

    // 7. 服务器断开：触发断线回调
    let closed = Arc::new(Mutex::new(None::<String>));
    let closed_cb = closed.clone();
    let watched = Tunnel::start(&profile(sshd.port), "secret", local_port.clone(), base + 100, None, move |r| {
        *closed_cb.lock().unwrap() = Some(r);
    })
    .await
    .unwrap();
    let _ = sshd.child.kill();
    for _ in 0..100 {
        if closed.lock().unwrap().is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let reason = closed.lock().unwrap().clone().expect("服务器断开后应触发回调");
    assert!(!watched.alive());
    println!("PASS 服务器断开后触发断线回调：{reason}");
    drop(again);
}
