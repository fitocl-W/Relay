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
use relay::tunnel::{Access, Auth, Tunnel, provision, verify_login};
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

fn password(dir: &tempfile::TempDir, value: &str) -> Access {
    Access { dir: dir.path().to_owned(), auth: Auth::Password(value.into()), trust: None }
}

async fn trust_local(profile: &ServerProfile, access: &mut Access) {
    let initial = verify_login(profile, access).await.unwrap_err();
    assert!(initial.is_host_error());
    let fp = initial.untrusted_fingerprint().expect("首次连接应等待确认");
    assert!(fp.starts_with("SHA256:"));
    assert!(!access.dir.join("known_hosts").exists());
    access.trust = Some("different".into());
    let mismatch = verify_login(profile, access).await.unwrap_err();
    assert!(mismatch.is_host_error() && mismatch.untrusted_fingerprint().is_none());
    assert!(!access.dir.join("known_hosts").exists());
    access.trust = Some(fp);
    verify_login(profile, access).await.unwrap();
    access.trust = None;
    println!("PASS 首次确认、错误指纹拒绝、保存本机测试主机和端口");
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
    let dir = tempfile::tempdir().unwrap();
    let mut good = password(&dir, "secret");
    trust_local(&profile(sshd.port), &mut good).await;

    // 1. 密码错误
    let wrong =
        Tunnel::start(&profile(sshd.port), &password(&dir, "wrong"), local_port.clone(), 20801, None, |_| {}).await;
    assert!(wrong.as_ref().is_err_and(|e| e.is_auth_denied()));
    assert_eq!(wrong.err().map(|e| e.0), Some("认证失败，请检查用户名或密码".to_string()));
    println!("PASS 密码错误时报认证失败");

    // 2. 起始端口被占用时换下一个
    let base = 20000 + fastrand::u16(0..20000);
    let blocker = std::net::TcpListener::bind(("127.0.0.1", base)).unwrap();
    let closed: Arc<Mutex<Option<String>>> = Arc::default();
    let closed_cb = closed.clone();
    let tunnel = Tunnel::start(&profile(sshd.port), &good, local_port.clone(), base, None, move |r| {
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
    let again = Tunnel::start(&profile(sshd.port), &good, local_port.clone(), base, Some(port), |_| {}).await.unwrap();
    assert_eq!(again.remote_port, port, "应优先复用上次的端口");
    println!("PASS 重连时复用上次的远程端口 {port}");

    // 7. 服务器断开：触发断线回调
    let closed = Arc::new(Mutex::new(None::<String>));
    let closed_cb = closed.clone();
    let watched = Tunnel::start(&profile(sshd.port), &good, local_port.clone(), base + 100, None, move |r| {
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

#[tokio::test(flavor = "multi_thread")]
async fn configure_and_verify_local_test_identity() {
    let Ok(python) = std::env::var("RELAY_TEST_PYTHON") else {
        eprintln!("未设置 RELAY_TEST_PYTHON，跳过端到端测试");
        return;
    };
    let sshd = FakeSshd::start(&python);
    let root = tempfile::tempdir().unwrap();
    let mut current = password(&root, "secret");
    let mut server = profile(sshd.port);
    trust_local(&server, &mut current).await;
    let pair = |name: &str, phrase: Option<&str>| {
        let key = relay::keyring::generate(root.path(), name, phrase).unwrap();
        let line = std::fs::read_to_string(key.path.with_added_extension("pub")).unwrap();
        let auth = Auth::File { path: key.path, passphrase: phrase.map(str::to_owned) };
        (Access { auth, ..current.clone() }, line)
    };
    let (first, line) = pair("id_ed25519", None);
    let (next, second) = pair("relay_next", Some("ephemeral test phrase"));
    assert!(verify_login(&server, &first).await.unwrap_err().is_auth_denied());
    assert!(provision(&server, &current, &first, &second).await.unwrap_err().0.contains("不匹配"));
    assert!(provision(&server, &current, &first, &format!("{line}{second}")).await.is_err());
    provision(&server, &current, &first, &line).await.unwrap();
    // 密钥已可登录，不使用密码、不重复写入。
    provision(&server, &password(&root, "wrong"), &first, &line).await.unwrap();
    let auto = Access { auth: Auth::Auto, ..current.clone() };
    verify_login(&server, &auto).await.unwrap();
    let pinned = |fingerprint: String| Access {
        auth: Auth::PinnedFile { path: root.path().join("id_ed25519"), passphrase: None, fingerprint },
        ..current.clone()
    };
    let known = relay::keyring::inspect(&root.path().join("id_ed25519")).unwrap();
    let other = relay::keyring::inspect(&root.path().join("relay_next")).unwrap();
    verify_login(&server, &pinned(known.fingerprint)).await.unwrap();
    let mismatch = pinned(other.fingerprint.clone());
    assert!(verify_login(&server, &mismatch).await.unwrap_err().0.contains("不匹配"));
    assert!(provision(&server, &current, &mismatch, &line).await.unwrap_err().0.contains("不匹配"));
    assert!(
        Tunnel::start(&server, &mismatch, Arc::default(), 20801, None, |_| {}).await.is_err_and(|e| e.is_auth_denied())
    );
    println!("PASS 绑定指纹能阻止错误本地密钥登录、部署或建立隧道");
    let mut wrong_phrase = next.clone();
    if let Auth::File { passphrase, .. } = &mut wrong_phrase.auth {
        *passphrase = Some("invalid".into());
    }
    assert!(verify_login(&server, &wrong_phrase).await.unwrap_err().0.contains("口令"));
    provision(&server, &first, &next, &second).await.unwrap();
    verify_login(&server, &first).await.unwrap();
    verify_login(&server, &next).await.unwrap();
    let locked = Access {
        auth: Auth::PinnedFile {
            path: root.path().join("relay_next"),
            fingerprint: other.fingerprint.clone(),
            passphrase: None,
        },
        ..current.clone()
    };
    let need = verify_login(&server, &locked).await.unwrap_err();
    assert_eq!(need.unlock_fingerprint(), Some(other.fingerprint.as_str()));
    let unlocked = Access {
        auth: Auth::PinnedFile {
            path: root.path().join("relay_next"),
            fingerprint: other.fingerprint.clone(),
            passphrase: Some("ephemeral test phrase".into()),
        },
        ..current.clone()
    };
    verify_login(&server, &unlocked).await.unwrap();
    println!("PASS Agent 不可用时只解锁同指纹本地私钥并验证登录");
    println!("PASS 仅选定身份、加密密钥、幂等授权、轮换后新旧身份独立登录");
    server.username = "restricted".into();
    assert!(provision(&server, &current, &first, &line).await.unwrap_err().0.contains("授权限制"));
    server.username = "noverify".into();
    assert!(provision(&server, &current, &first, &line).await.unwrap_err().0.contains("复验未通过"));
    println!("PASS 不放宽受限公钥，复验失败不误报成功");
    let host_file = root.path().join("known_hosts");
    let known = std::fs::read_to_string(&host_file).unwrap();
    std::fs::write(&host_file, format!("{known}@revoked {known}")).unwrap();
    let revoked = verify_login(&server, &current).await.unwrap_err();
    assert!(revoked.is_host_error() && revoked.0.contains("撤销"));
}

// 三轮并发传输，同时清算流量，中途切换本机回显端口。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sustained_parallel_io_and_drain() {
    let Ok(py) = std::env::var("RELAY_TEST_PYTHON") else {
        eprintln!("未设置 RELAY_TEST_PYTHON，跳过并发隧道测试");
        return;
    };
    let server = FakeSshd::start(&py);
    let remote = profile(server.port);
    let tmp = tempfile::tempdir().unwrap();
    let mut a = password(&tmp, "secret");
    trust_local(&remote, &mut a).await;
    let local = Arc::new(AtomicU16::new(echo_server().await));
    let tunnel = Tunnel::start(&remote, &a, local.clone(), 25555, None, |_| {}).await.unwrap();
    let stats = tunnel.stats.clone();
    let count = Arc::new(std::sync::atomic::AtomicU64::default());
    let (s, c) = (stats.clone(), count.clone());
    let collect = tokio::spawn(async move {
        loop {
            let drained = s.take_traffic().into_iter().map(|(_, n)| n).sum::<u64>();
            c.fetch_add(drained, std::sync::atomic::Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let mut expected = 0u64;
    for round in 0..3 {
        let mut jobs = Vec::new();
        if round == 1 {
            local.store(echo_server().await, std::sync::atomic::Ordering::SeqCst);
        }
        for i in 0..6 {
            let bytes = 1_048_576 + round * 167 + i * 769;
            expected += bytes as u64;
            let port = tunnel.remote_port;
            jobs.push(tokio::spawn(async move {
                let mut con = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let payload = vec![i as u8 + 1; bytes];
                let mut buf = vec![0u8; bytes];
                let (mut r, mut w) = con.split();
                let (x, y) = tokio::join!(w.write_all(&payload), r.read_exact(&mut buf));
                x.unwrap();
                y.unwrap();
                assert!(payload == buf, "并行回显数据不符");
            }));
        }
        for job in jobs {
            tokio::time::timeout(Duration::from_secs(35), job).await.unwrap().unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    collect.abort();
    let _ = collect.await;
    tunnel.stop();
    let queued = stats.take_traffic().into_iter().map(|(_, n)| n).sum::<u64>();
    let drained = count.load(std::sync::atomic::Ordering::SeqCst) + queued;
    println!(
        "LOAD expected={expected} up={} down={} settled={drained} remaining={queued}",
        stats.bytes_up(),
        stats.bytes_down()
    );
    assert_eq!(stats.bytes_up(), expected);
    assert_eq!(stats.bytes_down(), expected);
    assert_eq!(drained, 2 * expected);
    assert!(stats.take_traffic().is_empty());
}
