//! 本地代理端口探测：找出可用端口并识别它支持 HTTP、SOCKS5 还是两者都支持。

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub const CANDIDATE_PORTS: [u16; 5] = [7890, 7897, 1080, 10808, 10809];
const TIMEOUT: Duration = Duration::from_millis(400);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalProxy {
    pub port: u16,
    pub http: bool,
    pub socks: bool,
}

impl LocalProxy {
    /// mixed / socks / http / tcp（端口开着但两种协议都没识别出来）
    pub fn kind(&self) -> &'static str {
        match (self.http, self.socks) {
            (true, true) => "mixed",
            (false, true) => "socks",
            (true, false) => "http",
            _ => "tcp",
        }
    }
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

fn exchange(port: u16, payload: &[u8]) -> Vec<u8> {
    let Ok(mut sock) = TcpStream::connect_timeout(&addr(port), TIMEOUT) else { return vec![] };
    let _ = sock.set_read_timeout(Some(TIMEOUT));
    let _ = sock.set_write_timeout(Some(TIMEOUT));
    if sock.write_all(payload).is_err() {
        return vec![];
    }
    let mut buf = [0u8; 16];
    match sock.read(&mut buf) {
        Ok(n) => buf[..n].to_vec(),
        Err(_) => vec![],
    }
}

pub fn probe_port(port: u16) -> Option<LocalProxy> {
    TcpStream::connect_timeout(&addr(port), TIMEOUT).ok()?;
    let socks = exchange(port, b"\x05\x01\x00").starts_with(&[0x05, 0x00]);
    let http = exchange(port, b"OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").starts_with(b"HTTP/");
    (http || socks).then_some(LocalProxy { port, http, socks })
}

/// 并行探测候选端口，preferred（上次检测到的端口）优先。
pub fn detect(preferred: Option<u16>) -> Option<LocalProxy> {
    let mut ports: Vec<u16> = CANDIDATE_PORTS.to_vec();
    if let Some(p) = preferred {
        ports.retain(|&x| x != p);
        ports.insert(0, p);
    }
    let results: Vec<Option<LocalProxy>> = std::thread::scope(|scope| {
        let handles: Vec<_> = ports.iter().map(|&p| scope.spawn(move || probe_port(p))).collect();
        handles.into_iter().map(|h| h.join().ok().flatten()).collect()
    });
    choose_proxy(results)
}

fn choose_proxy(results: Vec<Option<LocalProxy>>) -> Option<LocalProxy> {
    results.into_iter().flatten().find(|p| p.http || p.socks)
}

/// 服务器上使用的代理环境变量命令。
pub fn export_command(remote_port: u16, kind: &str) -> String {
    let http = format!("http://127.0.0.1:{remote_port}");
    let socks = format!("socks5://127.0.0.1:{remote_port}");
    match kind {
        "http" => format!("export http_proxy={http} https_proxy={http}"),
        "socks" => format!("export all_proxy={socks}"),
        _ => format!("export http_proxy={http} https_proxy={http} all_proxy={socks}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn skips_unknown_tcp_before_a_real_proxy() {
        let tcp = LocalProxy { port: 7890, http: false, socks: false };
        let known = LocalProxy { port: 7897, http: true, socks: true };
        assert_eq!(choose_proxy(vec![Some(tcp), Some(known)]), Some(known));
        assert_eq!(choose_proxy(vec![None, Some(tcp)]), None);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = std::thread::spawn(move || {
            for conn in listener.incoming().take(3) {
                let _ = conn.unwrap().write_all(b"unrecognized");
            }
        });
        assert_eq!(probe_port(port), None);
        task.join().unwrap();
    }

    #[test]
    fn export_commands() {
        assert_eq!(export_command(10802, "http"), "export http_proxy=http://127.0.0.1:10802 https_proxy=http://127.0.0.1:10802");
        assert_eq!(export_command(10802, "socks"), "export all_proxy=socks5://127.0.0.1:10802");
        assert_eq!(
            export_command(10802, "mixed"),
            "export http_proxy=http://127.0.0.1:10802 https_proxy=http://127.0.0.1:10802 all_proxy=socks5://127.0.0.1:10802"
        );
    }

    /// 模拟一个同时支持 SOCKS5 和 HTTP 的代理，检测结果应为 mixed
    #[test]
    fn detects_mixed_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut conn in listener.incoming().flatten() {
                let mut buf = [0u8; 64];
                let n = conn.read(&mut buf).unwrap_or(0);
                let reply: &[u8] = if n > 0 && buf[0] == 0x05 { b"\x05\x00" } else { b"HTTP/1.1 200 OK\r\n\r\n" };
                let _ = conn.write_all(reply);
            }
        });
        let found = probe_port(port).expect("端口应可用");
        assert_eq!(found.kind(), "mixed");
        assert_eq!(detect(Some(port)).map(|p| p.port), Some(port));
    }
}
