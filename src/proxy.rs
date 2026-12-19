//! 本地代理端口探测：找出可用端口并识别它支持 HTTP、SOCKS5 还是两者都支持。

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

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

fn remaining(until: Instant) -> io::Result<Duration> {
    let left = until.saturating_duration_since(Instant::now());
    if left.is_zero() { Err(io::ErrorKind::TimedOut.into()) } else { Ok(left) }
}

fn read_part(sock: &mut TcpStream, bytes: &mut [u8], until: Instant) -> io::Result<usize> {
    sock.set_read_timeout(Some(remaining(until)?))?;
    match sock.read(bytes)? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        n => Ok(n),
    }
}

fn read_full(sock: &mut TcpStream, bytes: &mut [u8], until: Instant) -> io::Result<()> {
    let mut n = 0;
    while n < bytes.len() {
        n += read_part(sock, &mut bytes[n..], until)?;
    }
    Ok(())
}

fn socks_handshake(mut sock: TcpStream) -> io::Result<bool> {
    let until = Instant::now() + TIMEOUT;
    sock.set_write_timeout(Some(TIMEOUT))?;
    sock.write_all(b"\x05\x01\x00")?;
    let mut reply = [0; 2];
    read_full(&mut sock, &mut reply, until)?;
    Ok(reply == [5, 0])
}

// 普通网页服务同样会回应 OPTIONS。只向回环地址发 CONNECT，
// 再通过一次性本机监听端口核实数据能传过去。无需访问外网或解析域名。
fn http_handshake(port: u16) -> io::Result<bool> {
    let until = Instant::now() + TIMEOUT;
    let listener = TcpListener::bind(addr(0))?;
    listener.set_nonblocking(true)?;
    let target = listener.local_addr()?;
    let mut stream = TcpStream::connect_timeout(&addr(port), remaining(until)?)?;
    stream.set_write_timeout(Some(remaining(until)?))?;
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    let mut header = [0; 4096];
    let mut n = 0;
    loop {
        if n == header.len() {
            return Ok(false);
        }
        n += read_part(&mut stream, &mut header[n..], until)?;
        let received = &header[..n];
        if n >= 5 && !received.starts_with(b"HTTP/") {
            return Ok(false);
        }
        if received.windows(4).any(|w| w == b"\r\n\r\n") {
            let first = received.split(|b| *b == b'\n').next().unwrap_or_default();
            let code = std::str::from_utf8(first)
                .ok()
                .and_then(|l| l.split_ascii_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok());
            if !matches!(code, Some(200..=299)) {
                return Ok(false);
            }
            break;
        }
    }
    // 每个探测独立匹配，避免并发探测或无关连接被误判为转发成功。
    let marker = fastrand::u128(..).to_ne_bytes();
    stream.set_write_timeout(Some(remaining(until)?))?;
    stream.write_all(&marker)?;
    loop {
        let left = remaining(until)?;
        match listener.accept() {
            Ok((mut peer, _)) => {
                // Windows 下 accept 得到的套接字可能继承监听端的非阻塞模式。
                peer.set_nonblocking(false)?;
                let mut reply = [0; 16];
                read_full(&mut peer, &mut reply, until)?;
                return Ok(reply == marker);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(left.min(Duration::from_millis(4)));
            }
            Err(e) => return Err(e),
        }
    }
}

pub fn probe_port(port: u16) -> Option<LocalProxy> {
    let socket = TcpStream::connect_timeout(&addr(port), TIMEOUT).ok()?;
    let socks = socks_handshake(socket).unwrap_or(false);
    let http = http_handshake(port).unwrap_or(false);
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
            for conn in listener.incoming().take(2) {
                let _ = conn.unwrap().write_all(b"unrecognized");
            }
        });
        assert_eq!(probe_port(port), None);
        task.join().unwrap();
    }

    #[test]
    fn export_commands() {
        assert_eq!(
            export_command(10802, "http"),
            "export http_proxy=http://127.0.0.1:10802 https_proxy=http://127.0.0.1:10802"
        );
        assert_eq!(export_command(10802, "socks"), "export all_proxy=socks5://127.0.0.1:10802");
        assert_eq!(
            export_command(10802, "mixed"),
            "export http_proxy=http://127.0.0.1:10802 https_proxy=http://127.0.0.1:10802 all_proxy=socks5://127.0.0.1:10802"
        );
    }

    fn fixture(socks: bool, http: bool, fragmented: bool, ordinary: bool) -> Option<LocalProxy> {
        let listener = TcpListener::bind(addr(0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = std::thread::spawn(move || {
            let (mut first, _) = listener.accept().unwrap();
            first.set_nodelay(true).unwrap();
            let mut request = [0; 3];
            first.read_exact(&mut request).unwrap();
            assert_eq!(request, [5, 1, 0]);
            if socks {
                first.write_all(&[5]).unwrap();
                if fragmented {
                    std::thread::sleep(Duration::from_millis(45));
                }
                first.write_all(&[0]).unwrap();
            }
            drop(first);
            let (mut second, _) = listener.accept().unwrap();
            if !http && !ordinary {
                return;
            }
            second.set_nodelay(true).unwrap();
            second.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut request = String::new();
            let mut reader = io::BufReader::new(&mut second);
            io::BufRead::read_line(&mut reader, &mut request).unwrap();
            loop {
                let mut field = String::new();
                assert_ne!(io::BufRead::read_line(&mut reader, &mut field).unwrap(), 0);
                if field == "\r\n" {
                    break;
                }
            }
            assert!(request.starts_with("CONNECT "));
            let addr: SocketAddr = request.split_whitespace().nth(1).unwrap().parse().unwrap();
            assert!(addr.ip().is_loopback());
            if ordinary {
                let response: &[u8] = if http {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                } else {
                    b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\n\r\n"
                };
                second.write_all(response).unwrap();
                return;
            }
            let mut dest = TcpStream::connect(addr).unwrap();
            second.write_all(b"H").unwrap();
            if fragmented {
                std::thread::sleep(Duration::from_millis(45));
            }
            second.write_all(b"TTP/1.1 200 Connection established\r\n\r\n").unwrap();
            let mut token = [0; 16];
            second.read_exact(&mut token).unwrap();
            dest.write_all(&token).unwrap();
        });
        let found = probe_port(port);
        task.join().unwrap();
        found
    }

    #[test]
    fn detects_mixed_proxy() {
        let p = fixture(true, true, false, false).unwrap();
        assert_eq!(p.kind(), "mixed");
        assert_eq!(choose_proxy(vec![Some(p), None]), Some(p));
    }

    #[test]
    fn fragmented_replies_are_read_to_completion() {
        for (socks, http, kind) in [(true, false, "socks"), (false, true, "http"), (true, true, "mixed")] {
            assert_eq!(fixture(socks, http, true, false).unwrap().kind(), kind);
        }
    }

    #[test]
    fn web_servers_do_not_count_as_proxies() {
        assert!(fixture(false, false, false, true).is_none());
        assert!(fixture(false, true, false, true).is_none());
    }
}
