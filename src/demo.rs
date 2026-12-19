//! 演示模式（环境变量 RELAY_DEMO=1）：生成模拟的网速与流量，用于截图和界面调试。
//! 不连接任何服务器，也不检测本地代理。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use relay::proxy::LocalProxy;
use relay::tunnel::Stats;

use crate::format::MB;

const GB: f64 = 1024.0 * MB;

const BASE: [f64; 4] = [18.0, 3.2, 1.1, 0.6]; // 各服务器的平均下载速度（MB/s）
const LATENCY: [f64; 4] = [38.0, 112.0, 64.0, 210.0];

/// 第 i 台服务器在第 t 秒的 (下载, 上传) B/s：几段正弦叠加 + 随机抖动 + 周期性的突发
fn rate(i: usize, t: f64) -> (f64, f64) {
    let base = BASE[i % BASE.len()] * MB;
    let k = i as f64;
    let wave = 0.55 + 0.25 * (t / 47.0 + k).sin() + 0.15 * (t / 11.0 + 2.0 * k).sin();
    let burst = if ((t / 90.0).floor() as i64 + i as i64) % 5 == 0 { 0.6 } else { 0.0 };
    let down = base * (wave + fastrand::f64() * 0.25 + burst).max(0.02);
    (down, down * (0.04 + 0.03 * (t / 23.0).sin().abs()))
}

pub struct Demo {
    t: f64,
    index: HashMap<String, usize>,
}

impl Demo {
    pub fn start(local_proxy: &mut Option<LocalProxy>, port: &AtomicU16) -> Demo {
        *local_proxy = Some(LocalProxy { port: 7890, http: true, socks: true });
        port.store(7890, Ordering::Relaxed);
        Demo { t: 3600.0, index: HashMap::new() }
    }

    /// 每秒调用一次：给每条模拟连接记上这一秒的流量
    pub fn step(&mut self, links: &[(String, Arc<Stats>)]) {
        self.t += 1.0;
        let mut sorted: Vec<&(String, Arc<Stats>)> = links.iter().collect();
        sorted.sort_by_key(|(a, _)| a.to_lowercase());
        for (alias, stats) in sorted {
            let next = self.index.len();
            let i = *self.index.entry(alias.clone()).or_insert(next);
            let (down, up) = rate(i, self.t);
            stats.simulate(up as u64, down as u64, LATENCY[i % LATENCY.len()] + fastrand::f64() * 6.0);
        }
    }
}

pub struct Traffic {
    pub days: Vec<u64>,              // 昨天、前天……共 13 天
    pub per_server: Vec<(u64, u64)>, // 各服务器 (今日, 累计)
    pub total: u64,
}

/// 流量统计：在线的服务器今天流量多，其余少量；最近 13 天每天 1.5–14 GB，偶尔很少
pub fn traffic(aliases: &[String], online: &[bool]) -> Traffic {
    let mut rng = fastrand::Rng::with_seed(7);
    let days = (1..=13)
        .map(|back| if back % 6 == 0 { (0.3 * GB) as u64 } else { (rng.f64() * 12.5 * GB + 1.5 * GB) as u64 })
        .collect();
    let mut k = 0;
    let per_server: Vec<(u64, u64)> = aliases
        .iter()
        .zip(online)
        .map(|(_, &on)| {
            let today = if on {
                k += 1;
                if k == 1 { 8.1 * GB } else { 1.2 * GB }
            } else {
                rng.f64() * 0.2 * GB
            };
            (today as u64, (today + rng.f64() * 200.0 * GB + 2.0 * GB) as u64)
        })
        .collect();
    let total = per_server.iter().map(|s| s.1).sum();
    Traffic { days, per_server, total }
}

type HistoryPoint = (Vec<(f64, f64)>, f64, f64);

/// 过去 1 小时的历史：每秒 (各服务器的 (下载, 上传), 下载合计, 上传合计)。online[i] 为第 i 台是否在线
pub fn history(online: &[bool]) -> Vec<HistoryPoint> {
    (0..3600)
        .map(|t| {
            let mut k = 0;
            let per: Vec<(f64, f64)> = online
                .iter()
                .map(|&on| {
                    if !on {
                        return (0.0, 0.0);
                    }
                    k += 1;
                    rate(k - 1, t as f64)
                })
                .collect();
            let (d, u) = per.iter().fold((0.0, 0.0), |acc, p| (acc.0 + p.0, acc.1 + p.1));
            (per, d, u)
        })
        .collect()
}
