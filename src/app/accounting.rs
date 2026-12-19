//! 字节只在写入时记一次；定时采样、持久化和连接收尾共享同一份待结算增量。
use super::*;

const SAVE_INTERVAL: f64 = 60.;
const RETRY_SAVE_INTERVAL: f64 = 5.;

pub(super) fn recent_peak(history: &VecDeque<Sample>, wall: f64, range: f64) -> f64 {
    history.iter().filter(|p| p.0 > wall - range && p.0 <= wall).map(|p| p.1 + p.2).fold(0., f64::max)
}

pub(super) fn traffic_shares(rows: impl Iterator<Item = (String, u64)>, total: u64) -> Vec<(Option<String>, u64)> {
    let mut parts = Vec::new();
    let mut remaining = total;
    for (name, bytes) in rows.filter(|(_, n)| *n > 0) {
        if bytes as f64 >= (total as f64 * STACK_MIN_SHARE) {
            parts.push((Some(name), bytes));
            remaining = remaining.saturating_sub(bytes);
        }
    }
    parts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    // 含低占比、已删除及旧版未分配给单机的字节。
    if remaining > 0 {
        parts.push((None, remaining));
    }
    parts
}

impl ServerState {
    fn sample(&mut self, at: f64) {
        let Some(link) = self.online() else {
            self.rate_up = 0.;
            self.rate_down = 0.;
            return;
        };
        let (up, down) = (link.stats.bytes_up(), link.stats.bytes_down());
        let dt = at - self.last_sample;
        if dt <= 0.0 {
            return;
        }
        self.rate_up = up.saturating_sub(self.last_up) as f64 / dt;
        self.rate_down = down.saturating_sub(self.last_down) as f64 / dt;
        self.last_sample = at;
        self.last_up = up;
        self.last_down = down;
        self.peak = self.peak.max(self.rate_up + self.rate_down);
    }
}

impl App {
    // 保存前先把 UI 的最新累计值合并到内存配置，包括即将更名的服务器。
    pub(super) fn snapshot(&mut self) {
        let date = &self.today_date;
        self.store.set_today_bytes(self.today_bytes, date);
        self.store.set_day_bytes(date, self.today_bytes);
        self.store.set_total_bytes(self.total_bytes);
        for (alias, st) in &self.states {
            self.store.set_server_traffic(alias, st.today_bytes, st.total_bytes, date);
        }
    }

    fn collect_at(&mut self, today: String) -> bool {
        let changed = self.today_date != today;
        if changed {
            self.snapshot();
            self.today_bytes = self.store.day_total(&today);
            for (alias, st) in &mut self.states {
                st.today_bytes = self.store.server_traffic_on(alias, &today).0;
            }
            self.today_date = today;
            self.dirty = true;
        }
        for (alias, st) in &mut self.states {
            let stats = st.link.as_ref().map(|l| &l.stats).or(st.pending_stats.as_ref());
            let Some(stats) = stats else { continue };
            for (day, bytes) in stats.take_traffic() {
                self.total_bytes = self.total_bytes.saturating_add(bytes);
                st.total_bytes = st.total_bytes.saturating_add(bytes);
                let day = day.to_string();
                if day == self.today_date {
                    self.today_bytes = self.today_bytes.saturating_add(bytes);
                    st.today_bytes = st.today_bytes.saturating_add(bytes);
                } else {
                    let total = self.store.day_total(&day).saturating_add(bytes);
                    let n = self.store.server_traffic_on(alias, &day).0.saturating_add(bytes);
                    self.store.set_day_bytes(&day, total);
                    self.store.set_server_traffic(alias, n, st.total_bytes, &day);
                }
                self.dirty = true;
            }
        }
        changed
    }

    pub(super) fn collect(&mut self) -> bool {
        self.collect_at(today_str())
    }

    pub(super) fn retire(&mut self, alias: &str) {
        if let Some(st) = self.states.get_mut(alias) {
            st.freeze();
        }
        self.collect();
        if let Some(st) = self.states.get_mut(alias) {
            st.link = None;
            st.pending_stats = None;
        }
    }

    pub(super) fn mark_saved(&mut self) {
        self.dirty = false;
        self.last_flush = monotonic();
        self.exit_warning = None;
    }

    pub(super) fn save(&mut self) -> bool {
        self.collect();
        if !self.dirty {
            return true;
        }
        self.snapshot();
        if self.demo.is_none()
            && let Err(e) = self.store.save()
        {
            self.last_flush = monotonic() - SAVE_INTERVAL + RETRY_SAVE_INTERVAL;
            self.error(&format!("保存失败，将重试：{e}"));
            return false;
        }
        self.mark_saved();
        true
    }

    pub fn tick(&mut self) {
        if let Some(demo) = self.demo.as_mut() {
            let online = self
                .states
                .iter()
                .filter_map(|(a, s)| s.link.as_ref().map(|l| (a.clone(), l.stats.clone())))
                .collect::<Vec<_>>();
            demo.step(&online);
        }
        let changed = self.collect();
        let (wall, at) = (now(), monotonic());
        let (mut down_sum, mut up_sum) = (0., 0.);
        let mut retries = vec![];
        for (alias, st) in &mut self.states {
            st.sample(at);
            push_hist(&mut st.hist, (wall, st.rate_down, st.rate_up));
            down_sum += st.rate_down;
            up_sum += st.rate_up;
            if st.desired && st.status == Status::Err && st.retry_at > 0. && at >= st.retry_at && !st.connecting {
                st.status = Status::Busy;
                st.message = "正在重试…".into();
                retries.push(alias.clone());
            }
        }
        for alias in retries {
            self.connect(&alias);
        }
        push_hist(&mut self.ov_hist, (wall, down_sum, up_sum));
        if self.dirty && (changed || at - self.last_flush >= SAVE_INTERVAL) {
            self.save();
        }
        self.refresh_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delay_changes_rate_not_volume() {
        let mut st = ServerState::new(0, 0);
        st_link(&mut st, 10801, false);
        st.link.as_ref().unwrap().stats.simulate(2 * 1024 * 1024, 0, 5.);
        // 固定单调时钟输入，避免把实际进程启动时间的亚秒舍入误差引入断言。
        st.last_sample = 10.;
        st.sample(12.);
        assert_eq!(st.rate_up, 1048576.);
        let stats = &st.link.as_ref().unwrap().stats;
        assert_eq!(stats.take_traffic()[0].1, 2097152);
        assert!(stats.take_traffic().is_empty());
        st.freeze();
        assert_eq!(st.rate_up, 0.);
    }

    #[test]
    fn peak_uses_time_not_count() {
        let hist = VecDeque::from([(1., 50., 60.), (121., 21., 3.)]);
        assert_eq!(recent_peak(&hist, 121., 60.), 24.);
        assert_eq!(recent_peak(&hist, 121., 600.), 110.);
    }

    #[test]
    fn small_and_deleted_servers_still_count() {
        let split = |n| traffic_shares([("a".into(), 900), ("b".into(), 1100)].into_iter(), n);
        assert_eq!(split(2000)[0], (Some("b".into()), 1100));
        assert_eq!(split(2000).len(), 2);
        assert_eq!(split(2100)[2], (None, 100));
        assert_eq!(traffic_shares(std::iter::empty(), 500), vec![(None, 500)]);
        assert_eq!(traffic_shares(std::iter::once(("a".into(), 500)), 500), vec![(Some("a".into()), 500)]);
    }
}
