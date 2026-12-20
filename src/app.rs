//! 主窗口调度：连接 / 重连、每秒统计、流量落盘、页面刷新、对话框与托盘（移植自 Python 版 window.py）。

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod accounting;
mod identity;
use accounting::{recent_peak, traffic_shares};

use relay::config::{APPEARANCES, CLOSE_ACTIONS, ConfigStore, ServerProfile, today_str};
use relay::proxy::{self, LocalProxy};
use relay::tunnel::{Stats, Tunnel};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel};

use crate::charts::{self, ChartState, OTHER_COLOR, RANGES, SERVER_COLORS, Sample, StackInput};
use crate::format::{fmt_duration, fmt_rate, split_bytes, split_rate};
use crate::{
    AppWindow, CommandItem, DailyData, DayBar, LegendItem, OverviewData, RelayTray, ServerData, ServerRow, SpeedData,
    StackPart, platform, theme,
};

const RETRY_MIN: u64 = 5;
const RETRY_MAX: u64 = 60;
const HISTORY: usize = 3600 + 120; // 网速历史保留 1 小时（每秒一个点）
const STACK_MIN_SHARE: f64 = 0.03; // 今日去向里占比低于 3% 的服务器合并为「其他」
const NO_PROXY: &str = "未检测到本地代理";

pub fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// 控制重试、速率、时长和写盘的间隔不跟随系统时钟的调整。
fn monotonic() -> f64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs_f64()
}

fn next_attempt() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn matches_server(alias: &str, host: &str, key: &str) -> bool {
    key.is_empty() || alias.to_lowercase().contains(key) || host.to_lowercase().contains(key)
}

fn lower_sorted<'a>(keys: impl Iterator<Item = &'a String>) -> Vec<String> {
    let mut v: Vec<String> = keys.cloned().collect();
    v.sort_by_key(|a| a.to_lowercase());
    v
}

/// 只改动有变化的行，避免列表项被重建（会丢失悬停状态）
fn sync_model<T: Clone + PartialEq + 'static>(model: &VecModel<T>, items: Vec<T>) {
    if model.row_count() != items.len() {
        model.set_vec(items);
        return;
    }
    for (i, item) in items.into_iter().enumerate() {
        if model.row_data(i).as_ref() != Some(&item) {
            model.set_row_data(i, item);
        }
    }
}

fn strings(values: &[String]) -> Vec<SharedString> {
    values.iter().map(SharedString::from).collect()
}

// ====================================================================== 事件（后台线程 → 界面线程）
pub enum Event {
    Connected { alias: String, token: u64, tunnel: Tunnel },
    Failed { alias: String, token: u64, error: relay::tunnel::TunnelError, retry: Option<relay::tunnel::Access> },
    Closed { alias: String, token: u64 },
    Proxy(Option<LocalProxy>),
    Show,
    Quit,
}

thread_local! {
    static APP: RefCell<Option<App>> = const { RefCell::new(None) };
}

/// 在界面线程上访问 App；正在被占用时（回调重入）推迟到下一轮事件循环
pub fn with_app(f: impl FnOnce(&mut App) + 'static) {
    APP.with(|cell| match cell.try_borrow_mut() {
        Ok(mut guard) => {
            if let Some(app) = guard.as_mut() {
                f(app);
            }
        }
        Err(_) => Timer::single_shot(Duration::ZERO, move || with_app(f)),
    });
}

/// 后台线程把事件投递给界面线程
pub fn post(event: Event) {
    let _ = slint::invoke_from_event_loop(move || with_app(move |app| app.handle(event)));
}

// ====================================================================== 状态
#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Off,
    Busy,
    On,
    Err,
}

impl Status {
    fn key(self) -> &'static str {
        match self {
            Status::Off => "off",
            Status::Busy => "busy",
            Status::On => "on",
            Status::Err => "err",
        }
    }
}

/// 一条已建立的连接（演示模式下 tunnel 为 None，只有模拟的统计数据）
struct Link {
    tunnel: Option<Tunnel>,
    remote_port: u16,
    stats: Arc<Stats>,
}

impl Link {
    fn session_bytes(&self) -> f64 {
        self.stats.bytes_up() as f64 + self.stats.bytes_down() as f64
    }
}

struct ServerState {
    desired: bool,
    link: Option<Link>,
    token: u64,
    connecting: bool,
    pending_task: Option<tokio::task::AbortHandle>,
    pending_stats: Option<Arc<Stats>>,
    status: Status,
    message: String,
    retry_at: f64,
    retry_delay: u64,
    hist: VecDeque<Sample>,
    last_sample: f64,
    last_up: u64,
    last_down: u64,
    rate_up: f64,
    rate_down: f64,
    connected_at: f64,
    peak: f64,
    today_bytes: u64,
    total_bytes: u64,
}

impl ServerState {
    fn new(today: u64, total: u64) -> Self {
        Self {
            desired: false,
            link: None,
            token: 0,
            connecting: false,
            pending_task: None,
            pending_stats: None,
            status: Status::Off,
            message: String::new(),
            retry_at: 0.0,
            retry_delay: RETRY_MIN,
            hist: VecDeque::with_capacity(HISTORY),
            last_sample: monotonic(),
            last_up: 0,
            last_down: 0,
            rate_up: 0.0,
            rate_down: 0.0,
            connected_at: 0.0,
            peak: 0.0,
            today_bytes: today,
            total_bytes: total,
        }
    }

    fn online(&self) -> Option<&Link> {
        if self.status == Status::On { self.link.as_ref() } else { None }
    }

    fn freeze(&mut self) {
        self.token = 0;
        self.connecting = false;
        self.retry_at = 0.;
        self.rate_up = 0.;
        self.rate_down = 0.;
        if let Some(stats) = &self.pending_stats {
            stats.seal();
        }
        if let Some(task) = self.pending_task.take() {
            task.abort();
        }
        if let Some(link) = &self.link {
            if let Some(t) = &link.tunnel {
                t.stop();
            }
            link.stats.seal();
        }
    }

    fn drop_link(&mut self) {
        self.freeze();
        self.pending_stats = None;
        self.link = None;
    }

    fn fail(&mut self, message: String, auth_denied: bool) {
        self.connecting = false;
        self.pending_task = None;
        self.token = 0;
        self.status = Status::Err;
        self.message = message;
        if auth_denied {
            self.desired = false;
            self.retry_at = 0.;
        } else {
            schedule_retry(self);
        }
    }
}

/// 空的浮点迭代器求和会得到 -0.0。总览始终从正零累计在线流量。
fn online_session_bytes<'a>(states: impl Iterator<Item = &'a ServerState>) -> f64 {
    states.filter_map(ServerState::online).fold(0.0, |total, link| total + link.session_bytes())
}

fn push_hist(hist: &mut VecDeque<Sample>, sample: Sample) {
    if hist.back().is_some_and(|last| last.0 > sample.0) {
        hist.clear(); // 墙钟回拨，避免绘制逆向折线
    }
    if hist.len() >= HISTORY {
        hist.pop_front();
    }
    hist.push_back(sample);
}

/// 界面上持久的列表模型：只做增量更新
struct Models {
    servers: Rc<VecModel<ServerRow>>,
    commands: Rc<VecModel<CommandItem>>,
    ov_values: Rc<VecModel<SharedString>>,
    ov_units: Rc<VecModel<SharedString>>,
    sv_values: Rc<VecModel<SharedString>>,
    sv_units: Rc<VecModel<SharedString>>,
    stack: Rc<VecModel<StackPart>>,
    legend1: Rc<VecModel<LegendItem>>,
    legend2: Rc<VecModel<LegendItem>>,
    bars: Rc<VecModel<DayBar>>,
}

impl Models {
    fn new() -> Self {
        Self {
            servers: Rc::new(VecModel::default()),
            commands: Rc::new(VecModel::default()),
            ov_values: Rc::new(VecModel::default()),
            ov_units: Rc::new(VecModel::default()),
            sv_values: Rc::new(VecModel::default()),
            sv_units: Rc::new(VecModel::default()),
            stack: Rc::new(VecModel::default()),
            legend1: Rc::new(VecModel::default()),
            legend2: Rc::new(VecModel::default()),
            bars: Rc::new(VecModel::default()),
        }
    }
}

pub struct App {
    ui: AppWindow,
    tray: RelayTray,
    store: ConfigStore,
    servers: HashMap<String, ServerProfile>,
    states: HashMap<String, ServerState>,
    local_proxy: Option<LocalProxy>,
    proxy_port: Arc<AtomicU16>,
    proxy_checking: bool,
    proxy_checked: bool,
    ov_hist: VecDeque<Sample>,
    today_bytes: u64,
    total_bytes: u64,
    last_flush: f64,
    exit_warning: Option<Instant>,
    today_date: String,
    closing: bool,
    dirty: bool,
    current: String, // "" 为总览
    search: String,
    ov_chart: ChartState,
    sv_chart: ChartState,
    stack_hover: Option<f32>,
    daily_hover: Option<f32>,
    keys: identity::Manager,
    editing: Option<String>, // 编辑服务器对话框：原名称；None 为添加
    confirm_alias: Option<String>,
    palette: theme::Palette,
    visible: bool,
    models: Models,
    toast_timer: Timer,
    frame_timer: Timer,
    frame_ms: u64,
    runtime: tokio::runtime::Handle,
    demo: Option<crate::demo::Demo>,
}

impl App {
    pub fn new(
        ui: AppWindow,
        tray: RelayTray,
        store: ConfigStore,
        runtime: tokio::runtime::Handle,
        demo: bool,
    ) -> Self {
        let servers: HashMap<String, ServerProfile> =
            store.load_servers().into_iter().map(|p| (p.alias.clone(), p)).collect();
        let states = servers
            .keys()
            .map(|a| {
                let (today, total) = store.server_traffic(a);
                (a.clone(), ServerState::new(today, total))
            })
            .collect();
        let today_bytes = store.today_bytes();
        let total_bytes = store.total_bytes();
        let mut app = App {
            ui,
            tray,
            store,
            servers,
            states,
            local_proxy: None,
            proxy_port: Arc::new(AtomicU16::new(0)),
            proxy_checking: false,
            proxy_checked: false,
            ov_hist: VecDeque::with_capacity(HISTORY),
            today_bytes,
            total_bytes,
            last_flush: monotonic(),
            exit_warning: None,
            today_date: today_str(),
            closing: false,
            dirty: false,
            current: String::new(),
            search: String::new(),
            ov_chart: ChartState::default(),
            sv_chart: ChartState::default(),
            stack_hover: None,
            daily_hover: None,
            keys: identity::Manager::default(),
            editing: None,
            confirm_alias: None,
            palette: theme::palette(false, "default"),
            visible: true,
            models: Models::new(),
            toast_timer: Timer::default(),
            frame_timer: Timer::default(),
            frame_ms: 0,
            runtime,
            demo: None,
        };
        app.bind_models();
        app.ui.set_version(env!("CARGO_PKG_VERSION").into());
        app.ui.set_terminal_hint(platform::terminal_hint().into());
        if demo {
            app.demo = Some(crate::demo::Demo::start(&mut app.local_proxy, &app.proxy_port));
            app.proxy_checked = true;
        }
        app.apply_theme();
        app.update_tray();
        app.rebuild_servers();
        if let Some(message) = app.store.startup_error() {
            app.error(&message);
        } else if !demo {
            match app.store.migrate_passwords() {
                Ok(n) if n > 0 => app.toast(&format!("已将 {n} 个密码移至系统凭据库")),
                Err(e) => app.error(&format!("密码迁移失败，原设置已保留：{e}")),
                _ => {}
            }
        }
        app
    }

    pub fn install(app: App) {
        APP.with(|cell| *cell.borrow_mut() = Some(app));
    }

    fn bind_models(&self) {
        let m = &self.models;
        self.ui.set_servers(ModelRc::from(m.servers.clone()));
        self.ui.set_stack_parts(ModelRc::from(m.stack.clone()));
        self.ui.set_legend1(ModelRc::from(m.legend1.clone()));
        self.ui.set_legend2(ModelRc::from(m.legend2.clone()));
    }

    // ================================================================ 事件
    fn handle(&mut self, event: Event) {
        match event {
            Event::Connected { alias, token, tunnel } => self.on_connected(&alias, token, tunnel),
            Event::Failed { alias, token, error, retry } => self.connection_error(&alias, token, error, retry),
            Event::Closed { alias, token } => self.on_closed(&alias, token),
            Event::Proxy(result) => self.on_proxy(result),
            Event::Show => self.show_window(),
            Event::Quit => self.quit(),
        }
    }

    // ================================================================ 连接
    pub fn toggle(&mut self, alias: &str, checked: bool) {
        let Some(st) = self.states.get_mut(alias) else { return };
        st.desired = checked;
        if checked {
            st.retry_delay = RETRY_MIN;
            if self.demo.is_some() {
                let port = self.store.last_port(alias).unwrap_or(10801);
                st_link(st, port, false);
            } else {
                self.connect(alias);
            }
        } else {
            st.status = Status::Off;
            st.message.clear();
            self.retire(alias);
            self.save();
        }
        self.refresh_all();
    }

    fn connect(&mut self, alias: &str) {
        self.connect_trusted(alias, None);
    }

    fn connect_trusted(&mut self, alias: &str, retry: Option<relay::tunnel::Access>) {
        let Some(profile) = self.servers.get(alias).cloned() else { return };
        let Some(st) = self.states.get_mut(alias) else { return };
        if !st.desired || st.connecting || st.link.is_some() || self.closing {
            return;
        }
        st.retry_at = 0.0;
        if self.local_proxy.is_none() {
            st.status = Status::Err;
            st.message = NO_PROXY.into();
            schedule_retry(st);
            return;
        }
        if let Err(e) = self.store.check_ssh_current() {
            st.fail(e.to_string(), true);
            self.refresh_all();
            return;
        }
        let access = match retry.map_or_else(|| self.connect_access(&profile), Ok) {
            Ok(a) => a,
            Err(message) => {
                if let Some(st) = self.states.get_mut(alias) {
                    st.fail(message, true);
                }
                self.refresh_all();
                return;
            }
        };
        let st = self.states.get_mut(alias).unwrap();
        st.connecting = true;
        let token = next_attempt();
        st.token = token;
        if st.status != Status::Busy {
            st.status = Status::Busy;
            st.message = "正在连接…".into();
        }
        let base = self.store.base_port();
        let preferred = self.store.last_port(alias);
        let local = self.proxy_port.clone();
        let alias = alias.to_string();
        let stats = Arc::new(Stats::default());
        st.pending_stats = Some(stats.clone());
        let task = self.runtime.spawn(async move {
            let closed_alias = alias.clone();
            let on_closed = move |_reason: String| post(Event::Closed { alias: closed_alias, token });
            match Tunnel::start_with_stats(&profile, &access, local, base, preferred, stats, on_closed).await {
                Ok(tunnel) => post(Event::Connected { alias, token, tunnel }),
                Err(error) => {
                    let retry = error.untrusted_fingerprint().is_some().then_some(access);
                    post(Event::Failed { alias, token, error, retry });
                }
            }
        });
        st.pending_task = Some(task.abort_handle());
    }

    fn on_connected(&mut self, alias: &str, token: u64, tunnel: Tunnel) {
        let closing = self.closing;
        let Some(st) = self.states.get_mut(alias) else { return };
        if token == 0 || token != st.token || !st.desired || !st.connecting || closing {
            tunnel.stop();
            return;
        }
        st.connecting = false;
        st.pending_task = None;
        st.pending_stats = None;
        let alive = tunnel.alive();
        let port = tunnel.remote_port;
        st.link = Some(Link { remote_port: port, stats: tunnel.stats.clone(), tunnel: Some(tunnel) });
        if !alive {
            self.on_closed(alias, token);
            return;
        }
        st.status = Status::On;
        st.message.clear();
        st.retry_delay = RETRY_MIN;
        st.last_up = 0;
        st.last_down = 0;
        st.connected_at = monotonic();
        st.last_sample = st.connected_at;
        st.peak = 0.0;
        self.store.set_last_port(alias, port);
        self.dirty = true;
        self.save();
        self.refresh_all();
    }

    fn on_failed(&mut self, alias: &str, token: u64, message: String, auth_denied: bool) {
        let Some(st) = self.states.get_mut(alias) else { return };
        if token == 0 || token != st.token || !st.desired || !st.connecting {
            return;
        }
        self.retire(alias);
        self.states.get_mut(alias).unwrap().fail(message, auth_denied);
        self.refresh_all();
    }

    fn on_closed(&mut self, alias: &str, token: u64) {
        let Some(st) = self.states.get(alias) else { return };
        if token != st.token || st.link.is_none() {
            return;
        }
        self.retire(alias);
        self.save();
        let st = self.states.get_mut(alias).unwrap();
        if st.desired && !self.closing {
            st.status = Status::Busy;
            st.message = "连接中断，正在重连…".into();
            self.connect(alias);
        } else {
            st.status = Status::Off;
        }
        self.refresh_all();
    }

    // ================================================================ 本地代理
    pub fn check_proxy(&mut self) {
        if self.proxy_checking || self.demo.is_some() {
            return;
        }
        self.proxy_checking = true;
        let preferred = self.local_proxy.map(|p| p.port);
        std::thread::spawn(move || post(Event::Proxy(proxy::detect(preferred))));
    }

    fn on_proxy(&mut self, result: Option<LocalProxy>) {
        self.proxy_checking = false;
        self.proxy_checked = true;
        let result = result.filter(|p| p.http || p.socks);
        self.local_proxy = result;
        self.proxy_port.store(result.map_or(0, |p| p.port), Ordering::Relaxed);
        if result.is_some() {
            let waiting: Vec<String> = self
                .states
                .iter()
                .filter(|(_, st)| {
                    st.desired
                        && st.status == Status::Err
                        && st.link.is_none()
                        && !st.connecting
                        && st.message == NO_PROXY
                })
                .map(|(a, _)| a.clone())
                .collect();
            for alias in waiting {
                self.connect(&alias);
            }
        }
        self.refresh_settings_proxy();
        self.refresh_all();
    }

    fn proxy_status(&self) -> (String, i32) {
        match self.local_proxy {
            Some(p) => (format!("127.0.0.1:{}", p.port), 1),
            None if !self.proxy_checked => ("正在检测…".into(), 0),
            None => ("检测端口 7890 / 7897 / 1080 / 10808 / 10809".into(), 2),
        }
    }

    fn refresh_settings_proxy(&self) {
        let (text, state) = self.proxy_status();
        self.ui.set_st_proxy_text(text.into());
        self.ui.set_st_proxy_state(state);
    }

    fn proxy_kind(&self) -> Option<&'static str> {
        self.local_proxy.filter(|p| p.http || p.socks).map(|p| p.kind())
    }

    // ================================================================ 每帧（图表动画）
    /// 帧间隔：整窗重绘开销不小，按曲线滚动速度取够用的帧率。
    /// 1 分钟档约 15 像素/秒，30 帧已经平滑；窗口不在前台时降到 10 帧；悬停在图上时保持 30 帧。
    fn frame_interval(&self) -> u64 {
        let (range, hovering) = if self.current.is_empty() {
            (self.ov_chart.range, self.ui.get_ov_chart_hovering())
        } else {
            (self.sv_chart.range, self.ui.get_sv_chart_hovering())
        };
        if hovering {
            return 33;
        }
        let base = match range {
            60 => 33,
            600 => 66,
            _ => 100,
        };
        use slint::winit_030::WinitWindowAccessor;
        let focused = self.ui.window().with_winit_window(|w| w.has_focus()).unwrap_or(true);
        if focused { base } else { base.max(100) }
    }

    pub fn schedule_frames(&mut self) {
        let ms = self.frame_interval();
        if ms != self.frame_ms {
            self.frame_ms = ms;
            self.frame_timer.start(TimerMode::Repeated, Duration::from_millis(ms), || with_app(|a| a.frame()));
        }
    }

    pub fn frame(&mut self) {
        self.schedule_frames();
        if !self.visible || self.ui.window().is_minimized() {
            return;
        }
        let now = now();
        let ui = &self.ui;
        ui.set_win_maximized(ui.window().is_maximized());
        let busy = self.states.values().any(|s| s.status == Status::Busy);
        if busy {
            ui.set_pulse(((now % 1.2) / 1.2) as f32);
        }
        if self.current.is_empty() {
            let hover = ui.get_ov_chart_hovering().then(|| ui.get_ov_chart_pointer());
            let data =
                self.ov_chart.frame(now, &self.ov_hist, ui.get_ov_chart_width(), ui.get_ov_chart_height(), hover);
            ui.set_ov_chart(data);
        } else {
            let empty = VecDeque::new();
            let hist = self.states.get(&self.current).map_or(&empty, |s| &s.hist);
            let hover = ui.get_sv_chart_hovering().then(|| ui.get_sv_chart_pointer());
            let data = self.sv_chart.frame(now, hist, ui.get_sv_chart_width(), ui.get_sv_chart_height(), hover);
            ui.set_sv_chart(data);
        }
    }

    // ================================================================ 刷新
    fn status_text(st: &ServerState) -> (String, &'static str) {
        match st.status {
            Status::On => (format!("已连接 · {}", fmt_duration(monotonic() - st.connected_at)), "green"),
            Status::Busy => (if st.message.is_empty() { "正在连接…".into() } else { st.message.clone() }, "orange"),
            Status::Err => {
                let mut text = st.message.clone();
                if st.desired && st.retry_at > 0.0 {
                    text += &format!(" · {} 秒后重试", (st.retry_at - monotonic()).round().max(0.0));
                }
                (text, "red")
            }
            Status::Off => ("未连接".into(), ""),
        }
    }

    fn rebuild_servers(&mut self) {
        if !self.current.is_empty() && !self.servers.contains_key(&self.current) {
            self.current.clear();
        }
        self.ui.set_has_servers(!self.servers.is_empty());
        let current = self.current.clone();
        self.select(&current);
        self.refresh_all();
    }

    pub fn search(&mut self, text: &str) {
        self.search = text.trim().to_lowercase();
        self.refresh_sidebar();
    }

    pub fn select(&mut self, key: &str) {
        let changed = key != self.current;
        self.current = key.to_string();
        self.ui.set_current(key.into());
        self.update_identity_hint();
        if !key.is_empty() {
            if changed {
                self.sv_chart.reset();
            }
            self.refresh_server_page();
        }
        self.frame();
    }

    fn refresh_sidebar(&self) {
        let rows = lower_sorted(self.servers.keys())
            .into_iter()
            .filter(|alias| matches_server(alias, &self.servers[alias].hostname, &self.search))
            .map(|alias| {
                let st = &self.states[&alias];
                let trail = match st.status {
                    Status::On if self.proxy_kind().is_none() => "无代理".into(),
                    Status::On => st
                        .online()
                        .and_then(|l| l.stats.latency_ms())
                        .map_or("在线".to_string(), |ms| format!("{ms:.0} ms")),
                    Status::Busy => "连接中".into(),
                    Status::Err => "失败".into(),
                    Status::Off => String::new(),
                };
                ServerRow {
                    visible: true,
                    name: alias.into(),
                    status: st.status.key().into(),
                    trail: trail.into(),
                    checked: st.desired,
                }
            })
            .collect();
        sync_model(&self.models.servers, rows);
    }

    fn refresh_all(&mut self) {
        self.refresh_sidebar();
        self.refresh_overview();
        if !self.current.is_empty() {
            self.refresh_server_page();
        }
    }

    fn refresh_overview(&mut self) {
        let (down, up) = self.states.values().fold((0.0, 0.0), |(d, u), s| (d + s.rate_down, u + s.rate_up));
        let online = self.states.values().filter(|s| s.status == Status::On).count();
        let range = self.ov_chart.range as usize;
        let peak = recent_peak(&self.ov_hist, now(), range as f64);
        self.ui.set_proxy_missing(online > 0 && self.proxy_kind().is_none());
        let (value, unit) = split_rate(down + up);
        self.ui.set_ov_speed(SpeedData {
            cap: format!("{online} 台在线 · 共 {} 台", self.states.len()).into(),
            value: value.into(),
            unit: unit.into(),
            down: fmt_rate(down).into(),
            up: fmt_rate(up).into(),
            chip: format!("峰值 {}", fmt_rate(peak)).into(),
            chip_color: "green".into(),
            chip_text: range_text(self.ov_chart.range).into(),
            ..Default::default()
        });
        let session = online_session_bytes(self.states.values());
        let stats = [split_bytes(self.today_bytes as f64), split_bytes(session), split_bytes(self.total_bytes as f64)];
        sync_model(&self.models.ov_values, strings(&stats.iter().map(|s| s.0.clone()).collect::<Vec<_>>()));
        sync_model(&self.models.ov_units, strings(&stats.iter().map(|s| s.1.clone()).collect::<Vec<_>>()));
        let hint = self.refresh_stack();
        self.refresh_daily();
        self.refresh_commands();
        let data = OverviewData {
            stat_values: ModelRc::from(self.models.ov_values.clone()),
            stat_units: ModelRc::from(self.models.ov_units.clone()),
            stack_hint: hint.into(),
            commands: ModelRc::from(self.models.commands.clone()),
        };
        if self.ui.get_ov_data() != data {
            self.ui.set_ov_data(data);
        }
    }

    fn refresh_stack(&self) -> String {
        let colors: HashMap<String, &str> = lower_sorted(self.servers.keys())
            .into_iter()
            .enumerate()
            .map(|(i, a)| (a, SERVER_COLORS[i % SERVER_COLORS.len()]))
            .collect();
        let mut inputs = Vec::new();
        let rows = self.states.iter().map(|(alias, st)| (alias.clone(), st.today_bytes));
        for (alias, bytes) in traffic_shares(rows, self.today_bytes) {
            let color = theme::color(alias.as_ref().and_then(|key| colors.get(key)).copied().unwrap_or(OTHER_COLOR));
            inputs.push(StackInput { name: alias.unwrap_or_else(|| "其他".into()), bytes: bytes as f64, color });
        }
        let out = charts::stack(
            &inputs,
            self.ui.get_stack_width().max(1.0),
            theme::card_color(&self.palette),
            self.stack_hover,
        );
        sync_model(&self.models.stack, out.parts);
        sync_model(&self.models.legend1, out.legend1);
        sync_model(&self.models.legend2, out.legend2);
        out.hint
    }

    pub fn stack_pointer(&mut self, x: f32, y: f32) {
        self.stack_hover = (x >= 0.0 && (0.0..=28.0).contains(&y)).then_some(x);
        self.refresh_overview();
    }

    fn refresh_daily(&self) {
        let days: HashMap<String, u64> = self.store.day_bytes().into_iter().collect();
        let today = chrono::Local::now().date_naive();
        let mut values: Vec<(String, f64)> = (1..14)
            .rev()
            .map(|back| {
                let day = today - chrono::Duration::days(back);
                let key = day.format("%Y-%m-%d").to_string();
                (day.format("%m-%d").to_string(), days.get(&key).copied().unwrap_or(0) as f64)
            })
            .collect();
        values.push((today.format("%m-%d").to_string(), self.today_bytes as f64));
        let (data, bars) = charts::daily(
            &values,
            self.ui.get_daily_width().max(1.0),
            self.ui.get_daily_height().max(1.0),
            self.daily_hover,
        );
        sync_model(&self.models.bars, bars);
        let data = DailyData { bars: ModelRc::from(self.models.bars.clone()), ..data };
        if self.ui.get_daily() != data {
            self.ui.set_daily(data);
        }
    }

    pub fn daily_pointer(&mut self, x: f32) {
        self.daily_hover = (x >= 0.0).then_some(x);
        self.refresh_daily();
    }

    fn refresh_commands(&self) {
        let kind = self.proxy_kind();
        let items: Vec<CommandItem> = lower_sorted(self.servers.keys())
            .into_iter()
            .filter_map(|alias| {
                let link = self.states[&alias].online()?;
                let command = proxy::export_command(link.remote_port, kind?);
                Some(CommandItem { body: command_body(&command).into(), command: command.into(), alias: alias.into() })
            })
            .collect();
        sync_model(&self.models.commands, items);
    }

    fn refresh_server_page(&mut self) {
        let alias = self.current.clone();
        let (Some(st), Some(profile)) = (self.states.get(&alias), self.servers.get(&alias)) else { return };
        let link = st.online();
        self.update_key_action(link);
        let latency = link.and_then(|l| l.stats.latency_ms());
        let unavailable = link.is_some() && self.proxy_kind().is_none();
        let (status, status_color) = if unavailable {
            ("SSH 已连接，本地代理不可用".to_string(), "orange")
        } else {
            Self::status_text(st)
        };
        let port = link.map(|l| l.remote_port).or(self.store.last_port(&alias));
        let (value, unit) = split_rate(st.rate_down + st.rate_up);
        let (chip, chip_color, chip_text) = match link {
            Some(l) if unavailable => ("代理不可用".into(), "orange", format!("远程端口 {}", l.remote_port)),
            Some(l) => (
                latency.map_or("在线".into(), |ms| format!("延迟 {ms:.0} ms")),
                "green",
                format!("远程端口 {}", l.remote_port),
            ),
            None => ("未连接".into(), "gray", "连接后开始统计".into()),
        };
        let (peak, avg, elapsed) = match link {
            Some(l) => {
                let elapsed = (monotonic() - st.connected_at).max(1.0);
                (fmt_rate(st.peak), fmt_rate(l.session_bytes() / elapsed), fmt_duration(elapsed))
            }
            None => ("—".into(), "—".into(), "—".into()),
        };
        self.ui.set_sv_speed(SpeedData {
            cap: profile.address().into(),
            value: value.into(),
            unit: unit.into(),
            down: fmt_rate(st.rate_down).into(),
            up: fmt_rate(st.rate_up).into(),
            chip: chip.into(),
            chip_color: chip_color.into(),
            chip_text: chip_text.into(),
            peak: peak.into(),
            avg: avg.into(),
            elapsed: elapsed.into(),
        });
        let session = link.map_or(("—".to_string(), String::new()), |l| split_bytes(l.session_bytes()));
        let stats = [session, split_bytes(st.today_bytes as f64), split_bytes(st.total_bytes as f64)];
        sync_model(&self.models.sv_values, strings(&stats.iter().map(|s| s.0.clone()).collect::<Vec<_>>()));
        sync_model(&self.models.sv_units, strings(&stats.iter().map(|s| s.1.clone()).collect::<Vec<_>>()));
        let command =
            link.zip(self.proxy_kind()).map_or(String::new(), |(l, kind)| proxy::export_command(l.remote_port, kind));
        let data = ServerData {
            status: status.into(),
            status_color: status_color.into(),
            checked: st.desired,
            address: profile.address().into(),
            port: port.map_or("—".into(), |p| p.to_string()).into(),
            latency: latency.map_or("—".into(), |ms| format!("{ms:.0} ms")).into(),
            stat_values: ModelRc::from(self.models.sv_values.clone()),
            stat_units: ModelRc::from(self.models.sv_units.clone()),
            command: command.as_str().into(),
            command_body: command_body(&command).into(),
        };
        if self.ui.get_sv_data() != data {
            self.ui.set_sv_data(data);
        }
    }

    pub fn set_range(&mut self, server_page: bool, index: i32) {
        let range = RANGES[index.clamp(0, 2) as usize];
        if server_page {
            self.sv_chart.set_range(range)
        } else {
            self.ov_chart.set_range(range)
        }
        self.refresh_all();
        self.frame();
    }

    // ================================================================ 外观
    fn effective_dark(&self) -> bool {
        match self.store.appearance().as_str() {
            "dark" => true,
            "light" => false,
            _ => self.ui.get_system_dark(),
        }
    }

    pub fn apply_theme(&mut self) {
        self.palette = theme::palette(self.effective_dark(), &self.store.tint());
        theme::apply(&self.ui, &self.palette);
        self.ui.set_theme_text(if self.palette.dark { "浅色模式" } else { "深色模式" }.into());
        let appearance = APPEARANCES.iter().position(|a| *a == self.store.appearance()).unwrap_or(2);
        self.ui.set_st_appearance(appearance as i32);
        self.ui.set_st_tint(self.store.tint().into());
        self.refresh_all();
    }

    pub fn set_appearance(&mut self, index: i32) {
        self.setting(|store| store.set_appearance(APPEARANCES[index.clamp(0, 2) as usize]));
        self.apply_theme();
    }

    pub fn toggle_dark(&mut self) {
        let index = if self.palette.dark { 0 } else { 1 };
        self.set_appearance(index);
    }

    pub fn set_tint(&mut self, tint: &str) {
        self.setting(|store| store.set_tint(tint));
        self.apply_theme();
    }

    pub fn set_close_action(&mut self, index: i32) {
        self.setting(|store| store.set_close_action(CLOSE_ACTIONS[index.clamp(0, 1) as usize]));
        self.ui.set_st_close(if self.store.close_action() == "tray" { 0 } else { 1 });
        self.update_tray();
    }

    fn setting(&mut self, update: impl FnOnce(&mut ConfigStore)) -> bool {
        self.collect();
        self.snapshot();
        let mut next = self.store.clone();
        update(&mut next);
        if self.demo.is_none()
            && let Err(e) = next.save()
        {
            self.error(&format!("设置未保存：{e}"));
            return false;
        }
        self.store = next;
        self.mark_saved();
        true
    }

    fn update_tray(&self) {
        if self.store.close_action() == "tray" {
            let _ = self.tray.show();
        } else {
            let _ = self.tray.hide();
        }
    }

    // ================================================================ 窗口
    pub fn show_window(&mut self) {
        self.visible = true;
        let _ = self.ui.show();
        self.ui.window().set_minimized(false);
        use slint::winit_030::WinitWindowAccessor;
        self.ui.window().with_winit_window(|w| w.focus_window());
        self.frame();
    }

    /// 点关闭（自绘按钮、Alt+F4、macOS 红灯）：设为「系统托盘」时只隐藏窗口，隧道保持连接
    pub fn request_close(&mut self) {
        if !self.closing && self.store.close_action() == "tray" {
            self.visible = false;
            let _ = self.ui.hide();
            return;
        }
        self.quit();
    }

    pub fn quit(&mut self) {
        if self.closing {
            return;
        }
        self.closing = true;
        for st in self.states.values_mut() {
            st.desired = false;
            st.freeze();
            st.status = Status::Off;
        }
        let saved = self.save();
        for st in self.states.values_mut() {
            st.drop_link();
        }
        if !saved && !self.exit_warning.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
            self.closing = false;
            self.exit_warning = Some(Instant::now());
            self.show_window();
            self.refresh_all();
            self.error("流量保存失败，10 秒内再次退出将放弃未保存的数据");
            return;
        }
        let _ = self.tray.hide();
        let _ = self.ui.hide();
        let _ = slint::quit_event_loop();
    }

    // ================================================================ 提示条与复制
    fn toast(&mut self, message: &str) {
        self.notify(message, false);
    }

    fn error(&mut self, message: &str) {
        self.notify(message, true);
    }

    fn notify(&mut self, message: &str, failed: bool) {
        self.ui.set_toast_error(failed);
        self.ui.set_toast_text(message.into());
        self.ui.set_toast_shown(true);
        let ui = self.ui.as_weak();
        self.toast_timer.start(
            TimerMode::SingleShot,
            Duration::from_millis(if failed { 6000 } else { 1800 }),
            move || {
                if let Some(ui) = ui.upgrade() {
                    ui.set_toast_shown(false);
                }
            },
        );
    }

    fn copy(&mut self, text: &str, message: &str) {
        if platform::copy_text(text) {
            self.toast(message);
        } else {
            self.error("无法访问剪贴板");
        }
    }

    pub fn copy_one(&mut self, alias: &str, command: &str) {
        if command.is_empty() || self.proxy_kind().is_none() {
            self.error("当前没有可用的代理命令");
        } else {
            self.copy(command, &format!("已复制 {alias} 的命令"));
        }
    }

    pub fn copy_all(&mut self) {
        let items: Vec<CommandItem> = self.models.commands.iter().collect();
        if items.is_empty() {
            self.error("暂无可复制的命令");
            return;
        }
        let text = items.iter().map(|c| format!("# {}\n{}", c.alias, c.command)).collect::<Vec<_>>().join("\n\n");
        self.copy(&text, "已复制全部命令");
    }

    pub fn copy_ssh(&mut self) {
        if let Some(p) = self.servers.get(&self.current) {
            let key = match self.terminal_key(&self.current) {
                Ok(key) => key,
                Err(e) => return self.error(&e),
            };
            let text = platform::ssh_command(p, key.as_deref());
            if text.is_empty() {
                self.error("该路径无法安全地复制到终端，请使用打开终端");
            } else {
                self.copy(&text, "已复制 SSH 命令");
            }
        }
    }

    pub fn copy_password(&mut self) {
        if self.demo.is_some() {
            self.error("演示模式不会访问本机凭据");
            return;
        }
        if let Err(e) = self.store.check_ssh_current() {
            self.error(&e.to_string());
            return;
        }
        if self.store.login_mode(&self.current) == "invalid" {
            self.edit_server();
            return;
        }
        if self.ui.global::<crate::Identity>().get_key_mode() {
            self.bound_public();
            return;
        }
        let password = match self.store.read_password(&self.current) {
            Ok(p) => zeroize::Zeroizing::new(p),
            Err(e) => return self.error(&e),
        };
        if password.is_empty() {
            self.error("该服务器未设置密码");
        } else {
            self.copy(&password, "密码已复制");
        }
    }

    pub fn open_terminal(&mut self, alias: &str) {
        if self.demo.is_some() {
            self.error("演示模式不会启动 SSH 终端");
            return;
        }
        let Some(profile) = self.servers.get(alias).cloned() else { return };
        let key = match self.terminal_key(alias) {
            Ok(k) => k,
            Err(e) => return self.error(&e),
        };
        if self.store.login_mode(alias) == "password" {
            let password = match self.store.read_password(alias) {
                Ok(p) if !p.is_empty() => zeroize::Zeroizing::new(p),
                Ok(_) => return self.error("该服务器未保存密码"),
                Err(e) => return self.error(&e),
            };
            let paste = if cfg!(target_os = "macos") { "⌘V" } else { "Ctrl+V" };
            self.copy(&password, &format!("密码已复制，可按 {paste} 粘贴"));
        }
        let title = match self.states.get(alias).and_then(|s| s.online()) {
            Some(link) => format!("{alias} (Port:{})", link.remote_port),
            None => alias.to_string(),
        };
        if let Err(e) = platform::open_terminal(&profile, &title, key.as_deref()) {
            self.error(&e);
        }
    }

    // ================================================================ 服务器增删改
    fn exists(&self, alias: &str) -> bool {
        self.servers.keys().any(|a| a.eq_ignore_ascii_case(alias))
    }

    pub fn add_server(&mut self) {
        if self.ui.get_sd_open() || self.ui.get_st_open() || self.ui.get_cf_open() {
            return;
        }
        self.editing = None;
        self.init_editor(None);
        let ui = &self.ui;
        ui.set_sd_editing(false);
        ui.set_sd_alias("".into());
        ui.set_sd_host("".into());
        ui.set_sd_port("22".into());
        ui.set_sd_user("root".into());
        ui.set_sd_password("".into());
        ui.set_sd_error("".into());
        ui.set_sd_open(true);
    }

    pub fn edit_server(&mut self) {
        let Some(p) = self.servers.get(&self.current).cloned() else { return };
        self.editing = Some(p.alias.clone());
        self.init_editor(Some(&p.alias));
        let ui = &self.ui;
        ui.set_sd_editing(true);
        ui.set_sd_alias(p.alias.as_str().into());
        ui.set_sd_host(p.hostname.as_str().into());
        ui.set_sd_port(p.port.to_string().into());
        ui.set_sd_user(p.username.as_str().into());
        ui.set_sd_error(if self.store.login_mode(&p.alias) == "invalid" {
            "登录设置不完整，请重新选择认证方式".into()
        } else {
            "".into()
        });
        ui.set_sd_open(true);
    }

    fn validate(&self) -> Result<ServerProfile, &'static str> {
        let ui = &self.ui;
        let alias = ui.get_sd_alias().trim().to_string();
        let host = ui.get_sd_host().trim().to_string();
        let user = ui.get_sd_user().trim().to_string();
        if alias.is_empty() || host.is_empty() || user.is_empty() {
            return Err("名称、主机和用户不能为空");
        }
        if alias.chars().any(|c| c.is_whitespace() || c.is_control() || "*?!#=\"".contains(c)) {
            return Err("名称不能包含空白、引号、#、= 或通配符");
        }
        if [&host, &user].iter().any(|s| s.chars().any(|c| c.is_whitespace() || c.is_control() || c == '#')) {
            return Err("主机和用户不能包含空白或 #");
        }
        let port: u16 = match ui.get_sd_port().trim().parse::<u32>() {
            Ok(p) if (1..=65535).contains(&p) => p as u16,
            _ => return Err("端口必须是 1-65535"),
        };
        let renamed = self.editing.as_ref().is_none_or(|old| !old.eq_ignore_ascii_case(&alias));
        if renamed && self.exists(&alias) {
            return Err("这个名称已经存在");
        }
        Ok(ServerProfile { alias, hostname: host, username: user, port })
    }

    pub fn save_server(&mut self) {
        if !self.ui.global::<crate::Identity>().get_page().is_empty() {
            return;
        }
        if self.ui.global::<crate::Identity>().get_method() == 2 {
            self.single(false);
            return;
        }
        self.commit_editor(None, None);
    }

    fn commit_editor(&mut self, verified: Option<&identity::Choice>, retry: Option<relay::tunnel::Access>) -> bool {
        let profile = match self.validate() {
            Ok(v) => v,
            Err(message) => {
                self.ui.set_sd_error(message.into());
                return false;
            }
        };
        let old = self.editing.clone();
        let alias = profile.alias.clone();
        let method = self.ui.global::<crate::Identity>().get_method();
        let password = zeroize::Zeroizing::new(self.ui.get_sd_password().to_string());
        let same_account = old.as_ref().and_then(|a| self.servers.get(a)).is_some_and(|p| {
            p.username == profile.username && p.hostname == profile.hostname && p.port == profile.port
        });
        let mode = match method {
            0 => "auto",
            1 => "password",
            2 => "file",
            _ => {
                self.ui.set_sd_error("请先选择认证方式".into());
                return false;
            }
        };
        if method == 1
            && password.is_empty()
            && (!same_account || !old.as_ref().is_some_and(|a| self.store.has_password(a)))
        {
            self.ui.set_sd_error("请输入此账号的密码，或选择其他认证方式".into());
            return false;
        }
        let changed = old.as_ref().is_none_or(|key| {
            self.servers.get(key) != Some(&profile)
                || self.store.login_mode(key) != mode
                || !password.is_empty()
                || verified.is_some()
        });
        // 先将所有服务器已产生的流量纳入待提交版本。落盘失败时保留原状态和编辑框。
        self.collect();
        self.snapshot();
        let mut next = self.store.clone();
        if let Some(key) = &old
            && *key != alias
        {
            next.rename_alias(key, &alias);
        }
        if !same_account && old.is_some() {
            next.set_password(&alias, "");
        }
        if method == 1 && !password.is_empty() {
            next.set_password(&alias, &password);
        }
        if let Some(c) = verified {
            if let Err(e) = c.bind(&mut next, &alias) {
                self.ui.set_sd_error(e.into());
                return false;
            }
        } else if method == 2 {
            return false;
        } else {
            next.set_login(&alias, mode, None, "");
        }
        if self.demo.is_none()
            && let Err(e) = next.commit_upsert(&profile, old.as_deref())
        {
            self.ui.set_sd_error(format!("未保存：{e}").into());
            self.error(&format!("服务器未保存：{e}"));
            return false;
        }
        self.store = next;
        self.mark_saved();
        self.close_editor();
        let added = old.is_none();
        let state = old
            .as_ref()
            .and_then(|key| {
                self.servers.remove(key);
                self.states.remove(key)
            })
            .unwrap_or_else(|| {
                let (today, total) = self.store.server_traffic(&alias);
                ServerState::new(today, total)
            });
        let reconnect = changed && state.desired;
        self.servers.insert(alias.clone(), profile);
        self.states.insert(alias.clone(), state);
        // 提交期间仍可能有流量；在新别名下结算最后一段再替换隧道。
        let saved = if changed && !added {
            self.retire(&alias);
            let st = self.states.get_mut(&alias).unwrap();
            st.status = Status::Off;
            st.message.clear();
            self.save()
        } else {
            true
        };
        self.current = alias.clone();
        self.rebuild_servers();
        if reconnect {
            if self.demo.is_some() {
                self.toggle(&alias, true);
            } else {
                self.connect_trusted(&alias, retry);
                self.refresh_all();
            }
        }
        if saved {
            if added {
                self.toast(&format!("已添加 {alias}"));
            } else {
                self.toast(if changed { "已保存" } else { "未修改" });
            }
        }
        true
    }

    pub fn ask_delete(&mut self) {
        if self.current.is_empty() {
            return;
        }
        self.confirm_alias = Some(self.current.clone());
        self.ui.set_cf_title("删除服务器".into());
        self.ui.set_cf_message(
            format!("确定删除服务器「{}」吗？\n会同时从 ~/.ssh/config 中移除该 Host。", self.current).into(),
        );
        self.ui.set_cf_open(true);
    }

    pub fn confirm_delete(&mut self) {
        self.ui.set_cf_open(false);
        let Some(alias) = self.confirm_alias.take() else { return };
        self.collect();
        self.snapshot();
        let mut next = self.store.clone();
        next.forget_alias(&alias);
        if self.demo.is_none()
            && let Err(e) = next.commit_delete(&alias)
        {
            self.error(&format!("删除失败：{e}"));
            return;
        }
        self.store = next;
        self.mark_saved();
        self.retire(&alias);
        self.states.remove(&alias);
        self.servers.remove(&alias);
        self.store.forget_alias(&alias);
        let saved = self.save();
        self.current.clear();
        self.rebuild_servers();
        if saved {
            self.toast(&format!("已删除 {alias}"));
        }
    }

    pub fn cancel_delete(&mut self) {
        self.confirm_alias = None;
        self.ui.set_cf_open(false);
    }

    // ================================================================ 设置
    pub fn open_settings(&mut self) {
        if self.ui.get_sd_open() || self.ui.get_cf_open() {
            return;
        }
        self.refresh_settings_proxy();
        let ui = &self.ui;
        ui.set_st_base_port(self.store.base_port() as i32);
        let appearance = APPEARANCES.iter().position(|a| *a == self.store.appearance()).unwrap_or(2);
        ui.set_st_appearance(appearance as i32);
        ui.set_st_tint(self.store.tint().into());
        let close = CLOSE_ACTIONS.iter().position(|a| *a == self.store.close_action()).unwrap_or(1);
        ui.set_st_close(close as i32);
        ui.set_st_open(true);
    }

    pub fn redetect(&mut self) {
        if self.demo.is_some() {
            self.on_proxy(Some(LocalProxy { port: 7890, http: true, socks: true }));
            return;
        }
        // 探测期间继续使用上一份有效结果，直到新结果到达。
        self.ui.set_st_proxy_text("正在检测…".into());
        self.ui.set_st_proxy_state(0);
        self.check_proxy();
    }

    pub fn save_base_port(&mut self, port: i32) {
        let port = port.clamp(1024, 65535) as u16;
        self.ui.set_st_base_port(port as i32);
        if port != self.store.base_port() && self.setting(|store| store.set_base_port(port)) {
            self.toast(&format!("起始端口已设为 {port}"));
        }
    }

    // ================================================================ 演示模式
    pub fn demo_fill(&mut self) {
        if self.demo.is_none() {
            return;
        }
        let aliases = lower_sorted(self.servers.keys());
        // 有保存端口的服务器视为在线（没有就取前两台）
        let mut online: Vec<bool> = aliases.iter().map(|a| self.store.last_port(a).is_some()).collect();
        if !online.contains(&true) {
            online = (0..aliases.len()).map(|i| i < 2).collect();
        }
        // 流量历史（只在内存里，演示模式从不保存）
        let traffic = crate::demo::traffic(&aliases, &online);
        let today = chrono::Local::now().date_naive();
        for (back, bytes) in traffic.days.iter().enumerate() {
            let day = today - chrono::Duration::days(back as i64 + 1);
            self.store.set_day_bytes(&day.format("%Y-%m-%d").to_string(), *bytes);
        }
        self.today_bytes = traffic.per_server.iter().map(|s| s.0).sum::<u64>();
        self.total_bytes = traffic.total;
        let mut next_port = self.store.base_port();
        for ((alias, &(today_bytes, total_bytes)), &on) in aliases.iter().zip(&traffic.per_server).zip(&online) {
            if let Some(st) = self.states.get_mut(alias) {
                st.today_bytes = today_bytes;
                st.total_bytes = total_bytes;
            }
            if on && self.store.last_port(alias).is_none() {
                self.store.set_last_port(alias, next_port);
                next_port = next_port.checked_add(1).unwrap_or(1024);
            }
        }
        let history = crate::demo::history(&online);
        let start = now() - history.len() as f64;
        for (i, (per_server, total_d, total_u)) in history.into_iter().enumerate() {
            let t = start + i as f64;
            for (alias, (d, u)) in aliases.iter().zip(per_server) {
                if let Some(st) = self.states.get_mut(alias) {
                    push_hist(&mut st.hist, (t, d, u));
                }
            }
            push_hist(&mut self.ov_hist, (t, total_d, total_u));
        }
        for (alias, on) in aliases.iter().zip(online) {
            let port = self.store.last_port(alias).unwrap_or(10801);
            let st = self.states.get_mut(alias).unwrap();
            if on {
                st.desired = true;
                st_link(st, port, true);
            }
        }
        self.refresh_all();
    }

    pub fn ui(&self) -> &AppWindow {
        &self.ui
    }
}

/// 演示模式建立的模拟连接。earlier 为真时假装已连接 3 小时 14 分，并预置相应的流量
fn st_link(st: &mut ServerState, port: u16, earlier: bool) {
    if st.link.is_some() {
        return;
    }
    let elapsed = if earlier { 3.0 * 3600.0 + 14.0 * 60.0 } else { 0.0 };
    let down = (elapsed * 0.25 * crate::format::MB) as u64;
    let up = down / 20;
    let stats = Arc::new(Stats::default());
    stats.simulate(up, down, 40.0);
    st.link = Some(Link { tunnel: None, remote_port: port, stats });
    st.status = Status::On;
    st.connected_at = monotonic() - elapsed;
    st.last_sample = monotonic();
    st.link.as_ref().unwrap().stats.take_traffic(); // 预置的演示流量不重复计入本日
    st.peak = 0.0;
    st.last_up = up;
    st.last_down = down;
}

fn command_body(command: &str) -> &str {
    command.strip_prefix("export ").unwrap_or(command)
}

fn schedule_retry(st: &mut ServerState) {
    let delay = st.retry_delay;
    st.retry_at = monotonic() + delay as f64;
    st.retry_delay = (delay * 2).min(RETRY_MAX);
}

fn range_text(range: u32) -> &'static str {
    match range {
        60 => "最近 1 分钟",
        600 => "最近 10 分钟",
        _ => "最近 1 小时",
    }
}

/// 把界面回调接到 App 上
pub fn wire(ui: &AppWindow, tray: &RelayTray) {
    ui.on_select(|key| with_app(move |a| a.select(&key)));
    ui.on_toggle_server(|alias, on| with_app(move |a| a.toggle(&alias, on)));
    ui.on_open_terminal(|alias| with_app(move |a| a.open_terminal(&alias)));
    ui.on_search(|text| with_app(move |a| a.search(&text)));
    ui.on_add_server(|| with_app(|a| a.add_server()));
    ui.on_toggle_dark(|| with_app(|a| a.toggle_dark()));
    ui.on_open_settings(|| with_app(|a| a.open_settings()));
    ui.on_range_changed(|server, i| with_app(move |a| a.set_range(server, i)));
    ui.on_stack_pointer(|x, y| with_app(move |a| a.stack_pointer(x, y)));
    ui.on_daily_pointer(|x| with_app(move |a| a.daily_pointer(x)));
    ui.on_copy_all(|| with_app(|a| a.copy_all()));
    ui.on_copy_command(|alias, cmd| with_app(move |a| a.copy_one(&alias, &cmd)));
    ui.on_copy_ssh(|| with_app(|a| a.copy_ssh()));
    ui.on_copy_password(|| with_app(|a| a.copy_password()));
    ui.on_edit_server(|| with_app(|a| a.edit_server()));
    ui.on_delete_server(|| with_app(|a| a.ask_delete()));
    ui.on_sd_save(|| with_app(|a| a.save_server()));
    ui.on_sd_cancel(|| with_app(|a| a.close_editor()));
    ui.global::<crate::Identity>().on_action(|action, index| {
        #[cfg(windows)]
        if action == "agent-file" {
            let result = platform::choose_private_key();
            with_app(move |a| a.agent_file_chosen(result));
            return;
        }
        if action == "pick" {
            let result = platform::choose_private_key();
            with_app(move |a| a.file_chosen(result));
        } else {
            with_app(move |a| a.identity_action(&action, index));
        }
    });
    ui.on_cf_confirm(|| with_app(|a| a.confirm_delete()));
    ui.on_cf_cancel(|| with_app(|a| a.cancel_delete()));
    ui.on_st_redetect(|| with_app(|a| a.redetect()));
    ui.on_st_port(|v| with_app(move |a| a.save_base_port(v)));
    ui.on_st_appearance_changed(|i| with_app(move |a| a.set_appearance(i)));
    ui.on_st_tint_changed(|t| with_app(move |a| a.set_tint(&t)));
    ui.on_st_close_changed(|i| with_app(move |a| a.set_close_action(i)));
    ui.on_st_done(|| {
        with_app(|a| {
            if a.ui().get_st_base_port() == a.store.base_port() as i32 {
                a.ui().set_st_open(false);
            }
        })
    });
    ui.on_system_theme_changed(|| with_app(|a| a.apply_theme()));
    ui.on_minimize(|| with_app(|a| a.ui().window().set_minimized(true)));
    ui.on_toggle_maximize(|| {
        with_app(|a| {
            let w = a.ui().window();
            w.set_maximized(!w.is_maximized());
        })
    });
    ui.on_close_window(|| with_app(|a| a.request_close()));
    ui.window().on_close_requested(|| {
        with_app(|a| a.request_close());
        CloseRequestResponse::KeepWindowShown
    });
    tray.on_show_window(|| with_app(|a| a.show_window()));
    tray.on_quit(|| with_app(|a| a.quit()));
}

/// 定时器：每秒统计、每帧动画、每 8 秒检测本地代理
pub fn start_timers() -> Vec<Timer> {
    let stats = Timer::default();
    stats.start(TimerMode::Repeated, Duration::from_secs(1), || with_app(|a| a.tick()));
    with_app(|a| a.schedule_frames());
    let proxy = Timer::default();
    proxy.start(TimerMode::Repeated, Duration::from_secs(8), || with_app(|a| a.check_proxy()));
    with_app(|a| a.check_proxy());
    vec![stats, proxy]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_and_recreating_an_alias_never_reuses_a_ticket() {
        let previous = next_attempt();
        let mut st = ServerState::new(0, 0);
        st.token = next_attempt();
        assert_ne!(previous, st.token);
        st.freeze();
        assert_eq!(st.token, 0);
        assert_ne!(previous, next_attempt());
    }

    #[test]
    fn only_transient_errors_are_retried() {
        let mut st = ServerState::new(0, 0);
        st.desired = true;
        st.fail("网络故障".into(), false);
        assert!(st.retry_at > monotonic());
        st.fail("认证失败".into(), true);
        assert!(!st.desired);
        assert_eq!(st.retry_at, 0.);
        assert_eq!(st.status.key(), "err");
    }

    #[test]
    fn server_filter_handles_alias_and_hostname() {
        assert!(matches_server("GPU-1", "Example.org", "gpu"));
        assert!(matches_server("GPU-1", "Example.org", "example"));
        assert!(!matches_server("GPU-1", "Example.org", "zzz"));
        assert!(matches_server("GPU-1", "Example.org", ""));
    }

    #[test]
    fn overview_shows_positive_zero_with_no_online_servers() {
        let mut states: Vec<ServerState> = Vec::new();
        assert_eq!(online_session_bytes(states.iter()).to_bits(), 0.0_f64.to_bits());
        for status in [Status::Off, Status::Busy, Status::Err] {
            let mut state = ServerState::new(0, 52 * 1024_u64.pow(3));
            state.status = status;
            states.push(state);
        }
        let bytes = online_session_bytes(states.iter());
        assert_eq!(bytes.to_bits(), 0.0_f64.to_bits());
        assert_eq!(split_bytes(bytes), ("0".into(), "B".into()));
    }

    #[test]
    fn overview_counts_only_current_links_and_resets_on_last_disconnect() {
        let mut states = [ServerState::new(0, 0), ServerState::new(0, 0)];
        for state in &mut states {
            st_link(state, 10801, false);
        }
        assert_eq!(online_session_bytes(states.iter()).to_bits(), 0.0_f64.to_bits());
        states[0].online().unwrap().stats.simulate(100, 200, 10.0);
        states[1].online().unwrap().stats.simulate(300, 424, 10.0);
        assert_eq!(online_session_bytes(states.iter()), 1024.0);
        states[0].drop_link();
        states[0].status = Status::Off;
        assert_eq!(online_session_bytes(states.iter()), 724.0);
        states[1].drop_link();
        states[1].status = Status::Off;
        assert_eq!(online_session_bytes(states.iter()).to_bits(), 0.0_f64.to_bits());
    }
}
