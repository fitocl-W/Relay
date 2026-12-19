//! 图表几何：把网速历史、流量分布换算成 Slint 绘制用的路径字符串与坐标。

use std::collections::VecDeque;
use std::fmt::Write as _;

use slint::Color;

use crate::format::{MB, fmt_bytes, fmt_rate};
use crate::{ChartData, DailyData, DayBar, LegendItem, StackPart};

/// (时间戳秒, 下载 B/s, 上传 B/s)
pub type Sample = (f64, f64, f64);

pub const RANGES: [u32; 3] = [60, 600, 3600];

fn axis_steps() -> Vec<f64> {
    let mut steps: Vec<f64> = [16.0, 32.0, 64.0, 128.0, 256.0, 512.0].iter().map(|k| k * 1024.0).collect();
    steps.extend(
        [
            1.0, 2.0, 3.0, 5.0, 8.0, 10.0, 15.0, 20.0, 25.0, 30.0, 40.0, 50.0, 75.0, 100.0, 150.0, 200.0, 300.0, 500.0,
            1000.0,
        ]
        .iter()
        .map(|m| m * MB),
    );
    steps
}

fn nice_max(value: f64, floor: f64) -> f64 {
    axis_steps().into_iter().find(|&s| s >= value * 1.15).map_or((value * 1.15).max(floor), |s| s.max(floor))
}

fn axis_text(value: f64) -> String {
    let fmt = |v: f64| {
        // 缓动中的数值也要放得下刻度栏。
        if v >= 100.0 {
            return format!("{v:.0}");
        }
        let s = if v >= 10.0 { format!("{v:.1}") } else { format!("{v:.2}") };
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    };
    if value >= MB * 1024. {
        format!("{}G", fmt(value / MB / 1024.))
    } else if value >= MB {
        format!("{}M", fmt(value / MB))
    } else {
        format!("{}K", fmt(value / 1024.0))
    }
}

/// 单调三次插值：曲线平滑且不会冲过数据点
pub fn monotone_path(points: &[(f32, f32)]) -> String {
    let n = points.len();
    let mut d = String::with_capacity(n * 48);
    if n == 0 {
        return d;
    }
    let _ = write!(d, "M {:.1} {:.1}", points[0].0, points[0].1);
    if n < 2 {
        return d;
    }
    let mut dx = Vec::with_capacity(n - 1);
    let mut dy = Vec::with_capacity(n - 1);
    for w in points.windows(2) {
        let h = if w[1].0 - w[0].0 == 0.0 { 1e-6 } else { w[1].0 - w[0].0 };
        dx.push(h);
        dy.push((w[1].1 - w[0].1) / h);
    }
    let mut m = vec![0f32; n];
    m[0] = dy[0];
    m[n - 1] = dy[n - 2];
    for i in 1..n - 1 {
        m[i] = if dy[i - 1] * dy[i] <= 0.0 { 0.0 } else { (dy[i - 1] + dy[i]) / 2.0 };
    }
    for i in 0..n - 1 {
        if dy[i] == 0.0 {
            m[i] = 0.0;
            m[i + 1] = 0.0;
            continue;
        }
        let (a, b) = (m[i] / dy[i], m[i + 1] / dy[i]);
        let h = a * a + b * b;
        if h > 9.0 {
            let k = 3.0 / h.sqrt();
            m[i] = k * a * dy[i];
            m[i + 1] = k * b * dy[i];
        }
    }
    for i in 0..n - 1 {
        let (p0, p1, h) = (points[i], points[i + 1], dx[i] / 3.0);
        let _ = write!(
            d,
            " C {:.1} {:.1} {:.1} {:.1} {:.1} {:.1}",
            p0.0 + h,
            p0.1 + m[i] * h,
            p1.0 - h,
            p1.1 - m[i + 1] * h,
            p1.0,
            p1.1
        );
    }
    d
}

/// 横向虚线：(x0, x1, y, 实线长, 间隔)
fn dashes_h(d: &mut String, x0: f32, x1: f32, y: f32, on: f32, off: f32) {
    let mut x = x0;
    while x < x1 {
        let _ = write!(d, " M {:.1} {:.1} L {:.1} {:.1}", x, y, (x + on).min(x1), y);
        x += on + off;
    }
}

fn dashes_v(d: &mut String, x: f32, y0: f32, y1: f32, on: f32, off: f32) {
    let mut y = y0;
    while y < y1 {
        let _ = write!(d, " M {:.1} {:.1} L {:.1} {:.1}", x, y, x, (y + on).min(y1));
        y += on + off;
    }
}

/// 斜纹：在 w×h 的区域里每隔 period 一条 45° 斜线
fn stripes(w: f32, h: f32, period: f32) -> String {
    let mut d = String::new();
    let mut x = -h;
    while x < w + h {
        let _ = write!(d, " M {:.1} {:.1} L {:.1} {:.1}", x, h + 1.0, x + h + 2.0, -1.0);
        x += period;
    }
    d
}

// ====================================================================== 网速图
/// 一次采样，或一组连续采样的算术平均。首尾都是实际采样时间。
#[derive(Debug)]
struct Bucket {
    first: f64,
    last: f64,
    down: f64,
    up: f64,
    count: u32,
}

const GAP_SECONDS: f64 = 3.0;

fn buckets(raw: &VecDeque<Sample>, now: f64, range: u32) -> Vec<Bucket> {
    let step = f64::from(range / 60);
    let start = now - f64::from(range);
    let mut out: Vec<Bucket> = Vec::with_capacity(62);
    // 只保留窗口内的实测值。系统时间回拨后，旧时间线不能接到新时间线上。
    for &(t, down, up) in raw.iter().rev().skip_while(|q| q.0 > now) {
        if t < start {
            break;
        }
        if let Some(b) = out.last_mut() {
            if t > b.first {
                break;
            }
            if t == b.first {
                continue;
            }
            if step > 1.0 && b.first - t <= GAP_SECONDS && (t / step).floor() == (b.first / step).floor() {
                b.first = t;
                b.down += down;
                b.up += up;
                b.count += 1;
                continue;
            }
        }
        out.push(Bucket { first: t, last: t, down, up, count: 1 });
    }
    out.reverse();
    for b in &mut out {
        b.down /= f64::from(b.count);
        b.up /= f64::from(b.count);
    }
    out
}

fn clock_text(time: f64) -> String {
    chrono::DateTime::from_timestamp(time.floor() as i64, 0)
        .map(|t| t.with_timezone(&chrono::Local).format("%H:%M:%S").to_string())
        .unwrap_or_default()
}

/// 每段单独闭合填色，避免在休眠等无采样时段画出虚构的流量。
fn append_segment(points: &[(f32, f32)], y0: f32, line: &mut String, area: &mut String) {
    let path = monotone_path(points);
    let x0 = points[0].0;
    let x1 = points[points.len() - 1].0;
    if !line.is_empty() {
        line.push(' ');
        area.push(' ');
    }
    line.push_str(&path);
    let _ = write!(area, "{path} L {x1:.1} {y0:.1} L {x0:.1} {y0:.1} Z");
}

pub struct ChartState {
    pub range: u32,
    max_d: f64,
    max_u: f64,
    tgt_d: f64,
    tgt_u: f64,
    low_since: [Option<f64>; 2],
    last: f64,
}

impl Default for ChartState {
    fn default() -> Self {
        Self {
            range: 60,
            max_d: 64.0 * 1024.0,
            max_u: 16.0 * 1024.0,
            tgt_d: 64.0 * 1024.0,
            tgt_u: 16.0 * 1024.0,
            low_since: [None, None],
            last: 0.0,
        }
    }
}

impl ChartState {
    pub fn set_range(&mut self, range: u32) {
        self.range = range;
    }

    /// 切换服务器时重置纵轴
    pub fn reset(&mut self) {
        *self = ChartState { range: self.range, ..Default::default() };
    }

    /// 刻度档位：变大立即生效；变小必须连续保持 3 秒，避免在相邻两档之间来回跳
    fn hold(&mut self, which: usize, current: f64, new: f64, now: f64) -> f64 {
        if new >= current {
            self.low_since[which] = None;
            return new;
        }
        match self.low_since[which] {
            None => {
                self.low_since[which] = Some(now);
                current
            }
            Some(since) if now - since >= 3.0 => {
                self.low_since[which] = None;
                new
            }
            Some(_) => current,
        }
    }

    /// 计算一帧。横轴右端为当前时刻。平滑只作用于采样点之间的曲线。
    pub fn frame(&mut self, now: f64, raw: &VecDeque<Sample>, w: f32, h: f32, hover_x: Option<f32>) -> ChartData {
        let (pad_l, pad_r, pad_t, pad_b) = (40f32, 10f32, 10f32, 20f32);
        let right = w - pad_r;
        let pw = right - pad_l;
        if pw <= 0.0 || h <= pad_t + pad_b {
            return ChartData::default();
        }
        if now < self.last {
            self.reset();
        }
        let dt = (now - self.last).clamp(0.0, 0.5);
        self.last = now;
        let range = f64::from(self.range);
        let x_of = |t: f64| right - ((now - t) / range) as f32 * pw;
        let vis = buckets(raw, now, self.range);
        let target_d = nice_max(vis.iter().map(|q| q.down).fold(0.0, f64::max), 64.0 * 1024.0);
        let target_u = nice_max(vis.iter().map(|q| q.up).fold(0.0, f64::max), 16.0 * 1024.0);
        self.tgt_d = self.hold(0, self.tgt_d, target_d, now);
        self.tgt_u = self.hold(1, self.tgt_u, target_u, now);
        let ease = 1.0 - (-dt * 3.0).exp();
        for (max, tgt) in [(&mut self.max_d, self.tgt_d), (&mut self.max_u, self.tgt_u)] {
            *max = if tgt > *max { tgt } else { *max + (tgt - *max) * ease };
            if (*max - tgt).abs() < tgt * 0.003 {
                *max = tgt; // 缓动收尾时直接吸附
            }
        }
        let ph = h - pad_t - pad_b;
        let y0 = pad_t + ph * 0.74;
        let up_h = h - pad_b - y0;
        let (max_d, max_u) = (self.max_d as f32, self.max_u as f32);
        let yd = |v: f64| y0 - v as f32 / max_d * (y0 - pad_t);
        let yu = |v: f64| y0 + v as f32 / max_u * up_h;
        let mid = (pad_t + y0) / 2.0;

        let mut grid = String::new();
        dashes_h(&mut grid, pad_l, right, pad_t, 3.0, 5.0);
        dashes_h(&mut grid, pad_l, right, mid, 3.0, 5.0);

        let mut data = ChartData {
            pad_l,
            right,
            pad_t,
            y0,
            bottom: h - pad_b,
            grid: grid.into(),
            top_label: axis_text(self.max_d).into(),
            mid_label: axis_text(self.max_d / 2.0).into(),
            up_label: axis_text(self.max_u).into(),
            span_text: match self.range {
                60 => "1 分钟前",
                600 => "10 分钟前",
                _ => "1 小时前",
            }
            .into(),
            pulse: ((now % 1.8) / 1.8) as f32,
            ..Default::default()
        };
        let Some(latest) = vis.last() else { return data };
        let mut down_line = String::new();
        let mut up_line = String::new();
        let mut down_area = String::new();
        let mut up_area = String::new();
        for run in vis.chunk_by(|a, b| b.first - a.last <= GAP_SECONDS) {
            let first = &run[0];
            let last = &run[run.len() - 1];
            let mut dpts = Vec::with_capacity(run.len() + 2);
            let mut upts = Vec::with_capacity(run.len() + 2);
            // 第一个桶尚未结束时，也画出已经记录的时间跨度。
            if first.first < first.last {
                dpts.push((x_of(first.first), yd(first.down)));
                upts.push((x_of(first.first), yu(first.up)));
            }
            for q in run {
                dpts.push((x_of(q.last), yd(q.down)));
                upts.push((x_of(q.last), yu(q.up)));
            }
            // 在下一次秒采样前暂时保持最新值，终点就是曲线最后一个顶点。
            // 数据过期后保留历史，右端留空，不显示实时圆点。
            if last.last == latest.last && now - last.last <= 1.5 {
                data.dot_d_y = yd(last.down);
                data.dot_u_y = yu(last.up);
                data.show_u_dot = last.up > 1.0;
                if x_of(last.last) < right {
                    dpts.push((right, data.dot_d_y));
                    upts.push((right, data.dot_u_y));
                }
            }
            append_segment(&dpts, y0, &mut down_line, &mut down_area);
            append_segment(&upts, y0, &mut up_line, &mut up_area);

            // 采样空白和不同连续区间之间不吸附。提示只使用采样值或注明范围的均值。
            let Some(hx) = hover_x.filter(|&x| x >= x_of(first.first) && x <= x_of(last.last)) else { continue };
            let distance = |b: &Bucket| (x_of(b.first) - hx).max(hx - x_of(b.last)).max(0.0);
            let q = run.iter().min_by(|a, b| distance(a).total_cmp(&distance(b))).unwrap();
            let px = x_of(q.last);
            let mut line = String::new();
            dashes_v(&mut line, px, pad_t, h - pad_b, 2.0, 3.0);
            data.hover = true;
            data.hover_x = px;
            data.hover_dy = yd(q.down);
            data.hover_uy = yu(q.up);
            data.hover_line = line.into();
            data.tip_x = if px + 14.0 + 158.0 <= w { px + 14.0 } else { (px - 14.0 - 158.0).max(0.0) };
            data.tip_y = (yd(q.down) - 34.0).clamp(0.0, (h - 66.0).max(0.0));
            data.tip_time = if q.count > 1 {
                format!("{}–{} 均值", clock_text(q.first), clock_text(q.last))
            } else {
                clock_text(q.last)
            }
            .into();
            data.tip_down = format!("下载 {}", fmt_rate(q.down)).into();
            data.tip_up = format!("上传 {}", fmt_rate(q.up)).into();
        }
        data.down_area = down_area.into();
        data.up_area = up_area.into();
        data.down_line = down_line.into();
        data.up_line = up_line.into();
        data.has_data = true;
        data
    }
}

// ====================================================================== 今日去向
pub const SERVER_COLORS: [&str; 8] =
    ["#2f6bf0", "#14a39a", "#8b5cf6", "#f08a24", "#e0457b", "#0ea5e9", "#5b6b8c", "#65a30d"];
pub const OTHER_COLOR: &str = "#a3a29e";

pub struct StackInput {
    pub name: String,
    pub bytes: f64,
    pub color: Color,
}

/// 估算文字宽度（用于图例换行）：中文约 1 个字号宽，其他字符约 0.58 个字号
fn text_width(text: &str, size: f32) -> f32 {
    text.chars().map(|c| if c.is_ascii() { size * 0.58 } else { size }).sum()
}

/// 普通图例沿用先填满第一行的排版。两行都放不下时，在最接近平分宽度处换行；
/// Slint 用两行实际字宽决定是否需要滚动，始终保留完整名称。
fn legend_rows(inputs: &[StackInput], bar_w: f32) -> (Vec<LegendItem>, Vec<LegendItem>) {
    let mut items = Vec::with_capacity(inputs.len());
    let mut widths = Vec::with_capacity(inputs.len());
    let mut total = 0.0;
    for p in inputs {
        let value = fmt_bytes(p.bytes);
        total += 21.0 + text_width(&p.name, 12.0) + text_width(&value, 15.0) + 16.0;
        widths.push(total);
        items.push(LegendItem { name: p.name.clone().into(), value: value.into(), color: p.color });
    }
    let limit = bar_w + 16.0;
    let mut cut = widths.partition_point(|&w| w <= limit).max(1).min(items.len());
    if items.len() > 1 && (widths[cut - 1] > limit || total - widths[cut - 1] > limit) {
        let longest = |i: usize| widths[i - 1].max(total - widths[i - 1]);
        cut = (1..items.len()).min_by(|&a, &b| longest(a).total_cmp(&longest(b))).unwrap();
    }
    let row2 = items.split_off(cut);
    (items, row2)
}

pub struct StackOutput {
    pub parts: Vec<StackPart>,
    pub legend1: Vec<LegendItem>,
    pub legend2: Vec<LegendItem>,
    pub hint: String,
}

/// 横条各段与两行图例；hover_x 落在某段上时高亮该段、其他段变淡
pub fn stack(inputs: &[StackInput], bar_w: f32, card: Color, hover_x: Option<f32>) -> StackOutput {
    let total: f64 = inputs.iter().map(|p| p.bytes).sum();
    let count = inputs.len().max(1) as f32;
    let gap = 3.0_f32.min(bar_w / (count * 2.0));
    let avail = bar_w - gap * (count - 1.0);
    let min_w = 4.0_f32.min(avail / count);
    let mut x = 0f32;
    let mut geometry = vec![];
    for (i, p) in inputs.iter().enumerate() {
        // 大段需给末尾的小额流量预留可见空间。
        let after = inputs.len() - i - 1;
        let room = (bar_w - x - after as f32 * (gap + min_w)).max(0.0);
        let w = if after == 0 { room } else { (avail * (p.bytes / total.max(1.0)) as f32).max(min_w).min(room) };
        geometry.push((x, w));
        x += w + gap;
    }
    let hovered = hover_x.and_then(|hx| geometry.iter().position(|&(x, w)| hx >= x - 1.0 && hx <= x + w + 1.0));
    let parts: Vec<StackPart> = inputs
        .iter()
        .zip(&geometry)
        .enumerate()
        .map(|(i, (p, &(x, w)))| StackPart {
            x,
            w,
            color: p.color,
            light: crate::theme::mix_colors(p.color, card, 0.72),
            stripes: stripes(w, 26.0, 8.5).into(), // 比横条略高，悬停放大时也铺满
            hl: hovered == Some(i),
            dim: hovered.is_some_and(|h| h != i),
        })
        .collect();
    let (row1, row2) = legend_rows(inputs, bar_w);
    let hint = match hovered {
        Some(i) => {
            let alias = &inputs[i].name;
            let limit = ((bar_w - 230.0) / 13.0).max(4.0) as usize;
            let end = alias.char_indices().nth(limit).map(|(offset, _)| offset);
            let name = end.map_or_else(|| alias.clone(), |offset| format!("{}…", &alias[..offset]));
            let share = inputs[i].bytes / total.max(1.0) * 100.0;
            let percent = if share > 0.0 && share < 1.0 { "<1%".to_owned() } else { format!("{share:.0}%") };
            format!("{name} · {} · {percent}", fmt_bytes(inputs[i].bytes))
        }
        None if inputs.is_empty() => "今天还没有流量".into(),
        None => "悬停查看".into(),
    };
    StackOutput { parts, legend1: row1, legend2: row2, hint }
}

// ====================================================================== 最近 14 天
/// values：14 个 (MM-DD, 字节数)，最后一个是今天。返回的 DailyData 不含柱子（bars 由调用方放进自己的模型）
pub fn daily(values: &[(String, f64)], w: f32, h: f32, hover_x: Option<f32>) -> (DailyData, Vec<DayBar>) {
    let n = values.len().max(1) as f32;
    let (top, bottom, gap) = (22f32, h - 20.0, 7f32);
    let bw = ((w - gap * (n - 1.0)) / n).max(1.0);
    let peak = values.iter().map(|v| v.1).fold(0.0, f64::max) * 1.1;
    let peak = if peak > 0.0 { peak } else { 1.0 };
    let hovered = hover_x.and_then(|hx| {
        (0..values.len()).find(|&i| {
            let x = i as f32 * (bw + gap);
            hx >= x - 3.0 && hx <= x + bw + 3.0
        })
    });
    let bars: Vec<DayBar> = values
        .iter()
        .enumerate()
        .map(|(i, (_, v))| {
            let mut bh = if *v > 0.0 { (*v / peak) as f32 * (bottom - top) } else { 0.0 };
            if bh > 0.0 && bh < 3.0 {
                bh = 3.0;
            }
            DayBar {
                x: i as f32 * (bw + gap),
                y: bottom - bh,
                w: bw,
                h: bh,
                today: i + 1 == values.len(),
                stripes: stripes(bw, bh.max(1.0), 7.0).into(),
                hl: hovered == Some(i),
            }
        })
        .collect();
    let avg = values.iter().map(|v| v.1).sum::<f64>() / n as f64;
    let avg_y = bottom - (avg / peak) as f32 * (bottom - top);
    let mut dash = String::new();
    dashes_h(&mut dash, 0.0, w, avg_y, 3.0, 3.0);
    let (tip, tip_x) = match hovered {
        Some(i) => {
            let day = if i + 1 == values.len() { "今天".to_string() } else { values[i].0.clone() };
            (format!("{day} · {}", fmt_bytes(values[i].1)), i as f32 * (bw + gap) + bw / 2.0)
        }
        None => (String::new(), 0.0),
    };
    let data = DailyData {
        avg_y,
        avg_text: format!("日均 {}", fmt_bytes(avg)).into(),
        avg_dash: dash.into(),
        first_label: values.first().map(|v| v.0.clone()).unwrap_or_default().into(),
        tip: tip.into(),
        tip_x,
        ..Default::default()
    };
    (data, bars)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotone_path_shape() {
        assert_eq!(monotone_path(&[(0.0, 0.0)]), "M 0.0 0.0");
        let d = monotone_path(&[(0.0, 10.0), (10.0, 0.0), (20.0, 5.0)]);
        assert!(d.starts_with("M 0.0 10.0 C"));
        assert_eq!(d.matches(" C ").count(), 2);
    }

    #[test]
    fn axis_labels_and_steps() {
        assert_eq!(axis_text(64.0 * 1024.0), "64K");
        assert_eq!(axis_text(12.5 * MB), "12.5M");
        assert_eq!(nice_max(20.0 * MB, 64.0 * 1024.0), 25.0 * MB);
        assert_eq!(nice_max(0.0, 64.0 * 1024.0), 64.0 * 1024.0);
    }

    #[test]
    fn chart_scrolls_and_holds_scale() {
        let mut chart = ChartState::default();
        let mut raw = VecDeque::new();
        for i in 0..120 {
            raw.push_back((1000.0 + i as f64, 20.0 * MB, 0.5 * MB));
        }
        let data = chart.frame(1120.0, &raw, 800.0, 200.0, Some(400.0));
        assert!(data.has_data && data.hover);
        assert_eq!(data.top_label.as_str(), "25M");
        // 网速骤降：刻度 3 秒内保持不变
        for i in 120..125 {
            raw.push_back((1000.0 + i as f64, 1.0 * MB, 0.0));
        }
        let data = chart.frame(1121.0, &raw, 800.0, 200.0, None);
        assert_eq!(data.top_label.as_str(), "25M");
    }

    #[test]
    fn long_ranges_start_in_view_and_use_only_observed_bucket_times() {
        for range in [600, 3600] {
            let mut chart = ChartState::default();
            chart.set_range(range);
            let mut raw = VecDeque::new();
            for i in 5..=70 {
                let t = i as f64;
                raw.push_back((t, t * 1024., 0.));
                let data = chart.frame(t, &raw, 800., 200., Some(790.));
                assert!(data.has_data && data.hover);
                let first_x = data.down_line.split_whitespace().nth(1).unwrap().parse::<f32>().unwrap();
                assert!((first_x - (790. - (i - 5) as f32 * 750. / range as f32)).abs() < 0.06);
                assert!(data.down_line.ends_with(&format!("790.0 {:.1}", data.dot_d_y)));
                assert!(data.tip_time.contains(clock_text(t).as_str()));
                if i > 5 {
                    assert!(first_x < data.right && data.down_line.contains(" C "));
                }
            }
        }
    }

    #[test]
    fn partial_buckets_average_in_range_samples_only() {
        let mut chart = ChartState::default();
        chart.set_range(3600);
        let raw = (0..=3700).map(|i| (i as f64, (i % 60) as f64 * MB, 0.)).collect();
        let points = buckets(&raw, 3670., 3600);
        let first = points.first().unwrap();
        let last = points.last().unwrap();
        assert_eq!((first.first, first.last, first.count), (70., 119., 50));
        assert_eq!((last.first, last.last, last.count), (3660., 3670., 11));
        assert_eq!((first.down, last.down), (34.5 * MB, 5. * MB));
        let data = chart.frame(3670., &raw, 800., 200., Some(789.));
        assert_eq!(data.tip_down.as_str(), "下载 5.0 MB/s");
        assert_eq!(data.tip_time.as_str(), format!("{}–{} 均值", clock_text(3660.), clock_text(3670.)));
    }

    #[test]
    fn short_range_hover_uses_actual_values_and_skips_blank_space() {
        let raw = VecDeque::from([(1., 0., 0.), (2., 10. * MB, 0.), (3., 0., 42.)]);
        let mut chart = ChartState::default();
        let data = chart.frame(3., &raw, 800., 200., Some(789.));
        assert_eq!(data.tip_down.as_str(), "下载 0 B/s");
        assert_eq!(data.tip_up.as_str(), "上传 42 B/s");
        assert_eq!(data.tip_time.as_str(), clock_text(3.));
        assert_eq!(data.hover_dy, data.dot_d_y);
        assert_eq!(data.hover_uy, data.dot_u_y);
        assert_eq!(data.dot_d_y, data.y0);
        assert_eq!(chart.frame(3., &raw, 800., 200., Some(777.5)).tip_down.as_str(), "下载 10.0 MB/s");
        assert!(!chart.frame(3., &raw, 800., 200., Some(44.)).hover);
        assert!(!chart.frame(10., &raw, 800., 200., Some(789.)).hover);
    }

    #[test]
    fn history_with_gaps_does_not_bridge_or_invent_values() {
        let mut chart = ChartState::default();
        let raw = VecDeque::from([(1., MB, 0.), (2., MB, 0.), (25., 0., MB), (26., 0., MB)]);
        for range in RANGES {
            chart.set_range(range);
            let middle = 790. - 12. * 750. / range as f32;
            let data = chart.frame(26., &raw, 800., 200., Some(middle));
            assert!(!data.hover);
            assert_eq!(data.down_line.matches("M ").count(), 2);
            assert_eq!(data.up_area.matches(" Z").count(), 2);
            let stale = chart.frame(30., &raw, 800., 200., Some(790.));
            assert!(stale.has_data && !stale.hover && !stale.show_u_dot);
            assert!(stale.dot_d_y < stale.pad_t);
            assert!(!chart.frame(4000., &raw, 800., 200., None).has_data);
        }
        let rollback = VecDeque::from([(8., 8., 0.), (9., 9., 0.), (3., 3., 0.), (4., 4., 0.)]);
        let points = buckets(&rollback, 10., 60);
        assert_eq!(points.len(), 2);
        assert_eq!((points[0].first, points[1].last), (3., 4.));
    }

    #[test]
    fn axis_and_both_endpoints_track_every_step_of_zoom() {
        let mut chart = ChartState::default();
        let high = VecDeque::from([(1., 20. * MB, MB), (2., 20. * MB, MB)]);
        chart.frame(2., &high, 800., 200., None);
        let (down, up) = (32. * 1024., 8. * 1024.);
        let mut low = VecDeque::new();
        for i in 0..100 {
            let now = 10. + i as f64 * 0.1;
            if i % 10 == 0 {
                low.push_back((now, down, up));
            }
            let data = chart.frame(now, &low, 800., 200., None);
            assert_eq!(data.top_label.as_str(), axis_text(chart.max_d));
            assert_eq!(data.mid_label.as_str(), axis_text(chart.max_d / 2.));
            assert_eq!(data.up_label.as_str(), axis_text(chart.max_u));
            assert!(data.down_line.ends_with(&format!("790.0 {:.1}", data.dot_d_y)));
            assert!(data.up_line.ends_with(&format!("790.0 {:.1}", data.dot_u_y)));
            let d = (data.y0 - data.dot_d_y) / (data.y0 - data.pad_t);
            let u = (data.dot_u_y - data.y0) / (data.bottom - data.y0);
            assert!((d - (down / chart.max_d) as f32).abs() < 1e-5);
            assert!((u - (up / chart.max_u) as f32).abs() < 1e-5);
        }
        assert_eq!(chart.max_d, 64. * 1024.);
        assert_eq!(chart.max_u, 16. * 1024.);
    }

    #[test]
    fn overflow_legend_keeps_all_names_in_order_and_balances_rows() {
        let color = Color::from_rgb_u8(25, 120, 220);
        let mut inputs: Vec<_> = (0..14)
            .map(|i| StackInput { name: format!("计算中心长名称服务器节点-{i:02}"), bytes: 2. * MB, color })
            .collect();
        let out = stack(&inputs, 700., color, None);
        assert_eq!((out.legend1.len(), out.legend2.len()), (7, 7));
        for (item, original) in out.legend1.iter().chain(&out.legend2).zip(&inputs) {
            assert_eq!(item.name.as_str(), original.name);
        }
        inputs[0].name = "中".repeat(300);
        let out = stack(&inputs[..1], 700., color, Some(3.));
        assert_eq!(out.legend1[0].name.as_str(), inputs[0].name);
        assert!(out.hint.contains("… · 2.0 MB · 100%"));
        let out = stack(&[], 700., color, None);
        assert!(out.legend1.is_empty() && out.legend2.is_empty());
    }

    #[test]
    fn tiny_stack_share_stays_visible_within_bounds() {
        let color = Color::from_rgb_u8(25, 120, 220);
        let inputs = [
            StackInput { name: "主机".into(), bytes: 2. * MB, color },
            StackInput { name: "其他".into(), bytes: 100., color },
        ];
        let out = stack(&inputs, 700., color, Some(699.));
        assert!(out.hint.ends_with("<1%"));
        assert!(out.parts[1].w >= 4.);
        assert_eq!(out.parts[1].x + out.parts[1].w, 700.);
    }

    #[test]
    fn stack_and_daily() {
        let inputs = vec![
            StackInput { name: "4090".into(), bytes: 8.1 * 1024.0 * MB, color: Color::from_rgb_u8(47, 107, 240) },
            StackInput { name: "a100".into(), bytes: 1.2 * 1024.0 * MB, color: Color::from_rgb_u8(91, 107, 140) },
        ];
        let out = stack(&inputs, 1000.0, Color::from_rgb_u8(255, 255, 255), Some(10.0));
        assert!(out.hint.starts_with("4090 · 8.1 GB · 87%"));
        let values: Vec<(String, f64)> = (0..14).map(|i| (format!("12-{i:02}"), i as f64 * MB)).collect();
        let (d, bars) = daily(&values, 700.0, 122.0, None);
        assert_eq!(bars.len(), 14);
        assert_eq!(d.first_label.as_str(), "12-00");
        assert!(d.tip.is_empty());
    }
}
