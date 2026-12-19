//! 网速、流量、时长的显示格式（与 Python 版一致）。

pub const MB: f64 = 1024.0 * 1024.0;

/// (数值, 单位)：B/s → KB/s → MB/s
pub fn split_rate(value: f64) -> (String, String) {
    if value == 0.0 {
        return ("0".into(), "B/s".into());
    }
    if value >= 1000.0 * 1024.0 {
        let mb = value / MB;
        let text = if mb < 100.0 { format!("{mb:.1}") } else { format!("{mb:.0}") };
        return (text, "MB/s".into());
    }
    if value >= 1024.0 {
        let kb = value / 1024.0;
        let text = if value < 100.0 * 1024.0 { format!("{kb:.1}") } else { format!("{kb:.0}") };
        return (text, "KB/s".into());
    }
    (format!("{value:.0}"), "B/s".into())
}

pub fn fmt_rate(value: f64) -> String {
    let (v, u) = split_rate(value);
    format!("{v} {u}")
}

/// (数值, 单位)：B → KB → MB → GB
pub fn split_bytes(value: f64) -> (String, String) {
    if value == 0.0 {
        return ("0".into(), "B".into());
    }
    let mut value = value;
    for unit in ["B", "KB", "MB", "GB"] {
        if value < 1024.0 || unit == "GB" {
            let text = if unit == "B" { format!("{value:.0}") } else { format!("{value:.1}") };
            return (text, unit.into());
        }
        value /= 1024.0;
    }
    unreachable!()
}

pub fn fmt_bytes(value: f64) -> String {
    let (v, u) = split_bytes(value);
    format!("{v} {u}")
}

pub fn fmt_duration(seconds: f64) -> String {
    let seconds = seconds.max(0.0) as u64;
    if seconds < 60 {
        return "刚刚".into();
    }
    let minutes = seconds / 60;
    if minutes < 60 {
        return format!("{minutes} 分钟");
    }
    let (hours, minutes) = (minutes / 60, minutes % 60);
    if minutes > 0 { format!("{hours} 小时 {minutes} 分") } else { format!("{hours} 小时") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_zero_has_no_minus_sign() {
        for zero in [0.0, -0.0, std::iter::empty::<f64>().sum()] {
            assert_eq!(fmt_bytes(zero), "0 B");
            assert_eq!(fmt_rate(zero), "0 B/s");
        }
    }

    #[test]
    fn formats() {
        assert_eq!(split_rate(0.0), ("0".into(), "B/s".into()));
        assert_eq!(fmt_rate(2048.0), "2.0 KB/s");
        assert_eq!(fmt_rate(150.0 * 1024.0), "150 KB/s");
        assert_eq!(fmt_rate(23.25 * MB), "23.2 MB/s");
        assert_eq!(fmt_bytes(12.6 * 1024.0 * MB), "12.6 GB");
        assert_eq!(fmt_bytes(500.0), "500 B");
        assert_eq!(fmt_duration(30.0), "刚刚");
        assert_eq!(fmt_duration(47.0 * 60.0), "47 分钟");
        assert_eq!(fmt_duration(3.0 * 3600.0 + 14.0 * 60.0), "3 小时 14 分");
        assert_eq!(fmt_duration(7200.0), "2 小时");
    }
}
