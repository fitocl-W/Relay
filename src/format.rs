//! 网速、流量、时长的显示格式（与 Python 版一致）。

pub const MB: f64 = 1024.0 * 1024.0;

/// 按二进制单位换算。临近下一单位时先考虑舍入，避免显示 1024.0 KB。
fn split_measurement(value: f64, rate: bool) -> (String, String) {
    const UNITS: [&str; 7] = ["B", "KB", "MB", "GB", "TB", "PB", "EB"];
    let mut v = if value.is_finite() && value > 0.0 { value } else { 0.0 };
    let mut i = 0;
    while i + 1 < UNITS.len() {
        let boundary = if i == 0 {
            1023.5
        } else if rate {
            1000.0
        } else {
            1023.95
        };
        if v < boundary {
            break;
        }
        v /= 1024.0;
        i += 1;
    }
    let text = if i == 0 || (rate && v >= 100.) { format!("{v:.0}") } else { format!("{v:.1}") };
    let unit = UNITS[i];
    (text, if rate { format!("{unit}/s") } else { unit.into() })
}

pub fn split_rate(value: f64) -> (String, String) {
    split_measurement(value, true)
}

pub fn fmt_rate(value: f64) -> String {
    let (v, u) = split_rate(value);
    format!("{v} {u}")
}

pub fn split_bytes(value: f64) -> (String, String) {
    split_measurement(value, false)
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
    fn rounded_values_switch_units_before_the_label_overflows() {
        assert_eq!(fmt_rate(1023.9), "1.0 KB/s");
        assert_eq!(fmt_bytes(MB - 1.), "1.0 MB");
        assert_eq!(fmt_bytes(20. * MB * MB), "20.0 TB");
        assert_eq!(fmt_rate(2. * MB * 1024.), "2.0 GB/s");
        assert_eq!(fmt_bytes(u64::MAX as f64), "16.0 EB");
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
