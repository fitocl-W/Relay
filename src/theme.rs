//! 配色：浅色 / 深色，以及 5 种主题色（与 Python 版一致）。写入 Slint 的 Theme 全局对象。

use slint::{Color, ComponentHandle, Image, Rgba8Pixel, SharedPixelBuffer};

use crate::{AppWindow, Theme};

/// 解析 "#rrggbb" 或 "rgba(r,g,b,a)"
pub fn color(value: &str) -> Color {
    let v = value.trim();
    if let Some(inner) = v.strip_prefix("rgba(").and_then(|s| s.strip_suffix(')')) {
        let parts: Vec<f32> = inner.split(',').map(|p| p.trim().parse().unwrap_or(0.0)).collect();
        return Color::from_argb_u8((parts[3] * 255.0).round() as u8, parts[0] as u8, parts[1] as u8, parts[2] as u8);
    }
    let hex = u32::from_str_radix(v.trim_start_matches('#'), 16).unwrap_or(0);
    Color::from_rgb_u8((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

fn mix(a: Color, b: Color, f: f32) -> Color {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * f).round() as u8;
    Color::from_rgb_u8(m(a.red(), b.red()), m(a.green(), b.green()), m(a.blue(), b.blue()))
}

#[derive(Clone)]
pub struct Palette {
    pub dark: bool,
    pub soft_tiles: bool,
    pub content: &'static str,
    pub content2: &'static str,
    pub panel: &'static str,
    pub group: &'static str,
    pub group_border: String,
    pub sep: String,
    pub label: &'static str,
    pub secondary: String,
    pub tertiary: String,
    pub fill: String,
    pub fill2: String,
    pub hover: String,
    pub accent: &'static str,
    pub green: &'static str,
    pub orange: &'static str,
    pub red: &'static str,
    pub teal: &'static str,
    pub gray: &'static str,
    pub off_tile: &'static str,
    pub seg_on: &'static str,
    pub btn: &'static str,
    pub btn_border: String,
    pub chart_grid: String,
    pub toast: &'static str,
    pub soft: String,
}

fn light() -> Palette {
    Palette {
        dark: false,
        soft_tiles: false,
        content: "#e5e5e7",
        content2: "#e5e5e7",
        panel: "#f5f5f5",
        group: "#ffffff",
        group_border: "rgba(0,0,0,0.05)".into(),
        sep: "rgba(0,0,0,0.07)".into(),
        label: "#1c1c1e",
        secondary: "rgba(60,60,67,0.76)".into(),
        tertiary: "rgba(60,60,67,0.54)".into(),
        fill: "rgba(120,120,128,0.18)".into(),
        fill2: "rgba(120,120,128,0.10)".into(),
        hover: "rgba(0,0,0,0.04)".into(),
        accent: "#2f6bf0",
        green: "#22a35a",
        orange: "#ff9500",
        red: "#ff3b30",
        teal: "#30b0c7",
        gray: "#8e8e93",
        off_tile: "#8e8e93",
        seg_on: "#ffffff",
        btn: "#ffffff",
        btn_border: "rgba(0,0,0,0.13)".into(),
        chart_grid: "rgba(0,0,0,0.07)".into(),
        toast: "rgba(28,28,30,0.94)",
        soft: "#f7f6f3".into(),
    }
}

fn dark() -> Palette {
    Palette {
        dark: true,
        soft_tiles: false,
        content: "#1d1d1e",
        content2: "#1d1d1e",
        panel: "#151517",
        group: "#232326",
        group_border: "rgba(255,255,255,0.06)".into(),
        sep: "rgba(255,255,255,0.08)".into(),
        label: "#f5f5f7",
        secondary: "rgba(235,235,245,0.74)".into(),
        tertiary: "rgba(235,235,245,0.52)".into(),
        fill: "rgba(120,120,128,0.34)".into(),
        fill2: "rgba(120,120,128,0.22)".into(),
        hover: "rgba(255,255,255,0.05)".into(),
        accent: "#4f86ff",
        green: "#34c46e",
        orange: "#ff9f0a",
        red: "#ff453a",
        teal: "#40c8e0",
        gray: "#8e8e93",
        off_tile: "#8e8e93",
        seg_on: "#636366",
        btn: "#3a3a3c",
        btn_border: "rgba(255,255,255,0.10)".into(),
        chart_grid: "rgba(255,255,255,0.08)".into(),
        toast: "rgba(242,242,244,0.96)",
        soft: "#2b2b2f".into(),
    }
}

/// 浅色彩色主题：底色、文字、填充都带上主题色。ink 为 "r,g,b"。
fn tinted(
    content: &'static str,
    content2: &'static str,
    label: &'static str,
    ink: &str,
    accent: &'static str,
) -> Palette {
    Palette {
        soft_tiles: true,
        content,
        content2,
        panel: "rgba(255,255,255,0.55)",
        group: "rgba(255,255,255,0.80)",
        group_border: format!("rgba({ink},0.10)"),
        sep: format!("rgba({ink},0.10)"),
        label,
        secondary: format!("rgba({ink},0.76)"),
        tertiary: format!("rgba({ink},0.54)"),
        fill: format!("rgba({ink},0.16)"),
        fill2: format!("rgba({ink},0.08)"),
        hover: format!("rgba({ink},0.05)"),
        accent,
        off_tile: accent,
        btn: "rgba(255,255,255,0.92)",
        btn_border: format!("rgba({ink},0.16)"),
        chart_grid: format!("rgba({ink},0.10)"),
        soft: format!("rgba({ink},0.05)"),
        ..light()
    }
}

/// tint: default / lavender / matcha / apricot / sakura
pub fn palette(dark_mode: bool, tint: &str) -> Palette {
    let dark_accent = match tint {
        "lavender" => "#a48bf5",
        "matcha" => "#8ccf6e",
        "apricot" => "#ff9f5f",
        "sakura" => "#ff8aa5",
        _ => "",
    };
    if dark_mode {
        let mut p = dark();
        if !dark_accent.is_empty() {
            p.accent = dark_accent;
        }
        return p;
    }
    match tint {
        "lavender" => tinted("#f6f3fc", "#ece6f8", "#2a2342", "70,50,140", "#8a6fdc"),
        "matcha" => tinted("#f4f8ec", "#e9f0dc", "#26331b", "60,95,35", "#6aa84f"),
        "apricot" => tinted("#fdf5ee", "#fae9db", "#3d2618", "130,70,30", "#f08a4b"),
        "sakura" => tinted("#fdf2f4", "#f9e5e9", "#3d1e27", "130,40,70", "#ea6f8c"),
        _ => light(),
    }
}

/// 深色模式窗口底色的斜纹：可无缝平铺的 12×24 图块（线条斜率 2，约 63°）
fn stripes_tile() -> Image {
    let (w, h) = (12u32, 24u32);
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    let factor = 2.0 / 5f32.sqrt(); // 水平距离 → 垂直于线条的距离
    for (i, px) in buffer.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = ((i as u32 % w) as f32 + 0.5, (i as u32 / w) as f32 + 0.5);
        let v = (x - (h as f32 - y) / 2.0).rem_euclid(6.0);
        let distance = v.min(6.0 - v) * factor;
        let coverage = (1.15 - distance).clamp(0.0, 1.0);
        *px = Rgba8Pixel { r: 255, g: 255, b: 255, a: (5.0 * coverage).round() as u8 };
    }
    Image::from_rgba8(buffer)
}

pub fn apply(ui: &AppWindow, p: &Palette) {
    let t = ui.global::<Theme>();
    let accent = color(p.accent);
    t.set_dark(p.dark);
    t.set_soft_tiles(p.soft_tiles);
    t.set_content(color(p.content));
    t.set_content2(color(p.content2));
    t.set_panel(color(p.panel));
    t.set_group(color(p.group));
    t.set_group_border(color(&p.group_border));
    t.set_sep(color(&p.sep));
    t.set_label(color(p.label));
    t.set_secondary(color(&p.secondary));
    t.set_tertiary(color(&p.tertiary));
    t.set_fill(color(&p.fill));
    t.set_fill2(color(&p.fill2));
    t.set_hover(color(&p.hover));
    t.set_accent(accent);
    t.set_accent_light(mix(accent, Color::from_rgb_u8(255, 255, 255), 0.35));
    t.set_green(color(p.green));
    t.set_orange(color(p.orange));
    t.set_red(color(p.red));
    t.set_teal(color(p.teal));
    t.set_gray(color(p.gray));
    t.set_off_tile(color(p.off_tile));
    t.set_seg_on(color(p.seg_on));
    t.set_btn(color(p.btn));
    t.set_btn_border(color(&p.btn_border));
    t.set_chart_grid(color(&p.chart_grid));
    t.set_toast(color(p.toast));
    t.set_toast_ink(if p.dark { color("#1c1c1e") } else { Color::from_rgb_u8(255, 255, 255) });
    t.set_soft(color(&p.soft));
    if p.dark && t.get_stripes().size().width == 0 {
        t.set_stripes(stripes_tile());
    }
}

/// 卡片底色（不透明），用于斜纹横条的浅色底
pub fn card_color(p: &Palette) -> Color {
    let c = color(p.group);
    if c.alpha() == 255 {
        c
    } else {
        mix(color(p.content), Color::from_rgb_u8(c.red(), c.green(), c.blue()), c.alpha() as f32 / 255.0)
    }
}

pub fn mix_colors(a: Color, b: Color, f: f32) -> Color {
    mix(a, b, f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_colors() {
        let c = color("rgba(60,60,67,0.62)");
        assert_eq!((c.red(), c.green(), c.blue(), c.alpha()), (60, 60, 67, 158));
        let c = color("#2f6bf0");
        assert_eq!((c.red(), c.green(), c.blue(), c.alpha()), (0x2f, 0x6b, 0xf0, 255));
    }
}
