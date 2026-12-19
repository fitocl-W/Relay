//! 生成 Slint 的显示字体设置。常规构建使用 Source Serif 4，保留原版 1.08 倍的展示字号。
//! 本地 RELAY_PRIVATE_FONT=1 仍可单独覆盖展示字体，正式打包禁止此选项。

use std::path::{Path, PathBuf};

fn private_font(dir: &Path) -> Option<(PathBuf, &'static str)> {
    let families = [
        ("AnthropicSerif", "Anthropic Serif Web Text"),
        ("SourceSerif4", "Source Serif 4"),
        ("Newsreader", "Newsreader"),
    ];
    let mut entries: Vec<_> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).collect();
    entries.sort();
    entries.into_iter().find_map(|path| {
        let name = path.file_name()?.to_str()?;
        let (_, family) = families.iter().find(|(prefix, _)| name.starts_with(prefix))?;
        (name.ends_with(".ttf") || name.ends_with(".otf")).then_some((path, *family))
    })
}

fn main() {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=assets/fonts");
    println!("cargo:rerun-if-env-changed=RELAY_PRIVATE_FONT");

    let private = std::env::var("RELAY_PRIVATE_FONT").is_ok_and(|v| v == "1");
    let chosen = private.then(|| private_font(&root.join("assets/fonts/private"))).flatten();
    let (import, family, scale) = match chosen {
        Some((path, family)) => {
            (format!("import \"{}\";\n", path.display().to_string().replace('\\', "/")), family, 1.0)
        }
        None => (String::new(), "Source Serif 4", 1.08),
    };
    let generated = format!(
        "{import}export global Fonts {{\n    out property <string> display: \"{family}\";\n    out property <float> display-scale: {scale};\n}}\n"
    );
    let path = out.join("fonts.slint");
    if std::fs::read_to_string(&path).ok().as_ref() != Some(&generated) {
        std::fs::write(path, generated).unwrap();
    }

    let config = slint_build::CompilerConfiguration::new().with_include_paths(vec![out]);
    slint_build::compile_with_config("ui/app.slint", config).unwrap();

    windows_resources();
}

/// Windows：给 exe 嵌入图标和版本信息（资源管理器、任务管理器里显示为 Relay）
#[cfg(windows)]
fn windows_resources() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("assets/app.ico")
        .set("FileDescription", "Relay")
        .set("ProductName", "Relay")
        .set("CompanyName", "fitocl-W")
        .set("LegalCopyright", "Copyright (c) 2026 fitocl-W · MIT License")
        .set("OriginalFilename", "Relay.exe");
    res.compile().expect("无法嵌入 Windows 资源（需要 Windows SDK 的 rc.exe）");
}

#[cfg(not(windows))]
fn windows_resources() {}
