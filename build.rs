fn main() {
    slint_build::compile("ui/app.slint").unwrap();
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
