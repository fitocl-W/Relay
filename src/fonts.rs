//! Windows 版由安装器提供缺少的完整字体。启动时按文件路径映射，
//! 避免复制或解压整份中文字体到进程的私有堆。
use slint::fontique_012::{fontique, shared_collection};
use fontique::{Collection, FontInfo, FontStyle, FontWeight, GenericFamily, SourceKind};
use std::path::{Path, PathBuf};

const SERIF: &str = "Source Serif 4";
const SARASA: &str = "Sarasa UI SC";
const MONO: &str = "Cascadia Mono";
// 顺序对应安装脚本中的位值 1、2、4、8。
const FILES: [&str; 4] = [
    "SourceSerif4-Variable.ttf",
    "SarasaUiSC-Regular.ttf",
    "SarasaUiSC-SemiBold.ttf",
    "CascadiaMono.ttf",
];
type FontPaths = [Option<PathBuf>; FILES.len()];

fn supports(face: &FontInfo, weight: f32) -> bool {
    face.style() == FontStyle::Normal
        && (face.weight() == FontWeight::new(weight)
            || face.axes().iter().any(|a| a.tag.to_be_bytes() == *b"wght" && a.min <= weight && weight <= a.max))
}

// DirectWrite 返回的路径和 WINDIR 可能有不同的大小写或长路径前缀。
// 仅在全机安装探测时解析实际路径，避免把用户目录的字体计入全机字体。
fn in_system_font_dir(path: &Path, dir: &Path) -> bool {
    match (path.canonicalize(), dir.canonicalize()) {
        (Ok(file), Ok(root)) => file.starts_with(root),
        _ => false,
    }
}

// DirectWrite 的旧式字族名可能将 SemiBold 枚举为独立字族。
// 取实际文件而非合成粗体，以免已有 Regular 却漏装 SemiBold。
fn discover(fonts: &mut Collection, machine_only: bool) -> FontPaths {
    let common = std::env::var_os("WINDIR").map(|p| PathBuf::from(p).join("Fonts"));
    let mut found = FontPaths::default();
    for name in [SERIF, SARASA, "Sarasa UI SC SemiBold", MONO] {
        let Some(family) = fonts.family_by_name(name) else { continue };
        let targets: &[(usize, f32)] = match name {
            SERIF => &[(0, 400.)],
            MONO => &[(3, 400.)],
            _ => &[(1, 400.), (2, 600.)],
        };
        for face in family.fonts() {
            let SourceKind::Path(path) = face.source().kind() else { continue };
            if machine_only && !common.as_ref().is_some_and(|dir| in_system_font_dir(path, dir)) {
                continue;
            }
            if !path.is_file() {
                continue;
            }
            for &(slot, weight) in targets {
                if supports(face, weight) {
                    found[slot].get_or_insert_with(|| path.to_path_buf());
                }
            }
        }
    }
    found
}

fn present_mask(found: &FontPaths) -> i32 {
    found.iter().enumerate().fold(0, |mask, (i, path)| mask | (i32::from(path.is_some()) << i))
}

/// 64..=79 为安装器协议的成功范围。低四位依次表示西文、中文正文、中文标题、等宽字体。
pub fn status(machine_only: bool) -> i32 {
    64 + present_mask(&discover(&mut Collection::new(Default::default()), machine_only))
}

fn fill_missing(paths: &mut FontPaths, dir: &Path) {
    for (slot, name) in paths.iter_mut().zip(FILES) {
        if slot.is_none() {
            let candidate = dir.join(name);
            if candidate.is_file() {
                *slot = Some(candidate);
            }
        }
    }
}

fn use_paths(fonts: &mut Collection, paths: FontPaths) {
    let [serif, regular, semibold, mono] = paths;
    // 按字体内的排印字族名重新归组，确保 400 和 600 能在同一字族中匹配。
    let mut files: Vec<_> = regular.into_iter().chain(semibold).collect();
    files.dedup();
    for (name, path) in [(SERIF, serif), (MONO, mono)] {
        if !fonts.family_by_name(name).is_some_and(|f| f.fonts().iter().any(|face| supports(face, 400.))) {
            files.extend(path);
        }
    }
    fonts.load_fonts_from_paths(files);
    if let Some(sarasa) = fonts.family_by_name(SARASA) {
        fonts.set_generic_families(GenericFamily::SystemUi, std::iter::once(sarasa.id()));
    }
}

pub fn configure() {
    let mut fonts = shared_collection();
    let mut paths = discover(&mut fonts, false);
    #[cfg(windows)]
    {
        // 首次安装后，DirectWrite 的系统字体缓存可能尚未刷新。
        if let Some(local) = dirs::data_local_dir() {
            fill_missing(&mut paths, &local.join(r"Microsoft\Windows\Fonts"));
        }
        if let Some(win) = std::env::var_os("WINDIR") {
            fill_missing(&mut paths, &PathBuf::from(win).join("Fonts"));
        }
    }
    // 隔离测试和不支持按用户安装字体的旧系统使用应用内的字体目录。
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        fill_missing(&mut paths, &dir.join("fonts"));
    }
    #[cfg(debug_assertions)]
    fill_missing(&mut paths, &Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fonts"));
    #[cfg(all(not(windows), not(debug_assertions)))]
    {
        // 其他平台没有 Windows 安装步骤，保留原有的自包含能力。
        use std::sync::Arc;
        let data: [&'static [u8]; 3] = [
            include_bytes!("../assets/fonts/SourceSerif4-Variable.ttf"),
            include_bytes!("../assets/fonts/SarasaUiSC-Regular.ttf"),
            include_bytes!("../assets/fonts/SarasaUiSC-SemiBold.ttf"),
        ];
        for bytes in data {
            fonts.register_fonts(fontique::Blob::new(Arc::new(bytes)), None);
        }
        paths = FontPaths::default();
    }
    use_paths(&mut fonts, paths);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collection() -> Collection {
        Collection::new(fontique::CollectionOptions { system_fonts: false, shared: true, ..Default::default() })
    }

    #[cfg(windows)]
    #[test]
    fn machine_scope_uses_the_actual_font_directory() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let file = root.join("assets/fonts/CascadiaMono.ttf");
        assert!(in_system_font_dir(&file, &root.join("ASSETS/FONTS")));
        assert!(in_system_font_dir(&file.canonicalize().unwrap(), &root.join("assets/fonts")));
        assert!(!in_system_font_dir(&file, &root.join("ui")));
    }

    #[test]
    fn detects_each_installed_face_independently() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fonts");
        let all = (1 << FILES.len()) - 1;
        for mask in 0..=all {
            let mut fonts = collection();
            let selected = FILES.iter().enumerate().filter(|(i, _)| mask & (1 << i) != 0);
            fonts.load_fonts_from_paths(selected.map(|(_, name)| dir.join(name)));
            let mut found = discover(&mut fonts, false);
            assert_eq!(present_mask(&found), mask);
            fill_missing(&mut found, &dir);
            assert_eq!(present_mask(&found), all);
            use_paths(&mut fonts, found);
            assert_eq!(present_mask(&discover(&mut fonts, false)), all);
        }
    }

    #[test]
    fn italic_only_family_does_not_hide_regular_file() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fonts");
        for (slot, name) in [(0, SERIF), (3, MONO)] {
            let mut fonts = collection();
            let bytes = std::fs::read(dir.join(FILES[slot])).unwrap();
            fonts.register_fonts(fontique::Blob::from(bytes), Some(fontique::FontInfoOverride {
                style: Some(FontStyle::Italic), ..Default::default()
            }));
            assert!(fonts.family_by_name(name).is_some());
            let mut paths = discover(&mut fonts, false);
            assert!(paths[slot].is_none());
            fill_missing(&mut paths, &dir);
            use_paths(&mut fonts, paths);
            assert_eq!(discover(&mut fonts, false)[slot], Some(dir.join(FILES[slot])));
        }
    }

    #[test]
    fn mapped_paths_keep_both_weights_and_the_variable_serif() {
        let mut fonts = collection();
        let mut files = FontPaths::default();
        fill_missing(&mut files, &Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/fonts"));
        use_paths(&mut fonts.clone(), files.clone());
        assert_eq!(discover(&mut fonts, false), files);
        assert!(fonts.family_by_name(SERIF).unwrap().fonts()[0].has_weight_axis());
        let family = fonts.family_by_name(SARASA).unwrap();
        assert_eq!(fonts.generic_families(GenericFamily::SystemUi).next(), Some(family.id()));
        for (want, got) in [(400., 400.), (500., 400.), (600., 600.)] {
            let f = family.match_font(Default::default(), Default::default(), FontWeight::new(want), false).unwrap();
            assert_eq!(f.weight(), FontWeight::new(got));
            assert!(matches!(f.source().kind(), SourceKind::Path(_)));
        }
    }
}
