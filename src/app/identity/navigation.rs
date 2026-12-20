//! 不启动窗口、网络任务或系统 Agent，直接检查 Slint 的弹窗状态。
use super::*;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PlatformError, WindowAdapter};

struct TestPlatform;
impl Platform for TestPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer))
    }
}

fn run(test: impl FnOnce(&mut App)) {
    slint::platform::set_platform(Box::new(TestPlatform)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config");
    let config = "Host demo\n    HostName demo.invalid\n    User tester\n";
    std::fs::write(&file, config).unwrap();
    let mut store = ConfigStore::open(Some(dir.path().into()));
    store.set_login("demo", "password", None, "");
    // 不驱动运行时，挂起尚未执行的密钥扫描，覆盖用户立即关闭窗口的场景。
    let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let ui = AppWindow::new().unwrap();
    let mut app = App::new(ui, RelayTray::new().unwrap(), store, rt.handle().clone(), false);
    app.select("demo");
    test(&mut app);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), config);
    assert!(!app.store.settings_path.exists());
}

#[test]
fn shortcut_close_and_cancel_return_to_server_without_an_editor() {
    run(|app| {
        for action in ["dismiss", "confirm", "back"] {
            app.identity_action("setup", -1);
            assert_eq!(app.identity().get_page(), "library");
            assert!(!app.ui.get_sd_open());
            app.identity_action(action, -1);
            assert!(app.identity().get_page().is_empty());
            assert!(!app.ui.get_sd_open());
            assert!(app.keys.setup_target.is_none());
            assert_eq!(app.keys.scan, 0);
            assert_eq!(app.current, "demo");
            assert_eq!(app.store.login_mode("demo"), "password");
        }
    });
}

#[test]
fn picker_preserves_an_existing_editor_and_settings() {
    run(|app| {
        app.edit_server();
        app.ui.set_sd_host("draft.invalid".into());
        app.ui.set_sd_password("temporary".into());
        app.identity_action("choose", -1);
        app.identity_action("dismiss", -1);
        assert!(app.ui.get_sd_open());
        assert_eq!(app.ui.get_sd_host(), "draft.invalid");
        assert_eq!(app.ui.get_sd_password(), "temporary");
        app.close_editor();
        app.open_settings();
        app.identity_action("library", -1);
        app.identity_action("dismiss", -1);
        assert!(app.ui.get_st_open());
        assert!(!app.ui.get_sd_open());
    });
}

#[test]
fn only_explicit_selection_opens_the_shortcut_editor() {
    run(|app| {
        app.identity_action("setup", -1);
        let key = Choice::file(KeyInfo {
            path: app.store.ssh_dir.join("fixture"),
            algorithm: "Ed25519".into(),
            fingerprint: "example".into(),
            encrypted: true,
            public_only: false,
            comment: String::new(),
        });
        app.keys.choices = vec![key.clone()];
        app.identity_action("details", 0);
        app.identity_action("dismiss", -1);
        assert!(app.identity().get_page().is_empty() && !app.ui.get_sd_open());
        app.identity_action("setup", -1);
        app.keys.choices = vec![key];
        app.identity_action("use", 0);
        assert!(app.ui.get_sd_open() && app.ui.get_sd_editing());
        assert_eq!(app.ui.get_sd_alias(), "demo");
        assert_eq!(app.identity().get_method(), 2);
        assert_eq!(app.identity().get_edit_name(), "fixture");
        assert!(app.keys.setup_target.is_none());
        assert_eq!(app.store.login_mode("demo"), "password");
    });
}
