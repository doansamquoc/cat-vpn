use super::*;
use cat_vpn_core::{AuthPromptRequest, EngineInstallState, EngineStatusInfo, ThemePreference};

// Run on one GTK thread, without the privileged service or any user profiles.
fn settle() {
    let context = glib::MainContext::default();
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(120);
    while std::time::Instant::now() < deadline {
        context.iteration(false);
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

fn tracked_widgets(widget: &gtk4::Widget) -> Vec<glib::WeakRef<gtk4::Widget>> {
    let mut refs = vec![widget.downgrade()];
    let mut child = widget.first_child();
    while let Some(node) = child {
        refs.extend(tracked_widgets(&node));
        child = node.next_sibling();
    }
    refs
}

fn check_latest_log_is_visible(page: &adw::NavigationPage) {
    let view = tracked_widgets(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.upgrade())
        .find_map(|widget| widget.downcast::<gtk4::TextView>().ok())
        .unwrap();
    let scroll = view.vadjustment().unwrap();
    let bottom = scroll.upper() - scroll.page_size();
    assert!(bottom > 0.0);
    assert!((scroll.value() - bottom).abs() < 1.0);
    scroll.set_value(0.0);
    settle();
    assert_eq!(scroll.value(), 0.0);
    page.activate_action("logs.latest", None).unwrap();
    settle();
    assert!((scroll.upper() - scroll.page_size() - scroll.value()).abs() < 1.0);
}

#[test]
#[ignore = "requires a graphical session or xvfb-run and dbus-run-session"]
fn tray_releases_windows_preserves_session_and_protects_input() {
    adw::init().unwrap();
    gtk4::Settings::default()
        .unwrap()
        .set_gtk_enable_animations(false);
    let app = adw::Application::builder()
        .application_id("io.github.catvpn.WindowTest")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    app.register(gio::Cancellable::NONE).unwrap();
    let temp = std::env::temp_dir().join(format!("cat-vpn-window-{}", Uuid::new_v4()));
    let store = ProfileStore::new_with_dirs(temp.join("data"), temp.join("config")).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (tx, commands) = async_channel::unbounded();
    let (events, rx) = async_channel::unbounded();
    let (tray, tray_rx) = async_channel::unbounded();
    let ctrl = MainController::new(
        &app,
        store,
        tx,
        rx,
        tray_rx,
        None,
        async_channel::unbounded().1,
        None,
        async_channel::unbounded().1,
        runtime.handle().clone(),
    );
    ctrl.state.borrow_mut().settings.notifications = false;
    let mut status = StatusSnapshot {
        state: ConnectionState::Connected,
        profile_id: Some("test".into()),
        connected_since_epoch: Some(now_epoch_secs()),
        ..Default::default()
    };
    ctrl.present();
    for theme in [ThemePreference::Light, ThemePreference::Dark] {
        apply_theme(theme, None);
        events
            .try_send(HelperEvent::StatusChanged(status.clone()))
            .unwrap();
        settle();
        assert!(ctrl.state.borrow().uptime_timer.is_some());
        let old_window = ctrl.view().window.downgrade();
        let old_page = ctrl.view().main_page.page.downgrade();
        ctrl.view().window.close();
        settle();
        assert!(ctrl.ui.borrow().is_none());
        assert!(ctrl.state.borrow().uptime_timer.is_none());
        assert!(old_window.upgrade().is_none());
        assert!(old_page.upgrade().is_none());
        status.bytes_in += 1024;
        events
            .try_send(HelperEvent::StatusChanged(status.clone()))
            .unwrap();
        events
            .try_send(HelperEvent::LogReceived(LogEntry {
                timestamp_secs: 0,
                level: "INFO".into(),
                message: "test".into(),
            }))
            .unwrap();
        settle();
        assert_eq!(ctrl.state.borrow().status, status);
        assert!(ctrl.ui.borrow().is_none());
        tray.try_send(TrayCommand::ToggleWindow).unwrap();
        settle();
        assert!(ctrl.page_is_visible("main"));
        assert!(ctrl.state.borrow().uptime_timer.is_some());
        assert!(commands.is_empty());
    }
    assert_eq!(ctrl.state.borrow().logs.len(), 2);
    for i in 0..MAX_LOG_LINES {
        ctrl.record_log(LogEntry {
            timestamp_secs: i as u64,
            level: "INFO".into(),
            message: "wrapped log message ".repeat(6),
        });
    }
    ctrl.open_logs();
    settle();
    check_latest_log_is_visible(&ctrl.view().nav_view.visible_page().unwrap());
    ctrl.hide_to_tray();
    settle();
    assert!(ctrl.ui.borrow().is_none());
    ctrl.present();
    settle();
    assert!(ctrl.page_is_visible("logs"));
    check_latest_log_is_visible(&ctrl.view().nav_view.visible_page().unwrap());
    ctrl.go_home();
    settle();
    assert!(ctrl.view().logs.borrow().is_none());

    ctrl.open_settings();
    settle();
    assert!(matches!(
        commands.try_recv(),
        Ok(HelperCommand::ListEngines)
    ));
    let engines = cat_vpn_core::builtin_engines()
        .into_iter()
        .map(|manifest| EngineStatusInfo {
            manifest,
            state: EngineInstallState::NotInstalled,
        })
        .collect();
    ctrl.handle_helper_event(HelperEvent::EnginesLoaded(engines));
    let window_before = ctrl.view().window.clone();
    let language_row = tracked_widgets(ctrl.view().nav_view.visible_page().unwrap().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.upgrade()?.downcast::<adw::ComboRow>().ok())
        .find(|row| row.title() == "Language")
        .unwrap();
    assert_eq!(language_row.selected(), 0);
    language_row.set_selected(1);
    drop(language_row);
    settle();
    assert_eq!(ctrl.view().window, window_before);
    drop(window_before);
    assert_eq!(
        ctrl.state
            .borrow()
            .store
            .load_settings()
            .unwrap()
            .language
            .as_deref(),
        Some("vi")
    );
    let language_row = tracked_widgets(ctrl.view().nav_view.visible_page().unwrap().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.upgrade()?.downcast::<adw::ComboRow>().ok())
        .find(|row| row.title() == "Ngôn ngữ")
        .unwrap();
    assert_eq!(language_row.selected(), 1);
    drop(language_row);
    let old_settings = ctrl
        .view()
        .settings
        .borrow()
        .as_ref()
        .unwrap()
        .page
        .downgrade();
    ctrl.hide_to_tray();
    settle();
    assert!(old_settings.upgrade().is_none());
    ctrl.present();
    settle();
    assert!(ctrl.page_is_visible("settings"));
    let language_row = tracked_widgets(ctrl.view().nav_view.visible_page().unwrap().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.upgrade()?.downcast::<adw::ComboRow>().ok())
        .find(|row| row.title() == "Ngôn ngữ")
        .unwrap();
    assert_eq!(language_row.selected(), 1);
    language_row.set_selected(0);
    drop(language_row);
    settle();
    let language_row = tracked_widgets(ctrl.view().nav_view.visible_page().unwrap().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.upgrade()?.downcast::<adw::ComboRow>().ok())
        .find(|row| row.title() == "Language")
        .unwrap();
    assert_eq!(language_row.selected(), 0);
    drop(language_row);
    assert!(matches!(
        commands.try_recv(),
        Ok(HelperCommand::ListEngines)
    ));
    ctrl.go_home();
    settle();
    assert!(ctrl.view().settings.borrow().is_none());

    ctrl.open_profile_form(None);
    settle();
    let form = ctrl.view().nav_view.visible_page().unwrap().downgrade();
    let refs = tracked_widgets(form.upgrade().unwrap().upcast_ref());
    ctrl.hide_to_tray();
    settle();
    ctrl.present();
    assert_eq!(form.upgrade(), ctrl.view().nav_view.visible_page());
    ctrl.go_home();
    settle();
    assert!(form.upgrade().is_none());
    assert!(
        refs.iter().all(|r| r.upgrade().is_none()),
        "the old form retained child widgets"
    );
    ctrl.hide_to_tray();
    ctrl.present();
    settle();
    assert!(
        ctrl.visible(),
        "rapid reactivation must cancel pending release"
    );

    for kind in [
        AuthPromptKind::UserPass,
        AuthPromptKind::OtpChallenge,
        AuthPromptKind::PrivateKeyPassphrase,
    ] {
        ctrl.hide_to_tray();
        settle();
        assert!(ctrl.ui.borrow().is_none());
        ctrl.handle_helper_event(HelperEvent::AuthPromptRequired(AuthPromptRequest {
            session_id: 0,
            request_id: "test".into(),
            kind,
            prompt: String::new(),
            echo: false,
            username_prefill: None,
            state_id: None,
            can_skip_for_sso: true,
            failed_previous: false,
        }));
        assert!(ctrl.visible());
        ctrl.hide_to_tray();
        settle();
        assert!(ctrl.ui.borrow().is_some());
        ctrl.present();
        ctrl.handle_helper_event(HelperEvent::StatusChanged(status.clone()));
        settle();
        assert!(
            commands.is_empty(),
            "rebuilding must not disconnect the VPN"
        );
    }
    // A non-HTTP fixture exercises the browser prompt without opening a browser.
    ctrl.hide_to_tray();
    settle();
    ctrl.handle_helper_event(HelperEvent::SessionWebAuthRequired {
        session_id: 0,
        url: "test:offline".into(),
    });
    assert!(ctrl.visible());
    let sign_in = ctrl
        .active_web_auth_dialog
        .borrow()
        .as_ref()
        .unwrap()
        .dialog()
        .downgrade();
    ctrl.hide_to_tray();
    settle();
    assert!(sign_in.upgrade().is_some());
    ctrl.handle_helper_event(HelperEvent::StatusChanged(status));
    settle();
    assert!(sign_in.upgrade().is_none());
    assert!(ctrl.ui.borrow().is_none());
    ctrl.present();
    assert!(commands.is_empty());

    // Regression: submitting credentials closes the auth dialog, then cancelling while Connecting
    // must not double-close the floating AdwDialog (SIGSEGV in adw_dialog_force_close).
    let connecting_42 = StatusSnapshot {
        session_id: 42,
        state: ConnectionState::Connecting,
        profile_name: Some("Lab VPN".into()),
        ..Default::default()
    };
    ctrl.handle_helper_event(HelperEvent::SessionsChanged(vec![connecting_42]));
    ctrl.handle_helper_event(HelperEvent::AuthPromptRequired(AuthPromptRequest {
        session_id: 42,
        request_id: "req-42".into(),
        kind: AuthPromptKind::UserPass,
        prompt: "Enter VPN credentials".into(),
        echo: true,
        username_prefill: Some("alice".into()),
        state_id: None,
        can_skip_for_sso: true,
        failed_previous: false,
    }));
    settle();
    assert!(ctrl.active_auth_dialog.borrow().is_some());
    assert_eq!(ctrl.active_auth_session.get(), Some(42));
    let (dlg_42_weak, submit_btn) = {
        let guard = ctrl.active_auth_dialog.borrow();
        let dlg = guard.as_ref().unwrap().dialog();
        let btn = tracked_widgets(dlg.upcast_ref())
            .into_iter()
            .filter_map(|w| w.upgrade())
            .find_map(|w| {
                w.downcast::<gtk4::Button>().ok().filter(|b| {
                    b.has_css_class("suggested-action") && b.label().as_deref() == Some("Connect")
                })
            })
            .unwrap();
        (dlg.downgrade(), btn)
    };
    submit_btn.emit_clicked();
    drop(submit_btn);
    settle();
    assert!(ctrl.active_auth_dialog.borrow().is_none());
    assert_eq!(ctrl.active_auth_session.get(), None);
    assert!(dlg_42_weak.upgrade().is_none());
    assert!(matches!(
        commands.try_recv(),
        Ok(HelperCommand::SubmitAuth { session_id: 42, .. })
    ));
    // Simulate Cancel while Connecting -> SessionsChanged([])
    ctrl.handle_helper_event(HelperEvent::SessionsChanged(Vec::new()));
    settle();

    // Regression: closing auth dialog via Cancel/Esc followed by SessionsChanged must not crash.
    let connecting_43 = StatusSnapshot {
        session_id: 43,
        state: ConnectionState::Connecting,
        profile_name: Some("Lab VPN".into()),
        ..Default::default()
    };
    ctrl.handle_helper_event(HelperEvent::SessionsChanged(vec![connecting_43]));
    ctrl.handle_helper_event(HelperEvent::AuthPromptRequired(AuthPromptRequest {
        session_id: 43,
        request_id: "req-43".into(),
        kind: AuthPromptKind::UserPass,
        prompt: "Enter VPN credentials".into(),
        echo: true,
        username_prefill: None,
        state_id: None,
        can_skip_for_sso: false,
        failed_previous: false,
    }));
    settle();
    let (dlg_43_weak, cancel_btn) = {
        let guard = ctrl.active_auth_dialog.borrow();
        let dlg = guard.as_ref().unwrap().dialog();
        let btn = tracked_widgets(dlg.upcast_ref())
            .into_iter()
            .filter_map(|w| w.upgrade())
            .find_map(|w| {
                w.downcast::<gtk4::Button>()
                    .ok()
                    .filter(|b| b.label().as_deref() == Some("Cancel"))
            })
            .unwrap();
        (dlg.downgrade(), btn)
    };
    cancel_btn.emit_clicked();
    drop(cancel_btn);
    settle();
    assert!(ctrl.active_auth_dialog.borrow().is_none());
    assert!(dlg_43_weak.upgrade().is_none());
    assert!(matches!(
        commands.try_recv(),
        Ok(HelperCommand::DisconnectSession(43))
    ));
    ctrl.handle_helper_event(HelperEvent::SessionsChanged(Vec::new()));
    settle();

    // Regression: clicking Cancel Connection in WebAuth dialog followed by SessionsChanged.
    let waiting_44 = StatusSnapshot {
        session_id: 44,
        state: ConnectionState::WaitingForBrowserAuth,
        profile_name: Some("SSO VPN".into()),
        ..Default::default()
    };
    ctrl.handle_helper_event(HelperEvent::SessionsChanged(vec![waiting_44]));
    ctrl.handle_helper_event(HelperEvent::SessionWebAuthRequired {
        session_id: 44,
        url: "test:offline".into(),
    });
    settle();
    let cancel_web_btn = {
        let guard = ctrl.active_web_auth_dialog.borrow();
        let dlg = guard.as_ref().unwrap().dialog();
        tracked_widgets(dlg.upcast_ref())
            .into_iter()
            .filter_map(|w| w.upgrade())
            .find_map(|w| {
                w.downcast::<gtk4::Button>()
                    .ok()
                    .filter(|b| b.has_css_class("destructive-action"))
            })
            .unwrap()
    };
    cancel_web_btn.emit_clicked();
    settle();
    assert!(ctrl.active_web_auth_dialog.borrow().is_none());
    assert!(matches!(
        commands.try_recv(),
        Ok(HelperCommand::DisconnectSession(44))
    ));
    ctrl.handle_helper_event(HelperEvent::SessionsChanged(Vec::new()));
    settle();

    // Regression: repeated force_close_without_cancel must be idempotent and never crash.
    ctrl.handle_helper_event(HelperEvent::AuthPromptRequired(AuthPromptRequest {
        session_id: 45,
        request_id: "req-45".into(),
        kind: AuthPromptKind::OtpChallenge,
        prompt: "Enter verification code".into(),
        echo: true,
        username_prefill: None,
        state_id: None,
        can_skip_for_sso: false,
        failed_previous: false,
    }));
    settle();
    let dlg_45 = ctrl.active_auth_dialog.borrow_mut().take().unwrap();
    ctrl.active_auth_session.set(None);
    dlg_45.force_close_without_cancel();
    dlg_45.force_close_without_cancel();
    settle();
    assert!(commands.is_empty());

    let backup = VpnProfile::new_manual("Backup VPN".into(), Default::default());
    let backup_id = backup.id;
    let profile = VpnProfile::new_manual("Office VPN".into(), Default::default());
    let profile_id = profile.id;
    {
        let mut st = ctrl.state.borrow_mut();
        st.store.save_profile(&backup).unwrap();
        st.store.save_profile(&profile).unwrap();
        st.profiles.extend([backup, profile]);
    }
    ctrl.toggle_pin(backup_id);
    assert!(
        ctrl.state
            .borrow()
            .store
            .get_profile(backup_id)
            .unwrap()
            .pinned
    );
    ctrl.toggle_pin(backup_id);
    assert!(
        !ctrl
            .state
            .borrow()
            .store
            .get_profile(backup_id)
            .unwrap()
            .pinned
    );

    ctrl.toggle_auto_connect(profile_id);
    assert!(
        ctrl.state
            .borrow()
            .store
            .get_profile(profile_id)
            .unwrap()
            .policy
            .auto_connect_on_startup
    );
    ctrl.toggle_auto_connect(profile_id);
    assert!(
        !ctrl
            .state
            .borrow()
            .store
            .get_profile(profile_id)
            .unwrap()
            .policy
            .auto_connect_on_startup
    );
    let connected = StatusSnapshot {
        session_id: 1,
        state: ConnectionState::Connected,
        profile_id: Some(profile_id.to_string()),
        ..Default::default()
    };
    let profile_actions = || {
        tracked_widgets(ctrl.view().main_page.page.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.upgrade())
            .find(|widget| widget.has_css_class("profile-actions"))
            .unwrap()
    };
    let header_text = || {
        tracked_widgets(ctrl.view().main_page.page.upcast_ref())
            .into_iter()
            .find_map(|widget| {
                let stack = widget.upgrade()?.downcast::<gtk4::Stack>().ok()?;
                let label = stack.visible_child().and_downcast::<gtk4::Label>()?;
                Some(label.text())
            })
            .unwrap()
    };
    let section_headers = || {
        tracked_widgets(ctrl.view().main_page.page.upcast_ref())
            .into_iter()
            .filter_map(|widget| {
                let label = widget.upgrade()?.downcast::<gtk4::Label>().ok()?;
                label
                    .has_css_class("section-heading")
                    .then(|| label.text().to_string())
            })
            .collect::<Vec<_>>()
    };
    let section_counts = || {
        tracked_widgets(ctrl.view().main_page.page.upcast_ref())
            .into_iter()
            .filter_map(|widget| {
                let label = widget.upgrade()?.downcast::<gtk4::Label>().ok()?;
                label
                    .has_css_class("section-count")
                    .then(|| label.text().to_string())
            })
            .collect::<Vec<_>>()
    };
    for theme in [ThemePreference::Light, ThemePreference::Dark] {
        apply_theme(theme, None);
        ctrl.apply_sessions(Vec::new(), false);
        assert!(header_text().ends_with('.'));
        assert_eq!(section_headers(), vec!["Recent"]);
        assert_eq!(section_counts(), vec!["2"]);
        let actions = profile_actions();
        assert!(actions.has_css_class("linked"));
        assert!(actions.last_child().unwrap().is::<gtk4::MenuButton>());

        ctrl.apply_sessions(vec![connected.clone()], false);
        assert!(header_text().ends_with('.'));
        assert_eq!(section_headers(), vec!["Connected", "Recent"]);
        assert_eq!(section_counts(), vec!["1", "1"]);
        assert_eq!(ctrl.state.borrow().expanded_profile_id, Some(profile_id));
        // The connected Office profile now comes before the saved Backup profile.
        for (before, after) in [
            ("pan-up-symbolic", None),
            ("pan-down-symbolic", Some(profile_id)),
            ("pan-up-symbolic", None),
        ] {
            let expand = profile_actions()
                .last_child()
                .unwrap()
                .downcast::<gtk4::Button>()
                .unwrap();
            assert_eq!(expand.icon_name().as_deref(), Some(before));
            expand.emit_clicked();
            assert_eq!(ctrl.state.borrow().expanded_profile_id, after);
        }
        ctrl.apply_sessions(vec![connected.clone()], false);
        assert!(ctrl.state.borrow().expanded_profile_id.is_none());
    }

    let mut backup = StatusSnapshot {
        session_id: 2,
        state: ConnectionState::Connecting,
        profile_id: Some(backup_id.to_string()),
        ..Default::default()
    };
    ctrl.apply_sessions(vec![connected.clone(), backup.clone()], false);
    assert!(header_text().ends_with('.'));
    assert_eq!(section_headers(), vec!["Connected", "Recent"]);
    assert_eq!(section_counts(), vec!["1", "1"]);
    backup.state = ConnectionState::Connected;
    ctrl.apply_sessions(vec![connected, backup.clone()], false);
    assert!(header_text().ends_with('.'));
    assert_eq!(section_headers(), vec!["Connected"]);
    assert_eq!(section_counts(), vec!["2"]);
    assert_eq!(ctrl.state.borrow().expanded_profile_id, Some(backup_id));
    assert_eq!(ctrl.state.borrow().status, backup);

    let initial_tip = header_text();
    let wait_for_header_change = |previous: &str| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(7);
        loop {
            settle();
            let text = header_text();
            if text != previous {
                break text;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "header did not rotate"
            );
        }
    };
    let next_tip = wait_for_header_change(initial_tip.as_str());
    assert!(next_tip.ends_with('.'));
    assert_ne!(next_tip, initial_tip);

    ctrl.state
        .borrow_mut()
        .profiles
        .extend((1..=20).map(|i| VpnProfile::new_manual(format!("VPN {i}"), Default::default())));
    ctrl.refresh_ui();
    settle();
    let row_actions = profile_actions();
    let scroll_win = row_actions
        .ancestor(gtk4::ScrolledWindow::static_type())
        .unwrap()
        .downcast::<gtk4::ScrolledWindow>()
        .unwrap();
    assert!(!scroll_win.has_css_class("card"));
    let section_card = tracked_widgets(scroll_win.upcast_ref())
        .into_iter()
        .filter_map(|w| w.upgrade())
        .find(|w| w.has_css_class("card"))
        .expect("expected section card inside scrolled window");
    assert!(section_card.has_css_class("card"));
    let page = &ctrl.view().main_page.page;
    let card_bounds = scroll_win.compute_bounds(page).unwrap();
    let row_y = row_actions.compute_bounds(page).unwrap().y();
    let scroll = scroll_win.vadjustment();
    assert!(scroll.upper() > scroll.page_size());
    scroll.set_value(scroll.upper() - scroll.page_size());
    settle();
    assert_eq!(scroll_win.compute_bounds(page).unwrap(), card_bounds);
    assert!(row_actions.compute_bounds(page).unwrap().y() < row_y);

    ctrl.quit_app();
    assert!(matches!(commands.try_recv(), Ok(HelperCommand::Disconnect)));
    ctrl.view().window.destroy();
    std::fs::remove_dir_all(temp).unwrap();
}

#[test]
fn startup_auto_connect_ids_selects_only_enabled_profiles() {
    let mut office = VpnProfile::new_manual("Office".into(), Default::default());
    office.policy.auto_connect_on_startup = true;
    let home = VpnProfile::new_manual("Home".into(), Default::default());
    let mut lab = VpnProfile::new_manual("Lab".into(), Default::default());
    lab.policy.auto_connect_on_startup = true;

    let ids = startup_auto_connect_ids(&[office.clone(), home, lab.clone()]);
    assert_eq!(ids, vec![office.id, lab.id]);
}

#[test]
fn focused_status_tracks_expanded_profile_or_latest_active_session() {
    let office_id = Uuid::new_v4();
    let lab_id = Uuid::new_v4();
    let office = StatusSnapshot {
        session_id: 1,
        state: ConnectionState::Connected,
        profile_id: Some(office_id.to_string()),
        ..Default::default()
    };
    let lab = StatusSnapshot {
        session_id: 2,
        state: ConnectionState::Connected,
        profile_id: Some(lab_id.to_string()),
        ..Default::default()
    };
    let sessions = BTreeMap::from([(1, office.clone()), (2, lab.clone())]);

    assert_eq!(focused_status(&sessions, Some(office_id)), office);
    assert_eq!(focused_status(&sessions, None), lab);
    assert_eq!(
        focused_status(&BTreeMap::new(), None),
        StatusSnapshot::default()
    );
}

#[test]
fn session_notifications_name_disconnected_and_errored_vpns_per_session() {
    let office_profile = VpnProfile::new_manual("Office".into(), Default::default());
    let home_profile = VpnProfile::new_manual("Home".into(), Default::default());
    let profiles = vec![office_profile.clone(), home_profile.clone()];

    let office = StatusSnapshot {
        session_id: 1,
        state: ConnectionState::Connected,
        profile_id: Some(office_profile.id.to_string()),
        profile_name: Some("Office".into()),
        ..Default::default()
    };
    let home = StatusSnapshot {
        session_id: 2,
        state: ConnectionState::Connected,
        profile_id: Some(home_profile.id.to_string()),
        profile_name: None,
        ..Default::default()
    };

    // Disconnecting Office while Home stays connected still notifies for Office.
    let old_map = BTreeMap::from([(1, office.clone()), (2, home.clone())]);
    let new_map = BTreeMap::from([(2, home.clone())]);
    assert_eq!(
        session_notifications(&old_map, &new_map, &profiles),
        vec![(
            1,
            "Cat VPN Disconnected".to_owned(),
            "Disconnected from Office".to_owned(),
        )]
    );

    // Simultaneous disconnect emits distinct per-session notifications and resolves missing profile_name.
    let all_removed = session_notifications(&old_map, &BTreeMap::new(), &profiles);
    assert_eq!(
        all_removed,
        vec![
            (
                1,
                "Cat VPN Disconnected".to_owned(),
                "Disconnected from Office".to_owned(),
            ),
            (
                2,
                "Cat VPN Disconnected".to_owned(),
                "Disconnected from Home".to_owned(),
            ),
        ]
    );
    assert_eq!(notification_id_for_session(1), "cat-vpn-session-1");
    assert_eq!(notification_id_for_session(2), "cat-vpn-session-2");

    // In-place Connected -> Disconnected notifies once; removing Disconnected does not duplicate.
    let mut office_disc = office.clone();
    office_disc.state = ConnectionState::Disconnected;
    let in_place = BTreeMap::from([(1, office_disc.clone())]);
    assert_eq!(
        session_notifications(&BTreeMap::from([(1, office.clone())]), &in_place, &profiles),
        vec![(
            1,
            "Cat VPN Disconnected".to_owned(),
            "Disconnected from Office".to_owned(),
        )]
    );
    assert!(session_notifications(&in_place, &BTreeMap::new(), &profiles).is_empty());

    // Error includes VPN name and later removal does not emit a spurious Disconnected notice.
    let office_err = StatusSnapshot {
        session_id: 1,
        state: ConnectionState::Error,
        profile_id: Some(office_profile.id.to_string()),
        profile_name: Some("Office".into()),
        error_message: Some("Auth failed".into()),
        ..Default::default()
    };
    let err_map = BTreeMap::from([(1, office_err)]);
    assert_eq!(
        session_notifications(&BTreeMap::from([(1, office)]), &err_map, &profiles),
        vec![(
            1,
            "Cat VPN Error".to_owned(),
            "Office: Auth failed".to_owned(),
        )]
    );
    assert!(session_notifications(&err_map, &BTreeMap::new(), &profiles).is_empty());

    // Connecting notifies once on a fresh session, but not when returning from Reconnecting or SSO wait.
    let connecting = StatusSnapshot {
        session_id: 3,
        state: ConnectionState::Connecting,
        profile_id: Some(office_profile.id.to_string()),
        profile_name: Some("Office".into()),
        ..Default::default()
    };
    assert_eq!(
        session_notifications(
            &BTreeMap::new(),
            &BTreeMap::from([(3, connecting.clone())]),
            &profiles
        ),
        vec![(
            3,
            "Cat VPN Connecting".to_owned(),
            "Connecting to Office…".to_owned(),
        )]
    );
    let mut reconnecting = connecting.clone();
    reconnecting.state = ConnectionState::Reconnecting;
    assert!(session_notifications(
        &BTreeMap::from([(3, reconnecting)]),
        &BTreeMap::from([(3, connecting.clone())]),
        &profiles
    )
    .is_empty());
    let mut waiting_sso = connecting.clone();
    waiting_sso.state = ConnectionState::WaitingForBrowserAuth;
    assert!(session_notifications(
        &BTreeMap::from([(3, waiting_sso)]),
        &BTreeMap::from([(3, connecting)]),
        &profiles
    )
    .is_empty());
}

#[test]
fn profile_requires_keyring_detects_wireguard_and_keyed_openvpn_profiles() {
    let wg = VpnProfile::new_manual_config(
        "WG".into(),
        cat_vpn_core::ProtocolConfig::WireGuard(Default::default()),
    );
    assert!(profile_requires_keyring(&wg));

    let ovpn_saml = VpnProfile::new_manual("SAML".into(), Default::default());
    assert!(!profile_requires_keyring(&ovpn_saml));

    let ovpn_manual_key = VpnProfile::new_manual(
        "mTLS".into(),
        cat_vpn_core::OpenVpnConfig {
            has_client_key: true,
            ..Default::default()
        },
    );
    assert!(profile_requires_keyring(&ovpn_manual_key));

    let ovpn_imported_placeholder = VpnProfile::new_imported(
        "Imported".into(),
        cat_vpn_core::ProtocolConfig::OpenVpn(cat_vpn_core::OpenVpnConfig {
            raw_ovpn: Some("client\n# [cat-vpn:keyring:tls-crypt]\n".into()),
            ..Default::default()
        }),
    );
    assert!(profile_requires_keyring(&ovpn_imported_placeholder));

    let ike_eap = VpnProfile::new_manual_config(
        "IKE EAP".into(),
        cat_vpn_core::ProtocolConfig::IkeV2(cat_vpn_core::IkeV2Config {
            remote_host: "vpn.corp.test".into(),
            auth_mode: cat_vpn_core::IkeV2AuthMode::EapMschapv2,
            ..Default::default()
        }),
    );
    assert!(!profile_requires_keyring(&ike_eap));

    let ike_cert = VpnProfile::new_manual_config(
        "IKE Cert".into(),
        cat_vpn_core::ProtocolConfig::IkeV2(cat_vpn_core::IkeV2Config {
            remote_host: "vpn.corp.test".into(),
            auth_mode: cat_vpn_core::IkeV2AuthMode::Certificate,
            has_client_key: true,
            ..Default::default()
        }),
    );
    assert!(profile_requires_keyring(&ike_cert));
}

#[test]
fn ordered_tray_profile_items_follow_connected_pinned_recent_order() {
    let conn = VpnProfile::new_manual("Work".into(), Default::default());
    let mut pinned = VpnProfile::new_manual("Home".into(), Default::default());
    pinned.pinned = true;
    let mut recent = VpnProfile::new_manual("Zeta".into(), Default::default());
    recent.last_connected_at = Some(500);
    let never = VpnProfile::new_manual("Alpha".into(), Default::default());

    let sessions = BTreeMap::from([
        (
            1,
            StatusSnapshot {
                session_id: 1,
                state: ConnectionState::Connected,
                profile_id: Some(conn.id.to_string()),
                ..Default::default()
            },
        ),
        (
            2,
            StatusSnapshot {
                session_id: 2,
                state: ConnectionState::Connecting,
                profile_id: Some(pinned.id.to_string()),
                ..Default::default()
            },
        ),
    ]);

    let items = ordered_tray_profile_items(&[never, recent, pinned, conn], &sessions);
    let summary: Vec<(&str, bool)> = items.iter().map(|i| (i.name.as_str(), i.active)).collect();
    assert_eq!(
        summary,
        vec![
            ("Work", true),
            ("Home", true),
            ("Zeta", false),
            ("Alpha", false),
        ]
    );
}
