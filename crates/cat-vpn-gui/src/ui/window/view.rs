use super::*;
use crate::ui::tokens;

pub(super) struct WindowUi {
    pub window: gtk4::ApplicationWindow,
    pub toast_overlay: adw::ToastOverlay,
    pub split_view: adw::OverlaySplitView,
    pub nav_drawer: NavDrawer,
    pub nav_view: adw::NavigationView,
    pub main_page: MainPage,
    pub logs: RefCell<Option<LogsPage>>,
    pub settings: RefCell<Option<Rc<SettingsPage>>>,
    pub file_dialogs: Cell<usize>,
}

impl WindowUi {
    pub fn build(ctrl: &Rc<MainController>) -> Self {
        let window = gtk4::ApplicationWindow::builder()
            .application(&ctrl.app)
            .title("Cat VPN")
            .default_width(tokens::WINDOW_WIDTH)
            .default_height(tokens::WINDOW_HEIGHT)
            .resizable(false)
            .decorated(true)
            .show_menubar(false)
            .icon_name("io.github.catvpn")
            .build();
        window.set_titlebar(gtk4::Widget::NONE);
        window.set_decorated(true);
        window.set_resizable(false);
        window.set_size_request(tokens::WINDOW_WIDTH, tokens::WINDOW_HEIGHT);
        window.connect_maximized_notify(|win| {
            if win.is_maximized() {
                win.unmaximize();
            }
        });

        let toast_overlay = adw::ToastOverlay::new();
        window.set_child(Some(&toast_overlay));
        let (split_view, nav_drawer, nav_view, main_page) =
            Self::build_content(ctrl, &window, &toast_overlay);

        {
            let quit_act = gio::SimpleAction::new("quit", None);
            let c = Rc::downgrade(ctrl);
            quit_act.connect_activate(move |_, _| {
                if let Some(c) = c.upgrade() {
                    c.quit_app();
                }
            });
            window.add_action(&quit_act);

            let export_act = gio::SimpleAction::new("export-logs", None);
            let c_exp = Rc::downgrade(ctrl);
            export_act.connect_activate(move |_, _| {
                if let Some(c) = c_exp.upgrade() {
                    c.export_logs();
                }
            });
            window.add_action(&export_act);
        }

        // Apply X11 fixed-size / non-maximizable hints synchronously on realize (before map),
        // on surface layout passes, on map, and 150ms post-map so Cutefish KWin disables Maximize.
        {
            let apply_hints = Rc::new(|win: &gtk4::ApplicationWindow| {
                if let Some(surface) = win.surface() {
                    if let Ok(x11_surface) = surface.downcast::<gdk4_x11::X11Surface>() {
                        let xid = x11_surface.xid() as u32;
                        let scale = win.scale_factor().max(1);
                        let raw_w = if win.width() > 0 {
                            win.width()
                        } else {
                            tokens::WINDOW_WIDTH
                        };
                        let raw_h = if win.height() > 0 {
                            win.height()
                        } else {
                            tokens::WINDOW_HEIGHT
                        };
                        let w = raw_w * scale;
                        let h = raw_h * scale;
                        if let Err(e) =
                            crate::x11_hints::apply_fixed_non_maximizable_hints(xid, w, h)
                        {
                            warn!("Failed to apply X11 fixed/non-maximizable hints: {e}");
                        }
                    }
                }
            });

            let apply_realize = Rc::clone(&apply_hints);
            window.connect_realize(move |win| {
                apply_realize(win);
                if let Some(surface) = win.surface() {
                    let pending = Rc::new(Cell::new(false));
                    let win_weak = win.downgrade();
                    let apply_layout = Rc::clone(&apply_realize);
                    surface.connect_layout(move |_, _, _| {
                        if pending.replace(true) {
                            return;
                        }
                        let pending_c = Rc::clone(&pending);
                        let win_c = win_weak.clone();
                        let apply_idle = Rc::clone(&apply_layout);
                        glib::idle_add_local_once(move || {
                            pending_c.set(false);
                            if let Some(w) = win_c.upgrade() {
                                apply_idle(&w);
                            }
                        });
                    });
                }
            });

            let apply_map = apply_hints;
            window.connect_map(move |win| {
                apply_map(win);
                let win_weak = win.downgrade();
                let apply_timer = Rc::clone(&apply_map);
                glib::timeout_add_local_once(std::time::Duration::from_millis(150), move || {
                    if let Some(w) = win_weak.upgrade() {
                        apply_timer(&w);
                    }
                });
            });
        }

        // Register X11 window with Global Menu (Cutefish Statusbar / KDE AppMenu) on realize & map
        if let Some(ref gm) = ctrl.global_menu_handle {
            let bind_x11 = {
                let gm_base = gm.clone();
                let rt_base = ctrl.rt_handle.clone();
                let xid_cell_base = Rc::clone(&ctrl.x11_xid);
                move |win: &gtk4::ApplicationWindow| {
                    if let Some(surface) = win.surface() {
                        if let Ok(x11_surface) = surface.downcast::<gdk4_x11::X11Surface>() {
                            let xid = x11_surface.xid() as u32;
                            if xid_cell_base.replace(Some(xid)) == Some(xid) {
                                return;
                            }
                            let gm_clone = gm_base.clone();
                            rt_base.spawn(async move {
                                gm_clone.register_x11_window(xid).await;
                            });
                        }
                    }
                }
            };
            let bind_realize = bind_x11.clone();
            window.connect_realize(move |win| bind_realize(win));
            window.connect_map(move |win| bind_x11(win));

            let gm_unrealize = gm.clone();
            let rt_unrealize = ctrl.rt_handle.clone();
            let xid_cell_unrealize = Rc::clone(&ctrl.x11_xid);
            window.connect_unrealize(move |_| {
                if let Some(xid) = xid_cell_unrealize.borrow_mut().take() {
                    let gm_clone = gm_unrealize.clone();
                    rt_unrealize.spawn(async move {
                        gm_clone.unregister_x11_window(xid).await;
                    });
                }
            });
        }

        let controller = Rc::downgrade(ctrl);
        window.connect_close_request(move |_| {
            let Some(c) = controller.upgrade() else {
                return glib::Propagation::Proceed;
            };
            if c.state.borrow().settings.minimize_to_tray {
                c.hide_to_tray();
                glib::Propagation::Stop
            } else {
                c.quit_app();
                glib::Propagation::Proceed
            }
        });

        Self {
            window,
            toast_overlay,
            split_view,
            nav_drawer,
            nav_view,
            main_page,
            logs: RefCell::default(),
            settings: RefCell::default(),
            file_dialogs: Cell::new(0),
        }
    }

    pub fn rebuild(old: &Self, ctrl: &Rc<MainController>) -> Self {
        let window = old.window.clone();
        let toast_overlay = old.toast_overlay.clone();
        let (split_view, nav_drawer, nav_view, main_page) =
            Self::build_content(ctrl, &window, &toast_overlay);
        Self {
            window,
            toast_overlay,
            split_view,
            nav_drawer,
            nav_view,
            main_page,
            logs: RefCell::default(),
            settings: RefCell::default(),
            file_dialogs: Cell::new(old.file_dialogs.get()),
        }
    }

    fn build_content(
        ctrl: &Rc<MainController>,
        window: &gtk4::ApplicationWindow,
        toast_overlay: &adw::ToastOverlay,
    ) -> (
        adw::OverlaySplitView,
        NavDrawer,
        adw::NavigationView,
        MainPage,
    ) {
        let nav_view = adw::NavigationView::new();
        let split_view = adw::OverlaySplitView::builder()
            .collapsed(true)
            .show_sidebar(false)
            .pin_sidebar(false)
            .enable_hide_gesture(true)
            .enable_show_gesture(true)
            .min_sidebar_width(tokens::SIDEBAR_MIN_WIDTH)
            .max_sidebar_width(tokens::SIDEBAR_MAX_WIDTH)
            .content(&nav_view)
            .build();
        toast_overlay.set_child(Some(&split_view));

        let weak = Rc::downgrade(ctrl);
        let weak_import = weak.clone();
        let weak_add = weak.clone();
        let weak_logs = weak.clone();
        let weak_settings = weak.clone();
        let weak_about = weak.clone();
        let weak_details = weak.clone();
        let weak_connect = weak.clone();
        let weak_disconnect = weak.clone();
        let weak_edit = weak.clone();
        let weak_pin = weak.clone();
        let weak_auto_connect = weak.clone();
        let weak_dup = weak.clone();
        let weak_del = weak.clone();
        let sv_toggle = split_view.downgrade();

        let main_page = MainPage::new(
            MainPageCallbacks {
                on_open_drawer: Rc::new(move || {
                    let Some(sv_toggle) = sv_toggle.upgrade() else {
                        return;
                    };
                    let shown = sv_toggle.shows_sidebar();
                    sv_toggle.set_show_sidebar(!shown);
                }),
                on_import_profile: Rc::new(move || {
                    if let Some(c) = weak_import.upgrade() {
                        c.prompt_import_profile();
                    }
                }),
                on_add_manual: Rc::new(move || {
                    if let Some(c) = weak_add.upgrade() {
                        c.open_profile_form(None);
                    }
                }),
                on_open_logs: Rc::new(move || {
                    if let Some(c) = weak_logs.upgrade() {
                        c.open_logs();
                    }
                }),
                on_open_settings: Rc::new(move || {
                    if let Some(c) = weak_settings.upgrade() {
                        c.open_settings();
                    }
                }),
                on_open_about: Rc::new(move || {
                    if let Some(c) = weak_about.upgrade() {
                        c.open_about();
                    }
                }),
                on_toggle_details: Rc::new(move |id| {
                    if let Some(c) = weak_details.upgrade() {
                        c.toggle_details(id);
                    }
                }),
                on_connect_profile: Rc::new(move |id| {
                    if let Some(c) = weak_connect.upgrade() {
                        c.connect_profile(id);
                    }
                }),
                on_disconnect_session: Rc::new(move |session_id| {
                    if let Some(c) = weak_disconnect.upgrade() {
                        let _ = c
                            .helper_tx
                            .try_send(HelperCommand::DisconnectSession(session_id));
                    }
                }),
                on_edit_profile: Rc::new(move |id| {
                    if let Some(c) = weak_edit.upgrade() {
                        c.edit_profile(id);
                    }
                }),
                on_toggle_pin: Rc::new(move |id| {
                    if let Some(c) = weak_pin.upgrade() {
                        c.toggle_pin(id);
                    }
                }),
                on_toggle_auto_connect: Rc::new(move |id| {
                    if let Some(c) = weak_auto_connect.upgrade() {
                        c.toggle_auto_connect(id);
                    }
                }),
                on_duplicate_profile: Rc::new(move |id| {
                    if let Some(c) = weak_dup.upgrade() {
                        c.duplicate_profile(id);
                    }
                }),
                on_delete_profile: Rc::new(move |id| {
                    if let Some(c) = weak_del.upgrade() {
                        c.confirm_delete_profile(id);
                    }
                }),
            },
            ctrl.history.clone(),
        );
        main_page.bind_window_actions(window);

        let sv_close = split_view.downgrade();
        let weak_d_home = weak.clone();
        let weak_d_logs = weak.clone();
        let weak_d_settings = weak.clone();
        let weak_d_about = weak.clone();
        let weak_d_import = weak.clone();
        let weak_d_add = weak.clone();
        let nav_drawer = NavDrawer::new(NavDrawerCallbacks {
            on_close: Rc::new(move || {
                if let Some(split) = sv_close.upgrade() {
                    split.set_show_sidebar(false);
                }
            }),
            on_go_home: Rc::new(move || {
                if let Some(c) = weak_d_home.upgrade() {
                    c.go_home();
                }
            }),
            on_open_logs: Rc::new(move || {
                if let Some(c) = weak_d_logs.upgrade() {
                    c.open_logs();
                }
            }),
            on_open_settings: Rc::new(move || {
                if let Some(c) = weak_d_settings.upgrade() {
                    c.open_settings();
                }
            }),
            on_open_about: Rc::new(move || {
                if let Some(c) = weak_d_about.upgrade() {
                    c.open_about();
                }
            }),
            on_import_profile: Rc::new(move || {
                if let Some(c) = weak_d_import.upgrade() {
                    c.prompt_import_profile();
                }
            }),
            on_add_manual: Rc::new(move || {
                if let Some(c) = weak_d_add.upgrade() {
                    c.open_profile_form(None);
                }
            }),
        });
        split_view.set_sidebar(Some(nav_drawer.widget()));

        nav_view.push(&main_page.page);
        let drawer_for_nav = nav_drawer.clone();
        let weak_nav = weak.clone();
        nav_view.connect_visible_page_notify(move |nv| {
            if let Some(tag) = nv.visible_page().and_then(|p| p.tag()) {
                drawer_for_nav.set_active_tag(tag.as_str());
            }
            if let Some(controller) = weak_nav.upgrade() {
                if !controller
                    .ui
                    .borrow()
                    .as_ref()
                    .is_some_and(|ui| ui.nav_view == *nv)
                {
                    return;
                }
                controller.refresh_visible_page();
                controller.sync_uptime_timer();
            }
        });

        nav_view.connect_popped(move |nav, page| {
            let Some(ctrl) = weak.upgrade() else {
                return;
            };
            if let Some(ui) = ctrl.ui.borrow().as_ref().filter(|ui| ui.nav_view == *nav) {
                ui.logs.borrow_mut().take_if(|logs| logs.page == *page);
                ui.settings
                    .borrow_mut()
                    .take_if(|settings| settings.page == *page && !settings.has_progress_dialog());
            };
        });

        (split_view, nav_drawer, nav_view, main_page)
    }

    pub fn can_release(&self) -> bool {
        // Forms and dialogs own draft input. Keep those widgets alive in memory.
        self.file_dialogs.get() == 0
            && !self
                .settings
                .borrow()
                .as_ref()
                .is_some_and(|sp| sp.has_progress_dialog())
            && !gtk4::Window::list_toplevels().iter().any(|w| {
                w.downcast_ref::<gtk4::Window>()
                    .and_then(|w| w.transient_for())
                    .is_some_and(|parent| parent == self.window)
            })
    }
}
