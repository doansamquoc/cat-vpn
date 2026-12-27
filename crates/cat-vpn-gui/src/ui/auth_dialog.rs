use crate::i18n::tr;
use crate::ui::tokens;
use cat_vpn_core::{AuthPromptKind, AuthPromptRequest};
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use std::cell::Cell;
use std::rc::Rc;

/// Closes an `adw::Dialog` at most once.
/// Calling `adw_dialog_force_close()` twice on a floating `AdwDialog` can crash in `gtk_window_close()`.
fn safe_force_close(dialog: &adw::Dialog, closed: &Cell<bool>) {
    if !closed.replace(true) {
        dialog.force_close();
    }
}

/// Handle to a currently displayed authentication modal dialog.
pub struct ActiveAuthDialog {
    dialog: adw::Dialog,
    dismissed: Rc<Cell<bool>>,
    closed: Rc<Cell<bool>>,
}

impl ActiveAuthDialog {
    #[cfg(test)]
    pub fn dialog(&self) -> &adw::Dialog {
        &self.dialog
    }

    pub fn is_same_dialog(&self, other: &adw::Dialog) -> bool {
        self.dialog == *other
    }

    /// Closes the dialog programmatically without triggering the cancel/disconnect callback.
    pub fn force_close_without_cancel(&self) {
        self.dismissed.set(true);
        safe_force_close(&self.dialog, &self.closed);
    }
}

/// Handle to a currently displayed browser sign-in (`WEB_AUTH` / SAML) modal dialog.
pub struct ActiveWebAuthDialog {
    dialog: adw::Dialog,
    closed: Rc<Cell<bool>>,
}

impl ActiveWebAuthDialog {
    #[cfg(test)]
    pub fn dialog(&self) -> &adw::Dialog {
        &self.dialog
    }

    pub fn is_same_dialog(&self, other: &adw::Dialog) -> bool {
        self.dialog == *other
    }

    pub fn force_close(&self) {
        safe_force_close(&self.dialog, &self.closed);
    }
}

/// Presents a native modal dialog for User/Pass (with Remember + Web SSO skip),
/// OTP (`CR_TEXT`/`CRV1`), or Private Key Passphrase.
pub fn present_auth_dialog(
    parent: &gtk4::ApplicationWindow,
    req: AuthPromptRequest,
    on_submit: Rc<dyn Fn(String, String, String, AuthPromptKind, bool)>,
    on_cancel: Rc<dyn Fn()>,
    on_closed: Rc<dyn Fn(&adw::Dialog)>,
) -> ActiveAuthDialog {
    let title = tr(match req.kind {
        AuthPromptKind::OtpChallenge => "verification-code",
        AuthPromptKind::UserPass => "vpn-authentication",
        AuthPromptKind::PrivateKeyPassphrase => "key-passphrase",
    });

    let dialog = adw::Dialog::builder()
        .title(&title)
        .content_width(tokens::DIALOG_WIDTH)
        .can_close(true)
        .build();

    let vbox = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(tokens::DIALOG_SPACING)
        .margin_top(tokens::DIALOG_MARGIN)
        .margin_bottom(tokens::DIALOG_MARGIN)
        .margin_start(tokens::DIALOG_MARGIN)
        .margin_end(tokens::DIALOG_MARGIN)
        .build();

    let heading = gtk4::Label::builder()
        .label(title)
        .xalign(0.0)
        .css_classes(["title-3"])
        .build();
    vbox.append(&heading);

    if req.failed_previous {
        let warn_lbl = gtk4::Label::builder()
            .label(tr("auth-failed-hint"))
            .xalign(0.0)
            .wrap(true)
            .css_classes(["error", "caption"])
            .build();
        vbox.append(&warn_lbl);
    } else if !req.prompt.trim().is_empty() {
        let prompt = match (req.kind, req.prompt.as_str()) {
            (AuthPromptKind::UserPass, "Enter VPN credentials") => tr("auth-enter-credentials"),
            (AuthPromptKind::OtpChallenge, "Enter verification code") => tr("auth-enter-code"),
            (AuthPromptKind::PrivateKeyPassphrase, "Enter private key passphrase:") => {
                tr("auth-enter-passphrase")
            }
            _ => req.prompt.clone(),
        };
        let body_lbl = gtk4::Label::builder()
            .label(prompt)
            .xalign(0.0)
            .wrap(true)
            .css_classes(["dim-label"])
            .build();
        vbox.append(&body_lbl);
    }

    let list = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();

    let username_row = if req.kind == AuthPromptKind::UserPass {
        let row = adw::EntryRow::builder().title(tr("username")).build();
        if let Some(ref prefill) = req.username_prefill {
            row.set_text(prefill);
        }
        list.append(&row);
        Some(row)
    } else {
        None
    };

    let secret_getter: Rc<dyn Fn() -> String>;
    let secret_entry_for_enter: Option<gtk4::Widget>;

    if req.echo && req.kind == AuthPromptKind::OtpChallenge {
        let row = adw::EntryRow::builder()
            .title(tr("verification-code"))
            .build();
        list.append(&row);
        let row_clone = row.downgrade();
        secret_getter = Rc::new(move || {
            row_clone
                .upgrade()
                .map(|r| r.text().to_string())
                .unwrap_or_default()
        });
        secret_entry_for_enter = Some(row.upcast());
    } else {
        let field_title = match req.kind {
            AuthPromptKind::OtpChallenge => "one-time-code",
            AuthPromptKind::UserPass => "password",
            AuthPromptKind::PrivateKeyPassphrase => "passphrase",
        };
        let row = adw::PasswordEntryRow::builder()
            .title(tr(field_title))
            .build();
        list.append(&row);
        let row_clone = row.downgrade();
        secret_getter = Rc::new(move || {
            row_clone
                .upgrade()
                .map(|r| r.text().to_string())
                .unwrap_or_default()
        });
        secret_entry_for_enter = Some(row.upcast());
    }

    vbox.append(&list);

    let remember_check = if matches!(
        req.kind,
        AuthPromptKind::UserPass | AuthPromptKind::PrivateKeyPassphrase
    ) {
        let check = gtk4::CheckButton::builder()
            .label(tr("remember-credentials"))
            .active(true)
            .build();
        vbox.append(&check);
        Some(check)
    } else {
        None
    };

    let submitted = Rc::new(Cell::new(false));
    let closed = Rc::new(Cell::new(false));

    if req.kind == AuthPromptKind::UserPass && req.can_skip_for_sso {
        let sso_btn = gtk4::Button::builder()
            .label(tr("continue-web-sso"))
            .css_classes(["flat"])
            .halign(gtk4::Align::Start)
            .build();
        let dlg_c = dialog.downgrade();
        let sub_c = Rc::clone(&submitted);
        let closed_c = Rc::clone(&closed);
        let on_sub_c = Rc::clone(&on_submit);
        let on_closed_c = Rc::clone(&on_closed);
        let req_id_c = req.request_id.clone();
        sso_btn.connect_clicked(move |_| {
            sub_c.set(true);
            on_sub_c(
                req_id_c.clone(),
                String::new(),
                String::new(),
                AuthPromptKind::UserPass,
                false,
            );
            if let Some(dialog) = dlg_c.upgrade() {
                on_closed_c(&dialog);
                safe_force_close(&dialog, &closed_c);
            }
        });
        vbox.append(&sso_btn);
    }

    let btn_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(tokens::SPACE_8)
        .halign(gtk4::Align::End)
        .margin_top(tokens::DIALOG_ACTION_MARGIN_TOP)
        .build();

    let cancel_btn = gtk4::Button::builder().label(tr("cancel")).build();
    let submit_btn = gtk4::Button::builder()
        .label(tr(if req.kind == AuthPromptKind::UserPass {
            "connect"
        } else {
            "submit"
        }))
        .css_classes(["suggested-action"])
        .build();

    btn_box.append(&cancel_btn);
    btn_box.append(&submit_btn);
    vbox.append(&btn_box);

    dialog.set_child(Some(&vbox));

    let do_submit = {
        let dlg_c = dialog.downgrade();
        let sub_c = Rc::clone(&submitted);
        let closed_c = Rc::clone(&closed);
        let on_sub_c = Rc::clone(&on_submit);
        let on_closed_c = Rc::clone(&on_closed);
        let req_id = req.request_id.clone();
        let kind = req.kind;
        let fallback_user = req.username_prefill.clone().unwrap_or_default();
        let user_row_c = username_row.clone();
        let rem_c = remember_check.clone();
        let getter_c = Rc::clone(&secret_getter);
        Rc::new(move || {
            sub_c.set(true);
            let username = user_row_c
                .as_ref()
                .map(|r| r.text().to_string())
                .unwrap_or_else(|| fallback_user.clone());
            let secret = getter_c();
            let remember = rem_c.as_ref().is_some_and(|c| c.is_active());
            on_sub_c(req_id.clone(), username, secret, kind, remember);
            if let Some(dialog) = dlg_c.upgrade() {
                on_closed_c(&dialog);
                safe_force_close(&dialog, &closed_c);
            }
        })
    };

    {
        let do_sub = Rc::clone(&do_submit);
        submit_btn.connect_clicked(move |_| do_sub());
    }
    if let Some(ref entry_widget) = secret_entry_for_enter {
        if let Some(entry_row) = entry_widget.downcast_ref::<adw::EntryRow>() {
            let do_sub = Rc::clone(&do_submit);
            entry_row.connect_entry_activated(move |_| do_sub());
        } else if let Some(pw_row) = entry_widget.downcast_ref::<adw::PasswordEntryRow>() {
            let do_sub = Rc::clone(&do_submit);
            pw_row.connect_entry_activated(move |_| do_sub());
        }
    }

    {
        let dlg_c = dialog.downgrade();
        let sub_c = Rc::clone(&submitted);
        let closed_c = Rc::clone(&closed);
        let cancel_cb = Rc::clone(&on_cancel);
        let on_closed_c = Rc::clone(&on_closed);
        cancel_btn.connect_clicked(move |_| {
            if let Some(dialog) = dlg_c.upgrade() {
                if !closed_c.get() {
                    on_closed_c(&dialog);
                    if !sub_c.replace(true) {
                        cancel_cb();
                    }
                    safe_force_close(&dialog, &closed_c);
                }
            }
        });
    }

    {
        let sub_c = Rc::clone(&submitted);
        let closed_c = Rc::clone(&closed);
        let cancel_cb = Rc::clone(&on_cancel);
        let on_closed_c = Rc::clone(&on_closed);
        dialog.connect_closed(move |dlg| {
            closed_c.set(true);
            on_closed_c(dlg);
            if !sub_c.replace(true) {
                cancel_cb();
            }
        });
    }

    dialog.present(Some(parent));
    ActiveAuthDialog {
        dialog,
        dismissed: submitted,
        closed,
    }
}

/// Presents a live modal showing the WEB_AUTH / SAML sign-in URL and controls while the browser is open.
pub fn present_web_auth_dialog(
    parent: &gtk4::ApplicationWindow,
    url: &str,
    on_open_browser: Rc<dyn Fn(String)>,
    on_copied: Rc<dyn Fn()>,
    on_cancel_connection: Rc<dyn Fn()>,
    on_closed: Rc<dyn Fn(&adw::Dialog)>,
) -> ActiveWebAuthDialog {
    let dialog = adw::Dialog::builder()
        .title(tr("sign-in-required"))
        .content_width(tokens::DIALOG_WIDTH)
        .can_close(true)
        .build();

    let vbox = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(tokens::DIALOG_SPACING)
        .margin_top(tokens::DIALOG_MARGIN)
        .margin_bottom(tokens::DIALOG_MARGIN)
        .margin_start(tokens::DIALOG_MARGIN)
        .margin_end(tokens::DIALOG_MARGIN)
        .build();

    let header_row = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(tokens::SPACE_10)
        .valign(gtk4::Align::Center)
        .build();

    let spinner = gtk4::Spinner::builder().spinning(true).build();
    let heading = gtk4::Label::builder()
        .label(tr("waiting-sign-in"))
        .xalign(0.0)
        .css_classes(["title-4"])
        .build();
    header_row.append(&spinner);
    header_row.append(&heading);
    vbox.append(&header_row);

    let desc = gtk4::Label::builder()
        .label(tr("sign-in-hint"))
        .xalign(0.0)
        .wrap(true)
        .css_classes(["dim-label", "caption"])
        .build();
    vbox.append(&desc);

    let url_entry = gtk4::Entry::builder()
        .text(url)
        .editable(false)
        .hexpand(true)
        .build();
    vbox.append(&url_entry);

    let actions_row = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(tokens::SPACE_8)
        .build();

    let copy_btn = gtk4::Button::builder()
        .label(tr("copy-url"))
        .hexpand(true)
        .build();
    let open_btn = gtk4::Button::builder()
        .label(tr("open-browser"))
        .css_classes(["suggested-action"])
        .hexpand(true)
        .build();

    actions_row.append(&copy_btn);
    actions_row.append(&open_btn);
    vbox.append(&actions_row);

    let cancel_btn = gtk4::Button::builder()
        .label(tr("cancel-connection"))
        .css_classes(["destructive-action"])
        .hexpand(true)
        .build();
    vbox.append(&cancel_btn);

    let content = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .propagate_natural_height(true)
        .child(&vbox)
        .build();
    dialog.set_child(Some(&content));

    {
        let entry_c = url_entry.clone();
        let on_copied_c = Rc::clone(&on_copied);
        copy_btn.connect_clicked(move |_| {
            entry_c.clipboard().set_text(&entry_c.text());
            on_copied_c();
        });
    }

    {
        let url_owned = url.to_string();
        let on_open_c = Rc::clone(&on_open_browser);
        open_btn.connect_clicked(move |_| {
            on_open_c(url_owned.clone());
        });
    }

    let closed = Rc::new(Cell::new(false));
    {
        let dlg_c = dialog.downgrade();
        let closed_c = Rc::clone(&closed);
        let on_cancel_c = Rc::clone(&on_cancel_connection);
        let on_closed_c = Rc::clone(&on_closed);
        cancel_btn.connect_clicked(move |_| {
            on_cancel_c();
            if let Some(dialog) = dlg_c.upgrade() {
                on_closed_c(&dialog);
                safe_force_close(&dialog, &closed_c);
            }
        });
    }

    {
        let closed_c = Rc::clone(&closed);
        let on_closed_c = Rc::clone(&on_closed);
        dialog.connect_closed(move |dlg| {
            closed_c.set(true);
            on_closed_c(dlg);
        });
    }

    dialog.present(Some(parent));
    ActiveWebAuthDialog { dialog, closed }
}
