use crate::app::APP_ID;
use crate::i18n::tr;
use crate::ui::tokens;
use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;

pub fn present(parent: &gtk4::ApplicationWindow) {
    let dialog = adw::Dialog::builder()
        .title(tr("about"))
        .content_width(tokens::DIALOG_WIDTH)
        .build();
    let toolbar = adw::ToolbarView::new();
    let header = adw::HeaderBar::builder()
        .show_end_title_buttons(false)
        .build();
    let close = gtk4::Button::builder()
        .icon_name("window-close-symbolic")
        .tooltip_text(tr("close"))
        .build();
    close.update_property(&[gtk4::accessible::Property::Label(&tr("close"))]);
    let weak_dialog = dialog.downgrade();
    close.connect_clicked(move |_| {
        if let Some(dialog) = weak_dialog.upgrade() {
            dialog.close();
        }
    });
    header.pack_end(&close);
    toolbar.add_top_bar(&header);

    let content = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(tokens::DIALOG_SPACING)
        .hexpand(true)
        .margin_top(tokens::DIALOG_MARGIN)
        .margin_bottom(tokens::DIALOG_MARGIN)
        .margin_start(tokens::DIALOG_MARGIN)
        .margin_end(tokens::DIALOG_MARGIN)
        .build();
    let header = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(tokens::SPACE_8)
        .build();
    let icon = gtk4::Image::builder()
        .icon_name(APP_ID)
        .pixel_size(128)
        .halign(gtk4::Align::Center)
        .build();
    let app_name = gtk4::Label::builder()
        .label("Cat VPN")
        .css_classes(["title-1"])
        .build();
    let version = env!("CARGO_PKG_VERSION");
    let version_button = gtk4::Button::builder()
        .label(version)
        .tooltip_text(tr("about-copy-version"))
        .halign(gtk4::Align::Center)
        .css_classes(["pill"])
        .build();
    header.append(&icon);
    header.append(&app_name);
    header.append(&version_button);
    content.append(&header);

    let sections = adw::PreferencesGroup::new();
    for (title, text, selectable) in [
        ("about-details", tr("about-description"), false),
        (
            "about-legal",
            include_str!("../../../../LICENSE").into(),
            true,
        ),
    ] {
        let section = adw::ExpanderRow::builder()
            .title(tr(title))
            .use_markup(false)
            .build();
        if selectable {
            section.set_subtitle(&tr("about-license"));
        }
        let label = gtk4::Label::builder()
            .label(text)
            .wrap(true)
            .wrap_mode(gtk4::pango::WrapMode::WordChar)
            .selectable(selectable)
            .xalign(0.0)
            .margin_top(tokens::DIALOG_SPACING)
            .margin_bottom(tokens::DIALOG_SPACING)
            .margin_start(tokens::DIALOG_SPACING)
            .margin_end(tokens::DIALOG_SPACING)
            .build();
        section.add_row(&label);
        sections.add(&section);
    }
    content.append(&sections);

    let scroll = gtk4::ScrolledWindow::builder()
        .hscrollbar_policy(gtk4::PolicyType::Never)
        .propagate_natural_height(true)
        .child(&content)
        .build();
    toolbar.set_content(Some(&scroll));
    let overlay = adw::ToastOverlay::new();
    overlay.set_child(Some(&toolbar));
    let weak_overlay = overlay.downgrade();
    version_button.connect_clicked(move |button| {
        button.clipboard().set_text(version);
        if let Some(overlay) = weak_overlay.upgrade() {
            overlay.add_toast(adw::Toast::new(&tr("about-version-copied")));
        }
    });
    dialog.set_child(Some(&overlay));
    dialog.present(Some(parent));
}
