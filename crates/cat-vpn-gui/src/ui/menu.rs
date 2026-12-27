use crate::ui::tokens;
use gtk4::gio;
use gtk4::prelude::*;

/// Builds a custom popover menu with the same metrics as the libadwaita
/// `popover.menu` items. Use this helper for every custom app menu button so
/// dropdown styling stays consistent across pages.
pub fn menu_popover() -> (gtk4::Popover, gtk4::Box) {
    let popover = gtk4::Popover::new();
    popover.add_css_class("app-menu");
    let items = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(0)
        .margin_top(tokens::MENU_PADDING)
        .margin_bottom(tokens::MENU_PADDING)
        .margin_start(tokens::MENU_PADDING)
        .margin_end(tokens::MENU_PADDING)
        .build();
    popover.set_child(Some(&items));
    (popover, items)
}

/// Creates a menu item button. Destructive/warning actions use the shared
/// `.error` styling (red text) instead of a divider.
pub fn menu_item_button(label: &str, destructive: bool) -> gtk4::Button {
    let lbl = gtk4::Label::builder().label(label).xalign(0.0).build();
    let button = gtk4::Button::builder()
        .child(&lbl)
        .css_classes(["flat", "app-menu-item"])
        .build();
    if destructive {
        button.add_css_class("error");
    }
    button
}

/// Creates a checkable menu item button styled with `.app-menu-item`.
pub fn menu_toggle_item(label: &str, active: bool) -> gtk4::Button {
    let row = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(tokens::SPACE_8)
        .build();
    let lbl = gtk4::Label::builder()
        .label(label)
        .xalign(0.0)
        .hexpand(true)
        .build();
    let check = gtk4::Image::builder()
        .icon_name("object-select-symbolic")
        .pixel_size(tokens::NAV_ICON_SIZE)
        .build();
    check.set_opacity(if active { 1.0 } else { 0.0 });
    row.append(&lbl);
    row.append(&check);

    let button = gtk4::Button::builder()
        .child(&row)
        .css_classes(["flat", "app-menu-item"])
        .build();
    button.update_state(&[gtk4::accessible::State::Checked(if active {
        gtk4::AccessibleTristate::True
    } else {
        gtk4::AccessibleTristate::False
    })]);
    button
}

pub fn menu_button(icon_name: &str, tooltip: &str, popover: &gtk4::Popover) -> gtk4::MenuButton {
    gtk4::MenuButton::builder()
        .icon_name(icon_name)
        .tooltip_text(tooltip)
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .popover(popover)
        .build()
}

/// Wires a menu button to a `gtk4::gio::SimpleAction` and closes the popover
/// before activation, matching the behavior of native libadwaita menus.
pub fn connect_action_item(
    button: &gtk4::Button,
    popover: &gtk4::Popover,
    action: &gio::SimpleAction,
) {
    let pop = popover.downgrade();
    let action = action.clone();
    button.connect_clicked(move |_| {
        if let Some(popover) = pop.upgrade() {
            popover.popdown();
        }
        action.activate(None);
    });
}
