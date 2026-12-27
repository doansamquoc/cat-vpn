use crate::i18n::tr;
use crate::ui::menu;
use cat_vpn_core::LogEntry;
use gtk4::gio;
use gtk4::prelude::*;
use libadwaita as adw;
use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

#[derive(Clone)]
pub struct LogsPage {
    pub page: adw::NavigationPage,
    buffer: gtk4::TextBuffer,
    scroll: gtk4::Adjustment,
}

impl LogsPage {
    pub fn new(on_export: Rc<dyn Fn()>, on_clear: Rc<dyn Fn()>, on_copied: Rc<dyn Fn()>) -> Self {
        let toolbar_view = adw::ToolbarView::new();
        let header = adw::HeaderBar::builder()
            .show_start_title_buttons(false)
            .show_end_title_buttons(false)
            .build();

        let buffer = gtk4::TextBuffer::new(None);
        buffer.set_enable_undo(false);
        let text_view = gtk4::TextView::builder()
            .buffer(&buffer)
            .editable(false)
            .cursor_visible(false)
            .monospace(true)
            .wrap_mode(gtk4::WrapMode::WordChar)
            .css_classes(["log-view", "connection-logs"])
            .build();

        let actions = gio::SimpleActionGroup::new();
        let latest = gio::SimpleAction::new("latest", None);
        let copy = gio::SimpleAction::new("copy", None);
        let export = gio::SimpleAction::new("export", None);
        let clear = gio::SimpleAction::new("clear", None);
        {
            let buf = buffer.clone();
            let tv = text_view.clone();
            copy.connect_activate(move |_, _| {
                let (start, end) = buf.bounds();
                let text = buf.text(&start, &end, false);
                tv.clipboard().set_text(&text);
                on_copied();
            });
        }
        export.connect_activate(move |_, _| {
            on_export();
        });
        clear.connect_activate(move |_, _| {
            on_clear();
        });
        actions.add_action(&latest);
        actions.add_action(&export);
        actions.add_action(&copy);
        actions.add_action(&clear);

        let (popover, menu_items) = menu::menu_popover();
        let latest_btn = menu::menu_item_button(&tr("jump-to-latest"), false);
        menu::connect_action_item(&latest_btn, &popover, &latest);
        let export_btn = menu::menu_item_button(&tr("export-logs"), false);
        menu::connect_action_item(&export_btn, &popover, &export);
        let copy_btn = menu::menu_item_button(&tr("copy-logs"), false);
        menu::connect_action_item(&copy_btn, &popover, &copy);
        let clear_btn = menu::menu_item_button(&tr("clear-logs"), true);
        menu::connect_action_item(&clear_btn, &popover, &clear);
        menu_items.append(&latest_btn);
        menu_items.append(&export_btn);
        menu_items.append(&copy_btn);
        menu_items.append(&clear_btn);

        let actions_btn = menu::menu_button("view-more-symbolic", &tr("log-actions"), &popover);
        header.pack_end(&actions_btn);
        toolbar_view.add_top_bar(&header);

        let scrolled = gtk4::ScrolledWindow::builder()
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vexpand(true)
            .child(&text_view)
            .build();

        let scroll = scrolled.vadjustment();
        // GTK revises the scroll range in batches as it measures wrapped lines.
        // Stop following those changes when the reader scrolls up.
        let following = Rc::new(Cell::new(true));
        {
            let following = following.clone();
            scroll.connect_value_changed(move |adj| {
                following.set(adj.value() >= adj.upper() - adj.page_size() - 1.0);
            });
        }
        scroll.connect_changed(move |adj| {
            if following.get() {
                scroll_to_end(adj);
            }
        });
        toolbar_view.set_content(Some(&scrolled));

        let page = adw::NavigationPage::builder()
            .title(tr("connection-logs"))
            .tag("logs")
            .child(&toolbar_view)
            .build();

        {
            let scroll = scroll.clone();
            latest.connect_activate(move |_, _| scroll_to_end(&scroll));
        }
        page.insert_action_group("logs", Some(&actions));

        Self {
            page,
            buffer,
            scroll,
        }
    }

    pub fn set_logs(&self, logs: &VecDeque<LogEntry>) {
        let mut text = String::new();
        for entry in logs {
            text.push_str(&format_log_line(entry));
            text.push('\n');
        }
        self.buffer.set_text(&text);
        scroll_to_end(&self.scroll);
    }

    pub fn clear_buffer(&self) {
        if self.buffer.char_count() > 0 {
            self.buffer.set_text("");
        }
    }

    pub fn append_log(&self, entry: &LogEntry, evicted: Option<&LogEntry>) {
        if let Some(evicted) = evicted {
            let chars = format_log_line(evicted).chars().count() + 1;
            let mut start = self.buffer.start_iter();
            let mut end = self
                .buffer
                .iter_at_offset(chars.min(i32::MAX as usize) as i32);
            self.buffer.delete(&mut start, &mut end);
        }
        let mut end = self.buffer.end_iter();
        let line = format!("{}\n", format_log_line(entry));
        self.buffer.insert(&mut end, &line);
        scroll_to_end(&self.scroll);
    }
}

fn scroll_to_end(scroll: &gtk4::Adjustment) {
    scroll.set_value(scroll.upper() - scroll.page_size());
}

fn format_log_line(entry: &LogEntry) -> String {
    let secs = entry.timestamp_secs % 86400;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("[{h:02}:{m:02}:{s:02}] [{}] {}", entry.level, entry.message)
}

fn utc_components(epoch_secs: u64) -> (i64, u32, u32, u64, u64, u64) {
    let days = (epoch_secs / 86400) as i64;
    let tod = epoch_secs % 86400;
    let h = tod / 3600;
    let m = (tod % 3600) / 60;
    let s = tod % 60;

    // Howard Hinnant's civil_from_days algorithm (proleptic Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    (year, month as u32, d as u32, h, m, s)
}

pub fn format_utc_filename_timestamp(epoch_secs: u64) -> String {
    let (year, month, day, h, m, s) = utc_components(epoch_secs);
    format!("{year:04}{month:02}{day:02}-{h:02}{m:02}{s:02}")
}

pub fn format_utc_iso(epoch_secs: u64) -> String {
    let (year, month, day, h, m, s) = utc_components(epoch_secs);
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{s:02} UTC")
}

pub fn format_logs_for_export(
    logs: &VecDeque<LogEntry>,
    version: &str,
    exported_at_epoch: u64,
) -> String {
    let mut out = format!(
        "# Cat VPN Connection Logs\n# Version: {version}\n# Exported: {}\n\n",
        format_utc_iso(exported_at_epoch)
    );
    for entry in logs {
        out.push_str(&format_log_line(entry));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_timestamps_accurately() {
        assert_eq!(format_utc_filename_timestamp(0), "19700101-000000");
        assert_eq!(format_utc_iso(0), "1970-01-01 00:00:00 UTC");
        // 2024-02-29 12:34:56 UTC (leap day)
        assert_eq!(
            format_utc_filename_timestamp(1_709_210_096),
            "20240229-123456"
        );
    }

    #[test]
    fn formats_exported_log_document_with_header_and_lines() {
        let mut logs = VecDeque::new();
        logs.push_back(LogEntry {
            timestamp_secs: 3661,
            level: "INFO".into(),
            message: "Connecting to vpn.example.com".into(),
        });
        let doc = format_logs_for_export(&logs, "0.1.0-beta.202612181100", 0);
        assert!(doc.contains("# Cat VPN Connection Logs"));
        assert!(doc.contains("# Version: 0.1.0-beta.202612181100"));
        assert!(doc.contains("# Exported: 1970-01-01 00:00:00 UTC"));
        assert!(doc.contains("[01:01:01] [INFO] Connecting to vpn.example.com"));
    }
}
