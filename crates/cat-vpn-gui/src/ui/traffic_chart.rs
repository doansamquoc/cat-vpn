use cat_vpn_core::{ConnectionState, StatusSnapshot};
use gtk4::{cairo, prelude::*};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::time::{Duration, Instant};

const HISTORY_LEN: usize = 30;
type Rates = (f64, f64);

#[derive(Default)]
struct TrafficHistory {
    connection: Option<(Option<String>, Option<u64>)>,
    previous: Option<(Instant, u64, u64)>,
    samples: VecDeque<Rates>,
}

impl TrafficHistory {
    fn update(&mut self, snapshot: &StatusSnapshot, now: Instant) -> bool {
        if snapshot.state != ConnectionState::Connected {
            let changed = self.previous.is_some();
            *self = Self::default();
            return changed;
        }

        let connection = (snapshot.profile_id.clone(), snapshot.connected_since_epoch);
        if self.connection.as_ref() != Some(&connection) {
            *self = Self::default();
            self.connection = Some(connection);
        }

        if let Some((last, received, sent)) = self.previous {
            if snapshot.bytes_in < received || snapshot.bytes_out < sent {
                self.samples.clear();
            } else {
                let elapsed = now.saturating_duration_since(last);
                if elapsed < Duration::from_secs(1) {
                    return false;
                }
                self.samples.push_back((
                    (snapshot.bytes_in - received) as f64 / elapsed.as_secs_f64(),
                    (snapshot.bytes_out - sent) as f64 / elapsed.as_secs_f64(),
                ));
                if self.samples.len() > HISTORY_LEN {
                    self.samples.pop_front();
                }
            }
        }
        self.previous = Some((now, snapshot.bytes_in, snapshot.bytes_out));
        true
    }
}

#[derive(Clone)]
pub struct TrafficChart {
    root: gtk4::Box,
    drawing: gtk4::DrawingArea,
    download: gtk4::Label,
    upload: gtk4::Label,
    history: Rc<RefCell<TrafficHistory>>,
}

impl TrafficChart {
    pub fn new() -> Self {
        let root = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(6)
            .css_classes(["traffic-chart"])
            .visible(false)
            .build();

        let legend = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Horizontal)
            .spacing(8)
            .homogeneous(true)
            .build();
        let download = gtk4::Label::builder()
            .label("↓ —")
            .xalign(0.0)
            .css_classes(["traffic-download"])
            .build();
        let upload = gtk4::Label::builder()
            .label("↑ —")
            .xalign(1.0)
            .css_classes(["traffic-upload"])
            .build();
        legend.append(&download);
        legend.append(&upload);
        root.append(&legend);

        let drawing = gtk4::DrawingArea::builder()
            .content_height(68)
            .hexpand(true)
            .tooltip_text("Recent download (blue) and upload (green) rates")
            .build();
        let history = Rc::new(RefCell::new(TrafficHistory::default()));
        let draw_history = Rc::clone(&history);
        drawing.set_draw_func(move |_, cr, width, height| {
            draw_chart(cr, width, height, &draw_history.borrow().samples);
        });
        root.append(&drawing);

        Self {
            root,
            drawing,
            download,
            upload,
            history,
        }
    }

    pub fn widget(&self) -> &gtk4::Box {
        &self.root
    }

    pub fn update(&self, snapshot: &StatusSnapshot, render: bool) {
        let changed = self.history.borrow_mut().update(snapshot, Instant::now());
        if changed && render {
            self.refresh();
        }
    }

    pub fn refresh(&self) {
        let history = self.history.borrow();
        if let Some(&(received, sent)) = history.samples.back() {
            self.download
                .set_text(&format!("↓ {}", format_rate(received)));
            self.upload.set_text(&format!("↑ {}", format_rate(sent)));
        } else {
            self.download.set_text("↓ —");
            self.upload.set_text("↑ —");
        }
        self.drawing.queue_draw();
    }
}

fn format_rate(bytes: f64) -> String {
    if bytes >= 1024.0 * 1024.0 {
        format!("{:.1} MB/s", bytes / (1024.0 * 1024.0))
    } else if bytes >= 1024.0 {
        format!("{:.1} KB/s", bytes / 1024.0)
    } else {
        format!("{bytes:.0} B/s")
    }
}

fn draw_chart(cr: &cairo::Context, width: i32, height: i32, samples: &VecDeque<Rates>) {
    let width = f64::from(width).max(2.0) - 2.0;
    let bottom = f64::from(height).max(4.0) - 2.0;
    let top = 3.0;
    let dark = libadwaita::StyleManager::default().is_dark();
    let grid = if dark { 1.0 } else { 0.0 };
    cr.set_source_rgba(grid, grid, grid, 0.13);
    cr.set_line_width(1.0);
    for fraction in [0.0, 0.5, 1.0] {
        let y = top + (bottom - top) * fraction;
        cr.move_to(1.0, y);
        cr.line_to(width + 1.0, y);
    }
    let _ = cr.stroke();

    let max_rate = samples
        .iter()
        .fold(1.0_f64, |peak, &(down, up)| peak.max(down).max(up));
    let colors = if dark {
        [(0.36, 0.67, 1.0), (0.33, 0.83, 0.55)]
    } else {
        [(0.12, 0.39, 0.77), (0.10, 0.49, 0.30)]
    };
    for (series, color) in colors.into_iter().enumerate() {
        let points: Vec<(f64, f64)> = samples
            .iter()
            .enumerate()
            .map(|(index, &(down, up))| {
                let rate = if series == 0 { down } else { up };
                let slot = HISTORY_LEN - samples.len() + index;
                let x = 1.0 + width * slot as f64 / (HISTORY_LEN - 1) as f64;
                let y = bottom - (bottom - top) * rate / max_rate;
                (x, y)
            })
            .collect();
        let Some(&(first_x, first_y)) = points.first() else {
            continue;
        };
        let &(last_x, _) = points.last().expect("points is nonempty");
        cr.move_to(first_x, first_y);
        // Horizontal control handles produce smooth waves without overshooting samples.
        for pair in points.windows(2) {
            let [(x1, y1), (x2, y2)] = [pair[0], pair[1]];
            let middle = (x1 + x2) / 2.0;
            cr.curve_to(middle, y1, middle, y2, x2, y2);
        }
        let (r, g, b) = color;
        if points.len() == 1 {
            cr.arc(first_x, first_y, 1.5, 0.0, std::f64::consts::TAU);
            cr.set_source_rgb(r, g, b);
            let _ = cr.fill();
            continue;
        }
        cr.set_source_rgb(r, g, b);
        cr.set_line_width(2.0);
        cr.set_line_cap(cairo::LineCap::Round);
        let _ = cr.stroke_preserve();
        cr.line_to(last_x, bottom);
        cr.line_to(first_x, bottom);
        cr.close_path();
        cr.set_source_rgba(r, g, b, 0.13);
        let _ = cr.fill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn samples_rates_and_resets_history_when_connection_changes() {
        let mut history = TrafficHistory::default();
        let start = Instant::now();
        let mut status = StatusSnapshot {
            state: ConnectionState::Connected,
            profile_id: Some("profile-one".into()),
            bytes_in: 1000,
            bytes_out: 500,
            ..Default::default()
        };
        history.update(&status, start);
        status.bytes_in += 2000;
        status.bytes_out += 1000;
        assert!(!history.update(&status, start + Duration::from_millis(500)));
        history.update(&status, start + Duration::from_secs(2));
        assert_eq!(history.samples.back(), Some(&(1000.0, 500.0)));
        status.profile_id = Some("profile-two".into());
        history.update(&status, start + Duration::from_secs(4));
        assert!(history.samples.is_empty());
        status.state = ConnectionState::Disconnected;
        history.update(&status, start + Duration::from_secs(6));
        assert!(history.previous.is_none());
    }
}
