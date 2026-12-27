use crate::ui::tokens;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

const ROTATION_INTERVAL: Duration = Duration::from_secs(5);
const TIPS: [&str; 6] = [
    "Use + to add a VPN.",
    "Connect multiple VPNs at once.",
    "Use ⋯ to edit or duplicate a profile.",
    "Expand a VPN to see its traffic.",
    "Check Connection Logs for errors.",
    "Use the tray for quick access.",
];

pub(super) struct DashboardStatus {
    pub widget: gtk4::Stack,
    tips: [gtk4::Label; TIPS.len()],
    counts: [gtk4::Label; 2],
    last_tip: Cell<usize>,
    count_slot: Cell<usize>,
    connected_count: Cell<usize>,
    timer: RefCell<Option<glib::SourceId>>,
}

impl DashboardStatus {
    pub fn new() -> Rc<Self> {
        let widget = gtk4::Stack::builder()
            .transition_type(gtk4::StackTransitionType::Crossfade)
            .transition_duration(200)
            .margin_start(tokens::SPACE_4)
            .hexpand(true)
            .build();
        let tips = TIPS.map(|text| {
            let label = gtk4::Label::builder()
                .label(text)
                .xalign(0.0)
                .ellipsize(gtk4::pango::EllipsizeMode::End)
                .css_classes(["dim-label"])
                .build();
            widget.add_child(&label);
            label
        });
        let counts = std::array::from_fn(|_| {
            let label = gtk4::Label::builder()
                .xalign(0.0)
                .css_classes(["dim-label"])
                .build();
            widget.add_child(&label);
            label
        });
        let first_tip = glib::random_int_range(0, TIPS.len() as i32) as usize;
        widget.set_visible_child(&tips[first_tip]);

        let status = Rc::new(Self {
            widget,
            tips,
            counts,
            last_tip: Cell::new(first_tip),
            count_slot: Cell::new(0),
            connected_count: Cell::new(0),
            timer: RefCell::default(),
        });
        let weak = Rc::downgrade(&status);
        status.widget.connect_map(move |_| {
            if let Some(status) = weak.upgrade() {
                status.restart_timer();
            }
        });
        let weak = Rc::downgrade(&status);
        status.widget.connect_unmap(move |_| {
            if let Some(status) = weak.upgrade() {
                status.stop_timer();
            }
        });
        status
    }

    pub fn set_connected_count(self: &Rc<Self>, count: usize) {
        if self.connected_count.replace(count) == count {
            return;
        }
        if count == 0 {
            self.show_next_tip();
        } else {
            // Switching count labels also animates changes such as 1 → 2.
            let slot = 1 - self.count_slot.get();
            self.count_slot.set(slot);
            let label = &self.counts[slot];
            label.set_text(&format!("{count} connected"));
            self.widget.set_visible_child(label);
        }
        self.restart_timer();
    }

    fn advance(&self) {
        let count = &self.counts[self.count_slot.get()];
        if self.connected_count.get() > 0
            && self.widget.visible_child().as_ref() != Some(count.upcast_ref())
        {
            self.widget.set_visible_child(count);
        } else {
            self.show_next_tip();
        }
    }

    fn show_next_tip(&self) {
        let index = next_tip(self.last_tip.get());
        self.last_tip.set(index);
        self.widget.set_visible_child(&self.tips[index]);
    }

    fn restart_timer(self: &Rc<Self>) {
        self.stop_timer();
        if !self.widget.is_mapped() {
            return;
        }
        let weak = Rc::downgrade(self);
        self.timer.replace(Some(glib::timeout_add_local(
            ROTATION_INTERVAL,
            move || {
                let Some(status) = weak.upgrade() else {
                    return glib::ControlFlow::Break;
                };
                status.advance();
                glib::ControlFlow::Continue
            },
        )));
    }

    fn stop_timer(&self) {
        if let Some(timer) = self.timer.take() {
            timer.remove();
        }
    }
}

fn next_tip(previous: usize) -> usize {
    let offset = glib::random_int_range(1, TIPS.len() as i32) as usize;
    (previous + offset) % TIPS.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_picks_the_tip_that_just_showed() {
        for previous in 0..TIPS.len() {
            for _ in 0..32 {
                let next = next_tip(previous);
                assert!(next < TIPS.len());
                assert_ne!(next, previous);
            }
        }
    }
}
