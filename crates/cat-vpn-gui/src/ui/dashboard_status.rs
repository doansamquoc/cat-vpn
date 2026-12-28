use crate::i18n::tr;
use crate::ui::tokens;
use gtk4::glib;
use gtk4::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

const ROTATION_INTERVAL: Duration = Duration::from_secs(5);
const TIPS: [&str; 6] = [
    "tip-add",
    "tip-multiple",
    "tip-profiles",
    "tip-details",
    "tip-logs",
    "tip-tray",
];

pub(super) struct DashboardStatus {
    pub widget: gtk4::Stack,
    tips: [gtk4::Label; TIPS.len()],
    last_tip: Cell<usize>,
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
                .label(tr(text))
                .xalign(0.0)
                .ellipsize(gtk4::pango::EllipsizeMode::End)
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
            last_tip: Cell::new(first_tip),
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
                status.show_next_tip();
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
