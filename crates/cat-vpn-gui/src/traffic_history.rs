use cat_vpn_core::{ConnectionState, StatusSnapshot};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const HISTORY_LEN: usize = 30;
pub type Rates = (f64, f64);

#[derive(Default)]
pub struct TrafficHistory {
    connection: Option<(Option<String>, Option<u64>)>,
    previous: Option<(Instant, u64, u64)>,
    pub samples: VecDeque<Rates>,
}

impl TrafficHistory {
    pub fn update(&mut self, snapshot: &StatusSnapshot, now: Instant) -> bool {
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

    #[test]
    fn samples_stay_bounded_without_a_window_and_reset_on_counter_rollback() {
        let mut history = TrafficHistory::default();
        let start = Instant::now();
        let mut status = StatusSnapshot {
            state: ConnectionState::Connected,
            ..Default::default()
        };
        for i in 0..=100 {
            status.bytes_in = i * 80;
            history.update(&status, start + Duration::from_secs(i));
        }
        assert_eq!(history.samples.len(), HISTORY_LEN);
        assert_eq!(history.samples.back(), Some(&(80.0, 0.0)));
        status.bytes_in = 1;
        history.update(&status, start + Duration::from_secs(101));
        assert!(history.samples.is_empty());
    }
}
