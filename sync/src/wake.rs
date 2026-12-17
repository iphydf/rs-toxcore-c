//! The wake-worthy events a home sent to devices in a session. The home pushes
//! an event to a device that doesn't confirm it in time.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use toxcore::types::PublicKey;

use crate::event::EventId;
use crate::store::EventStore;

/// The time a device in a session has to confirm an event.
pub const CONFIRM_WITHIN: Duration = Duration::from_secs(10);

#[derive(Default)]
pub struct Unconfirmed {
    // Per device, a list of event IDs with send times. The oldest comes first.
    sent: HashMap<PublicKey, Vec<(EventId, Instant)>>,
}

impl Unconfirmed {
    /// Notes that `device` was sent `event` at `now`.
    pub fn sent(&mut self, device: PublicKey, event: EventId, now: Instant) {
        self.sent.entry(device).or_default().push((event, now));
    }

    /// Mark the events up to `heads` as confirmed by `device`.
    pub fn confirmed(&mut self, store: &EventStore, device: &PublicKey, heads: &[EventId]) {
        if let Some(sent) = self.sent.get_mut(device) {
            sent.retain(|(event, _)| !store.reaches(heads, event));
            if sent.is_empty() {
                self.sent.remove(device);
            }
        }
    }

    /// Forgets the events sent to `device`, as when it's gone.
    pub fn forget(&mut self, device: &PublicKey) {
        self.sent.remove(device);
    }

    /// Returns the time of the next deadline.
    pub fn next(&self) -> Option<Instant> {
        self.sent
            .values()
            .filter_map(|sent| sent.first())
            .map(|(_, at)| *at + CONFIRM_WITHIN)
            .min()
    }

    /// Drop the late events at `now` and return the newest late event of every
    /// device.
    pub fn due(&mut self, now: Instant) -> Vec<(PublicKey, EventId)> {
        let mut due = Vec::new();
        self.sent.retain(|device, sent| {
            let late = sent.partition_point(|(_, at)| *at + CONFIRM_WITHIN <= now);
            if let Some((event, _)) = sent.drain(..late).next_back() {
                due.push((*device, event));
            }
            !sent.is_empty()
        });
        due
    }
}
