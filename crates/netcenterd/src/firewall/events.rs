use netcenter_core::{FirewallEvent, FirewallRuleCounter};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// Default maximum number of retained events (bounded ring behavior).
pub const FIREWALL_EVENT_STORE_CAPACITY: usize = 200;

/// Derives rule-match events from the delta between two counter snapshots.
///
/// Semantics:
/// - rules present in both snapshots emit an event only when
///   `packets_delta > 0` (`bytes_delta` may be zero)
/// - rules only in `current` are freshly applied and start from zero, so they
///   emit an event when their packet count is positive
/// - rules only in `previous` are ignored (they were removed)
/// - output is deterministic and sorted by `rule_id`
pub fn diff_rule_counters(
    previous: &[FirewallRuleCounter],
    current: &[FirewallRuleCounter],
    timestamp: u64,
) -> Vec<FirewallEvent> {
    let previous_by_rule: HashMap<&str, &FirewallRuleCounter> = previous
        .iter()
        .map(|counter| (counter.rule_id.as_str(), counter))
        .collect();

    let mut events = Vec::new();
    for counter in current {
        let Some(previous_packets) = previous_by_rule
            .get(counter.rule_id.as_str())
            .map(|previous| previous.packets)
        else {
            // Freshly applied rule: counters start from zero.
            if counter.packets > 0 {
                events.push(FirewallEvent {
                    rule_id: counter.rule_id.clone(),
                    timestamp,
                    packets_delta: counter.packets,
                    bytes_delta: counter.bytes,
                    reason: None,
                });
            }
            continue;
        };

        let packets_delta = counter.packets.saturating_sub(previous_packets);
        if packets_delta == 0 {
            continue;
        }
        let previous_bytes = previous_by_rule[counter.rule_id.as_str()].bytes;
        events.push(FirewallEvent {
            rule_id: counter.rule_id.clone(),
            timestamp,
            packets_delta,
            bytes_delta: counter.bytes.saturating_sub(previous_bytes),
            reason: None,
        });
    }
    events.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
    events
}

/// Shared, bounded store of recent firewall rule-match events. Oldest entries
/// are dropped once `capacity` is exceeded.
pub struct FirewallEventStore {
    entries: Mutex<VecDeque<FirewallEvent>>,
    capacity: usize,
}

impl FirewallEventStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
        }
    }

    /// Appends events, dropping the oldest ones beyond the store capacity.
    pub fn push_batch(&self, events: Vec<FirewallEvent>) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        for event in events {
            while entries.len() >= self.capacity {
                entries.pop_front();
            }
            entries.push_back(event);
        }
    }

    /// Returns a clone of all stored events, oldest first.
    pub fn snapshot(&self) -> Vec<FirewallEvent> {
        match self.entries.lock() {
            Ok(entries) => entries.iter().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn clear(&self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.clear();
        }
    }
}

impl Default for FirewallEventStore {
    fn default() -> Self {
        Self::new(FIREWALL_EVENT_STORE_CAPACITY)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::FirewallEvent;

    fn counter(rule_id: &str, packets: u64, bytes: u64) -> FirewallRuleCounter {
        FirewallRuleCounter {
            rule_id: rule_id.to_string(),
            packets,
            bytes,
        }
    }

    fn event(rule_id: &str, timestamp: u64, packets_delta: u64, bytes_delta: u64) -> FirewallEvent {
        FirewallEvent {
            rule_id: rule_id.to_string(),
            timestamp,
            packets_delta,
            bytes_delta,
            reason: None,
        }
    }

    #[test]
    fn diff_emits_events_only_for_positive_packet_deltas() {
        let previous = vec![counter("fw-a", 10, 100), counter("fw-b", 5, 50)];
        let current = vec![
            counter("fw-a", 12, 220),
            counter("fw-b", 5, 50),
            counter("fw-c", 0, 0),
        ];

        assert_eq!(
            diff_rule_counters(&previous, &current, 1_700_000_000),
            vec![event("fw-a", 1_700_000_000, 2, 120)]
        );
    }

    #[test]
    fn diff_treats_freshly_applied_rules_as_starting_from_zero() {
        let previous = vec![];
        let current = vec![counter("fw-new", 7, 900), counter("fw-zero", 0, 0)];

        assert_eq!(
            diff_rule_counters(&previous, &current, 42),
            vec![event("fw-new", 42, 7, 900)]
        );
    }

    #[test]
    fn diff_ignores_rules_only_in_previous_snapshot() {
        let previous = vec![counter("fw-gone", 100, 1000), counter("fw-still", 1, 10)];
        let current = vec![counter("fw-still", 4, 40)];

        assert_eq!(
            diff_rule_counters(&previous, &current, 7),
            vec![event("fw-still", 7, 3, 30)]
        );
    }

    #[test]
    fn diff_is_sorted_by_rule_id() {
        let previous = vec![];
        let current = vec![counter("zeta", 1, 1), counter("alpha", 2, 2)];

        assert_eq!(
            diff_rule_counters(&previous, &current, 9)
                .iter()
                .map(|event| event.rule_id.as_str())
                .collect::<Vec<_>>(),
            vec!["alpha", "zeta"]
        );
    }

    #[test]
    fn diff_never_produces_negative_or_wrapped_deltas() {
        // Counters can reset (e.g. table re-applied); saturating subtraction
        // must clamp to zero instead of wrapping around.
        let previous = vec![counter("fw-x", 100, u64::MAX)];
        let current = vec![counter("fw-x", 3, 5)];

        assert!(diff_rule_counters(&previous, &current, 1).is_empty());
    }

    #[test]
    fn event_store_push_batch_bounded_ring_behavior() {
        let store = FirewallEventStore::new(3);
        store.push_batch(vec![event("a", 1, 1, 1)]);
        store.push_batch(vec![event("b", 2, 2, 2), event("c", 3, 3, 3)]);

        assert_eq!(
            store.snapshot(),
            vec![
                event("a", 1, 1, 1),
                event("b", 2, 2, 2),
                event("c", 3, 3, 3)
            ]
        );

        store.push_batch(vec![event("d", 4, 4, 4)]);
        assert_eq!(
            store.snapshot(),
            vec![
                event("b", 2, 2, 2),
                event("c", 3, 3, 3),
                event("d", 4, 4, 4)
            ]
        );
    }

    #[test]
    fn event_store_snapshot_returns_oldest_first_and_clear_works() {
        let store = FirewallEventStore::default();
        assert!(store.snapshot().is_empty());

        store.push_batch(vec![event("b", 2, 1, 1), event("a", 1, 1, 1)]);
        assert_eq!(
            store
                .snapshot()
                .iter()
                .map(|event| event.timestamp)
                .collect::<Vec<_>>(),
            vec![2, 1]
        );

        store.clear();
        assert!(store.snapshot().is_empty());
    }
}
