use super::enforcement::FirewallEnforcer;
use netcenter_core::{
    FirewallEvent, FirewallRuleCounter, FirewallRuleState, FirewallRuleStatus, FirewallStatus,
};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub fn build_firewall_status(
    enforcement_enabled: bool,
    active: bool,
    rule_statuses: Vec<FirewallRuleStatus>,
    message: Option<String>,
) -> FirewallStatus {
    FirewallStatus {
        enforcement_supported: true,
        enforcement_enabled,
        active,
        backend: "nftables".to_string(),
        rule_statuses,
        message,
        rule_counters: Vec::new(),
        counters_refreshed_at: None,
        strict_targets: Vec::new(),
    }
}

/// Promotes armed eBPF rules after the kernel has reported a concrete match.
/// The event store is the runtime source of truth for the eBPF backend; an
/// armed rule without a hit remains ready but unproven.
pub fn apply_event_activity(status: &mut FirewallStatus, events: &[FirewallEvent]) {
    let hit_rules = events
        .iter()
        .filter(|event| !event.rule_id.starts_with("bpf:"))
        .map(|event| event.rule_id.as_str())
        .collect::<HashSet<_>>();
    for rule_status in &mut status.rule_statuses {
        if rule_status.state == FirewallRuleState::Armed
            && hit_rules.contains(rule_status.rule_id.as_str())
        {
            rule_status.state = FirewallRuleState::Active;
            rule_status.message = Some("Kernel match observed".to_string());
        }
    }
}

/// Caches nftables rule hit counters and rate-limits reads so that frequent
/// `GetFirewallStatus` calls do not spawn an `nft` process every time.
pub struct FirewallCounterCache {
    min_interval: Duration,
    state: Mutex<CounterCacheState>,
}

struct CounterCacheState {
    last_refresh: Option<Instant>,
    data: Option<(u64, Vec<FirewallRuleCounter>)>,
}

impl FirewallCounterCache {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            state: Mutex::new(CounterCacheState {
                last_refresh: None,
                data: None,
            }),
        }
    }

    /// Reads fresh counters from the owned table when the cached values are
    /// older than the configured interval and returns the events produced by
    /// diffing against the previously stored counters. When `active` is false,
    /// the cache is cleared, no process is spawned, and no events are emitted.
    pub fn refresh(&self, enforcer: &FirewallEnforcer, active: bool) -> Vec<FirewallEvent> {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(_) => return Vec::new(),
        };

        if !active {
            state.last_refresh = None;
            state.data = None;
            return Vec::new();
        }

        if let Some(last) = state.last_refresh
            && last.elapsed() < self.min_interval
        {
            return Vec::new();
        }

        if let Ok(counters) = enforcer.read_rule_counters() {
            let timestamp = unix_timestamp_secs();
            // The previous snapshot is only replaced after the diff has been
            // computed so consecutive refreshes observe a continuous state and
            // never double-count deltas.
            let previous = state
                .data
                .as_ref()
                .map(|(_, counters)| counters.clone())
                .unwrap_or_default();
            let events = super::events::diff_rule_counters(&previous, &counters, timestamp);
            state.last_refresh = Some(Instant::now());
            state.data = Some((timestamp, counters));
            events
        } else {
            Vec::new()
        }
    }

    /// Clears cached counters without spawning a process.
    pub fn reset(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.last_refresh = None;
            state.data = None;
        }
    }

    pub fn snapshot(&self) -> (Option<u64>, Vec<FirewallRuleCounter>) {
        match self.state.lock() {
            Ok(state) => match &state.data {
                Some((timestamp, counters)) => (Some(*timestamp), counters.clone()),
                None => (None, Vec::new()),
            },
            Err(_) => (None, Vec::new()),
        }
    }
}

fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn event_promotes_matching_armed_rule_to_active() {
        let mut status = build_firewall_status(
            true,
            true,
            vec![FirewallRuleStatus {
                rule_id: "fw-hit".to_string(),
                state: FirewallRuleState::Armed,
                message: Some("waiting".to_string()),
            }],
            None,
        );
        let events = vec![FirewallEvent {
            rule_id: "fw-hit".to_string(),
            timestamp: 42,
            packets_delta: 1,
            bytes_delta: 0,
            reason: Some("sni_block".to_string()),
        }];

        apply_event_activity(&mut status, &events);

        assert_eq!(status.rule_statuses[0].state, FirewallRuleState::Active);
        assert_eq!(
            status.rule_statuses[0].message.as_deref(),
            Some("Kernel match observed")
        );
    }

    #[test]
    fn raw_fallback_event_does_not_activate_a_rule() {
        let mut status = build_firewall_status(
            true,
            true,
            vec![FirewallRuleStatus {
                rule_id: "fw-waiting".to_string(),
                state: FirewallRuleState::Armed,
                message: None,
            }],
            None,
        );
        let events = vec![FirewallEvent {
            rule_id: "bpf:0".to_string(),
            timestamp: 42,
            packets_delta: 1,
            bytes_delta: 0,
            reason: Some("quic_fallback".to_string()),
        }];

        apply_event_activity(&mut status, &events);

        assert_eq!(status.rule_statuses[0].state, FirewallRuleState::Armed);
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "netcenter-firewall-status-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Writes an `nft` stub whose counter output is read from a file so tests
    /// can change the reported counters between refreshes.
    fn write_counter_driven_nft(temp_dir: &Path, counters_file: &Path) -> String {
        let script_path = temp_dir.join("fake-nft");
        let content = format!("#!/bin/sh\ncat '{}'\nexit 0\n", counters_file.display());
        let temp_path = script_path.with_extension("tmp");
        {
            let mut file = fs::File::create(&temp_path).unwrap();
            file.write_all(content.as_bytes()).unwrap();
        }
        let mut permissions = fs::metadata(&temp_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&temp_path, permissions).unwrap();
        fs::rename(&temp_path, &script_path).unwrap();
        script_path.to_string_lossy().into_owned()
    }

    fn counters_file_content(rule_id: &str, packets: u64, bytes: u64) -> String {
        format!(
            "table inet netcenter_firewall {{\n\
             \tchain global_output {{\n\
             \t\tip daddr 1.2.3.4 counter packets {packets} bytes {bytes} drop comment \"netcenter:firewall:{rule_id}\"\n\
             \t}}\n\
             }}\n"
        )
    }

    #[test]
    fn refresh_emits_each_counter_delta_exactly_once() {
        let _guard = crate::test_support::env_lock::lock();
        let temp_dir = temp_dir("refresh-events");
        let counters_file = temp_dir.join("counters.txt");
        fs::write(&counters_file, counters_file_content("fw-1", 5, 640)).unwrap();
        let nft_binary = write_counter_driven_nft(&temp_dir, &counters_file);

        let cache = FirewallCounterCache::new(Duration::ZERO);
        let enforcer = FirewallEnforcer::new(nft_binary);

        // First refresh establishes the baseline; freshly applied rules with
        // hits are emitted once.
        let events = cache.refresh(&enforcer, true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].rule_id, "fw-1");
        assert_eq!(events[0].packets_delta, 5);
        assert_eq!(events[0].bytes_delta, 640);

        // Unchanged counters produce no new events.
        assert!(cache.refresh(&enforcer, true).is_empty());

        // Growing counters emit exactly the delta.
        fs::write(&counters_file, counters_file_content("fw-1", 8, 1000)).unwrap();
        let events = cache.refresh(&enforcer, true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].packets_delta, 3);
        assert_eq!(events[0].bytes_delta, 360);

        // Inactive refresh clears the previous state and emits nothing;
        // re-activating starts from zero again.
        assert!(cache.refresh(&enforcer, false).is_empty());
        fs::write(&counters_file, counters_file_content("fw-1", 9, 1100)).unwrap();
        let events = cache.refresh(&enforcer, true);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].packets_delta, 9);

        // Rate limiting still suppresses immediate extra reads.
        let rate_limited_cache = FirewallCounterCache::new(Duration::from_secs(60));
        rate_limited_cache.refresh(&enforcer, true);
        assert!(rate_limited_cache.refresh(&enforcer, true).is_empty());

        fs::remove_dir_all(temp_dir).unwrap();
    }
}
