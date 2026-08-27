use super::planner::{HostnameResolution, HostnameResolver};
use netcenter_core::FirewallRule;
use std::collections::HashMap;
use std::sync::Mutex;

/// Stored DNS resolution metadata for a single hostname rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostnameResolutionRecord {
    pub addresses: Vec<std::net::IpAddr>,
    /// True when the last refresh failed after the hostname previously
    /// resolved. Stale records keep enforcing the last known addresses.
    pub stale: bool,
}

/// Shared, bounded store of hostname resolutions. Size is bounded by the
/// number of persisted hostname rules.
#[derive(Default)]
pub struct HostnameRefreshState {
    resolutions: Mutex<HashMap<String, HostnameResolutionRecord>>,
}

impl HostnameRefreshState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> HashMap<String, HostnameResolutionRecord> {
        match self.resolutions.lock() {
            Ok(map) => map.clone(),
            Err(_) => HashMap::new(),
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RefreshOutcome {
    pub changed: bool,
    pub resolved: usize,
    pub failed: usize,
}

/// Collects hostnames of enabled firewall rules that need resolution.
pub fn collect_hostname_rules(rules: &[FirewallRule]) -> Vec<String> {
    let mut hostnames = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if let netcenter_core::FirewallEndpoint::Hostname(hostname) = &rule.endpoint
            // Wildcard rules are matched by the eBPF SNI suffix trie. DNS
            // resolvers cannot meaningfully resolve a literal "*." name.
            && !hostname.starts_with("*.")
            && !hostnames.contains(hostname)
        {
            hostnames.push(hostname.clone());
        }
    }
    hostnames
}

/// Re-resolves every given hostname and updates the shared state.
///
/// Semantics:
/// - successful resolution updates stored addresses and clears `stale`
/// - failure after previous success keeps the old addresses and marks the
///   record `stale`
/// - failure without prior addresses keeps the rule pending (no record)
pub fn refresh_hostname_resolutions(
    hostnames: &[String],
    state: &HostnameRefreshState,
    resolver: &impl HostnameResolver,
) -> RefreshOutcome {
    let mut outcome = RefreshOutcome::default();
    let mut map = match state.resolutions.lock() {
        Ok(map) => map,
        Err(_) => return outcome,
    };

    for hostname in hostnames {
        match resolver.resolve_hostname(hostname) {
            HostnameResolution::Resolved(addresses) => {
                outcome.resolved += 1;
                let record = map.get_mut(hostname);
                match record {
                    Some(record) if record.addresses == addresses && !record.stale => {}
                    Some(record) => {
                        record.addresses = addresses;
                        record.stale = false;
                        outcome.changed = true;
                    }
                    None => {
                        map.insert(
                            hostname.clone(),
                            HostnameResolutionRecord {
                                addresses,
                                stale: false,
                            },
                        );
                        outcome.changed = true;
                    }
                }
            }
            HostnameResolution::Pending(_message) => {
                outcome.failed += 1;
                if let Some(record) = map.get_mut(hostname)
                    && !record.addresses.is_empty()
                    && !record.stale
                {
                    record.stale = true;
                    outcome.changed = true;
                }
            }
        }
    }

    // Drop entries for hostnames that are no longer referenced.
    map.retain(|hostname, _| hostnames.contains(hostname));

    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::planner::tests::TestHostnameResolver;
    use netcenter_core::{
        FirewallAction, FirewallDirection, FirewallEndpoint, FirewallPortSpec, FirewallProtocol,
        FirewallTarget,
    };
    use std::net::IpAddr;

    fn rule_with_host(id: &str, hostname: &str, enabled: bool) -> FirewallRule {
        FirewallRule {
            id: id.to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Hostname(hostname.to_string()),
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled,
            description: None,
        }
    }

    #[test]
    fn collects_only_enabled_hostname_rules() {
        let rules = vec![
            rule_with_host("a", "one.example.com", true),
            rule_with_host("b", "two.example.com", false),
            {
                let mut rule = rule_with_host("c", "three.example.com", true);
                rule.endpoint = FirewallEndpoint::Ip("1.2.3.4".parse().unwrap());
                rule
            },
            rule_with_host("d", "one.example.com", true),
            rule_with_host("wildcard", "*.example.com", true),
        ];
        let hostnames = collect_hostname_rules(&rules);
        assert_eq!(hostnames, vec!["one.example.com".to_string()]);
    }

    #[test]
    fn fresh_resolution_is_stored_as_changed() {
        let state = HostnameRefreshState::new();
        let resolver = TestHostnameResolver::resolved(&["1.1.1.1"]);

        let outcome =
            refresh_hostname_resolutions(&["a.example.com".to_string()], &state, &resolver);

        assert!(outcome.changed);
        assert_eq!(outcome.resolved, 1);
        assert_eq!(outcome.failed, 0);

        let snapshot = state.snapshot();
        let record = &snapshot["a.example.com"];
        assert_eq!(record.addresses, vec!["1.1.1.1".parse::<IpAddr>().unwrap()]);
        assert!(!record.stale);
    }

    #[test]
    fn unchanged_resolution_reports_no_change() {
        let state = HostnameRefreshState::new();
        let resolver = TestHostnameResolver::resolved(&["1.1.1.1"]);
        refresh_hostname_resolutions(&["a.example.com".to_string()], &state, &resolver);

        let outcome =
            refresh_hostname_resolutions(&["a.example.com".to_string()], &state, &resolver);

        assert!(!outcome.changed);
    }

    #[test]
    fn address_change_is_detected() {
        let state = HostnameRefreshState::new();
        refresh_hostname_resolutions(
            &["a.example.com".to_string()],
            &state,
            &TestHostnameResolver::resolved(&["1.1.1.1"]),
        );

        let outcome = refresh_hostname_resolutions(
            &["a.example.com".to_string()],
            &state,
            &TestHostnameResolver::resolved(&["2.2.2.2"]),
        );

        assert!(outcome.changed);
        assert_eq!(
            state.snapshot()["a.example.com"].addresses,
            vec!["2.2.2.2".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn failure_after_success_marks_stale_but_keeps_addresses() {
        let state = HostnameRefreshState::new();
        refresh_hostname_resolutions(
            &["a.example.com".to_string()],
            &state,
            &TestHostnameResolver::resolved(&["1.1.1.1"]),
        );

        let outcome = refresh_hostname_resolutions(
            &["a.example.com".to_string()],
            &state,
            &TestHostnameResolver::pending("resolution failed"),
        );

        assert!(outcome.changed);
        assert_eq!(outcome.failed, 1);
        let record = &state.snapshot()["a.example.com"];
        assert!(record.stale);
        assert_eq!(record.addresses.len(), 1);
    }

    #[test]
    fn failure_without_prior_addresses_stays_pending_without_record() {
        let state = HostnameRefreshState::new();

        let outcome = refresh_hostname_resolutions(
            &["missing.example.com".to_string()],
            &state,
            &TestHostnameResolver::pending("no dns"),
        );

        assert!(!outcome.changed);
        assert!(state.snapshot().is_empty());
    }
}
