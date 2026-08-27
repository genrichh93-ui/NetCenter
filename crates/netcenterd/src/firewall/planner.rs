use netcenter_core::{
    ApplicationSnapshot, FirewallAction, FirewallDirection, FirewallEndpoint, FirewallPortSpec,
    FirewallProtocol, FirewallRule, FirewallRuleState, FirewallRuleStatus, FirewallTarget, IpCidr,
};
use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};

use crate::cgroup_match::{cgroup_level, cgroup_path_candidates, nft_string_literal};
use crate::firewall::nft::{FirewallChainPlan, FirewallNftPlan, FirewallNftRulePlan};

#[cfg(test)]
pub fn plan_firewall(
    rules: &[FirewallRule],
    apps: &[ApplicationSnapshot],
) -> (FirewallNftPlan, Vec<FirewallRuleStatus>) {
    plan_firewall_with_resolver(rules, apps, &SystemHostnameResolver)
}

/// Plans rules using previously stored hostname resolutions instead of
/// performing blocking DNS lookups. Hostname rules without a stored record
/// stay `Pending`; records marked `stale` keep enforcing their last known
/// addresses but report `Stale` status.
pub fn plan_firewall_with_resolutions(
    rules: &[FirewallRule],
    apps: &[ApplicationSnapshot],
    resolutions: &std::collections::HashMap<
        String,
        crate::firewall::hostname_refresh::HostnameResolutionRecord,
    >,
) -> (FirewallNftPlan, Vec<FirewallRuleStatus>) {
    let resolver = StoredResolutionResolver { resolutions };
    let (plan, mut statuses) = plan_firewall_with_resolver(rules, apps, &resolver);

    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let FirewallEndpoint::Hostname(hostname) = &rule.endpoint else {
            continue;
        };
        match resolutions.get(hostname) {
            Some(record) if record.stale && !record.addresses.is_empty() => {
                for status in statuses.iter_mut().filter(|s| s.rule_id == rule.id) {
                    if status.state == FirewallRuleState::Active {
                        status.state = FirewallRuleState::Stale;
                        status.message = Some(
                            "Hostname refresh failed; enforcing last known addresses".to_string(),
                        );
                    }
                }
            }
            _ => {}
        }
    }

    (plan, statuses)
}

struct StoredResolutionResolver<'a> {
    resolutions: &'a std::collections::HashMap<
        String,
        crate::firewall::hostname_refresh::HostnameResolutionRecord,
    >,
}

impl HostnameResolver for StoredResolutionResolver<'_> {
    fn resolve_hostname(&self, hostname: &str) -> HostnameResolution {
        match self.resolutions.get(hostname) {
            Some(record) if !record.addresses.is_empty() => {
                HostnameResolution::Resolved(record.addresses.clone())
            }
            _ => HostnameResolution::Pending("Hostname resolution is pending".to_string()),
        }
    }
}

fn plan_firewall_with_resolver(
    rules: &[FirewallRule],
    apps: &[ApplicationSnapshot],
    resolver: &impl HostnameResolver,
) -> (FirewallNftPlan, Vec<FirewallRuleStatus>) {
    let mut global_output_rules = Vec::new();
    let mut global_input_rules = Vec::new();
    let mut app_output_rules = Vec::new();
    let mut app_input_rules = Vec::new();

    let mut rule_statuses = Vec::new();
    let mut ordered_rules = rules.iter().collect::<Vec<_>>();
    ordered_rules.sort_by(|left, right| {
        left.priority
            .cmp(&right.priority)
            .then_with(|| {
                firewall_action_order(left.action).cmp(&firewall_action_order(right.action))
            })
            .then_with(|| left.id.cmp(&right.id))
    });

    for rule in ordered_rules {
        if !rule.enabled {
            rule_statuses.push(FirewallRuleStatus {
                rule_id: rule.id.clone(),
                state: FirewallRuleState::Inactive,
                message: Some("Rule is disabled".to_string()),
            });
            continue;
        }

        if let Err(error) = netcenter_core::validate_firewall_rule(rule) {
            rule_statuses.push(FirewallRuleStatus {
                rule_id: rule.id.clone(),
                state: FirewallRuleState::Failed,
                message: Some(error),
            });
            continue;
        }

        let direction_chains: &[(&str, bool)] = match rule.direction {
            FirewallDirection::Outbound => &[("global_output", false)],
            FirewallDirection::Inbound => &[("global_input", true)],
            FirewallDirection::Both => &[("global_output", false), ("global_input", true)],
        };

        match &rule.target {
            FirewallTarget::Global => {
                let resolved_rules = match resolve_rule_endpoint(rule, resolver) {
                    Ok(resolved_rules) => resolved_rules,
                    Err(status) => {
                        rule_statuses.push(status);
                        continue;
                    }
                };

                let mut planned = false;
                for (chain_name, inbound) in direction_chains {
                    for resolved_rule in &resolved_rules {
                        let chain_rules =
                            plan_single_rule(resolved_rule, chain_name, None, *inbound);
                        planned |= !chain_rules.is_empty();
                        if *inbound {
                            global_input_rules.extend(chain_rules);
                        } else {
                            global_output_rules.extend(chain_rules);
                        }
                    }
                }
                rule_statuses.push(active_or_failed_status(rule, planned));
            }
            FirewallTarget::Application(app_identity) => {
                let app_direction_chains: &[(&str, bool)] = match rule.direction {
                    FirewallDirection::Outbound => &[("app_output", false)],
                    FirewallDirection::Inbound => &[("app_input", true)],
                    FirewallDirection::Both => &[("app_output", false), ("app_input", true)],
                };
                let matched_app = apps.iter().find(|app| app.identity == *app_identity);
                match matched_app {
                    None => {
                        rule_statuses.push(FirewallRuleStatus {
                            rule_id: rule.id.clone(),
                            state: FirewallRuleState::Pending,
                            message: Some("Application is not running".to_string()),
                        });
                    }
                    Some(app) => match cgroup_path_candidates(&app.cgroup_path) {
                        Err(error) => {
                            rule_statuses.push(FirewallRuleStatus {
                                rule_id: rule.id.clone(),
                                state: FirewallRuleState::Degraded,
                                message: Some(format!(
                                    "Application cgroup path cannot be used: {error}"
                                )),
                            });
                        }
                        Ok(candidates) => {
                            if candidates.is_empty() {
                                rule_statuses.push(FirewallRuleStatus {
                                    rule_id: rule.id.clone(),
                                    state: FirewallRuleState::Degraded,
                                    message: Some(format!(
                                        "Cgroup path '{}' is too broad for precise matching",
                                        app.cgroup_path
                                    )),
                                });
                            } else {
                                let resolved_rules = match resolve_rule_endpoint(rule, resolver) {
                                    Ok(resolved_rules) => resolved_rules,
                                    Err(status) => {
                                        rule_statuses.push(status);
                                        continue;
                                    }
                                };

                                let mut planned = false;
                                let mut errors = Vec::new();
                                for candidate in candidates {
                                    match cgroup_level(&candidate) {
                                        Err(err) => errors.push(err),
                                        Ok(level) => {
                                            let cgroup_lit = nft_string_literal(&candidate);
                                            for resolved_rule in &resolved_rules {
                                                for (chain_name, inbound) in app_direction_chains {
                                                    let chain_rules = plan_single_rule(
                                                        resolved_rule,
                                                        chain_name,
                                                        Some((level, cgroup_lit.clone())),
                                                        *inbound,
                                                    );
                                                    planned |= !chain_rules.is_empty();
                                                    if *inbound {
                                                        app_input_rules.extend(chain_rules);
                                                    } else {
                                                        app_output_rules.extend(chain_rules);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                rule_statuses.push(FirewallRuleStatus {
                                    rule_id: rule.id.clone(),
                                    state: if planned {
                                        FirewallRuleState::Active
                                    } else {
                                        FirewallRuleState::Degraded
                                    },
                                    message: if planned {
                                        None
                                    } else {
                                        Some(format!(
                                            "Could not determine cgroup level: {}",
                                            errors.join("; ")
                                        ))
                                    },
                                });
                            }
                        }
                    },
                }
            }
        }
    }

    let chains = vec![
        FirewallChainPlan {
            name: "global_output".to_string(),
            rules: global_output_rules,
        },
        FirewallChainPlan {
            name: "global_input".to_string(),
            rules: global_input_rules,
        },
        FirewallChainPlan {
            name: "app_output".to_string(),
            rules: app_output_rules,
        },
        FirewallChainPlan {
            name: "app_input".to_string(),
            rules: app_input_rules,
        },
    ];

    let plan = FirewallNftPlan {
        table: "inet netcenter_firewall".to_string(),
        chains,
    };

    (plan, rule_statuses)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostnameResolution {
    Resolved(Vec<IpAddr>),
    Pending(String),
}

pub trait HostnameResolver {
    fn resolve_hostname(&self, hostname: &str) -> HostnameResolution;
}

pub struct SystemHostnameResolver;

impl HostnameResolver for SystemHostnameResolver {
    fn resolve_hostname(&self, hostname: &str) -> HostnameResolution {
        let addrs = match (hostname, 0).to_socket_addrs() {
            Ok(addrs) => addrs,
            Err(error) => {
                return HostnameResolution::Pending(format!("Hostname resolution failed: {error}"));
            }
        };
        let addresses = addrs.map(|addr| addr.ip()).collect::<BTreeSet<_>>();
        if addresses.is_empty() {
            HostnameResolution::Pending("Hostname resolution returned no addresses".to_string())
        } else {
            HostnameResolution::Resolved(addresses.into_iter().collect())
        }
    }
}

fn resolve_rule_endpoint(
    rule: &FirewallRule,
    resolver: &impl HostnameResolver,
) -> Result<Vec<FirewallRule>, FirewallRuleStatus> {
    let FirewallEndpoint::Hostname(hostname) = &rule.endpoint else {
        return Ok(vec![rule.clone()]);
    };

    let addresses = match resolver.resolve_hostname(hostname) {
        HostnameResolution::Resolved(addresses) => addresses,
        HostnameResolution::Pending(message) => {
            return Err(FirewallRuleStatus {
                rule_id: rule.id.clone(),
                state: FirewallRuleState::Pending,
                message: Some(message),
            });
        }
    };

    let mut compatible_addresses = addresses
        .into_iter()
        .filter(|ip| address_family_matches_protocol(*ip, rule.protocol))
        .collect::<Vec<_>>();
    compatible_addresses.sort();
    compatible_addresses.dedup();

    if compatible_addresses.is_empty() {
        return Err(FirewallRuleStatus {
            rule_id: rule.id.clone(),
            state: FirewallRuleState::Pending,
            message: Some(format!(
                "Hostname resolved, but no addresses are compatible with {}",
                rule.protocol.as_str()
            )),
        });
    }

    Ok(compatible_addresses
        .into_iter()
        .map(|ip| {
            let mut resolved_rule = rule.clone();
            resolved_rule.endpoint = FirewallEndpoint::Ip(ip);
            resolved_rule
        })
        .collect())
}

fn address_family_matches_protocol(ip: IpAddr, protocol: FirewallProtocol) -> bool {
    match protocol {
        FirewallProtocol::Icmp => ip.is_ipv4(),
        FirewallProtocol::Icmpv6 => ip.is_ipv6(),
        _ => true,
    }
}

fn active_or_failed_status(rule: &FirewallRule, planned: bool) -> FirewallRuleStatus {
    FirewallRuleStatus {
        rule_id: rule.id.clone(),
        state: if planned {
            FirewallRuleState::Active
        } else {
            FirewallRuleState::Failed
        },
        message: if planned {
            None
        } else {
            Some("No nftables rules were generated".to_string())
        },
    }
}

fn firewall_action_order(action: FirewallAction) -> u8 {
    match action {
        FirewallAction::Block => 0,
        FirewallAction::Allow => 1,
    }
}

fn plan_single_rule(
    rule: &FirewallRule,
    chain_name: &str,
    cgroup_match: Option<(usize, String)>,
    inbound: bool,
) -> Vec<FirewallNftRulePlan> {
    let address_key = if inbound { "saddr" } else { "daddr" };
    let port_key = if inbound { "sport" } else { "dport" };

    let protocols = match rule.protocol {
        FirewallProtocol::Tcp => vec![FirewallProtocol::Tcp],
        FirewallProtocol::Udp => vec![FirewallProtocol::Udp],
        FirewallProtocol::Both => vec![FirewallProtocol::Tcp, FirewallProtocol::Udp],
        FirewallProtocol::Icmp => vec![FirewallProtocol::Icmp],
        FirewallProtocol::Icmpv6 => vec![FirewallProtocol::Icmpv6],
        FirewallProtocol::Any => vec![FirewallProtocol::Any],
    };

    let mut plans = Vec::new();

    for proto in protocols {
        let mut argv = vec![
            "add".to_string(),
            "rule".to_string(),
            "inet".to_string(),
            "netcenter_firewall".to_string(),
            chain_name.to_string(),
        ];

        if let Some((level, ref cgroup_lit)) = cgroup_match {
            argv.push("socket".to_string());
            argv.push("cgroupv2".to_string());
            argv.push("level".to_string());
            argv.push(level.to_string());
            argv.push(cgroup_lit.clone());
        }

        // Endpoint
        match &rule.endpoint {
            FirewallEndpoint::Any => {}
            FirewallEndpoint::Ip(ip) => {
                if ip.is_ipv4() {
                    argv.push("ip".to_string());
                } else {
                    argv.push("ip6".to_string());
                }
                argv.push(address_key.to_string());
                argv.push(ip.to_string());
            }
            FirewallEndpoint::Cidr(cidr) => {
                match cidr {
                    IpCidr::V4 { .. } => {
                        argv.push("ip".to_string());
                    }
                    IpCidr::V6 { .. } => {
                        argv.push("ip6".to_string());
                    }
                }
                argv.push(address_key.to_string());
                argv.push(cidr.to_string());
            }
            FirewallEndpoint::Hostname(_) => {
                // Should not happen as Hostname is handled as Pending
                continue;
            }
        }

        // Protocol and Port
        match proto {
            FirewallProtocol::Tcp | FirewallProtocol::Udp => {
                let proto_name = match proto {
                    FirewallProtocol::Tcp => "tcp",
                    FirewallProtocol::Udp => "udp",
                    _ => unreachable!(),
                };
                match &rule.port {
                    FirewallPortSpec::Any => {
                        argv.push("meta".to_string());
                        argv.push("l4proto".to_string());
                        argv.push(proto_name.to_string());
                    }
                    FirewallPortSpec::Single(port) => {
                        argv.push(proto_name.to_string());
                        argv.push(port_key.to_string());
                        argv.push(port.to_string());
                    }
                    FirewallPortSpec::Range { start, end } => {
                        argv.push(proto_name.to_string());
                        argv.push(port_key.to_string());
                        argv.push(format!("{}-{}", start, end));
                    }
                }
            }
            FirewallProtocol::Icmp => {
                argv.push("meta".to_string());
                argv.push("l4proto".to_string());
                argv.push("icmp".to_string());
            }
            FirewallProtocol::Icmpv6 => {
                argv.push("meta".to_string());
                argv.push("l4proto".to_string());
                argv.push("ipv6-icmp".to_string());
            }
            FirewallProtocol::Both => unreachable!(),
            FirewallProtocol::Any => {
                // "Any" protocol doesn't output any protocol/port matching block
            }
        }

        argv.push("counter".to_string());
        argv.push(match rule.action {
            FirewallAction::Allow => "accept".to_string(),
            FirewallAction::Block => "drop".to_string(),
        });
        argv.push("comment".to_string());
        argv.push(nft_string_literal(&format!(
            "netcenter:firewall:{}",
            rule.id
        )));

        plans.push(FirewallNftRulePlan {
            rule_id: rule.id.clone(),
            target: rule.target.clone(),
            chain: chain_name.to_string(),
            argv,
            status: FirewallRuleStatus {
                rule_id: rule.id.clone(),
                state: FirewallRuleState::Active,
                message: None,
            },
        });
    }

    plans
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use netcenter_core::{AppIdentity, RuleState};

    fn make_test_rule(target: FirewallTarget) -> FirewallRule {
        FirewallRule {
            id: "test-rule-id".to_string(),
            target,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        }
    }

    fn make_test_app_snapshot(identity: AppIdentity, cgroup_path: &str) -> ApplicationSnapshot {
        ApplicationSnapshot {
            identity,
            display_name: "Test App".to_string(),
            icon_name: None,
            primary_exe_path: "/usr/bin/test-app".to_string(),
            uid: 1000,
            cgroup_path: cgroup_path.to_string(),
            pids: vec![1234],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: vec![],
            state: RuleState::Active,
            error_message: None,
            processes: vec![],
        }
    }

    pub(crate) struct TestHostnameResolver {
        result: HostnameResolution,
    }

    impl HostnameResolver for TestHostnameResolver {
        fn resolve_hostname(&self, _hostname: &str) -> HostnameResolution {
            self.result.clone()
        }
    }

    impl TestHostnameResolver {
        pub(crate) fn resolved(addresses: &[&str]) -> Self {
            TestHostnameResolver {
                result: HostnameResolution::Resolved(
                    addresses
                        .iter()
                        .map(|address| address.parse().unwrap())
                        .collect(),
                ),
            }
        }

        pub(crate) fn pending(message: &str) -> Self {
            TestHostnameResolver {
                result: HostnameResolution::Pending(message.to_string()),
            }
        }
    }

    #[test]
    fn test_global_block_tcp_endpoint_port() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.endpoint = FirewallEndpoint::Ip("1.1.1.1".parse().unwrap());
        rule.port = FirewallPortSpec::Single(80);

        let (plan, statuses) = plan_firewall(&[rule], &[]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "ip",
                "daddr",
                "1.1.1.1",
                "tcp",
                "dport",
                "80",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );
        assert_eq!(chain.rules[0].target, FirewallTarget::Global);
        assert_eq!(chain.rules[0].chain, "global_output");
        assert_eq!(chain.rules[0].status.state, FirewallRuleState::Active);
    }

    #[test]
    fn test_global_block_udp_port_range() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.protocol = FirewallProtocol::Udp;
        rule.port = FirewallPortSpec::Range {
            start: 8000,
            end: 8010,
        };

        let (plan, statuses) = plan_firewall(&[rule], &[]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "udp",
                "dport",
                "8000-8010",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );
    }

    #[test]
    fn test_protocol_both_expands() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.protocol = FirewallProtocol::Both;
        rule.port = FirewallPortSpec::Single(53);

        let (plan, _statuses) = plan_firewall(&[rule], &[]);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 2);
        assert_eq!(chain.rules[0].argv[5], "tcp");
        assert_eq!(chain.rules[1].argv[5], "udp");
    }

    #[test]
    fn test_endpoint_any_omits_address() {
        let rule = make_test_rule(FirewallTarget::Global);

        let (plan, _statuses) = plan_firewall(&[rule], &[]);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        // Should contain no "ip" or "daddr"
        assert!(!chain.rules[0].argv.contains(&"ip".to_string()));
        assert!(!chain.rules[0].argv.contains(&"daddr".to_string()));
    }

    #[test]
    fn test_port_any_omits_port_match() {
        let rule = make_test_rule(FirewallTarget::Global);

        let (plan, _statuses) = plan_firewall(&[rule], &[]);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        // Port Any should omit "dport" but keep l4proto check
        assert!(!chain.rules[0].argv.contains(&"dport".to_string()));
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "meta",
                "l4proto",
                "tcp",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );
    }

    #[test]
    fn test_ipv4_and_ipv6_selectors() {
        let mut rule_v4 = make_test_rule(FirewallTarget::Global);
        rule_v4.id = "v4".to_string();
        rule_v4.endpoint = FirewallEndpoint::Ip("1.1.1.1".parse().unwrap());

        let mut rule_v6 = make_test_rule(FirewallTarget::Global);
        rule_v6.id = "v6".to_string();
        rule_v6.endpoint = FirewallEndpoint::Ip("2606:4700:4700::1111".parse().unwrap());

        let (plan, _statuses) = plan_firewall(&[rule_v4, rule_v6], &[]);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 2);
        assert!(chain.rules[0].argv.contains(&"ip".to_string()));
        assert!(chain.rules[1].argv.contains(&"ip6".to_string()));
    }

    #[test]
    fn test_global_inbound_rule_planned_in_input_chain() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.direction = FirewallDirection::Inbound;
        rule.endpoint = FirewallEndpoint::Ip("1.1.1.1".parse().unwrap());
        rule.port = FirewallPortSpec::Single(443);

        let (plan, statuses) = plan_firewall(&[rule], &[]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let input_chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_input")
            .unwrap();
        let output_chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(input_chain.rules.len(), 1);
        assert!(output_chain.rules.is_empty());
        assert_eq!(
            input_chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_input",
                "ip",
                "saddr",
                "1.1.1.1",
                "tcp",
                "sport",
                "443",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );
    }

    #[test]
    fn test_global_both_direction_expands_to_output_and_input() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.direction = FirewallDirection::Both;
        rule.protocol = FirewallProtocol::Udp;
        rule.endpoint = FirewallEndpoint::Ip("2001:db8::1".parse().unwrap());

        let (plan, statuses) = plan_firewall(&[rule], &[]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let input_chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_input")
            .unwrap();
        let output_chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(input_chain.rules.len(), 1);
        assert_eq!(output_chain.rules.len(), 1);
        assert!(output_chain.rules[0].argv.contains(&"ip6".to_string()));
        assert!(output_chain.rules[0].argv.contains(&"daddr".to_string()));
        assert!(input_chain.rules[0].argv.contains(&"ip6".to_string()));
        assert!(input_chain.rules[0].argv.contains(&"saddr".to_string()));
    }

    #[test]
    fn test_app_inbound_rule_planned_in_app_input_chain() {
        let app_id = AppIdentity::DesktopId("test-app".to_string());
        let app = make_test_app_snapshot(
            app_id.clone(),
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-test",
        );
        let mut rule = make_test_rule(FirewallTarget::Application(app_id));
        rule.direction = FirewallDirection::Inbound;
        rule.endpoint = FirewallEndpoint::Ip("1.1.1.1".parse().unwrap());
        rule.port = FirewallPortSpec::Single(443);

        let (plan, statuses) = plan_firewall(&[rule], &[app]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let input_chain = plan.chains.iter().find(|c| c.name == "app_input").unwrap();
        let output_chain = plan.chains.iter().find(|c| c.name == "app_output").unwrap();
        assert_eq!(input_chain.rules.len(), 1);
        assert!(output_chain.rules.is_empty());
        assert_eq!(
            input_chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "app_input",
                "socket",
                "cgroupv2",
                "level",
                "5",
                "\"user.slice/user-1000.slice/user@1000.service/app.slice/app-test\"",
                "ip",
                "saddr",
                "1.1.1.1",
                "tcp",
                "sport",
                "443",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );
    }

    #[test]
    fn test_app_both_direction_expands_to_output_and_input() {
        let app_id = AppIdentity::DesktopId("test-app".to_string());
        let app = make_test_app_snapshot(
            app_id.clone(),
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-test",
        );
        let mut rule = make_test_rule(FirewallTarget::Application(app_id));
        rule.direction = FirewallDirection::Both;
        rule.protocol = FirewallProtocol::Udp;
        rule.endpoint = FirewallEndpoint::Ip("2001:db8::1".parse().unwrap());
        rule.port = FirewallPortSpec::Single(53);

        let (plan, statuses) = plan_firewall(&[rule], &[app]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let output_chain = plan.chains.iter().find(|c| c.name == "app_output").unwrap();
        let input_chain = plan.chains.iter().find(|c| c.name == "app_input").unwrap();
        assert_eq!(output_chain.rules.len(), 1);
        assert_eq!(input_chain.rules.len(), 1);
        assert!(output_chain.rules[0].argv.contains(&"ip6".to_string()));
        assert!(output_chain.rules[0].argv.contains(&"daddr".to_string()));
        assert!(
            output_chain.rules[0]
                .argv
                .contains(&"2001:db8::1".to_string())
        );
        assert!(output_chain.rules[0].argv.contains(&"dport".to_string()));
        assert!(!output_chain.rules[0].argv.contains(&"saddr".to_string()));
        assert!(input_chain.rules[0].argv.contains(&"ip6".to_string()));
        assert!(input_chain.rules[0].argv.contains(&"saddr".to_string()));
        assert!(
            input_chain.rules[0]
                .argv
                .contains(&"2001:db8::1".to_string())
        );
        assert!(input_chain.rules[0].argv.contains(&"sport".to_string()));
        assert!(!input_chain.rules[0].argv.contains(&"daddr".to_string()));
    }

    #[test]
    fn test_disabled_app_inbound_rule_inactive() {
        let app_id = AppIdentity::DesktopId("test-app".to_string());
        let app = make_test_app_snapshot(
            app_id.clone(),
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-test",
        );
        let mut rule = make_test_rule(FirewallTarget::Application(app_id));
        rule.direction = FirewallDirection::Inbound;
        rule.enabled = false;

        let (plan, statuses) = plan_firewall(&[rule], &[app]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Inactive);
        assert!(plan.chains.iter().all(|c| c.rules.is_empty()));
    }

    #[test]
    fn test_app_inbound_missing_app_pending() {
        let app_id = AppIdentity::DesktopId("test-app".to_string());
        let mut rule = make_test_rule(FirewallTarget::Application(app_id));
        rule.direction = FirewallDirection::Inbound;

        let (plan, statuses) = plan_firewall(&[rule], &[]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Pending);
        assert!(plan.chains.iter().all(|c| c.rules.is_empty()));
    }

    #[test]
    fn test_hostname_rule_pending() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());

        let (plan, statuses) = plan_firewall_with_resolutions(&[rule], &[], &Default::default());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Pending);
        assert!(plan.chains.iter().all(|c| c.rules.is_empty()));
    }

    #[test]
    fn test_hostname_stale_record_enforces_addresses_but_reports_stale() {
        use crate::firewall::hostname_refresh::HostnameResolutionRecord;
        use std::collections::HashMap;
        use std::net::IpAddr;

        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());

        let mut resolutions: HashMap<String, HostnameResolutionRecord> = HashMap::new();
        resolutions.insert(
            "example.com".to_string(),
            HostnameResolutionRecord {
                addresses: vec!["93.184.216.34".parse::<IpAddr>().unwrap()],
                stale: true,
            },
        );

        let (plan, statuses) = plan_firewall_with_resolutions(&[rule], &[], &resolutions);

        // Stale rules keep enforcing their last known addresses.
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert!(chain.rules[0].argv.contains(&"ip".to_string()));
        assert!(chain.rules[0].argv.contains(&"93.184.216.34".to_string()));

        // But the status is reported as stale, not active.
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Stale);
        assert!(
            statuses[0]
                .message
                .as_deref()
                .unwrap_or_default()
                .contains("Hostname")
        );
    }

    #[test]
    fn test_hostname_fresh_record_reports_active() {
        use crate::firewall::hostname_refresh::HostnameResolutionRecord;
        use std::collections::HashMap;
        use std::net::IpAddr;

        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());

        let mut resolutions: HashMap<String, HostnameResolutionRecord> = HashMap::new();
        resolutions.insert(
            "example.com".to_string(),
            HostnameResolutionRecord {
                addresses: vec!["93.184.216.34".parse::<IpAddr>().unwrap()],
                stale: false,
            },
        );

        let (plan, statuses) = plan_firewall_with_resolutions(&[rule], &[], &resolutions);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        assert_eq!(statuses[0].message, None);
    }

    #[test]
    fn test_hostname_rule_resolves_to_ip_rules() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.protocol = FirewallProtocol::Any;
        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());

        let resolver = TestHostnameResolver::resolved(&["8.8.8.8", "2001:4860:4860::8888"]);
        let (plan, statuses) = plan_firewall_with_resolver(&[rule], &[], &resolver);

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 2);
        assert!(chain.rules.iter().any(|rule| {
            rule.argv
                == vec![
                    "add",
                    "rule",
                    "inet",
                    "netcenter_firewall",
                    "global_output",
                    "ip",
                    "daddr",
                    "8.8.8.8",
                    "counter",
                    "drop",
                    "comment",
                    "\"netcenter:firewall:test-rule-id\"",
                ]
        }));
        assert!(chain.rules.iter().any(|rule| {
            rule.argv
                == vec![
                    "add",
                    "rule",
                    "inet",
                    "netcenter_firewall",
                    "global_output",
                    "ip6",
                    "daddr",
                    "2001:4860:4860::8888",
                    "counter",
                    "drop",
                    "comment",
                    "\"netcenter:firewall:test-rule-id\"",
                ]
        }));
    }

    #[test]
    fn test_hostname_resolution_failure_stays_pending() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());

        let resolver = TestHostnameResolver::pending("DNS server unavailable");
        let (plan, statuses) = plan_firewall_with_resolver(&[rule], &[], &resolver);

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Pending);
        assert_eq!(
            statuses[0].message.as_deref(),
            Some("DNS server unavailable")
        );

        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert!(chain.rules.is_empty());
    }

    #[test]
    fn test_hostname_icmp_filters_incompatible_ipv6_addresses() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.protocol = FirewallProtocol::Icmp;
        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());

        let resolver = TestHostnameResolver::resolved(&["8.8.8.8", "2001:4860:4860::8888"]);
        let (plan, statuses) = plan_firewall_with_resolver(&[rule], &[], &resolver);

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "ip",
                "daddr",
                "8.8.8.8",
                "meta",
                "l4proto",
                "icmp",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );
    }

    #[test]
    fn test_hostname_no_compatible_addresses_is_pending() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.protocol = FirewallProtocol::Icmpv6;
        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());

        let resolver = TestHostnameResolver::resolved(&["8.8.8.8"]);
        let (plan, statuses) = plan_firewall_with_resolver(&[rule], &[], &resolver);

        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Pending);
        assert!(
            statuses[0]
                .message
                .as_ref()
                .unwrap()
                .contains("no addresses are compatible")
        );

        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert!(chain.rules.is_empty());
    }

    #[test]
    fn test_disabled_rule_inactive() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.enabled = false;

        let (plan, statuses) = plan_firewall(&[rule], &[]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Inactive);

        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert!(chain.rules.is_empty());
    }

    #[test]
    fn test_app_precise_cgroup_socket_match() {
        let app_id = AppIdentity::DesktopId("firefox".to_string());
        let rule = make_test_rule(FirewallTarget::Application(app_id.clone()));

        let app_snap = ApplicationSnapshot {
            identity: app_id,
            display_name: "Firefox".to_string(),
            icon_name: None,
            primary_exe_path: "/usr/bin/firefox".to_string(),
            uid: 1000,
            cgroup_path: "/user.slice/user-1000.slice/app.slice/app-firefox.scope".to_string(),
            pids: vec![1234],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: vec![],
            state: RuleState::Active,
            error_message: None,
            processes: vec![],
        };

        let (plan, statuses) = plan_firewall(&[rule], &[app_snap]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let chain = plan.chains.iter().find(|c| c.name == "app_output").unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "app_output",
                "socket",
                "cgroupv2",
                "level",
                "4",
                "\"user.slice/user-1000.slice/app.slice/app-firefox.scope\"",
                "meta",
                "l4proto",
                "tcp",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );
    }

    #[test]
    fn test_app_broad_cgroup_skipped() {
        let app_id = AppIdentity::DesktopId("firefox".to_string());
        let rule = make_test_rule(FirewallTarget::Application(app_id.clone()));

        let app_snap = make_test_app_snapshot(app_id, "/user.slice/user-1000.slice/app.slice");

        let (plan, statuses) = plan_firewall(&[rule], &[app_snap]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Degraded);

        let chain = plan.chains.iter().find(|c| c.name == "app_output").unwrap();
        assert!(chain.rules.is_empty());
    }

    #[test]
    fn test_app_nested_cgroup_uses_precise_candidates() {
        let app_id = AppIdentity::DesktopId("browser".to_string());
        let rule = make_test_rule(FirewallTarget::Application(app_id.clone()));
        let app_snap = make_test_app_snapshot(
            app_id,
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope/session.scope",
        );

        let (plan, statuses) = plan_firewall(&[rule], &[app_snap]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);

        let chain = plan.chains.iter().find(|c| c.name == "app_output").unwrap();
        assert_eq!(chain.rules.len(), 2);
        assert!(chain.rules.iter().any(|rule| rule.argv.contains(
            &"\"user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope/session.scope\""
                .to_string()
        )));
        assert!(chain.rules.iter().any(|rule| {
            rule.argv.contains(
                &"\"user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope\""
                    .to_string(),
            )
        }));
        assert!(
            !chain.rules.iter().any(|rule| rule.argv.contains(
                &"\"user.slice/user-1000.slice/user@1000.service/app.slice\"".to_string()
            ))
        );
    }

    #[test]
    fn test_rule_ordering_uses_priority_action_and_id() {
        let mut allow_low_priority = make_test_rule(FirewallTarget::Global);
        allow_low_priority.id = "c-allow-low".to_string();
        allow_low_priority.priority = 20;
        allow_low_priority.action = FirewallAction::Allow;

        let mut allow_same_priority = make_test_rule(FirewallTarget::Global);
        allow_same_priority.id = "b-allow".to_string();
        allow_same_priority.priority = 10;
        allow_same_priority.action = FirewallAction::Allow;

        let mut block_same_priority = make_test_rule(FirewallTarget::Global);
        block_same_priority.id = "a-block".to_string();
        block_same_priority.priority = 10;
        block_same_priority.action = FirewallAction::Block;

        let (plan, statuses) = plan_firewall(
            &[allow_low_priority, allow_same_priority, block_same_priority],
            &[],
        );
        let status_ids = statuses
            .iter()
            .map(|status| status.rule_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(status_ids, vec!["a-block", "b-allow", "c-allow-low"]);

        let chain = plan
            .chains
            .iter()
            .find(|chain| chain.name == "global_output")
            .unwrap();
        let rule_ids = chain
            .rules
            .iter()
            .map(|rule| rule.rule_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(rule_ids, vec!["a-block", "b-allow", "c-allow-low"]);
    }

    #[test]
    fn test_new_protocols_planning() {
        let base_rule = make_test_rule(FirewallTarget::Global);

        // 1. globales ICMPv4 mit IPv4-Adresse
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Icmp;
        r.endpoint = FirewallEndpoint::Ip("8.8.8.8".parse().unwrap());
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "ip",
                "daddr",
                "8.8.8.8",
                "meta",
                "l4proto",
                "icmp",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 2. globales ICMPv4 mit Endpoint::Any
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Icmp;
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "meta",
                "l4proto",
                "icmp",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 3. globales ICMPv6 mit IPv6-Adresse
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Icmpv6;
        r.endpoint = FirewallEndpoint::Ip("2606:4700:4700::1111".parse().unwrap());
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "ip6",
                "daddr",
                "2606:4700:4700::1111",
                "meta",
                "l4proto",
                "ipv6-icmp",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 4. globales ICMPv6 mit Endpoint::Any
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Icmpv6;
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "meta",
                "l4proto",
                "ipv6-icmp",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 5. globales Any mit IPv4-Adresse
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Any;
        r.endpoint = FirewallEndpoint::Ip("8.8.8.8".parse().unwrap());
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "ip",
                "daddr",
                "8.8.8.8",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 6. globales Any mit IPv6-Adresse
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Any;
        r.endpoint = FirewallEndpoint::Ip("2606:4700:4700::1111".parse().unwrap());
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "ip6",
                "daddr",
                "2606:4700:4700::1111",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 7. globales Any mit Endpoint::Any
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Any;
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "global_output",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 8. App-ICMP-Regel mit cgroup-Matcher
        let app_id = AppIdentity::DesktopId("test-app".to_string());
        let mut r = make_test_rule(FirewallTarget::Application(app_id.clone()));
        r.protocol = FirewallProtocol::Icmp;
        r.endpoint = FirewallEndpoint::Ip("8.8.8.8".parse().unwrap());
        let app_snap = make_test_app_snapshot(
            app_id,
            "/user.slice/user-1000.slice/app.slice/app-test.scope",
        );
        let (plan, statuses) = plan_firewall(&[r], &[app_snap]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan.chains.iter().find(|c| c.name == "app_output").unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "app_output",
                "socket",
                "cgroupv2",
                "level",
                "4",
                "\"user.slice/user-1000.slice/app.slice/app-test.scope\"",
                "ip",
                "daddr",
                "8.8.8.8",
                "meta",
                "l4proto",
                "icmp",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 9. App-Any-Regel mit cgroup-Matcher
        let app_id = AppIdentity::DesktopId("test-app".to_string());
        let mut r = make_test_rule(FirewallTarget::Application(app_id.clone()));
        r.protocol = FirewallProtocol::Any;
        r.endpoint = FirewallEndpoint::Ip("8.8.8.8".parse().unwrap());
        let app_snap = make_test_app_snapshot(
            app_id,
            "/user.slice/user-1000.slice/app.slice/app-test.scope",
        );
        let (plan, statuses) = plan_firewall(&[r], &[app_snap]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan.chains.iter().find(|c| c.name == "app_output").unwrap();
        assert_eq!(chain.rules.len(), 1);
        assert_eq!(
            chain.rules[0].argv,
            vec![
                "add",
                "rule",
                "inet",
                "netcenter_firewall",
                "app_output",
                "socket",
                "cgroupv2",
                "level",
                "4",
                "\"user.slice/user-1000.slice/app.slice/app-test.scope\"",
                "ip",
                "daddr",
                "8.8.8.8",
                "counter",
                "drop",
                "comment",
                "\"netcenter:firewall:test-rule-id\""
            ]
        );

        // 10. Both expandiert weiterhin nur TCP und UDP
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Both;
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Active);
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 2);
        assert!(
            chain
                .rules
                .iter()
                .any(|rule| rule.argv.contains(&"tcp".to_string()))
        );
        assert!(
            chain
                .rules
                .iter()
                .any(|rule| rule.argv.contains(&"udp".to_string()))
        );
        assert!(
            !chain
                .rules
                .iter()
                .any(|rule| rule.argv.contains(&"icmp".to_string()))
        );

        // 12. ungültige ICMP-Regel mit Port wird Failed und erzeugt keine nft-Regel
        let mut r = base_rule.clone();
        r.protocol = FirewallProtocol::Icmp;
        r.port = FirewallPortSpec::Single(80);
        let (plan, statuses) = plan_firewall(&[r], &[]);
        assert_eq!(statuses[0].state, FirewallRuleState::Failed);
        assert!(
            statuses[0]
                .message
                .as_ref()
                .unwrap()
                .contains("Ports can only be specified")
        );
        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert_eq!(chain.rules.len(), 0);
    }
}
