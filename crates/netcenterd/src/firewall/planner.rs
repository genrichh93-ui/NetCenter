use netcenter_core::{
    ApplicationSnapshot, FirewallAction, FirewallDirection, FirewallEndpoint, FirewallPortSpec,
    FirewallProtocol, FirewallRule, FirewallRuleState, FirewallRuleStatus, FirewallTarget, IpCidr,
};

use crate::cgroup_match::{cgroup_level, cgroup_path_candidates, nft_string_literal};
use crate::firewall::nft::{FirewallChainPlan, FirewallNftPlan, FirewallNftRulePlan};

pub fn plan_firewall(
    rules: &[FirewallRule],
    apps: &[ApplicationSnapshot],
) -> (FirewallNftPlan, Vec<FirewallRuleStatus>) {
    let mut global_output_rules = Vec::new();
    let global_input_rules = Vec::new();
    let mut app_output_rules = Vec::new();
    let app_input_rules = Vec::new();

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

        if rule.direction == FirewallDirection::Inbound || rule.direction == FirewallDirection::Both
        {
            rule_statuses.push(FirewallRuleStatus {
                rule_id: rule.id.clone(),
                state: FirewallRuleState::Unsupported,
                message: Some("Inbound firewall rules are not supported yet".to_string()),
            });
            continue;
        }

        if matches!(rule.endpoint, FirewallEndpoint::Hostname(_)) {
            rule_statuses.push(FirewallRuleStatus {
                rule_id: rule.id.clone(),
                state: FirewallRuleState::Pending,
                message: Some("Hostname resolution is pending".to_string()),
            });
            continue;
        }

        match &rule.target {
            FirewallTarget::Global => {
                let chain_rules = plan_single_rule(rule, "global_output", None);
                global_output_rules.extend(chain_rules);
                rule_statuses.push(FirewallRuleStatus {
                    rule_id: rule.id.clone(),
                    state: FirewallRuleState::Active,
                    message: None,
                });
            }
            FirewallTarget::Application(app_identity) => {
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
                                let mut planned = false;
                                let mut errors = Vec::new();
                                for candidate in candidates {
                                    match cgroup_level(&candidate) {
                                        Err(err) => errors.push(err),
                                        Ok(level) => {
                                            let cgroup_lit = nft_string_literal(&candidate);
                                            let chain_rules = plan_single_rule(
                                                rule,
                                                "app_output",
                                                Some((level, cgroup_lit)),
                                            );
                                            app_output_rules.extend(chain_rules);
                                            planned = true;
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
) -> Vec<FirewallNftRulePlan> {
    let protocols = match rule.protocol {
        FirewallProtocol::Tcp => vec![FirewallProtocol::Tcp],
        FirewallProtocol::Udp => vec![FirewallProtocol::Udp],
        FirewallProtocol::Both => vec![FirewallProtocol::Tcp, FirewallProtocol::Udp],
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
                argv.push("daddr".to_string());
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
                argv.push("daddr".to_string());
                argv.push(cidr.to_string());
            }
            FirewallEndpoint::Hostname(_) => {
                // Should not happen as Hostname is handled as Pending
                continue;
            }
        }

        // Protocol and Port
        let proto_name = match proto {
            FirewallProtocol::Tcp => "tcp",
            FirewallProtocol::Udp => "udp",
            FirewallProtocol::Both => unreachable!(),
        };

        match &rule.port {
            FirewallPortSpec::Any => {
                argv.push("meta".to_string());
                argv.push("l4proto".to_string());
                argv.push(proto_name.to_string());
            }
            FirewallPortSpec::Single(port) => {
                argv.push(proto_name.to_string());
                argv.push("dport".to_string());
                argv.push(port.to_string());
            }
            FirewallPortSpec::Range { start, end } => {
                argv.push(proto_name.to_string());
                argv.push("dport".to_string());
                argv.push(format!("{}-{}", start, end));
            }
        }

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
mod tests {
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
    fn test_inbound_rule_unsupported() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.direction = FirewallDirection::Inbound;

        let (plan, statuses) = plan_firewall(&[rule], &[]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Unsupported);

        let chain = plan
            .chains
            .iter()
            .find(|c| c.name == "global_output")
            .unwrap();
        assert!(chain.rules.is_empty());
    }

    #[test]
    fn test_hostname_rule_pending() {
        let mut rule = make_test_rule(FirewallTarget::Global);
        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());

        let (plan, statuses) = plan_firewall(&[rule], &[]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].state, FirewallRuleState::Pending);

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
}
