use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use netcenter_core::{
    AppIdentity, ApplicationSnapshot, FirewallAction, FirewallDirection, FirewallEndpoint,
    FirewallPortSpec, FirewallProtocol, FirewallRule, FirewallRuleState, FirewallStatus,
    FirewallTarget, aggregate_firewall_events, firewall_rule_id, parse_firewall_endpoint,
    parse_firewall_port, validate_firewall_rule,
};

const EVENT_AGGREGATION_WINDOW_SECS: u64 = 5;

use crate::client::NetCenterManagerProxy;

pub(crate) async fn run_firewall_command(
    command: crate::cli::FirewallCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let proxy = crate::client::proxy().await?;
    match command {
        crate::cli::FirewallCommand::List => {
            print_rules(&firewall_rules(&proxy).await?);
        }
        crate::cli::FirewallCommand::Status => {
            print_status(&firewall_status(&proxy).await?);
        }
        crate::cli::FirewallCommand::Events { raw } => {
            let json = proxy.get_firewall_events().await?;
            let events: Vec<netcenter_core::FirewallEvent> = serde_json::from_str(&json)?;
            let rules_json = proxy.get_firewall_rules().await?;
            let rules: Vec<netcenter_core::FirewallRule> = serde_json::from_str(&rules_json)?;
            print_events(&events, &rules, raw);
        }
        crate::cli::FirewallCommand::Backend { mode } => match mode.as_deref() {
            None => {
                let current = proxy.get_firewall_backend_mode().await?;
                println!("Firewall backend: {current}");
            }
            Some(mode) => {
                if proxy.set_firewall_backend_mode(mode).await? {
                    println!("Firewall backend set to {mode}.");
                }
            }
        },
        crate::cli::FirewallCommand::EnableEnforcement => {
            set_enforcement(&proxy, true).await?;
        }
        crate::cli::FirewallCommand::DisableEnforcement => {
            set_enforcement(&proxy, false).await?;
        }
        crate::cli::FirewallCommand::Add {
            target,
            app,
            action,
            direction,
            protocol,
            host,
            port,
            description,
            priority,
        } => {
            let applications = current_applications(&proxy).await.unwrap_or_default();
            let target = resolve_firewall_target(&target, app.as_deref(), &applications)?;
            let rule = build_firewall_rule(FirewallRuleInput {
                target,
                action: &action,
                direction: &direction,
                protocol: &protocol,
                host: &host,
                port: &port,
                description,
                priority,
            })?;
            let rule_json = serde_json::to_string(&rule)?;
            proxy.set_firewall_rule(&rule_json).await?;
            println!("Saved firewall rule: {}", rule.id);
        }
        crate::cli::FirewallCommand::Remove { rule_id } => {
            if proxy.remove_firewall_rule(&rule_id).await? {
                println!("Removed firewall rule: {rule_id}");
            } else {
                println!("Firewall rule not found: {rule_id}");
            }
        }
        crate::cli::FirewallCommand::Enable { rule_id } => {
            if proxy.set_firewall_rule_enabled(&rule_id, true).await? {
                println!("Enabled firewall rule: {rule_id}");
            } else {
                println!("Firewall rule not found: {rule_id}");
            }
        }
        crate::cli::FirewallCommand::Disable { rule_id } => {
            if proxy.set_firewall_rule_enabled(&rule_id, false).await? {
                println!("Disabled firewall rule: {rule_id}");
            } else {
                println!("Firewall rule not found: {rule_id}");
            }
        }
        crate::cli::FirewallCommand::Preview => {
            let rules = firewall_rules(&proxy).await?;
            let status = firewall_status(&proxy).await?;
            print_status(&status);
            println!();
            print_rules(&rules);
        }
    }
    Ok(())
}

async fn firewall_rules(
    proxy: &NetCenterManagerProxy<'_>,
) -> Result<Vec<FirewallRule>, Box<dyn std::error::Error>> {
    let json = proxy.get_firewall_rules().await?;
    Ok(serde_json::from_str(&json)?)
}

async fn firewall_status(
    proxy: &NetCenterManagerProxy<'_>,
) -> Result<FirewallStatus, Box<dyn std::error::Error>> {
    let json = proxy.get_firewall_status().await?;
    Ok(serde_json::from_str(&json)?)
}

async fn current_applications(
    proxy: &NetCenterManagerProxy<'_>,
) -> Result<Vec<ApplicationSnapshot>, String> {
    let json = proxy
        .get_applications()
        .await
        .map_err(|error| error.to_string())?;
    serde_json::from_str(&json).map_err(|error| error.to_string())
}

pub(crate) struct FirewallRuleInput<'a> {
    pub(crate) target: FirewallTarget,
    pub(crate) action: &'a str,
    pub(crate) direction: &'a str,
    pub(crate) protocol: &'a str,
    pub(crate) host: &'a str,
    pub(crate) port: &'a str,
    pub(crate) description: Option<String>,
    pub(crate) priority: u32,
}

pub(crate) fn build_firewall_rule(input: FirewallRuleInput<'_>) -> Result<FirewallRule, String> {
    let target = input.target;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string();
    let rule = FirewallRule {
        id: firewall_rule_id(&target, &nonce),
        target,
        direction: parse_direction(input.direction)?,
        action: parse_action(input.action)?,
        protocol: parse_protocol(input.protocol)?,
        endpoint: parse_firewall_endpoint(input.host)?,
        port: parse_firewall_port(input.port)?,
        priority: input.priority,
        enabled: true,
        description: input.description.filter(|value| !value.trim().is_empty()),
    };
    validate_firewall_rule(&rule)?;
    Ok(rule)
}

pub(crate) fn resolve_firewall_target(
    target: &str,
    app: Option<&str>,
    applications: &[ApplicationSnapshot],
) -> Result<FirewallTarget, String> {
    if let Some(app) = app {
        if target != "global" {
            return Err("Use either --target or --app, not both.".to_string());
        }
        if let Ok(identity) = AppIdentity::from_str(app) {
            return Ok(FirewallTarget::Application(identity));
        }
        let query = app.trim().to_lowercase();
        let matches = applications
            .iter()
            .filter(|snapshot| snapshot.display_name.to_lowercase() == query)
            .collect::<Vec<_>>();
        return match matches.as_slice() {
            [snapshot] => Ok(FirewallTarget::Application(snapshot.identity.clone())),
            [] => Err(format!(
                "Could not resolve app '{app}'. Use `netcenterctl applications` and pass an AppIdentity such as desktop://... or an exact display name."
            )),
            _ => Err(format!(
                "App name '{app}' is ambiguous. Pass an AppIdentity such as desktop://... instead."
            )),
        };
    }

    if target == "global" {
        return Ok(FirewallTarget::Global);
    }
    AppIdentity::from_str(target).map(FirewallTarget::Application)
}

pub(crate) fn parse_action(input: &str) -> Result<FirewallAction, String> {
    match input.trim().to_ascii_lowercase().as_str() {
        "allow" => Ok(FirewallAction::Allow),
        "block" | "deny" | "drop" => Ok(FirewallAction::Block),
        _ => Err("Action must be one of: allow, block.".to_string()),
    }
}

pub(crate) fn parse_direction(input: &str) -> Result<FirewallDirection, String> {
    match input.trim().to_ascii_lowercase().as_str() {
        "out" | "outbound" => Ok(FirewallDirection::Outbound),
        "in" | "inbound" => Ok(FirewallDirection::Inbound),
        "both" => Ok(FirewallDirection::Both),
        _ => Err("Direction must be one of: outbound, inbound, both.".to_string()),
    }
}

pub(crate) fn parse_protocol(input: &str) -> Result<FirewallProtocol, String> {
    match input.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(FirewallProtocol::Tcp),
        "udp" => Ok(FirewallProtocol::Udp),
        "both" | "tcpudp" | "tcp/udp" => Ok(FirewallProtocol::Both),
        "icmp" | "icmpv4" => Ok(FirewallProtocol::Icmp),
        "icmpv6" | "ipv6-icmp" => Ok(FirewallProtocol::Icmpv6),
        "any" | "all" => Ok(FirewallProtocol::Any),
        _ => Err("Protocol must be one of: tcp, udp, both, icmp, icmpv6, any.".to_string()),
    }
}

fn print_rules(rules: &[FirewallRule]) {
    if rules.is_empty() {
        println!("No firewall rules.");
        return;
    }

    for rule in rules {
        println!(
            "{} [{}] {} {} {} {} {} priority {}",
            rule.id,
            if rule.enabled { "enabled" } else { "disabled" },
            target_label(&rule.target),
            action_label(rule.action),
            direction_label(rule.direction),
            protocol_label(rule.protocol),
            endpoint_and_port_label(&rule.endpoint, &rule.port),
            rule.priority
        );
    }
}

async fn set_enforcement(
    proxy: &NetCenterManagerProxy<'_>,
    enabled: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if proxy.set_firewall_enforcement_enabled(enabled).await? {
        println!(
            "Firewall enforcement {}.",
            if enabled { "enabled" } else { "disabled" }
        );
    } else {
        return Err("Failed to change firewall enforcement state.".into());
    }
    let status = firewall_status(proxy).await?;
    print_status(&status);
    Ok(())
}

fn print_status(status: &FirewallStatus) {
    println!("Backend: {}", status.backend);
    println!(
        "Enforcement: {}",
        if status.enforcement_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!("Active: {}", if status.active { "yes" } else { "no" });
    if let Some(message) = &status.message {
        println!("Message: {message}");
    }
    if status.rule_statuses.is_empty() {
        println!("Rules: 0");
    } else {
        println!("Rules:");
        for rule in &status.rule_statuses {
            let message = rule.message.as_deref().unwrap_or("");
            if message.is_empty() {
                println!("  {}: {}", rule.rule_id, state_label(rule.state));
            } else {
                println!(
                    "  {}: {} ({message})",
                    rule.rule_id,
                    state_label(rule.state)
                );
            }
        }
    }
}

fn print_events(
    events: &[netcenter_core::FirewallEvent],
    rules: &[netcenter_core::FirewallRule],
    raw: bool,
) {
    let display_events = if raw {
        events.to_vec()
    } else {
        let visible: Vec<_> = events
            .iter()
            .filter(|event| event.rule_id != "bpf:0")
            .cloned()
            .collect();
        aggregate_firewall_events(&visible, EVENT_AGGREGATION_WINDOW_SECS)
    };

    if display_events.is_empty() {
        println!("No firewall events recorded yet.");
        return;
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    for event in &display_events {
        let description = rules
            .iter()
            .find(|rule| rule.id == event.rule_id)
            .map(|rule| {
                format!(
                    "{} {} {} {}",
                    target_label(&rule.target),
                    action_label(rule.action),
                    direction_label(rule.direction),
                    protocol_label(rule.protocol)
                )
            })
            .unwrap_or_else(|| format!("rule {}", event.rule_id));
        let timestamp = if raw {
            event.timestamp.to_string()
        } else {
            format_event_age(now, event.timestamp)
        };
        match &event.reason {
            Some(reason) => println!(
                "[{}] {}: +{} packets / +{} bytes ({}, {})",
                timestamp,
                description,
                event.packets_delta,
                event.bytes_delta,
                event.rule_id,
                reason
            ),
            None => println!(
                "[{}] {}: +{} packets / +{} bytes ({})",
                timestamp, description, event.packets_delta, event.bytes_delta, event.rule_id
            ),
        }
    }
}

fn format_event_age(now: u64, timestamp: u64) -> String {
    let age = now.saturating_sub(timestamp);
    match age {
        0..=4 => "just now".to_string(),
        5..=59 => format!("{age}s ago"),
        60..=3599 => format!("{}m ago", age / 60),
        3600..=86_399 => format!("{}h ago", age / 3600),
        _ => format!("{}d ago", age / 86_400),
    }
}

fn target_label(target: &FirewallTarget) -> String {
    match target {
        FirewallTarget::Global => "global".to_string(),
        FirewallTarget::Application(identity) => identity.to_string(),
    }
}

fn action_label(action: FirewallAction) -> &'static str {
    match action {
        FirewallAction::Allow => "allow",
        FirewallAction::Block => "block",
    }
}

fn direction_label(direction: FirewallDirection) -> &'static str {
    match direction {
        FirewallDirection::Outbound => "outbound",
        FirewallDirection::Inbound => "inbound",
        FirewallDirection::Both => "both",
    }
}

fn protocol_label(protocol: FirewallProtocol) -> &'static str {
    match protocol {
        FirewallProtocol::Tcp => "tcp",
        FirewallProtocol::Udp => "udp",
        FirewallProtocol::Both => "tcp/udp",
        FirewallProtocol::Icmp => "icmp",
        FirewallProtocol::Icmpv6 => "icmpv6",
        FirewallProtocol::Any => "any",
    }
}

fn endpoint_and_port_label(endpoint: &FirewallEndpoint, port: &FirewallPortSpec) -> String {
    match port {
        FirewallPortSpec::Any => format!("to {endpoint}"),
        FirewallPortSpec::Single(port) => format!("to {endpoint}:{port}"),
        FirewallPortSpec::Range { start, end } => format!("to {endpoint}:{start}-{end}"),
    }
}

fn state_label(state: FirewallRuleState) -> &'static str {
    match state {
        FirewallRuleState::Armed => "armed",
        FirewallRuleState::Inactive => "inactive",
        FirewallRuleState::Active => "active",
        FirewallRuleState::Pending => "pending",
        FirewallRuleState::Failed => "failed",
        FirewallRuleState::Degraded => "degraded",
        FirewallRuleState::Unsupported => "unsupported",
        FirewallRuleState::Stale => "stale",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_snapshot(identity: AppIdentity, display_name: &str) -> ApplicationSnapshot {
        ApplicationSnapshot {
            identity,
            display_name: display_name.to_string(),
            icon_name: None,
            primary_exe_path: String::new(),
            uid: 1000,
            cgroup_path: String::new(),
            pids: vec![],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: vec![],
            state: netcenter_core::RuleState::Inactive,
            error_message: None,
            processes: vec![],
        }
    }

    #[test]
    fn parses_firewall_cli_enums() {
        assert_eq!(parse_action("drop").unwrap(), FirewallAction::Block);
        assert_eq!(parse_direction("in").unwrap(), FirewallDirection::Inbound);
        assert_eq!(parse_protocol("tcp/udp").unwrap(), FirewallProtocol::Both);
        assert_eq!(parse_protocol("any").unwrap(), FirewallProtocol::Any);
        assert!(parse_protocol("sctp").is_err());
    }

    #[test]
    fn resolves_global_and_app_targets() {
        let apps = vec![app_snapshot(
            AppIdentity::DesktopId("google-chrome".to_string()),
            "Google Chrome",
        )];

        assert_eq!(
            resolve_firewall_target("global", None, &apps).unwrap(),
            FirewallTarget::Global
        );
        assert_eq!(
            resolve_firewall_target("global", Some("Google Chrome"), &apps).unwrap(),
            FirewallTarget::Application(AppIdentity::DesktopId("google-chrome".to_string()))
        );
        assert_eq!(
            resolve_firewall_target("desktop://steam", None, &apps).unwrap(),
            FirewallTarget::Application(AppIdentity::DesktopId("steam".to_string()))
        );
    }

    #[test]
    fn builds_and_validates_rule_from_cli_input() {
        let rule = build_firewall_rule(FirewallRuleInput {
            target: FirewallTarget::Global,
            action: "block",
            direction: "outbound",
            protocol: "udp",
            host: "8.8.8.8",
            port: "53",
            description: Some("DNS test".to_string()),
            priority: 10,
        })
        .unwrap();

        assert_eq!(rule.action, FirewallAction::Block);
        assert_eq!(rule.protocol, FirewallProtocol::Udp);
        assert_eq!(rule.endpoint, parse_firewall_endpoint("8.8.8.8").unwrap());
        assert_eq!(rule.port, FirewallPortSpec::Single(53));
        assert!(rule.id.starts_with("global-"));
    }

    #[test]
    fn rejects_port_for_icmp() {
        let result = build_firewall_rule(FirewallRuleInput {
            target: FirewallTarget::Global,
            action: "block",
            direction: "outbound",
            protocol: "icmp",
            host: "8.8.8.8",
            port: "53",
            description: None,
            priority: 10,
        });

        assert!(result.unwrap_err().contains("Ports can only be specified"));
    }

    #[test]
    fn formats_event_age_for_humans() {
        assert_eq!(format_event_age(100, 100), "just now");
        assert_eq!(format_event_age(100, 91), "9s ago");
        assert_eq!(format_event_age(500, 380), "2m ago");
        assert_eq!(format_event_age(10_000, 1_000), "2h ago");
        assert_eq!(format_event_age(100, 200), "just now");
    }
}
