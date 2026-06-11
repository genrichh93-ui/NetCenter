use netcenter_core::{FirewallRuleStatus, FirewallStatus};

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
    }
}
