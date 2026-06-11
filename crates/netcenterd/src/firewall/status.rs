use netcenter_core::{FirewallRuleStatus, FirewallStatus};

pub fn build_firewall_status(
    enforcement_enabled: bool,
    rule_statuses: Vec<FirewallRuleStatus>,
) -> FirewallStatus {
    FirewallStatus {
        enforcement_supported: false,
        enforcement_enabled,
        active: false,
        backend: "not implemented".to_string(),
        rule_statuses,
        message: Some("Firewall enforcement is not implemented yet.".to_string()),
    }
}
