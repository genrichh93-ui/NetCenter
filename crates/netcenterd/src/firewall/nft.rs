use netcenter_core::{FirewallRuleStatus, FirewallTarget};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallNftRulePlan {
    pub rule_id: String,
    pub target: FirewallTarget,
    pub chain: String,
    pub argv: Vec<String>,
    pub status: FirewallRuleStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallChainPlan {
    pub name: String,
    pub rules: Vec<FirewallNftRulePlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallNftPlan {
    pub table: String,
    pub chains: Vec<FirewallChainPlan>,
}
