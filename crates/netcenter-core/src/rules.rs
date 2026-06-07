use serde::{Deserialize, Serialize};
use std::fmt;

use super::applications::{AppIdentity, ProcessGroupId};

/// Direction of network traffic.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum Direction {
    Upload,
    Download,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Upload => write!(f, "Upload"),
            Direction::Download => write!(f, "Download"),
        }
    }
}

/// Targeted entity for a specific limit rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum RuleTarget {
    Global,
    Application(AppIdentity),
    ProcessGroup(ProcessGroupId),
}

/// Limit mode configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum LimitMode {
    Unlimited,
    Rate {
        bytes_per_second: u64,
        burst_bytes: Option<u64>,
    },
}

/// Active status of a network rule in the kernel.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum RuleState {
    Inactive,
    Active,
    Pending,
    Failed,
    Degraded,
    Unsupported,
    Stale,
}

/// Description of the bandwidth shaping precision/level.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum TrafficSemantics {
    Exact,
    BestEffort,
    AccountingOnly,
}

/// Complete configuration for a limit rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Rule {
    pub id: String,
    pub target: RuleTarget,
    pub direction: Direction,
    pub limit: LimitMode,
    pub priority: u32,
    pub enabled: bool,
}
