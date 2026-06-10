use serde::{Deserialize, Serialize};
use std::fmt;

use super::RuleState;

/// Identifies an application robustly across restarts and environments.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum AppIdentity {
    /// Desktop Application ID (e.g. `org.gnome.Nautilus` or `firefox`)
    DesktopId(String),
    /// systemd user scope or service unit name
    SystemdScope(String),
    /// Absolute cgroup path
    CgroupPath(String),
    /// Absolute path to primary executable
    ExePath(String),
    /// Fallback normalized process-tree command/name
    ProcessName(String),
}

impl fmt::Display for AppIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppIdentity::DesktopId(id) => write!(f, "desktop://{}", id),
            AppIdentity::SystemdScope(scope) => write!(f, "systemd://{}", scope),
            AppIdentity::CgroupPath(path) => write!(f, "cgroup:{}", path),
            AppIdentity::ExePath(path) => write!(f, "exe:{}", path),
            AppIdentity::ProcessName(name) => write!(f, "proc:{}", name),
        }
    }
}

impl std::str::FromStr for AppIdentity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Some(id) = non_empty_suffix(s, "desktop://")? {
            Ok(AppIdentity::DesktopId(id.to_string()))
        } else if let Some(scope) = non_empty_suffix(s, "systemd://")? {
            Ok(AppIdentity::SystemdScope(scope.to_string()))
        } else if let Some(path) = non_empty_suffix(s, "cgroup:")? {
            Ok(AppIdentity::CgroupPath(path.to_string()))
        } else if let Some(path) = non_empty_suffix(s, "exe:")? {
            Ok(AppIdentity::ExePath(path.to_string()))
        } else if let Some(name) = non_empty_suffix(s, "proc:")? {
            Ok(AppIdentity::ProcessName(name.to_string()))
        } else {
            Err(format!("Invalid AppIdentity format: {}", s))
        }
    }
}

fn non_empty_suffix<'a>(value: &'a str, prefix: &str) -> Result<Option<&'a str>, String> {
    let Some(suffix) = value.strip_prefix(prefix) else {
        return Ok(None);
    };
    if suffix.is_empty() {
        return Err(format!("AppIdentity value for '{prefix}' cannot be empty"));
    }
    Ok(Some(suffix))
}

/// Identifier for a group of related processes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ProcessGroupId(pub String);

/// Snapshot of an application's resource and traffic state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplicationSnapshot {
    pub identity: AppIdentity,
    pub display_name: String,
    pub icon_name: Option<String>,
    pub primary_exe_path: String,
    pub uid: u32,
    pub cgroup_path: String,
    pub pids: Vec<u32>,
    pub upload_bytes_total: u64,
    pub download_bytes_total: u64,
    pub upload_rate_bps: u64,
    pub download_rate_bps: u64,
    pub matched_rule_ids: Vec<String>,
    pub state: RuleState,
    pub error_message: Option<String>,
    pub processes: Vec<ProcessSnapshot>,
}

/// Process-level details attached to an application snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe_path: String,
    #[serde(default)]
    pub cgroup_path: String,
    pub network_active: bool,
    #[serde(default)]
    pub upload_bytes_total: u64,
    #[serde(default)]
    pub download_bytes_total: u64,
    #[serde(default)]
    pub upload_rate_bps: u64,
    #[serde(default)]
    pub download_rate_bps: u64,
}
