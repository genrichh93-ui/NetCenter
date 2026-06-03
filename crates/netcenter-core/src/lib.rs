use serde::{Deserialize, Serialize};
use std::fmt;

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

/// Identifier for a group of related processes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ProcessGroupId(pub String);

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

/// Read-only host diagnostics relevant to NetCenter traffic shaping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceDiagnostics {
    pub default_interface: Option<String>,
    pub root_cake_qdisc: DiagnosticState,
    pub ifb_device: DiagnosticState,
    pub ingress_qdisc: DiagnosticState,
    pub netcenter_redirect_filter: DiagnosticState,
    pub ifb_cake_qdisc: DiagnosticState,
}

/// Result of one read-only diagnostic probe.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DiagnosticState {
    Ok,
    Missing,
    Warning(String),
    Error(String),
}

impl DiagnosticState {
    pub fn activity_label(&self) -> &'static str {
        match self {
            DiagnosticState::Ok => "active",
            DiagnosticState::Missing => "inactive",
            DiagnosticState::Warning(_) => "warning",
            DiagnosticState::Error(_) => "error",
        }
    }
}

impl ServiceDiagnostics {
    pub fn traffic_shaping_summary(
        diagnostics: Option<&Self>,
        fallback_interface: &str,
        download_rule_enabled: bool,
        upload_rule_enabled: bool,
    ) -> String {
        let mut parts = Vec::new();

        let interface = diagnostics
            .and_then(|diagnostics| diagnostics.default_interface.as_deref())
            .unwrap_or(fallback_interface);
        if interface.is_empty() {
            parts.push("No default interface".to_string());
        } else {
            parts.push(interface.to_string());
        }

        if upload_rule_enabled {
            let label = diagnostics
                .map(|diagnostics| diagnostics.root_cake_qdisc.activity_label())
                .unwrap_or("unknown");
            parts.push(format!("Upload {label}"));
        } else {
            parts.push("Upload idle".to_string());
        }

        if download_rule_enabled {
            let label = diagnostics
                .map(Self::download_activity_label)
                .unwrap_or("unknown");
            parts.push(format!("Download {label}"));
        } else {
            parts.push("Download idle".to_string());
        }

        parts.join(" • ")
    }

    pub fn download_activity_label(&self) -> &'static str {
        if matches!(
            self.ifb_device,
            DiagnosticState::Warning(_) | DiagnosticState::Error(_)
        ) || matches!(
            self.ingress_qdisc,
            DiagnosticState::Warning(_) | DiagnosticState::Error(_)
        ) || matches!(
            self.netcenter_redirect_filter,
            DiagnosticState::Warning(_) | DiagnosticState::Error(_)
        ) || matches!(
            self.ifb_cake_qdisc,
            DiagnosticState::Warning(_) | DiagnosticState::Error(_)
        ) {
            return "warning";
        }

        if matches!(self.ifb_device, DiagnosticState::Ok)
            && matches!(self.ingress_qdisc, DiagnosticState::Ok)
            && matches!(self.netcenter_redirect_filter, DiagnosticState::Ok)
            && matches!(self.ifb_cake_qdisc, DiagnosticState::Ok)
        {
            "active"
        } else {
            "inactive"
        }
    }
}

/// Parses `tc qdisc show dev <iface>` output to determine root CAKE qdisc state.
pub fn root_cake_qdisc_state(output: &str) -> DiagnosticState {
    if output
        .lines()
        .any(|line| line.contains("qdisc cake ") && line.contains(" root "))
    {
        DiagnosticState::Ok
    } else {
        DiagnosticState::Missing
    }
}

/// Parses `tc qdisc show dev <iface>` output to determine ingress qdisc state.
pub fn ingress_qdisc_state(output: &str) -> DiagnosticState {
    if output.lines().any(|line| line.contains(" ingress ")) {
        DiagnosticState::Ok
    } else {
        DiagnosticState::Missing
    }
}

/// Parses `tc filter show dev <iface> parent ffff:` output to determine
/// whether the NetCenter IFB redirect filter is present.
pub fn netcenter_redirect_filter_state(
    output: &str,
    filter_pref: &str,
    ifb_name: &str,
) -> DiagnosticState {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return DiagnosticState::Missing;
    }

    let redirect_count = trimmed
        .lines()
        .filter(|line| line.contains("mirred") && line.contains(ifb_name))
        .count();

    if redirect_count == 0 || !trimmed.contains(filter_pref) {
        return DiagnosticState::Warning("unmanaged ingress filters present".to_string());
    }

    if redirect_count > 1 {
        DiagnosticState::Warning("multiple NetCenter redirect filters present".to_string())
    } else {
        DiagnosticState::Ok
    }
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

/// Parses a human-readable bandwidth string into bytes per second.
/// Supported units:
/// - `B/s` or no unit
/// - `KB/s`, `MB/s`, `GB/s` (decimal, 1000-based)
/// - `KiB/s`, `MiB/s`, `GiB/s` (binary, 1024-based)
/// - `Kibit/s`, `Mibit/s` (bits, 1024-based / 8)
pub fn parse_bandwidth(input: &str) -> Result<u64, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("Empty bandwidth string".to_string());
    }

    // Find the boundary between digits/points and characters
    let mut num_end = 0;
    let chars: Vec<char> = input.chars().collect();
    while num_end < chars.len() && (chars[num_end].is_ascii_digit() || chars[num_end] == '.') {
        num_end += 1;
    }

    if num_end == 0 {
        return Err(format!("No numeric value found in '{}'", input));
    }

    let num_str = &input[..num_end];
    let unit_str = input[num_end..].trim();

    let value: f64 = num_str
        .parse()
        .map_err(|e| format!("Failed to parse numeric part '{}': {}", num_str, e))?;

    if value < 0.0 {
        return Err("Bandwidth cannot be negative".to_string());
    }

    let multiplier = match unit_str.to_lowercase().as_str() {
        "" | "b/s" | "b" => 1.0,
        "kb/s" | "kb" => 1000.0,
        "mb/s" | "mb" => 1_000_000.0,
        "gb/s" | "gb" => 1_000_000_000.0,
        "kib/s" | "kib" => 1024.0,
        "mib/s" | "mib" => 1024.0 * 1024.0,
        "gib/s" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "kbit/s" | "kbps" | "kbit" => 1000.0 / 8.0,
        "mbit/s" | "mbps" | "mbit" => 1_000_000.0 / 8.0,
        "kibit/s" => 1024.0 / 8.0,
        "mibit/s" => (1024.0 * 1024.0) / 8.0,
        _ => return Err(format!("Unknown unit '{}'", unit_str)),
    };

    Ok((value * multiplier).round() as u64)
}

/// Formats bandwidth in bytes per second to a clean human-readable binary unit.
pub fn format_bandwidth(bytes_per_second: u64) -> String {
    let bytes = bytes_per_second as f64;
    if bytes < 1024.0 {
        format!("{} B/s", bytes_per_second)
    } else if bytes < 1024.0 * 1024.0 {
        format!("{:.1} KiB/s", bytes / 1024.0)
    } else if bytes < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MiB/s", bytes / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GiB/s", bytes / (1024.0 * 1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bandwidth() {
        assert_eq!(parse_bandwidth("128").unwrap(), 128);
        assert_eq!(parse_bandwidth("1.5 KB/s").unwrap(), 1500);
        assert_eq!(parse_bandwidth("10 MB/s").unwrap(), 10_000_000);
        assert_eq!(parse_bandwidth("1 KiB/s").unwrap(), 1024);
        assert_eq!(parse_bandwidth("1 MiB/s").unwrap(), 1_048_576);
        assert_eq!(parse_bandwidth("8 Kibit/s").unwrap(), 1024);
        assert_eq!(parse_bandwidth("8 Mibit/s").unwrap(), 1_048_576);
        assert_eq!(parse_bandwidth(" 512   KiB/s ").unwrap(), 512 * 1024);
    }

    #[test]
    fn test_parse_invalid() {
        assert!(parse_bandwidth("").is_err());
        assert!(parse_bandwidth("abc").is_err());
        assert!(parse_bandwidth("-10 KiB/s").is_err());
        assert!(parse_bandwidth("10 unknown").is_err());
    }

    #[test]
    fn test_format_bandwidth() {
        assert_eq!(format_bandwidth(500), "500 B/s");
        assert_eq!(format_bandwidth(1024), "1.0 KiB/s");
        assert_eq!(format_bandwidth(1536), "1.5 KiB/s");
        assert_eq!(format_bandwidth(1_048_576), "1.0 MiB/s");
    }

    #[test]
    fn process_snapshot_accepts_legacy_json_without_traffic_fields() {
        let snapshot: ProcessSnapshot = serde_json::from_str(
            r#"{
                "pid": 42,
                "parent_pid": null,
                "name": "example",
                "exe_path": "/usr/bin/example",
                "network_active": true
            }"#,
        )
        .unwrap();
        assert_eq!(snapshot.upload_rate_bps, 0);
        assert_eq!(snapshot.download_rate_bps, 0);
    }

    fn diagnostics(state: DiagnosticState) -> ServiceDiagnostics {
        ServiceDiagnostics {
            default_interface: Some("wlan0".to_string()),
            root_cake_qdisc: state.clone(),
            ifb_device: state.clone(),
            ingress_qdisc: state.clone(),
            netcenter_redirect_filter: state.clone(),
            ifb_cake_qdisc: state,
        }
    }

    #[test]
    fn summarizes_active_upload_and_download_diagnostics() {
        assert_eq!(
            ServiceDiagnostics::traffic_shaping_summary(
                Some(&diagnostics(DiagnosticState::Ok)),
                "eth0",
                true,
                true
            ),
            "wlan0 • Upload active • Download active"
        );
    }

    #[test]
    fn summarizes_idle_rules_without_reporting_missing_qdiscs_as_errors() {
        assert_eq!(
            ServiceDiagnostics::traffic_shaping_summary(
                Some(&diagnostics(DiagnosticState::Missing)),
                "eth0",
                false,
                false
            ),
            "wlan0 • Upload idle • Download idle"
        );
    }

    #[test]
    fn summarizes_without_diagnostics_using_known_interface() {
        assert_eq!(
            ServiceDiagnostics::traffic_shaping_summary(None, "wlan0", true, true),
            "wlan0 • Upload unknown • Download unknown"
        );
    }

    #[test]
    fn summarizes_download_warning_when_rule_is_enabled() {
        assert_eq!(
            ServiceDiagnostics::traffic_shaping_summary(
                Some(&diagnostics(DiagnosticState::Warning(
                    "unmanaged ingress filters present".to_string()
                ))),
                "eth0",
                true,
                true
            ),
            "wlan0 • Upload warning • Download warning"
        );
    }

    #[test]
    fn detects_root_cake_qdisc_in_tc_output() {
        assert_eq!(
            root_cake_qdisc_state("qdisc cake 8001: root refcnt 2 bandwidth 25Mbit"),
            DiagnosticState::Ok
        );
        assert_eq!(
            root_cake_qdisc_state("qdisc fq_codel 0: root refcnt 2 limit 10240p"),
            DiagnosticState::Missing
        );
    }

    #[test]
    fn detects_ingress_qdisc_in_tc_output() {
        assert_eq!(
            ingress_qdisc_state("qdisc ingress ffff: parent ffff:fff1 ----------------"),
            DiagnosticState::Ok
        );
        assert_eq!(
            ingress_qdisc_state("qdisc cake 8001: root refcnt 2"),
            DiagnosticState::Missing
        );
    }

    #[test]
    fn classifies_redirect_filter() {
        assert_eq!(
            netcenter_redirect_filter_state("", "49152", "ifb-netcenter"),
            DiagnosticState::Missing
        );
        assert_eq!(
            netcenter_redirect_filter_state(
                "filter protocol all pref 49152 u32 chain 0\n\
                 filter protocol all pref 49152 u32 chain 0 fh 800: ht divisor 1\n\
                 filter protocol all pref 49152 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 not_in_hw\n\
                 \taction order 1: mirred (Egress Redirect to device ifb-netcenter)",
                "49152",
                "ifb-netcenter"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            netcenter_redirect_filter_state(
                "filter protocol ip pref 1 bpf chain 0",
                "49152",
                "ifb-netcenter"
            ),
            DiagnosticState::Warning("unmanaged ingress filters present".to_string())
        );
    }

    #[test]
    fn detects_multiple_netcenter_redirect_filters() {
        assert_eq!(
            netcenter_redirect_filter_state(
                "filter protocol all pref 49152 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 not_in_hw\n\
                 \taction order 1: mirred (Egress Redirect to device ifb-netcenter) stolen\n\
                 filter protocol all pref 49152 u32 chain 0 fh 800::801 order 2048 key ht 800 bkt 0 not_in_hw\n\
                 \taction order 1: mirred (Egress Redirect to device ifb-netcenter) stolen",
                "49152",
                "ifb-netcenter"
            ),
            DiagnosticState::Warning("multiple NetCenter redirect filters present".to_string())
        );
    }
}
