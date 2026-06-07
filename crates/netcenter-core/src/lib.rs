use serde::{Deserialize, Serialize};
use std::fmt;
use std::process::Command;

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

/// Parses `tc qdisc show dev <iface>` output to determine whether the
/// NetCenter application-upload HTB root qdisc is present.
pub fn app_upload_htb_qdisc_state(output: &str, qdisc_handle: &str) -> DiagnosticState {
    htb_qdisc_state(
        output,
        qdisc_handle,
        "unmanaged root qdisc present; application upload shaping is not active",
    )
}

/// Parses `tc qdisc show dev <iface>` output to determine whether the
/// NetCenter application-download HTB root qdisc is present.
pub fn app_download_htb_qdisc_state(output: &str, qdisc_handle: &str) -> DiagnosticState {
    htb_qdisc_state(
        output,
        qdisc_handle,
        "unmanaged root qdisc present; application download shaping is not active",
    )
}

fn htb_qdisc_state(output: &str, qdisc_handle: &str, unmanaged_message: &str) -> DiagnosticState {
    if output.lines().any(|line| {
        line.contains("qdisc htb") && line.contains(qdisc_handle) && line.contains(" root")
    }) {
        return DiagnosticState::Ok;
    }

    if output
        .lines()
        .any(|line| line.contains(" root ") && !line.contains(" noqueue "))
    {
        DiagnosticState::Warning(unmanaged_message.to_string())
    } else {
        DiagnosticState::Missing
    }
}

/// Parses `tc filter show dev <iface> parent <app-qdisc>` output to determine
/// whether the NetCenter application-upload fw filter is present.
pub fn app_upload_fw_filter_state(
    output: &str,
    filter_pref: &str,
    mark_prefix: &str,
    class_major: &str,
) -> DiagnosticState {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return DiagnosticState::Missing;
    }

    let matching_filter_count = trimmed
        .lines()
        .filter(|line| {
            line.contains(filter_pref)
                && line.contains("handle")
                && line.contains(mark_prefix)
                && line.contains("classid")
                && line.contains(class_major)
        })
        .count();

    if matching_filter_count == 0 {
        return DiagnosticState::Warning(
            "unmanaged application upload filters present".to_string(),
        );
    }

    DiagnosticState::Ok
}

/// Parses `tc filter show dev <ifb> parent <app-download-qdisc>` output to
/// determine whether NetCenter application-download flower filters are present.
pub fn app_download_flower_filter_state(
    output: &str,
    filter_prefs: &[&str],
    class_major: &str,
) -> DiagnosticState {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return DiagnosticState::Missing;
    }

    let matching_filter_count = trimmed
        .lines()
        .filter(|line| {
            filter_prefs
                .iter()
                .any(|filter_pref| line_has_token_after(line, "pref", filter_pref))
                && line.contains("flower")
                && line.contains("classid")
                && line.contains(class_major)
        })
        .count();

    if matching_filter_count == 0 {
        return DiagnosticState::Warning(
            "unmanaged application download filters present".to_string(),
        );
    }

    DiagnosticState::Ok
}

/// Parses `tc class show dev <iface>` output to determine whether the
/// NetCenter application-upload HTB classes are present.
pub fn app_upload_class_state(output: &str, class_major: &str) -> DiagnosticState {
    htb_class_state(
        output,
        class_major,
        "1",
        "partial NetCenter application upload classes present",
    )
}

/// Parses `tc class show dev <ifb>` output to determine whether the
/// NetCenter application-download HTB classes are present.
pub fn app_download_class_state(output: &str, class_major: &str) -> DiagnosticState {
    htb_class_state(
        output,
        class_major,
        "2",
        "partial NetCenter application download classes present",
    )
}

fn htb_class_state(
    output: &str,
    class_major: &str,
    default_minor: &str,
    partial_message: &str,
) -> DiagnosticState {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return DiagnosticState::Missing;
    }

    let default_class = format!("class htb {class_major}:{default_minor} ");
    let shaped_class_prefix = format!("class htb {class_major}:");
    let has_default_class = trimmed.lines().any(|line| line.contains(&default_class));
    let has_shaped_class = trimmed
        .lines()
        .any(|line| line.contains(&shaped_class_prefix) && !line.contains(&default_class));

    match (has_default_class, has_shaped_class) {
        (true, true) => DiagnosticState::Ok,
        (false, false) => DiagnosticState::Missing,
        _ => DiagnosticState::Warning(partial_message.to_string()),
    }
}

/// Parses `nft list chain inet netcenter app_upload` output to determine
/// whether NetCenter cgroup marking rules are present.
pub fn app_upload_nft_rule_state(output: &str, mark_prefix: &str) -> DiagnosticState {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return DiagnosticState::Missing;
    }

    let matching_rule_count = trimmed
        .lines()
        .filter(|line| {
            line.contains("socket cgroupv2")
                && line.contains("meta mark set")
                && line.contains(mark_prefix)
        })
        .count();

    if matching_rule_count == 0 {
        return DiagnosticState::Warning("unmanaged nft app_upload chain present".to_string());
    }

    DiagnosticState::Ok
}

/// Returns nft cgroup paths that match the broad systemd app.slice fallback.
pub fn app_upload_broad_cgroup_fallbacks(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|line| line.contains("socket cgroupv2"))
        .filter_map(extract_first_quoted_string)
        .filter(|path| path.ends_with("/app.slice") || path == "app.slice")
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUploadNftRule {
    pub cgroup_path: String,
    pub packets: u64,
    pub bytes: u64,
    pub mark: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUploadClassStat {
    pub classid: String,
    pub rate: Option<String>,
    pub packets: u64,
    pub bytes: u64,
    pub overlimits: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUploadFilterMapping {
    pub mark: String,
    pub classid: String,
}

pub fn app_upload_nft_rules(output: &str, mark_prefix: &str) -> Vec<AppUploadNftRule> {
    output
        .lines()
        .filter(|line| {
            line.contains("socket cgroupv2")
                && line.contains("meta mark set")
                && line.contains(mark_prefix)
        })
        .filter_map(|line| {
            Some(AppUploadNftRule {
                cgroup_path: extract_first_quoted_string(line)?,
                packets: parse_number_after(line, "packets").unwrap_or_default(),
                bytes: parse_number_after(line, "bytes").unwrap_or_default(),
                mark: parse_token_after(line, "set")?.to_string(),
            })
        })
        .collect()
}

pub fn app_upload_class_stats(output: &str, class_major: &str) -> Vec<AppUploadClassStat> {
    let mut stats = Vec::new();
    let mut current = None;
    let class_prefix = format!("{class_major}:");

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("class htb ") {
            if let Some(stat) = current.take() {
                stats.push(stat);
            }

            let Some(classid) = trimmed.split_whitespace().nth(2) else {
                continue;
            };
            if !classid.starts_with(&class_prefix) {
                continue;
            }

            current = Some(AppUploadClassStat {
                classid: classid.to_string(),
                rate: parse_token_after(trimmed, "rate").map(ToOwned::to_owned),
                packets: 0,
                bytes: 0,
                overlimits: 0,
            });
        } else if trimmed.starts_with("Sent ")
            && let Some(stat) = current.as_mut()
        {
            stat.bytes = parse_token_after(trimmed, "Sent")
                .and_then(|value| value.parse().ok())
                .unwrap_or_default();
            stat.packets = parse_number_after(trimmed, "bytes").unwrap_or_default();
            stat.overlimits = parse_number_after(trimmed, "overlimits").unwrap_or_default();
        }
    }

    if let Some(stat) = current {
        stats.push(stat);
    }

    stats
}

pub fn app_upload_filter_mappings(
    output: &str,
    filter_pref: &str,
    mark_prefix: &str,
    class_major: &str,
) -> Vec<AppUploadFilterMapping> {
    output
        .lines()
        .filter(|line| {
            line.contains(filter_pref)
                && line.contains("handle")
                && line.contains(mark_prefix)
                && line.contains("classid")
                && line.contains(class_major)
        })
        .filter_map(|line| {
            Some(AppUploadFilterMapping {
                mark: parse_token_after(line, "handle")?.to_string(),
                classid: parse_token_after(line, "classid")?.to_string(),
            })
        })
        .collect()
}

fn extract_first_quoted_string(line: &str) -> Option<String> {
    let start = line.find('"')?;
    let mut escaped = false;
    let mut value = String::new();
    for character in line[start + 1..].chars() {
        if escaped {
            if character == '"' || character == '\\' {
                value.push(character);
            } else {
                value.push('\\');
                value.push(character);
            }
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '"' => return Some(value),
            _ => value.push(character),
        }
    }
    None
}

fn parse_token_after<'a>(line: &'a str, token: &str) -> Option<&'a str> {
    let mut fields = line.split_whitespace();
    while let Some(field) = fields.next() {
        if field == token {
            return fields.next();
        }
    }
    None
}

fn line_has_token_after(line: &str, token: &str, value: &str) -> bool {
    parse_token_after(line, token) == Some(value)
}

fn parse_number_after(line: &str, token: &str) -> Option<u64> {
    parse_token_after(line, token).and_then(|value| value.trim_end_matches(',').parse().ok())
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

    #[test]
    fn classifies_application_upload_htb_qdisc() {
        assert_eq!(
            app_upload_htb_qdisc_state(
                "qdisc htb 4e43: root refcnt 2 r2q 10 default 0x1 direct_packets_stat 0",
                "4e43:"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_upload_htb_qdisc_state("qdisc noqueue 0: root refcnt 2", "4e43:"),
            DiagnosticState::Missing
        );
        assert_eq!(
            app_upload_htb_qdisc_state("qdisc fq_codel 0: root refcnt 2", "4e43:"),
            DiagnosticState::Warning(
                "unmanaged root qdisc present; application upload shaping is not active"
                    .to_string()
            )
        );
    }

    #[test]
    fn classifies_application_download_htb_qdisc() {
        assert_eq!(
            app_download_htb_qdisc_state(
                "qdisc htb 4e44: root refcnt 2 r2q 10 default 0x1 direct_packets_stat 0",
                "4e44:"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_download_htb_qdisc_state(
                "qdisc cake 8005: root refcnt 2 bandwidth 25Mbit",
                "4e44:"
            ),
            DiagnosticState::Warning(
                "unmanaged root qdisc present; application download shaping is not active"
                    .to_string()
            )
        );
    }

    #[test]
    fn classifies_application_upload_fw_filter() {
        assert_eq!(
            app_upload_fw_filter_state("", "49160", "0x4e43", "4e43"),
            DiagnosticState::Missing
        );
        assert_eq!(
            app_upload_fw_filter_state(
                "filter protocol all pref 49160 fw chain 0\n\
                 filter protocol all pref 49160 fw chain 0 handle 0x4e430001 classid 4e43:100",
                "49160",
                "0x4e43",
                "4e43"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_upload_fw_filter_state(
                "filter protocol all pref 49160 fw chain 0\n\
                 filter protocol all pref 49160 fw chain 0 handle 0x4e43ded6 classid 4e43:ded6\n\
                 filter protocol all pref 49160 fw chain 0 handle 0x4e434b4b classid 4e43:4b4b",
                "49160",
                "0x4e43",
                "4e43"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_upload_fw_filter_state(
                "filter protocol all pref 1 bpf chain 0",
                "49160",
                "0x4e43",
                "4e43"
            ),
            DiagnosticState::Warning("unmanaged application upload filters present".to_string())
        );
    }

    #[test]
    fn classifies_application_download_flower_filter() {
        assert_eq!(
            app_download_flower_filter_state("", &["49170", "49171"], "4e44"),
            DiagnosticState::Missing
        );
        assert_eq!(
            app_download_flower_filter_state(
                "filter protocol ip pref 49170 flower chain 0\n\
                 filter protocol ip pref 49170 flower chain 0 handle 0x1 classid 4e44:100",
                &["49170", "49171"],
                "4e44"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_download_flower_filter_state(
                "filter protocol ip pref 49171 flower chain 0\n\
                 filter protocol ip pref 49171 flower chain 0 handle 0x1 classid 4e44:100",
                &["49170", "49171"],
                "4e44"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_download_flower_filter_state(
                "filter protocol ip pref 1 bpf chain 0",
                &["49170", "49171"],
                "4e44"
            ),
            DiagnosticState::Warning("unmanaged application download filters present".to_string())
        );
    }

    #[test]
    fn classifies_application_upload_classes() {
        assert_eq!(
            app_upload_class_state(
                "class htb 4e43:100 root prio 0 rate 250Kbit ceil 250Kbit\n\
                 class htb 4e43:1 root prio 0 rate 1Tbit ceil 1Tbit",
                "4e43"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(app_upload_class_state("", "4e43"), DiagnosticState::Missing);
        assert_eq!(
            app_upload_class_state(
                "class htb 4e43:100 root prio 0 rate 250Kbit ceil 250Kbit",
                "4e43"
            ),
            DiagnosticState::Warning(
                "partial NetCenter application upload classes present".to_string()
            )
        );
    }

    #[test]
    fn classifies_application_download_classes() {
        assert_eq!(
            app_download_class_state(
                "class htb 4e44:100 root prio 0 rate 250Kbit ceil 250Kbit\n\
                 class htb 4e44:2 root prio 0 rate 1Tbit ceil 1Tbit",
                "4e44"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_download_class_state("", "4e44"),
            DiagnosticState::Missing
        );
        assert_eq!(
            app_download_class_state(
                "class htb 4e44:100 root prio 0 rate 250Kbit ceil 250Kbit",
                "4e44"
            ),
            DiagnosticState::Warning(
                "partial NetCenter application download classes present".to_string()
            )
        );
    }

    #[test]
    fn classifies_application_upload_nft_rules() {
        assert_eq!(
            app_upload_nft_rule_state(
                "table inet netcenter {\n\
                 \tchain app_upload {\n\
                 \t\ttype route hook output priority mangle; policy accept;\n\
                 \t\tsocket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-com.example.scope\" counter packets 4 bytes 804 meta mark set 0x4e430001 # handle 14\n\
                 \t}\n\
                 }",
                "0x4e43"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_upload_nft_rule_state(
                "table inet netcenter { chain app_upload { policy accept; } }",
                "0x4e43"
            ),
            DiagnosticState::Warning("unmanaged nft app_upload chain present".to_string())
        );
    }

    #[test]
    fn detects_broad_application_upload_cgroup_fallbacks() {
        assert_eq!(
            app_upload_broad_cgroup_fallbacks(
                "socket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope\" counter meta mark set 0x4e430001\n\
                 socket cgroupv2 level 4 \"user.slice/user-1000.slice/user@1000.service/app.slice\" counter meta mark set 0x4e430001",
            ),
            vec!["user.slice/user-1000.slice/user@1000.service/app.slice".to_string()]
        );
    }

    #[test]
    fn parses_application_upload_nft_rule_counters() {
        assert_eq!(
            app_upload_nft_rules(
                "socket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-google\\x2dchrome@abc.service\" counter packets 6002 bytes 883248 meta mark set 0x4e430001 # handle 25",
                "0x4e43",
            ),
            vec![AppUploadNftRule {
                cgroup_path:
                    "user.slice/user-1000.slice/user@1000.service/app.slice/app-google\\x2dchrome@abc.service"
                        .to_string(),
                packets: 6002,
                bytes: 883248,
                mark: "0x4e430001".to_string(),
            }]
        );
    }

    #[test]
    fn parses_application_upload_class_stats() {
        assert_eq!(
            app_upload_class_stats(
                "class htb 4e43:100 root prio 0 rate 250Kbit ceil 250Kbit burst 1600b cburst 1600b\n\
                  Sent 978922 bytes 6179 pkt (dropped 0, overlimits 5817 requeues 0)\n\
                  backlog 0b 0p requeues 0\n\
                 class htb 4e43:1 root prio 0 rate 1Tbit ceil 1Tbit burst 8000b cburst 8000b\n\
                  Sent 134697 bytes 417 pkt (dropped 0, overlimits 3 requeues 0)",
                "4e43",
            ),
            vec![
                AppUploadClassStat {
                    classid: "4e43:100".to_string(),
                    rate: Some("250Kbit".to_string()),
                    packets: 6179,
                    bytes: 978922,
                    overlimits: 5817,
                },
                AppUploadClassStat {
                    classid: "4e43:1".to_string(),
                    rate: Some("1Tbit".to_string()),
                    packets: 417,
                    bytes: 134697,
                    overlimits: 3,
                },
            ]
        );
    }

    #[test]
    fn parses_application_upload_filter_mappings() {
        assert_eq!(
            app_upload_filter_mappings(
                "filter protocol all pref 49160 fw chain 0\n\
                 filter protocol all pref 49160 fw chain 0 handle 0x4e430001 classid 4e43:100",
                "49160",
                "0x4e43",
                "4e43",
            ),
            vec![AppUploadFilterMapping {
                mark: "0x4e430001".to_string(),
                classid: "4e43:100".to_string(),
            }]
        );
    }

    #[test]
    fn test_download_backend_mode_resolve() {
        use super::DownloadBackendMode;

        // The default without environment overrides is auto.
        assert_eq!(
            DownloadBackendMode::resolve(None, None),
            Ok(DownloadBackendMode::Auto)
        );

        // Explicit modes are parsed case-insensitively.
        assert_eq!(
            DownloadBackendMode::resolve(Some("auto"), None),
            Ok(DownloadBackendMode::Auto)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("AUTO"), None),
            Ok(DownloadBackendMode::Auto)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("ebpf"), None),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("EBPF"), None),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("legacy"), None),
            Ok(DownloadBackendMode::Legacy)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("LEGACY"), None),
            Ok(DownloadBackendMode::Legacy)
        );

        // Invalid explicit modes produce a useful error.
        assert!(DownloadBackendMode::resolve(Some("invalid"), None).is_err());
        assert_eq!(
            DownloadBackendMode::resolve(Some("invalid"), None).unwrap_err(),
            "invalid NETCENTER_DOWNLOAD_BACKEND value 'invalid': expected auto, ebpf, or legacy"
        );

        // The legacy environment switch still enables eBPF.
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("1")),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("true")),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("yes")),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("On")),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("0")),
            Ok(DownloadBackendMode::Auto)
        );

        // The new variable takes precedence over the legacy switch.
        assert_eq!(
            DownloadBackendMode::resolve(Some("legacy"), Some("1")),
            Ok(DownloadBackendMode::Legacy)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("auto"), Some("1")),
            Ok(DownloadBackendMode::Auto)
        );
    }

    #[test]
    fn download_backend_status_accepts_legacy_json_without_bpf_fields() {
        let status: super::DownloadBackendStatus = serde_json::from_str(
            r#"{"configured_mode":"Auto","resolved_backend":"Legacy","fallback_reason":null}"#,
        )
        .unwrap();

        assert_eq!(status.configured_mode, super::DownloadBackendMode::Auto);
        assert_eq!(status.resolved_backend, super::ResolvedBackend::Legacy);
        assert_eq!(status.fallback_reason, None);
        assert_eq!(status.bpf_object_path, "");
        assert!(!status.bpf_object_exists);
        assert!(!status.bpf_object_loaded);
        assert!(!status.restart_required);
        assert!(!status.environment_override_active);
    }

    #[test]
    fn test_severity_ordering_and_summary() {
        assert!(DiagnosticSeverity::Error > DiagnosticSeverity::Warning);
        assert!(DiagnosticSeverity::Warning > DiagnosticSeverity::Info);
        assert!(DiagnosticSeverity::Info > DiagnosticSeverity::Ok);

        let severities = [
            DiagnosticSeverity::Ok,
            DiagnosticSeverity::Warning,
            DiagnosticSeverity::Info,
        ];
        let max_severity = severities
            .iter()
            .max()
            .copied()
            .unwrap_or(DiagnosticSeverity::Ok);
        assert_eq!(max_severity, DiagnosticSeverity::Warning);
    }

    #[test]
    fn test_diagnostic_serialization() {
        let finding = DiagnosticFinding {
            id: "test.finding".to_string(),
            severity: DiagnosticSeverity::Warning,
            title: "Test Warning".to_string(),
            detail: "This is a test".to_string(),
            remediation: Some("Do nothing".to_string()),
        };
        let serialized = serde_json::to_string(&finding).unwrap();
        let deserialized: DiagnosticFinding = serde_json::from_str(&serialized).unwrap();
        assert_eq!(finding, deserialized);
    }
}

/// Selection for the download backend to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum DownloadBackendMode {
    #[default]
    Auto,
    Ebpf,
    Legacy,
}

impl fmt::Display for DownloadBackendMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DownloadBackendMode::Auto => write!(f, "auto"),
            DownloadBackendMode::Ebpf => write!(f, "ebpf"),
            DownloadBackendMode::Legacy => write!(f, "legacy"),
        }
    }
}

impl DownloadBackendMode {
    pub fn from_environment() -> Result<Self, String> {
        let backend_env = std::env::var("NETCENTER_DOWNLOAD_BACKEND").ok();
        let experimental_env = std::env::var("NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD").ok();
        Self::resolve(backend_env.as_deref(), experimental_env.as_deref())
    }

    pub fn resolve(
        backend_val: Option<&str>,
        experimental_val: Option<&str>,
    ) -> Result<Self, String> {
        if let Some(val) = backend_val {
            let normalized = val.trim().to_lowercase();
            match normalized.as_str() {
                "auto" => Ok(Self::Auto),
                "ebpf" => Ok(Self::Ebpf),
                "legacy" => Ok(Self::Legacy),
                other => Err(format!(
                    "invalid NETCENTER_DOWNLOAD_BACKEND value '{}': expected auto, ebpf, or legacy",
                    other
                )),
            }
        } else if let Some(val) = experimental_val {
            let normalized = val.trim();
            if normalized == "1"
                || ["true", "yes", "on"]
                    .iter()
                    .any(|enabled| normalized.eq_ignore_ascii_case(enabled))
            {
                Ok(Self::Ebpf)
            } else {
                Ok(Self::Auto)
            }
        } else {
            Ok(Self::Auto)
        }
    }
}

/// The download backend selected by daemon startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResolvedBackend {
    Ebpf,
    Legacy,
}

impl fmt::Display for ResolvedBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolvedBackend::Ebpf => write!(f, "eBPF action + fw filters"),
            ResolvedBackend::Legacy => write!(f, "Legacy flower filters"),
        }
    }
}

/// The daemon's configured and resolved download backend state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadBackendStatus {
    pub configured_mode: DownloadBackendMode,
    pub resolved_backend: ResolvedBackend,
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub bpf_object_path: String,
    #[serde(default)]
    pub bpf_object_exists: bool,
    #[serde(default)]
    pub bpf_object_loaded: bool,
    #[serde(default)]
    pub restart_required: bool,
    #[serde(default)]
    pub environment_override_active: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticSeverity {
    Ok,
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticFinding {
    pub id: String,
    pub severity: DiagnosticSeverity,
    pub title: String,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticsReport {
    pub generated_at_unix_ms: u64,
    pub summary: DiagnosticSeverity,
    pub findings: Vec<DiagnosticFinding>,
    pub detailed_report: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanupStep {
    pub title: String,
    pub state: CleanupStepState,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum CleanupStepState {
    Removed,
    AlreadyAbsent,
    Warning,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanupReport {
    pub steps: Vec<CleanupStep>,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupConfig {
    pub tc: String,
    pub ip: String,
    pub bpftool: String,
    pub pin_dir: std::path::PathBuf,
    pub cgroup_root: std::path::PathBuf,
    pub preserve_bpf_runtime: bool,
}

pub fn run_cleanup_netcenter_logic(interface: &str, config: &CleanupConfig) -> CleanupReport {
    // redirect filter
    let (state, detail) = run_mutation(
        &config.tc,
        &[
            "filter", "del", "dev", interface, "parent", "ffff:", "pref",
            "49152", // DOWNLOAD_FILTER_PREF
        ],
    );
    let redirect_step = CleanupStep {
        title: "Redirect Filter".to_string(),
        state,
        detail: if state == CleanupStepState::Removed {
            format!("removed NetCenter redirect filter on {interface}")
        } else if state == CleanupStepState::AlreadyAbsent {
            "NetCenter redirect filter already absent".to_string()
        } else {
            detail
        },
    };

    // ifb root qdisc
    let (state, detail) = run_mutation(
        &config.tc,
        &["qdisc", "del", "dev", "ifb-netcenter", "root"],
    );
    let ifb_root_qdisc_step = CleanupStep {
        title: "IFB Root Qdisc".to_string(),
        state,
        detail: if state == CleanupStepState::Removed {
            "removed ifb-netcenter root qdisc".to_string()
        } else if state == CleanupStepState::AlreadyAbsent {
            "ifb-netcenter root qdisc already absent".to_string()
        } else {
            detail
        },
    };

    // ifb link
    let (state, detail) = run_mutation(&config.ip, &["link", "del", "ifb-netcenter"]);
    let ifb_link_step = CleanupStep {
        title: "IFB Link".to_string(),
        state,
        detail: if state == CleanupStepState::Removed {
            "removed ifb-netcenter link".to_string()
        } else if state == CleanupStepState::AlreadyAbsent {
            "ifb-netcenter link already absent".to_string()
        } else {
            detail
        },
    };

    // ingress qdisc
    let ingress_step = match command_output(
        &config.tc,
        &["filter", "show", "dev", interface, "parent", "ffff:"],
    ) {
        Ok(output) if output.trim().is_empty() => {
            let (state, detail) =
                run_mutation(&config.tc, &["qdisc", "del", "dev", interface, "ingress"]);
            CleanupStep {
                title: "Ingress Qdisc".to_string(),
                state,
                detail: if state == CleanupStepState::Removed {
                    format!("removed empty ingress qdisc on {interface}")
                } else if state == CleanupStepState::AlreadyAbsent {
                    "ingress qdisc already absent".to_string()
                } else {
                    detail
                },
            }
        }
        Ok(_) => CleanupStep {
            title: "Ingress Qdisc".to_string(),
            state: CleanupStepState::AlreadyAbsent,
            detail: "other ingress filters present; leaving ingress qdisc in place".to_string(),
        },
        Err(error) => CleanupStep {
            title: "Ingress Qdisc".to_string(),
            state: CleanupStepState::Failed,
            detail: error,
        },
    };

    // BPF Cgroup Socket
    let cgroup_root_str = config.cgroup_root.to_string_lossy();
    let bpf_cgroup_socket_step = if config.preserve_bpf_runtime {
        CleanupStep {
            title: "BPF Cgroup Socket".to_string(),
            state: CleanupStepState::AlreadyAbsent,
            detail: "left eBPF socket program attached so paused limits can be resumed".to_string(),
        }
    } else {
        match command_output(&config.bpftool, &["cgroup", "show", &cgroup_root_str]) {
            Ok(output) => {
                let program_ids = attached_program_ids(&output, "netcenter_mark_socket");
                if program_ids.is_empty() {
                    CleanupStep {
                        title: "BPF Cgroup Socket".to_string(),
                        state: CleanupStepState::AlreadyAbsent,
                        detail: "eBPF socket program already detached from cgroup root".to_string(),
                    }
                } else {
                    let mut applied_count = 0;
                    let mut failed_step = None;
                    for program_id in program_ids {
                        let program_id_str = program_id.to_string();
                        let args = [
                            "cgroup",
                            "detach",
                            &cgroup_root_str,
                            "cgroup_inet_sock_create",
                            "id",
                            &program_id_str,
                        ];
                        let (state, detail) = run_mutation(&config.bpftool, &args);
                        if state == CleanupStepState::Removed {
                            applied_count += 1;
                        } else if state == CleanupStepState::Failed {
                            failed_step = Some(detail);
                            break;
                        }
                    }
                    if let Some(detail) = failed_step {
                        CleanupStep {
                            title: "BPF Cgroup Socket".to_string(),
                            state: CleanupStepState::Failed,
                            detail,
                        }
                    } else if applied_count > 0 {
                        CleanupStep {
                            title: "BPF Cgroup Socket".to_string(),
                            state: CleanupStepState::Removed,
                            detail: "detached eBPF socket program from cgroup root".to_string(),
                        }
                    } else {
                        CleanupStep {
                            title: "BPF Cgroup Socket".to_string(),
                            state: CleanupStepState::AlreadyAbsent,
                            detail: "eBPF socket program already detached from cgroup root"
                                .to_string(),
                        }
                    }
                }
            }
            Err(error) => CleanupStep {
                title: "BPF Cgroup Socket".to_string(),
                state: CleanupStepState::Failed,
                detail: error,
            },
        }
    };

    // BPF TCX Hook
    let bpf_tcx_hook_step = if config.preserve_bpf_runtime {
        CleanupStep {
            title: "BPF TCX Hook".to_string(),
            state: CleanupStepState::AlreadyAbsent,
            detail: "left eBPF runtime attachments unchanged so paused limits can be resumed"
                .to_string(),
        }
    } else {
        match command_output(&config.bpftool, &["net", "show", "dev", interface]) {
            Ok(output) => {
                let attached = bpf_attachment_present(&output, "netcenter_ingress_mark");
                if !attached {
                    CleanupStep {
                        title: "BPF TCX Hook".to_string(),
                        state: CleanupStepState::AlreadyAbsent,
                        detail: format!(
                            "legacy eBPF TCX ingress hook already detached from {interface}"
                        ),
                    }
                } else {
                    let (state, detail) = run_mutation(
                        &config.bpftool,
                        &["net", "detach", "tcx_ingress", "dev", interface],
                    );
                    CleanupStep {
                        title: "BPF TCX Hook".to_string(),
                        state,
                        detail: if state == CleanupStepState::Removed {
                            format!("detached legacy eBPF TCX ingress hook from {interface}")
                        } else if state == CleanupStepState::AlreadyAbsent {
                            format!(
                                "legacy eBPF TCX ingress hook already detached from {interface}"
                            )
                        } else {
                            detail
                        },
                    }
                }
            }
            Err(error) => CleanupStep {
                title: "BPF TCX Hook".to_string(),
                state: CleanupStepState::Failed,
                detail: error,
            },
        }
    };

    // BPF Pin Directory
    let bpf_pin_dir_step = if config.preserve_bpf_runtime {
        CleanupStep {
            title: "BPF Pin Directory".to_string(),
            state: CleanupStepState::AlreadyAbsent,
            detail: "left BPF pins in place so paused limits can be resumed".to_string(),
        }
    } else if !config.pin_dir.exists() {
        CleanupStep {
            title: "BPF Pin Directory".to_string(),
            state: CleanupStepState::AlreadyAbsent,
            detail: "BPF pin directory already absent".to_string(),
        }
    } else {
        match std::fs::remove_dir_all(&config.pin_dir) {
            Ok(_) => CleanupStep {
                title: "BPF Pin Directory".to_string(),
                state: CleanupStepState::Removed,
                detail: "removed BPF pin directory".to_string(),
            },
            Err(error) => {
                if error.kind() == std::io::ErrorKind::NotFound {
                    CleanupStep {
                        title: "BPF Pin Directory".to_string(),
                        state: CleanupStepState::AlreadyAbsent,
                        detail: "BPF pin directory already absent".to_string(),
                    }
                } else if error.kind() == std::io::ErrorKind::PermissionDenied {
                    CleanupStep {
                        title: "BPF Pin Directory".to_string(),
                        state: CleanupStepState::Warning,
                        detail: format!(
                            "failed to remove BPF pin directory {}: permission denied; run with sudo",
                            config.pin_dir.display()
                        ),
                    }
                } else {
                    CleanupStep {
                        title: "BPF Pin Directory".to_string(),
                        state: CleanupStepState::Failed,
                        detail: format!(
                            "failed to remove BPF pin directory {}: {error}",
                            config.pin_dir.display()
                        ),
                    }
                }
            }
        }
    };

    let steps = vec![
        redirect_step,
        ifb_root_qdisc_step,
        ifb_link_step,
        ingress_step,
        bpf_cgroup_socket_step,
        bpf_tcx_hook_step,
        bpf_pin_dir_step,
    ];
    let success = steps
        .iter()
        .all(|s| !matches!(s.state, CleanupStepState::Failed));
    CleanupReport { steps, success }
}

fn command_output(command: &str, args: &[&str]) -> Result<String, String> {
    match Command::new(command).args(args).output() {
        Ok(output) if output.status.success() => {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Ok(output) => Err(String::from_utf8_lossy(&output.stderr).into_owned()),
        Err(error) => Err(error.to_string()),
    }
}

fn run_mutation(command: &str, args: &[&str]) -> (CleanupStepState, String) {
    match Command::new(command).args(args).output() {
        Ok(output) if output.status.success() => (CleanupStepState::Removed, "removed".to_string()),
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
            if is_absent_error(&stderr) {
                (
                    CleanupStepState::AlreadyAbsent,
                    "already absent".to_string(),
                )
            } else if stderr.contains("permission denied")
                || stderr.contains("operation not permitted")
            {
                (
                    CleanupStepState::Warning,
                    format!(
                        "{command} {}: permission denied; run with sudo",
                        args.join(" ")
                    ),
                )
            } else {
                (
                    CleanupStepState::Failed,
                    format!(
                        "{command} {}: {}",
                        args.join(" "),
                        String::from_utf8_lossy(&output.stderr).trim()
                    ),
                )
            }
        }
        Err(error) => (
            CleanupStepState::Failed,
            format!("failed to run {command}: {error}"),
        ),
    }
}

fn is_absent_error(stderr: &str) -> bool {
    stderr.contains("cannot find")
        || stderr.contains("no such")
        || stderr.contains("does not exist")
        || stderr.contains("doesn't exist")
        || stderr.contains("doesn't exists")
        || stderr.contains("not found")
        || stderr.contains("invalid handle")
}

fn bpf_attachment_present(output: &str, program_name: &str) -> bool {
    output.lines().any(|line| line.contains(program_name))
}

fn attached_program_ids(output: &str, program_name: &str) -> Vec<u32> {
    output
        .lines()
        .filter(|line| line.contains(program_name))
        .filter_map(|line| line.split_whitespace().next())
        .filter_map(|token| token.parse::<u32>().ok())
        .collect()
}
