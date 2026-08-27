//! Discovery and cleanup of legacy NetCenter TC firewall attachments.
//!
//! Modern kernels attach the classifier through TCX, whose unpinned BPF link
//! disappears with the owning process. Older NetCenter builds used classic
//! netlink TC filters; those persist after process exit and must be reconciled
//! explicitly.

use std::collections::BTreeSet;
use std::process::Command;

pub const FIREWALL_TC_PROGRAM_NAME: &str = "firewall_sni_filter";

/// Extracts priorities belonging to NetCenter's classic netlink classifier.
/// `tc -j filter show` emits both a summary and a detail object per priority,
/// so a set is used to avoid duplicate deletion attempts.
pub fn netcenter_firewall_filter_preferences(output: &str) -> Result<Vec<u32>, String> {
    let value: serde_json::Value = serde_json::from_str(output)
        .map_err(|error| format!("failed to parse tc filter JSON: {error}"))?;
    let entries = value
        .as_array()
        .ok_or_else(|| "tc filter JSON is not an array".to_string())?;
    let mut preferences = BTreeSet::new();

    for entry in entries {
        let is_netcenter = entry
            .get("options")
            .and_then(|options| options.get("bpf_name"))
            .and_then(serde_json::Value::as_str)
            == Some(FIREWALL_TC_PROGRAM_NAME);
        if is_netcenter
            && let Some(preference) = entry.get("pref").and_then(serde_json::Value::as_u64)
        {
            let preference = u32::try_from(preference)
                .map_err(|_| format!("tc filter priority {preference} exceeds u32"))?;
            preferences.insert(preference);
        }
    }

    Ok(preferences.into_iter().collect())
}

/// Returns interfaces which currently own a clsact qdisc and can therefore
/// contain a stale NetCenter egress classifier.
pub fn clsact_interfaces(output: &str) -> Result<Vec<String>, String> {
    let value: serde_json::Value = serde_json::from_str(output)
        .map_err(|error| format!("failed to parse tc qdisc JSON: {error}"))?;
    let entries = value
        .as_array()
        .ok_or_else(|| "tc qdisc JSON is not an array".to_string())?;
    let mut interfaces = BTreeSet::new();

    for entry in entries {
        if entry.get("kind").and_then(serde_json::Value::as_str) == Some("clsact")
            && let Some(interface) = entry.get("dev").and_then(serde_json::Value::as_str)
        {
            interfaces.insert(interface.to_string());
        }
    }

    Ok(interfaces.into_iter().collect())
}

fn successful_output(command: &mut Command, description: &str) -> Result<String, String> {
    let output = command
        .output()
        .map_err(|error| format!("failed to run {description}: {error}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!("{description} failed: {detail}"));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Removes only classic egress filters whose BPF program name identifies
/// them as NetCenter firewall filters. Other clsact users are left intact.
pub fn remove_netcenter_firewall_tc_filters(interface: &str) -> Result<usize, String> {
    let output = successful_output(
        Command::new("tc").args(["-j", "filter", "show", "dev", interface, "egress"]),
        &format!("tc filter inspection on {interface}"),
    )?;
    let preferences = netcenter_firewall_filter_preferences(&output)?;

    for preference in &preferences {
        let preference = preference.to_string();
        successful_output(
            Command::new("tc").args([
                "filter",
                "del",
                "dev",
                interface,
                "egress",
                "pref",
                &preference,
            ]),
            &format!("removing stale NetCenter TC filter {preference} on {interface}"),
        )?;
    }

    Ok(preferences.len())
}

/// Inspects every clsact interface and removes stale classic NetCenter
/// firewall filters. TCX links are intentionally untouched; an active daemon
/// owns them and their file descriptors provide fail-open lifecycle behavior.
pub fn remove_all_netcenter_firewall_tc_filters() -> Result<Vec<(String, usize)>, String> {
    let output = successful_output(
        Command::new("tc").args(["-j", "qdisc", "show"]),
        "tc qdisc inspection",
    )?;
    let interfaces = clsact_interfaces(&output)?;
    let mut removed = Vec::new();
    for interface in interfaces {
        let count = remove_netcenter_firewall_tc_filters(&interface)?;
        if count > 0 {
            removed.push((interface, count));
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_netcenter_filter_preferences_once() {
        let output = r#"[
            {"protocol":"all","pref":49151,"kind":"bpf"},
            {"protocol":"all","pref":49151,"kind":"bpf","options":{"bpf_name":"firewall_sni_filter"}},
            {"protocol":"all","pref":49150,"kind":"bpf","options":{"bpf_name":"another_filter"}},
            {"protocol":"all","pref":49149,"kind":"bpf","options":{"bpf_name":"firewall_sni_filter"}},
            {"protocol":"all","pref":49149,"kind":"bpf","options":{"bpf_name":"firewall_sni_filter"}}
        ]"#;
        assert_eq!(
            netcenter_firewall_filter_preferences(output).unwrap(),
            vec![49149, 49151]
        );
    }

    #[test]
    fn finds_unique_clsact_interfaces() {
        let output = r#"[
            {"kind":"noqueue","dev":"lo"},
            {"kind":"clsact","dev":"wlan0"},
            {"kind":"clsact","dev":"wg0"},
            {"kind":"clsact","dev":"wlan0"}
        ]"#;
        assert_eq!(
            clsact_interfaces(output).unwrap(),
            vec!["wg0".to_string(), "wlan0".to_string()]
        );
    }

    #[test]
    fn rejects_non_array_tc_json() {
        assert!(netcenter_firewall_filter_preferences("{}").is_err());
        assert!(clsact_interfaces("null").is_err());
    }
}
