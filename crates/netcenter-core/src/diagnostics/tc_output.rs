use super::DiagnosticState;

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
    if output
        .lines()
        .any(|line| line.contains("qdisc ingress ") || line.contains("qdisc clsact "))
    {
        DiagnosticState::Ok
    } else {
        DiagnosticState::Missing
    }
}

/// Parses `tc filter show dev <iface> ingress` output to determine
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
