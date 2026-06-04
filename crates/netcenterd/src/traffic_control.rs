use crate::application_enforcement::{ApplicationUploadPlan, ApplicationUploadPlanEntry};
use crate::state::{DaemonState, validate_global_rule};
use netcenter_core::{DiagnosticState, Direction, RuleTarget, ServiceDiagnostics};
use std::fs;
use std::process::Command;

pub const DOWNLOAD_IFB: &str = "ifb-netcenter";
pub const DOWNLOAD_FILTER_PREF: &str = "49152";
pub const APP_UPLOAD_FILTER_PREF: &str = "49160";
const APP_UPLOAD_QDISC_HANDLE: &str = "4e43:";
const APP_UPLOAD_CLASS_MAJOR: &str = "4e43";
const APP_UPLOAD_DEFAULT_CLASS: &str = "4e43:1";
const APP_UPLOAD_NFT_TABLE: &str = "netcenter";
const APP_UPLOAD_NFT_CHAIN: &str = "app_upload";
const APP_UPLOAD_MARK_BASE: u32 = 0x4e43_0000;
const APP_UPLOAD_UNLIMITED_BITS_PER_SECOND: &str = "1000000000000bit";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationUploadApplyResult {
    pub interface: String,
    pub broad_fallback_rule_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ApplicationUploadNftReport {
    broad_fallback_rule_ids: Vec<String>,
}

#[derive(Clone)]
pub struct TrafficControl {
    tc_binary: String,
    ip_binary: String,
    nft_binary: String,
}

impl TrafficControl {
    pub fn from_environment() -> Self {
        Self {
            tc_binary: std::env::var("NETCENTER_TC").unwrap_or_else(|_| "tc".to_string()),
            ip_binary: std::env::var("NETCENTER_IP").unwrap_or_else(|_| "ip".to_string()),
            nft_binary: std::env::var("NETCENTER_NFT").unwrap_or_else(|_| "nft".to_string()),
        }
    }

    pub fn apply_global_upload(&self, bytes_per_second: u64) -> Result<String, String> {
        if bytes_per_second == 0 {
            return Err("upload limit must be greater than zero".to_string());
        }
        let bits_per_second = bytes_per_second
            .checked_mul(8)
            .ok_or_else(|| "upload limit is too large".to_string())?;
        let interface = default_interface()?;
        self.run_tc(&[
            "qdisc",
            "replace",
            "dev",
            &interface,
            "root",
            "cake",
            "bandwidth",
            &format!("{bits_per_second}bit"),
        ])?;
        Ok(interface)
    }

    pub fn clear_global_upload(&self) -> Result<Option<String>, String> {
        let interface = default_interface()?;
        if !self.has_root_cake_qdisc(&interface)? {
            return Ok(None);
        }
        self.run_tc(&["qdisc", "del", "dev", &interface, "root"])?;
        Ok(Some(interface))
    }

    pub fn apply_global_download(&self, bytes_per_second: u64) -> Result<String, String> {
        if bytes_per_second == 0 {
            return Err("download limit must be greater than zero".to_string());
        }
        let bits_per_second = bytes_per_second
            .checked_mul(8)
            .ok_or_else(|| "download limit is too large".to_string())?;
        let interface = default_interface()?;

        let created_ifb = if !self.ifb_exists()? {
            if self.has_ingress_qdisc(&interface)? {
                return Err(format!(
                    "{interface} already has ingress traffic-control configuration; refusing to overwrite it"
                ));
            }
            self.run_ip(&["link", "add", DOWNLOAD_IFB, "type", "ifb"])?;
            true
        } else {
            false
        };

        let setup_result = (|| {
            if created_ifb {
                self.run_ip(&["link", "set", "dev", DOWNLOAD_IFB, "up"])?;
                self.run_tc(&[
                    "qdisc", "add", "dev", &interface, "handle", "ffff:", "ingress",
                ])?;
            }

            let _ = self.run_tc(&[
                "filter",
                "del",
                "dev",
                &interface,
                "parent",
                "ffff:",
                "pref",
                DOWNLOAD_FILTER_PREF,
            ]);
            self.run_tc(&[
                "filter",
                "add",
                "dev",
                &interface,
                "parent",
                "ffff:",
                "protocol",
                "all",
                "pref",
                DOWNLOAD_FILTER_PREF,
                "u32",
                "match",
                "u32",
                "0",
                "0",
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                DOWNLOAD_IFB,
            ])?;
            self.run_tc(&[
                "qdisc",
                "replace",
                "dev",
                DOWNLOAD_IFB,
                "root",
                "cake",
                "bandwidth",
                &format!("{bits_per_second}bit"),
            ])
        })();

        if let Err(error) = setup_result {
            if created_ifb {
                self.cleanup_partial_download_setup(&interface);
            }
            return Err(error);
        }
        Ok(interface)
    }

    pub fn clear_global_download(&self) -> Result<Option<String>, String> {
        let interface = default_interface()?;
        if !self.ifb_exists()? {
            return Ok(None);
        }

        self.run_tc(&[
            "filter",
            "del",
            "dev",
            &interface,
            "parent",
            "ffff:",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ])?;
        if !self.has_ingress_filters(&interface)? {
            self.run_tc(&["qdisc", "del", "dev", &interface, "ingress"])?;
        }
        self.run_tc(&["qdisc", "del", "dev", DOWNLOAD_IFB, "root"])?;
        self.run_ip(&["link", "del", DOWNLOAD_IFB])?;
        Ok(Some(interface))
    }

    pub fn apply_application_upload(
        &self,
        plan: &ApplicationUploadPlan,
    ) -> Result<ApplicationUploadApplyResult, String> {
        if plan.entries.is_empty() {
            return self
                .clear_application_upload()
                .map(|interface| ApplicationUploadApplyResult {
                    interface: interface.unwrap_or_default(),
                    broad_fallback_rule_ids: Vec::new(),
                });
        }

        let interface = default_interface()?;
        self.ensure_application_upload_root_available(&interface)?;
        let nft_report = self.apply_application_upload_nft_rules(&plan.entries)?;
        let setup_result = self.apply_application_upload_tc_rules(&interface, &plan.entries);
        if let Err(error) = setup_result {
            let _ = self.clear_application_upload();
            return Err(error);
        }
        Ok(ApplicationUploadApplyResult {
            interface,
            broad_fallback_rule_ids: nft_report.broad_fallback_rule_ids,
        })
    }

    pub fn clear_application_upload(&self) -> Result<Option<String>, String> {
        let interface = default_interface()?;
        let _ = self.run_nft(&["delete", "table", "inet", APP_UPLOAD_NFT_TABLE]);
        if !self.has_application_upload_qdisc(&interface)? {
            return Ok(None);
        }
        self.run_tc(&["qdisc", "del", "dev", &interface, "root"])?;
        Ok(Some(interface))
    }

    pub fn diagnostics(&self) -> ServiceDiagnostics {
        let interface = match default_interface() {
            Ok(interface) => interface,
            Err(error) => {
                return ServiceDiagnostics {
                    default_interface: None,
                    root_cake_qdisc: DiagnosticState::Error(error.clone()),
                    ifb_device: self.diagnose_ifb_device(),
                    ingress_qdisc: DiagnosticState::Error(error.clone()),
                    netcenter_redirect_filter: DiagnosticState::Error(error.clone()),
                    ifb_cake_qdisc: self.diagnose_ifb_cake_qdisc(),
                };
            }
        };

        ServiceDiagnostics {
            root_cake_qdisc: self.diagnose_root_cake_qdisc(&interface),
            ingress_qdisc: self.diagnose_ingress_qdisc(&interface),
            netcenter_redirect_filter: self.diagnose_netcenter_redirect_filter(&interface),
            ifb_device: self.diagnose_ifb_device(),
            ifb_cake_qdisc: self.diagnose_ifb_cake_qdisc(),
            default_interface: Some(interface),
        }
    }

    fn diagnose_root_cake_qdisc(&self, interface: &str) -> DiagnosticState {
        match self.tc_output(&["qdisc", "show", "dev", interface]) {
            Ok(output) => netcenter_core::root_cake_qdisc_state(&output),
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn diagnose_ifb_device(&self) -> DiagnosticState {
        match self.ifb_exists() {
            Ok(true) => DiagnosticState::Ok,
            Ok(false) => DiagnosticState::Missing,
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn diagnose_ingress_qdisc(&self, interface: &str) -> DiagnosticState {
        match self.tc_output(&["qdisc", "show", "dev", interface]) {
            Ok(output) => netcenter_core::ingress_qdisc_state(&output),
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn diagnose_netcenter_redirect_filter(&self, interface: &str) -> DiagnosticState {
        match self.tc_output(&["filter", "show", "dev", interface, "parent", "ffff:"]) {
            Ok(output) => netcenter_core::netcenter_redirect_filter_state(
                &output,
                DOWNLOAD_FILTER_PREF,
                DOWNLOAD_IFB,
            ),
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn diagnose_ifb_cake_qdisc(&self) -> DiagnosticState {
        match self.tc_output(&["qdisc", "show", "dev", DOWNLOAD_IFB]) {
            Ok(output) => netcenter_core::root_cake_qdisc_state(&output),
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn has_root_cake_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = Command::new(&self.tc_binary)
            .args(["qdisc", "show", "dev", interface])
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.tc_binary))?;
        if !output.status.success() {
            return Err(command_error(
                &self.tc_binary,
                &["qdisc", "show", "dev", interface],
                &output,
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(matches!(
            netcenter_core::root_cake_qdisc_state(&stdout),
            DiagnosticState::Ok
        ))
    }

    fn ensure_application_upload_root_available(&self, interface: &str) -> Result<(), String> {
        let output = self.tc_output(&["qdisc", "show", "dev", interface])?;
        if output.contains(&format!("qdisc htb {APP_UPLOAD_QDISC_HANDLE} root")) {
            return Ok(());
        }
        if output.contains("qdisc cake ") && output.contains(" root ") {
            return Err(
                "application upload limits cannot run while a global upload CAKE qdisc is active"
                    .to_string(),
            );
        }
        if output
            .lines()
            .any(|line| line.contains(" root ") && !line.contains(" noqueue "))
        {
            return Err(format!(
                "{interface} already has unmanaged root traffic-control configuration; refusing to overwrite it"
            ));
        }
        Ok(())
    }

    fn has_application_upload_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = self.tc_output(&["qdisc", "show", "dev", interface])?;
        Ok(output.contains(&format!("qdisc htb {APP_UPLOAD_QDISC_HANDLE} root")))
    }

    fn apply_application_upload_nft_rules(
        &self,
        entries: &[ApplicationUploadPlanEntry],
    ) -> Result<ApplicationUploadNftReport, String> {
        if self
            .nft_output(&["list", "table", "inet", APP_UPLOAD_NFT_TABLE])
            .is_err()
        {
            self.run_nft(&["add", "table", "inet", APP_UPLOAD_NFT_TABLE])?;
        }
        if self
            .nft_output(&[
                "list",
                "chain",
                "inet",
                APP_UPLOAD_NFT_TABLE,
                APP_UPLOAD_NFT_CHAIN,
            ])
            .is_err()
        {
            self.run_nft(&[
                "add",
                "chain",
                "inet",
                APP_UPLOAD_NFT_TABLE,
                APP_UPLOAD_NFT_CHAIN,
                "{",
                "type",
                "route",
                "hook",
                "output",
                "priority",
                "mangle;",
                "policy",
                "accept;",
                "}",
            ])?;
        }
        self.run_nft(&[
            "flush",
            "chain",
            "inet",
            APP_UPLOAD_NFT_TABLE,
            APP_UPLOAD_NFT_CHAIN,
        ])?;

        let mut installed_rules = 0usize;
        let mut skipped_errors = Vec::new();
        let mut broad_fallback_rule_ids = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let mark = application_upload_mark(index)?;
            for cgroup_path in &entry.cgroup_paths {
                let candidates = cgroup_path_candidates(cgroup_path)?;
                let mut installed_candidate = false;
                for cgroup in candidates {
                    let cgroup_literal = nft_string_literal(&cgroup);
                    let cgroup_level = cgroup_level(&cgroup)?;
                    match self.run_nft(&[
                        "add",
                        "rule",
                        "inet",
                        APP_UPLOAD_NFT_TABLE,
                        APP_UPLOAD_NFT_CHAIN,
                        "socket",
                        "cgroupv2",
                        "level",
                        &cgroup_level.to_string(),
                        &cgroup_literal,
                        "counter",
                        "meta",
                        "mark",
                        "set",
                        &format!("0x{mark:08x}"),
                    ]) {
                        Ok(()) => {
                            installed_rules += 1;
                            installed_candidate = true;
                            if is_broad_application_cgroup_match(&cgroup)
                                && !broad_fallback_rule_ids.contains(&entry.rule_id)
                            {
                                broad_fallback_rule_ids.push(entry.rule_id.clone());
                            }
                            eprintln!(
                                "netcenterd: installed application upload nft match {} -> mark 0x{mark:08x}",
                                cgroup
                            );
                            break;
                        }
                        Err(error) => {
                            eprintln!(
                                "netcenterd: rejected application upload nft match {}: {}",
                                cgroup, error
                            );
                            skipped_errors.push(error);
                        }
                    }
                }
                if !installed_candidate {
                    eprintln!(
                        "netcenterd: skipped application upload cgroup path {}",
                        cgroup_path
                    );
                }
            }
        }
        if installed_rules == 0 && !entries.is_empty() {
            return Err(format!(
                "no application upload cgroup nft rules could be installed: {}",
                skipped_errors.join("; ")
            ));
        }
        Ok(ApplicationUploadNftReport {
            broad_fallback_rule_ids,
        })
    }

    fn apply_application_upload_tc_rules(
        &self,
        interface: &str,
        entries: &[ApplicationUploadPlanEntry],
    ) -> Result<(), String> {
        let _ = self.run_tc(&["qdisc", "del", "dev", interface, "root"]);
        self.run_tc(&[
            "qdisc",
            "add",
            "dev",
            interface,
            "root",
            "handle",
            APP_UPLOAD_QDISC_HANDLE,
            "htb",
            "default",
            "1",
        ])?;
        let _ = self.run_tc(&[
            "class",
            "del",
            "dev",
            interface,
            "classid",
            APP_UPLOAD_DEFAULT_CLASS,
        ]);
        self.run_tc(&[
            "class",
            "add",
            "dev",
            interface,
            "parent",
            APP_UPLOAD_QDISC_HANDLE,
            "classid",
            APP_UPLOAD_DEFAULT_CLASS,
            "htb",
            "rate",
            APP_UPLOAD_UNLIMITED_BITS_PER_SECOND,
            "ceil",
            APP_UPLOAD_UNLIMITED_BITS_PER_SECOND,
        ])?;
        let _ = self.run_tc(&[
            "filter",
            "del",
            "dev",
            interface,
            "parent",
            APP_UPLOAD_QDISC_HANDLE,
            "pref",
            APP_UPLOAD_FILTER_PREF,
        ]);

        for (index, entry) in entries.iter().enumerate() {
            let bits_per_second = entry
                .bytes_per_second
                .checked_mul(8)
                .ok_or_else(|| "application upload limit is too large".to_string())?;
            let mark = application_upload_mark(index)?;
            let classid = application_upload_classid(index)?;
            let _ = self.run_tc(&["class", "del", "dev", interface, "classid", &classid]);
            self.run_tc(&[
                "class",
                "add",
                "dev",
                interface,
                "parent",
                APP_UPLOAD_QDISC_HANDLE,
                "classid",
                &classid,
                "htb",
                "rate",
                &format!("{bits_per_second}bit"),
                "ceil",
                &format!("{bits_per_second}bit"),
            ])?;
            self.run_tc(&[
                "filter",
                "add",
                "dev",
                interface,
                "parent",
                APP_UPLOAD_QDISC_HANDLE,
                "protocol",
                "all",
                "pref",
                APP_UPLOAD_FILTER_PREF,
                "handle",
                &format!("0x{mark:08x}"),
                "fw",
                "classid",
                &classid,
            ])?;
        }
        Ok(())
    }

    fn cleanup_partial_download_setup(&self, interface: &str) {
        let _ = self.run_tc(&[
            "filter",
            "del",
            "dev",
            interface,
            "parent",
            "ffff:",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ]);
        let _ = self.run_tc(&["qdisc", "del", "dev", interface, "ingress"]);
        let _ = self.run_ip(&["link", "del", DOWNLOAD_IFB]);
    }

    fn ifb_exists(&self) -> Result<bool, String> {
        let output = Command::new(&self.ip_binary)
            .args(["link", "show", "dev", DOWNLOAD_IFB])
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.ip_binary))?;
        Ok(output.status.success())
    }

    fn has_ingress_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = self.tc_output(&["qdisc", "show", "dev", interface])?;
        Ok(matches!(
            netcenter_core::ingress_qdisc_state(&output),
            DiagnosticState::Ok
        ))
    }

    fn has_ingress_filters(&self, interface: &str) -> Result<bool, String> {
        Ok(!self
            .tc_output(&["filter", "show", "dev", interface, "parent", "ffff:"])?
            .trim()
            .is_empty())
    }

    fn tc_output(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new(&self.tc_binary)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.tc_binary))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(&self.tc_binary, args, &output))
        }
    }

    fn run_tc(&self, args: &[&str]) -> Result<(), String> {
        self.tc_output(args).map(|_| ())
    }

    fn run_ip(&self, args: &[&str]) -> Result<(), String> {
        let output = Command::new(&self.ip_binary)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.ip_binary))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error(&self.ip_binary, args, &output))
        }
    }

    fn nft_output(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new(&self.nft_binary)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.nft_binary))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(&self.nft_binary, args, &output))
        }
    }

    fn run_nft(&self, args: &[&str]) -> Result<(), String> {
        self.nft_output(args).map(|_| ())
    }
}

fn application_upload_mark(index: usize) -> Result<u32, String> {
    let offset = u32::try_from(index + 1)
        .map_err(|_| "too many application upload rules to mark".to_string())?;
    APP_UPLOAD_MARK_BASE
        .checked_add(offset)
        .ok_or_else(|| "too many application upload rules to mark".to_string())
}

fn application_upload_classid(index: usize) -> Result<String, String> {
    let offset = u32::try_from(index + 0x100)
        .map_err(|_| "too many application upload classes".to_string())?;
    Ok(format!("{APP_UPLOAD_CLASS_MAJOR}:{offset:x}"))
}

fn normalized_cgroup_path(path: &str) -> Result<String, String> {
    let normalized = path.trim().trim_start_matches('/').trim_end_matches('/');
    if normalized.is_empty() {
        Err("application cgroup path is empty".to_string())
    } else {
        Ok(normalized.to_string())
    }
}

fn cgroup_path_candidates(path: &str) -> Result<Vec<String>, String> {
    let normalized = normalized_cgroup_path(path)?;
    let mut candidates = Vec::new();
    push_cgroup_candidate(&mut candidates, normalized.clone());
    for ancestor in application_cgroup_ancestors(&normalized) {
        push_cgroup_candidate(&mut candidates, ancestor);
    }
    if let Ok(unescaped) = unescape_cgroup_path(&normalized)
        && unescaped != normalized
    {
        push_cgroup_candidate(&mut candidates, unescaped.clone());
        for ancestor in application_cgroup_ancestors(&unescaped) {
            push_cgroup_candidate(&mut candidates, ancestor);
        }
    }
    Ok(candidates)
}

fn push_cgroup_candidate(candidates: &mut Vec<String>, candidate: String) {
    if !candidates.contains(&candidate) {
        candidates.push(candidate);
    }
}

fn application_cgroup_ancestors(path: &str) -> Vec<String> {
    let parts = path
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    if parts.len() <= 1 {
        return Vec::new();
    }

    let mut ancestors = Vec::new();
    for level in (1..parts.len()).rev() {
        let ancestor = parts[..level].join("/");
        if ancestor.ends_with("/app.slice") {
            ancestors.push(ancestor);
            break;
        }
        if ancestor.contains("/app.slice/") {
            ancestors.push(ancestor);
        }
    }
    ancestors
}

fn is_broad_application_cgroup_match(path: &str) -> bool {
    path.ends_with("/app.slice")
}

fn unescape_cgroup_path(path: &str) -> Result<String, String> {
    let bytes = path.as_bytes();
    let mut unescaped = String::with_capacity(path.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'\\' && bytes.get(index + 1) == Some(&b'x') {
            let Some(hex) = path.get(index + 2..index + 4) else {
                return Err(format!("invalid cgroup escape in {path}"));
            };
            let value = u8::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid cgroup escape \\x{hex} in {path}"))?;
            unescaped.push(value as char);
            index += 4;
        } else {
            let Some(character) = path[index..].chars().next() else {
                break;
            };
            unescaped.push(character);
            index += character.len_utf8();
        }
    }

    Ok(unescaped)
}

fn cgroup_level(path: &str) -> Result<usize, String> {
    let level = path.split('/').filter(|part| !part.is_empty()).count();
    if level == 0 {
        Err("application cgroup path is empty".to_string())
    } else {
        Ok(level)
    }
}

fn nft_string_literal(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for character in value.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            _ => escaped.push(character),
        }
    }
    escaped.push('"');
    escaped
}

fn command_error(binary: &str, args: &[&str], output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let command = std::iter::once(binary)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    format!("{command} failed: {}", stderr.trim())
}

pub fn default_interface() -> Result<String, String> {
    let routes = fs::read_to_string("/proc/net/route")
        .map_err(|e| format!("failed to read /proc/net/route: {e}"))?;

    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 4 && fields[1] == "00000000").then(|| fields[0].to_string())
        })
        .next()
        .ok_or_else(|| "could not find an IPv4 default route".to_string())
}

pub fn reapply_persisted_rules(state: &DaemonState, tc: &TrafficControl) -> Result<(), String> {
    for rule in &state.rules {
        if !matches!(rule.target, RuleTarget::Global) {
            continue;
        }
        let bytes_per_second = validate_global_rule(rule)?;
        let interface = match rule.direction {
            Direction::Upload => tc.apply_global_upload(bytes_per_second)?,
            Direction::Download => tc.apply_global_download(bytes_per_second)?,
        };
        println!(
            "netcenterd: restored global {} limit on {interface}",
            rule.direction
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::AppIdentity;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn invokes_tc_for_global_upload() {
        let temp_dir = std::env::temp_dir().join(format!("netcenter-test-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let script_path = temp_dir.join("fake-tc");
        let args_path = temp_dir.join("args");
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\n",
                args_path.display()
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&script_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).unwrap();

        let tc = TrafficControl {
            tc_binary: script_path.to_string_lossy().into_owned(),
            ip_binary: "ip".to_string(),
            nft_binary: "nft".to_string(),
        };
        let interface = tc.apply_global_upload(1024).unwrap();
        let args = fs::read_to_string(&args_path).unwrap();
        assert_eq!(
            args.trim(),
            format!("qdisc replace dev {interface} root cake bandwidth 8192bit")
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn invokes_ifb_setup_for_global_download() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-download-test-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        fs::write(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                tc_args.display()
            ),
        )
        .unwrap();
        fs::write(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$1 $2 $3 $4\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB
            ),
        )
        .unwrap();
        for path in [&tc_script, &ip_script] {
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).unwrap();
        }

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
        };
        let interface = tc.apply_global_download(1024).unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();

        assert!(ip_log.contains(&format!("link add {DOWNLOAD_IFB} type ifb")));
        assert!(ip_log.contains(&format!("link set dev {DOWNLOAD_IFB} up")));
        assert!(tc_log.contains(&format!("qdisc add dev {interface} handle ffff: ingress")));
        assert!(tc_log.contains(&format!(
            "filter del dev {interface} parent ffff: pref {DOWNLOAD_FILTER_PREF}"
        )));
        assert!(tc_log.contains(&format!(
            "filter add dev {interface} parent ffff: protocol all pref {DOWNLOAD_FILTER_PREF} u32 match u32 0 0 action mirred egress redirect dev {DOWNLOAD_IFB}"
        )));
        assert!(tc_log.contains(&format!(
            "qdisc replace dev {DOWNLOAD_IFB} root cake bandwidth 8192bit"
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn applies_application_upload_with_nft_mark_and_tc_fw_class() {
        let temp_dir = std::env::temp_dir().join(format!(
            "netcenter-application-upload-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let nft_script = temp_dir.join("fake-nft");
        let tc_args = temp_dir.join("tc-args");
        let nft_args = temp_dir.join("nft-args");

        fs::write(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1 $2 $3\" = \"qdisc show dev\" ]; then echo 'qdisc noqueue 0: root refcnt 2'; fi\n\
                 exit 0\n",
                tc_args.display()
            ),
        )
        .unwrap();
        fs::write(
            &nft_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1 $2 $3 $4\" = \"list table inet {}\" ]; then exit 1; fi\n\
                 if [ \"$1 $2 $3 $4 $5\" = \"list chain inet {} {}\" ]; then exit 1; fi\n\
                 exit 0\n",
                nft_args.display(),
                APP_UPLOAD_NFT_TABLE,
                APP_UPLOAD_NFT_TABLE,
                APP_UPLOAD_NFT_CHAIN,
            ),
        )
        .unwrap();
        for path in [&tc_script, &nft_script] {
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).unwrap();
        }

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: "ip".to_string(),
            nft_binary: nft_script.to_string_lossy().into_owned(),
        };
        let result = tc
            .apply_application_upload(&ApplicationUploadPlan {
                entries: vec![ApplicationUploadPlanEntry {
                    rule_id: "application-upload-desktop://org.example.App".to_string(),
                    identity: AppIdentity::DesktopId("org.example.App".to_string()),
                    display_name: "Example".to_string(),
                    bytes_per_second: 1024,
                    cgroup_paths: vec![
                        "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
                    ],
                    pids: vec![42],
                }],
                skipped: Vec::new(),
            })
            .unwrap();
        let interface = result.interface;
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let nft_log = fs::read_to_string(nft_args).unwrap();

        assert!(result.broad_fallback_rule_ids.is_empty());
        assert!(nft_log.contains(&format!("add table inet {APP_UPLOAD_NFT_TABLE}")));
        assert!(nft_log.contains(&format!(
            "add chain inet {APP_UPLOAD_NFT_TABLE} {APP_UPLOAD_NFT_CHAIN} {{ type route hook output priority mangle; policy accept; }}"
        )));
        assert!(nft_log.contains(&format!(
            "flush chain inet {APP_UPLOAD_NFT_TABLE} {APP_UPLOAD_NFT_CHAIN}"
        )));
        assert!(nft_log.contains(
            "add rule inet netcenter app_upload socket cgroupv2 level 4 \"user.slice/user-1000.slice/app.slice/app-example.scope\" counter meta mark set 0x4e430001"
        ));
        assert!(tc_log.contains(&format!("qdisc del dev {interface} root")));
        assert!(tc_log.contains(&format!(
            "qdisc add dev {interface} root handle {APP_UPLOAD_QDISC_HANDLE} htb default 1"
        )));
        assert!(tc_log.contains(&format!("class del dev {interface} classid 4e43:100")));
        assert!(tc_log.contains(&format!(
            "class add dev {interface} parent {APP_UPLOAD_QDISC_HANDLE} classid 4e43:100 htb rate 8192bit ceil 8192bit"
        )));
        assert!(tc_log.contains(&format!(
            "filter del dev {interface} parent {APP_UPLOAD_QDISC_HANDLE} pref {APP_UPLOAD_FILTER_PREF}"
        )));
        assert!(tc_log.contains(&format!(
            "filter add dev {interface} parent {APP_UPLOAD_QDISC_HANDLE} protocol all pref {APP_UPLOAD_FILTER_PREF} handle 0x4e430001 fw classid 4e43:100"
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn reports_broad_application_upload_fallback() {
        use netcenter_core::AppIdentity;
        use std::os::unix::fs::PermissionsExt;

        let temp_dir = std::env::temp_dir().join(format!(
            "netcenter-app-upload-broad-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).unwrap();
        let nft_script = temp_dir.join("nft");
        let nft_args = temp_dir.join("nft.args");

        fs::write(
            &nft_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1 $2 $3 $4\" = \"list table inet {}\" ]; then exit 1; fi\n\
                 if [ \"$1 $2 $3 $4 $5\" = \"list chain inet {} {}\" ]; then exit 1; fi\n\
                 case \"$*\" in\n\
                   *app-browser.scope*) echo 'missing app scope' >&2; exit 1 ;;\n\
                 esac\n\
                 exit 0\n",
                nft_args.display(),
                APP_UPLOAD_NFT_TABLE,
                APP_UPLOAD_NFT_TABLE,
                APP_UPLOAD_NFT_CHAIN,
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&nft_script).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&nft_script, permissions).unwrap();

        let tc = TrafficControl {
            tc_binary: "true".to_string(),
            ip_binary: "ip".to_string(),
            nft_binary: nft_script.to_string_lossy().into_owned(),
        };
        let result = tc
            .apply_application_upload(&ApplicationUploadPlan {
                entries: vec![ApplicationUploadPlanEntry {
                    rule_id: "application-upload-desktop://org.example.Browser".to_string(),
                    identity: AppIdentity::DesktopId("org.example.Browser".to_string()),
                    display_name: "Browser".to_string(),
                    bytes_per_second: 1024,
                    cgroup_paths: vec![
                        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope/session.scope".to_string(),
                    ],
                    pids: vec![42],
                }],
                skipped: Vec::new(),
            })
            .unwrap();

        assert_eq!(
            result.broad_fallback_rule_ids,
            vec!["application-upload-desktop://org.example.Browser".to_string()]
        );
        assert!(fs::read_to_string(nft_args).unwrap().contains(
            "add rule inet netcenter app_upload socket cgroupv2 level 4 \"user.slice/user-1000.slice/user@1000.service/app.slice\" counter meta mark set 0x4e430001"
        ));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn derives_cgroup_level_from_normalized_path() {
        let normalized =
            normalized_cgroup_path("/user.slice/user-1000.slice/app.slice/app-example.scope/")
                .unwrap();

        assert_eq!(
            normalized,
            "user.slice/user-1000.slice/app.slice/app-example.scope"
        );
        assert_eq!(cgroup_level(&normalized).unwrap(), 4);
    }

    #[test]
    fn keeps_raw_systemd_cgroup_path_and_adds_unescaped_candidate() {
        let candidates = cgroup_path_candidates(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-google\\x2dchrome@abc.service",
        )
        .unwrap();

        assert_eq!(
            candidates,
            vec![
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-google\\x2dchrome@abc.service".to_string(),
                "user.slice/user-1000.slice/user@1000.service/app.slice".to_string(),
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-google-chrome@abc.service".to_string(),
            ]
        );
        assert_eq!(cgroup_level(&candidates[0]).unwrap(), 5);
    }

    #[test]
    fn includes_only_application_cgroup_ancestors() {
        let ancestors = application_cgroup_ancestors(
            "user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope/session.scope",
        );

        assert_eq!(
            ancestors,
            vec![
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope"
                    .to_string(),
                "user.slice/user-1000.slice/user@1000.service/app.slice".to_string(),
            ]
        );
    }

    #[test]
    fn quotes_nft_string_literals() {
        assert_eq!(
            nft_string_literal("user.slice/app-\"quoted\"\\path.scope"),
            "\"user.slice/app-\\\"quoted\\\"\\\\path.scope\""
        );
    }
}
