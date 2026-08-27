use crate::application_enforcement::{
    ApplicationDownloadPlan, ApplicationDownloadPlanEntry, ApplicationSocketFlow,
    ApplicationUploadPlan, ApplicationUploadPlanEntry, TransportProtocol,
};
use crate::bpf_backend::{DEFAULT_PIN_DIR as DEFAULT_BPF_PIN_DIR, INGRESS_ACTION_PROGRAM_NAME};
use crate::cgroup_match::{cgroup_level, cgroup_path_candidates, nft_string_literal};
use crate::state::{DaemonState, validate_global_rule};
use netcenter_core::{DiagnosticState, Direction, RuleTarget, ServiceDiagnostics};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

pub const DOWNLOAD_IFB: &str = "ifb-netcenter";
pub const DOWNLOAD_FILTER_PREF: &str = "49152";
pub const APP_UPLOAD_FILTER_PREF: &str = "49160";
pub const APP_DOWNLOAD_FW_FILTER_PREF: &str = "49169";
pub const APP_DOWNLOAD_FILTER_PREF: &str = "49170";
const APP_DOWNLOAD_STAGING_FILTER_PREF: &str = "49171";
const APP_DOWNLOAD_IPV6_FILTER_PREF: &str = "49172";
const APP_DOWNLOAD_IPV6_STAGING_FILTER_PREF: &str = "49173";
const APP_UPLOAD_QDISC_HANDLE: &str = "4e43:";
const APP_UPLOAD_CLASS_MAJOR: &str = "4e43";
const APP_UPLOAD_DEFAULT_CLASS: &str = "4e43:1";
const APP_DOWNLOAD_QDISC_HANDLE: &str = "4e44:";
const APP_DOWNLOAD_CLASS_MAJOR: &str = "4e44";
const APP_DOWNLOAD_PARENT_CLASS: &str = "4e44:1";
const APP_DOWNLOAD_DEFAULT_CLASS: &str = "4e44:2";
const APP_DOWNLOAD_DEFAULT_MINOR: &str = "2";
const APP_DOWNLOAD_CLASS_QUANTUM_BYTES: &str = "1514";
const APP_UPLOAD_NFT_TABLE: &str = "netcenter";
const APP_UPLOAD_NFT_CHAIN: &str = "app_upload";
const APP_UPLOAD_MARK_BASE: u32 = 0x4e43_0000;
// The experimental BPF object currently accepts the 0x4e43 mark family. Upload
// and download classification happen on different devices, so sharing the mark
// family is safe for this prototype.
const APP_DOWNLOAD_MARK_BASE: u32 = 0x4e43_0000;
const APP_UPLOAD_MIN_CLASS_MINOR: u16 = 0x100;
const APP_UPLOAD_MAX_CLASS_MINOR: u16 = 0xfffe;
const APP_UPLOAD_UNLIMITED_BITS_PER_SECOND: &str = "1000000000000bit";
const APP_DOWNLOAD_MIN_CLASS_MINOR: u16 = 0x100;
const APP_DOWNLOAD_MAX_CLASS_MINOR: u16 = 0xfffe;
const APP_DOWNLOAD_UNLIMITED_BITS_PER_SECOND: &str = "1000000000000bit";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationUploadApplyResult {
    pub interface: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDownloadApplyResult {
    pub interface: String,
}

struct ApplicationUploadClassifier<'a> {
    entry: &'a ApplicationUploadPlanEntry,
    mark: u32,
    classid: String,
}

struct ApplicationDownloadClassifier<'a> {
    entry: &'a ApplicationDownloadPlanEntry,
    mark: u32,
    classid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDownloadCgroupMark {
    pub rule_id: String,
    pub cgroup_path: String,
    pub mark: u32,
    pub classid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDownloadClassCounter {
    pub rule_id: String,
    pub classid: String,
    pub bytes: u64,
    pub packets: u64,
}

#[derive(Clone)]
pub struct TrafficControl {
    pub(crate) tc_binary: String,
    pub(crate) ip_binary: String,
    pub(crate) nft_binary: String,
    pub(crate) bpf_download_enabled: bool,
    pub(crate) bpf_pin_dir: PathBuf,
}

impl TrafficControl {
    pub fn set_bpf_download_enabled(&mut self, enabled: bool) {
        self.bpf_download_enabled = enabled;
    }

    pub fn from_environment() -> Self {
        Self {
            tc_binary: std::env::var("NETCENTER_TC").unwrap_or_else(|_| "tc".to_string()),
            ip_binary: std::env::var("NETCENTER_IP").unwrap_or_else(|_| "ip".to_string()),
            nft_binary: std::env::var("NETCENTER_NFT").unwrap_or_else(|_| "nft".to_string()),
            bpf_download_enabled: false,
            bpf_pin_dir: std::env::var("NETCENTER_BPF_PIN_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from(DEFAULT_BPF_PIN_DIR)),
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
        let interface = default_interface()?;
        self.ensure_download_redirect_available(&interface)?;
        self.apply_download_htb_tc_rules(Some(bytes_per_second), &[])?;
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
            "ingress",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ])?;
        self.remove_empty_legacy_ingress_qdisc(&interface)?;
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
                });
        }

        let interface = default_interface()?;
        self.ensure_application_upload_root_available(&interface)?;
        let classifiers = application_upload_classifiers(&plan.entries)?;
        self.apply_application_upload_nft_rules(&classifiers)?;
        let setup_result = self.apply_application_upload_tc_rules(&interface, &classifiers);
        if let Err(error) = setup_result {
            let _ = self.clear_application_upload();
            return Err(error);
        }
        Ok(ApplicationUploadApplyResult { interface })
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

    pub fn apply_application_download(
        &self,
        plan: &ApplicationDownloadPlan,
        global_limit: Option<u64>,
    ) -> Result<ApplicationDownloadApplyResult, String> {
        if plan.entries.is_empty() {
            if let Some(global_limit) = global_limit {
                return self
                    .apply_global_download(global_limit)
                    .map(|interface| ApplicationDownloadApplyResult { interface });
            }
            return self.clear_application_download().map(|interface| {
                ApplicationDownloadApplyResult {
                    interface: interface.unwrap_or_default(),
                }
            });
        }

        let interface = default_interface()?;
        self.ensure_download_redirect_available(&interface)?;
        let classifiers = application_download_classifiers(&plan.entries)?;
        self.apply_download_htb_tc_rules(global_limit, &classifiers)?;
        Ok(ApplicationDownloadApplyResult { interface })
    }

    pub fn refresh_application_download(
        &self,
        plan: &ApplicationDownloadPlan,
        global_limit: Option<u64>,
    ) -> Result<ApplicationDownloadApplyResult, String> {
        if plan.entries.is_empty() {
            if let Some(global_limit) = global_limit {
                return self
                    .apply_global_download(global_limit)
                    .map(|interface| ApplicationDownloadApplyResult { interface });
            }
            return self.clear_application_download().map(|interface| {
                ApplicationDownloadApplyResult {
                    interface: interface.unwrap_or_default(),
                }
            });
        }

        let interface = default_interface()?;
        self.ensure_download_redirect_available(&interface)?;
        let classifiers = application_download_classifiers(&plan.entries)?;
        if self.has_application_download_qdisc()? {
            self.refresh_download_htb_tc_rules(global_limit, &classifiers)?;
        } else {
            self.apply_download_htb_tc_rules(global_limit, &classifiers)?;
        }
        Ok(ApplicationDownloadApplyResult { interface })
    }

    pub fn application_download_class_counters(
        &self,
        entries: &[ApplicationDownloadPlanEntry],
    ) -> Result<Vec<ApplicationDownloadClassCounter>, String> {
        if entries.is_empty() || !self.ifb_exists()? || !self.has_application_download_qdisc()? {
            return Ok(Vec::new());
        }

        let classifiers = application_download_classifiers(entries)?;
        let stats_output = self.tc_output(&["-s", "class", "show", "dev", DOWNLOAD_IFB])?;
        let stats_by_classid =
            netcenter_core::app_upload_class_stats(&stats_output, APP_DOWNLOAD_CLASS_MAJOR)
                .into_iter()
                .map(|stat| (stat.classid.clone(), stat))
                .collect::<BTreeMap<_, _>>();

        Ok(classifiers
            .into_iter()
            .filter_map(|classifier| {
                let stat = stats_by_classid.get(&classifier.classid)?;
                Some(ApplicationDownloadClassCounter {
                    rule_id: classifier.entry.rule_id.clone(),
                    classid: classifier.classid,
                    bytes: stat.bytes,
                    packets: stat.packets,
                })
            })
            .collect())
    }

    pub fn clear_application_download(&self) -> Result<Option<String>, String> {
        let interface = default_interface()?;
        if !self.ifb_exists()? {
            return Ok(None);
        }

        self.run_tc(&[
            "filter",
            "del",
            "dev",
            &interface,
            "ingress",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ])?;
        self.remove_empty_legacy_ingress_qdisc(&interface)?;
        self.run_tc(&["qdisc", "del", "dev", DOWNLOAD_IFB, "root"])?;
        self.run_ip(&["link", "del", DOWNLOAD_IFB])?;
        Ok(Some(interface))
    }

    pub fn remove_download_redirect_from_interface(&self, interface: &str) -> Result<bool, String> {
        let filter_present = match self.has_netcenter_redirect_filter(interface) {
            Ok(present) => present,
            Err(error) if is_absent_tc_error(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
        if !filter_present {
            return Ok(false);
        }

        if let Err(error) = self.run_tc(&[
            "filter",
            "del",
            "dev",
            interface,
            "ingress",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ]) && !is_absent_tc_error(&error)
        {
            return Err(error);
        }

        if let Err(error) = self.remove_empty_legacy_ingress_qdisc(interface)
            && !is_absent_tc_error(&error)
        {
            return Err(error);
        }
        Ok(true)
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
        match self.tc_output(&["filter", "show", "dev", interface, "ingress"]) {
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
            Ok(output) => {
                let cake_state = netcenter_core::root_cake_qdisc_state(&output);
                if matches!(cake_state, DiagnosticState::Ok) {
                    cake_state
                } else {
                    netcenter_core::app_download_htb_qdisc_state(&output, APP_DOWNLOAD_QDISC_HANDLE)
                }
            }
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn has_root_cake_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output =
            command_output_with_retry(&self.tc_binary, &["qdisc", "show", "dev", interface])?;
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

    fn has_application_download_qdisc(&self) -> Result<bool, String> {
        let output = self.tc_output(&["qdisc", "show", "dev", DOWNLOAD_IFB])?;
        Ok(output.contains(&format!("qdisc htb {APP_DOWNLOAD_QDISC_HANDLE} root")))
    }

    fn ensure_download_redirect_available(&self, interface: &str) -> Result<(), String> {
        let created_ifb = if !self.ifb_exists()? {
            if self.has_ingress_qdisc(interface)?
                && !self.has_netcenter_redirect_filter(interface)?
                && self.has_ingress_filters(interface)?
            {
                return Err(format!(
                    "{interface} already has unmanaged ingress traffic-control configuration; refusing to overwrite it"
                ));
            }
            self.run_ip(&["link", "add", DOWNLOAD_IFB, "type", "ifb"])?;
            true
        } else {
            false
        };

        let mut created_ingress_qdisc = false;
        let setup_result = (|| {
            self.run_ip(&["link", "set", "dev", DOWNLOAD_IFB, "up"])?;
            if !self.has_ingress_qdisc(interface)? {
                self.run_tc(&[
                    "qdisc", "add", "dev", interface, "handle", "ffff:", "ingress",
                ])?;
                created_ingress_qdisc = true;
            } else if !self.has_netcenter_redirect_filter(interface)?
                && self.has_ingress_filters(interface)?
            {
                return Err(format!(
                    "{interface} already has unmanaged ingress filters; refusing to overwrite them"
                ));
            }

            let _ = self.run_tc(&[
                "filter",
                "del",
                "dev",
                interface,
                "ingress",
                "pref",
                DOWNLOAD_FILTER_PREF,
            ]);
            self.run_tc_owned(&self.download_redirect_filter_args(interface))
        })();

        if let Err(error) = setup_result {
            self.cleanup_partial_download_setup(interface, created_ingress_qdisc, created_ifb);
            return Err(error);
        }

        Ok(())
    }

    fn download_redirect_filter_args(&self, interface: &str) -> Vec<String> {
        let mut args = vec![
            "filter".to_string(),
            "add".to_string(),
            "dev".to_string(),
            interface.to_string(),
            "ingress".to_string(),
            "protocol".to_string(),
            "all".to_string(),
            "pref".to_string(),
            DOWNLOAD_FILTER_PREF.to_string(),
            "u32".to_string(),
            "match".to_string(),
            "u32".to_string(),
            "0".to_string(),
            "0".to_string(),
        ];
        if let Some(program_pin) = self.download_ingress_action_program_pin() {
            args.extend([
                "action".to_string(),
                "bpf".to_string(),
                "object-pinned".to_string(),
                program_pin.to_string_lossy().into_owned(),
            ]);
        }
        args.extend([
            "action".to_string(),
            "mirred".to_string(),
            "egress".to_string(),
            "redirect".to_string(),
            "dev".to_string(),
            DOWNLOAD_IFB.to_string(),
        ]);
        args
    }

    fn download_ingress_action_program_pin(&self) -> Option<PathBuf> {
        if !self.bpf_download_enabled {
            return None;
        }
        let program_pin = self
            .bpf_pin_dir
            .join("programs")
            .join(INGRESS_ACTION_PROGRAM_NAME);
        program_pin.exists().then_some(program_pin)
    }

    fn apply_application_upload_nft_rules(
        &self,
        classifiers: &[ApplicationUploadClassifier<'_>],
    ) -> Result<(), String> {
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
        for classifier in classifiers {
            let entry = classifier.entry;
            let mark = classifier.mark;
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
        if installed_rules == 0 && !classifiers.is_empty() {
            return Err(format!(
                "no application upload cgroup nft rules could be installed: {}",
                skipped_errors.join("; ")
            ));
        }
        Ok(())
    }

    fn apply_application_upload_tc_rules(
        &self,
        interface: &str,
        classifiers: &[ApplicationUploadClassifier<'_>],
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

        for classifier in classifiers {
            let entry = classifier.entry;
            let bits_per_second = entry
                .bytes_per_second
                .checked_mul(8)
                .ok_or_else(|| "application upload limit is too large".to_string())?;
            let mark = classifier.mark;
            let classid = classifier.classid.as_str();
            let _ = self.run_tc(&["class", "del", "dev", interface, "classid", classid]);
            self.run_tc(&[
                "class",
                "add",
                "dev",
                interface,
                "parent",
                APP_UPLOAD_QDISC_HANDLE,
                "classid",
                classid,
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
                classid,
            ])?;
        }
        Ok(())
    }

    fn apply_download_htb_tc_rules(
        &self,
        global_limit: Option<u64>,
        classifiers: &[ApplicationDownloadClassifier<'_>],
    ) -> Result<(), String> {
        let parent_bits_per_second = download_parent_bits_per_second(global_limit)?;
        let _ = self.run_tc(&["qdisc", "del", "dev", DOWNLOAD_IFB, "root"]);
        self.run_tc(&[
            "qdisc",
            "add",
            "dev",
            DOWNLOAD_IFB,
            "root",
            "handle",
            APP_DOWNLOAD_QDISC_HANDLE,
            "htb",
            "default",
            APP_DOWNLOAD_DEFAULT_MINOR,
        ])?;
        self.run_tc(&[
            "class",
            "add",
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_QDISC_HANDLE,
            "classid",
            APP_DOWNLOAD_PARENT_CLASS,
            "htb",
            "rate",
            &parent_bits_per_second,
            "ceil",
            &parent_bits_per_second,
        ])?;
        self.run_tc(&[
            "class",
            "add",
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_PARENT_CLASS,
            "classid",
            APP_DOWNLOAD_DEFAULT_CLASS,
            "htb",
            "rate",
            &parent_bits_per_second,
            "ceil",
            &parent_bits_per_second,
        ])?;
        let _ = self.delete_application_download_filters(APP_DOWNLOAD_STAGING_FILTER_PREF);
        let _ = self.delete_application_download_filters(APP_DOWNLOAD_FILTER_PREF);
        let _ = self.delete_application_download_fw_filters();

        for classifier in classifiers {
            let entry = classifier.entry;
            let bits_per_second = entry
                .bytes_per_second
                .checked_mul(8)
                .ok_or_else(|| "application download limit is too large".to_string())?;
            let classid = classifier.classid.as_str();
            let _ = self.run_tc(&["class", "del", "dev", DOWNLOAD_IFB, "classid", classid]);
            self.run_tc(&[
                "class",
                "add",
                "dev",
                DOWNLOAD_IFB,
                "parent",
                APP_DOWNLOAD_PARENT_CLASS,
                "classid",
                classid,
                "htb",
                "rate",
                &format!("{bits_per_second}bit"),
                "ceil",
                &format!("{bits_per_second}bit"),
                "quantum",
                APP_DOWNLOAD_CLASS_QUANTUM_BYTES,
            ])?;
            if self.bpf_download_enabled {
                self.add_application_download_fw_filter(classifier)?;
            }
        }
        for (flow, classid) in unambiguous_application_download_flower_assignments(classifiers) {
            self.add_application_download_filter(&flow, &classid)?;
        }
        Ok(())
    }

    fn refresh_download_htb_tc_rules(
        &self,
        global_limit: Option<u64>,
        classifiers: &[ApplicationDownloadClassifier<'_>],
    ) -> Result<(), String> {
        let parent_bits_per_second = download_parent_bits_per_second(global_limit)?;
        self.run_tc(&[
            "class",
            "replace",
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_QDISC_HANDLE,
            "classid",
            APP_DOWNLOAD_PARENT_CLASS,
            "htb",
            "rate",
            &parent_bits_per_second,
            "ceil",
            &parent_bits_per_second,
        ])?;
        self.run_tc(&[
            "class",
            "replace",
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_PARENT_CLASS,
            "classid",
            APP_DOWNLOAD_DEFAULT_CLASS,
            "htb",
            "rate",
            &parent_bits_per_second,
            "ceil",
            &parent_bits_per_second,
        ])?;
        for classifier in classifiers {
            self.replace_application_download_class(classifier)?;
        }
        if self.bpf_download_enabled {
            self.replace_application_download_fw_filters(classifiers)?;
        } else {
            let _ = self.delete_application_download_fw_filters();
        }

        let active_pref = self.active_application_download_filter_pref()?;
        let staging_pref = match active_pref {
            Some(APP_DOWNLOAD_FILTER_PREF) => APP_DOWNLOAD_STAGING_FILTER_PREF,
            Some(APP_DOWNLOAD_STAGING_FILTER_PREF) | None => APP_DOWNLOAD_FILTER_PREF,
            Some(_) => APP_DOWNLOAD_FILTER_PREF,
        };

        let _ = self.delete_application_download_filters(staging_pref);
        self.replace_application_download_filters(classifiers, staging_pref)?;
        if let Some(active_pref) = active_pref
            && active_pref != staging_pref
        {
            self.delete_application_download_filters(active_pref)?;
        }
        Ok(())
    }

    fn replace_application_download_class(
        &self,
        classifier: &ApplicationDownloadClassifier<'_>,
    ) -> Result<(), String> {
        let bits_per_second = classifier
            .entry
            .bytes_per_second
            .checked_mul(8)
            .ok_or_else(|| "application download limit is too large".to_string())?;
        self.run_tc(&[
            "class",
            "replace",
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_PARENT_CLASS,
            "classid",
            &classifier.classid,
            "htb",
            "rate",
            &format!("{bits_per_second}bit"),
            "ceil",
            &format!("{bits_per_second}bit"),
            "quantum",
            APP_DOWNLOAD_CLASS_QUANTUM_BYTES,
        ])
    }

    fn add_application_download_filter(
        &self,
        flow: &ApplicationSocketFlow,
        classid: &str,
    ) -> Result<(), String> {
        self.application_download_filter("add", APP_DOWNLOAD_FILTER_PREF, flow, classid)
    }

    fn add_application_download_fw_filter(
        &self,
        classifier: &ApplicationDownloadClassifier<'_>,
    ) -> Result<(), String> {
        self.application_download_fw_filter("add", classifier)
    }

    fn replace_application_download_fw_filters(
        &self,
        classifiers: &[ApplicationDownloadClassifier<'_>],
    ) -> Result<(), String> {
        let _ = self.delete_application_download_fw_filters();
        for classifier in classifiers {
            self.application_download_fw_filter("add", classifier)?;
        }
        Ok(())
    }

    fn delete_application_download_fw_filters(&self) -> Result<(), String> {
        self.run_tc(&[
            "filter",
            "del",
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_QDISC_HANDLE,
            "pref",
            APP_DOWNLOAD_FW_FILTER_PREF,
        ])
    }

    fn application_download_fw_filter(
        &self,
        operation: &str,
        classifier: &ApplicationDownloadClassifier<'_>,
    ) -> Result<(), String> {
        self.run_tc(&[
            "filter",
            operation,
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_QDISC_HANDLE,
            "protocol",
            "all",
            "pref",
            APP_DOWNLOAD_FW_FILTER_PREF,
            "handle",
            &format!("0x{:08x}", classifier.mark),
            "fw",
            "classid",
            &classifier.classid,
        ])
    }

    fn replace_application_download_filters(
        &self,
        classifiers: &[ApplicationDownloadClassifier<'_>],
        filter_pref: &str,
    ) -> Result<(), String> {
        for (flow, classid) in unambiguous_application_download_flower_assignments(classifiers) {
            self.application_download_filter("replace", filter_pref, &flow, &classid)?;
        }
        Ok(())
    }

    fn delete_application_download_filters(&self, filter_pref: &str) -> Result<(), String> {
        let mut first_error = None;
        for family_pref in application_download_filter_pref_pair(filter_pref)? {
            if let Err(error) = self.run_tc(&[
                "filter",
                "del",
                "dev",
                DOWNLOAD_IFB,
                "parent",
                APP_DOWNLOAD_QDISC_HANDLE,
                "pref",
                family_pref,
            ]) && !is_absent_tc_error(&error)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn active_application_download_filter_pref(&self) -> Result<Option<&'static str>, String> {
        let output = self.tc_output(&[
            "filter",
            "show",
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_QDISC_HANDLE,
        ])?;
        if has_application_download_filter_pref(&output, APP_DOWNLOAD_FILTER_PREF)
            || has_application_download_filter_pref(&output, APP_DOWNLOAD_IPV6_FILTER_PREF)
        {
            Ok(Some(APP_DOWNLOAD_FILTER_PREF))
        } else if has_application_download_filter_pref(&output, APP_DOWNLOAD_STAGING_FILTER_PREF)
            || has_application_download_filter_pref(&output, APP_DOWNLOAD_IPV6_STAGING_FILTER_PREF)
        {
            Ok(Some(APP_DOWNLOAD_STAGING_FILTER_PREF))
        } else {
            Ok(None)
        }
    }

    fn application_download_filter(
        &self,
        operation: &str,
        filter_pref: &str,
        flow: &ApplicationSocketFlow,
        classid: &str,
    ) -> Result<(), String> {
        let protocol = match flow.protocol {
            TransportProtocol::Tcp => "tcp",
            TransportProtocol::Udp => "udp",
        };
        let eth_protocol = match (&flow.local_addr, &flow.remote_addr) {
            (IpAddr::V4(_), IpAddr::V4(_)) => "ip",
            (IpAddr::V6(_), IpAddr::V6(_)) => "ipv6",
            _ => {
                return Err(
                    "application download flow has mixed local/remote IP families".to_string(),
                );
            }
        };
        let filter_pref = application_download_filter_pref(filter_pref, eth_protocol)?;
        let local_addr = flow.local_addr.to_string();
        let local_port = flow.local_port.to_string();
        let remote_addr = flow.remote_addr.to_string();
        let remote_port = flow.remote_port.to_string();
        let mut args = vec![
            "filter",
            operation,
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_QDISC_HANDLE,
            "protocol",
            eth_protocol,
            "pref",
            filter_pref,
            "flower",
            "ip_proto",
            protocol,
        ];
        if !flow.local_addr.is_unspecified() {
            args.extend(["dst_ip", local_addr.as_str()]);
        }
        args.extend(["dst_port", local_port.as_str()]);
        if !flow.remote_addr.is_unspecified() && flow.remote_port != 0 {
            args.extend([
                "src_ip",
                remote_addr.as_str(),
                "src_port",
                remote_port.as_str(),
            ]);
        }
        args.extend(["classid", classid]);
        self.run_tc(&args)
    }

    fn cleanup_partial_download_setup(
        &self,
        interface: &str,
        created_ingress_qdisc: bool,
        created_ifb: bool,
    ) {
        let _ = self.run_tc(&[
            "filter",
            "del",
            "dev",
            interface,
            "ingress",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ]);
        if created_ingress_qdisc {
            let _ = self.run_tc(&["qdisc", "del", "dev", interface, "ingress"]);
        }
        if created_ifb {
            let _ = self.run_ip(&["link", "del", DOWNLOAD_IFB]);
        }
    }

    pub(crate) fn ifb_exists(&self) -> Result<bool, String> {
        let output =
            command_output_with_retry(&self.ip_binary, &["link", "show", "dev", DOWNLOAD_IFB])?;
        Ok(output.status.success())
    }

    fn has_ingress_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = self.tc_output(&["qdisc", "show", "dev", interface])?;
        Ok(matches!(
            netcenter_core::ingress_qdisc_state(&output),
            DiagnosticState::Ok
        ))
    }

    fn remove_empty_legacy_ingress_qdisc(&self, interface: &str) -> Result<(), String> {
        if self.has_ingress_filters(interface)? {
            return Ok(());
        }

        let output = self.tc_output(&["qdisc", "show", "dev", interface])?;
        if output.lines().any(|line| line.contains("qdisc ingress ")) {
            self.run_tc(&["qdisc", "del", "dev", interface, "ingress"])?;
        }
        Ok(())
    }

    fn has_ingress_filters(&self, interface: &str) -> Result<bool, String> {
        Ok(!self
            .tc_output(&["filter", "show", "dev", interface, "ingress"])?
            .trim()
            .is_empty())
    }

    fn has_netcenter_redirect_filter(&self, interface: &str) -> Result<bool, String> {
        let output = self.tc_output(&["filter", "show", "dev", interface, "ingress"])?;
        Ok(has_netcenter_redirect_filter_output(&output))
    }

    pub(crate) fn tc_output(&self, args: &[&str]) -> Result<String, String> {
        let output = command_output_with_retry(&self.tc_binary, args)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(&self.tc_binary, args, &output))
        }
    }

    fn run_tc(&self, args: &[&str]) -> Result<(), String> {
        self.tc_output(args).map(|_| ())
    }

    fn run_tc_owned(&self, args: &[String]) -> Result<(), String> {
        let arg_refs = args.iter().map(String::as_str).collect::<Vec<_>>();
        self.run_tc(&arg_refs)
    }

    pub(crate) fn interface_names(&self) -> Result<Vec<String>, String> {
        self.ip_output(&["-o", "link", "show"])
            .map(|output| parse_interface_names(&output))
    }

    fn ip_output(&self, args: &[&str]) -> Result<String, String> {
        let output = command_output_with_retry(&self.ip_binary, args)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(&self.ip_binary, args, &output))
        }
    }

    pub(crate) fn run_ip(&self, args: &[&str]) -> Result<(), String> {
        self.ip_output(args).map(|_| ())
    }

    pub(crate) fn nft_output(&self, args: &[&str]) -> Result<String, String> {
        let output = command_output_with_retry(&self.nft_binary, args)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(&self.nft_binary, args, &output))
        }
    }

    pub(crate) fn run_nft(&self, args: &[&str]) -> Result<(), String> {
        self.nft_output(args).map(|_| ())
    }
}

fn application_upload_classifiers(
    entries: &[ApplicationUploadPlanEntry],
) -> Result<Vec<ApplicationUploadClassifier<'_>>, String> {
    let mut used_minors = HashSet::new();
    let mut sorted_entries = entries.iter().collect::<Vec<_>>();
    sorted_entries.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
    sorted_entries
        .into_iter()
        .map(|entry| {
            let minor = application_rule_class_minor(
                &entry.rule_id,
                APP_UPLOAD_MIN_CLASS_MINOR,
                APP_UPLOAD_MAX_CLASS_MINOR,
                &mut used_minors,
            )?;
            Ok(ApplicationUploadClassifier {
                entry,
                mark: APP_UPLOAD_MARK_BASE | u32::from(minor),
                classid: application_upload_classid(minor),
            })
        })
        .collect()
}

fn application_download_classifiers(
    entries: &[ApplicationDownloadPlanEntry],
) -> Result<Vec<ApplicationDownloadClassifier<'_>>, String> {
    let mut used_minors = HashSet::new();
    let mut sorted_entries = entries.iter().collect::<Vec<_>>();
    sorted_entries.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
    sorted_entries
        .into_iter()
        .map(|entry| {
            let minor = application_rule_class_minor(
                &entry.rule_id,
                APP_DOWNLOAD_MIN_CLASS_MINOR,
                APP_DOWNLOAD_MAX_CLASS_MINOR,
                &mut used_minors,
            )?;
            Ok(ApplicationDownloadClassifier {
                entry,
                mark: APP_DOWNLOAD_MARK_BASE | u32::from(minor),
                classid: application_download_classid(minor),
            })
        })
        .collect()
}

fn unambiguous_application_download_flower_assignments(
    classifiers: &[ApplicationDownloadClassifier<'_>],
) -> Vec<(ApplicationSocketFlow, String)> {
    let mut assignments = BTreeMap::<ApplicationSocketFlow, Option<String>>::new();
    for classifier in classifiers {
        for flow in &classifier.entry.flows {
            assignments
                .entry(flow.clone())
                .and_modify(|assigned_classid| {
                    if assigned_classid.as_deref() != Some(classifier.classid.as_str()) {
                        *assigned_classid = None;
                    }
                })
                .or_insert_with(|| Some(classifier.classid.clone()));
        }
    }

    assignments
        .into_iter()
        .filter_map(|(flow, classid)| classid.map(|classid| (flow, classid)))
        .collect()
}

pub fn application_download_cgroup_marks(
    entries: &[ApplicationDownloadPlanEntry],
) -> Result<Vec<ApplicationDownloadCgroupMark>, String> {
    let classifiers = application_download_classifiers(entries)?;
    let mut marks = Vec::new();
    for classifier in classifiers {
        for cgroup_path in &classifier.entry.cgroup_paths {
            marks.push(ApplicationDownloadCgroupMark {
                rule_id: classifier.entry.rule_id.clone(),
                cgroup_path: cgroup_path.clone(),
                mark: classifier.mark,
                classid: classifier.classid.clone(),
            });
        }
    }
    marks.sort_by(|left, right| {
        left.rule_id
            .cmp(&right.rule_id)
            .then(left.cgroup_path.cmp(&right.cgroup_path))
    });
    marks.dedup();
    Ok(marks)
}

fn has_application_download_filter_pref(output: &str, filter_pref: &str) -> bool {
    output.lines().any(|line| {
        line.contains("flower")
            && line
                .split_whitespace()
                .zip(line.split_whitespace().skip(1))
                .any(|(current, next)| current == "pref" && next == filter_pref)
    })
}

fn application_download_filter_pref_pair(filter_pref: &str) -> Result<[&'static str; 2], String> {
    match filter_pref {
        APP_DOWNLOAD_FILTER_PREF => Ok([APP_DOWNLOAD_FILTER_PREF, APP_DOWNLOAD_IPV6_FILTER_PREF]),
        APP_DOWNLOAD_STAGING_FILTER_PREF => Ok([
            APP_DOWNLOAD_STAGING_FILTER_PREF,
            APP_DOWNLOAD_IPV6_STAGING_FILTER_PREF,
        ]),
        _ => Err(format!(
            "unsupported application download flower filter preference {filter_pref}"
        )),
    }
}

fn application_download_filter_pref(
    filter_pref: &str,
    eth_protocol: &str,
) -> Result<&'static str, String> {
    let [ipv4_pref, ipv6_pref] = application_download_filter_pref_pair(filter_pref)?;
    match eth_protocol {
        "ip" => Ok(ipv4_pref),
        "ipv6" => Ok(ipv6_pref),
        _ => Err(format!(
            "unsupported application download flower protocol {eth_protocol}"
        )),
    }
}

fn application_rule_class_minor(
    rule_id: &str,
    min_minor: u16,
    max_minor: u16,
    used_minors: &mut HashSet<u16>,
) -> Result<u16, String> {
    let range = u32::from(max_minor) - u32::from(min_minor) + 1;
    let mut minor = min_minor + (stable_rule_hash(rule_id) % range) as u16;
    for _ in 0..range {
        if used_minors.insert(minor) {
            return Ok(minor);
        }
        minor = if minor == max_minor {
            min_minor
        } else {
            minor + 1
        };
    }
    Err("too many application upload rules to assign classes".to_string())
}

fn application_upload_classid(minor: u16) -> String {
    format!("{APP_UPLOAD_CLASS_MAJOR}:{minor:x}")
}

fn application_download_classid(minor: u16) -> String {
    format!("{APP_DOWNLOAD_CLASS_MAJOR}:{minor:x}")
}

fn stable_rule_hash(value: &str) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for byte in value.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn download_parent_bits_per_second(global_limit: Option<u64>) -> Result<String, String> {
    global_limit
        .map(|bytes_per_second| {
            bytes_per_second
                .checked_mul(8)
                .map(|bits_per_second| format!("{bits_per_second}bit"))
                .ok_or_else(|| "download limit is too large".to_string())
        })
        .unwrap_or_else(|| Ok(APP_DOWNLOAD_UNLIMITED_BITS_PER_SECOND.to_string()))
}

fn command_error(binary: &str, args: &[&str], output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let command = std::iter::once(binary)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    format!("{command} failed: {}", stderr.trim())
}

fn parse_interface_names(output: &str) -> Vec<String> {
    output
        .lines()
        .filter_map(|line| {
            let name = line.split_whitespace().nth(1)?.trim_end_matches(':');
            let name = name.split('@').next().unwrap_or(name);
            (!name.is_empty()).then(|| name.to_string())
        })
        .collect()
}

fn has_netcenter_redirect_filter_output(output: &str) -> bool {
    let mut netcenter_filter = false;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("filter protocol ") {
            let fields = trimmed.split_whitespace().collect::<Vec<_>>();
            netcenter_filter = fields
                .windows(2)
                .any(|fields| fields == ["pref", DOWNLOAD_FILTER_PREF]);
        }
        if netcenter_filter && trimmed.contains("mirred") && trimmed.contains(DOWNLOAD_IFB) {
            return true;
        }
    }
    false
}

fn is_absent_tc_error(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    [
        "cannot find device",
        "no such device",
        "parent qdisc doesn't exists",
        "invalid handle",
        "no such file or directory",
        "cannot find specified filter chain",
        "cannot find filter",
        "filter with specified priority/protocol not found",
    ]
    .iter()
    .any(|needle| error.contains(needle))
}

fn command_output_with_retry(binary: &str, args: &[&str]) -> Result<Output, String> {
    let mut last_error = None;
    for _ in 0..5 {
        match Command::new(binary).args(args).output() {
            Ok(output) => return Ok(output),
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                last_error = Some(error);
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(format!("failed to run {binary}: {error}")),
        }
    }

    let error = last_error
        .map(|error| error.to_string())
        .unwrap_or_else(|| "Text file busy".to_string());
    Err(format!("failed to run {binary}: {error}"))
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
    use crate::cgroup_match::{application_cgroup_ancestors, normalized_cgroup_path};
    use netcenter_core::AppIdentity;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "netcenter-{name}-{}-{}",
            std::process::id(),
            NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn write_executable_script(path: &std::path::Path, contents: String) {
        let temp_path = path.with_extension("tmp");
        let mut file = fs::File::create(&temp_path).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        file.sync_all().unwrap();
        drop(file);

        let mut permissions = fs::metadata(&temp_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&temp_path, permissions).unwrap();
        fs::rename(temp_path, path).unwrap();
    }

    #[test]
    fn invokes_tc_for_global_upload() {
        let temp_dir = temp_dir("global-upload-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let script_path = temp_dir.join("fake-tc");
        let args_path = temp_dir.join("args");
        write_executable_script(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\n",
                args_path.display()
            ),
        );

        let tc = TrafficControl {
            tc_binary: script_path.to_string_lossy().into_owned(),
            ip_binary: "ip".to_string(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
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
    fn parses_interface_names_from_ip_output() {
        assert_eq!(
            parse_interface_names(
                "1: lo: <LOOPBACK,UP> mtu 65536\n\
                 2: wlan0: <BROADCAST,UP> mtu 1500\n\
                 7: tun0@NONE: <POINTOPOINT,UP> mtu 1500"
            ),
            vec!["lo", "wlan0", "tun0"]
        );
    }

    #[test]
    fn matches_redirect_action_only_within_netcenter_filter_block() {
        assert!(has_netcenter_redirect_filter_output(
            "filter protocol all pref 49152 u32 chain 0\n\
             filter protocol all pref 49152 u32 chain 0 fh 800::800 order 2048\n\
               action order 1: mirred (Egress Redirect to device ifb-netcenter)"
        ));
        assert!(!has_netcenter_redirect_filter_output(
            "filter protocol all pref 49152 u32 action pass\n\
             filter protocol all pref 1 u32 action mirred Egress Redirect to device ifb-netcenter"
        ));
    }

    #[test]
    fn invokes_ifb_setup_for_global_download() {
        let temp_dir = temp_dir("global-download-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                tc_args.display()
            ),
        );
        write_executable_script(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$1 $2 $3 $4\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };
        let interface = tc.apply_global_download(1024).unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();

        assert!(ip_log.contains(&format!("link add {DOWNLOAD_IFB} type ifb")));
        assert!(ip_log.contains(&format!("link set dev {DOWNLOAD_IFB} up")));
        assert!(tc_log.contains(&format!("qdisc add dev {interface} handle ffff: ingress")));
        assert!(tc_log.contains(&format!(
            "filter del dev {interface} ingress pref {DOWNLOAD_FILTER_PREF}"
        )));
        assert!(tc_log.contains(&format!(
            "filter add dev {interface} ingress protocol all pref {DOWNLOAD_FILTER_PREF} u32 match u32 0 0 action mirred egress redirect dev {DOWNLOAD_IFB}"
        )));
        assert!(tc_log.contains(&format!(
            "qdisc add dev {DOWNLOAD_IFB} root handle {APP_DOWNLOAD_QDISC_HANDLE} htb default {APP_DOWNLOAD_DEFAULT_MINOR}"
        )));
        assert!(tc_log.contains(&format!(
            "class add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} classid {APP_DOWNLOAD_PARENT_CLASS} htb rate 8192bit ceil 8192bit"
        )));
        assert!(tc_log.contains(&format!(
            "class add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_PARENT_CLASS} classid {APP_DOWNLOAD_DEFAULT_CLASS} htb rate 8192bit ceil 8192bit"
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn reuses_existing_clsact_for_download_redirect() {
        let temp_dir = temp_dir("reuse-clsact-download-redirect-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"qdisc show dev wlan0\" ]; then\n\
                   echo 'qdisc noqueue 0: root refcnt 2'\n\
                   echo 'qdisc clsact ffff: parent ffff:fff1'\n\
                 fi\n\
                 exit 0\n",
                tc_args.display(),
            ),
        );
        write_executable_script(
            &ip_script,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$*\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB,
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };

        tc.ensure_download_redirect_available("wlan0").unwrap();

        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();
        assert!(!tc_log.contains("qdisc add dev wlan0 handle ffff: ingress"));
        assert!(tc_log.contains(&format!(
            "filter add dev wlan0 ingress protocol all pref {DOWNLOAD_FILTER_PREF} u32 match u32 0 0 action mirred egress redirect dev {DOWNLOAD_IFB}"
        )));
        assert!(ip_log.contains(&format!("link add {DOWNLOAD_IFB} type ifb")));
        assert!(ip_log.contains(&format!("link set dev {DOWNLOAD_IFB} up")));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn failed_download_redirect_setup_preserves_existing_clsact() {
        let temp_dir = temp_dir("preserve-clsact-after-download-failure-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"qdisc show dev wlan0\" ]; then\n\
                   echo 'qdisc clsact ffff: parent ffff:fff1'\n\
                 fi\n\
                 case \"$*\" in\n\
                   \"filter add dev wlan0 ingress\"*) exit 1 ;;\n\
                 esac\n\
                 exit 0\n",
                tc_args.display(),
            ),
        );
        write_executable_script(
            &ip_script,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$*\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB,
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };

        assert!(tc.ensure_download_redirect_available("wlan0").is_err());

        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();
        assert!(!tc_log.contains("qdisc del dev wlan0 ingress"));
        assert!(ip_log.contains(&format!("link del {DOWNLOAD_IFB}")));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn removes_stale_download_redirect_after_interface_change() {
        let temp_dir = temp_dir("remove-stale-download-redirect-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let tc_args = temp_dir.join("tc-args");
        let deleted_marker = temp_dir.join("redirect-deleted");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"filter show dev wlan0 ingress\" ] && [ ! -f '{}' ]; then\n\
                   echo 'filter protocol all pref {} u32 action mirred Egress Redirect to device {}'\n\
                 fi\n\
                 if [ \"$*\" = \"filter del dev wlan0 ingress pref {}\" ]; then touch '{}'; fi\n\
                 if [ \"$*\" = \"qdisc show dev wlan0\" ]; then\n\
                   echo 'qdisc ingress ffff: parent ffff:fff1'\n\
                 fi\n\
                 exit 0\n",
                tc_args.display(),
                deleted_marker.display(),
                DOWNLOAD_FILTER_PREF,
                DOWNLOAD_IFB,
                DOWNLOAD_FILTER_PREF,
                deleted_marker.display(),
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: "ip".to_string(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };

        assert!(tc.remove_download_redirect_from_interface("wlan0").unwrap());
        let tc_log = fs::read_to_string(tc_args).unwrap();
        assert!(tc_log.contains(&format!(
            "filter del dev wlan0 ingress pref {DOWNLOAD_FILTER_PREF}"
        )));
        assert!(tc_log.contains("qdisc del dev wlan0 ingress"));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn removing_download_redirect_preserves_clsact() {
        let temp_dir = temp_dir("preserve-clsact-after-redirect-removal-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let tc_args = temp_dir.join("tc-args");
        let deleted_marker = temp_dir.join("redirect-deleted");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"filter show dev wlan0 ingress\" ] && [ ! -f '{}' ]; then\n\
                   echo 'filter protocol all pref {} u32 action mirred Egress Redirect to device {}'\n\
                 fi\n\
                 if [ \"$*\" = \"filter del dev wlan0 ingress pref {}\" ]; then touch '{}'; fi\n\
                 if [ \"$*\" = \"qdisc show dev wlan0\" ]; then\n\
                   echo 'qdisc clsact ffff: parent ffff:fff1'\n\
                 fi\n\
                 exit 0\n",
                tc_args.display(),
                deleted_marker.display(),
                DOWNLOAD_FILTER_PREF,
                DOWNLOAD_IFB,
                DOWNLOAD_FILTER_PREF,
                deleted_marker.display(),
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: "ip".to_string(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };

        assert!(tc.remove_download_redirect_from_interface("wlan0").unwrap());
        let tc_log = fs::read_to_string(tc_args).unwrap();
        assert!(tc_log.contains(&format!(
            "filter del dev wlan0 ingress pref {DOWNLOAD_FILTER_PREF}"
        )));
        assert!(!tc_log.contains("qdisc del dev wlan0 ingress"));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn inserts_bpf_action_before_download_redirect_when_pinned() {
        let temp_dir = temp_dir("download-bpf-action-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let bpf_pin_dir = temp_dir.join("bpf-pins");
        let bpf_action_pin = bpf_pin_dir
            .join("programs")
            .join(INGRESS_ACTION_PROGRAM_NAME);
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        fs::create_dir_all(bpf_action_pin.parent().unwrap()).unwrap();
        fs::write(&bpf_action_pin, "").unwrap();

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                tc_args.display()
            ),
        );
        write_executable_script(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$1 $2 $3 $4\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: true,
            bpf_pin_dir,
        };
        let interface = tc.apply_global_download(1024).unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();

        assert!(tc_log.contains(&format!(
            "filter add dev {interface} ingress protocol all pref {DOWNLOAD_FILTER_PREF} u32 match u32 0 0 action bpf object-pinned {} action mirred egress redirect dev {DOWNLOAD_IFB}",
            bpf_action_pin.display()
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn applies_application_upload_with_distinct_nft_marks_and_tc_fw_classes() {
        let temp_dir = temp_dir("application-upload-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let nft_script = temp_dir.join("fake-nft");
        let tc_args = temp_dir.join("tc-args");
        let nft_args = temp_dir.join("nft-args");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1 $2 $3\" = \"qdisc show dev\" ]; then echo 'qdisc noqueue 0: root refcnt 2'; fi\n\
                 exit 0\n",
                tc_args.display()
            ),
        );
        write_executable_script(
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
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: "ip".to_string(),
            nft_binary: nft_script.to_string_lossy().into_owned(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };
        let entries = vec![
            application_upload_entry(
                "application-upload-desktop://org.example.App",
                "org.example.App",
                "Example",
                1024,
                "/user.slice/user-1000.slice/app.slice/app-example.scope",
            ),
            application_upload_entry(
                "application-upload-desktop://org.example.Other",
                "org.example.Other",
                "Other",
                2048,
                "/user.slice/user-1000.slice/app.slice/app-other.scope",
            ),
        ];
        let expected_classifiers = application_upload_classifiers(&entries)
            .unwrap()
            .iter()
            .map(|classifier| {
                (
                    format!("0x{:08x}", classifier.mark),
                    classifier.classid.clone(),
                    normalized_cgroup_path(&classifier.entry.cgroup_paths[0]).unwrap(),
                    classifier.entry.bytes_per_second * 8,
                )
            })
            .collect::<Vec<_>>();
        assert_ne!(expected_classifiers[0].0, expected_classifiers[1].0);
        assert_ne!(expected_classifiers[0].1, expected_classifiers[1].1);

        let result = tc
            .apply_application_upload(&ApplicationUploadPlan {
                entries,
                skipped: Vec::new(),
            })
            .unwrap();
        let interface = result.interface;
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let nft_log = fs::read_to_string(nft_args).unwrap();

        assert!(nft_log.contains(&format!("add table inet {APP_UPLOAD_NFT_TABLE}")));
        assert!(nft_log.contains(&format!(
            "add chain inet {APP_UPLOAD_NFT_TABLE} {APP_UPLOAD_NFT_CHAIN} {{ type route hook output priority mangle; policy accept; }}"
        )));
        assert!(nft_log.contains(&format!(
            "flush chain inet {APP_UPLOAD_NFT_TABLE} {APP_UPLOAD_NFT_CHAIN}"
        )));
        assert!(tc_log.contains(&format!("qdisc del dev {interface} root")));
        assert!(tc_log.contains(&format!(
            "qdisc add dev {interface} root handle {APP_UPLOAD_QDISC_HANDLE} htb default 1"
        )));
        assert!(tc_log.contains(&format!(
            "filter del dev {interface} parent {APP_UPLOAD_QDISC_HANDLE} pref {APP_UPLOAD_FILTER_PREF}"
        )));
        for (mark, classid, cgroup_path, bits_per_second) in expected_classifiers {
            assert!(nft_log.contains(&format!(
                "add rule inet netcenter app_upload socket cgroupv2 level 4 \"{cgroup_path}\" counter meta mark set {mark}"
            )));
            assert!(tc_log.contains(&format!("class del dev {interface} classid {classid}")));
            assert!(tc_log.contains(&format!(
                "class add dev {interface} parent {APP_UPLOAD_QDISC_HANDLE} classid {classid} htb rate {bits_per_second}bit ceil {bits_per_second}bit"
            )));
            assert!(tc_log.contains(&format!(
                "filter add dev {interface} parent {APP_UPLOAD_QDISC_HANDLE} protocol all pref {APP_UPLOAD_FILTER_PREF} handle {mark} fw classid {classid}"
            )));
        }

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn derives_application_upload_classifiers_from_rule_ids() {
        let first = application_upload_entry(
            "application-upload-desktop://org.example.App",
            "org.example.App",
            "Example",
            1024,
            "/user.slice/user-1000.slice/app.slice/app-example.scope",
        );
        let second = application_upload_entry(
            "application-upload-desktop://org.example.Other",
            "org.example.Other",
            "Other",
            2048,
            "/user.slice/user-1000.slice/app.slice/app-other.scope",
        );
        let forward = classifier_ids(&[first.clone(), second.clone()]);
        let reverse = classifier_ids(&[second, first]);

        assert_eq!(
            forward["application-upload-desktop://org.example.App"],
            reverse["application-upload-desktop://org.example.App"]
        );
        assert_eq!(
            forward["application-upload-desktop://org.example.Other"],
            reverse["application-upload-desktop://org.example.Other"]
        );
        assert_ne!(
            forward["application-upload-desktop://org.example.App"],
            forward["application-upload-desktop://org.example.Other"]
        );
    }

    #[test]
    fn detects_application_download_filter_pref() {
        let output = "filter protocol ip pref 49170 flower chain 0\n\
                      filter protocol ip pref 49170 flower chain 0 handle 0x1 classid 4e44:100\n\
                      filter protocol ip pref 49172 bpf chain 0";

        assert!(has_application_download_filter_pref(
            output,
            APP_DOWNLOAD_FILTER_PREF
        ));
        assert!(!has_application_download_filter_pref(
            output,
            APP_DOWNLOAD_STAGING_FILTER_PREF
        ));
    }

    #[test]
    fn uses_distinct_ipv4_and_ipv6_flower_preferences() {
        assert_eq!(
            application_download_filter_pref(APP_DOWNLOAD_FILTER_PREF, "ip").unwrap(),
            APP_DOWNLOAD_FILTER_PREF
        );
        assert_eq!(
            application_download_filter_pref(APP_DOWNLOAD_FILTER_PREF, "ipv6").unwrap(),
            APP_DOWNLOAD_IPV6_FILTER_PREF
        );
        assert_eq!(
            application_download_filter_pref(APP_DOWNLOAD_STAGING_FILTER_PREF, "ipv6").unwrap(),
            APP_DOWNLOAD_IPV6_STAGING_FILTER_PREF
        );
    }

    #[test]
    fn treats_missing_filter_priority_as_absent() {
        assert!(is_absent_tc_error(
            "tc filter del failed: Error: Filter with specified priority/protocol not found."
        ));
    }

    #[test]
    fn applies_application_download_with_ifb_htb_and_flower_filters() {
        let temp_dir = temp_dir("application-download-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1 $2 $3\" = \"qdisc show dev\" ]; then echo 'qdisc noqueue 0: root refcnt 2'; fi\n\
                 exit 0\n",
                tc_args.display()
            ),
        );
        write_executable_script(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$1 $2 $3 $4\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };
        let entries = vec![application_download_entry(
            "application-download-desktop://org.example.App",
            "org.example.App",
            "Example",
            2048,
            vec![
                socket_flow(40_000, 443),
                ipv6_socket_flow(40_001, 443),
                udp_wildcard_socket_flow(50_000),
            ],
        )];
        let expected_classid = application_download_classifiers(&entries).unwrap()[0]
            .classid
            .clone();

        let result = tc
            .apply_application_download(
                &ApplicationDownloadPlan {
                    entries,
                    skipped: Vec::new(),
                },
                None,
            )
            .unwrap();
        let interface = result.interface;
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();

        assert!(ip_log.contains(&format!("link add {DOWNLOAD_IFB} type ifb")));
        assert!(ip_log.contains(&format!("link set dev {DOWNLOAD_IFB} up")));
        assert!(tc_log.contains(&format!("qdisc add dev {interface} handle ffff: ingress")));
        assert!(tc_log.contains(&format!(
            "filter add dev {interface} ingress protocol all pref {DOWNLOAD_FILTER_PREF} u32 match u32 0 0 action mirred egress redirect dev {DOWNLOAD_IFB}"
        )));
        assert!(tc_log.contains(&format!(
            "qdisc add dev {DOWNLOAD_IFB} root handle {APP_DOWNLOAD_QDISC_HANDLE} htb default {APP_DOWNLOAD_DEFAULT_MINOR}"
        )));
        assert!(tc_log.contains(&format!(
            "class add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} classid {APP_DOWNLOAD_PARENT_CLASS} htb rate {APP_DOWNLOAD_UNLIMITED_BITS_PER_SECOND} ceil {APP_DOWNLOAD_UNLIMITED_BITS_PER_SECOND}"
        )));
        assert!(tc_log.contains(&format!(
            "class add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_PARENT_CLASS} classid {APP_DOWNLOAD_DEFAULT_CLASS} htb rate {APP_DOWNLOAD_UNLIMITED_BITS_PER_SECOND} ceil {APP_DOWNLOAD_UNLIMITED_BITS_PER_SECOND}"
        )));
        assert!(tc_log.contains(&format!(
            "class add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_PARENT_CLASS} classid {expected_classid} htb rate 16384bit ceil 16384bit quantum {APP_DOWNLOAD_CLASS_QUANTUM_BYTES}"
        )));
        assert!(tc_log.contains(&format!(
            "filter add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} protocol ip pref {APP_DOWNLOAD_FILTER_PREF} flower ip_proto tcp dst_ip 192.168.1.2 dst_port 40000 src_ip 203.0.113.1 src_port 443 classid {expected_classid}"
        )));
        assert!(tc_log.contains(&format!(
            "filter add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} protocol ipv6 pref {APP_DOWNLOAD_IPV6_FILTER_PREF} flower ip_proto tcp dst_ip 2001:db8::2 dst_port 40001 src_ip 2001:db8::1 src_port 443 classid {expected_classid}"
        )));
        assert!(tc_log.contains(&format!(
            "filter add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} protocol ip pref {APP_DOWNLOAD_FILTER_PREF} flower ip_proto udp dst_port 50000 classid {expected_classid}"
        )));
        assert!(!tc_log.contains("dst_ip 0.0.0.0"));
        assert!(!tc_log.contains("src_ip 0.0.0.0"));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn omits_flower_flows_shared_by_multiple_application_rules() {
        let shared_mdns_flow = udp_multicast_socket_flow(5353);
        let first_unique_flow = socket_flow(40_000, 443);
        let second_unique_flow = socket_flow(40_001, 443);
        let entries = vec![
            application_download_entry(
                "application-download-desktop://org.example.First",
                "org.example.First",
                "First",
                2048,
                vec![shared_mdns_flow.clone(), first_unique_flow.clone()],
            ),
            application_download_entry(
                "application-download-desktop://org.example.Second",
                "org.example.Second",
                "Second",
                4096,
                vec![shared_mdns_flow.clone(), second_unique_flow.clone()],
            ),
        ];
        let classifiers = application_download_classifiers(&entries).unwrap();

        let assignments = unambiguous_application_download_flower_assignments(&classifiers);
        let assigned_flows = assignments
            .into_iter()
            .map(|(flow, _)| flow)
            .collect::<Vec<_>>();

        assert_eq!(assigned_flows.len(), 2);
        assert!(assigned_flows.contains(&first_unique_flow));
        assert!(assigned_flows.contains(&second_unique_flow));
        assert!(!assigned_flows.contains(&shared_mdns_flow));
    }

    #[test]
    fn applies_application_download_under_global_download_parent() {
        let temp_dir = temp_dir("application-download-global-parent-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1 $2 $3\" = \"qdisc show dev\" ]; then echo 'qdisc noqueue 0: root refcnt 2'; fi\n\
                 exit 0\n",
                tc_args.display()
            ),
        );
        write_executable_script(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$1 $2 $3 $4\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };
        let entries = vec![application_download_entry(
            "application-download-proc:steam",
            "steam",
            "Steam",
            2_750_000,
            vec![socket_flow(40_000, 443)],
        )];
        let expected_classid = application_download_classifiers(&entries).unwrap()[0]
            .classid
            .clone();

        tc.apply_application_download(
            &ApplicationDownloadPlan {
                entries,
                skipped: Vec::new(),
            },
            Some(3_125_000),
        )
        .unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();

        assert!(tc_log.contains(&format!(
            "class add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} classid {APP_DOWNLOAD_PARENT_CLASS} htb rate 25000000bit ceil 25000000bit"
        )));
        assert!(tc_log.contains(&format!(
            "class add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_PARENT_CLASS} classid {APP_DOWNLOAD_DEFAULT_CLASS} htb rate 25000000bit ceil 25000000bit"
        )));
        assert!(tc_log.contains(&format!(
            "class add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_PARENT_CLASS} classid {expected_classid} htb rate 22000000bit ceil 22000000bit quantum {APP_DOWNLOAD_CLASS_QUANTUM_BYTES}"
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn applies_application_download_fw_filters_for_bpf_marks() {
        let temp_dir = temp_dir("application-download-bpf-fw-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1 $2 $3\" = \"qdisc show dev\" ]; then echo 'qdisc noqueue 0: root refcnt 2'; fi\n\
                 exit 0\n",
                tc_args.display()
            ),
        );
        write_executable_script(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$1 $2 $3 $4\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: true,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };
        let entries = vec![application_download_entry(
            "application-download-proc:steam",
            "steam",
            "Steam",
            2_750_000,
            Vec::new(),
        )];
        let classifier = application_download_classifiers(&entries)
            .unwrap()
            .remove(0);
        let expected_mark = classifier.mark;
        let expected_classid = classifier.classid.clone();

        tc.apply_application_download(
            &ApplicationDownloadPlan {
                entries: entries.clone(),
                skipped: Vec::new(),
            },
            Some(3_125_000),
        )
        .unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();
        assert!(tc_log.contains(&format!(
            "filter add dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} protocol all pref {APP_DOWNLOAD_FW_FILTER_PREF} handle 0x{expected_mark:08x} fw classid {expected_classid}"
        )));
        assert!(tc_log.contains(&format!(
            "filter del dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} pref {APP_DOWNLOAD_FW_FILTER_PREF}"
        )));

        let marks = application_download_cgroup_marks(&entries).unwrap();
        assert_eq!(
            marks,
            vec![ApplicationDownloadCgroupMark {
                rule_id: "application-download-proc:steam".to_string(),
                cgroup_path: "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
                mark: expected_mark,
                classid: expected_classid,
            }]
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn reads_application_download_class_counters() {
        let temp_dir = temp_dir("application-download-class-counter-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");

        let entries = vec![application_download_entry(
            "application-download-proc:steam",
            "steam",
            "Steam",
            2_750_000,
            Vec::new(),
        )];
        let expected_classid = application_download_classifiers(&entries).unwrap()[0]
            .classid
            .clone();
        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1 $2 $3 $4\" = \"qdisc show dev {}\" ]; then echo 'qdisc htb {} root refcnt 2 r2q 10 default 0x2'; exit 0; fi\n\
                 if [ \"$1 $2 $3 $4 $5\" = \"-s class show dev {}\" ]; then printf '%s\\n' \\\n\
                   'class htb {} parent {} prio 0 rate 10Mbit ceil 10Mbit burst 1600b cburst 1600b' \\\n\
                   ' Sent 65431421 bytes 44957 pkt (dropped 16625, overlimits 39711 requeues 0)' \\\n\
                   ' backlog 50986b 32p requeues 0' \\\n\
                   'class htb {} parent {} prio 0 rate 25Mbit ceil 25Mbit burst 1600b cburst 1600b' \\\n\
                   ' Sent 306466 bytes 1366 pkt (dropped 0, overlimits 50 requeues 0)'; exit 0; fi\n\
                 exit 0\n",
                DOWNLOAD_IFB,
                APP_DOWNLOAD_QDISC_HANDLE,
                DOWNLOAD_IFB,
                expected_classid,
                APP_DOWNLOAD_PARENT_CLASS,
                APP_DOWNLOAD_DEFAULT_CLASS,
                APP_DOWNLOAD_PARENT_CLASS,
            ),
        );
        write_executable_script(&ip_script, "#!/bin/sh\nexit 0\n".to_string());

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: true,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };

        assert_eq!(
            tc.application_download_class_counters(&entries).unwrap(),
            vec![ApplicationDownloadClassCounter {
                rule_id: "application-download-proc:steam".to_string(),
                classid: expected_classid,
                bytes: 65_431_421,
                packets: 44_957,
            }]
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn refreshes_application_download_without_replacing_root_qdisc() {
        let temp_dir = temp_dir("application-download-refresh-test");
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        write_executable_script(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$1 $2 $3 $4\" = \"qdisc show dev {}\" ]; then echo 'qdisc htb {} root refcnt 2 r2q 10 default 0x1'; fi\n\
                 if [ \"$1 $2 $3\" = \"qdisc show dev\" ]; then echo 'qdisc ingress ffff: parent ffff:fff1 ----------------'; fi\n\
                 if [ \"$1 $2 $3 $4 $5 $6\" = \"filter show dev {} parent {}\" ]; then echo 'filter protocol ip pref {} flower chain 0 handle 0x1 classid {}:100'; fi\n\
                 if [ \"$1 $2 $3\" = \"filter show dev\" ]; then echo 'filter protocol all pref {} u32 chain 0 action order 1: mirred (Egress Redirect to device {})'; fi\n\
                 exit 0\n",
                tc_args.display(),
                DOWNLOAD_IFB,
                APP_DOWNLOAD_QDISC_HANDLE,
                DOWNLOAD_IFB,
                APP_DOWNLOAD_QDISC_HANDLE,
                APP_DOWNLOAD_FILTER_PREF,
                APP_DOWNLOAD_CLASS_MAJOR,
                DOWNLOAD_FILTER_PREF,
                DOWNLOAD_IFB
            ),
        );
        write_executable_script(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
                ip_args.display()
            ),
        );

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
            nft_binary: "nft".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        };
        let entries = vec![application_download_entry(
            "application-download-proc:steam",
            "steam",
            "Steam",
            2048,
            vec![socket_flow(40_000, 443)],
        )];
        let expected_classid = application_download_classifiers(&entries).unwrap()[0]
            .classid
            .clone();

        tc.refresh_application_download(
            &ApplicationDownloadPlan {
                entries,
                skipped: Vec::new(),
            },
            None,
        )
        .unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();

        assert!(!ip_log.contains(&format!("link add {DOWNLOAD_IFB} type ifb")));
        assert!(!tc_log.contains(&format!("qdisc del dev {DOWNLOAD_IFB} root")));
        assert!(!tc_log.contains(&format!(
            "qdisc add dev {DOWNLOAD_IFB} root handle {APP_DOWNLOAD_QDISC_HANDLE}"
        )));
        assert!(tc_log.contains(&format!(
            "class replace dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} classid {APP_DOWNLOAD_PARENT_CLASS}"
        )));
        assert!(tc_log.contains(&format!(
            "class replace dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_PARENT_CLASS} classid {APP_DOWNLOAD_DEFAULT_CLASS}"
        )));
        assert!(tc_log.contains(&format!(
            "class replace dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_PARENT_CLASS} classid {expected_classid} htb rate 16384bit ceil 16384bit quantum {APP_DOWNLOAD_CLASS_QUANTUM_BYTES}"
        )));
        assert!(tc_log.contains(&format!(
            "filter del dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} pref {APP_DOWNLOAD_STAGING_FILTER_PREF}"
        )));
        let staging_replace = format!(
            "filter replace dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} protocol ip pref {APP_DOWNLOAD_STAGING_FILTER_PREF} flower ip_proto tcp dst_ip 192.168.1.2 dst_port 40000 src_ip 203.0.113.1 src_port 443 classid {expected_classid}"
        );
        assert!(tc_log.contains(&format!(
            "filter del dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} pref {APP_DOWNLOAD_FILTER_PREF}"
        )));
        assert!(tc_log.contains(&staging_replace));
        assert!(
            tc_log.find(&staging_replace).unwrap()
                < tc_log
                    .find(&format!(
                        "filter del dev {DOWNLOAD_IFB} parent {APP_DOWNLOAD_QDISC_HANDLE} pref {APP_DOWNLOAD_FILTER_PREF}"
                    ))
                    .unwrap()
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn does_not_include_broad_application_upload_fallback() {
        let candidates = cgroup_path_candidates(
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope/session.scope",
        )
        .unwrap();

        assert_eq!(
            candidates,
            vec![
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope/session.scope".to_string(),
                "user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope"
                    .to_string(),
            ]
        );
        assert!(
            !candidates
                .iter()
                .any(|candidate| candidate.ends_with("/app.slice")),
            "must not install a broad app.slice fallback: {candidates:?}"
        );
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
            ]
        );
    }

    #[test]
    fn quotes_nft_string_literals() {
        assert_eq!(
            nft_string_literal("user.slice/app-\"quoted\"\\path.scope"),
            "\"user.slice/app-\\\"quoted\\\"\\path.scope\""
        );
    }

    fn classifier_ids(
        entries: &[ApplicationUploadPlanEntry],
    ) -> std::collections::BTreeMap<String, (u32, String)> {
        application_upload_classifiers(entries)
            .unwrap()
            .into_iter()
            .map(|classifier| {
                (
                    classifier.entry.rule_id.clone(),
                    (classifier.mark, classifier.classid),
                )
            })
            .collect()
    }

    fn application_upload_entry(
        rule_id: &str,
        desktop_id: &str,
        display_name: &str,
        bytes_per_second: u64,
        cgroup_path: &str,
    ) -> ApplicationUploadPlanEntry {
        ApplicationUploadPlanEntry {
            rule_id: rule_id.to_string(),
            identity: AppIdentity::DesktopId(desktop_id.to_string()),
            display_name: display_name.to_string(),
            bytes_per_second,
            cgroup_paths: vec![cgroup_path.to_string()],
            skipped_broad_cgroup_paths: Vec::new(),
            pids: vec![42],
        }
    }

    fn application_download_entry(
        rule_id: &str,
        desktop_id: &str,
        display_name: &str,
        bytes_per_second: u64,
        flows: Vec<ApplicationSocketFlow>,
    ) -> ApplicationDownloadPlanEntry {
        ApplicationDownloadPlanEntry {
            rule_id: rule_id.to_string(),
            identity: AppIdentity::DesktopId(desktop_id.to_string()),
            display_name: display_name.to_string(),
            bytes_per_second,
            cgroup_paths: vec![
                "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
            ],
            flows,
        }
    }

    fn socket_flow(local_port: u16, remote_port: u16) -> ApplicationSocketFlow {
        ApplicationSocketFlow {
            protocol: TransportProtocol::Tcp,
            local_addr: "192.168.1.2".parse().unwrap(),
            local_port,
            remote_addr: "203.0.113.1".parse().unwrap(),
            remote_port,
        }
    }

    fn ipv6_socket_flow(local_port: u16, remote_port: u16) -> ApplicationSocketFlow {
        ApplicationSocketFlow {
            protocol: TransportProtocol::Tcp,
            local_addr: "2001:db8::2".parse().unwrap(),
            local_port,
            remote_addr: "2001:db8::1".parse().unwrap(),
            remote_port,
        }
    }

    fn udp_wildcard_socket_flow(local_port: u16) -> ApplicationSocketFlow {
        ApplicationSocketFlow {
            protocol: TransportProtocol::Udp,
            local_addr: "0.0.0.0".parse().unwrap(),
            local_port,
            remote_addr: "0.0.0.0".parse().unwrap(),
            remote_port: 0,
        }
    }

    fn udp_multicast_socket_flow(local_port: u16) -> ApplicationSocketFlow {
        ApplicationSocketFlow {
            protocol: TransportProtocol::Udp,
            local_addr: "224.0.0.251".parse().unwrap(),
            local_port,
            remote_addr: "0.0.0.0".parse().unwrap(),
            remote_port: 0,
        }
    }
}
