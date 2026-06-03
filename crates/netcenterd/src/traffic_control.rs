use crate::state::{DaemonState, validate_global_rule};
use netcenter_core::{DiagnosticState, Direction, RuleTarget, ServiceDiagnostics};
use std::fs;
use std::process::Command;

pub const DOWNLOAD_IFB: &str = "ifb-netcenter";
pub const DOWNLOAD_FILTER_PREF: &str = "49152";

#[derive(Clone)]
pub struct TrafficControl {
    tc_binary: String,
    ip_binary: String,
}

impl TrafficControl {
    pub fn from_environment() -> Self {
        Self {
            tc_binary: std::env::var("NETCENTER_TC").unwrap_or_else(|_| "tc".to_string()),
            ip_binary: std::env::var("NETCENTER_IP").unwrap_or_else(|_| "ip".to_string()),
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

            self.run_tc(&[
                "filter",
                "replace",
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
            Ok(output) if root_cake_qdisc_present(&output) => DiagnosticState::Ok,
            Ok(_) => DiagnosticState::Missing,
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
            Ok(output) if ingress_qdisc_present(&output) => DiagnosticState::Ok,
            Ok(_) => DiagnosticState::Missing,
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn diagnose_netcenter_redirect_filter(&self, interface: &str) -> DiagnosticState {
        match self.tc_output(&["filter", "show", "dev", interface, "parent", "ffff:"]) {
            Ok(output) if output.trim().is_empty() => DiagnosticState::Missing,
            Ok(output)
                if output.contains(DOWNLOAD_FILTER_PREF) && output.contains(DOWNLOAD_IFB) =>
            {
                DiagnosticState::Ok
            }
            Ok(_) => DiagnosticState::Warning("unmanaged ingress filters present".to_string()),
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn diagnose_ifb_cake_qdisc(&self) -> DiagnosticState {
        match self.tc_output(&["qdisc", "show", "dev", DOWNLOAD_IFB]) {
            Ok(output) if root_cake_qdisc_present(&output) => DiagnosticState::Ok,
            Ok(_) => DiagnosticState::Missing,
            Err(error) => DiagnosticState::Error(error),
        }
    }

    fn has_root_cake_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = Command::new(&self.tc_binary)
            .args(["qdisc", "show", "dev", interface])
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.tc_binary))?;
        if !output.status.success() {
            return Err(command_error(&self.tc_binary, &output));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(root_cake_qdisc_present(&stdout))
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
        Ok(ingress_qdisc_present(&output))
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
            Err(command_error(&self.tc_binary, &output))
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
            Err(command_error(&self.ip_binary, &output))
        }
    }
}

fn command_error(binary: &str, output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    format!("{binary} failed: {}", stderr.trim())
}

fn root_cake_qdisc_present(output: &str) -> bool {
    output
        .lines()
        .any(|line| line.contains("qdisc cake ") && line.contains(" root "))
}

fn ingress_qdisc_present(output: &str) -> bool {
    output.lines().any(|line| line.contains(" ingress "))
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
        };
        let interface = tc.apply_global_download(1024).unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();

        assert!(ip_log.contains(&format!("link add {DOWNLOAD_IFB} type ifb")));
        assert!(ip_log.contains(&format!("link set dev {DOWNLOAD_IFB} up")));
        assert!(tc_log.contains(&format!("qdisc add dev {interface} handle ffff: ingress")));
        assert!(tc_log.contains(&format!(
            "filter replace dev {interface} parent ffff: protocol all pref {DOWNLOAD_FILTER_PREF} u32 match u32 0 0 action mirred egress redirect dev {DOWNLOAD_IFB}"
        )));
        assert!(tc_log.contains(&format!(
            "qdisc replace dev {DOWNLOAD_IFB} root cake bandwidth 8192bit"
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn detects_root_cake_qdisc() {
        assert!(root_cake_qdisc_present(
            "qdisc cake 8001: root refcnt 2 bandwidth 25Mbit"
        ));
        assert!(!root_cake_qdisc_present(
            "qdisc fq_codel 0: root refcnt 2 limit 10240p"
        ));
    }

    #[test]
    fn detects_ingress_qdisc() {
        assert!(ingress_qdisc_present(
            "qdisc ingress ffff: parent ffff:fff1 ----------------"
        ));
        assert!(!ingress_qdisc_present("qdisc cake 8001: root refcnt 2"));
    }
}
