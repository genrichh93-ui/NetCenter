use crate::traffic_control::{DOWNLOAD_IFB, TrafficControl};
use std::collections::BTreeSet;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReconciliationReport {
    pub removed_download_redirects: Vec<String>,
    pub stale_ifb_link_removed: bool,
    pub stale_nft_table_removed: bool,
    pub stale_firewall_table_removed: bool,
    pub errors: Vec<String>,
}

impl ReconciliationReport {
    #[cfg(test)]
    pub fn has_errors(&self) -> bool {
        !self.errors.is_empty()
    }

    pub fn print_summary(&self) {
        for interface in &self.removed_download_redirects {
            println!("netcenterd: removed stale download redirect from {interface}");
        }
        if self.stale_ifb_link_removed {
            println!("netcenterd: removed stale IFB device from previous run");
        }
        if self.stale_nft_table_removed {
            println!("netcenterd: removed stale nft table from previous run");
        }
        if self.stale_firewall_table_removed {
            println!("netcenterd: removed stale firewall nft table from previous run");
        }
        for error in &self.errors {
            eprintln!("netcenterd: startup reconciliation error: {error}");
        }
    }

    fn add_error(&mut self, error: impl Into<String>) {
        self.errors.push(error.into());
    }
}

/// Removes stale NetCenter-owned runtime artifacts during startup or pause.
/// Foreign ingress filters and qdiscs are preserved.
pub fn clean_stale_runtime_artifacts(
    traffic_control: &TrafficControl,
    current_interface: &str,
) -> ReconciliationReport {
    let mut report = ReconciliationReport::default();
    let mut interfaces = BTreeSet::from([current_interface.to_string()]);
    let mut redirect_cleanup_failed = false;
    match traffic_control.interface_names() {
        Ok(names) => interfaces.extend(names),
        Err(error) => {
            redirect_cleanup_failed = true;
            report.add_error(format!("could not enumerate network interfaces: {error}"));
        }
    }

    for interface in interfaces {
        match traffic_control.remove_download_redirect_from_interface(&interface) {
            Ok(true) => report.removed_download_redirects.push(interface),
            Ok(false) => {}
            Err(error) => {
                redirect_cleanup_failed = true;
                report.add_error(format!(
                    "could not inspect or remove download redirect from {interface}: {error}"
                ));
            }
        }
    }

    if !redirect_cleanup_failed {
        clean_stale_ifb(traffic_control, &mut report);
    }
    clean_stale_nft_table(traffic_control, &mut report);
    clean_stale_firewall_table(traffic_control, &mut report);
    report
}

fn clean_stale_ifb(traffic_control: &TrafficControl, report: &mut ReconciliationReport) {
    match traffic_control.ifb_exists() {
        Ok(false) => {}
        Ok(true) => match traffic_control.run_ip(&["link", "del", DOWNLOAD_IFB]) {
            Ok(()) => report.stale_ifb_link_removed = true,
            Err(error) => {
                report.add_error(format!("could not remove stale {DOWNLOAD_IFB}: {error}"))
            }
        },
        Err(error) => report.add_error(format!("could not inspect stale {DOWNLOAD_IFB}: {error}")),
    }
}

fn clean_stale_nft_table(traffic_control: &TrafficControl, report: &mut ReconciliationReport) {
    match traffic_control.nft_output(&["list", "table", "inet", "netcenter"]) {
        Ok(_) => match traffic_control.run_nft(&["delete", "table", "inet", "netcenter"]) {
            Ok(()) => report.stale_nft_table_removed = true,
            Err(error) => report.add_error(format!("could not remove stale nft table: {error}")),
        },
        Err(error) if is_absent_nft_error(&error) => {}
        Err(error) => report.add_error(format!("could not inspect stale nft table: {error}")),
    }
}

fn clean_stale_firewall_table(traffic_control: &TrafficControl, report: &mut ReconciliationReport) {
    match traffic_control.nft_output(&["list", "table", "inet", "netcenter_firewall"]) {
        Ok(_) => {
            match traffic_control.run_nft(&["delete", "table", "inet", "netcenter_firewall"]) {
                Ok(()) => report.stale_firewall_table_removed = true,
                Err(error) => report.add_error(format!(
                    "could not remove stale firewall nft table: {error}"
                )),
            }
        }
        Err(error) if is_absent_nft_error(&error) => {}
        Err(error) => report.add_error(format!(
            "could not inspect stale firewall nft table: {error}"
        )),
    }
}

fn is_absent_nft_error(error: &str) -> bool {
    let error = error.to_ascii_lowercase();
    error.contains("no such file or directory") || error.contains("no such table")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf_backend::DEFAULT_PIN_DIR as DEFAULT_BPF_PIN_DIR;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_DIR_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "netcenter-startup-{name}-{}-{}",
            std::process::id(),
            NEXT_TEST_DIR_ID.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn write_script(path: &Path, contents: String) {
        let mut file = fs::File::create(path).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        file.sync_all().unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();
    }

    fn traffic_control(
        temp_dir: &Path,
        tc_script: String,
        ip_script: String,
        nft_script: String,
    ) -> TrafficControl {
        fs::create_dir_all(temp_dir).unwrap();
        let tc_path = temp_dir.join("fake-tc");
        let ip_path = temp_dir.join("fake-ip");
        let nft_path = temp_dir.join("fake-nft");
        write_script(&tc_path, tc_script);
        write_script(&ip_path, ip_script);
        write_script(&nft_path, nft_script);
        TrafficControl {
            tc_binary: tc_path.to_string_lossy().into_owned(),
            ip_binary: ip_path.to_string_lossy().into_owned(),
            nft_binary: nft_path.to_string_lossy().into_owned(),
            bpf_download_enabled: false,
            bpf_pin_dir: PathBuf::from(DEFAULT_BPF_PIN_DIR),
        }
    }

    fn absent_nft_script() -> String {
        "#!/bin/sh\necho 'No such file or directory' >&2\nexit 1\n".to_string()
    }

    #[test]
    fn clean_start_without_artifacts() {
        let temp_dir = temp_dir("clean");
        let tc = traffic_control(
            &temp_dir,
            "#!/bin/sh\nexit 0\n".to_string(),
            "#!/bin/sh\n\
             if [ \"$*\" = \"-o link show\" ]; then echo '2: eth0: <UP>'; exit 0; fi\n\
             if [ \"$*\" = \"link show dev ifb-netcenter\" ]; then exit 1; fi\n\
             exit 0\n"
                .to_string(),
            absent_nft_script(),
        );

        let report = clean_stale_runtime_artifacts(&tc, "eth0");

        assert_eq!(report, ReconciliationReport::default());
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn removes_stale_redirect_from_old_interface_after_vpn_switch() {
        let temp_dir = temp_dir("vpn-switch");
        let tc_log = temp_dir.join("tc-log");
        let ip_log = temp_dir.join("ip-log");
        let redirect_removed = temp_dir.join("redirect-removed");
        let ifb_removed = temp_dir.join("ifb-removed");
        let nft_removed = temp_dir.join("nft-removed");
        let tc = traffic_control(
            &temp_dir,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"filter show dev wlan0 parent ffff:\" ] && [ ! -f '{}' ]; then echo 'filter protocol all pref 49152 u32 action mirred Egress Redirect to device ifb-netcenter'; fi\n\
                 if [ \"$*\" = \"filter del dev wlan0 parent ffff: pref 49152\" ]; then touch '{}'; fi\n\
                 if [ \"$*\" = \"filter show dev tun0 parent ffff:\" ]; then echo 'filter protocol ip pref 1 bpf action pass'; fi\n\
                 exit 0\n",
                tc_log.display(),
                redirect_removed.display(),
                redirect_removed.display(),
            ),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"-o link show\" ]; then printf '%s\\n' '2: wlan0: <UP>' '7: tun0: <UP>'; exit 0; fi\n\
                 if [ \"$*\" = \"link show dev ifb-netcenter\" ] && [ ! -f '{}' ]; then exit 0; fi\n\
                 if [ \"$*\" = \"link show dev ifb-netcenter\" ]; then exit 1; fi\n\
                 if [ \"$*\" = \"link del ifb-netcenter\" ]; then touch '{}'; fi\n\
                 exit 0\n",
                ip_log.display(),
                ifb_removed.display(),
                ifb_removed.display(),
            ),
            format!(
                "#!/bin/sh\n\
                 if [ \"$*\" = \"list table inet netcenter\" ] && [ ! -f '{}' ]; then exit 0; fi\n\
                 if [ \"$*\" = \"delete table inet netcenter\" ]; then touch '{}'; exit 0; fi\n\
                 echo 'No such file or directory' >&2; exit 1\n",
                nft_removed.display(),
                nft_removed.display(),
            ),
        );

        let report = clean_stale_runtime_artifacts(&tc, "tun0");

        assert_eq!(report.removed_download_redirects, vec!["wlan0"]);
        assert!(report.stale_ifb_link_removed);
        assert!(report.stale_nft_table_removed);
        assert!(!report.has_errors(), "{:?}", report.errors);
        let tc_log = fs::read_to_string(tc_log).unwrap();
        assert!(!tc_log.contains("filter del dev tun0"));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn preserves_foreign_filter_using_netcenter_priority() {
        let temp_dir = temp_dir("foreign-filter");
        let tc_log = temp_dir.join("tc-log");
        let tc = traffic_control(
            &temp_dir,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"filter show dev eth0 parent ffff:\" ]; then echo 'filter protocol all pref 49152 u32 action pass'; fi\n\
                 exit 0\n",
                tc_log.display()
            ),
            "#!/bin/sh\n\
             if [ \"$*\" = \"-o link show\" ]; then echo '2: eth0: <UP>'; exit 0; fi\n\
             if [ \"$*\" = \"link show dev ifb-netcenter\" ]; then exit 1; fi\n\
             exit 0\n"
                .to_string(),
            absent_nft_script(),
        );

        let report = clean_stale_runtime_artifacts(&tc, "eth0");

        assert!(report.removed_download_redirects.is_empty());
        assert!(!fs::read_to_string(tc_log).unwrap().contains("filter del"));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn removes_stale_firewall_table() {
        let temp_dir = temp_dir("firewall-table");
        let nft_log = temp_dir.join("nft-log");
        let firewall_removed = temp_dir.join("firewall-removed");
        let tc = traffic_control(
            &temp_dir,
            "#!/bin/sh\nexit 0\n".to_string(),
            "#!/bin/sh\n\
             if [ \"$*\" = \"-o link show\" ]; then echo '2: eth0: <UP>'; exit 0; fi\n\
             if [ \"$*\" = \"link show dev ifb-netcenter\" ]; then exit 1; fi\n\
             exit 0\n"
                .to_string(),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"list table inet netcenter_firewall\" ] && [ ! -f '{}' ]; then exit 0; fi\n\
                 if [ \"$*\" = \"delete table inet netcenter_firewall\" ]; then touch '{}'; exit 0; fi\n\
                 echo 'No such file or directory' >&2; exit 1\n",
                nft_log.display(),
                firewall_removed.display(),
                firewall_removed.display(),
            ),
        );

        let report = clean_stale_runtime_artifacts(&tc, "eth0");

        assert!(report.stale_firewall_table_removed);
        assert!(!report.stale_nft_table_removed);
        assert!(!report.has_errors(), "{:?}", report.errors);
        let nft_log = fs::read_to_string(nft_log).unwrap();
        assert!(nft_log.contains("delete table inet netcenter_firewall"));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn redirect_inspection_failure_preserves_ifb() {
        let temp_dir = temp_dir("inspection-failure");
        let ip_log = temp_dir.join("ip-log");
        let tc = traffic_control(
            &temp_dir,
            "#!/bin/sh\n\
             if [ \"$*\" = \"filter show dev wlan0 parent ffff:\" ]; then echo 'permission denied' >&2; exit 2; fi\n\
             exit 0\n"
                .to_string(),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"-o link show\" ]; then echo '2: wlan0: <UP>'; exit 0; fi\n\
                 exit 0\n",
                ip_log.display()
            ),
            absent_nft_script(),
        );

        let report = clean_stale_runtime_artifacts(&tc, "wlan0");

        assert!(report.has_errors());
        assert!(!report.stale_ifb_link_removed);
        assert!(
            !fs::read_to_string(ip_log)
                .unwrap()
                .contains("link del ifb-netcenter")
        );
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn interface_enumeration_failure_preserves_ifb() {
        let temp_dir = temp_dir("enumeration-failure");
        let ip_log = temp_dir.join("ip-log");
        let tc = traffic_control(
            &temp_dir,
            "#!/bin/sh\nexit 0\n".to_string(),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 if [ \"$*\" = \"-o link show\" ]; then echo 'permission denied' >&2; exit 2; fi\n\
                 exit 0\n",
                ip_log.display()
            ),
            absent_nft_script(),
        );

        let report = clean_stale_runtime_artifacts(&tc, "eth0");

        assert!(report.has_errors());
        assert!(!report.stale_ifb_link_removed);
        assert!(
            !fs::read_to_string(ip_log)
                .unwrap()
                .contains("link del ifb-netcenter")
        );
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn repeated_reconciliation_is_idempotent() {
        let temp_dir = temp_dir("idempotent");
        let redirect_removed = temp_dir.join("redirect-removed");
        let ifb_removed = temp_dir.join("ifb-removed");
        let nft_removed = temp_dir.join("nft-removed");
        let tc = traffic_control(
            &temp_dir,
            format!(
                "#!/bin/sh\n\
                 if [ \"$*\" = \"filter show dev eth0 parent ffff:\" ] && [ ! -f '{}' ]; then echo 'filter protocol all pref 49152 u32 action mirred Egress Redirect to device ifb-netcenter'; fi\n\
                 if [ \"$*\" = \"filter del dev eth0 parent ffff: pref 49152\" ]; then touch '{}'; fi\n\
                 exit 0\n",
                redirect_removed.display(),
                redirect_removed.display(),
            ),
            format!(
                "#!/bin/sh\n\
                 if [ \"$*\" = \"-o link show\" ]; then echo '2: eth0: <UP>'; exit 0; fi\n\
                 if [ \"$*\" = \"link show dev ifb-netcenter\" ] && [ ! -f '{}' ]; then exit 0; fi\n\
                 if [ \"$*\" = \"link show dev ifb-netcenter\" ]; then exit 1; fi\n\
                 if [ \"$*\" = \"link del ifb-netcenter\" ]; then touch '{}'; fi\n\
                 exit 0\n",
                ifb_removed.display(),
                ifb_removed.display(),
            ),
            format!(
                "#!/bin/sh\n\
                 if [ \"$*\" = \"list table inet netcenter\" ] && [ ! -f '{}' ]; then exit 0; fi\n\
                 if [ \"$*\" = \"delete table inet netcenter\" ]; then touch '{}'; exit 0; fi\n\
                 echo 'No such file or directory' >&2; exit 1\n",
                nft_removed.display(),
                nft_removed.display(),
            ),
        );

        let first = clean_stale_runtime_artifacts(&tc, "eth0");
        let second = clean_stale_runtime_artifacts(&tc, "eth0");

        assert_eq!(first.removed_download_redirects, vec!["eth0"]);
        assert!(first.stale_ifb_link_removed);
        assert!(first.stale_nft_table_removed);
        assert_eq!(second, ReconciliationReport::default());
        fs::remove_dir_all(temp_dir).unwrap();
    }
}
