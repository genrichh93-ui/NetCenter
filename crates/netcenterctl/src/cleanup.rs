use std::path::{Path, PathBuf};

// netcenter_core types used via full paths; no direct import needed
// netcenter_system::cleanup::CleanupConfig used via full path in From impl

use crate::client::online_daemon_version;
use crate::default_interface;

pub(crate) const DOWNLOAD_IFB: &str = "ifb-netcenter";
pub(crate) const DOWNLOAD_FILTER_PREF: &str = "49152";
pub(crate) const BPF_DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/netcenter";
pub(crate) const BPF_DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub(crate) const BPF_SOCKET_PROGRAM_NAME: &str = "netcenter_mark_socket";
pub(crate) const BPF_LEGACY_TCX_PROGRAM_NAME: &str = "netcenter_ingress_mark";
pub(crate) const BPF_INGRESS_ACTION_PROGRAM_NAME: &str = "netcenter_ingress_action";
pub(crate) const BPF_CGROUP_MARK_MAP_NAME: &str = "cgroup_mark_map";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BpfPinStatus {
    Complete,
    Partial(Vec<String>),
    Absent,
}

pub(crate) fn bpf_socket_program_pin(pin_dir: &Path) -> PathBuf {
    pin_dir.join("programs").join(BPF_SOCKET_PROGRAM_NAME)
}

pub(crate) fn bpf_ingress_program_pin(pin_dir: &Path) -> PathBuf {
    pin_dir
        .join("programs")
        .join(BPF_INGRESS_ACTION_PROGRAM_NAME)
}

pub(crate) fn bpf_cgroup_mark_map_pin(pin_dir: &Path) -> PathBuf {
    pin_dir.join("maps").join(BPF_CGROUP_MARK_MAP_NAME)
}

pub(crate) fn bpf_pin_dir_from_environment() -> PathBuf {
    std::env::var("NETCENTER_BPF_PIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(BPF_DEFAULT_PIN_DIR))
}

pub(crate) fn bpf_cgroup_root_from_environment() -> PathBuf {
    std::env::var("NETCENTER_BPF_CGROUP_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(BPF_DEFAULT_CGROUP_ROOT))
}

pub(crate) fn bpf_attachment_present(output: &str, program_name: &str) -> bool {
    output.lines().any(|line| line.contains(program_name))
}

pub(crate) fn bpf_pin_status(pin_dir: &Path) -> BpfPinStatus {
    let expected = [
        bpf_socket_program_pin(pin_dir),
        bpf_ingress_program_pin(pin_dir),
        bpf_cgroup_mark_map_pin(pin_dir),
    ];
    let missing = expected
        .iter()
        .filter(|path| !path.exists())
        .map(|path| path.display().to_string())
        .collect::<Vec<_>>();

    if missing.is_empty() {
        BpfPinStatus::Complete
    } else if missing.len() == expected.len() {
        BpfPinStatus::Absent
    } else {
        BpfPinStatus::Partial(missing)
    }
}

pub(crate) fn is_missing_probe_error(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    !lower.starts_with("failed to run")
        && (lower.contains("no such")
            || lower.contains("does not exist")
            || lower.contains("cannot find"))
}

pub(crate) struct DownloadBackendProbe {
    pub(crate) pins_complete: bool,
    pub(crate) redirect_has_bpf: bool,
    pub(crate) socket_attached: bool,
}

impl DownloadBackendProbe {
    pub(crate) fn ebpf_actually_active(&self) -> bool {
        self.pins_complete && self.redirect_has_bpf && self.socket_attached
    }
}

pub(crate) struct CleanupCommands {
    pub(crate) tc: String,
    pub(crate) ip: String,
    pub(crate) bpftool: String,
    pub(crate) nft: String,
    pub(crate) pin_dir: PathBuf,
    pub(crate) cgroup_root: PathBuf,
}

impl CleanupCommands {
    pub(crate) fn from_environment() -> Self {
        Self {
            tc: std::env::var("NETCENTER_TC").unwrap_or_else(|_| "tc".to_string()),
            ip: std::env::var("NETCENTER_IP").unwrap_or_else(|_| "ip".to_string()),
            bpftool: std::env::var("NETCENTER_BPFTOOL").unwrap_or_else(|_| "bpftool".to_string()),
            nft: std::env::var("NETCENTER_NFT").unwrap_or_else(|_| "nft".to_string()),
            pin_dir: bpf_pin_dir_from_environment(),
            cgroup_root: bpf_cgroup_root_from_environment(),
        }
    }
}

impl From<&CleanupCommands> for netcenter_system::cleanup::CleanupConfig {
    fn from(cmds: &CleanupCommands) -> Self {
        Self {
            tc: cmds.tc.clone(),
            ip: cmds.ip.clone(),
            bpftool: cmds.bpftool.clone(),
            nft: cmds.nft.clone(),
            pin_dir: cmds.pin_dir.clone(),
            cgroup_root: cmds.cgroup_root.clone(),
            preserve_bpf_runtime: false,
        }
    }
}

pub(crate) fn cleanup_netcenter(
    interface: &str,
    cmds: &CleanupCommands,
) -> netcenter_core::CleanupReport {
    netcenter_system::cleanup::run_cleanup_netcenter_logic(interface, &cmds.into())
}

pub(crate) fn print_cleanup_report(_interface: &str, report: &netcenter_core::CleanupReport) {
    for step in &report.steps {
        match step.state {
            netcenter_core::CleanupStepState::Removed => {
                println!("OK   {}", step.detail);
            }
            netcenter_core::CleanupStepState::AlreadyAbsent => {
                println!("INFO {}", step.detail);
            }
            netcenter_core::CleanupStepState::Warning => {
                println!("WARN {}", step.detail);
            }
            netcenter_core::CleanupStepState::Failed => {
                println!("WARN {}", step.detail);
            }
        }
    }
}

pub(crate) async fn run_cleanup_netcenter() {
    println!("NetCenter cleanup");
    println!();

    let interface = match default_interface() {
        Ok(interface) => {
            println!("OK   default IPv4 interface: {interface}");
            interface
        }
        Err(error) => {
            println!("FAIL default IPv4 interface: {error}");
            return;
        }
    };
    println!();

    if let Some(version) = online_daemon_version().await {
        println!(
            "WARN netcenterd is online ({version}) and may restore persisted rules after cleanup"
        );
        println!(
            "INFO stop netcenterd or remove the stored rules first when you want cleanup to stay empty"
        );
        println!();
    }

    let cmds = CleanupCommands::from_environment();
    let report = cleanup_netcenter(&interface, &cmds);
    print_cleanup_report(&interface, &report);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    #[test]
    fn detects_complete_bpf_pin_status() {
        let temp_dir = temp_dir("ctl-bpf-complete");
        create_bpf_pin(&bpf_socket_program_pin(&temp_dir));
        create_bpf_pin(&bpf_ingress_program_pin(&temp_dir));
        create_bpf_pin(&bpf_cgroup_mark_map_pin(&temp_dir));

        assert_eq!(bpf_pin_status(&temp_dir), BpfPinStatus::Complete);
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn detects_absent_bpf_pin_status() {
        let temp_dir = temp_dir("ctl-bpf-absent");

        assert_eq!(bpf_pin_status(&temp_dir), BpfPinStatus::Absent);
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn detects_partial_bpf_pin_status() {
        let temp_dir = temp_dir("ctl-bpf-partial");
        create_bpf_pin(&bpf_socket_program_pin(&temp_dir));

        match bpf_pin_status(&temp_dir) {
            BpfPinStatus::Partial(missing) => {
                assert_eq!(missing.len(), 2);
                assert!(
                    missing
                        .iter()
                        .any(|path| path.contains(BPF_INGRESS_ACTION_PROGRAM_NAME))
                );
                assert!(
                    missing
                        .iter()
                        .any(|path| path.contains(BPF_CGROUP_MARK_MAP_NAME))
                );
            }
            other => panic!("expected partial pin status, got {other:?}"),
        }
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn detects_bpf_attachment_by_program_name() {
        assert!(bpf_attachment_present(
            "91: sched_cls name netcenter_ingress_mark tag abc",
            BPF_LEGACY_TCX_PROGRAM_NAME
        ));
        assert!(!bpf_attachment_present(
            "91: sched_cls name other_program tag abc",
            BPF_LEGACY_TCX_PROGRAM_NAME
        ));
    }

    fn create_bpf_pin(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }
}
