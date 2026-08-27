use netcenter_core::{CleanupReport, CleanupStep, CleanupStepState};
use std::process::{Command, Output};
use std::time::Duration;

pub struct CleanupConfig {
    pub tc: String,
    pub ip: String,
    pub bpftool: String,
    pub nft: String,
    pub pin_dir: std::path::PathBuf,
    pub cgroup_root: std::path::PathBuf,
    pub preserve_bpf_runtime: bool,
}

pub fn run_cleanup_netcenter_logic(interface: &str, config: &CleanupConfig) -> CleanupReport {
    let (state, detail) = run_mutation(
        &config.tc,
        &[
            "filter", "del", "dev", interface, "ingress", "pref", "49152",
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

    let ingress_step =
        match command_output(&config.tc, &["filter", "show", "dev", interface, "ingress"]) {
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

    let (state, detail) = run_mutation(
        &config.nft,
        &["delete", "table", "inet", "netcenter_firewall"],
    );
    let firewall_table_step = CleanupStep {
        title: "Firewall Table".to_string(),
        state,
        detail: if state == CleanupStepState::Removed {
            "removed nftables firewall table inet netcenter_firewall".to_string()
        } else if state == CleanupStepState::AlreadyAbsent {
            "nftables firewall table inet netcenter_firewall already absent".to_string()
        } else {
            detail
        },
    };

    let steps = vec![
        redirect_step,
        ifb_root_qdisc_step,
        ifb_link_step,
        ingress_step,
        bpf_cgroup_socket_step,
        bpf_tcx_hook_step,
        bpf_pin_dir_step,
        firewall_table_step,
    ];
    let success = steps
        .iter()
        .all(|s| !matches!(s.state, CleanupStepState::Failed));
    CleanupReport { steps, success }
}

fn command_output(command: &str, args: &[&str]) -> Result<String, String> {
    match run_command(command, args) {
        Ok(output) if output.status.success() => {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Ok(output) => Err(String::from_utf8_lossy(&output.stderr).into_owned()),
        Err(error) => Err(error.to_string()),
    }
}

fn run_mutation(command: &str, args: &[&str]) -> (CleanupStepState, String) {
    match run_command(command, args) {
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

fn run_command(command: &str, args: &[&str]) -> Result<Output, std::io::Error> {
    const TEXT_FILE_BUSY: i32 = 26;

    for attempt in 0..3 {
        match Command::new(command).args(args).output() {
            Err(error) if error.raw_os_error() == Some(TEXT_FILE_BUSY) && attempt < 2 => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }

    Command::new(command).args(args).output()
}

pub fn is_absent_error(stderr: &str) -> bool {
    stderr.contains("cannot find")
        || stderr.contains("no such")
        || stderr.contains("does not exist")
        || stderr.contains("doesn't exist")
        || stderr.contains("doesn't exists")
        || stderr.contains("not found")
        || stderr.contains("invalid handle")
}

pub fn bpf_attachment_present(output: &str, program_name: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::CleanupStepState;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn cleanup_removes_all_netcenter_artifacts_in_order() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-cleanup-success-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");

        let tc_path = make_fake_tc(&temp_dir, &tc_args, "");
        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(
            &temp_dir,
            &bpftool_args,
            "41 egress multi netcenter_mark_socket",
            "netcenter_ingress_mark",
        );

        let nft_args = temp_dir.join("nft-args");
        let nft_path = make_fake_ip(&temp_dir, &nft_args);

        let pin_dir = temp_dir.join("bpf-pin");
        fs::create_dir_all(&pin_dir).unwrap();
        let cgroup_root = temp_dir.join("cgroup-root");
        fs::create_dir_all(&cgroup_root).unwrap();

        let config = CleanupConfig {
            tc: tc_path,
            ip: ip_path,
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir: pin_dir.clone(),
            cgroup_root: cgroup_root.clone(),
            preserve_bpf_runtime: false,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);
        let tc_log = fs::read_to_string(&tc_args).unwrap();
        let bpftool_log = fs::read_to_string(&bpftool_args).unwrap();

        assert_eq!(
            report.steps[0].state,
            CleanupStepState::Removed,
            "redirect filter: {:?}",
            report.steps[0]
        );
        assert_eq!(
            report.steps[1].state,
            CleanupStepState::Removed,
            "ifb root qdisc: {:?}",
            report.steps[1]
        );
        assert_eq!(
            report.steps[2].state,
            CleanupStepState::Removed,
            "ifb link: {:?}",
            report.steps[2]
        );
        assert_eq!(
            report.steps[3].state,
            CleanupStepState::Removed,
            "ingress qdisc: {:?}",
            report.steps[3]
        );
        assert_eq!(
            report.steps[4].state,
            CleanupStepState::Removed,
            "bpf cgroup socket: {:?}",
            report.steps[4]
        );
        assert_eq!(
            report.steps[5].state,
            CleanupStepState::Removed,
            "bpf tcx hook: {:?}",
            report.steps[5]
        );
        assert_eq!(
            report.steps[6].state,
            CleanupStepState::Removed,
            "bpf pin dir: {:?}",
            report.steps[6]
        );
        assert_eq!(
            report.steps[7].state,
            CleanupStepState::Removed,
            "firewall table: {:?}",
            report.steps[7]
        );

        let tc_lines: Vec<_> = tc_log.trim().lines().collect();
        let filter_del_pos = tc_lines
            .iter()
            .position(|l| l.contains("filter del"))
            .expect("must contain filter del");
        let _qdisc_del_ifb_pos = tc_lines
            .iter()
            .position(|l| l.contains("qdisc del dev ifb-netcenter"))
            .expect("must contain ifb qdisc del");
        let filter_show_pos = tc_lines
            .iter()
            .position(|l| l.contains("filter show"))
            .expect("must contain filter show");
        let qdisc_del_ingress_pos = tc_lines
            .iter()
            .position(|l| l.contains("qdisc del dev wlan0 ingress"))
            .expect("must contain ingress qdisc del");
        assert!(
            filter_del_pos < filter_show_pos,
            "filter del must happen before filter show"
        );
        assert!(
            filter_show_pos < qdisc_del_ingress_pos,
            "filter show must happen before ingress del"
        );

        assert!(bpftool_log.contains("cgroup detach"));
        assert!(bpftool_log.contains("cgroup_inet_sock_create id 41"));
        assert!(bpftool_log.contains("net detach tcx_ingress dev wlan0"));

        assert!(!pin_dir.exists());

        let nft_log = fs::read_to_string(&nft_args).unwrap();
        assert!(nft_log.contains("delete table inet netcenter_firewall"));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn cleanup_preserves_foreign_ingress_filters() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-cleanup-foreign-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");

        let tc_path = make_fake_tc(&temp_dir, &tc_args, "filter protocol ip pref 1 bpf chain 0");
        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");

        let pin_dir = temp_dir.join("bpf-pin");
        let cgroup_root = temp_dir.join("cgroup-root");

        let nft_args = temp_dir.join("nft-args");
        let nft_path = make_fake_ip(&temp_dir, &nft_args);

        let config = CleanupConfig {
            tc: tc_path,
            ip: ip_path,
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir,
            cgroup_root,
            preserve_bpf_runtime: false,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);
        let tc_log = fs::read_to_string(&tc_args).unwrap();

        let step = &report.steps[3];
        assert_eq!(step.state, CleanupStepState::AlreadyAbsent);
        assert!(
            step.detail.contains("other ingress filters"),
            "should report other filters as informational: {:?}",
            step
        );

        assert!(
            !tc_log.contains("qdisc del dev wlan0 ingress"),
            "must not delete ingress qdisc when other filters exist"
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn cleanup_reports_absent_when_artifacts_already_gone() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-cleanup-absent-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");

        let script_path = temp_dir.join("fake-tc");
        let args_path = tc_args.display();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 case \"$*\" in\n\
                   *filter\\ show*) exit 0 ;;\n\
                   *filter\\ del*) echo \"Error: Parent Qdisc doesn't exists.\" >&2 ; exit 1 ;;\n\
                   *qdisc\\ del\\ dev\\ ifb-netcenter*) echo 'Cannot find qdisc' >&2 ; exit 1 ;;\n\
                   *qdisc\\ del\\ dev\\ wlan0*) echo 'Error: Invalid handle.' >&2 ; exit 1 ;;\n\
                 esac\nexit 0\n"
            ),
        );

        let script_path = temp_dir.join("fake-ip");
        let args_path = ip_args.display();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 echo 'Cannot find device' >&2 ; exit 1\n"
            ),
        );

        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");

        let pin_dir = temp_dir.join("bpf-pin-nonexistent");
        let cgroup_root = temp_dir.join("cgroup-root");

        let script_path = temp_dir.join("fake-nft");
        let nft_args = temp_dir.join("nft-args");
        let args_path = nft_args.display();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 echo \"Error: No such file or directory\" >&2 ; exit 1\n"
            ),
        );
        let nft_path = script_path.to_string_lossy().into_owned();

        let config = CleanupConfig {
            tc: temp_dir.join("fake-tc").to_string_lossy().into_owned(),
            ip: temp_dir.join("fake-ip").to_string_lossy().into_owned(),
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir,
            cgroup_root,
            preserve_bpf_runtime: false,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);

        assert_eq!(
            report.steps[0].state,
            CleanupStepState::AlreadyAbsent,
            "redirect filter: {:?}",
            report.steps[0]
        );
        assert_eq!(
            report.steps[1].state,
            CleanupStepState::AlreadyAbsent,
            "ifb root qdisc: {:?}",
            report.steps[1]
        );
        assert_eq!(
            report.steps[2].state,
            CleanupStepState::AlreadyAbsent,
            "ifb link: {:?}",
            report.steps[2]
        );
        assert_eq!(
            report.steps[3].state,
            CleanupStepState::AlreadyAbsent,
            "ingress qdisc: {:?}",
            report.steps[3]
        );
        assert_eq!(
            report.steps[4].state,
            CleanupStepState::AlreadyAbsent,
            "bpf cgroup socket: {:?}",
            report.steps[4]
        );
        assert_eq!(
            report.steps[5].state,
            CleanupStepState::AlreadyAbsent,
            "bpf tcx hook: {:?}",
            report.steps[5]
        );
        assert_eq!(
            report.steps[6].state,
            CleanupStepState::AlreadyAbsent,
            "bpf pin dir: {:?}",
            report.steps[6]
        );
        assert_eq!(
            report.steps[7].state,
            CleanupStepState::AlreadyAbsent,
            "firewall table: {:?}",
            report.steps[7]
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn treats_common_cleanup_errors_as_absent() {
        for stderr in [
            "Cannot find filter",
            "No such file or directory",
            "Error: Parent Qdisc doesn't exists.",
            "Error: Invalid handle.",
            "Device does not exist",
            "object not found",
        ] {
            assert!(super::is_absent_error(&stderr.to_lowercase()), "{stderr}");
        }
    }

    #[test]
    fn preserve_bpf_runtime_keeps_bpf_artifacts() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-cleanup-preserve-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");

        let tc_path = make_fake_tc(&temp_dir, &tc_args, "");
        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(
            &temp_dir,
            &bpftool_args,
            "41 egress multi netcenter_mark_socket",
            "netcenter_ingress_mark",
        );

        let pin_dir = temp_dir.join("bpf-pin");
        fs::create_dir_all(&pin_dir).unwrap();
        let cgroup_root = temp_dir.join("cgroup-root");
        fs::create_dir_all(&cgroup_root).unwrap();

        let nft_args = temp_dir.join("nft-args");
        let nft_path = make_fake_ip(&temp_dir, &nft_args);

        let config = CleanupConfig {
            tc: tc_path,
            ip: ip_path,
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir,
            cgroup_root,
            preserve_bpf_runtime: true,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);

        assert_eq!(
            report.steps[0].state,
            CleanupStepState::Removed,
            "redirect filter: {:?}",
            report.steps[0]
        );
        assert_eq!(
            report.steps[1].state,
            CleanupStepState::Removed,
            "ifb root qdisc: {:?}",
            report.steps[1]
        );
        assert_eq!(
            report.steps[2].state,
            CleanupStepState::Removed,
            "ifb link: {:?}",
            report.steps[2]
        );
        assert_eq!(
            report.steps[3].state,
            CleanupStepState::Removed,
            "ingress qdisc: {:?}",
            report.steps[3]
        );
        assert_eq!(
            report.steps[4].state,
            CleanupStepState::AlreadyAbsent,
            "bpf cgroup socket: {:?}",
            report.steps[4]
        );
        assert_eq!(
            report.steps[5].state,
            CleanupStepState::AlreadyAbsent,
            "bpf tcx hook: {:?}",
            report.steps[5]
        );
        assert_eq!(
            report.steps[6].state,
            CleanupStepState::AlreadyAbsent,
            "bpf pin dir: {:?}",
            report.steps[6]
        );
        assert_eq!(
            report.steps[7].state,
            CleanupStepState::Removed,
            "firewall table: {:?}",
            report.steps[7]
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn failed_mutations_make_report_not_successful() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-cleanup-fail-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");

        let fake_tc_path = temp_dir.join("fake-tc");
        let args_path = tc_args.display();
        write_executable_script(
            &fake_tc_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\necho 'Device or resource busy' >&2 ; exit 1\n"
            ),
        );

        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");

        let pin_dir = temp_dir.join("bpf-pin");
        let cgroup_root = temp_dir.join("cgroup-root");

        let nft_args = temp_dir.join("nft-args");
        let nft_path = make_fake_ip(&temp_dir, &nft_args);

        let config = CleanupConfig {
            tc: fake_tc_path.to_string_lossy().into_owned(),
            ip: ip_path,
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir,
            cgroup_root,
            preserve_bpf_runtime: false,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);

        assert!(
            !report.success,
            "report should not be successful when mutations fail"
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn permission_denied_mutations_are_warnings() {
        let temp_dir = std::env::temp_dir().join(format!(
            "netcenter-cleanup-permission-{}",
            std::process::id()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");

        let fake_tc_path = temp_dir.join("fake-tc");
        let args_path = tc_args.display();
        write_executable_script(
            &fake_tc_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 case \"$*\" in\n\
                   *filter\\ show*) exit 0 ;;\n\
                 esac\n\
                 echo 'RTNETLINK answers: Operation not permitted' >&2 ; exit 1\n"
            ),
        );

        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");

        let nft_args = temp_dir.join("nft-args");
        let nft_path = make_fake_ip(&temp_dir, &nft_args);

        let config = CleanupConfig {
            tc: fake_tc_path.to_string_lossy().into_owned(),
            ip: ip_path,
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir: temp_dir.join("bpf-pin"),
            cgroup_root: temp_dir.join("cgroup-root"),
            preserve_bpf_runtime: false,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);

        assert!(
            report
                .steps
                .iter()
                .any(|step| step.state == CleanupStepState::Warning),
            "permission errors should be reported as warnings: {report:?}"
        );
        assert!(
            report.success,
            "warnings should not make the cleanup report fail: {report:?}"
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    fn make_fake_tc(temp_dir: &Path, args_file: &Path, filter_show_stdout: &str) -> String {
        let script_path = temp_dir.join("fake-tc");
        let args_path = args_file.display();
        let escaped_stdout = filter_show_stdout.replace('\'', "'\\''");
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 case \"$*\" in\n\
                   *filter\\ show*) printf '%s\\n' '{escaped_stdout}' ;;\n\
                 esac\nexit 0\n"
            ),
        );
        script_path.to_string_lossy().into_owned()
    }

    fn make_fake_ip(temp_dir: &Path, args_file: &Path) -> String {
        let script_path = temp_dir.join("fake-ip");
        let args_path = args_file.display();
        write_executable_script(
            &script_path,
            &format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\nexit 0\n"),
        );
        script_path.to_string_lossy().into_owned()
    }

    fn make_fake_bpftool(
        temp_dir: &Path,
        args_file: &Path,
        cgroup_show_stdout: &str,
        net_show_stdout: &str,
    ) -> String {
        let script_path = temp_dir.join("fake-bpftool");
        let args_path = args_file.display();
        let escaped_cgroup = cgroup_show_stdout.replace('\'', "'\\''");
        let escaped_net = net_show_stdout.replace('\'', "'\\''");
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 case \"$*\" in\n\
                   *cgroup\\ show*) printf '%s\\n' '{escaped_cgroup}' ;;\n\
                   *net\\ show*) printf '%s\\n' '{escaped_net}' ;;\n\
                 esac\nexit 0\n"
            ),
        );
        script_path.to_string_lossy().into_owned()
    }

    fn write_executable_script(script_path: &Path, content: &str) {
        let temp_path = script_path.with_extension("tmp");
        {
            let mut file = fs::File::create(&temp_path).unwrap();
            file.write_all(content.as_bytes()).unwrap();
            file.sync_all().unwrap();
        }
        let mut permissions = fs::metadata(&temp_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&temp_path, permissions).unwrap();
        fs::rename(&temp_path, script_path).unwrap();
    }

    #[test]
    fn cleanup_removes_firewall_table() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-cleanup-fw-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");
        let nft_args = temp_dir.join("nft-args");

        let tc_path = make_fake_tc(&temp_dir, &tc_args, "");
        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");
        let nft_path = make_fake_ip(&temp_dir, &nft_args);

        let config = CleanupConfig {
            tc: tc_path,
            ip: ip_path,
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir: temp_dir.join("bpf-pin"),
            cgroup_root: temp_dir.join("cgroup-root"),
            preserve_bpf_runtime: false,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);
        assert!(report.success);
        let nft_log = fs::read_to_string(&nft_args).unwrap();
        assert!(nft_log.contains("delete table inet netcenter_firewall"));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn cleanup_treats_missing_firewall_table_as_absent() {
        let temp_dir = std::env::temp_dir().join(format!(
            "netcenter-cleanup-fw-absent-{}",
            std::process::id()
        ));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");
        let nft_args = temp_dir.join("nft-args");

        let tc_path = make_fake_tc(&temp_dir, &tc_args, "");
        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");

        let script_path = temp_dir.join("fake-nft");
        let args_path = nft_args.display();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 echo \"Error: No such file or directory\" >&2 ; exit 1\n"
            ),
        );
        let nft_path = script_path.to_string_lossy().into_owned();

        let config = CleanupConfig {
            tc: tc_path,
            ip: ip_path,
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir: temp_dir.join("bpf-pin"),
            cgroup_root: temp_dir.join("cgroup-root"),
            preserve_bpf_runtime: false,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);
        assert!(report.success);
        assert_eq!(report.steps[7].state, CleanupStepState::AlreadyAbsent);
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn cleanup_reports_firewall_delete_failure() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-cleanup-fw-fail-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");
        let bpftool_args = temp_dir.join("bpftool-args");
        let nft_args = temp_dir.join("nft-args");

        let tc_path = make_fake_tc(&temp_dir, &tc_args, "");
        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");

        let script_path = temp_dir.join("fake-nft");
        let args_path = nft_args.display();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 echo \"Error: connection refused\" >&2 ; exit 1\n"
            ),
        );
        let nft_path = script_path.to_string_lossy().into_owned();

        let config = CleanupConfig {
            tc: tc_path,
            ip: ip_path,
            bpftool: bpftool_path,
            nft: nft_path,
            pin_dir: temp_dir.join("bpf-pin"),
            cgroup_root: temp_dir.join("cgroup-root"),
            preserve_bpf_runtime: false,
        };

        let report = run_cleanup_netcenter_logic("wlan0", &config);
        assert!(!report.success);
        assert_eq!(report.steps[7].state, CleanupStepState::Failed);
        fs::remove_dir_all(temp_dir).unwrap();
    }
}
