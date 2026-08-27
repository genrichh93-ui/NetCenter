use clap::Parser;
use netcenter_core::{ApplicationSnapshot, Direction, LimitMode, Rule, RuleTarget};
use std::fs;
use std::process::Command;

mod capabilities;
mod cleanup;
mod cli;
mod client;
mod doctor;
mod firewall;
mod output;

pub(crate) const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
pub(crate) const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";
pub(crate) const APP_UPLOAD_FILTER_PREF: &str = "49160";
pub(crate) const APP_UPLOAD_QDISC_HANDLE: &str = "4e43:";
pub(crate) const APP_UPLOAD_CLASS_MAJOR: &str = "4e43";
pub(crate) const APP_UPLOAD_NFT_TABLE: &str = "netcenter";
pub(crate) const APP_UPLOAD_NFT_CHAIN: &str = "app_upload";
pub(crate) const APP_UPLOAD_MARK_PREFIX: &str = "0x4e43";
pub(crate) const APP_DOWNLOAD_FW_FILTER_PREF: &str = "49169";
pub(crate) const APP_DOWNLOAD_FILTER_PREF: &str = "49170";
pub(crate) const APP_DOWNLOAD_STAGING_FILTER_PREF: &str = "49171";
pub(crate) const APP_DOWNLOAD_IPV6_FILTER_PREF: &str = "49172";
pub(crate) const APP_DOWNLOAD_IPV6_STAGING_FILTER_PREF: &str = "49173";
pub(crate) const APP_DOWNLOAD_FILTER_PREFS: &[&str] = &[
    APP_DOWNLOAD_FILTER_PREF,
    APP_DOWNLOAD_STAGING_FILTER_PREF,
    APP_DOWNLOAD_IPV6_FILTER_PREF,
    APP_DOWNLOAD_IPV6_STAGING_FILTER_PREF,
];
pub(crate) const APP_DOWNLOAD_QDISC_HANDLE: &str = "4e44:";
pub(crate) const APP_DOWNLOAD_CLASS_MAJOR: &str = "4e44";
pub(crate) const APP_DOWNLOAD_PARENT_CLASS: &str = "4e44:1";
pub(crate) const APP_DOWNLOAD_DEFAULT_CLASS: &str = "4e44:2";

pub(crate) fn default_interface() -> Result<String, String> {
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

pub(crate) fn command_output(command: &str, args: &[&str]) -> Result<String, String> {
    match Command::new(command).args(args).output() {
        Ok(output) if output.status.success() => {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        }
        Ok(output) => Err(format!(
            "{command} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) => Err(format!("failed to run {command}: {error}")),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match cli::Cli::parse().command {
        cli::Commands::Status => {
            println!("Default interface: {}", default_interface()?);
            match client::proxy().await {
                Ok(proxy) => match proxy.get_version().await {
                    Ok(version) => println!("netcenterd: online ({version})"),
                    Err(error) => println!("netcenterd: offline ({error})"),
                },
                Err(error) => println!("netcenterd: offline ({error})"),
            }
        }
        cli::Commands::Applications => {
            let proxy = client::proxy().await?;
            let json = proxy.get_applications().await?;
            let applications: Vec<ApplicationSnapshot> = serde_json::from_str(&json)?;
            if applications.is_empty() {
                println!("No applications with active network sockets detected.");
            } else {
                for app in applications {
                    println!(
                        "{}: {} PID(s), uid {}, {}",
                        app.display_name,
                        app.pids.len(),
                        app.uid,
                        if app.primary_exe_path.is_empty() {
                            "unknown executable"
                        } else {
                            &app.primary_exe_path
                        }
                    );
                }
            }
        }
        cli::Commands::Rules { action } => {
            let proxy = client::proxy().await?;
            match action {
                cli::RulesCommand::List => {
                    let json = proxy.get_rules().await?;
                    let rules: Vec<Rule> = serde_json::from_str(&json)?;
                    if rules.is_empty() {
                        println!("No active rules.");
                    } else {
                        for rule in rules {
                            println!(
                                "{}: {:?} {:?} {:?}",
                                rule.id, rule.target, rule.direction, rule.limit
                            );
                        }
                    }
                }
                cli::RulesCommand::SetGlobalUpload { limit } => {
                    let bytes_per_second = netcenter_core::parse_bandwidth(&limit)
                        .map_err(|error| format!("invalid limit '{limit}': {error}"))?;
                    let rule = Rule {
                        id: GLOBAL_UPLOAD_RULE_ID.to_string(),
                        target: RuleTarget::Global,
                        direction: Direction::Upload,
                        limit: LimitMode::Rate {
                            bytes_per_second,
                            burst_bytes: None,
                        },
                        priority: 100,
                        enabled: true,
                    };
                    proxy.set_rule(&serde_json::to_string(&rule)?).await?;
                    println!(
                        "Applied global upload limit: {}",
                        netcenter_core::format_bandwidth(bytes_per_second)
                    );
                }
                cli::RulesCommand::ClearGlobalUpload => {
                    if proxy.remove_rule(GLOBAL_UPLOAD_RULE_ID).await? {
                        println!("Removed global upload limit.");
                    } else {
                        println!("No global upload limit was stored.");
                    }
                }
                cli::RulesCommand::SetGlobalDownload { limit } => {
                    let bytes_per_second = netcenter_core::parse_bandwidth(&limit)
                        .map_err(|error| format!("invalid limit '{limit}': {error}"))?;
                    let rule = Rule {
                        id: GLOBAL_DOWNLOAD_RULE_ID.to_string(),
                        target: RuleTarget::Global,
                        direction: Direction::Download,
                        limit: LimitMode::Rate {
                            bytes_per_second,
                            burst_bytes: None,
                        },
                        priority: 100,
                        enabled: true,
                    };
                    proxy.set_rule(&serde_json::to_string(&rule)?).await?;
                    println!(
                        "Applied experimental global download limit: {}",
                        netcenter_core::format_bandwidth(bytes_per_second)
                    );
                }
                cli::RulesCommand::ClearGlobalDownload => {
                    if proxy.remove_rule(GLOBAL_DOWNLOAD_RULE_ID).await? {
                        println!("Removed experimental global download limit.");
                    } else {
                        println!("No global download limit was stored.");
                    }
                }
            }
        }
        cli::Commands::Doctor { verbose, action } => match action {
            Some(cli::DoctorCommand::Capabilities) => {
                capabilities::run_capabilities();
            }
            Some(cli::DoctorCommand::CleanupNetcenter) => {
                cleanup::run_cleanup_netcenter().await;
            }
            Some(cli::DoctorCommand::EmergencyFlush) => {
                doctor::run_emergency_flush();
            }
            None => {
                doctor::run_doctor(verbose).await;
            }
        },
        cli::Commands::Firewall { action } => {
            firewall::run_firewall_command(action).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_get_backend_status() {
        assert_eq!(
            crate::output::get_backend_status(false, false),
            "INFO Backend: inactive"
        );
        assert_eq!(
            crate::output::get_backend_status(true, false),
            "INFO Backend: inactive"
        );
        assert_eq!(
            crate::output::get_backend_status(false, true),
            "OK   Backend: Legacy flower filters"
        );
        assert_eq!(
            crate::output::get_backend_status(true, true),
            "OK   Backend: eBPF action + fw filters"
        );
    }
}
