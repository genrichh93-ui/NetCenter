use clap::{Parser, Subcommand};
use netcenter_core::{
    ApplicationSnapshot, DiagnosticState, Direction, LimitMode, Rule, RuleTarget,
};
use std::fs;
use std::process::Command;
use zbus::proxy;

const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";
const DOWNLOAD_IFB: &str = "ifb-netcenter";
const DOWNLOAD_FILTER_PREF: &str = "49152";

#[derive(Parser)]
#[command(name = "netcenterctl")]
#[command(about = "CLI for the NetCenter bandwidth-control prototype")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show daemon connectivity and the active default interface
    Status,
    /// List applications with active network sockets
    Applications,
    /// Manage the currently supported global traffic rules
    Rules {
        #[command(subcommand)]
        action: RulesCommand,
    },
    /// Show relevant host networking diagnostics
    Doctor {
        #[command(subcommand)]
        action: Option<DoctorCommand>,
    },
}

#[derive(Subcommand)]
enum DoctorCommand {
    /// Remove NetCenter traffic-control artifacts on the default interface
    CleanupNetcenter,
}

#[derive(Subcommand)]
enum RulesCommand {
    /// List stored rules
    List,
    /// Apply and persist a global upload limit
    SetGlobalUpload {
        /// Limit such as '1 MiB/s' or '8 Mbit/s'
        limit: String,
    },
    /// Remove the global upload limit
    ClearGlobalUpload,
    /// Apply and persist an experimental global download limit
    SetGlobalDownload {
        /// Limit such as '25 Mbit/s'
        limit: String,
    },
    /// Remove the experimental global download limit
    ClearGlobalDownload,
}

#[proxy(
    interface = "io.github.netcenter.NetCenter1.Manager",
    default_service = "io.github.netcenter.NetCenter1",
    default_path = "/io/github/netcenter/NetCenter1"
)]
trait NetCenterManager {
    fn get_version(&self) -> zbus::Result<String>;
    fn get_rules(&self) -> zbus::Result<String>;
    fn get_applications(&self) -> zbus::Result<String>;
    fn set_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_rule(&self, rule_id: &str) -> zbus::Result<bool>;
}

fn default_interface() -> Result<String, String> {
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

fn command_output(command: &str, args: &[&str]) -> Result<String, String> {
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

fn print_probe(label: &str, result: Result<String, String>) {
    match result {
        Ok(output) => {
            let detail = output.trim();
            if detail.is_empty() {
                println!("OK   {label}");
            } else {
                println!("OK   {label}: {detail}");
            }
        }
        Err(error) => println!("WARN {label}: {error}"),
    }
}

fn print_output_block(output: &str) {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        println!("     none");
        return;
    }
    for line in trimmed.lines() {
        println!("     {line}");
    }
}

fn print_diagnostic_state(ok_label: &str, missing_label: &str, state: &DiagnosticState) {
    match state {
        DiagnosticState::Ok => println!("OK   {ok_label}"),
        DiagnosticState::Missing => println!("INFO {missing_label}"),
        DiagnosticState::Warning(message) => println!("WARN {message}"),
        DiagnosticState::Error(message) => println!("WARN {message}"),
    }
}

async fn print_daemon_status() {
    match proxy().await {
        Ok(proxy) => match proxy.get_version().await {
            Ok(version) => println!("OK   netcenterd: online ({version})"),
            Err(error) => println!("WARN netcenterd: offline ({error})"),
        },
        Err(error) => println!("WARN netcenterd: offline ({error})"),
    }
}

async fn run_doctor() {
    println!("NetCenter doctor");
    println!();

    println!("Tools");
    print_probe("tc available", command_output("tc", &["-V"]));
    print_probe("ip available", command_output("ip", &["-V"]));
    println!();

    println!("Daemon");
    print_daemon_status().await;
    println!();

    println!("Default route");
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

    println!("Upload shaping");
    match command_output("tc", &["qdisc", "show", "dev", &interface]) {
        Ok(output) => {
            print_diagnostic_state(
                &format!("root CAKE qdisc present on {interface}"),
                &format!("root CAKE qdisc not present on {interface}"),
                &netcenter_core::root_cake_qdisc_state(&output),
            );
            print_output_block(&output);
        }
        Err(error) => println!("WARN could not inspect root qdisc: {error}"),
    }
    println!();

    println!("Download shaping");
    match command_output("ip", &["link", "show", "dev", DOWNLOAD_IFB]) {
        Ok(output) => {
            println!("OK   {DOWNLOAD_IFB} exists");
            print_output_block(&output);
        }
        Err(error) => println!("INFO {DOWNLOAD_IFB} not present: {error}"),
    }
    match command_output("tc", &["qdisc", "show", "dev", &interface]) {
        Ok(output) => {
            print_diagnostic_state(
                &format!("ingress qdisc present on {interface}"),
                &format!("ingress qdisc not present on {interface}"),
                &netcenter_core::ingress_qdisc_state(&output),
            );
        }
        Err(error) => println!("WARN could not inspect ingress qdisc: {error}"),
    }
    match command_output(
        "tc",
        &["filter", "show", "dev", &interface, "parent", "ffff:"],
    ) {
        Ok(output) => {
            print_diagnostic_state(
                "NetCenter IFB redirect filter present",
                "ingress filters: none",
                &netcenter_core::netcenter_redirect_filter_state(
                    &output,
                    DOWNLOAD_FILTER_PREF,
                    DOWNLOAD_IFB,
                ),
            );
            print_output_block(&output);
        }
        Err(error) => println!("WARN could not inspect ingress filters: {error}"),
    }
    match command_output("tc", &["qdisc", "show", "dev", DOWNLOAD_IFB]) {
        Ok(output) => {
            print_diagnostic_state(
                &format!("root CAKE qdisc present on {DOWNLOAD_IFB}"),
                &format!("root CAKE qdisc not present on {DOWNLOAD_IFB}"),
                &netcenter_core::root_cake_qdisc_state(&output),
            );
            print_output_block(&output);
        }
        Err(error) => println!("INFO could not inspect {DOWNLOAD_IFB} qdisc: {error}"),
    }
}

async fn proxy() -> Result<NetCenterManagerProxy<'static>, Box<dyn std::error::Error>> {
    let connection = zbus::Connection::system().await?;
    let proxy = NetCenterManagerProxy::new(&connection).await?;
    Ok(proxy)
}

fn run_cleanup_netcenter() {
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

    cleanup_redirect_filter(&interface);
    cleanup_ifb_root_qdisc();
    cleanup_ifb_link();
    cleanup_ingress_qdisc(&interface);
}

fn cleanup_redirect_filter(interface: &str) {
    match mutation_result(
        "tc",
        &[
            "filter",
            "del",
            "dev",
            interface,
            "parent",
            "ffff:",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ],
    ) {
        Mutation::Applied => println!("OK   removed NetCenter redirect filter on {interface}"),
        Mutation::Absent => println!("INFO NetCenter redirect filter already absent"),
        Mutation::Warning(message) => println!("WARN {message}"),
        Mutation::Error(message) => println!("WARN {message}"),
    }
}

fn cleanup_ifb_root_qdisc() {
    match mutation_result("tc", &["qdisc", "del", "dev", DOWNLOAD_IFB, "root"]) {
        Mutation::Applied => println!("OK   removed {DOWNLOAD_IFB} root qdisc"),
        Mutation::Absent => println!("INFO {DOWNLOAD_IFB} root qdisc already absent"),
        Mutation::Warning(message) => println!("WARN {message}"),
        Mutation::Error(message) => println!("WARN {message}"),
    }
}

fn cleanup_ifb_link() {
    match mutation_result("ip", &["link", "del", DOWNLOAD_IFB]) {
        Mutation::Applied => println!("OK   removed {DOWNLOAD_IFB} link"),
        Mutation::Absent => println!("INFO {DOWNLOAD_IFB} link already absent"),
        Mutation::Warning(message) => println!("WARN {message}"),
        Mutation::Error(message) => println!("WARN {message}"),
    }
}

fn cleanup_ingress_qdisc(interface: &str) {
    match command_output(
        "tc",
        &["filter", "show", "dev", interface, "parent", "ffff:"],
    ) {
        Ok(output) if output.trim().is_empty() => {
            match mutation_result("tc", &["qdisc", "del", "dev", interface, "ingress"]) {
                Mutation::Applied => {
                    println!("OK   removed empty ingress qdisc on {interface}")
                }
                Mutation::Absent => println!("INFO ingress qdisc on {interface} already absent"),
                Mutation::Warning(message) => println!("WARN {message}"),
                Mutation::Error(message) => println!("WARN {message}"),
            }
        }
        Ok(_) => println!("INFO other ingress filters present; leaving ingress qdisc in place"),
        Err(error) => println!("WARN could not inspect ingress filters: {error}"),
    }
}

enum Mutation {
    Applied,
    Absent,
    Warning(String),
    Error(String),
}

fn mutation_result(command: &str, args: &[&str]) -> Mutation {
    match Command::new(command).args(args).output() {
        Ok(output) if output.status.success() => Mutation::Applied,
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
            if stderr.contains("cannot find") || stderr.contains("no such") {
                Mutation::Absent
            } else if stderr.contains("permission denied")
                || stderr.contains("operation not permitted")
            {
                Mutation::Warning(format!(
                    "{command} {}: permission denied; run with sudo",
                    args.join(" ")
                ))
            } else {
                Mutation::Error(format!(
                    "{command} {}: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&output.stderr).trim()
                ))
            }
        }
        Err(error) => Mutation::Error(format!("failed to run {command}: {error}")),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Cli::parse().command {
        Commands::Status => {
            println!("Default interface: {}", default_interface()?);
            match proxy().await {
                Ok(proxy) => match proxy.get_version().await {
                    Ok(version) => println!("netcenterd: online ({version})"),
                    Err(error) => println!("netcenterd: offline ({error})"),
                },
                Err(error) => println!("netcenterd: offline ({error})"),
            }
        }
        Commands::Applications => {
            let proxy = proxy().await?;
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
        Commands::Rules { action } => {
            let proxy = proxy().await?;
            match action {
                RulesCommand::List => {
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
                RulesCommand::SetGlobalUpload { limit } => {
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
                RulesCommand::ClearGlobalUpload => {
                    if proxy.remove_rule(GLOBAL_UPLOAD_RULE_ID).await? {
                        println!("Removed global upload limit.");
                    } else {
                        println!("No global upload limit was stored.");
                    }
                }
                RulesCommand::SetGlobalDownload { limit } => {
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
                RulesCommand::ClearGlobalDownload => {
                    if proxy.remove_rule(GLOBAL_DOWNLOAD_RULE_ID).await? {
                        println!("Removed experimental global download limit.");
                    } else {
                        println!("No global download limit was stored.");
                    }
                }
            }
        }
        Commands::Doctor { action } => match action {
            Some(DoctorCommand::CleanupNetcenter) => {
                run_cleanup_netcenter();
            }
            None => {
                run_doctor().await;
            }
        },
    }
    Ok(())
}
