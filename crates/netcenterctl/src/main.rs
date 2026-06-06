use clap::{Parser, Subcommand};
use netcenter_core::{
    ApplicationSnapshot, DiagnosticState, Direction, DownloadBackendMode, DownloadBackendStatus,
    LimitMode, ResolvedBackend, Rule, RuleTarget,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use zbus::proxy;

const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";
const DOWNLOAD_IFB: &str = "ifb-netcenter";
const DOWNLOAD_FILTER_PREF: &str = "49152";
const APP_UPLOAD_FILTER_PREF: &str = "49160";
const APP_UPLOAD_QDISC_HANDLE: &str = "4e43:";
const APP_UPLOAD_CLASS_MAJOR: &str = "4e43";
const APP_UPLOAD_NFT_TABLE: &str = "netcenter";
const APP_UPLOAD_NFT_CHAIN: &str = "app_upload";
const APP_UPLOAD_MARK_PREFIX: &str = "0x4e43";
const APP_DOWNLOAD_FW_FILTER_PREF: &str = "49169";
const APP_DOWNLOAD_FILTER_PREF: &str = "49170";
const APP_DOWNLOAD_STAGING_FILTER_PREF: &str = "49171";
const APP_DOWNLOAD_IPV6_FILTER_PREF: &str = "49172";
const APP_DOWNLOAD_IPV6_STAGING_FILTER_PREF: &str = "49173";
const APP_DOWNLOAD_FILTER_PREFS: &[&str] = &[
    APP_DOWNLOAD_FILTER_PREF,
    APP_DOWNLOAD_STAGING_FILTER_PREF,
    APP_DOWNLOAD_IPV6_FILTER_PREF,
    APP_DOWNLOAD_IPV6_STAGING_FILTER_PREF,
];
const APP_DOWNLOAD_QDISC_HANDLE: &str = "4e44:";
const APP_DOWNLOAD_CLASS_MAJOR: &str = "4e44";
const APP_DOWNLOAD_PARENT_CLASS: &str = "4e44:1";
const APP_DOWNLOAD_DEFAULT_CLASS: &str = "4e44:2";
const BPF_DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/netcenter";
const BPF_DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
const BPF_SOCKET_PROGRAM_NAME: &str = "netcenter_mark_socket";
const BPF_LEGACY_TCX_PROGRAM_NAME: &str = "netcenter_ingress_mark";
const BPF_INGRESS_ACTION_PROGRAM_NAME: &str = "netcenter_ingress_action";
const BPF_CGROUP_MARK_MAP_NAME: &str = "cgroup_mark_map";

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
        /// Include raw nft/tc/ip diagnostic output
        #[arg(short, long)]
        verbose: bool,
        #[command(subcommand)]
        action: Option<DoctorCommand>,
    },
}

#[derive(Subcommand)]
enum DoctorCommand {
    /// Show host capabilities for per-application traffic enforcement
    Capabilities,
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
    fn get_download_backend_status(&self) -> zbus::Result<String>;
    fn get_download_backend_mode(&self) -> zbus::Result<String>;
    fn set_download_backend_mode(&self, mode: &str) -> zbus::Result<()>;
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

async fn daemon_download_backend_status() -> Option<DownloadBackendStatus> {
    let proxy = proxy().await.ok()?;
    let json = proxy.get_download_backend_status().await.ok()?;
    serde_json::from_str(&json).ok()
}

async fn run_doctor(verbose: bool) {
    println!("NetCenter doctor");
    println!();

    println!("Tools");
    print_probe("tc available", command_output("tc", &["-V"]));
    print_probe("ip available", command_output("ip", &["-V"]));
    print_probe("nft available", command_output("nft", &["--version"]));
    println!();

    println!("Daemon");
    print_daemon_status().await;
    let download_backend_status = daemon_download_backend_status().await;
    println!();

    if verbose {
        if let Some(ref status) = download_backend_status {
            println!("Application download backend");
            println!("     Configured mode: {}", status.configured_mode);
            println!("     Active backend: {}", status.resolved_backend);
            println!(
                "     Environment override: {}",
                if status.environment_override_active {
                    "yes"
                } else {
                    "no"
                }
            );
            println!(
                "     Restart required: {}",
                if status.restart_required { "yes" } else { "no" }
            );
            let fallback = status.fallback_reason.as_deref().unwrap_or("none");
            println!("     Fallback reason: {fallback}");
        } else {
            println!("Application download backend");
            println!("     Configured mode: unavailable");
            println!("     Active backend: unavailable");
            println!("     Environment override: unavailable");
            println!("     Restart required: unavailable");
            println!("     Fallback reason: unavailable");
        }
        println!();
    }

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
            if verbose {
                print_output_block(&output);
            }
        }
        Err(error) => println!("WARN could not inspect root qdisc: {error}"),
    }
    println!();

    print_application_upload_shaping(&interface, verbose);
    println!();

    println!("Download shaping");
    match command_output("ip", &["link", "show", "dev", DOWNLOAD_IFB]) {
        Ok(output) => {
            println!("OK   {DOWNLOAD_IFB} exists");
            if verbose {
                print_output_block(&output);
            }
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
            let pin_dir = bpf_pin_dir_from_environment();
            let ebpf_active = matches!(bpf_pin_status(&pin_dir), BpfPinStatus::Complete);
            if ebpf_active
                && !output.contains("bpf")
                && !output.contains("netcenter_ingress_action")
            {
                println!("WARN BPF pins exist, but redirect filter does not contain BPF action");
            }
            if verbose {
                print_output_block(&output);
            }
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
            if verbose {
                print_output_block(&output);
            }
        }
        Err(error) => println!("INFO could not inspect {DOWNLOAD_IFB} qdisc: {error}"),
    }
    println!();

    print_application_download_shaping(&interface, verbose, download_backend_status.as_ref());
    print_bpf_download_backend(&interface, verbose);
}

fn print_application_upload_shaping(interface: &str, verbose: bool) {
    println!("Application upload shaping");

    let nft_output = command_output(
        "nft",
        &[
            "-a",
            "list",
            "chain",
            "inet",
            APP_UPLOAD_NFT_TABLE,
            APP_UPLOAD_NFT_CHAIN,
        ],
    );
    let qdisc_output = command_output("tc", &["qdisc", "show", "dev", interface]);
    let class_output = command_output("tc", &["-s", "class", "show", "dev", interface]);
    let filter_output = command_output(
        "tc",
        &[
            "filter",
            "show",
            "dev",
            interface,
            "parent",
            APP_UPLOAD_QDISC_HANDLE,
        ],
    );

    match &nft_output {
        Ok(output) => {
            print_diagnostic_state(
                "nft cgroup mark rules present",
                "nft app_upload rules not present",
                &netcenter_core::app_upload_nft_rule_state(output, APP_UPLOAD_MARK_PREFIX),
            );
            for fallback in netcenter_core::app_upload_broad_cgroup_fallbacks(output) {
                println!(
                    "WARN broad cgroup fallback active: {fallback}; it may affect other user apps"
                );
            }
        }
        Err(error) if is_missing_probe_error(error) => {
            println!("INFO nft app_upload chain not present: {error}");
        }
        Err(error) => println!("WARN could not inspect nft app_upload chain: {error}"),
    }

    match &qdisc_output {
        Ok(output) => {
            print_diagnostic_state(
                &format!("root HTB qdisc present on {interface}"),
                &format!("root HTB qdisc not present on {interface}"),
                &netcenter_core::app_upload_htb_qdisc_state(output, APP_UPLOAD_QDISC_HANDLE),
            );
        }
        Err(error) => println!("WARN could not inspect application upload qdisc: {error}"),
    }

    match &class_output {
        Ok(output) => {
            print_diagnostic_state(
                "application upload HTB classes present",
                "application upload HTB classes not present",
                &netcenter_core::app_upload_class_state(output, APP_UPLOAD_CLASS_MAJOR),
            );
        }
        Err(error) => println!("WARN could not inspect application upload classes: {error}"),
    }

    match &filter_output {
        Ok(output) => {
            print_diagnostic_state(
                "application upload fw filter present",
                "application upload fw filter not present",
                &netcenter_core::app_upload_fw_filter_state(
                    output,
                    APP_UPLOAD_FILTER_PREF,
                    APP_UPLOAD_MARK_PREFIX,
                    APP_UPLOAD_CLASS_MAJOR,
                ),
            );
        }
        Err(error) => println!("WARN could not inspect application upload filters: {error}"),
    }

    print_application_upload_summary(
        nft_output.as_deref().ok(),
        class_output.as_deref().ok(),
        filter_output.as_deref().ok(),
    );

    if verbose {
        print_optional_output_block("nft app_upload", &nft_output);
        print_optional_output_block("root qdisc", &qdisc_output);
        print_optional_output_block("HTB classes", &class_output);
        print_optional_output_block("fw filters", &filter_output);
    }
}

fn print_application_download_shaping(
    interface: &str,
    verbose: bool,
    backend_status: Option<&DownloadBackendStatus>,
) {
    println!("Application download shaping");

    let qdisc_output = command_output("tc", &["qdisc", "show", "dev", DOWNLOAD_IFB]);
    let class_output = command_output("tc", &["-s", "class", "show", "dev", DOWNLOAD_IFB]);
    let filter_output = command_output(
        "tc",
        &[
            "filter",
            "show",
            "dev",
            DOWNLOAD_IFB,
            "parent",
            APP_DOWNLOAD_QDISC_HANDLE,
        ],
    );

    match &qdisc_output {
        Ok(output) => {
            print_diagnostic_state(
                &format!("root HTB qdisc present on {DOWNLOAD_IFB}"),
                &format!("root HTB qdisc not present on {DOWNLOAD_IFB}"),
                &netcenter_core::app_download_htb_qdisc_state(output, APP_DOWNLOAD_QDISC_HANDLE),
            );
        }
        Err(error) => println!("INFO could not inspect application download qdisc: {error}"),
    }

    match &class_output {
        Ok(output) => {
            print_diagnostic_state(
                "application download HTB classes present",
                "application download HTB classes not present",
                &netcenter_core::app_download_class_state(output, APP_DOWNLOAD_CLASS_MAJOR),
            );
        }
        Err(error) => println!("INFO could not inspect application download classes: {error}"),
    }

    match &filter_output {
        Ok(output) => {
            print_diagnostic_state(
                "application download classification filters present",
                "application download classification filters not present",
                &application_download_classification_filter_state(output),
            );
        }
        Err(error) => println!("INFO could not inspect application download filters: {error}"),
    }

    let pin_dir = bpf_pin_dir_from_environment();
    let status = bpf_pin_status(&pin_dir);
    let pins_complete = matches!(status, BpfPinStatus::Complete);

    let redirect_filters = command_output(
        "tc",
        &["filter", "show", "dev", interface, "parent", "ffff:"],
    )
    .unwrap_or_default();
    let redirect_has_bpf =
        redirect_filters.contains("bpf") || redirect_filters.contains("netcenter_ingress_action");

    let cgroup_root = bpf_cgroup_root_from_environment();
    let cgroup_root_arg = cgroup_root.to_string_lossy();
    let socket_attached = match command_output("bpftool", &["cgroup", "show", &cgroup_root_arg]) {
        Ok(output) => bpf_attachment_present(&output, BPF_SOCKET_PROGRAM_NAME),
        Err(_) => false,
    };

    let backend_probe = DownloadBackendProbe {
        pins_complete,
        redirect_has_bpf,
        socket_attached,
    };

    if backend_status.is_some_and(|status| status.configured_mode == DownloadBackendMode::Ebpf)
        && !backend_probe.pins_complete
    {
        println!("WARN eBPF environment is expected, but BPF pins are missing or partial");
    }

    let qdisc_active = qdisc_output
        .as_ref()
        .map(|out| {
            matches!(
                netcenter_core::app_download_htb_qdisc_state(out, APP_DOWNLOAD_QDISC_HANDLE),
                DiagnosticState::Ok
            )
        })
        .unwrap_or(false);

    let class_active = class_output
        .as_ref()
        .map(|out| {
            !matches!(
                netcenter_core::app_download_class_state(out, APP_DOWNLOAD_CLASS_MAJOR),
                DiagnosticState::Missing
            )
        })
        .unwrap_or(false);

    let filter_active = filter_output
        .as_ref()
        .map(|out| {
            !matches!(
                application_download_classification_filter_state(out),
                DiagnosticState::Missing
            )
        })
        .unwrap_or(false);

    let active = qdisc_active || class_active || filter_active;

    print_application_download_summary(
        class_output.as_deref().ok(),
        active,
        verbose,
        &backend_probe,
        backend_status,
    );
    if verbose {
        print_optional_output_block("download root qdisc", &qdisc_output);
        print_optional_output_block("download HTB classes", &class_output);
        print_optional_output_block("download classification filters", &filter_output);
    }
}

fn application_download_classification_filter_state(output: &str) -> DiagnosticState {
    let flower_state = netcenter_core::app_download_flower_filter_state(
        output,
        APP_DOWNLOAD_FILTER_PREFS,
        APP_DOWNLOAD_CLASS_MAJOR,
    );
    let fw_state = netcenter_core::app_upload_fw_filter_state(
        output,
        APP_DOWNLOAD_FW_FILTER_PREF,
        APP_UPLOAD_MARK_PREFIX,
        APP_DOWNLOAD_CLASS_MAJOR,
    );

    if matches!(flower_state, DiagnosticState::Ok) || matches!(fw_state, DiagnosticState::Ok) {
        DiagnosticState::Ok
    } else if output.trim().is_empty() {
        DiagnosticState::Missing
    } else {
        DiagnosticState::Warning("unmanaged application download filters present".to_string())
    }
}

fn get_backend_status(ebpf_active: bool, active: bool) -> &'static str {
    if !active {
        "INFO Backend: inactive"
    } else if ebpf_active {
        "OK   Backend: eBPF action + fw filters"
    } else {
        "OK   Backend: Legacy flower filters"
    }
}

struct DownloadBackendProbe {
    pins_complete: bool,
    redirect_has_bpf: bool,
    socket_attached: bool,
}

impl DownloadBackendProbe {
    fn ebpf_actually_active(&self) -> bool {
        self.pins_complete && self.redirect_has_bpf && self.socket_attached
    }
}

fn print_application_download_summary(
    class_output: Option<&str>,
    active: bool,
    verbose: bool,
    backend_probe: &DownloadBackendProbe,
    backend_status: Option<&DownloadBackendStatus>,
) {
    let ebpf_actually_active = backend_probe.ebpf_actually_active();
    println!("Application download summary");
    println!("{}", get_backend_status(ebpf_actually_active, active));

    if verbose {
        if let Some(status) = backend_status {
            println!("     configured mode: {}", status.configured_mode);
            println!("     daemon resolved backend: {}", status.resolved_backend);
            if let Some(reason) = &status.fallback_reason {
                println!("     auto-fallback reason: {reason}");
            }
            if !status.bpf_object_path.is_empty() {
                if status.bpf_object_exists {
                    println!("     BPF object: {} (exists)", status.bpf_object_path);
                } else {
                    println!("     BPF object: {} (missing)", status.bpf_object_path);
                }
                let loaded = if status.bpf_object_loaded {
                    "yes"
                } else {
                    "no"
                };
                println!("     BPF object loaded: {loaded}");
            }
        } else {
            println!("     configured mode: unavailable (netcenterd did not report it)");
        }
        let actual_mode = if !active {
            "inactive"
        } else if ebpf_actually_active {
            "eBPF"
        } else {
            "legacy flower"
        };
        println!("     actually active mode: {}", actual_mode);

        if backend_status.is_some_and(|status| {
            status.resolved_backend == ResolvedBackend::Ebpf && !ebpf_actually_active
        }) {
            println!("WARN daemon resolved eBPF, but the complete eBPF kernel path is not active");
        } else if backend_status.is_some_and(|status| {
            status.resolved_backend == ResolvedBackend::Legacy && ebpf_actually_active
        }) {
            println!("WARN daemon resolved legacy flower, but the eBPF kernel path is active");
        } else if backend_status.is_none() && active && !ebpf_actually_active {
            let pin_dir = bpf_pin_dir_from_environment();
            let cgroup_root = bpf_cgroup_root_from_environment();
            let reason = if !backend_probe.pins_complete {
                format!("BPF pins are missing or partial at {}", pin_dir.display())
            } else if !backend_probe.socket_attached {
                format!(
                    "eBPF socket program not attached to {}",
                    cgroup_root.display()
                )
            } else if !backend_probe.redirect_has_bpf {
                "redirect filter does not contain BPF action".to_string()
            } else {
                "unknown BPF setup failure".to_string()
            };
            println!("     inferred eBPF inactive reason: {reason}");
        }
    }

    if !active {
        return;
    }

    let Some(class_output) = class_output else {
        return;
    };
    let class_stats =
        netcenter_core::app_upload_class_stats(class_output, APP_DOWNLOAD_CLASS_MAJOR);
    let shaped_classes = class_stats
        .iter()
        .filter(|class| {
            class.classid != APP_DOWNLOAD_DEFAULT_CLASS
                && class.classid != APP_DOWNLOAD_PARENT_CLASS
        })
        .collect::<Vec<_>>();
    if shaped_classes.is_empty() {
        return;
    }

    if let Some(summary) = application_download_traffic_summary(&class_stats) {
        println!(
            "OK   App classes total: {} active ({} / {} pkt)",
            shaped_classes.len(),
            format_bytes(summary.shaped_bytes),
            summary.shaped_packets
        );

        let total_bytes = summary.default_bytes.saturating_add(summary.shaped_bytes);
        let default_share = if total_bytes > 0 {
            (summary.default_bytes as f64 / total_bytes as f64) * 100.0
        } else {
            0.0
        };

        if summary.default_bytes > summary.shaped_bytes {
            println!(
                "WARN default class {APP_DOWNLOAD_DEFAULT_CLASS} carried {} / {} pkt ({:.1}%); some download traffic is not classified",
                format_bytes(summary.default_bytes),
                summary.default_packets,
                default_share
            );
        } else {
            println!(
                "INFO default class {APP_DOWNLOAD_DEFAULT_CLASS} carried {} / {} pkt ({:.1}%)",
                format_bytes(summary.default_bytes),
                summary.default_packets,
                default_share
            );
        }
    }

    if verbose {
        for class in shaped_classes {
            if class.overlimits > 0 {
                println!(
                    "OK   {}: throttling active (overlimits {})",
                    class.classid, class.overlimits
                );
            } else if class.packets > 0 {
                println!(
                    "INFO {}: traffic classified, no throttling pressure yet",
                    class.classid
                );
            } else {
                println!("INFO {}: no classified traffic yet", class.classid);
            }
            print_application_upload_class_summary(class);
        }
    }
}

fn print_bpf_download_backend(interface: &str, verbose: bool) {
    let pin_dir = bpf_pin_dir_from_environment();
    let status = bpf_pin_status(&pin_dir);

    let legacy_tcx_present = match command_output("bpftool", &["net", "show", "dev", interface]) {
        Ok(output) => bpf_attachment_present(&output, BPF_LEGACY_TCX_PROGRAM_NAME),
        Err(_) => false,
    };

    if legacy_tcx_present && !verbose {
        println!(
            "WARN legacy eBPF TCX ingress hook still attached to {interface}; restart netcenterd with NETCENTER_DOWNLOAD_BACKEND=ebpf to remove it"
        );
    }

    if verbose {
        println!();
        println!("Application download eBPF backend");
        match &status {
            BpfPinStatus::Complete => {
                println!("OK   eBPF download pins present at {}", pin_dir.display())
            }
            BpfPinStatus::Absent => println!(
                "INFO eBPF download backend not loaded; set NETCENTER_DOWNLOAD_BACKEND=ebpf on netcenterd to require it"
            ),
            BpfPinStatus::Partial(missing) => {
                println!(
                    "WARN partial eBPF download pin state at {}",
                    pin_dir.display()
                );
                for path in missing {
                    println!("     missing {path}");
                }
            }
        }

        if matches!(status, BpfPinStatus::Complete) {
            print_bpf_attachment_status(interface, verbose);
        }

        print_bpf_pin_detail("socket program", &bpf_socket_program_pin(&pin_dir));
        print_bpf_pin_detail("ingress action program", &bpf_ingress_program_pin(&pin_dir));
        let cgroup_mark_map = bpf_cgroup_mark_map_pin(&pin_dir);
        print_bpf_pin_detail("cgroup mark map", &cgroup_mark_map);
        print_bpf_map_dump("cgroup mark map entries", &cgroup_mark_map);
    } else {
        if let BpfPinStatus::Partial(missing) = &status {
            println!(
                "WARN partial eBPF download pin state at {} (missing: {})",
                pin_dir.display(),
                missing.join(", ")
            );
        }

        if matches!(status, BpfPinStatus::Complete) {
            let cgroup_root = bpf_cgroup_root_from_environment();
            let cgroup_root_arg = cgroup_root.to_string_lossy();
            match command_output("bpftool", &["cgroup", "show", &cgroup_root_arg]) {
                Ok(output) if !bpf_attachment_present(&output, BPF_SOCKET_PROGRAM_NAME) => {
                    println!(
                        "WARN eBPF socket program not attached to {}",
                        cgroup_root.display()
                    );
                }
                _ => {}
            }
        }
    }
}

fn print_bpf_attachment_status(interface: &str, verbose: bool) {
    let cgroup_root = bpf_cgroup_root_from_environment();
    let cgroup_root_arg = cgroup_root.to_string_lossy();
    match command_output("bpftool", &["cgroup", "show", &cgroup_root_arg]) {
        Ok(output) if bpf_attachment_present(&output, BPF_SOCKET_PROGRAM_NAME) => {
            println!(
                "OK   eBPF socket program attached to {}",
                cgroup_root.display()
            );
            if verbose {
                print_output_block(&output);
            }
        }
        Ok(output) => {
            println!(
                "INFO eBPF socket program not attached to {}",
                cgroup_root.display()
            );
            if verbose {
                print_output_block(&output);
            }
        }
        Err(error) => println!("WARN could not inspect eBPF cgroup attachments: {error}"),
    }

    match command_output("bpftool", &["net", "show", "dev", interface]) {
        Ok(output) if bpf_attachment_present(&output, BPF_LEGACY_TCX_PROGRAM_NAME) => {
            println!(
                "WARN legacy eBPF TCX ingress hook still attached to {interface}; restart netcenterd with NETCENTER_DOWNLOAD_BACKEND=ebpf to remove it"
            );
            if verbose {
                print_output_block(&output);
            }
        }
        Ok(output) => {
            println!("OK   no legacy eBPF TCX ingress hook attached to {interface}");
            if verbose {
                print_output_block(&output);
            }
        }
        Err(error) => println!("WARN could not inspect eBPF TCX attachments: {error}"),
    }
}

fn print_bpf_pin_detail(label: &str, path: &Path) {
    if !path.exists() {
        return;
    }
    let path = path.to_string_lossy();
    let result = if label.ends_with("map") {
        command_output("bpftool", &["map", "show", "pinned", &path])
    } else {
        command_output("bpftool", &["prog", "show", "pinned", &path])
    };
    match result {
        Ok(output) => {
            println!("{label}");
            print_output_block(&output);
        }
        Err(error) => println!("WARN could not inspect {label}: {error}"),
    }
}

fn print_bpf_map_dump(label: &str, path: &Path) {
    if !path.exists() {
        return;
    }
    let path = path.to_string_lossy();
    match command_output("bpftool", &["map", "dump", "pinned", &path]) {
        Ok(output) => {
            println!("{label}");
            print_output_block(&output);
        }
        Err(error) => println!("WARN could not dump {label}: {error}"),
    }
}

fn bpf_pin_dir_from_environment() -> PathBuf {
    std::env::var("NETCENTER_BPF_PIN_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(BPF_DEFAULT_PIN_DIR))
}

fn bpf_cgroup_root_from_environment() -> PathBuf {
    std::env::var("NETCENTER_BPF_CGROUP_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(BPF_DEFAULT_CGROUP_ROOT))
}

fn bpf_attachment_present(output: &str, program_name: &str) -> bool {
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

fn bpf_pin_status(pin_dir: &Path) -> BpfPinStatus {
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

fn bpf_socket_program_pin(pin_dir: &Path) -> PathBuf {
    pin_dir.join("programs").join(BPF_SOCKET_PROGRAM_NAME)
}

fn bpf_ingress_program_pin(pin_dir: &Path) -> PathBuf {
    pin_dir
        .join("programs")
        .join(BPF_INGRESS_ACTION_PROGRAM_NAME)
}

fn bpf_cgroup_mark_map_pin(pin_dir: &Path) -> PathBuf {
    pin_dir.join("maps").join(BPF_CGROUP_MARK_MAP_NAME)
}

#[derive(Debug, PartialEq, Eq)]
enum BpfPinStatus {
    Complete,
    Partial(Vec<String>),
    Absent,
}

#[derive(Debug, PartialEq, Eq)]
struct ApplicationDownloadTrafficSummary {
    shaped_bytes: u64,
    shaped_packets: u64,
    default_bytes: u64,
    default_packets: u64,
}

fn application_download_traffic_summary(
    class_stats: &[netcenter_core::AppUploadClassStat],
) -> Option<ApplicationDownloadTrafficSummary> {
    if class_stats.is_empty() {
        return None;
    }

    let mut summary = ApplicationDownloadTrafficSummary {
        shaped_bytes: 0,
        shaped_packets: 0,
        default_bytes: 0,
        default_packets: 0,
    };

    for class in class_stats {
        if class.classid == APP_DOWNLOAD_DEFAULT_CLASS {
            summary.default_bytes = summary.default_bytes.saturating_add(class.bytes);
            summary.default_packets = summary.default_packets.saturating_add(class.packets);
        } else if class.classid == APP_DOWNLOAD_PARENT_CLASS {
            continue;
        } else {
            summary.shaped_bytes = summary.shaped_bytes.saturating_add(class.bytes);
            summary.shaped_packets = summary.shaped_packets.saturating_add(class.packets);
        }
    }

    Some(summary)
}

fn print_application_upload_summary(
    nft_output: Option<&str>,
    class_output: Option<&str>,
    filter_output: Option<&str>,
) {
    let Some(nft_output) = nft_output else {
        return;
    };
    let rules = netcenter_core::app_upload_nft_rules(nft_output, APP_UPLOAD_MARK_PREFIX);
    if rules.is_empty() {
        return;
    }

    println!("Application upload summary");

    let class_stats = class_output
        .map(|output| netcenter_core::app_upload_class_stats(output, APP_UPLOAD_CLASS_MAJOR))
        .unwrap_or_default();
    let filter_mappings = filter_output
        .map(|output| {
            netcenter_core::app_upload_filter_mappings(
                output,
                APP_UPLOAD_FILTER_PREF,
                APP_UPLOAD_MARK_PREFIX,
                APP_UPLOAD_CLASS_MAJOR,
            )
        })
        .unwrap_or_default();

    let mut rules_by_mark = BTreeMap::<String, Vec<_>>::new();
    for rule in rules {
        rules_by_mark
            .entry(rule.mark.clone())
            .or_default()
            .push(rule);
    }

    for (mark, rules) in rules_by_mark {
        let cgroup_count = rules.len();
        let marked_packets = rules
            .iter()
            .map(|rule| rule.packets)
            .fold(0u64, u64::saturating_add);
        let marked_bytes = rules
            .iter()
            .map(|rule| rule.bytes)
            .fold(0u64, u64::saturating_add);

        let mapping = filter_mappings.iter().find(|mapping| mapping.mark == mark);
        let class = mapping.and_then(|mapping| {
            class_stats
                .iter()
                .find(|class| class.classid == mapping.classid)
        });

        match (mapping, class) {
            (Some(mapping), Some(class)) if class.overlimits > 0 => {
                println!(
                    "OK   {mark} -> {}: {} cgroup(s), {} / {} pkt marked; throttling active (overlimits {})",
                    mapping.classid,
                    cgroup_count,
                    format_bytes(marked_bytes),
                    marked_packets,
                    class.overlimits
                );
                print_application_upload_class_summary(class);
            }
            (Some(mapping), Some(class)) if class.packets > 0 => {
                println!(
                    "INFO {mark} -> {}: {} cgroup(s), {} / {} pkt marked; traffic classified, no throttling pressure yet",
                    mapping.classid,
                    cgroup_count,
                    format_bytes(marked_bytes),
                    marked_packets
                );
                print_application_upload_class_summary(class);
            }
            (Some(mapping), Some(class)) => {
                println!(
                    "INFO {mark} -> {}: {} cgroup(s) installed; no classified traffic yet",
                    mapping.classid, cgroup_count
                );
                print_application_upload_class_summary(class);
            }
            (Some(mapping), None) => {
                println!(
                    "WARN {mark} -> {}: {} cgroup(s), {} / {} pkt marked; class stats missing",
                    mapping.classid,
                    cgroup_count,
                    format_bytes(marked_bytes),
                    marked_packets
                );
            }
            (None, _) => {
                println!(
                    "WARN {mark}: {} cgroup(s), {} / {} pkt marked; no tc fw mapping found",
                    cgroup_count,
                    format_bytes(marked_bytes),
                    marked_packets
                );
            }
        }

        for rule in rules {
            println!(
                "     {} / {} pkt  {}",
                format_bytes(rule.bytes),
                rule.packets,
                rule.cgroup_path
            );
        }
    }
}

fn print_application_upload_class_summary(class: &netcenter_core::AppUploadClassStat) {
    let rate = class.rate.as_deref().unwrap_or("unknown rate");
    println!(
        "     class {}: rate {}, sent {} / {} pkt",
        class.classid,
        rate,
        format_bytes(class.bytes),
        class.packets
    );
}

fn print_optional_output_block(label: &str, result: &Result<String, String>) {
    if let Ok(output) = result {
        println!("{label}");
        print_output_block(output);
    }
}

fn format_bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", value / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", value / 1024.0 / 1024.0)
    } else {
        format!("{:.1} GiB", value / 1024.0 / 1024.0 / 1024.0)
    }
}

fn is_missing_probe_error(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    !lower.starts_with("failed to run")
        && (lower.contains("no such")
            || lower.contains("does not exist")
            || lower.contains("cannot find"))
}

async fn proxy() -> Result<NetCenterManagerProxy<'static>, Box<dyn std::error::Error>> {
    let connection = zbus::Connection::system().await?;
    let proxy = NetCenterManagerProxy::new(&connection).await?;
    Ok(proxy)
}

struct CleanupCommands {
    tc: String,
    ip: String,
    bpftool: String,
    pin_dir: PathBuf,
    cgroup_root: PathBuf,
}

impl CleanupCommands {
    fn from_environment() -> Self {
        Self {
            tc: std::env::var("NETCENTER_TC").unwrap_or_else(|_| "tc".to_string()),
            ip: std::env::var("NETCENTER_IP").unwrap_or_else(|_| "ip".to_string()),
            bpftool: std::env::var("NETCENTER_BPFTOOL").unwrap_or_else(|_| "bpftool".to_string()),
            pin_dir: bpf_pin_dir_from_environment(),
            cgroup_root: bpf_cgroup_root_from_environment(),
        }
    }

    fn tc_output(&self, args: &[&str]) -> Result<String, String> {
        command_output(&self.tc, args)
    }

    fn tc_mutation(&self, args: &[&str]) -> Mutation {
        mutation_result(&self.tc, args)
    }

    fn ip_mutation(&self, args: &[&str]) -> Mutation {
        mutation_result(&self.ip, args)
    }

    fn bpftool_output(&self, args: &[&str]) -> Result<String, String> {
        command_output(&self.bpftool, args)
    }

    fn bpftool_mutation(&self, args: &[&str]) -> Mutation {
        mutation_result(&self.bpftool, args)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CleanupStep {
    RedirectFilter(Mutation),
    IfbRootQdisc(Mutation),
    IfbLink(Mutation),
    IngressQdisc(Mutation),
    BpfCgroupSocket(Mutation),
    BpfTcxHook(Mutation),
    BpfPinDir(Mutation),
}

fn run_capabilities() {
    println!("NetCenter capabilities");
    println!();

    println!("Kernel");
    kernel_version_check();
    cgroup_v2_check();
    bpffs_check();
    println!();

    println!("Traffic control");
    print_probe("tc available", command_output("tc", &["-V"]));
    print_tc_qdisc_capability("clsact");
    print_tc_qdisc_capability("cake");
    print_tc_qdisc_capability("htb");
    print_tc_filter_capability("fw");
    print_tc_filter_capability("flower");
    println!();

    println!("Application upload enforcement");
    print_probe("nft available", command_output("nft", &["--version"]));
    socket_cgroupv2_check();
    println!();

    println!("Application download eBPF spike");
    bpf_toolchain_check();
    kernel_btf_check();
    bpftool_kernel_feature_checks();
    println!();

    println!("Process attribution");
    proc_readable_check();
    cgroup_readable_check();
    systemd_user_slices_check();
    desktop_metadata_check();
}

fn kernel_version_check() {
    match fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(release) => println!("OK   kernel release: {}", release.trim()),
        Err(_) => match command_output("uname", &["-r"]) {
            Ok(release) => println!("OK   kernel release: {}", release.trim()),
            Err(error) => println!("WARN could not determine kernel release: {error}"),
        },
    }
}

fn cgroup_v2_check() {
    match probe_mount("cgroup2") {
        Some(path) => println!("OK   cgroup v2 mounted at {path}"),
        None => println!("WARN cgroup v2 not found in /proc/mounts"),
    }
}

fn bpffs_check() {
    match probe_mount("bpf") {
        Some(path) => println!("OK   bpffs mounted at {path}"),
        None => println!("WARN bpffs not found in /proc/mounts"),
    }
}

fn kernel_btf_check() {
    match fs::metadata("/sys/kernel/btf/vmlinux") {
        Ok(metadata) if metadata.is_file() => {
            println!("OK   kernel BTF available at /sys/kernel/btf/vmlinux")
        }
        Ok(_) => println!("WARN /sys/kernel/btf/vmlinux exists but is not a regular file"),
        Err(error) => println!("WARN kernel BTF unavailable: {error}"),
    }
}

fn probe_mount(fs_type: &str) -> Option<String> {
    let content = fs::read_to_string("/proc/mounts").ok()?;
    probe_mount_in(fs_type, &content)
}

fn probe_mount_in(fs_type: &str, mounts_content: &str) -> Option<String> {
    mounts_content
        .lines()
        .find(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.len() >= 3 && fields[2] == fs_type
        })
        .and_then(|line| line.split_whitespace().nth(1))
        .map(ToOwned::to_owned)
}

fn print_tc_qdisc_capability(kind: &str) {
    match Command::new("tc").args(["qdisc", "help", kind]).output() {
        Ok(output) if output.status.success() => {
            println!("OK   {kind} qdisc supported");
        }
        Ok(_) => println!("INFO {kind} qdisc not recognized by this tc version"),
        Err(error) => println!("WARN could not probe {kind} qdisc: {error}"),
    }
}

fn print_tc_filter_capability(kind: &str) {
    match Command::new("tc").args(["filter", "help", kind]).output() {
        Ok(output) if output.status.success() => {
            println!("OK   {kind} filter supported");
        }
        Ok(_) => println!("INFO {kind} filter not recognized by this tc version"),
        Err(error) => println!("WARN could not probe {kind} filter: {error}"),
    }
}

fn bpf_toolchain_check() {
    print_probe("bpftool available", command_output("bpftool", &["version"]));
    match command_output("clang", &["-print-targets"]) {
        Ok(output) if clang_supports_bpf_target(&output) => {
            println!("OK   clang BPF target supported");
        }
        Ok(_) => println!("WARN clang BPF target not listed by this clang"),
        Err(error) => println!("WARN clang unavailable: {error}"),
    }
}

fn clang_supports_bpf_target(output: &str) -> bool {
    output.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|target| target == "bpf")
    })
}

fn bpftool_kernel_feature_checks() {
    let output = match command_output("bpftool", &["feature", "probe", "kernel"]) {
        Ok(output) => output,
        Err(error)
            if error.contains("missing CAP_SYS_ADMIN")
                || error.contains("required for full feature probing") =>
        {
            println!(
                "INFO kernel BPF feature details require root; run `sudo netcenterctl doctor capabilities`"
            );
            return;
        }
        Err(error) => {
            println!("WARN could not probe kernel BPF features: {error}");
            return;
        }
    };

    print_bpf_feature(
        "cgroup socket program type",
        bpf_feature_state(&output, "program_type", "cgroup_sock"),
    );
    print_bpf_feature(
        "tc action program type",
        bpf_feature_state(&output, "program_type", "sched_act"),
    );
    print_bpf_feature(
        "hash map type",
        bpf_feature_state(&output, "map_type", "hash"),
    );
}

fn print_bpf_feature(label: &str, state: Option<bool>) {
    match state {
        Some(true) => println!("OK   {label} available"),
        Some(false) => println!("WARN {label} not available"),
        None => println!("INFO {label} not reported by bpftool"),
    }
}

fn bpf_feature_state(output: &str, kind: &str, name: &str) -> Option<bool> {
    let available = format!("eBPF {kind} {name} is available");
    let unavailable = format!("eBPF {kind} {name} is NOT available");
    output.lines().find_map(|line| {
        if line.contains(&available) {
            Some(true)
        } else if line.contains(&unavailable) {
            Some(false)
        } else {
            None
        }
    })
}

fn socket_cgroupv2_check() {
    match command_output("nft", &["describe", "socket", "cgroupv2", "level", "1"]) {
        Ok(output) if output.contains("cgroupv2") || output.contains("cgroupsv2") => {
            println!("OK   nft socket cgroupv2 expression recognized");
        }
        Ok(output) => println!(
            "INFO nft socket cgroupv2 probe returned unexpected output: {}",
            output.trim()
        ),
        Err(error) if error.contains("Operation not permitted") => {
            println!("OK   nft socket cgroupv2 expression recognized; full probe requires root");
        }
        Err(error) => println!("WARN nft socket cgroupv2 expression unavailable: {error}"),
    }
}

fn proc_readable_check() {
    match fs::read_dir("/proc") {
        Ok(_) => println!("OK   /proc readable"),
        Err(_) => println!("WARN /proc not readable"),
    }
}

fn cgroup_readable_check() {
    match fs::read_to_string("/proc/self/cgroup") {
        Ok(content) => {
            if is_cgroup_v2_self(&content) {
                println!("OK   cgroup paths readable (v2)");
            } else {
                println!("OK   cgroup paths readable");
            }
        }
        Err(_) => println!("WARN /proc/self/cgroup not readable"),
    }
}

fn is_cgroup_v2_self(content: &str) -> bool {
    content.lines().any(|line| line.starts_with("0::"))
}

fn systemd_user_slices_check() {
    if probe_mount("cgroup2").is_none() {
        println!("INFO cgroup v2 not mounted; skipping user slice check");
        return;
    }
    match fs::read_to_string("/proc/self/cgroup") {
        Ok(content) if content.contains("user.slice") => {
            println!("OK   systemd user slices visible");
        }
        Ok(_) => println!("INFO no systemd user slice detected in current cgroup"),
        Err(_) => {
            let path = std::path::Path::new("/sys/fs/cgroup/user.slice");
            if path.exists() {
                println!("OK   systemd user slices visible");
            } else {
                println!("INFO systemd user slices not detected");
            }
        }
    }
}

fn desktop_metadata_check() {
    println!("INFO desktop metadata matching available through app-rummage");
}

async fn run_cleanup_netcenter() {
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

async fn online_daemon_version() -> Option<String> {
    let proxy = proxy().await.ok()?;
    proxy.get_version().await.ok()
}

fn cleanup_netcenter(interface: &str, cmds: &CleanupCommands) -> Vec<CleanupStep> {
    vec![
        CleanupStep::RedirectFilter(cleanup_redirect_filter(interface, cmds)),
        CleanupStep::IfbRootQdisc(cleanup_ifb_root_qdisc(cmds)),
        CleanupStep::IfbLink(cleanup_ifb_link(cmds)),
        CleanupStep::IngressQdisc(cleanup_ingress_qdisc(interface, cmds)),
        CleanupStep::BpfCgroupSocket(cleanup_bpf_cgroup_socket(cmds)),
        CleanupStep::BpfTcxHook(cleanup_bpf_tcx_hook(interface, cmds)),
        CleanupStep::BpfPinDir(cleanup_bpf_pin_dir(cmds)),
    ]
}

fn print_cleanup_report(interface: &str, report: &[CleanupStep]) {
    for step in report {
        match step {
            CleanupStep::RedirectFilter(mutation) => print_mutation(
                mutation,
                &format!("removed NetCenter redirect filter on {interface}"),
                "NetCenter redirect filter already absent",
            ),
            CleanupStep::IfbRootQdisc(mutation) => print_mutation(
                mutation,
                &format!("removed {DOWNLOAD_IFB} root qdisc"),
                &format!("{DOWNLOAD_IFB} root qdisc already absent"),
            ),
            CleanupStep::IfbLink(mutation) => print_mutation(
                mutation,
                &format!("removed {DOWNLOAD_IFB} link"),
                &format!("{DOWNLOAD_IFB} link already absent"),
            ),
            CleanupStep::IngressQdisc(mutation) => print_mutation(
                mutation,
                &format!("removed empty ingress qdisc on {interface}"),
                "ingress qdisc already absent",
            ),
            CleanupStep::BpfCgroupSocket(mutation) => print_mutation(
                mutation,
                "detached eBPF socket program from cgroup root",
                "eBPF socket program already detached from cgroup root",
            ),
            CleanupStep::BpfTcxHook(mutation) => print_mutation(
                mutation,
                &format!("detached legacy eBPF TCX ingress hook from {interface}"),
                &format!("legacy eBPF TCX ingress hook already detached from {interface}"),
            ),
            CleanupStep::BpfPinDir(mutation) => print_mutation(
                mutation,
                "removed BPF pin directory",
                "BPF pin directory already absent",
            ),
        }
    }
}

fn print_mutation(mutation: &Mutation, ok_label: &str, absent_label: &str) {
    match mutation {
        Mutation::Applied => println!("OK   {ok_label}"),
        Mutation::Absent => println!("INFO {absent_label}"),
        Mutation::Info(message) => println!("INFO {message}"),
        Mutation::Warning(message) => println!("WARN {message}"),
        Mutation::Error(message) => println!("WARN {message}"),
    }
}

fn cleanup_redirect_filter(interface: &str, cmds: &CleanupCommands) -> Mutation {
    cmds.tc_mutation(&[
        "filter",
        "del",
        "dev",
        interface,
        "parent",
        "ffff:",
        "pref",
        DOWNLOAD_FILTER_PREF,
    ])
}

fn cleanup_ifb_root_qdisc(cmds: &CleanupCommands) -> Mutation {
    cmds.tc_mutation(&["qdisc", "del", "dev", DOWNLOAD_IFB, "root"])
}

fn cleanup_ifb_link(cmds: &CleanupCommands) -> Mutation {
    cmds.ip_mutation(&["link", "del", DOWNLOAD_IFB])
}

fn cleanup_ingress_qdisc(interface: &str, cmds: &CleanupCommands) -> Mutation {
    match cmds.tc_output(&["filter", "show", "dev", interface, "parent", "ffff:"]) {
        Ok(output) if output.trim().is_empty() => {
            cmds.tc_mutation(&["qdisc", "del", "dev", interface, "ingress"])
        }
        Ok(_) => Mutation::Info(
            "other ingress filters present; leaving ingress qdisc in place".to_string(),
        ),
        Err(error) => Mutation::Error(error),
    }
}

fn cleanup_bpf_cgroup_socket(cmds: &CleanupCommands) -> Mutation {
    let cgroup_root_str = cmds.cgroup_root.to_string_lossy();
    let program_ids = match cmds.bpftool_output(&["cgroup", "show", &cgroup_root_str]) {
        Ok(output) => attached_program_ids(&output, BPF_SOCKET_PROGRAM_NAME),
        Err(error) => return Mutation::Error(error),
    };

    if program_ids.is_empty() {
        return Mutation::Absent;
    }

    let mut applied_count = 0;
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
        match cmds.bpftool_mutation(&args) {
            Mutation::Applied => applied_count += 1,
            Mutation::Absent => {}
            mutation => return mutation,
        }
    }

    if applied_count > 0 {
        Mutation::Applied
    } else {
        Mutation::Absent
    }
}

fn cleanup_bpf_tcx_hook(interface: &str, cmds: &CleanupCommands) -> Mutation {
    let attached = match cmds.bpftool_output(&["net", "show", "dev", interface]) {
        Ok(output) => bpf_attachment_present(&output, BPF_LEGACY_TCX_PROGRAM_NAME),
        Err(error) => return Mutation::Error(error),
    };

    if !attached {
        return Mutation::Absent;
    }

    cmds.bpftool_mutation(&["net", "detach", "tcx_ingress", "dev", interface])
}

fn cleanup_bpf_pin_dir(cmds: &CleanupCommands) -> Mutation {
    if !cmds.pin_dir.exists() {
        return Mutation::Absent;
    }
    match fs::remove_dir_all(&cmds.pin_dir) {
        Ok(_) => Mutation::Applied,
        Err(error) => {
            if error.kind() == std::io::ErrorKind::NotFound {
                Mutation::Absent
            } else if error.kind() == std::io::ErrorKind::PermissionDenied {
                Mutation::Warning(format!(
                    "failed to remove BPF pin directory {}: permission denied; run with sudo",
                    cmds.pin_dir.display()
                ))
            } else {
                Mutation::Error(format!(
                    "failed to remove BPF pin directory {}: {error}",
                    cmds.pin_dir.display()
                ))
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Mutation {
    Applied,
    Absent,
    Info(String),
    Warning(String),
    Error(String),
}

fn mutation_result(command: &str, args: &[&str]) -> Mutation {
    match Command::new(command).args(args).output() {
        Ok(output) if output.status.success() => Mutation::Applied,
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
            if is_absent_mutation_error(&stderr) {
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

fn is_absent_mutation_error(stderr: &str) -> bool {
    stderr.contains("cannot find")
        || stderr.contains("no such")
        || stderr.contains("does not exist")
        || stderr.contains("doesn't exist")
        || stderr.contains("doesn't exists")
        || stderr.contains("not found")
        || stderr.contains("invalid handle")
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
        Commands::Doctor { verbose, action } => match action {
            Some(DoctorCommand::Capabilities) => {
                run_capabilities();
            }
            Some(DoctorCommand::CleanupNetcenter) => {
                run_cleanup_netcenter().await;
            }
            None => {
                run_doctor(verbose).await;
            }
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn summarizes_application_download_default_and_shaped_traffic() {
        let class_stats = vec![
            class_stat(APP_DOWNLOAD_PARENT_CLASS, 100_000, 500),
            class_stat(APP_DOWNLOAD_DEFAULT_CLASS, 79_272, 53),
            class_stat("4e44:1368", 8_646, 6),
            class_stat("4e44:44bc", 1_024, 2),
        ];

        assert_eq!(
            application_download_traffic_summary(&class_stats),
            Some(ApplicationDownloadTrafficSummary {
                shaped_bytes: 9_670,
                shaped_packets: 8,
                default_bytes: 79_272,
                default_packets: 53,
            })
        );
    }

    #[test]
    fn skips_application_download_summary_without_classes() {
        assert_eq!(application_download_traffic_summary(&[]), None);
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
            assert!(is_absent_mutation_error(&stderr.to_lowercase()), "{stderr}");
        }
    }

    fn class_stat(classid: &str, bytes: u64, packets: u64) -> netcenter_core::AppUploadClassStat {
        netcenter_core::AppUploadClassStat {
            classid: classid.to_string(),
            rate: None,
            packets,
            bytes,
            overlimits: 0,
        }
    }

    fn make_fake_tc(temp_dir: &Path, args_file: &Path, filter_show_stdout: &str) -> String {
        let script_path = temp_dir.join("fake-tc");
        let args_path = args_file.display();
        let escaped_stdout = filter_show_stdout.replace('\'', "'\\''");
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 case \"$*\" in\n\
                   *filter\\ show*) printf '%s\\n' '{escaped_stdout}' ;;\n\
                 esac\nexit 0\n"
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&script_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).unwrap();
        script_path.to_string_lossy().into_owned()
    }

    fn make_fake_ip(temp_dir: &Path, args_file: &Path) -> String {
        let script_path = temp_dir.join("fake-ip");
        let args_path = args_file.display();
        fs::write(
            &script_path,
            format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\nexit 0\n"),
        )
        .unwrap();
        let mut permissions = fs::metadata(&script_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).unwrap();
        script_path.to_string_lossy().into_owned()
    }

    fn create_bpf_pin(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }

    fn temp_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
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
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 case \"$*\" in\n\
                   *cgroup\\ show*) printf '%s\\n' '{escaped_cgroup}' ;;\n\
                   *net\\ show*) printf '%s\\n' '{escaped_net}' ;;\n\
                 esac\nexit 0\n"
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&script_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).unwrap();
        script_path.to_string_lossy().into_owned()
    }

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

        let pin_dir = temp_dir.join("bpf-pin");
        fs::create_dir_all(&pin_dir).unwrap();
        let cgroup_root = temp_dir.join("cgroup-root");
        fs::create_dir_all(&cgroup_root).unwrap();

        let cmds = CleanupCommands {
            tc: tc_path,
            ip: ip_path,
            bpftool: bpftool_path,
            pin_dir: pin_dir.clone(),
            cgroup_root: cgroup_root.clone(),
        };

        let report = cleanup_netcenter("wlan0", &cmds);
        let tc_log = fs::read_to_string(&tc_args).unwrap();
        let bpftool_log = fs::read_to_string(&bpftool_args).unwrap();

        // All steps should be Applied
        assert!(
            matches!(report[0], CleanupStep::RedirectFilter(Mutation::Applied)),
            "redirect filter: {:?}",
            report[0]
        );
        assert!(
            matches!(report[1], CleanupStep::IfbRootQdisc(Mutation::Applied)),
            "ifb root qdisc: {:?}",
            report[1]
        );
        assert!(
            matches!(report[2], CleanupStep::IfbLink(Mutation::Applied)),
            "ifb link: {:?}",
            report[2]
        );
        assert!(
            matches!(&report[3], CleanupStep::IngressQdisc(Mutation::Applied)),
            "ingress qdisc: {:?}",
            report[3]
        );
        assert!(
            matches!(&report[4], CleanupStep::BpfCgroupSocket(Mutation::Applied)),
            "bpf cgroup socket: {:?}",
            report[4]
        );
        assert!(
            matches!(&report[5], CleanupStep::BpfTcxHook(Mutation::Applied)),
            "bpf tcx hook: {:?}",
            report[5]
        );
        assert!(
            matches!(&report[6], CleanupStep::BpfPinDir(Mutation::Applied)),
            "bpf pin dir: {:?}",
            report[6]
        );

        // Verify command order in tc log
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

        // Verify bpftool detach commands
        assert!(bpftool_log.contains("cgroup detach"));
        assert!(bpftool_log.contains("cgroup_inet_sock_create id 41"));
        assert!(bpftool_log.contains("net detach tcx_ingress dev wlan0"));

        // Verify pin dir was deleted
        assert!(!pin_dir.exists());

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

        // filter show returns output, simulating other filters present
        let tc_path = make_fake_tc(&temp_dir, &tc_args, "filter protocol ip pref 1 bpf chain 0");
        let ip_path = make_fake_ip(&temp_dir, &ip_args);
        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");

        let pin_dir = temp_dir.join("bpf-pin");
        let cgroup_root = temp_dir.join("cgroup-root");

        let cmds = CleanupCommands {
            tc: tc_path,
            ip: ip_path,
            bpftool: bpftool_path,
            pin_dir,
            cgroup_root,
        };

        let report = cleanup_netcenter("wlan0", &cmds);
        let tc_log = fs::read_to_string(&tc_args).unwrap();

        // Ingress step should warn about other filters
        match &report[3] {
            CleanupStep::IngressQdisc(mutation) => {
                assert!(
                    matches!(mutation, Mutation::Info(msg) if msg.contains("other ingress filters")),
                    "should report other filters as informational: {:?}",
                    mutation
                );
            }
            _ => panic!("expected IngressQdisc step"),
        }

        // qdisc del ingress must NOT be called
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
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 case \"$*\" in\n\
                   *filter\\ show*) exit 0 ;;\n\
                   *filter\\ del*) echo \"Error: Parent Qdisc doesn't exists.\" >&2 ; exit 1 ;;\n\
                   *qdisc\\ del\\ dev\\ ifb-netcenter*) echo 'Cannot find qdisc' >&2 ; exit 1 ;;\n\
                   *qdisc\\ del\\ dev\\ wlan0*) echo 'Error: Invalid handle.' >&2 ; exit 1 ;;\n\
                 esac\nexit 0\n"
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&script_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).unwrap();

        let script_path = temp_dir.join("fake-ip");
        let args_path = ip_args.display();
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{args_path}'\n\
                 echo 'Cannot find device' >&2 ; exit 1\n"
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&script_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).unwrap();

        let bpftool_path = make_fake_bpftool(&temp_dir, &bpftool_args, "", "");

        let pin_dir = temp_dir.join("bpf-pin-nonexistent");
        let cgroup_root = temp_dir.join("cgroup-root");

        let cmds = CleanupCommands {
            tc: temp_dir.join("fake-tc").to_string_lossy().into_owned(),
            ip: temp_dir.join("fake-ip").to_string_lossy().into_owned(),
            bpftool: bpftool_path,
            pin_dir,
            cgroup_root,
        };

        let report = cleanup_netcenter("wlan0", &cmds);

        assert!(
            matches!(report[0], CleanupStep::RedirectFilter(Mutation::Absent)),
            "redirect filter: {:?}",
            report[0]
        );
        assert!(
            matches!(report[1], CleanupStep::IfbRootQdisc(Mutation::Absent)),
            "ifb root qdisc: {:?}",
            report[1]
        );
        assert!(
            matches!(report[2], CleanupStep::IfbLink(Mutation::Absent)),
            "ifb link: {:?}",
            report[2]
        );
        assert!(
            matches!(&report[3], CleanupStep::IngressQdisc(Mutation::Absent)),
            "ingress qdisc: {:?}",
            report[3]
        );
        assert!(
            matches!(&report[4], CleanupStep::BpfCgroupSocket(Mutation::Absent)),
            "bpf cgroup socket: {:?}",
            report[4]
        );
        assert!(
            matches!(&report[5], CleanupStep::BpfTcxHook(Mutation::Absent)),
            "bpf tcx hook: {:?}",
            report[5]
        );
        assert!(
            matches!(&report[6], CleanupStep::BpfPinDir(Mutation::Absent)),
            "bpf pin dir: {:?}",
            report[6]
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn detects_cgroup_v2_mount_in_proc_mounts() {
        let mounts = "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n\
                       cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0\n\
                       bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime 0 0\n";
        assert_eq!(
            probe_mount_in("cgroup2", mounts),
            Some("/sys/fs/cgroup".to_string())
        );
    }

    #[test]
    fn detects_bpffs_mount_in_proc_mounts() {
        let mounts = "bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime 0 0\n";
        assert_eq!(
            probe_mount_in("bpf", mounts),
            Some("/sys/fs/bpf".to_string())
        );
    }

    #[test]
    fn reports_missing_mount_when_not_present() {
        let mounts = "sysfs /sys sysfs rw 0 0\n";
        assert_eq!(probe_mount_in("cgroup2", mounts), None);
    }

    #[test]
    fn detects_clang_bpf_target() {
        let targets = "\
  aarch64    - AArch64 (little endian)
  bpf        - BPF (host endian)
  x86        - 32-bit X86: Pentium-Pro and above\n";

        assert!(clang_supports_bpf_target(targets));
        assert!(!clang_supports_bpf_target("x86 - 32-bit X86\n"));
    }

    #[test]
    fn parses_bpftool_feature_state() {
        let output = "\
eBPF program_type sched_act is available
eBPF program_type cgroup_sock is NOT available
eBPF map_type hash is available\n";

        assert_eq!(
            bpf_feature_state(output, "program_type", "sched_act"),
            Some(true)
        );
        assert_eq!(
            bpf_feature_state(output, "program_type", "cgroup_sock"),
            Some(false)
        );
        assert_eq!(bpf_feature_state(output, "map_type", "hash"), Some(true));
        assert_eq!(bpf_feature_state(output, "map_type", "array"), None);
    }

    #[test]
    fn detects_application_download_flower_classification_filter() {
        let output = "filter protocol ip pref 49170 flower chain 0 handle 0x1 classid 4e44:100";

        assert_eq!(
            application_download_classification_filter_state(output),
            DiagnosticState::Ok
        );
    }

    #[test]
    fn detects_application_download_fw_classification_filter() {
        let output =
            "filter protocol all pref 49169 fw chain 0 handle 0x4e431234 classid 4e44:1234";

        assert_eq!(
            application_download_classification_filter_state(output),
            DiagnosticState::Ok
        );
    }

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

    #[test]
    fn recognizes_cgroup_v2_self_line() {
        assert!(is_cgroup_v2_self(
            "0::/user.slice/user-1000.slice/session-1.scope\n"
        ));
    }

    #[test]
    fn rejects_cgroup_v1_style_self_line() {
        assert!(!is_cgroup_v2_self(
            "12:pids:/user.slice/user-1000.slice/session-1.scope\n"
        ));
    }

    #[test]
    fn test_get_backend_status() {
        assert_eq!(get_backend_status(false, false), "INFO Backend: inactive");
        assert_eq!(get_backend_status(true, false), "INFO Backend: inactive");
        assert_eq!(
            get_backend_status(false, true),
            "OK   Backend: Legacy flower filters"
        );
        assert_eq!(
            get_backend_status(true, true),
            "OK   Backend: eBPF action + fw filters"
        );
    }
}
