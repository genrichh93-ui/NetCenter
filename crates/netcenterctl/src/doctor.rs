use std::collections::BTreeMap;

use netcenter_core::{
    DiagnosticState, DownloadBackendMode, DownloadBackendStatus, ResolvedBackend,
};

use crate::cleanup::{
    BPF_LEGACY_TCX_PROGRAM_NAME, BPF_SOCKET_PROGRAM_NAME, BpfPinStatus, DOWNLOAD_FILTER_PREF,
    DOWNLOAD_IFB, DownloadBackendProbe, bpf_attachment_present, bpf_cgroup_mark_map_pin,
    bpf_cgroup_root_from_environment, bpf_ingress_program_pin, bpf_pin_dir_from_environment,
    bpf_pin_status, bpf_socket_program_pin, is_missing_probe_error,
};
use crate::client::{daemon_download_backend_status, print_daemon_status};
use crate::output::{
    format_bytes, get_backend_status, print_diagnostic_state, print_optional_output_block,
    print_output_block, print_probe,
};
use crate::{
    APP_DOWNLOAD_CLASS_MAJOR, APP_DOWNLOAD_DEFAULT_CLASS, APP_DOWNLOAD_FILTER_PREFS,
    APP_DOWNLOAD_FW_FILTER_PREF, APP_DOWNLOAD_PARENT_CLASS, APP_DOWNLOAD_QDISC_HANDLE,
    APP_UPLOAD_CLASS_MAJOR, APP_UPLOAD_FILTER_PREF, APP_UPLOAD_MARK_PREFIX, APP_UPLOAD_NFT_CHAIN,
    APP_UPLOAD_NFT_TABLE, APP_UPLOAD_QDISC_HANDLE, command_output, default_interface,
};

pub(crate) async fn run_doctor(verbose: bool) {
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

pub(crate) fn application_download_classification_filter_state(output: &str) -> DiagnosticState {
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

fn print_bpf_pin_detail(label: &str, path: &std::path::Path) {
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

fn print_bpf_map_dump(label: &str, path: &std::path::Path) {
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

pub(crate) fn print_application_upload_class_summary(class: &netcenter_core::AppUploadClassStat) {
    let rate = class.rate.as_deref().unwrap_or("unknown rate");
    println!(
        "     class {}: rate {}, sent {} / {} pkt",
        class.classid,
        rate,
        format_bytes(class.bytes),
        class.packets
    );
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ApplicationDownloadTrafficSummary {
    pub(crate) shaped_bytes: u64,
    pub(crate) shaped_packets: u64,
    pub(crate) default_bytes: u64,
    pub(crate) default_packets: u64,
}

pub(crate) fn application_download_traffic_summary(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{APP_DOWNLOAD_DEFAULT_CLASS, APP_DOWNLOAD_PARENT_CLASS};
    use netcenter_core::DiagnosticState;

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

    fn class_stat(classid: &str, bytes: u64, packets: u64) -> netcenter_core::AppUploadClassStat {
        netcenter_core::AppUploadClassStat {
            classid: classid.to_string(),
            rate: None,
            packets,
            bytes,
            overlimits: 0,
        }
    }
}
