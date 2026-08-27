use netcenter_core::{DiagnosticFinding, DiagnosticSeverity, DiagnosticState, DiagnosticsReport};

pub(crate) struct DiagnosticsProbeData {
    pub enforcement_paused: bool,
    pub has_download_rules: bool,
    pub has_upload_rules: bool,
    pub has_global_upload_rule: bool,
    pub has_app_upload_rules: bool,
    pub firewall_status: netcenter_core::FirewallStatus,
    pub firewall_table_present: bool,
    pub interface: String,
    pub tc_diag: netcenter_core::ServiceDiagnostics,
    pub backend_status: netcenter_core::DownloadBackendStatus,
    pub bpf_filter_active: bool,
    pub download_class_output: Option<String>,
    pub nft_app_upload_active: bool,
    pub upload_qdisc_output: Option<String>,
    pub upload_filter_output: Option<String>,
    pub stale_firewall_tc_filters: usize,
}

fn firewall_uses_nftables(status: &netcenter_core::FirewallStatus) -> bool {
    status.backend.eq_ignore_ascii_case("nftables")
}

fn has_unmanaged_upload_root_qdisc(output: &str) -> bool {
    output.lines().any(|line| {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("qdisc") {
            return false;
        }

        let kind = fields.next();
        fields.any(|field| field == "root") && !matches!(kind, Some("cake" | "htb" | "noqueue"))
    })
}

#[allow(clippy::collapsible_if)]
pub(crate) fn evaluate_findings(probe: &DiagnosticsProbeData) -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();

    // 1. Enforcement Paused
    if probe.enforcement_paused {
        findings.push(DiagnosticFinding {
            id: "enforcement.paused".to_string(),
            severity: DiagnosticSeverity::Info,
            title: "Traffic shaping enforcement paused".to_string(),
            detail: "All active limits are temporarily disabled because enforcement is paused."
                .to_string(),
            remediation: Some(
                "Resume limits from the main dashboard or settings to re-enable them.".to_string(),
            ),
        });
    }

    // 2. Backend Environment Override
    if probe.backend_status.environment_override_active {
        findings.push(DiagnosticFinding {
            id: "daemon.backend.override".to_string(),
            severity: DiagnosticSeverity::Info,
            title: "Backend overridden by environment".to_string(),
            detail: "The download backend is controlled by environment variables (NETCENTER_DOWNLOAD_BACKEND or NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD).".to_string(),
            remediation: None,
        });
    }

    // 3. Backend Restart Pending
    if probe.backend_status.restart_required {
        findings.push(DiagnosticFinding {
            id: "daemon.backend.restart_pending".to_string(),
            severity: DiagnosticSeverity::Info,
            title: "Restart required to apply backend change".to_string(),
            detail: "A different download backend has been configured, but netcenterd must be restarted to apply it.".to_string(),
            remediation: Some("Restart the NetCenter service to apply the new backend.".to_string()),
        });
    }

    // 4. eBPF Object Missing in forced eBPF Mode
    if probe.backend_status.configured_mode == netcenter_core::DownloadBackendMode::Ebpf {
        if !probe.backend_status.bpf_object_exists || !probe.backend_status.bpf_object_loaded {
            findings.push(DiagnosticFinding {
                id: "daemon.backend.bpf_object_missing".to_string(),
                severity: DiagnosticSeverity::Error,
                title: "eBPF object missing or failed to load".to_string(),
                detail: "The daemon is configured to use eBPF for downloads, but the required eBPF object file is missing or was not loaded.".to_string(),
                remediation: Some("Reinstall NetCenter or verify the package installation files.".to_string()),
            });
        }
    }

    // 5. Backend Fallback
    if probe.backend_status.configured_mode == netcenter_core::DownloadBackendMode::Auto
        && probe.backend_status.resolved_backend == netcenter_core::ResolvedBackend::Legacy
        && probe.backend_status.fallback_reason.is_some()
    {
        let reason = probe
            .backend_status
            .fallback_reason
            .as_deref()
            .unwrap_or("unknown reason");
        findings.push(DiagnosticFinding {
            id: "daemon.backend.fallback".to_string(),
            severity: DiagnosticSeverity::Warning,
            title: "Fallback to legacy download backend".to_string(),
            detail: format!("The download backend fell back to legacy flower filters: {reason}"),
            remediation: Some(
                "Ensure kernel BPF features and BTF are available, and bpftool is installed."
                    .to_string(),
            ),
        });
    }

    // 6. Download Shaping: IFB Missing
    if probe.has_download_rules && matches!(probe.tc_diag.ifb_device, DiagnosticState::Missing) {
        findings.push(DiagnosticFinding {
            id: "download.ifb.missing".to_string(),
            severity: DiagnosticSeverity::Error,
            title: "IFB network interface is missing".to_string(),
            detail: "The intermediate functional block (IFB) device required for download shaping is not present.".to_string(),
            remediation: Some("Verify ifb module is loaded and netcenterd has permissions to create links.".to_string()),
        });
    }

    // 7. Download Shaping: Redirect Missing
    if probe.has_download_rules
        && matches!(
            probe.tc_diag.netcenter_redirect_filter,
            DiagnosticState::Missing
        )
    {
        findings.push(DiagnosticFinding {
            id: "download.redirect.missing".to_string(),
            severity: DiagnosticSeverity::Error,
            title: "Traffic redirection filter is missing".to_string(),
            detail:
                "Traffic redirection from the default interface to the IFB device is not active."
                    .to_string(),
            remediation: Some(
                "Ensure netcenterd is running and default interface configuration is correct."
                    .to_string(),
            ),
        });
    }

    // 8. Download Shaping: Unmanaged Ingress Qdisc
    if probe.has_download_rules {
        if let DiagnosticState::Warning(ref msg) = probe.tc_diag.ingress_qdisc {
            if msg.contains("unmanaged") {
                findings.push(DiagnosticFinding {
                    id: "download.ingress.unmanaged".to_string(),
                    severity: DiagnosticSeverity::Warning,
                    title: "Unmanaged ingress qdisc on default interface".to_string(),
                    detail: format!("An existing ingress configuration on the interface prevents NetCenter from configuring download shaping: {msg}"),
                    remediation: Some("Remove other software modifying the ingress qdisc or clean it up manually.".to_string()),
                });
            }
        }
    }

    // 9. Download Shaping: eBPF expected but not active
    if probe.has_download_rules
        && probe.backend_status.resolved_backend == netcenter_core::ResolvedBackend::Ebpf
    {
        if !probe.bpf_filter_active {
            findings.push(DiagnosticFinding {
                id: "download.bpf.not_active".to_string(),
                severity: DiagnosticSeverity::Warning,
                title: "eBPF download backend not active".to_string(),
                detail: "The eBPF download backend was configured or expected, but it is not active in the kernel.".to_string(),
                remediation: Some("Check system logs or run doctor in verbose mode to see BPF attachment errors.".to_string()),
            });
        }
    }

    // 10. Download Shaping: High unclassified or App classes no traffic
    if probe.has_download_rules {
        if let Some(ref stats_output) = probe.download_class_output {
            let stats = netcenter_core::app_upload_class_stats(stats_output, "4e44");
            let mut default_bytes = 0;
            let mut shaped_bytes = 0;
            let mut has_app_classes_no_traffic = false;
            for class in &stats {
                if class.classid == "4e44:2" {
                    default_bytes += class.bytes;
                } else if class.classid == "4e44:1" {
                } else {
                    shaped_bytes += class.bytes;
                    if class.bytes == 0 {
                        has_app_classes_no_traffic = true;
                    }
                }
            }
            if default_bytes > 10_000_000 && default_bytes > 9 * shaped_bytes {
                findings.push(DiagnosticFinding {
                    id: "download.default_class.unclassified".to_string(),
                    severity: DiagnosticSeverity::Warning,
                    title: "High amount of unclassified download traffic".to_string(),
                    detail: format!("A high portion of download traffic is going to the default unclassified class ({default_bytes} B default vs {shaped_bytes} B shaped). Some apps might not be classified properly."),
                    remediation: Some("Verify that app rules are active and matching correct processes/cgroups.".to_string()),
                });
            }
            if has_app_classes_no_traffic {
                findings.push(DiagnosticFinding {
                    id: "download.app_class.no_traffic".to_string(),
                    severity: DiagnosticSeverity::Info,
                    title: "Application class has no traffic".to_string(),
                    detail:
                        "An application class is configured but has not processed any traffic yet."
                            .to_string(),
                    remediation: None,
                });
            }
        }
    }

    // 11. Upload Shaping: CAKE Missing
    if probe.has_global_upload_rule && !matches!(probe.tc_diag.root_cake_qdisc, DiagnosticState::Ok)
    {
        findings.push(DiagnosticFinding {
            id: "upload.cake.missing".to_string(),
            severity: DiagnosticSeverity::Error,
            title: "CAKE qdisc missing for global upload limit".to_string(),
            detail: "Global upload limit is configured, but the CAKE queuing discipline is not active on the default interface.".to_string(),
            remediation: Some("Restart netcenterd or manually check if the cake kernel module is loaded.".to_string()),
        });
    }

    // 12. Upload Shaping: App-Upload missing nft/HTB/fw-filter
    if probe.has_app_upload_rules {
        let nft_missing = !probe.nft_app_upload_active;
        let htb_missing = probe
            .upload_qdisc_output
            .as_ref()
            .is_none_or(|out| !out.contains("qdisc htb 4e43:"));
        let fw_missing = probe
            .upload_filter_output
            .as_ref()
            .is_none_or(|out| !out.contains("fw"));

        if nft_missing || htb_missing || fw_missing {
            let mut missing_parts = Vec::new();
            if nft_missing {
                missing_parts.push("nftables mark rules");
            }
            if htb_missing {
                missing_parts.push("HTB root qdisc");
            }
            if fw_missing {
                missing_parts.push("fw filters");
            }
            findings.push(DiagnosticFinding {
                id: "upload.artifacts.missing".to_string(),
                severity: DiagnosticSeverity::Error,
                title: "App upload shaping artifacts missing".to_string(),
                detail: format!("App upload limits are active but required shaping artifacts are missing: {}.", missing_parts.join(", ")),
                remediation: Some("Restart netcenterd or re-apply limits to rebuild the upload shaping configuration.".to_string()),
            });
        }
    }

    // 13. Upload Shaping: Unmanaged Root-qdisc
    if probe.has_upload_rules {
        if let Some(ref qdisc_out) = probe.upload_qdisc_output {
            if has_unmanaged_upload_root_qdisc(qdisc_out) {
                findings.push(DiagnosticFinding {
                    id: "upload.qdisc.unmanaged".to_string(),
                    severity: DiagnosticSeverity::Warning,
                    title: "Unmanaged root qdisc prevents app upload shaping".to_string(),
                    detail: "An unmanaged root queuing discipline on the default interface prevents NetCenter from configuring app upload limits.".to_string(),
                    remediation: Some("Remove other traffic control software or clean up the root qdisc manually.".to_string()),
                });
            }
        }
    }

    // 14. Firewall: enabled but kernel table/status not active
    if !probe.enforcement_paused && probe.firewall_status.enforcement_enabled {
        if !probe.firewall_status.active {
            let detail = probe
                .firewall_status
                .message
                .as_deref()
                .unwrap_or("Firewall enforcement is enabled, but the active status is false.");
            findings.push(DiagnosticFinding {
                id: "firewall.enforcement.inactive".to_string(),
                severity: DiagnosticSeverity::Error,
                title: "Firewall enforcement enabled but inactive".to_string(),
                detail: detail.to_string(),
                remediation: Some(
                    "Run doctor --verbose and inspect nftables setup errors.".to_string(),
                ),
            });
        } else if firewall_uses_nftables(&probe.firewall_status) && !probe.firewall_table_present {
            findings.push(DiagnosticFinding {
                id: "firewall.table.missing".to_string(),
                severity: DiagnosticSeverity::Error,
                title: "Firewall nftables table is missing".to_string(),
                detail: "Firewall enforcement is active in daemon state, but the owned nftables table is not present.".to_string(),
                remediation: Some("Restart netcenterd or disable and re-enable firewall enforcement.".to_string()),
            });
        }
    }

    if probe.stale_firewall_tc_filters > 0 {
        findings.push(DiagnosticFinding {
            id: "firewall.tc_filters.stale".to_string(),
            severity: DiagnosticSeverity::Error,
            title: "Stale firewall TC filters remain attached".to_string(),
            detail: format!(
                "{} classic NetCenter firewall filter(s) remain attached and can outlive netcenterd.",
                probe.stale_firewall_tc_filters
            ),
            remediation: Some(
                "Restart the updated daemon or run `sudo netcenterctl doctor emergency-flush`."
                    .to_string(),
            ),
        });
    }

    if !probe.enforcement_paused {
        for status in &probe.firewall_status.rule_statuses {
            match status.state {
                netcenter_core::FirewallRuleState::Failed => findings.push(DiagnosticFinding {
                    id: format!("firewall.rule.failed.{}", status.rule_id),
                    severity: DiagnosticSeverity::Error,
                    title: "Firewall rule failed to apply".to_string(),
                    detail: status
                        .message
                        .clone()
                        .unwrap_or_else(|| "The rule failed without a detailed error.".to_string()),
                    remediation: Some(
                        "Review the rule and nftables syntax details in doctor --verbose."
                            .to_string(),
                    ),
                }),
                netcenter_core::FirewallRuleState::Degraded => findings.push(DiagnosticFinding {
                    id: format!("firewall.rule.degraded.{}", status.rule_id),
                    severity: DiagnosticSeverity::Warning,
                    title: "Firewall rule is degraded".to_string(),
                    detail: status.message.clone().unwrap_or_else(|| {
                        "The rule could only be applied with reduced precision.".to_string()
                    }),
                    remediation: Some(
                        "Prefer precise application cgroups and avoid broad application matches."
                            .to_string(),
                    ),
                }),
                netcenter_core::FirewallRuleState::Unsupported => {
                    findings.push(DiagnosticFinding {
                        id: format!("firewall.rule.unsupported.{}", status.rule_id),
                        severity: DiagnosticSeverity::Warning,
                        title: "Firewall rule is unsupported".to_string(),
                        detail: status.message.clone().unwrap_or_else(|| {
                            "This firewall rule is not supported by the current backend."
                                .to_string()
                        }),
                        remediation: Some(
                            "Limit the first firewall MVP to supported outbound rules.".to_string(),
                        ),
                    })
                }
                netcenter_core::FirewallRuleState::Stale => findings.push(DiagnosticFinding {
                    id: format!("firewall.rule.stale.{}", status.rule_id),
                    severity: DiagnosticSeverity::Warning,
                    title: "Firewall rule status is stale".to_string(),
                    detail: status.message.clone().unwrap_or_else(|| {
                        "The installed firewall state may not match the saved rule.".to_string()
                    }),
                    remediation: Some(
                        "Reapply firewall enforcement or restart netcenterd.".to_string(),
                    ),
                }),
                netcenter_core::FirewallRuleState::Armed => findings.push(DiagnosticFinding {
                    id: format!("firewall.rule.armed.{}", status.rule_id),
                    severity: DiagnosticSeverity::Info,
                    title: "Firewall rule is armed".to_string(),
                    detail: status.message.clone().unwrap_or_else(|| {
                        "The rule is synced into the kernel and waits for the first connection."
                            .to_string()
                    }),
                    remediation: None,
                }),
                netcenter_core::FirewallRuleState::Pending => findings.push(DiagnosticFinding {
                    id: format!("firewall.rule.pending.{}", status.rule_id),
                    severity: DiagnosticSeverity::Info,
                    title: "Firewall rule is pending".to_string(),
                    detail: status.message.clone().unwrap_or_else(|| {
                        "The firewall rule is waiting for additional runtime information."
                            .to_string()
                    }),
                    remediation: None,
                }),
                netcenter_core::FirewallRuleState::Inactive
                | netcenter_core::FirewallRuleState::Active => {}
            }
        }
    }

    if probe.enforcement_paused && probe.firewall_table_present {
        findings.push(DiagnosticFinding {
            id: "firewall.paused.table_present".to_string(),
            severity: DiagnosticSeverity::Info,
            title: "Firewall table present while enforcement is paused".to_string(),
            detail: "The owned firewall table is still present although NetCenter enforcement is paused.".to_string(),
            remediation: Some("Run cleanup or resume and disable firewall enforcement if this state persists.".to_string()),
        });
    } else if !probe.firewall_status.enforcement_enabled && probe.firewall_table_present {
        findings.push(DiagnosticFinding {
            id: "firewall.table.stale".to_string(),
            severity: DiagnosticSeverity::Warning,
            title: "Stale firewall nftables table present".to_string(),
            detail: "Firewall enforcement is disabled, but the owned nftables firewall table is still present.".to_string(),
            remediation: Some("Run NetCenter cleanup to remove stale firewall artifacts.".to_string()),
        });
    }

    findings
}

pub(crate) fn build_detailed_report(
    findings: &[DiagnosticFinding],
    enforcement_paused: bool,
    interface: &str,
    backend_status: &netcenter_core::DownloadBackendStatus,
    firewall_status: &netcenter_core::FirewallStatus,
    firewall_table_present: bool,
    traffic_control: &crate::traffic_control::TrafficControl,
) -> String {
    let generated_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    let mut detail_lines = Vec::new();
    detail_lines.push("NetCenter diagnostics".to_string());
    detail_lines.push(format!("Generated Unix ms: {generated_at_unix_ms}"));
    detail_lines.push(format!("Version: {}", env!("CARGO_PKG_VERSION")));
    detail_lines.push(format!(
        "Enforcement: {}",
        if enforcement_paused {
            "paused"
        } else {
            "active"
        }
    ));
    detail_lines.push(format!("Default interface: {}", interface));
    detail_lines.push(format!(
        "Configured download backend: {}",
        backend_status.configured_mode
    ));
    detail_lines.push(format!(
        "Resolved download backend: {}",
        backend_status.resolved_backend
    ));
    detail_lines.push(format!(
        "Firewall enforcement: {}",
        if firewall_status.enforcement_enabled {
            "enabled"
        } else {
            "disabled"
        }
    ));
    detail_lines.push(format!(
        "Firewall active: {}",
        if firewall_status.active { "yes" } else { "no" }
    ));
    if firewall_uses_nftables(firewall_status) {
        detail_lines.push(format!(
            "Firewall nftables table present: {}",
            if firewall_table_present { "yes" } else { "no" }
        ));
    } else {
        detail_lines.push("Firewall nftables table: not applicable (eBPF backend)".to_string());
    }
    detail_lines.push(format!("Firewall backend: {}", firewall_status.backend));
    detail_lines.push("".to_string());

    detail_lines.push("Findings".to_string());
    if findings.is_empty() {
        detail_lines.push("All checks passed".to_string());
    } else {
        for finding in findings {
            let sev_str = match finding.severity {
                DiagnosticSeverity::Ok => "OK",
                DiagnosticSeverity::Info => "INFO",
                DiagnosticSeverity::Warning => "WARN",
                DiagnosticSeverity::Error => "ERR",
            };
            detail_lines.push(format!("{} {}: {}", sev_str, finding.id, finding.title));
            detail_lines.push(format!("  Detail: {}", finding.detail));
            if let Some(ref rem) = finding.remediation {
                detail_lines.push(format!("  Remediation: {}", rem));
            }
        }
    }
    detail_lines.push("".to_string());

    detail_lines.push("Traffic control summary".to_string());
    if let Result::Ok(qdisc_out) = traffic_control.tc_output(&["qdisc", "show"]) {
        detail_lines.push("Qdiscs:".to_string());
        detail_lines.push(qdisc_out);
    }
    if let Result::Ok(ifb_class_out) =
        traffic_control.tc_output(&["class", "show", "dev", "ifb-netcenter"])
    {
        detail_lines.push("IFB Classes:".to_string());
        detail_lines.push(ifb_class_out);
    }

    let mut detailed_report = detail_lines.join("\n");
    if detailed_report.len() > 64 * 1024 {
        let truncate_at = detailed_report
            .char_indices()
            .map(|(index, _)| index)
            .take_while(|index| *index <= 64 * 1024)
            .last()
            .unwrap_or(0);
        detailed_report.truncate(truncate_at);
        detailed_report.push_str("\n[Report truncated to 64 KiB]");
    }
    detailed_report
}

pub(crate) fn compute_summary(findings: &[DiagnosticFinding]) -> DiagnosticSeverity {
    findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(DiagnosticSeverity::Ok)
}

pub(crate) fn build_report(
    probe: &DiagnosticsProbeData,
    traffic_control: &crate::traffic_control::TrafficControl,
) -> DiagnosticsReport {
    let generated_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let findings = evaluate_findings(probe);
    let summary = compute_summary(&findings);
    let detailed_report = build_detailed_report(
        &findings,
        probe.enforcement_paused,
        &probe.interface,
        &probe.backend_status,
        &probe.firewall_status,
        probe.firewall_table_present,
        traffic_control,
    );
    DiagnosticsReport {
        generated_at_unix_ms,
        summary,
        findings,
        detailed_report,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_probe_data() -> DiagnosticsProbeData {
        DiagnosticsProbeData {
            enforcement_paused: false,
            has_download_rules: false,
            has_upload_rules: false,
            has_global_upload_rule: false,
            has_app_upload_rules: false,
            firewall_status: netcenter_core::FirewallStatus {
                enforcement_supported: true,
                enforcement_enabled: false,
                active: false,
                backend: "nftables".to_string(),
                rule_statuses: Vec::new(),
                message: None,
                rule_counters: Vec::new(),
                counters_refreshed_at: None,
                strict_targets: Vec::new(),
            },
            firewall_table_present: false,
            interface: "eth0".to_string(),
            tc_diag: netcenter_core::ServiceDiagnostics {
                default_interface: Some("eth0".to_string()),
                root_cake_qdisc: DiagnosticState::Ok,
                ifb_device: DiagnosticState::Ok,
                ingress_qdisc: DiagnosticState::Ok,
                netcenter_redirect_filter: DiagnosticState::Ok,
                ifb_cake_qdisc: DiagnosticState::Ok,
            },
            backend_status: netcenter_core::DownloadBackendStatus {
                configured_mode: netcenter_core::DownloadBackendMode::Auto,
                resolved_backend: netcenter_core::ResolvedBackend::Ebpf,
                fallback_reason: None,
                bpf_object_path: String::new(),
                bpf_object_exists: true,
                bpf_object_loaded: true,
                restart_required: false,
                environment_override_active: false,
            },
            bpf_filter_active: true,
            download_class_output: None,
            nft_app_upload_active: true,
            upload_qdisc_output: None,
            upload_filter_output: None,
            stale_firewall_tc_filters: 0,
        }
    }

    #[test]
    fn paused_enforcement_reports_only_pause_info() {
        let mut probe = make_probe_data();
        probe.enforcement_paused = true;
        probe.has_download_rules = true;

        let findings = evaluate_findings(&probe);
        let find_ids: Vec<_> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(find_ids.contains(&"enforcement.paused"));
        assert!(!find_ids.contains(&"download.ifb.missing"));
    }

    #[test]
    fn missing_ifb_with_download_rules_reports_error() {
        let mut probe = make_probe_data();
        probe.has_download_rules = true;
        probe.tc_diag.ifb_device = DiagnosticState::Missing;

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "download.ifb.missing"));
    }

    #[test]
    fn forced_ebpf_with_missing_object_reports_error() {
        let mut probe = make_probe_data();
        probe.backend_status.configured_mode = netcenter_core::DownloadBackendMode::Ebpf;
        probe.backend_status.bpf_object_loaded = false;

        let findings = evaluate_findings(&probe);
        assert!(
            findings
                .iter()
                .any(|f| f.id == "daemon.backend.bpf_object_missing")
        );
    }

    #[test]
    fn auto_fallback_reports_warning() {
        let mut probe = make_probe_data();
        probe.backend_status.configured_mode = netcenter_core::DownloadBackendMode::Auto;
        probe.backend_status.resolved_backend = netcenter_core::ResolvedBackend::Legacy;
        probe.backend_status.fallback_reason = Some("load failed: test".to_string());

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "daemon.backend.fallback"));
    }

    #[test]
    fn restart_pending_reports_info() {
        let mut probe = make_probe_data();
        probe.backend_status.restart_required = true;

        let findings = evaluate_findings(&probe);
        assert!(
            findings
                .iter()
                .any(|f| f.id == "daemon.backend.restart_pending")
        );
    }

    #[test]
    fn app_upload_with_missing_nft_reports_error() {
        let mut probe = make_probe_data();
        probe.has_app_upload_rules = true;
        probe.nft_app_upload_active = false;

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "upload.artifacts.missing"));
    }

    #[test]
    fn app_upload_with_all_artifacts_present_reports_nothing() {
        let mut probe = make_probe_data();
        probe.has_app_upload_rules = true;
        probe.nft_app_upload_active = true;
        probe.upload_qdisc_output = Some("qdisc htb 4e43: root".to_string());
        probe.upload_filter_output = Some("filter fw".to_string());

        let findings = evaluate_findings(&probe);
        assert!(!findings.iter().any(|f| f.id == "upload.artifacts.missing"));
    }

    #[test]
    fn unmanaged_upload_qdisc_warns() {
        let mut probe = make_probe_data();
        probe.has_upload_rules = true;
        probe.upload_qdisc_output = Some("qdisc fq_codel 0: root".to_string());

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "upload.qdisc.unmanaged"));
    }

    #[test]
    fn default_noqueue_and_clsact_are_not_unmanaged_upload_qdiscs() {
        let mut probe = make_probe_data();
        probe.has_upload_rules = true;
        probe.upload_qdisc_output = Some(
            "qdisc noqueue 0: root refcnt 2\n\
             qdisc clsact ffff: parent ffff:fff1"
                .to_string(),
        );

        let findings = evaluate_findings(&probe);
        assert!(!findings.iter().any(|f| f.id == "upload.qdisc.unmanaged"));
    }

    #[test]
    fn compute_summary_max_severity() {
        let findings = vec![
            DiagnosticFinding {
                id: "info".to_string(),
                severity: DiagnosticSeverity::Info,
                title: "".to_string(),
                detail: "".to_string(),
                remediation: None,
            },
            DiagnosticFinding {
                id: "err".to_string(),
                severity: DiagnosticSeverity::Error,
                title: "".to_string(),
                detail: "".to_string(),
                remediation: None,
            },
        ];
        assert_eq!(compute_summary(&findings), DiagnosticSeverity::Error);
    }

    #[test]
    fn high_unclassified_download_traffic_warns() {
        let mut probe = make_probe_data();
        probe.has_download_rules = true;
        probe.download_class_output = Some(
            "class htb 4e44:2 root prio 0 rate 1Tbit ceil 1Tbit\n\
             Sent 50000000 bytes 1000 pkt\n\
             class htb 4e44:100 root prio 0 rate 250Kbit ceil 250Kbit\n\
             Sent 1000 bytes 10 pkt"
                .to_string(),
        );

        let findings = evaluate_findings(&probe);
        assert!(
            findings
                .iter()
                .any(|f| f.id == "download.default_class.unclassified")
        );
    }

    #[test]
    fn ebfp_expected_but_inactive_warns() {
        let mut probe = make_probe_data();
        probe.has_download_rules = true;
        probe.backend_status.resolved_backend = netcenter_core::ResolvedBackend::Ebpf;
        probe.bpf_filter_active = false;

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "download.bpf.not_active"));
    }

    #[test]
    fn environment_override_reports_info() {
        let mut probe = make_probe_data();
        probe.backend_status.environment_override_active = true;

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "daemon.backend.override"));
    }

    #[test]
    fn active_firewall_missing_table_reports_error() {
        let mut probe = make_probe_data();
        probe.firewall_status.enforcement_enabled = true;
        probe.firewall_status.active = true;
        probe.firewall_table_present = false;

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "firewall.table.missing"));
    }

    #[test]
    fn active_ebpf_firewall_does_not_require_nftables_table() {
        let mut probe = make_probe_data();
        probe.firewall_status.enforcement_enabled = true;
        probe.firewall_status.active = true;
        probe.firewall_status.backend = "ebpf".to_string();
        probe.firewall_table_present = false;

        let findings = evaluate_findings(&probe);
        assert!(!findings.iter().any(|f| f.id == "firewall.table.missing"));
    }

    #[test]
    fn stale_classic_firewall_filters_are_an_error() {
        let mut probe = make_probe_data();
        probe.stale_firewall_tc_filters = 3;

        let findings = evaluate_findings(&probe);
        let finding = findings
            .iter()
            .find(|finding| finding.id == "firewall.tc_filters.stale")
            .expect("stale TC filters should be reported");
        assert_eq!(finding.severity, DiagnosticSeverity::Error);
        assert!(finding.detail.contains("3 classic"));
    }

    #[test]
    fn firewall_enabled_but_inactive_reports_error() {
        let mut probe = make_probe_data();
        probe.firewall_status.enforcement_enabled = true;
        probe.firewall_status.active = false;
        probe.firewall_status.message = Some("setup failed".to_string());

        let findings = evaluate_findings(&probe);
        assert!(
            findings
                .iter()
                .any(|f| f.id == "firewall.enforcement.inactive")
        );
    }

    #[test]
    fn firewall_rule_failures_are_reported() {
        let mut probe = make_probe_data();
        probe.firewall_status.rule_statuses = vec![netcenter_core::FirewallRuleStatus {
            rule_id: "fw-1".to_string(),
            state: netcenter_core::FirewallRuleState::Failed,
            message: Some("nft syntax error".to_string()),
        }];

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "firewall.rule.failed.fw-1"));
    }

    #[test]
    fn firewall_pending_rules_are_info() {
        let mut probe = make_probe_data();
        probe.firewall_status.rule_statuses = vec![netcenter_core::FirewallRuleStatus {
            rule_id: "fw-host".to_string(),
            state: netcenter_core::FirewallRuleState::Pending,
            message: Some("Hostname resolution is pending".to_string()),
        }];

        let findings = evaluate_findings(&probe);
        let finding = findings
            .iter()
            .find(|f| f.id == "firewall.rule.pending.fw-host")
            .unwrap();
        assert_eq!(finding.severity, DiagnosticSeverity::Info);
    }

    #[test]
    fn paused_firewall_missing_table_is_not_error() {
        let mut probe = make_probe_data();
        probe.enforcement_paused = true;
        probe.firewall_status.enforcement_enabled = true;
        probe.firewall_status.active = true;
        probe.firewall_table_present = false;

        let findings = evaluate_findings(&probe);
        assert!(!findings.iter().any(|f| f.id == "firewall.table.missing"));
    }

    #[test]
    fn disabled_firewall_with_table_reports_stale_warning() {
        let mut probe = make_probe_data();
        probe.firewall_status.enforcement_enabled = false;
        probe.firewall_table_present = true;

        let findings = evaluate_findings(&probe);
        assert!(findings.iter().any(|f| f.id == "firewall.table.stale"));
    }
}
