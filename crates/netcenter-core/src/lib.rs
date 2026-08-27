mod rules;
pub use rules::*;

mod applications;
pub use applications::*;

mod bandwidth;
pub use bandwidth::*;

mod backend;
pub use backend::*;

pub mod diagnostics;
pub use diagnostics::tc_output::*;
pub use diagnostics::{
    DiagnosticFinding, DiagnosticSeverity, DiagnosticState, DiagnosticsReport, ServiceDiagnostics,
};

mod cleanup;
pub use cleanup::*;

pub mod domain_trie;
pub mod firewall;
pub use firewall::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_bandwidth() {
        assert_eq!(parse_bandwidth("128").unwrap(), 128);
        assert_eq!(parse_bandwidth("1.5 KB/s").unwrap(), 1500);
        assert_eq!(parse_bandwidth("10 MB/s").unwrap(), 10_000_000);
        assert_eq!(parse_bandwidth("1 KiB/s").unwrap(), 1024);
        assert_eq!(parse_bandwidth("1 MiB/s").unwrap(), 1_048_576);
        assert_eq!(parse_bandwidth("8 Kibit/s").unwrap(), 1024);
        assert_eq!(parse_bandwidth("8 Mibit/s").unwrap(), 1_048_576);
        assert_eq!(parse_bandwidth(" 512   KiB/s ").unwrap(), 512 * 1024);
    }

    #[test]
    fn test_parse_invalid() {
        assert!(parse_bandwidth("").is_err());
        assert!(parse_bandwidth("abc").is_err());
        assert!(parse_bandwidth("-10 KiB/s").is_err());
        assert!(parse_bandwidth("10 unknown").is_err());
    }

    #[test]
    fn test_format_bandwidth() {
        assert_eq!(format_bandwidth(500), "500 B/s");
        assert_eq!(format_bandwidth(1024), "1.0 KiB/s");
        assert_eq!(format_bandwidth(1536), "1.5 KiB/s");
        assert_eq!(format_bandwidth(1_048_576), "1.0 MiB/s");
    }

    #[test]
    fn process_snapshot_accepts_legacy_json_without_traffic_fields() {
        let snapshot: ProcessSnapshot = serde_json::from_str(
            r#"{
                "pid": 42,
                "parent_pid": null,
                "name": "example",
                "exe_path": "/usr/bin/example",
                "network_active": true
            }"#,
        )
        .unwrap();
        assert_eq!(snapshot.upload_rate_bps, 0);
        assert_eq!(snapshot.download_rate_bps, 0);
    }

    #[test]
    fn app_identity_display_round_trips_through_from_str() {
        let identities = [
            AppIdentity::DesktopId("google-chrome".to_string()),
            AppIdentity::SystemdScope("app-example.scope".to_string()),
            AppIdentity::CgroupPath("/user.slice/app-example.scope".to_string()),
            AppIdentity::ExePath("/usr/bin/example".to_string()),
            AppIdentity::ProcessName("example".to_string()),
        ];

        for identity in identities {
            assert_eq!(
                identity.to_string().parse::<AppIdentity>().unwrap(),
                identity
            );
        }
    }

    #[test]
    fn app_identity_from_str_rejects_empty_or_unknown_values() {
        for value in [
            "",
            "chrome",
            "desktop://",
            "systemd://",
            "cgroup:",
            "exe:",
            "proc:",
        ] {
            assert!(value.parse::<AppIdentity>().is_err(), "{value}");
        }
    }

    fn diagnostics(state: DiagnosticState) -> ServiceDiagnostics {
        ServiceDiagnostics {
            default_interface: Some("wlan0".to_string()),
            root_cake_qdisc: state.clone(),
            ifb_device: state.clone(),
            ingress_qdisc: state.clone(),
            netcenter_redirect_filter: state.clone(),
            ifb_cake_qdisc: state,
        }
    }

    #[test]
    fn summarizes_active_upload_and_download_diagnostics() {
        assert_eq!(
            ServiceDiagnostics::traffic_shaping_summary(
                Some(&diagnostics(DiagnosticState::Ok)),
                "eth0",
                true,
                true
            ),
            "wlan0 • Upload active • Download active"
        );
    }

    #[test]
    fn summarizes_idle_rules_without_reporting_missing_qdiscs_as_errors() {
        assert_eq!(
            ServiceDiagnostics::traffic_shaping_summary(
                Some(&diagnostics(DiagnosticState::Missing)),
                "eth0",
                false,
                false
            ),
            "wlan0 • Upload idle • Download idle"
        );
    }

    #[test]
    fn summarizes_without_diagnostics_using_known_interface() {
        assert_eq!(
            ServiceDiagnostics::traffic_shaping_summary(None, "wlan0", true, true),
            "wlan0 • Upload unknown • Download unknown"
        );
    }

    #[test]
    fn summarizes_download_warning_when_rule_is_enabled() {
        assert_eq!(
            ServiceDiagnostics::traffic_shaping_summary(
                Some(&diagnostics(DiagnosticState::Warning(
                    "unmanaged ingress filters present".to_string()
                ))),
                "eth0",
                true,
                true
            ),
            "wlan0 • Upload warning • Download warning"
        );
    }

    #[test]
    fn detects_root_cake_qdisc_in_tc_output() {
        assert_eq!(
            root_cake_qdisc_state("qdisc cake 8001: root refcnt 2 bandwidth 25Mbit"),
            DiagnosticState::Ok
        );
        assert_eq!(
            root_cake_qdisc_state("qdisc fq_codel 0: root refcnt 2 limit 10240p"),
            DiagnosticState::Missing
        );
    }

    #[test]
    fn detects_ingress_qdisc_in_tc_output() {
        assert_eq!(
            ingress_qdisc_state("qdisc ingress ffff: parent ffff:fff1 ----------------"),
            DiagnosticState::Ok
        );
        assert_eq!(
            ingress_qdisc_state("qdisc clsact ffff: parent ffff:fff1"),
            DiagnosticState::Ok
        );
        assert_eq!(
            ingress_qdisc_state("qdisc cake 8001: root refcnt 2"),
            DiagnosticState::Missing
        );
    }

    #[test]
    fn classifies_redirect_filter() {
        assert_eq!(
            netcenter_redirect_filter_state("", "49152", "ifb-netcenter"),
            DiagnosticState::Missing
        );
        assert_eq!(
            netcenter_redirect_filter_state(
                "filter protocol all pref 49152 u32 chain 0\n\
                 filter protocol all pref 49152 u32 chain 0 fh 800: ht divisor 1\n\
                 filter protocol all pref 49152 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 not_in_hw\n\
                 \taction order 1: mirred (Egress Redirect to device ifb-netcenter)",
                "49152",
                "ifb-netcenter"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            netcenter_redirect_filter_state(
                "filter protocol ip pref 1 bpf chain 0",
                "49152",
                "ifb-netcenter"
            ),
            DiagnosticState::Warning("unmanaged ingress filters present".to_string())
        );
    }

    #[test]
    fn detects_multiple_netcenter_redirect_filters() {
        assert_eq!(
            netcenter_redirect_filter_state(
                "filter protocol all pref 49152 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 not_in_hw\n\
                 \taction order 1: mirred (Egress Redirect to device ifb-netcenter) stolen\n\
                 filter protocol all pref 49152 u32 chain 0 fh 800::801 order 2048 key ht 800 bkt 0 not_in_hw\n\
                 \taction order 1: mirred (Egress Redirect to device ifb-netcenter) stolen",
                "49152",
                "ifb-netcenter"
            ),
            DiagnosticState::Warning("multiple NetCenter redirect filters present".to_string())
        );
    }

    #[test]
    fn classifies_application_upload_htb_qdisc() {
        assert_eq!(
            app_upload_htb_qdisc_state(
                "qdisc htb 4e43: root refcnt 2 r2q 10 default 0x1 direct_packets_stat 0",
                "4e43:"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_upload_htb_qdisc_state("qdisc noqueue 0: root refcnt 2", "4e43:"),
            DiagnosticState::Missing
        );
        assert_eq!(
            app_upload_htb_qdisc_state("qdisc fq_codel 0: root refcnt 2", "4e43:"),
            DiagnosticState::Warning(
                "unmanaged root qdisc present; application upload shaping is not active"
                    .to_string()
            )
        );
    }

    #[test]
    fn classifies_application_download_htb_qdisc() {
        assert_eq!(
            app_download_htb_qdisc_state(
                "qdisc htb 4e44: root refcnt 2 r2q 10 default 0x1 direct_packets_stat 0",
                "4e44:"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_download_htb_qdisc_state(
                "qdisc cake 8005: root refcnt 2 bandwidth 25Mbit",
                "4e44:"
            ),
            DiagnosticState::Warning(
                "unmanaged root qdisc present; application download shaping is not active"
                    .to_string()
            )
        );
    }

    #[test]
    fn classifies_application_upload_fw_filter() {
        assert_eq!(
            app_upload_fw_filter_state("", "49160", "0x4e43", "4e43"),
            DiagnosticState::Missing
        );
        assert_eq!(
            app_upload_fw_filter_state(
                "filter protocol all pref 49160 fw chain 0\n\
                 filter protocol all pref 49160 fw chain 0 handle 0x4e430001 classid 4e43:100",
                "49160",
                "0x4e43",
                "4e43"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_upload_fw_filter_state(
                "filter protocol all pref 49160 fw chain 0\n\
                 filter protocol all pref 49160 fw chain 0 handle 0x4e43ded6 classid 4e43:ded6\n\
                 filter protocol all pref 49160 fw chain 0 handle 0x4e434b4b classid 4e43:4b4b",
                "49160",
                "0x4e43",
                "4e43"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_upload_fw_filter_state(
                "filter protocol all pref 1 bpf chain 0",
                "49160",
                "0x4e43",
                "4e43"
            ),
            DiagnosticState::Warning("unmanaged application upload filters present".to_string())
        );
    }

    #[test]
    fn classifies_application_download_flower_filter() {
        assert_eq!(
            app_download_flower_filter_state("", &["49170", "49171"], "4e44"),
            DiagnosticState::Missing
        );
        assert_eq!(
            app_download_flower_filter_state(
                "filter protocol ip pref 49170 flower chain 0\n\
                 filter protocol ip pref 49170 flower chain 0 handle 0x1 classid 4e44:100",
                &["49170", "49171"],
                "4e44"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_download_flower_filter_state(
                "filter protocol ip pref 49171 flower chain 0\n\
                 filter protocol ip pref 49171 flower chain 0 handle 0x1 classid 4e44:100",
                &["49170", "49171"],
                "4e44"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_download_flower_filter_state(
                "filter protocol ip pref 1 bpf chain 0",
                &["49170", "49171"],
                "4e44"
            ),
            DiagnosticState::Warning("unmanaged application download filters present".to_string())
        );
    }

    #[test]
    fn classifies_application_upload_classes() {
        assert_eq!(
            app_upload_class_state(
                "class htb 4e43:100 root prio 0 rate 250Kbit ceil 250Kbit\n\
                 class htb 4e43:1 root prio 0 rate 1Tbit ceil 1Tbit",
                "4e43"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(app_upload_class_state("", "4e43"), DiagnosticState::Missing);
        assert_eq!(
            app_upload_class_state(
                "class htb 4e43:100 root prio 0 rate 250Kbit ceil 250Kbit",
                "4e43"
            ),
            DiagnosticState::Warning(
                "partial NetCenter application upload classes present".to_string()
            )
        );
    }

    #[test]
    fn classifies_application_download_classes() {
        assert_eq!(
            app_download_class_state(
                "class htb 4e44:100 root prio 0 rate 250Kbit ceil 250Kbit\n\
                 class htb 4e44:2 root prio 0 rate 1Tbit ceil 1Tbit",
                "4e44"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_download_class_state("", "4e44"),
            DiagnosticState::Missing
        );
        assert_eq!(
            app_download_class_state(
                "class htb 4e44:100 root prio 0 rate 250Kbit ceil 250Kbit",
                "4e44"
            ),
            DiagnosticState::Warning(
                "partial NetCenter application download classes present".to_string()
            )
        );
    }

    #[test]
    fn classifies_application_upload_nft_rules() {
        assert_eq!(
            app_upload_nft_rule_state(
                "table inet netcenter {\n\
                 \tchain app_upload {\n\
                 \t\ttype route hook output priority mangle; policy accept;\n\
                 \t\tsocket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-com.example.scope\" counter packets 4 bytes 804 meta mark set 0x4e430001 # handle 14\n\
                 \t}\n\
                 }",
                "0x4e43"
            ),
            DiagnosticState::Ok
        );
        assert_eq!(
            app_upload_nft_rule_state(
                "table inet netcenter { chain app_upload { policy accept; } }",
                "0x4e43"
            ),
            DiagnosticState::Warning("unmanaged nft app_upload chain present".to_string())
        );
    }

    #[test]
    fn detects_broad_application_upload_cgroup_fallbacks() {
        assert_eq!(
            app_upload_broad_cgroup_fallbacks(
                "socket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-browser.scope\" counter meta mark set 0x4e430001\n\
                 socket cgroupv2 level 4 \"user.slice/user-1000.slice/user@1000.service/app.slice\" counter meta mark set 0x4e430001",
            ),
            vec!["user.slice/user-1000.slice/user@1000.service/app.slice".to_string()]
        );
    }

    #[test]
    fn parses_application_upload_nft_rule_counters() {
        assert_eq!(
            app_upload_nft_rules(
                "socket cgroupv2 level 5 \"user.slice/user-1000.slice/user@1000.service/app.slice/app-google\\x2dchrome@abc.service\" counter packets 6002 bytes 883248 meta mark set 0x4e430001 # handle 25",
                "0x4e43",
            ),
            vec![AppUploadNftRule {
                cgroup_path:
                    "user.slice/user-1000.slice/user@1000.service/app.slice/app-google\\x2dchrome@abc.service"
                        .to_string(),
                packets: 6002,
                bytes: 883248,
                mark: "0x4e430001".to_string(),
            }]
        );
    }

    #[test]
    fn parses_application_upload_class_stats() {
        assert_eq!(
            app_upload_class_stats(
                "class htb 4e43:100 root prio 0 rate 250Kbit ceil 250Kbit burst 1600b cburst 1600b\n\
                  Sent 978922 bytes 6179 pkt (dropped 0, overlimits 5817 requeues 0)\n\
                  backlog 0b 0p requeues 0\n\
                 class htb 4e43:1 root prio 0 rate 1Tbit ceil 1Tbit burst 8000b cburst 8000b\n\
                  Sent 134697 bytes 417 pkt (dropped 0, overlimits 3 requeues 0)",
                "4e43",
            ),
            vec![
                AppUploadClassStat {
                    classid: "4e43:100".to_string(),
                    rate: Some("250Kbit".to_string()),
                    packets: 6179,
                    bytes: 978922,
                    overlimits: 5817,
                },
                AppUploadClassStat {
                    classid: "4e43:1".to_string(),
                    rate: Some("1Tbit".to_string()),
                    packets: 417,
                    bytes: 134697,
                    overlimits: 3,
                },
            ]
        );
    }

    #[test]
    fn parses_application_upload_filter_mappings() {
        assert_eq!(
            app_upload_filter_mappings(
                "filter protocol all pref 49160 fw chain 0\n\
                 filter protocol all pref 49160 fw chain 0 handle 0x4e430001 classid 4e43:100",
                "49160",
                "0x4e43",
                "4e43",
            ),
            vec![AppUploadFilterMapping {
                mark: "0x4e430001".to_string(),
                classid: "4e43:100".to_string(),
            }]
        );
    }

    #[test]
    fn test_download_backend_mode_resolve() {
        use super::DownloadBackendMode;

        // The default without environment overrides is auto.
        assert_eq!(
            DownloadBackendMode::resolve(None, None),
            Ok(DownloadBackendMode::Auto)
        );

        // Explicit modes are parsed case-insensitively.
        assert_eq!(
            DownloadBackendMode::resolve(Some("auto"), None),
            Ok(DownloadBackendMode::Auto)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("AUTO"), None),
            Ok(DownloadBackendMode::Auto)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("ebpf"), None),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("EBPF"), None),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("legacy"), None),
            Ok(DownloadBackendMode::Legacy)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("LEGACY"), None),
            Ok(DownloadBackendMode::Legacy)
        );

        // Invalid explicit modes produce a useful error.
        assert!(DownloadBackendMode::resolve(Some("invalid"), None).is_err());
        assert_eq!(
            DownloadBackendMode::resolve(Some("invalid"), None).unwrap_err(),
            "invalid NETCENTER_DOWNLOAD_BACKEND value 'invalid': expected auto, ebpf, or legacy"
        );

        // The legacy environment switch still enables eBPF.
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("1")),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("true")),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("yes")),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("On")),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            DownloadBackendMode::resolve(None, Some("0")),
            Ok(DownloadBackendMode::Auto)
        );

        // The new variable takes precedence over the legacy switch.
        assert_eq!(
            DownloadBackendMode::resolve(Some("legacy"), Some("1")),
            Ok(DownloadBackendMode::Legacy)
        );
        assert_eq!(
            DownloadBackendMode::resolve(Some("auto"), Some("1")),
            Ok(DownloadBackendMode::Auto)
        );
    }

    #[test]
    fn download_backend_status_accepts_legacy_json_without_bpf_fields() {
        let status: super::DownloadBackendStatus = serde_json::from_str(
            r#"{"configured_mode":"Auto","resolved_backend":"Legacy","fallback_reason":null}"#,
        )
        .unwrap();

        assert_eq!(status.configured_mode, super::DownloadBackendMode::Auto);
        assert_eq!(status.resolved_backend, super::ResolvedBackend::Legacy);
        assert_eq!(status.fallback_reason, None);
        assert_eq!(status.bpf_object_path, "");
        assert!(!status.bpf_object_exists);
        assert!(!status.bpf_object_loaded);
        assert!(!status.restart_required);
        assert!(!status.environment_override_active);
    }

    #[test]
    fn test_severity_ordering_and_summary() {
        assert!(DiagnosticSeverity::Error > DiagnosticSeverity::Warning);
        assert!(DiagnosticSeverity::Warning > DiagnosticSeverity::Info);
        assert!(DiagnosticSeverity::Info > DiagnosticSeverity::Ok);

        let severities = [
            DiagnosticSeverity::Ok,
            DiagnosticSeverity::Warning,
            DiagnosticSeverity::Info,
        ];
        let max_severity = severities
            .iter()
            .max()
            .copied()
            .unwrap_or(DiagnosticSeverity::Ok);
        assert_eq!(max_severity, DiagnosticSeverity::Warning);
    }

    #[test]
    fn test_diagnostic_serialization() {
        let finding = DiagnosticFinding {
            id: "test.finding".to_string(),
            severity: DiagnosticSeverity::Warning,
            title: "Test Warning".to_string(),
            detail: "This is a test".to_string(),
            remediation: Some("Do nothing".to_string()),
        };
        let serialized = serde_json::to_string(&finding).unwrap();
        let deserialized: DiagnosticFinding = serde_json::from_str(&serialized).unwrap();
        assert_eq!(finding, deserialized);
    }
}
