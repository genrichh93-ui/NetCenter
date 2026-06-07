use serde::{Deserialize, Serialize};

/// Read-only host diagnostics relevant to NetCenter traffic shaping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceDiagnostics {
    pub default_interface: Option<String>,
    pub root_cake_qdisc: DiagnosticState,
    pub ifb_device: DiagnosticState,
    pub ingress_qdisc: DiagnosticState,
    pub netcenter_redirect_filter: DiagnosticState,
    pub ifb_cake_qdisc: DiagnosticState,
}

/// Result of one read-only diagnostic probe.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum DiagnosticState {
    Ok,
    Missing,
    Warning(String),
    Error(String),
}

impl DiagnosticState {
    pub fn activity_label(&self) -> &'static str {
        match self {
            DiagnosticState::Ok => "active",
            DiagnosticState::Missing => "inactive",
            DiagnosticState::Warning(_) => "warning",
            DiagnosticState::Error(_) => "error",
        }
    }
}

impl ServiceDiagnostics {
    pub fn traffic_shaping_summary(
        diagnostics: Option<&Self>,
        fallback_interface: &str,
        download_rule_enabled: bool,
        upload_rule_enabled: bool,
    ) -> String {
        let mut parts = Vec::new();

        let interface = diagnostics
            .and_then(|diagnostics| diagnostics.default_interface.as_deref())
            .unwrap_or(fallback_interface);
        if interface.is_empty() {
            parts.push("No default interface".to_string());
        } else {
            parts.push(interface.to_string());
        }

        if upload_rule_enabled {
            let label = diagnostics
                .map(|diagnostics| diagnostics.root_cake_qdisc.activity_label())
                .unwrap_or("unknown");
            parts.push(format!("Upload {label}"));
        } else {
            parts.push("Upload idle".to_string());
        }

        if download_rule_enabled {
            let label = diagnostics
                .map(Self::download_activity_label)
                .unwrap_or("unknown");
            parts.push(format!("Download {label}"));
        } else {
            parts.push("Download idle".to_string());
        }

        parts.join(" • ")
    }

    pub fn download_activity_label(&self) -> &'static str {
        if matches!(
            self.ifb_device,
            DiagnosticState::Warning(_) | DiagnosticState::Error(_)
        ) || matches!(
            self.ingress_qdisc,
            DiagnosticState::Warning(_) | DiagnosticState::Error(_)
        ) || matches!(
            self.netcenter_redirect_filter,
            DiagnosticState::Warning(_) | DiagnosticState::Error(_)
        ) || matches!(
            self.ifb_cake_qdisc,
            DiagnosticState::Warning(_) | DiagnosticState::Error(_)
        ) {
            return "warning";
        }

        if matches!(self.ifb_device, DiagnosticState::Ok)
            && matches!(self.ingress_qdisc, DiagnosticState::Ok)
            && matches!(self.netcenter_redirect_filter, DiagnosticState::Ok)
            && matches!(self.ifb_cake_qdisc, DiagnosticState::Ok)
        {
            "active"
        } else {
            "inactive"
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiagnosticSeverity {
    Ok,
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticFinding {
    pub id: String,
    pub severity: DiagnosticSeverity,
    pub title: String,
    pub detail: String,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticsReport {
    pub generated_at_unix_ms: u64,
    pub summary: DiagnosticSeverity,
    pub findings: Vec<DiagnosticFinding>,
    pub detailed_report: String,
}

pub mod tc_output;
