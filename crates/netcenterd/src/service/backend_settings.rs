use netcenter_core::{DownloadBackendMode, DownloadBackendStatus};

pub(crate) fn normalize_backend_mode(mode: &str) -> Result<DownloadBackendMode, String> {
    let normalized = mode.trim().to_lowercase();
    match normalized.as_str() {
        "auto" => Ok(DownloadBackendMode::Auto),
        "ebpf" => Ok(DownloadBackendMode::Ebpf),
        "legacy" => Ok(DownloadBackendMode::Legacy),
        other => Err(format!(
            "invalid download backend mode '{}': expected auto, ebpf, or legacy",
            other
        )),
    }
}

pub(crate) fn validate_backend_restart(status: &DownloadBackendStatus) -> Result<(), String> {
    if status.environment_override_active {
        return Err(
            "download backend is controlled by an environment override; restart it through the system administrator configuration"
                .to_string(),
        );
    }
    if !status.restart_required {
        return Err("download backend restart is not required".to_string());
    }
    Ok(())
}
