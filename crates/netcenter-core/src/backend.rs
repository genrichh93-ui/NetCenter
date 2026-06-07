use serde::{Deserialize, Serialize};
use std::fmt;

/// Selection for the download backend to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum DownloadBackendMode {
    #[default]
    Auto,
    Ebpf,
    Legacy,
}

impl fmt::Display for DownloadBackendMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DownloadBackendMode::Auto => write!(f, "auto"),
            DownloadBackendMode::Ebpf => write!(f, "ebpf"),
            DownloadBackendMode::Legacy => write!(f, "legacy"),
        }
    }
}

impl DownloadBackendMode {
    pub fn from_environment() -> Result<Self, String> {
        let backend_env = std::env::var("NETCENTER_DOWNLOAD_BACKEND").ok();
        let experimental_env = std::env::var("NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD").ok();
        Self::resolve(backend_env.as_deref(), experimental_env.as_deref())
    }

    pub fn resolve(
        backend_val: Option<&str>,
        experimental_val: Option<&str>,
    ) -> Result<Self, String> {
        if let Some(val) = backend_val {
            let normalized = val.trim().to_lowercase();
            match normalized.as_str() {
                "auto" => Ok(Self::Auto),
                "ebpf" => Ok(Self::Ebpf),
                "legacy" => Ok(Self::Legacy),
                other => Err(format!(
                    "invalid NETCENTER_DOWNLOAD_BACKEND value '{}': expected auto, ebpf, or legacy",
                    other
                )),
            }
        } else if let Some(val) = experimental_val {
            let normalized = val.trim();
            if normalized == "1"
                || ["true", "yes", "on"]
                    .iter()
                    .any(|enabled| normalized.eq_ignore_ascii_case(enabled))
            {
                Ok(Self::Ebpf)
            } else {
                Ok(Self::Auto)
            }
        } else {
            Ok(Self::Auto)
        }
    }
}

/// The download backend selected by daemon startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResolvedBackend {
    Ebpf,
    Legacy,
}

impl fmt::Display for ResolvedBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolvedBackend::Ebpf => write!(f, "eBPF action + fw filters"),
            ResolvedBackend::Legacy => write!(f, "Legacy flower filters"),
        }
    }
}

/// The daemon's configured and resolved download backend state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadBackendStatus {
    pub configured_mode: DownloadBackendMode,
    pub resolved_backend: ResolvedBackend,
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub bpf_object_path: String,
    #[serde(default)]
    pub bpf_object_exists: bool,
    #[serde(default)]
    pub bpf_object_loaded: bool,
    #[serde(default)]
    pub restart_required: bool,
    #[serde(default)]
    pub environment_override_active: bool,
}
