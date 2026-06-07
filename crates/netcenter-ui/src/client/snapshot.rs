use super::operations::GLOBAL_DOWNLOAD_RULE_ID;
use super::operations::GLOBAL_UPLOAD_RULE_ID;
use super::proxy::manager_proxy;
use netcenter_core::{
    ApplicationSnapshot, DownloadBackendStatus, LimitMode, Rule, ServiceDiagnostics,
};

pub(crate) struct ServiceSnapshot {
    pub version: String,
    pub interface: String,
    pub upload_limit: Option<u64>,
    pub download_limit: Option<u64>,
    pub diagnostics: Option<ServiceDiagnostics>,
    pub rules: Vec<Rule>,
    pub applications: Vec<ApplicationSnapshot>,
    pub download_backend_status: Option<DownloadBackendStatus>,
    pub enforcement_paused: bool,
}

pub(crate) async fn fetch_snapshot() -> Result<ServiceSnapshot, String> {
    let proxy = manager_proxy().await?;
    let version = proxy
        .get_version()
        .await
        .map_err(|error| error.to_string())?;
    let interface = proxy
        .get_default_interface()
        .await
        .map_err(|error| error.to_string())?;
    let rules_json = proxy.get_rules().await.map_err(|error| error.to_string())?;
    let rules: Vec<Rule> = serde_json::from_str(&rules_json).map_err(|error| error.to_string())?;
    let diagnostics = match proxy.get_diagnostics().await {
        Ok(diagnostics_json) => {
            Some(serde_json::from_str(&diagnostics_json).map_err(|error| error.to_string())?)
        }
        Err(_) => None,
    };
    let applications = match proxy.get_applications().await {
        Ok(applications_json) => {
            serde_json::from_str(&applications_json).map_err(|error| error.to_string())?
        }
        Err(_) => Vec::new(),
    };
    let download_backend_status = match proxy.get_download_backend_status().await {
        Ok(json) => serde_json::from_str(&json).ok(),
        Err(_) => None,
    };
    let enforcement_paused = proxy
        .get_enforcement_paused()
        .await
        .map_err(|error| error.to_string())?;
    let upload_limit = rules
        .iter()
        .find(|rule| rule.id == GLOBAL_UPLOAD_RULE_ID)
        .and_then(|rule| match rule.limit {
            LimitMode::Rate {
                bytes_per_second, ..
            } => Some(bytes_per_second),
            LimitMode::Unlimited => None,
        });
    let download_limit = rules
        .iter()
        .find(|rule| rule.id == GLOBAL_DOWNLOAD_RULE_ID)
        .and_then(|rule| match rule.limit {
            LimitMode::Rate {
                bytes_per_second, ..
            } => Some(bytes_per_second),
            LimitMode::Unlimited => None,
        });

    Ok(ServiceSnapshot {
        version,
        interface,
        upload_limit,
        download_limit,
        diagnostics,
        rules,
        applications,
        download_backend_status,
        enforcement_paused,
    })
}
