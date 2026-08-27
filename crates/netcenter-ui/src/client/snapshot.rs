use super::operations::GLOBAL_DOWNLOAD_RULE_ID;
use super::operations::GLOBAL_UPLOAD_RULE_ID;
use super::proxy::manager_proxy;
use netcenter_core::{
    ApplicationSnapshot, DownloadBackendStatus, FirewallEvent, FirewallRule, FirewallStatus,
    LimitMode, Rule, ServiceDiagnostics,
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
    pub firewall_rules: Vec<FirewallRule>,
    pub firewall_status: Option<FirewallStatus>,
    pub firewall_events: Vec<FirewallEvent>,
    pub firewall_error: Option<String>,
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

    let mut firewall_rules = Vec::new();
    let mut firewall_status = None;
    let mut firewall_error = None;

    match proxy.get_firewall_rules().await {
        Ok(rules_json) => match serde_json::from_str::<Vec<FirewallRule>>(&rules_json) {
            Ok(r) => firewall_rules = r,
            Err(err) => firewall_error = Some(format!("failed to parse firewall rules: {}", err)),
        },
        Err(err) => firewall_error = Some(format!("failed to fetch firewall rules: {}", err)),
    }

    if firewall_error.is_none() {
        match proxy.get_firewall_status().await {
            Ok(status_json) => match serde_json::from_str::<FirewallStatus>(&status_json) {
                Ok(s) => firewall_status = Some(s),
                Err(err) => {
                    firewall_error = Some(format!("failed to parse firewall status: {}", err))
                }
            },
            Err(err) => firewall_error = Some(format!("failed to fetch firewall status: {}", err)),
        }
    }

    let mut firewall_events = Vec::new();
    if firewall_error.is_none() {
        match proxy.get_firewall_events().await {
            Ok(events_json) => match serde_json::from_str::<Vec<FirewallEvent>>(&events_json) {
                Ok(e) => firewall_events = e,
                Err(_) => firewall_events = Vec::new(),
            },
            Err(_) => firewall_events = Vec::new(),
        }
    }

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
        firewall_rules,
        firewall_status,
        firewall_events,
        firewall_error,
    })
}
