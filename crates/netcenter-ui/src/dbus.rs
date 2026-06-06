use netcenter_core::{
    AppIdentity, ApplicationSnapshot, Direction, DownloadBackendStatus, LimitMode, Rule,
    RuleTarget, ServiceDiagnostics,
};
use std::sync::mpsc;
use zbus::proxy;

pub(crate) const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
pub(crate) const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";

#[proxy(
    interface = "io.github.netcenter.NetCenter1.Manager",
    default_service = "io.github.netcenter.NetCenter1",
    default_path = "/io/github/netcenter/NetCenter1"
)]
trait NetCenterManager {
    fn get_version(&self) -> zbus::Result<String>;
    fn get_rules(&self) -> zbus::Result<String>;
    fn get_default_interface(&self) -> zbus::Result<String>;
    fn get_diagnostics(&self) -> zbus::Result<String>;
    fn get_applications(&self) -> zbus::Result<String>;
    fn get_download_backend_status(&self) -> zbus::Result<String>;
    fn set_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_rule(&self, rule_id: &str) -> zbus::Result<bool>;
}

pub(crate) struct ServiceSnapshot {
    pub version: String,
    pub interface: String,
    pub upload_limit: Option<u64>,
    pub download_limit: Option<u64>,
    pub diagnostics: Option<ServiceDiagnostics>,
    pub rules: Vec<Rule>,
    pub applications: Vec<ApplicationSnapshot>,
    pub download_backend_status: Option<DownloadBackendStatus>,
}

pub(crate) enum UiMessage {
    Snapshot(Box<Result<ServiceSnapshot, String>>),
    Mutation(Result<String, String>),
}

pub(crate) fn request_snapshot(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Snapshot(Box::new(runtime.block_on(fetch_snapshot())))
    });
}

pub(crate) fn apply_global_limits(
    sender: mpsc::Sender<UiMessage>,
    download_limit: Option<String>,
    upload_limit: Option<String>,
) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(set_global_limits(download_limit, upload_limit)))
    });
}

pub(crate) fn remove_global_limits(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Mutation(runtime.block_on(clear_global_limits()))
    });
}

pub(crate) fn apply_application_limits(
    sender: mpsc::Sender<UiMessage>,
    identity: AppIdentity,
    download_limit: Option<String>,
    upload_limit: Option<String>,
    enabled: bool,
) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(set_application_limits(
            identity,
            download_limit,
            upload_limit,
            enabled,
        )))
    });
}

pub(crate) fn remove_application_limits(sender: mpsc::Sender<UiMessage>, identity: AppIdentity) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(clear_application_limits(identity)))
    });
}

pub(crate) fn set_application_limits_enabled(
    sender: mpsc::Sender<UiMessage>,
    identity: AppIdentity,
    enabled: bool,
) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(toggle_application_limits(identity, enabled)))
    });
}

fn run_async(
    sender: mpsc::Sender<UiMessage>,
    operation: impl FnOnce(&tokio::runtime::Runtime) -> UiMessage + Send + 'static,
) {
    std::thread::spawn(move || {
        let message = match tokio::runtime::Runtime::new() {
            Ok(runtime) => operation(&runtime),
            Err(error) => UiMessage::Mutation(Err(error.to_string())),
        };
        let _ = sender.send(message);
    });
}

async fn manager_proxy() -> Result<NetCenterManagerProxy<'static>, String> {
    let connection = zbus::Connection::system()
        .await
        .map_err(|error| error.to_string())?;
    NetCenterManagerProxy::new(&connection)
        .await
        .map_err(|error| error.to_string())
}

async fn fetch_snapshot() -> Result<ServiceSnapshot, String> {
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
    })
}

async fn set_global_limits(
    download_limit: Option<String>,
    upload_limit: Option<String>,
) -> Result<String, String> {
    if download_limit.is_none() && upload_limit.is_none() {
        return Err("Enter at least one limit value before applying the rule.".to_string());
    }
    for limit in [&download_limit, &upload_limit].into_iter().flatten() {
        netcenter_core::parse_bandwidth(limit)?;
    }

    match download_limit {
        Some(limit) => set_global_limit(Direction::Download, limit).await?,
        None => clear_global_limit(Direction::Download).await?,
    };
    match upload_limit {
        Some(limit) => set_global_limit(Direction::Upload, limit).await?,
        None => clear_global_limit(Direction::Upload).await?,
    };
    Ok("Applied global traffic rule.".to_string())
}

async fn set_global_limit(direction: Direction, limit: String) -> Result<String, String> {
    let bytes_per_second = netcenter_core::parse_bandwidth(&limit)?;
    let rule_id = match direction {
        Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
        Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
    };
    let rule = Rule {
        id: rule_id.to_string(),
        target: RuleTarget::Global,
        direction,
        limit: LimitMode::Rate {
            bytes_per_second,
            burst_bytes: None,
        },
        priority: 100,
        enabled: true,
    };
    let proxy = manager_proxy().await?;
    proxy
        .set_rule(&serde_json::to_string(&rule).map_err(|error| error.to_string())?)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("Applied global {} limit: {limit}", direction))
}

async fn clear_global_limits() -> Result<String, String> {
    clear_global_limit(Direction::Download).await?;
    clear_global_limit(Direction::Upload).await?;
    Ok("Disabled global traffic rule.".to_string())
}

async fn clear_global_limit(direction: Direction) -> Result<String, String> {
    let rule_id = match direction {
        Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
        Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
    };
    let proxy = manager_proxy().await?;
    if proxy
        .remove_rule(rule_id)
        .await
        .map_err(|error| error.to_string())?
    {
        Ok(format!("Removed global {} limit.", direction))
    } else {
        Ok(format!("No global {} limit was stored.", direction))
    }
}

async fn set_application_limits(
    identity: AppIdentity,
    download_limit: Option<String>,
    upload_limit: Option<String>,
    enabled: bool,
) -> Result<String, String> {
    if download_limit.is_none() && upload_limit.is_none() {
        return Err("Enter at least one limit value before applying the rule.".to_string());
    }
    match download_limit {
        Some(limit) => {
            set_application_limit(identity.clone(), Direction::Download, limit, enabled).await?
        }
        None => clear_application_limit(identity.clone(), Direction::Download).await?,
    };
    match upload_limit {
        Some(limit) => {
            set_application_limit(identity.clone(), Direction::Upload, limit, enabled).await?
        }
        None => clear_application_limit(identity.clone(), Direction::Upload).await?,
    };
    Ok("Saved application traffic rule.".to_string())
}

async fn set_application_limit(
    identity: AppIdentity,
    direction: Direction,
    limit: String,
    enabled: bool,
) -> Result<String, String> {
    let bytes_per_second = netcenter_core::parse_bandwidth(&limit)?;
    let rule = Rule {
        id: application_rule_id(&identity, direction),
        target: RuleTarget::Application(identity),
        direction,
        limit: LimitMode::Rate {
            bytes_per_second,
            burst_bytes: None,
        },
        priority: 100,
        enabled,
    };
    let proxy = manager_proxy().await?;
    proxy
        .set_rule(&serde_json::to_string(&rule).map_err(|error| error.to_string())?)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("Saved application {direction} limit: {limit}"))
}

async fn clear_application_limits(identity: AppIdentity) -> Result<String, String> {
    clear_application_limit(identity.clone(), Direction::Download).await?;
    clear_application_limit(identity, Direction::Upload).await?;
    Ok("Removed application traffic rule.".to_string())
}

async fn toggle_application_limits(identity: AppIdentity, enabled: bool) -> Result<String, String> {
    let proxy = manager_proxy().await?;
    let rules_json = proxy.get_rules().await.map_err(|error| error.to_string())?;
    let rules: Vec<Rule> = serde_json::from_str(&rules_json).map_err(|error| error.to_string())?;
    let mut matched_rules = rules
        .into_iter()
        .filter(|rule| {
            matches!(&rule.target, RuleTarget::Application(rule_identity) if rule_identity == &identity)
        })
        .collect::<Vec<_>>();

    if matched_rules.is_empty() {
        return Err("No application traffic rule was stored.".to_string());
    }

    for rule in &mut matched_rules {
        rule.enabled = enabled;
        proxy
            .set_rule(&serde_json::to_string(rule).map_err(|error| error.to_string())?)
            .await
            .map_err(|error| error.to_string())?;
    }

    Ok(if enabled {
        "Enabled application traffic rule.".to_string()
    } else {
        "Disabled application traffic rule.".to_string()
    })
}

async fn clear_application_limit(
    identity: AppIdentity,
    direction: Direction,
) -> Result<String, String> {
    let proxy = manager_proxy().await?;
    let rule_id = application_rule_id(&identity, direction);
    proxy
        .remove_rule(&rule_id)
        .await
        .map_err(|error| error.to_string())?;
    Ok(format!("Removed application {direction} limit."))
}

pub(crate) fn application_rule_id(identity: &AppIdentity, direction: Direction) -> String {
    format!(
        "application-{}-{}",
        match direction {
            Direction::Upload => "upload",
            Direction::Download => "download",
        },
        identity
    )
}
