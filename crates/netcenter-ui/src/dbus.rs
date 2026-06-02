use netcenter_core::{ApplicationSnapshot, Direction, LimitMode, Rule, RuleTarget};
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
    fn get_applications(&self) -> zbus::Result<String>;
    fn set_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_rule(&self, rule_id: &str) -> zbus::Result<bool>;
}

pub(crate) struct ServiceSnapshot {
    pub version: String,
    pub interface: String,
    pub upload_limit: Option<u64>,
    pub download_limit: Option<u64>,
    pub applications: Vec<ApplicationSnapshot>,
}

pub(crate) enum UiMessage {
    Snapshot(Result<ServiceSnapshot, String>),
    Mutation(Result<String, String>),
}

pub(crate) fn request_snapshot(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Snapshot(runtime.block_on(fetch_snapshot()))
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
    let applications = match proxy.get_applications().await {
        Ok(applications_json) => {
            serde_json::from_str(&applications_json).map_err(|error| error.to_string())?
        }
        Err(_) => Vec::new(),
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
        applications,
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
