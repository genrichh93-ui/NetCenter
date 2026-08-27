use netcenter_core::{DownloadBackendStatus, FirewallRule, FirewallStatus};
use zbus::proxy;

#[proxy(
    interface = "io.github.netcenter.NetCenter1.Manager",
    default_service = "io.github.netcenter.NetCenter1",
    default_path = "/io/github/netcenter/NetCenter1"
)]
pub(crate) trait NetCenterManager {
    fn get_version(&self) -> zbus::Result<String>;
    fn get_rules(&self) -> zbus::Result<String>;
    fn get_applications(&self) -> zbus::Result<String>;
    fn get_download_backend_status(&self) -> zbus::Result<String>;
    fn get_download_backend_mode(&self) -> zbus::Result<String>;
    fn get_firewall_rules(&self) -> zbus::Result<String>;
    fn get_firewall_status(&self) -> zbus::Result<String>;
    fn get_firewall_events(&self) -> zbus::Result<String>;
    fn get_firewall_backend_mode(&self) -> zbus::Result<String>;
    fn set_firewall_backend_mode(&self, mode: &str) -> zbus::Result<bool>;
    fn set_firewall_enforcement_enabled(&self, enabled: bool) -> zbus::Result<bool>;
    fn set_download_backend_mode(&self, mode: &str) -> zbus::Result<()>;
    fn set_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_rule(&self, rule_id: &str) -> zbus::Result<bool>;
    fn set_firewall_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_firewall_rule(&self, rule_id: &str) -> zbus::Result<bool>;
    fn set_firewall_rule_enabled(&self, rule_id: &str, enabled: bool) -> zbus::Result<bool>;
}

pub(crate) async fn proxy() -> Result<NetCenterManagerProxy<'static>, Box<dyn std::error::Error>> {
    let connection = zbus::Connection::system().await?;
    let proxy = NetCenterManagerProxy::new(&connection).await?;
    Ok(proxy)
}

pub(crate) async fn online_daemon_version() -> Option<String> {
    let proxy = proxy().await.ok()?;
    proxy.get_version().await.ok()
}

pub(crate) async fn daemon_download_backend_status() -> Option<DownloadBackendStatus> {
    let proxy = proxy().await.ok()?;
    let json = proxy.get_download_backend_status().await.ok()?;
    serde_json::from_str(&json).ok()
}

pub(crate) async fn daemon_firewall_status() -> Option<FirewallStatus> {
    let proxy = proxy().await.ok()?;
    let json = proxy.get_firewall_status().await.ok()?;
    serde_json::from_str(&json).ok()
}

pub(crate) async fn daemon_firewall_rules() -> Option<Vec<FirewallRule>> {
    let proxy = proxy().await.ok()?;
    let json = proxy.get_firewall_rules().await.ok()?;
    serde_json::from_str(&json).ok()
}

pub(crate) async fn print_daemon_status() {
    match proxy().await {
        Ok(proxy) => match proxy.get_version().await {
            Ok(version) => println!("OK   netcenterd: online ({version})"),
            Err(error) => println!("WARN netcenterd: offline ({error})"),
        },
        Err(error) => println!("WARN netcenterd: offline ({error})"),
    }
}
