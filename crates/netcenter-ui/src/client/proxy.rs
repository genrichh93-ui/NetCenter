use zbus::proxy;

#[proxy(
    interface = "io.github.netcenter.NetCenter1.Manager",
    default_service = "io.github.netcenter.NetCenter1",
    default_path = "/io/github/netcenter/NetCenter1"
)]
pub(crate) trait NetCenterManager {
    fn get_version(&self) -> zbus::Result<String>;
    fn get_rules(&self) -> zbus::Result<String>;
    fn get_default_interface(&self) -> zbus::Result<String>;
    fn get_diagnostics(&self) -> zbus::Result<String>;
    fn get_applications(&self) -> zbus::Result<String>;
    fn get_download_backend_status(&self) -> zbus::Result<String>;
    fn get_download_backend_mode(&self) -> zbus::Result<String>;
    fn set_download_backend_mode(&self, mode: &str) -> zbus::Result<()>;
    fn restart_and_apply_download_backend(&self) -> zbus::Result<()>;
    fn set_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_rule(&self, rule_id: &str) -> zbus::Result<bool>;
    fn get_enforcement_paused(&self) -> zbus::Result<bool>;
    fn set_enforcement_paused(&self, paused: bool) -> zbus::Result<()>;
    fn run_diagnostics(&self) -> zbus::Result<String>;
    fn cleanup_net_center_state(&self) -> zbus::Result<String>;
    fn get_firewall_rules(&self) -> zbus::Result<String>;
    fn set_firewall_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_firewall_rule(&self, rule_id: &str) -> zbus::Result<bool>;
    fn set_firewall_rule_enabled(&self, rule_id: &str, enabled: bool) -> zbus::Result<bool>;
    fn get_firewall_status(&self) -> zbus::Result<String>;
    fn get_firewall_events(&self) -> zbus::Result<String>;
    fn clear_firewall_events(&self) -> zbus::Result<bool>;
    fn set_firewall_enforcement_enabled(&self, enabled: bool) -> zbus::Result<bool>;
}

pub(crate) async fn manager_proxy() -> Result<NetCenterManagerProxy<'static>, String> {
    let connection = zbus::Connection::system()
        .await
        .map_err(|error| error.to_string())?;
    NetCenterManagerProxy::new(&connection)
        .await
        .map_err(|error| error.to_string())
}
