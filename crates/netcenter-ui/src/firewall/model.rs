use netcenter_core::{FirewallAction, FirewallProtocol};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FirewallLogEvent {
    pub timestamp: String,
    pub app_display_name: String,
    pub app_identity: String,
    pub protocol: FirewallProtocol,
    pub dest_ip: String,
    pub dest_port: u16,
    pub action: FirewallAction,
}
