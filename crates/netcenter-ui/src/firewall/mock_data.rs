use netcenter_core::FirewallProtocol;

#[derive(Clone, Debug)]
pub(crate) struct MockConnection {
    pub app_name: &'static str,
    pub app_identity: &'static str,
    pub dest_ip: &'static str,
    pub dest_port: u16,
    pub protocol: FirewallProtocol,
}

pub(crate) const MOCK_CONNECTIONS: &[MockConnection] = &[
    MockConnection {
        app_name: "Firefox",
        app_identity: "desktop://firefox",
        dest_ip: "104.244.42.1",
        dest_port: 443,
        protocol: FirewallProtocol::Tcp,
    },
    MockConnection {
        app_name: "Discord",
        app_identity: "desktop://discord",
        dest_ip: "162.159.130.233",
        dest_port: 50001,
        protocol: FirewallProtocol::Udp,
    },
    MockConnection {
        app_name: "Spotify",
        app_identity: "desktop://spotify",
        dest_ip: "35.190.246.54",
        dest_port: 80,
        protocol: FirewallProtocol::Tcp,
    },
    MockConnection {
        app_name: "Chrome",
        app_identity: "desktop://chrome",
        dest_ip: "172.217.16.142",
        dest_port: 443,
        protocol: FirewallProtocol::Tcp,
    },
    MockConnection {
        app_name: "Steam",
        app_identity: "desktop://steam",
        dest_ip: "155.133.254.50",
        dest_port: 27015,
        protocol: FirewallProtocol::Udp,
    },
    MockConnection {
        app_name: "System",
        app_identity: "systemd://systemd",
        dest_ip: "1.1.1.1",
        dest_port: 53,
        protocol: FirewallProtocol::Udp,
    },
    MockConnection {
        app_name: "Ping (V4)",
        app_identity: "systemd://ping",
        dest_ip: "8.8.8.8",
        dest_port: 0,
        protocol: FirewallProtocol::Icmp,
    },
    MockConnection {
        app_name: "Ping (V6)",
        app_identity: "systemd://ping",
        dest_ip: "2606:4700:4700::1111",
        dest_port: 0,
        protocol: FirewallProtocol::Icmpv6,
    },
];
