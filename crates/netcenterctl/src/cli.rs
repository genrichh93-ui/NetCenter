use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "netcenterctl")]
#[command(about = "CLI for the NetCenter bandwidth-control prototype")]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Show daemon connectivity and the active default interface
    Status,
    /// List applications with active network sockets
    Applications,
    /// Manage the currently supported global traffic rules
    Rules {
        #[command(subcommand)]
        action: RulesCommand,
    },
    /// Show relevant host networking diagnostics
    Doctor {
        /// Include raw nft/tc/ip diagnostic output
        #[arg(short, long)]
        verbose: bool,
        #[command(subcommand)]
        action: Option<DoctorCommand>,
    },
    /// Manage persisted firewall rules
    Firewall {
        #[command(subcommand)]
        action: FirewallCommand,
    },
}

#[derive(Subcommand)]
pub enum DoctorCommand {
    /// Show host capabilities for per-application traffic enforcement
    Capabilities,
    /// Remove NetCenter traffic-control artifacts on the default interface
    CleanupNetcenter,
    /// Remove all NetCenter firewall artifacts (nftables table, stale pins).
    /// The eBPF hooks use unpinned links and die with netcenterd.
    EmergencyFlush,
}

#[derive(Subcommand)]
pub enum RulesCommand {
    /// List stored rules
    List,
    /// Apply and persist a global upload limit
    SetGlobalUpload {
        /// Limit such as '1 MiB/s' or '8 Mbit/s'
        limit: String,
    },
    /// Remove the global upload limit
    ClearGlobalUpload,
    /// Apply and persist an experimental global download limit
    SetGlobalDownload {
        /// Limit such as '25 Mbit/s'
        limit: String,
    },
    /// Remove the experimental global download limit
    ClearGlobalDownload,
}

#[derive(Subcommand)]
pub enum FirewallCommand {
    /// List persisted firewall rules
    List,
    /// Show firewall enforcement status
    Status,
    /// Show recent firewall rule-match events
    Events {
        /// Include unaggregated internal eBPF mechanism events and Unix timestamps
        #[arg(long)]
        raw: bool,
    },
    /// Show or set the firewall backend (auto, bpf, nftables)
    Backend {
        /// Omit to show the current mode
        mode: Option<String>,
    },
    /// Enable firewall enforcement (applies persisted rules via nftables)
    EnableEnforcement,
    /// Disable firewall enforcement (removes NetCenter's nftables firewall table)
    DisableEnforcement,
    /// Add or replace a firewall rule
    Add {
        /// Target identity. Use 'global' or an AppIdentity such as desktop://firefox.
        #[arg(long, default_value = "global")]
        target: String,
        /// Resolve an app by current display name or AppIdentity.
        #[arg(long)]
        app: Option<String>,
        /// Rule action: block or allow
        #[arg(long, default_value = "block")]
        action: String,
        /// Direction: outbound, inbound, or both
        #[arg(long, default_value = "outbound")]
        direction: String,
        /// Protocol: tcp, udp, both, icmp, icmpv6, or any
        #[arg(long, default_value = "tcp")]
        protocol: String,
        /// Host, IP, or CIDR. Empty means any endpoint.
        #[arg(long = "host", alias = "endpoint", default_value = "")]
        host: String,
        /// Port or port range. Only valid for TCP, UDP, or TCP/UDP.
        #[arg(long, default_value = "")]
        port: String,
        /// Optional description stored with the rule
        #[arg(long)]
        description: Option<String>,
        /// Rule priority
        #[arg(long, default_value_t = 100)]
        priority: u32,
    },
    /// Remove a firewall rule
    Remove {
        /// Rule ID
        rule_id: String,
    },
    /// Enable a firewall rule
    Enable {
        /// Rule ID
        rule_id: String,
    },
    /// Disable a firewall rule
    Disable {
        /// Rule ID
        rule_id: String,
    },
    /// Preview persisted rules and daemon-computed status without mutating state
    Preview,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_firewall_add_command() {
        let cli = Cli::parse_from([
            "netcenterctl",
            "firewall",
            "add",
            "--app",
            "Google Chrome",
            "--action",
            "block",
            "--protocol",
            "udp",
            "--host",
            "8.8.8.8",
            "--port",
            "53",
        ]);

        let Commands::Firewall {
            action:
                FirewallCommand::Add {
                    app,
                    action,
                    protocol,
                    host,
                    port,
                    ..
                },
        } = cli.command
        else {
            panic!("expected firewall add command");
        };

        assert_eq!(app.as_deref(), Some("Google Chrome"));
        assert_eq!(action, "block");
        assert_eq!(protocol, "udp");
        assert_eq!(host, "8.8.8.8");
        assert_eq!(port, "53");
    }

    #[test]
    fn parses_firewall_status_command() {
        let cli = Cli::parse_from(["netcenterctl", "firewall", "status"]);

        assert!(matches!(
            cli.command,
            Commands::Firewall {
                action: FirewallCommand::Status
            }
        ));

        for (args, expected) in [
            (
                vec!["enable-enforcement"],
                FirewallCommand::EnableEnforcement,
            ),
            (
                vec!["disable-enforcement"],
                FirewallCommand::DisableEnforcement,
            ),
        ] {
            let cli = Cli::parse_from(
                ["netcenterctl", "firewall"]
                    .iter()
                    .chain(args.iter())
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            assert!(matches!(
                cli.command,
                Commands::Firewall { action } if std::mem::discriminant(&action) == std::mem::discriminant(&expected)
            ));
        }
    }

    #[test]
    fn parses_firewall_events_raw_flag() {
        let cli = Cli::parse_from(["netcenterctl", "firewall", "events", "--raw"]);

        assert!(matches!(
            cli.command,
            Commands::Firewall {
                action: FirewallCommand::Events { raw: true }
            }
        ));
    }
}
