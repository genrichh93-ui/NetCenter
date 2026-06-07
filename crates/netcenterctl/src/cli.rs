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
}

#[derive(Subcommand)]
pub enum DoctorCommand {
    /// Show host capabilities for per-application traffic enforcement
    Capabilities,
    /// Remove NetCenter traffic-control artifacts on the default interface
    CleanupNetcenter,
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
