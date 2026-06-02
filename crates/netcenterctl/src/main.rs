use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "netcenterctl")]
#[command(about = "NetCenter unprivileged/privileged CLI tool for diagnostics, tests, and control scripting.", long_about = None)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Show current daemon and connection status
    Status,
    /// List active applications with network rates
    Apps,
    /// Manage limit rules
    Rules {
        #[command(subcommand)]
        action: RulesCommands,
    },
    /// Export system diagnostics & perform checks
    Doctor,
    /// Clean up host network changes and BPF pins
    Cleanup {
        /// dry-run only
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum RulesCommands {
    /// List active rules
    List,
    /// Set a rule limit
    Set {
        /// Target application identifier, pid or 'global'
        target: String,
        /// Limit value (e.g. '1 MiB/s')
        limit: String,
        /// Direction: upload or download
        #[arg(long, default_value = "upload")]
        direction: String,
    },
    /// Clear a rule
    Clear {
        /// Rule ID to clear
        rule_id: String,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Status) => {
            println!("netcenterctl: status (not implemented yet)");
        }
        Some(Commands::Apps) => {
            println!("netcenterctl: apps (not implemented yet)");
        }
        Some(Commands::Rules { action }) => match action {
            RulesCommands::List => {
                println!("netcenterctl: rules list (not implemented yet)");
            }
            RulesCommands::Set { target, limit, direction } => {
                println!(
                    "netcenterctl: rules set target={} limit={} direction={} (not implemented yet)",
                    target, limit, direction
                );
            }
            RulesCommands::Clear { rule_id } => {
                println!("netcenterctl: rules clear rule_id={} (not implemented yet)", rule_id);
            }
        },
        Some(Commands::Doctor) => {
            println!("netcenterctl: doctor (not implemented yet)");
        }
        Some(Commands::Cleanup { dry_run }) => {
            println!("netcenterctl: cleanup dry_run={} (not implemented yet)", dry_run);
        }
        None => {
            println!("NetCenter CLI Control Utility. Use --help to list available commands.");
        }
    }
}
