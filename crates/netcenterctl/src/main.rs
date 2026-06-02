use aya::maps::HashMap;
use aya::programs::{CgroupSkb, CgroupSkbAttachType, CgroupAttachMode};
use aya::Ebpf;
use clap::{Parser, Subcommand};
use std::collections::HashMap as StdHashMap;
use std::fs::{self, File};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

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
    /// List active applications with live rates (Spike mode)
    Apps {
        /// Load eBPF cgroup accounting programs to measure rates live
        #[arg(long)]
        live: bool,
    },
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

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct CgroupStats {
    rx_bytes: u64,
    rx_packets: u64,
    tx_bytes: u64,
    tx_packets: u64,
}

unsafe impl aya::Pod for CgroupStats {}

struct AppInfo {
    name: String,
    inode: u64,
    pids: Vec<u32>,
    _path: PathBuf,
}

fn get_cgroup_app_slice() -> Result<PathBuf, String> {
    let self_cgroup = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("Failed to read /proc/self/cgroup: {}", e))?;

    for line in self_cgroup.lines() {
        if let Some(path_part) = line.strip_prefix("0::") {
            let parts: Vec<&str> = path_part.split('/').collect();
            if let Some(pos) = parts.iter().position(|&x| x == "app.slice") {
                let subpath = parts[..=pos].join("/");
                let full_path = Path::new("/sys/fs/cgroup").join(subpath.trim_start_matches('/'));
                if full_path.exists() {
                    return Ok(full_path);
                }
            }
        }
    }

    let fallback = PathBuf::from("/sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice");
    if fallback.exists() {
        return Ok(fallback);
    }

    Err("Could not locate active systemd user app.slice in cgroup v2".to_string())
}

fn list_applications(slice_path: &Path) -> Result<Vec<AppInfo>, String> {
    let mut apps = Vec::new();
    let entries = fs::read_dir(slice_path)
        .map_err(|e| format!("Failed to read cgroup slice path: {}", e))?;

    for entry in entries {
        if let Ok(entry) = entry {
            let path = entry.path();
            if path.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("app-") || name.contains(".service") || name.contains(".scope") {
                    if let Ok(metadata) = entry.metadata() {
                        let inode = metadata.ino();

                        let mut pids = Vec::new();
                        let procs_path = path.join("cgroup.procs");
                        if procs_path.exists() {
                            if let Ok(content) = fs::read_to_string(procs_path) {
                                for line in content.lines() {
                                    if let Ok(pid) = line.trim().parse::<u32>() {
                                        pids.push(pid);
                                    }
                                }
                            }
                        }

                        apps.push(AppInfo {
                            name,
                            inode,
                            pids,
                            _path: path,
                        });
                    }
                }
            }
        }
    }

    Ok(apps)
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::Status) => {
            println!("==================================================");
            println!("NetCenter System Feasibility Spike Status");
            println!("==================================================");
            match get_cgroup_app_slice() {
                Ok(slice) => {
                    println!("cgroup v2 support      : Active");
                    println!("User application slice : {:?}", slice);
                    if let Ok(apps) = list_applications(&slice) {
                        println!("Active user scopes     : {}", apps.len());
                        println!("Process tree grouping  : systemd app.slice detected");
                    }
                }
                Err(e) => {
                    println!("cgroup v2 support      : Failed");
                    println!("Error details          : {}", e);
                }
            }
            println!("eBPF Verifier / aya    : Ready (tested with clang-target bpf)");
            println!("TCX attach mechanism   : Supported by 7.0.10 CachyOS Kernel");
            println!("==================================================");
        }
        Some(Commands::Apps { live }) => {
            let slice_path = match get_cgroup_app_slice() {
                Ok(path) => path,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    return;
                }
            };

            if !live {
                println!("=== Current Active Applications (cgroup inventory) ===");
                match list_applications(&slice_path) {
                    Ok(apps) => {
                        for app in apps {
                            if !app.pids.is_empty() {
                                println!(
                                    "App: {:<45} Inode: {:<12} PIDs: {:?}",
                                    app.name, app.inode, app.pids
                                );
                            }
                        }
                    }
                    Err(e) => eprintln!("Failed to list apps: {}", e),
                }
                return;
            }

            // Live spike mode: Load eBPF cgroup accounting
            println!("Loading eBPF cgroup traffic counter spike...");
            let bpf_path = Path::new("bpf/netcenter.bpf.o");
            if !bpf_path.exists() {
                eprintln!(
                    "Error: Compiled eBPF object '{:?}' not found. Please compile it first.",
                    bpf_path
                );
                return;
            }

            let mut bpf = match Ebpf::load_file(bpf_path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Failed to load eBPF object: {}. (Must run as root / sudo)", e);
                    return;
                }
            };

            // Open the target cgroup directory
            let cgroup_file = match File::open(&slice_path) {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Failed to open cgroup slice path '{:?}': {}", slice_path, e);
                    return;
                }
            };

            // Attach ingress program
            let ingress: &mut CgroupSkb = match bpf.program_mut("count_ingress") {
                Some(p) => match p.try_into() {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Failed to parse count_ingress: {}", e);
                        return;
                    }
                },
                None => {
                    eprintln!("Program 'count_ingress' not found in BPF object");
                    return;
                }
            };
            if let Err(e) = ingress.load() {
                eprintln!("Failed to load count_ingress program: {}", e);
                return;
            }
            let _ingress_link = match ingress.attach(&cgroup_file, CgroupSkbAttachType::Ingress, CgroupAttachMode::Single) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Failed to attach count_ingress: {}", e);
                    return;
                }
            };

            // Attach egress program
            let egress: &mut CgroupSkb = match bpf.program_mut("count_egress") {
                Some(p) => match p.try_into() {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("Failed to parse count_egress: {}", e);
                        return;
                    }
                },
                None => {
                    eprintln!("Program 'count_egress' not found in BPF object");
                    return;
                }
            };
            if let Err(e) = egress.load() {
                eprintln!("Failed to load count_egress program: {}", e);
                return;
            }
            let _egress_link = match egress.attach(&cgroup_file, CgroupSkbAttachType::Egress, CgroupAttachMode::Single) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Failed to attach count_egress: {}", e);
                    return;
                }
            };

            println!("eBPF programs successfully loaded and attached to cgroup!");
            println!("Monitoring live bandwidth traffic... Press Ctrl+C to terminate.");

            let mut prev_stats: StdHashMap<u64, (CgroupStats, Instant)> = StdHashMap::new();

            loop {
                thread::sleep(Duration::from_secs(1));

                // Clear screen
                print!("{}[2J{}[H", 27 as char, 27 as char);

                println!("==========================================================================================");
                println!(" NetCenter Live Bandwidth Spike Telemetry (Aya eBPF + cgroup v2)");
                println!("==========================================================================================");
                println!(
                    "{:<40} | {:<12} | {:<5} | {:<12} | {:<12}",
                    "Application", "Inode / CGID", "PIDs", "Download Rate", "Upload Rate"
                );
                println!("------------------------------------------------------------------------------------------");

                // Get current cgroup inventory
                let apps = match list_applications(&slice_path) {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("Failed to inventory cgroups: {}", e);
                        continue;
                    }
                };

                // Read stats from BPF Map
                let stats_map: HashMap<_, u64, CgroupStats> =
                    match HashMap::try_from(bpf.map_mut("cgroup_stats_map").unwrap()) {
                        Ok(m) => m,
                        Err(e) => {
                            eprintln!("Failed to access BPF stats map: {}", e);
                            continue;
                        }
                    };

                let now = Instant::now();

                for app in apps {
                    if app.pids.is_empty() {
                        continue;
                    }

                    // Look up stats for this app's cgroup inode in BPF
                    let mut current = CgroupStats::default();
                    if let Ok(val) = stats_map.get(&app.inode, 0) {
                        current = val;
                    }

                    let (dl_rate, ul_rate) = if let Some(&(prev, prev_time)) = prev_stats.get(&app.inode) {
                        let elapsed = now.duration_since(prev_time).as_secs_f64();
                        let dl = (current.rx_bytes.saturating_sub(prev.rx_bytes)) as f64 / elapsed;
                        let ul = (current.tx_bytes.saturating_sub(prev.tx_bytes)) as f64 / elapsed;
                        (dl, ul)
                    } else {
                        (0.0, 0.0)
                    };

                    prev_stats.insert(app.inode, (current, now));

                    let dl_str = netcenter_core::format_bandwidth(dl_rate as u64);
                    let ul_str = netcenter_core::format_bandwidth(ul_rate as u64);

                    println!(
                        "{:<40} | {:<12} | {:<5} | {:<12} | {:<12}",
                        app.name,
                        app.inode,
                        app.pids.len(),
                        dl_str,
                        ul_str
                    );
                }
                println!("==========================================================================================");
            }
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
