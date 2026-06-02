use netcenter_core::{
    AppIdentity, ApplicationSnapshot, Direction, LimitMode, ProcessSnapshot, Rule, RuleState,
    RuleTarget,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::num::NonZeroU32;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use tokio::sync::Mutex;
use zbus::interface;
use zbus::message::Header;

const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";
const MODIFY_RULES_ACTION_ID: &str = "io.github.netcenter.modify-rules";
const DOWNLOAD_IFB: &str = "ifb-netcenter";
const DOWNLOAD_FILTER_PREF: &str = "49152";

struct DaemonState {
    rules: Vec<Rule>,
    rules_path: PathBuf,
}

impl DaemonState {
    fn load(path: PathBuf) -> Result<Self, String> {
        let rules = if path.exists() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            serde_json::from_str(&content)
                .map_err(|e| format!("failed to parse {}: {e}", path.display()))?
        } else {
            Vec::new()
        };

        Ok(Self {
            rules,
            rules_path: path,
        })
    }

    fn save(&self) -> Result<(), String> {
        let parent = self
            .rules_path
            .parent()
            .ok_or_else(|| "rules path has no parent directory".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;

        let json = serde_json::to_vec_pretty(&self.rules)
            .map_err(|e| format!("failed to serialize rules: {e}"))?;
        let temp_path = self.rules_path.with_extension("tmp");
        let mut temp = File::create(&temp_path)
            .map_err(|e| format!("failed to create {}: {e}", temp_path.display()))?;
        temp.write_all(&json)
            .map_err(|e| format!("failed to write {}: {e}", temp_path.display()))?;
        temp.sync_all()
            .map_err(|e| format!("failed to sync {}: {e}", temp_path.display()))?;
        fs::rename(&temp_path, &self.rules_path).map_err(|e| {
            format!(
                "failed to rename {} to {}: {e}",
                temp_path.display(),
                self.rules_path.display()
            )
        })?;
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| format!("failed to sync {}: {e}", parent.display()))?;
        Ok(())
    }
}

#[derive(Clone)]
struct TrafficControl {
    tc_binary: String,
    ip_binary: String,
}

impl TrafficControl {
    fn from_environment() -> Self {
        Self {
            tc_binary: std::env::var("NETCENTER_TC").unwrap_or_else(|_| "tc".to_string()),
            ip_binary: std::env::var("NETCENTER_IP").unwrap_or_else(|_| "ip".to_string()),
        }
    }

    fn apply_global_upload(&self, bytes_per_second: u64) -> Result<String, String> {
        if bytes_per_second == 0 {
            return Err("upload limit must be greater than zero".to_string());
        }
        let bits_per_second = bytes_per_second
            .checked_mul(8)
            .ok_or_else(|| "upload limit is too large".to_string())?;
        let interface = default_interface()?;
        self.run_tc(&[
            "qdisc",
            "replace",
            "dev",
            &interface,
            "root",
            "cake",
            "bandwidth",
            &format!("{bits_per_second}bit"),
        ])?;
        Ok(interface)
    }

    fn clear_global_upload(&self) -> Result<Option<String>, String> {
        let interface = default_interface()?;
        if !self.has_root_cake_qdisc(&interface)? {
            return Ok(None);
        }
        self.run_tc(&["qdisc", "del", "dev", &interface, "root"])?;
        Ok(Some(interface))
    }

    fn apply_global_download(&self, bytes_per_second: u64) -> Result<String, String> {
        if bytes_per_second == 0 {
            return Err("download limit must be greater than zero".to_string());
        }
        let bits_per_second = bytes_per_second
            .checked_mul(8)
            .ok_or_else(|| "download limit is too large".to_string())?;
        let interface = default_interface()?;

        let created_ifb = if !self.ifb_exists()? {
            if self.has_ingress_qdisc(&interface)? {
                return Err(format!(
                    "{interface} already has ingress traffic-control configuration; refusing to overwrite it"
                ));
            }
            self.run_ip(&["link", "add", DOWNLOAD_IFB, "type", "ifb"])?;
            true
        } else {
            false
        };

        let setup_result = (|| {
            if created_ifb {
                self.run_ip(&["link", "set", "dev", DOWNLOAD_IFB, "up"])?;
                self.run_tc(&[
                    "qdisc", "add", "dev", &interface, "handle", "ffff:", "ingress",
                ])?;
            }

            self.run_tc(&[
                "filter",
                "replace",
                "dev",
                &interface,
                "parent",
                "ffff:",
                "protocol",
                "all",
                "pref",
                DOWNLOAD_FILTER_PREF,
                "u32",
                "match",
                "u32",
                "0",
                "0",
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                DOWNLOAD_IFB,
            ])?;
            self.run_tc(&[
                "qdisc",
                "replace",
                "dev",
                DOWNLOAD_IFB,
                "root",
                "cake",
                "bandwidth",
                &format!("{bits_per_second}bit"),
            ])
        })();

        if let Err(error) = setup_result {
            if created_ifb {
                self.cleanup_partial_download_setup(&interface);
            }
            return Err(error);
        }
        Ok(interface)
    }

    fn clear_global_download(&self) -> Result<Option<String>, String> {
        let interface = default_interface()?;
        if !self.ifb_exists()? {
            return Ok(None);
        }

        self.run_tc(&[
            "filter",
            "del",
            "dev",
            &interface,
            "parent",
            "ffff:",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ])?;
        if !self.has_ingress_filters(&interface)? {
            self.run_tc(&["qdisc", "del", "dev", &interface, "ingress"])?;
        }
        self.run_tc(&["qdisc", "del", "dev", DOWNLOAD_IFB, "root"])?;
        self.run_ip(&["link", "del", DOWNLOAD_IFB])?;
        Ok(Some(interface))
    }

    fn has_root_cake_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = Command::new(&self.tc_binary)
            .args(["qdisc", "show", "dev", interface])
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.tc_binary))?;
        if !output.status.success() {
            return Err(command_error(&self.tc_binary, &output));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout
            .lines()
            .any(|line| line.contains("qdisc cake ") && line.contains(" root ")))
    }

    fn cleanup_partial_download_setup(&self, interface: &str) {
        let _ = self.run_tc(&[
            "filter",
            "del",
            "dev",
            interface,
            "parent",
            "ffff:",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ]);
        let _ = self.run_tc(&["qdisc", "del", "dev", interface, "ingress"]);
        let _ = self.run_ip(&["link", "del", DOWNLOAD_IFB]);
    }

    fn ifb_exists(&self) -> Result<bool, String> {
        let output = Command::new(&self.ip_binary)
            .args(["link", "show", "dev", DOWNLOAD_IFB])
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.ip_binary))?;
        Ok(output.status.success())
    }

    fn has_ingress_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = self.tc_output(&["qdisc", "show", "dev", interface])?;
        Ok(output.lines().any(|line| line.contains(" ingress ")))
    }

    fn has_ingress_filters(&self, interface: &str) -> Result<bool, String> {
        Ok(!self
            .tc_output(&["filter", "show", "dev", interface, "parent", "ffff:"])?
            .trim()
            .is_empty())
    }

    fn tc_output(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new(&self.tc_binary)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.tc_binary))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(&self.tc_binary, &output))
        }
    }

    fn run_tc(&self, args: &[&str]) -> Result<(), String> {
        self.tc_output(args).map(|_| ())
    }

    fn run_ip(&self, args: &[&str]) -> Result<(), String> {
        let output = Command::new(&self.ip_binary)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.ip_binary))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error(&self.ip_binary, &output))
        }
    }
}

fn command_error(binary: &str, output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    format!("{binary} failed: {}", stderr.trim())
}

fn default_interface() -> Result<String, String> {
    let routes = fs::read_to_string("/proc/net/route")
        .map_err(|e| format!("failed to read /proc/net/route: {e}"))?;

    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 4 && fields[1] == "00000000").then(|| fields[0].to_string())
        })
        .next()
        .ok_or_else(|| "could not find an IPv4 default route".to_string())
}

fn collect_applications() -> Result<Vec<ApplicationSnapshot>, String> {
    collect_applications_from_proc(Path::new("/proc"))
}

fn collect_applications_from_proc(proc_root: &Path) -> Result<Vec<ApplicationSnapshot>, String> {
    let network_inodes = network_socket_inodes(proc_root);
    let mut processes = Vec::new();

    for entry in fs::read_dir(proc_root)
        .map_err(|e| format!("failed to read {}: {e}", proc_root.display()))?
    {
        let entry = entry.map_err(|e| format!("failed to read process entry: {e}"))?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .and_then(NonZeroU32::new)
        else {
            continue;
        };
        let process_path = entry.path();
        let sockets = process_socket_inodes(&process_path);
        let network_active = !sockets.is_disjoint(&network_inodes);

        let metadata = match fs::metadata(&process_path) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        let exe_path = fs::read_link(process_path.join("exe")).ok();
        let exe_path_for_display = exe_path
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let exe_path_for_matching = exe_path.and_then(|path| path.canonicalize().ok());
        let command = fs::read_to_string(process_path.join("comm"))
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "Unknown process".to_string());
        let parent_pid = read_parent_pid(&process_path);

        processes.push(NetworkProcess {
            pid,
            parent_pid,
            network_active,
            exe_path_for_matching,
            exe_path_for_display,
            name: command,
            cmdline: read_cmdline(&process_path),
            uid: metadata.uid(),
            cgroup_path: read_cgroup_path(&process_path).unwrap_or_default(),
        });
    }

    let process_by_pid = processes
        .iter()
        .map(|process| (process.pid.get(), process))
        .collect::<HashMap<_, _>>();
    let mut claimed_pids = HashSet::new();
    let mut applications = BTreeMap::<String, ApplicationAccumulator>::new();

    let installed_apps = app_rummage::installed_apps();
    let mut process_app_groups = HashMap::<u32, ApplicationGroup>::new();
    for (app, app_pids) in app_rummage::running_apps(&installed_apps, processes.iter()) {
        let matched_processes = app_pids
            .iter()
            .filter_map(|pid| process_by_pid.get(&pid.get()).copied())
            .collect::<Vec<_>>();
        if matched_processes.is_empty() {
            continue;
        }

        let Some(first_process) = matched_processes
            .iter()
            .find(|process| process.network_active)
            .copied()
            .or_else(|| matched_processes.first().copied())
        else {
            continue;
        };
        let identity = AppIdentity::DesktopId(app.id.to_string());
        let key = identity.to_string();
        let primary_exe_path = app
            .exec
            .as_ref()
            .map(|exec| exec.to_string())
            .unwrap_or_else(|| first_process.exe_path_for_display.clone());

        let has_network_process = matched_processes
            .iter()
            .any(|process| process.network_active);

        for process in &matched_processes {
            process_app_groups.insert(
                process.pid.get(),
                ApplicationGroup {
                    identity: AppIdentity::DesktopId(app.id.to_string()),
                    display_name: app.name.to_string(),
                    icon_name: app.icon.as_ref().map(|icon| icon.to_string()),
                    primary_exe_path: primary_exe_path.clone(),
                },
            );
        }

        if has_network_process {
            let accumulator = applications
                .entry(key)
                .or_insert_with(|| ApplicationAccumulator {
                    identity,
                    display_name: app.name.to_string(),
                    icon_name: app.icon.as_ref().map(|icon| icon.to_string()),
                    primary_exe_path,
                    uid: first_process.uid,
                    cgroup_path: first_process.cgroup_path.clone(),
                    pids: Vec::new(),
                    processes: Vec::new(),
                });
            for process in matched_processes {
                accumulator.add_process_detail(process);
                if process.network_active {
                    claimed_pids.insert(process.pid.get());
                    accumulator.add_network_pid(process);
                }
            }
        }
    }

    group_processes_by_app_ancestor(
        &processes,
        &process_app_groups,
        &mut claimed_pids,
        &mut applications,
    );
    group_launcher_processes(&processes, &mut claimed_pids, &mut applications);

    for process in processes
        .iter()
        .filter(|process| process.network_active)
        .filter(|process| !claimed_pids.contains(&process.pid.get()))
    {
        let display_name =
            executable_name(&process.exe_path_for_display).unwrap_or_else(|| process.name.clone());
        let identity = if process.exe_path_for_display.is_empty() {
            AppIdentity::ProcessName(display_name.clone())
        } else {
            AppIdentity::ExePath(process.exe_path_for_display.clone())
        };
        let key = identity.to_string();

        applications
            .entry(key)
            .or_insert_with(|| ApplicationAccumulator {
                identity,
                display_name,
                icon_name: None,
                primary_exe_path: process.exe_path_for_display.clone(),
                uid: process.uid,
                cgroup_path: process.cgroup_path.clone(),
                pids: Vec::new(),
                processes: Vec::new(),
            })
            .add_network_process(process);
    }

    let mut snapshots: Vec<_> = applications
        .into_values()
        .map(|mut app| {
            app.pids.sort_unstable();
            ApplicationSnapshot {
                identity: app.identity,
                display_name: app.display_name,
                icon_name: app.icon_name,
                primary_exe_path: app.primary_exe_path,
                uid: app.uid,
                cgroup_path: app.cgroup_path,
                pids: app.pids,
                upload_bytes_total: 0,
                download_bytes_total: 0,
                upload_rate_bps: 0,
                download_rate_bps: 0,
                matched_rule_ids: Vec::new(),
                state: RuleState::Active,
                error_message: None,
                processes: app.processes,
            }
        })
        .collect();
    snapshots.sort_by(|left, right| {
        left.display_name
            .to_lowercase()
            .cmp(&right.display_name.to_lowercase())
            .then_with(|| left.primary_exe_path.cmp(&right.primary_exe_path))
    });
    Ok(snapshots)
}

struct ApplicationAccumulator {
    identity: AppIdentity,
    display_name: String,
    icon_name: Option<String>,
    primary_exe_path: String,
    uid: u32,
    cgroup_path: String,
    pids: Vec<u32>,
    processes: Vec<ProcessSnapshot>,
}

impl ApplicationAccumulator {
    fn add_network_process(&mut self, process: &NetworkProcess) {
        self.add_network_pid(process);
        self.add_process_detail(process);
    }

    fn add_network_pid(&mut self, process: &NetworkProcess) {
        self.pids.push(process.pid.get());
    }

    fn add_process_detail(&mut self, process: &NetworkProcess) {
        if self
            .processes
            .iter()
            .any(|snapshot| snapshot.pid == process.pid.get())
        {
            return;
        }
        self.processes.push(process.to_snapshot());
    }
}

struct NetworkProcess {
    pid: NonZeroU32,
    parent_pid: Option<u32>,
    network_active: bool,
    exe_path_for_matching: Option<PathBuf>,
    exe_path_for_display: String,
    name: String,
    cmdline: Vec<String>,
    uid: u32,
    cgroup_path: String,
}

impl NetworkProcess {
    fn to_snapshot(&self) -> ProcessSnapshot {
        ProcessSnapshot {
            pid: self.pid.get(),
            parent_pid: self.parent_pid,
            name: self.name.clone(),
            exe_path: self.exe_path_for_display.clone(),
            network_active: self.network_active,
        }
    }
}

#[derive(Clone)]
struct ApplicationGroup {
    identity: AppIdentity,
    display_name: String,
    icon_name: Option<String>,
    primary_exe_path: String,
}

fn group_processes_by_app_ancestor(
    processes: &[NetworkProcess],
    process_app_groups: &HashMap<u32, ApplicationGroup>,
    claimed_pids: &mut HashSet<u32>,
    applications: &mut BTreeMap<String, ApplicationAccumulator>,
) {
    let parent_by_pid = processes
        .iter()
        .filter_map(|process| process.parent_pid.map(|parent| (process.pid.get(), parent)))
        .collect::<HashMap<_, _>>();
    let process_by_pid = processes
        .iter()
        .map(|process| (process.pid.get(), process))
        .collect::<HashMap<_, _>>();

    let ancestor_groups = processes
        .iter()
        .filter(|process| process.network_active)
        .filter(|process| !claimed_pids.contains(&process.pid.get()))
        .filter_map(|process| {
            find_ancestor_app_group(process.pid.get(), &parent_by_pid, process_app_groups)
                .map(|(ancestor_pid, group)| (process, ancestor_pid, group))
        })
        .collect::<Vec<_>>();

    for (process, ancestor_pid, group) in ancestor_groups {
        let key = group.identity.to_string();
        let accumulator = applications
            .entry(key)
            .or_insert_with(|| ApplicationAccumulator {
                identity: group.identity,
                display_name: group.display_name,
                icon_name: group.icon_name,
                primary_exe_path: group.primary_exe_path,
                uid: process.uid,
                cgroup_path: process.cgroup_path.clone(),
                pids: Vec::new(),
                processes: Vec::new(),
            });
        for chain_process in process_chain_to_ancestor(
            process.pid.get(),
            ancestor_pid,
            &parent_by_pid,
            &process_by_pid,
        ) {
            accumulator.add_process_detail(chain_process);
        }
        accumulator.add_network_pid(process);
        claimed_pids.insert(process.pid.get());
    }
}

fn find_ancestor_app_group(
    pid: u32,
    parent_by_pid: &HashMap<u32, u32>,
    process_app_groups: &HashMap<u32, ApplicationGroup>,
) -> Option<(u32, ApplicationGroup)> {
    let mut visited = HashSet::new();
    let mut current = pid;

    while let Some(parent) = parent_by_pid.get(&current).copied() {
        if !visited.insert(parent) {
            return None;
        }
        if let Some(group) = process_app_groups.get(&parent) {
            return Some((parent, group.clone()));
        }
        current = parent;
    }

    None
}

fn process_chain_to_ancestor<'a>(
    descendant_pid: u32,
    ancestor_pid: u32,
    parent_by_pid: &HashMap<u32, u32>,
    process_by_pid: &HashMap<u32, &'a NetworkProcess>,
) -> Vec<&'a NetworkProcess> {
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut current = descendant_pid;

    loop {
        if !visited.insert(current) {
            return Vec::new();
        }
        let Some(process) = process_by_pid.get(&current).copied() else {
            return Vec::new();
        };
        chain.push(process);
        if current == ancestor_pid {
            chain.reverse();
            return chain;
        }
        let Some(parent) = parent_by_pid.get(&current).copied() else {
            return Vec::new();
        };
        current = parent;
    }
}

fn group_launcher_processes(
    processes: &[NetworkProcess],
    claimed_pids: &mut HashSet<u32>,
    applications: &mut BTreeMap<String, ApplicationAccumulator>,
) {
    let launchers = processes
        .iter()
        .filter(|process| process.network_active)
        .filter(|process| !claimed_pids.contains(&process.pid.get()))
        .filter_map(|process| launcher_group(process).map(|group| (process, group)))
        .collect::<Vec<_>>();

    for (process, group) in launchers {
        let key = group.identity.to_string();
        applications
            .entry(key)
            .or_insert_with(|| ApplicationAccumulator {
                identity: group.identity,
                display_name: group.display_name,
                icon_name: group.icon_name,
                primary_exe_path: process.exe_path_for_display.clone(),
                uid: process.uid,
                cgroup_path: process.cgroup_path.clone(),
                pids: Vec::new(),
                processes: Vec::new(),
            })
            .add_network_process(process);
        claimed_pids.insert(process.pid.get());
    }
}

struct LauncherGroup {
    identity: AppIdentity,
    display_name: String,
    icon_name: Option<String>,
}

fn launcher_group(process: &NetworkProcess) -> Option<LauncherGroup> {
    if is_steam_process(process) {
        return Some(LauncherGroup {
            identity: AppIdentity::ProcessName("steam".to_string()),
            display_name: "Steam".to_string(),
            icon_name: Some("steam".to_string()),
        });
    }
    None
}

fn is_steam_process(process: &NetworkProcess) -> bool {
    let executable_name = executable_name(&process.exe_path_for_display).unwrap_or_default();
    matches!(executable_name.as_str(), "steam" | "steamwebhelper")
        || process
            .exe_path_for_display
            .contains("/.local/share/Steam/")
        || process.exe_path_for_display.contains("/.steam/")
}

impl app_rummage::Process for NetworkProcess {
    fn pid(&self) -> NonZeroU32 {
        self.pid
    }

    fn executable_path(&self) -> Option<PathBuf> {
        self.exe_path_for_matching.clone()
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn cmdline(&self) -> &[String] {
        &self.cmdline
    }
}

fn network_socket_inodes(proc_root: &Path) -> HashSet<u64> {
    ["tcp", "tcp6", "udp", "udp6"]
        .into_iter()
        .filter_map(|name| fs::read_to_string(proc_root.join("net").join(name)).ok())
        .flat_map(|content| parse_proc_net_socket_inodes(&content))
        .collect()
}

fn parse_proc_net_socket_inodes(content: &str) -> HashSet<u64> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().nth(9))
        .filter_map(|inode| inode.parse::<u64>().ok())
        .collect()
}

fn process_socket_inodes(process_path: &Path) -> HashSet<u64> {
    let Ok(entries) = fs::read_dir(process_path.join("fd")) else {
        return HashSet::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| fs::read_link(entry.path()).ok())
        .filter_map(|target| parse_socket_symlink(&target.to_string_lossy()))
        .collect()
}

fn parse_socket_symlink(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")
        .and_then(|value| value.strip_suffix(']'))
        .and_then(|value| value.parse::<u64>().ok())
}

fn executable_name(exe_path: &str) -> Option<String> {
    Path::new(exe_path)
        .file_name()
        .and_then(|name| name.to_str())
        .map(ToOwned::to_owned)
        .filter(|name| !name.is_empty())
}

fn read_cmdline(process_path: &Path) -> Vec<String> {
    fs::read(process_path.join("cmdline"))
        .ok()
        .map(|content| {
            content
                .split(|byte| *byte == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

fn read_parent_pid(process_path: &Path) -> Option<u32> {
    let stat = fs::read_to_string(process_path.join("stat")).ok()?;
    parse_parent_pid_from_stat(&stat)
}

fn parse_parent_pid_from_stat(stat: &str) -> Option<u32> {
    let close_paren = stat.rfind(')')?;
    stat.get(close_paren + 1..)?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn read_cgroup_path(process_path: &Path) -> Option<String> {
    fs::read_to_string(process_path.join("cgroup"))
        .ok()?
        .lines()
        .find_map(|line| line.splitn(3, ':').nth(2).map(ToOwned::to_owned))
}

fn validate_global_rule(rule: &Rule) -> Result<u64, String> {
    let expected_id = match rule.direction {
        Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
        Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
    };
    if rule.id != expected_id {
        return Err(format!("rule direction requires id '{expected_id}'"));
    }
    if rule.target != RuleTarget::Global {
        return Err("only global rules are supported by the current prototype".to_string());
    }
    if !rule.enabled {
        return Err("disabled rules are not supported; remove the rule instead".to_string());
    }
    match rule.limit {
        LimitMode::Rate {
            bytes_per_second, ..
        } if bytes_per_second > 0 => Ok(bytes_per_second),
        LimitMode::Rate { .. } => Err("limit must be greater than zero".to_string()),
        LimitMode::Unlimited => Err("remove the rule to disable the limit".to_string()),
    }
}

fn authorize_rule_change(header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
    let sender = header
        .sender()
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("D-Bus caller is unknown".to_string()))?;
    let output = Command::new("pkcheck")
        .args([
            "--action-id",
            MODIFY_RULES_ACTION_ID,
            "--system-bus-name",
            sender.as_str(),
            "--allow-user-interaction",
        ])
        .output()
        .map_err(|e| zbus::fdo::Error::Failed(format!("failed to run pkcheck: {e}")))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(zbus::fdo::Error::AccessDenied(format!(
            "authorization denied: {}",
            stderr.trim()
        )))
    }
}

struct NetCenterManager {
    state: Arc<Mutex<DaemonState>>,
    traffic_control: TrafficControl,
}

#[interface(name = "io.github.netcenter.NetCenter1.Manager")]
impl NetCenterManager {
    async fn get_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    async fn get_rules(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        serde_json::to_string(&state.rules)
            .map_err(|e| zbus::fdo::Error::Failed(format!("failed to serialize rules: {e}")))
    }

    async fn get_default_interface(&self) -> Result<String, zbus::fdo::Error> {
        default_interface().map_err(zbus::fdo::Error::Failed)
    }

    async fn get_applications(&self) -> Result<String, zbus::fdo::Error> {
        let applications = collect_applications().map_err(zbus::fdo::Error::Failed)?;
        serde_json::to_string(&applications)
            .map_err(|e| zbus::fdo::Error::Failed(format!("failed to serialize applications: {e}")))
    }

    async fn set_rule(
        &self,
        rule_json: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_rule_change(&header)?;
        let rule: Rule = serde_json::from_str(&rule_json)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("invalid rule format: {e}")))?;
        let bytes_per_second =
            validate_global_rule(&rule).map_err(zbus::fdo::Error::InvalidArgs)?;
        let direction = rule.direction;

        let mut state = self.state.lock().await;
        let previous_rules = state.rules.clone();
        state.rules.retain(|existing| existing.id != rule.id);
        state.rules.push(rule);
        state.save().map_err(zbus::fdo::Error::Failed)?;

        let apply_result = match direction {
            Direction::Upload => self.traffic_control.apply_global_upload(bytes_per_second),
            Direction::Download => self.traffic_control.apply_global_download(bytes_per_second),
        };
        let interface = match apply_result {
            Ok(interface) => interface,
            Err(error) => {
                state.rules = previous_rules;
                state.save().map_err(|rollback_error| {
                    zbus::fdo::Error::Failed(format!(
                        "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                    ))
                })?;
                return Err(zbus::fdo::Error::Failed(error));
            }
        };

        println!("netcenterd: applied global {direction} limit on {interface}");
        Ok(true)
    }

    async fn remove_rule(
        &self,
        rule_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_rule_change(&header)?;
        if rule_id != GLOBAL_UPLOAD_RULE_ID && rule_id != GLOBAL_DOWNLOAD_RULE_ID {
            return Err(zbus::fdo::Error::InvalidArgs(format!(
                "unsupported rule id '{rule_id}'"
            )));
        }

        let mut state = self.state.lock().await;
        let Some(position) = state.rules.iter().position(|rule| rule.id == rule_id) else {
            return Ok(false);
        };

        let removed_rule = state.rules.remove(position);
        state.save().map_err(zbus::fdo::Error::Failed)?;

        let clear_result = match removed_rule.direction {
            Direction::Upload => self.traffic_control.clear_global_upload(),
            Direction::Download => self.traffic_control.clear_global_download(),
        };
        let cleared_interface = match clear_result {
            Ok(interface) => interface,
            Err(error) => {
                state.rules.push(removed_rule);
                state.save().map_err(|rollback_error| {
                    zbus::fdo::Error::Failed(format!(
                        "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                    ))
                })?;
                return Err(zbus::fdo::Error::Failed(error));
            }
        };

        if let Some(interface) = cleared_interface {
            println!(
                "netcenterd: removed global {} limit from {interface}",
                removed_rule.direction
            );
        } else {
            println!(
                "netcenterd: removed stored {} rule; no managed qdisc was present",
                removed_rule.direction
            );
        }
        Ok(true)
    }
}

fn state_path() -> PathBuf {
    std::env::var_os("NETCENTER_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/netcenter"))
        .join("rules.json")
}

fn reapply_persisted_rules(state: &DaemonState, tc: &TrafficControl) -> Result<(), String> {
    for rule in &state.rules {
        let bytes_per_second = validate_global_rule(rule)?;
        let interface = match rule.direction {
            Direction::Upload => tc.apply_global_upload(bytes_per_second)?,
            Direction::Download => tc.apply_global_download(bytes_per_second)?,
        };
        println!(
            "netcenterd: restored global {} limit on {interface}",
            rule.direction
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "netcenterd must run as root. Install the development D-Bus policy and \
             start the daemon with sudo. See the Development section in README.md."
                .into(),
        );
    }

    let state = Arc::new(Mutex::new(DaemonState::load(state_path())?));
    let traffic_control = TrafficControl::from_environment();
    {
        let state_guard = state.lock().await;
        reapply_persisted_rules(&state_guard, &traffic_control)?;
    }

    let manager = NetCenterManager {
        state,
        traffic_control,
    };
    let _connection = zbus::connection::Builder::system()?
        .name("io.github.netcenter.NetCenter1")?
        .serve_at("/io/github/netcenter/NetCenter1", manager)?
        .build()
        .await?;

    println!("netcenterd: registered D-Bus interface on the system bus");
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn global_rule(direction: Direction, bytes_per_second: u64) -> Rule {
        Rule {
            id: match direction {
                Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
                Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
            }
            .to_string(),
            target: RuleTarget::Global,
            direction,
            limit: LimitMode::Rate {
                bytes_per_second,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }
    }

    #[test]
    fn accepts_global_upload_rule() {
        assert_eq!(
            validate_global_rule(&global_rule(Direction::Upload, 1024)).unwrap(),
            1024
        );
    }

    #[test]
    fn accepts_global_download_rule() {
        assert_eq!(
            validate_global_rule(&global_rule(Direction::Download, 1024)).unwrap(),
            1024
        );
    }

    #[test]
    fn rejects_zero_rate() {
        assert!(validate_global_rule(&global_rule(Direction::Upload, 0)).is_err());
    }

    #[test]
    fn parses_proc_net_socket_inodes() {
        let content = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000   102        0 12345 1 0000000000000000 100 0 0 10 0\n";
        let inodes = parse_proc_net_socket_inodes(content);
        assert!(inodes.contains(&12345));
    }

    #[test]
    fn parses_socket_symlink_target() {
        assert_eq!(parse_socket_symlink("socket:[98765]"), Some(98765));
        assert_eq!(parse_socket_symlink("anon_inode:[eventfd]"), None);
    }

    #[test]
    fn reads_null_separated_cmdline() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-cmdline-test-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        fs::write(temp_dir.join("cmdline"), b"steam\0-gamepadui\0").unwrap();

        assert_eq!(read_cmdline(&temp_dir), vec!["steam", "-gamepadui"]);

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn parses_parent_pid_from_proc_stat() {
        assert_eq!(
            parse_parent_pid_from_stat("308924 (codex) S 308917 1 2"),
            Some(308917)
        );
        assert_eq!(
            parse_parent_pid_from_stat("42 (name with ) paren) S 7 1 2"),
            Some(7)
        );
    }

    #[test]
    fn groups_network_child_under_desktop_app_ancestor() {
        let konsole = process_with_parent(10, None, false, "konsole", "/usr/bin/konsole");
        let fish = process_with_parent(11, Some(10), false, "fish", "/bin/fish");
        let node = process_with_parent(12, Some(11), false, "node", "/usr/bin/node");
        let codex = process_with_parent(13, Some(12), true, "codex", "/usr/bin/codex");
        let processes = vec![konsole, fish, node, codex];
        let process_app_groups = HashMap::from([(
            10,
            ApplicationGroup {
                identity: AppIdentity::DesktopId("org.kde.konsole".to_string()),
                display_name: "Konsole".to_string(),
                icon_name: Some("org.kde.konsole".to_string()),
                primary_exe_path: "/usr/bin/konsole".to_string(),
            },
        )]);
        let mut claimed = HashSet::from([10]);
        let mut applications = BTreeMap::new();

        group_processes_by_app_ancestor(
            &processes,
            &process_app_groups,
            &mut claimed,
            &mut applications,
        );

        let group = applications
            .get("desktop://org.kde.konsole")
            .expect("descendant process should be grouped under Konsole");
        assert_eq!(group.display_name, "Konsole");
        assert_eq!(group.pids, vec![13]);
        assert_eq!(
            group
                .processes
                .iter()
                .map(|process| process.name.as_str())
                .collect::<Vec<_>>(),
            vec!["konsole", "fish", "node", "codex"]
        );
        assert_eq!(
            group
                .processes
                .iter()
                .map(|process| process.network_active)
                .collect::<Vec<_>>(),
            vec![false, false, false, true]
        );
    }

    #[test]
    fn detects_steam_launcher_processes() {
        let process = network_process(
            42,
            "steamwebhelper",
            "/home/user/.local/share/Steam/ubuntu12_64/steamwebhelper",
        );

        let group = launcher_group(&process).expect("steam helper should be grouped");
        assert_eq!(group.display_name, "Steam");
        assert_eq!(
            group.identity,
            AppIdentity::ProcessName("steam".to_string())
        );
    }

    #[test]
    fn groups_unclaimed_steam_processes() {
        let steam = network_process(
            42,
            "steam",
            "/home/user/.local/share/Steam/ubuntu12_32/steam",
        );
        let chrome = network_process(43, "chrome", "/usr/bin/google-chrome-stable");
        let processes = vec![steam, chrome];
        let mut claimed = HashSet::from([43]);
        let mut applications = BTreeMap::new();

        group_launcher_processes(&processes, &mut claimed, &mut applications);

        let group = applications
            .get("proc:steam")
            .expect("steam group should be present");
        assert_eq!(group.display_name, "Steam");
        assert_eq!(group.pids, vec![42]);
        assert!(claimed.contains(&42));
        assert!(claimed.contains(&43));
    }

    fn network_process(pid: u32, name: &str, exe_path: &str) -> NetworkProcess {
        process_with_parent(pid, None, true, name, exe_path)
    }

    fn process_with_parent(
        pid: u32,
        parent_pid: Option<u32>,
        network_active: bool,
        name: &str,
        exe_path: &str,
    ) -> NetworkProcess {
        NetworkProcess {
            pid: NonZeroU32::new(pid).unwrap(),
            parent_pid,
            network_active,
            exe_path_for_matching: Some(PathBuf::from(exe_path)),
            exe_path_for_display: exe_path.to_string(),
            name: name.to_string(),
            cmdline: vec![name.to_string()],
            uid: 1000,
            cgroup_path: "/user.slice/user-1000.slice/app.slice".to_string(),
        }
    }

    #[test]
    fn invokes_tc_for_global_upload() {
        let temp_dir = std::env::temp_dir().join(format!("netcenter-test-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let script_path = temp_dir.join("fake-tc");
        let args_path = temp_dir.join("args");
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\n",
                args_path.display()
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&script_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).unwrap();

        let tc = TrafficControl {
            tc_binary: script_path.to_string_lossy().into_owned(),
            ip_binary: "ip".to_string(),
        };
        let interface = tc.apply_global_upload(1024).unwrap();
        let args = fs::read_to_string(&args_path).unwrap();
        assert_eq!(
            args.trim(),
            format!("qdisc replace dev {interface} root cake bandwidth 8192bit")
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn invokes_ifb_setup_for_global_download() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-download-test-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        fs::write(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                tc_args.display()
            ),
        )
        .unwrap();
        fs::write(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$1 $2 $3 $4\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB
            ),
        )
        .unwrap();
        for path in [&tc_script, &ip_script] {
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).unwrap();
        }

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
        };
        let interface = tc.apply_global_download(1024).unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();

        assert!(ip_log.contains(&format!("link add {DOWNLOAD_IFB} type ifb")));
        assert!(ip_log.contains(&format!("link set dev {DOWNLOAD_IFB} up")));
        assert!(tc_log.contains(&format!("qdisc add dev {interface} handle ffff: ingress")));
        assert!(tc_log.contains(&format!(
            "filter replace dev {interface} parent ffff: protocol all pref {DOWNLOAD_FILTER_PREF} u32 match u32 0 0 action mirred egress redirect dev {DOWNLOAD_IFB}"
        )));
        assert!(tc_log.contains(&format!(
            "qdisc replace dev {DOWNLOAD_IFB} root cake bandwidth 8192bit"
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }
}
