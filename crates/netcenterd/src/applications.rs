use crate::application_enforcement::{
    ApplicationEnforcer, ApplicationFlowSnapshot, ApplicationSocketFlow, TransportProtocol,
};
use netcenter_core::{AppIdentity, ApplicationSnapshot, ProcessSnapshot, Rule, RuleState};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroU32;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct CollectedApplications {
    pub applications: Vec<ApplicationSnapshot>,
    pub download_flows: Vec<ApplicationFlowSnapshot>,
}

pub fn collect_application_state(
    rules: &[Rule],
    enforcer: &impl ApplicationEnforcer,
) -> Result<CollectedApplications, String> {
    collect_applications_from_proc(Path::new("/proc"), rules, enforcer)
}

fn collect_applications_from_proc(
    proc_root: &Path,
    rules: &[Rule],
    enforcer: &impl ApplicationEnforcer,
) -> Result<CollectedApplications, String> {
    let network_inodes = network_socket_inodes(proc_root);
    let socket_flows = socket_flows(proc_root);
    let socket_traffic = tcp_socket_traffic();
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
        let traffic = sockets
            .iter()
            .filter_map(|inode| socket_traffic.get(inode))
            .fold(TrafficTotals::default(), |mut totals, socket| {
                totals.upload_bytes = totals.upload_bytes.saturating_add(socket.upload_bytes);
                totals.download_bytes = totals.download_bytes.saturating_add(socket.download_bytes);
                totals
            });
        let socket_traffic = sockets
            .iter()
            .filter_map(|inode| socket_traffic.get(inode).map(|traffic| (*inode, *traffic)))
            .collect();
        let download_flows = sockets
            .iter()
            .filter_map(|inode| socket_flows.get(inode).map(|flow| (*inode, flow.clone())))
            .collect();

        let Ok(metadata) = fs::metadata(&process_path) else {
            continue;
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
            traffic,
            socket_traffic,
            download_flows,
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
                    traffic: TrafficTotals::default(),
                    accounted_socket_inodes: HashSet::new(),
                    download_flows: Vec::new(),
                    accounted_download_flow_inodes: HashSet::new(),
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
                traffic: TrafficTotals::default(),
                accounted_socket_inodes: HashSet::new(),
                download_flows: Vec::new(),
                accounted_download_flow_inodes: HashSet::new(),
            })
            .add_network_process(process);
    }

    let mut snapshots = Vec::new();
    let mut download_flows = Vec::new();
    for mut app in applications.into_values() {
        app.pids.sort_unstable();
        for flow in &app.download_flows {
            download_flows.push(ApplicationFlowSnapshot {
                identity: app.identity.clone(),
                flow: flow.clone(),
            });
        }
        let rule_evaluation = enforcer.evaluate(&app.identity, rules);
        snapshots.push(ApplicationSnapshot {
            identity: app.identity,
            display_name: app.display_name,
            icon_name: app.icon_name,
            primary_exe_path: app.primary_exe_path,
            uid: app.uid,
            cgroup_path: app.cgroup_path,
            pids: app.pids,
            upload_bytes_total: app.traffic.upload_bytes,
            download_bytes_total: app.traffic.download_bytes,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: rule_evaluation.matched_rule_ids,
            state: rule_evaluation.state,
            error_message: rule_evaluation.error_message,
            processes: app.processes,
        });
    }
    enforcer.enrich(&mut snapshots, &download_flows, rules);
    snapshots.sort_by(|left, right| {
        sort_group(left)
            .cmp(&sort_group(right))
            .then_with(|| {
                left.display_name
                    .to_lowercase()
                    .cmp(&right.display_name.to_lowercase())
            })
            .then_with(|| left.primary_exe_path.cmp(&right.primary_exe_path))
            .then_with(|| left.identity.to_string().cmp(&right.identity.to_string()))
    });
    Ok(CollectedApplications {
        applications: snapshots,
        download_flows,
    })
}

fn sort_group(application: &ApplicationSnapshot) -> u8 {
    if application.matched_rule_ids.is_empty() {
        2
    } else if application.state == RuleState::Active {
        0
    } else {
        1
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
    traffic: TrafficTotals,
    socket_traffic: Vec<(u64, TrafficTotals)>,
    download_flows: Vec<(u64, ApplicationSocketFlow)>,
}

impl NetworkProcess {
    fn to_snapshot(&self) -> ProcessSnapshot {
        ProcessSnapshot {
            pid: self.pid.get(),
            parent_pid: self.parent_pid,
            name: self.name.clone(),
            exe_path: self.exe_path_for_display.clone(),
            cgroup_path: self.cgroup_path.clone(),
            network_active: self.network_active,
            upload_bytes_total: self.traffic.upload_bytes,
            download_bytes_total: self.traffic.download_bytes,
            upload_rate_bps: 0,
            download_rate_bps: 0,
        }
    }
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

struct ApplicationAccumulator {
    identity: AppIdentity,
    display_name: String,
    icon_name: Option<String>,
    primary_exe_path: String,
    uid: u32,
    cgroup_path: String,
    pids: Vec<u32>,
    processes: Vec<ProcessSnapshot>,
    traffic: TrafficTotals,
    accounted_socket_inodes: HashSet<u64>,
    download_flows: Vec<ApplicationSocketFlow>,
    accounted_download_flow_inodes: HashSet<u64>,
}

impl ApplicationAccumulator {
    fn add_network_process(&mut self, process: &NetworkProcess) {
        self.add_network_pid(process);
        self.add_process_detail(process);
    }

    fn add_network_pid(&mut self, process: &NetworkProcess) {
        self.pids.push(process.pid.get());
        for (inode, traffic) in &process.socket_traffic {
            if self.accounted_socket_inodes.insert(*inode) {
                self.traffic.upload_bytes = self
                    .traffic
                    .upload_bytes
                    .saturating_add(traffic.upload_bytes);
                self.traffic.download_bytes = self
                    .traffic
                    .download_bytes
                    .saturating_add(traffic.download_bytes);
            }
        }
        for (inode, flow) in &process.download_flows {
            if self.accounted_download_flow_inodes.insert(*inode) {
                self.download_flows.push(flow.clone());
            }
        }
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
                traffic: TrafficTotals::default(),
                accounted_socket_inodes: HashSet::new(),
                download_flows: Vec::new(),
                accounted_download_flow_inodes: HashSet::new(),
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
                traffic: TrafficTotals::default(),
                accounted_socket_inodes: HashSet::new(),
                download_flows: Vec::new(),
                accounted_download_flow_inodes: HashSet::new(),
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

fn network_socket_inodes(proc_root: &Path) -> HashSet<u64> {
    ["tcp", "tcp6", "udp", "udp6"]
        .into_iter()
        .filter_map(|name| fs::read_to_string(proc_root.join("net").join(name)).ok())
        .flat_map(|content| parse_proc_net_socket_inodes(&content))
        .collect()
}

fn socket_flows(proc_root: &Path) -> HashMap<u64, ApplicationSocketFlow> {
    [
        ("tcp", TransportProtocol::Tcp),
        ("tcp6", TransportProtocol::Tcp),
        ("udp", TransportProtocol::Udp),
        ("udp6", TransportProtocol::Udp),
    ]
    .into_iter()
    .filter_map(|(name, protocol)| {
        fs::read_to_string(proc_root.join("net").join(name))
            .ok()
            .map(|content| (content, protocol))
    })
    .flat_map(|(content, protocol)| parse_proc_net_socket_flows(&content, protocol))
    .map(|flow| (flow.inode, flow.flow))
    .collect()
}

struct SocketFlowWithInode {
    inode: u64,
    flow: ApplicationSocketFlow,
}

fn parse_proc_net_socket_flows(
    content: &str,
    protocol: TransportProtocol,
) -> Vec<SocketFlowWithInode> {
    content
        .lines()
        .skip(1)
        .filter_map(|line| parse_proc_net_socket_flow(line, protocol))
        .collect()
}

fn parse_proc_net_socket_flow(
    line: &str,
    protocol: TransportProtocol,
) -> Option<SocketFlowWithInode> {
    let fields = line.split_whitespace().collect::<Vec<_>>();
    let local = fields.get(1)?;
    let remote = fields.get(2)?;
    let state = fields.get(3).copied().unwrap_or_default();
    let inode = fields.get(9)?.parse().ok()?;

    if protocol == TransportProtocol::Tcp && state != "01" {
        return None;
    }

    let (local_addr, local_port) = parse_proc_net_endpoint(local)?;
    let (remote_addr, remote_port) = parse_proc_net_endpoint(remote)?;
    if local_port == 0 || local_addr.is_loopback() || remote_addr.is_loopback() {
        return None;
    }
    match protocol {
        TransportProtocol::Tcp => {
            if local_addr.is_unspecified() || remote_addr.is_unspecified() || remote_port == 0 {
                return None;
            }
        }
        TransportProtocol::Udp => {
            // Unconnected UDP sockets, common with QUIC/HTTP3, have no stable peer in /proc.
            // They are still useful for download shaping when matched by local port.
            let has_wildcard_peer = remote_addr.is_unspecified() && remote_port == 0;
            let has_connected_peer = !remote_addr.is_unspecified() && remote_port != 0;
            if !has_wildcard_peer && !has_connected_peer {
                return None;
            }
        }
    }

    Some(SocketFlowWithInode {
        inode,
        flow: ApplicationSocketFlow {
            protocol,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
        },
    })
}

fn parse_proc_net_endpoint(value: &str) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = value.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    match addr_hex.len() {
        8 => {
            let raw_addr = u32::from_str_radix(addr_hex, 16).ok()?;
            Some((IpAddr::V4(Ipv4Addr::from(raw_addr.to_le_bytes())), port))
        }
        32 => Some((IpAddr::V6(parse_proc_net_ipv6_addr(addr_hex)?), port)),
        _ => None,
    }
}

fn parse_proc_net_ipv6_addr(value: &str) -> Option<Ipv6Addr> {
    if value.len() != 32 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (index, chunk) in value.as_bytes().chunks_exact(8).enumerate() {
        let chunk = std::str::from_utf8(chunk).ok()?;
        let word = u32::from_str_radix(chunk, 16).ok()?;
        bytes[index * 4..index * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    Some(Ipv6Addr::from(bytes))
}

#[derive(Clone, Copy, Default)]
struct TrafficTotals {
    upload_bytes: u64,
    download_bytes: u64,
}

fn tcp_socket_traffic() -> HashMap<u64, TrafficTotals> {
    let Ok(output) = Command::new("ss").args(["-tinpeH"]).output() else {
        return HashMap::new();
    };
    if !output.status.success() {
        return HashMap::new();
    }
    parse_ss_tcp_traffic(&String::from_utf8_lossy(&output.stdout))
}

fn parse_ss_tcp_traffic(output: &str) -> HashMap<u64, TrafficTotals> {
    let mut traffic = HashMap::new();
    let mut socket_inode = None;

    for line in output.lines() {
        if line.starts_with(char::is_whitespace) {
            let Some(inode) = socket_inode.take() else {
                continue;
            };
            traffic.insert(
                inode,
                TrafficTotals {
                    upload_bytes: parse_ss_counter(line, "bytes_sent:"),
                    download_bytes: parse_ss_counter(line, "bytes_received:"),
                },
            );
        } else if is_loopback_ss_socket(line) {
            socket_inode = None;
        } else {
            socket_inode = parse_ss_counter_optional(line, "ino:");
        }
    }

    traffic
}

fn parse_ss_counter(line: &str, prefix: &str) -> u64 {
    parse_ss_counter_optional(line, prefix).unwrap_or_default()
}

fn parse_ss_counter_optional(line: &str, prefix: &str) -> Option<u64> {
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix))
        .and_then(|value| value.parse().ok())
}

fn is_loopback_ss_socket(line: &str) -> bool {
    line.contains("127.0.0.1:") || line.contains("[::1]:")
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
    let contents = fs::read_to_string(process_path.join("cgroup")).ok()?;
    parse_cgroup_path(&contents)
}

fn parse_cgroup_path(contents: &str) -> Option<String> {
    let mut fallback = None;
    for line in contents.lines() {
        let mut fields = line.splitn(3, ':');
        let (Some(hierarchy), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if hierarchy == "0" && controllers.is_empty() {
            return Some(path.to_string());
        }
        fallback.get_or_insert_with(|| path.to_string());
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_cgroup_v2_path_over_legacy_controller_path() {
        let contents = "1:net_cls:/\n0::/user.slice/user-1000.slice/app.scope\n";

        assert_eq!(
            parse_cgroup_path(contents).as_deref(),
            Some("/user.slice/user-1000.slice/app.scope")
        );
    }

    #[test]
    fn falls_back_to_legacy_cgroup_path_without_v2_entry() {
        assert_eq!(
            parse_cgroup_path("2:cpu:/legacy.slice/app.scope\n").as_deref(),
            Some("/legacy.slice/app.scope")
        );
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
    fn parses_ipv4_tcp_socket_flow() {
        let content = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0201A8C0:9C40 710071CB:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 98765 1 0000000000000000 20 4 30 10 -1\n";

        let flows = parse_proc_net_socket_flows(content, TransportProtocol::Tcp);

        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].inode, 98765);
        assert_eq!(
            flows[0].flow,
            ApplicationSocketFlow {
                protocol: TransportProtocol::Tcp,
                local_addr: "192.168.1.2".parse().unwrap(),
                local_port: 40000,
                remote_addr: "203.113.0.113".parse().unwrap(),
                remote_port: 443,
            }
        );
    }

    #[test]
    fn parses_ipv6_tcp_socket_flow() {
        let content = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: B80D0120000000000000000002000000:9C40 B80D0120000000000000000001000000:01BB 01 00000000:00000000 00:00000000 00000000 1000 0 98765 1 0000000000000000 20 4 30 10 -1\n";

        let flows = parse_proc_net_socket_flows(content, TransportProtocol::Tcp);

        assert_eq!(flows.len(), 1);
        assert_eq!(
            flows[0].flow,
            ApplicationSocketFlow {
                protocol: TransportProtocol::Tcp,
                local_addr: "2001:db8::2".parse().unwrap(),
                local_port: 40000,
                remote_addr: "2001:db8::1".parse().unwrap(),
                remote_port: 443,
            }
        );
    }

    #[test]
    fn ignores_listening_tcp_socket_flow() {
        let content = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0201A8C0:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 98765 1 0000000000000000 20 4 30 10 -1\n";

        assert!(parse_proc_net_socket_flows(content, TransportProtocol::Tcp).is_empty());
    }

    #[test]
    fn ignores_loopback_socket_flow() {
        let content = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:87D6 0100007F:DFFF 01 00000000:00000000 00:00000000 00000000 1000 0 98765 1 0000000000000000 20 4 30 10 -1\n";

        assert!(parse_proc_net_socket_flows(content, TransportProtocol::Tcp).is_empty());
    }

    #[test]
    fn parses_connected_udp_socket_flow() {
        let content = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
   0: 0201A8C0:C350 0100A8C0:01BB 07 00000000:00000000 00:00000000 00000000 1000 0 12345 2 0000000000000000 0\n";

        let flows = parse_proc_net_socket_flows(content, TransportProtocol::Udp);

        assert_eq!(flows.len(), 1);
        assert_eq!(
            flows[0].flow,
            ApplicationSocketFlow {
                protocol: TransportProtocol::Udp,
                local_addr: "192.168.1.2".parse().unwrap(),
                local_port: 50000,
                remote_addr: "192.168.0.1".parse().unwrap(),
                remote_port: 443,
            }
        );
    }

    #[test]
    fn parses_unconnected_udp_socket_flow_by_local_port() {
        let content = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
   0: 00000000:C350 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 12345 2 0000000000000000 0\n";

        let flows = parse_proc_net_socket_flows(content, TransportProtocol::Udp);

        assert_eq!(flows.len(), 1);
        assert_eq!(
            flows[0].flow,
            ApplicationSocketFlow {
                protocol: TransportProtocol::Udp,
                local_addr: "0.0.0.0".parse().unwrap(),
                local_port: 50000,
                remote_addr: "0.0.0.0".parse().unwrap(),
                remote_port: 0,
            }
        );
    }

    #[test]
    fn ignores_unbound_udp_socket_flow() {
        let content = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n\
   0: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000 1000 0 12345 2 0000000000000000 0\n";

        assert!(parse_proc_net_socket_flows(content, TransportProtocol::Udp).is_empty());
    }

    #[test]
    fn parses_socket_symlink_target() {
        assert_eq!(parse_socket_symlink("socket:[98765]"), Some(98765));
        assert_eq!(parse_socket_symlink("anon_inode:[eventfd]"), None);
    }

    #[test]
    fn parses_tcp_socket_traffic_from_ss() {
        let output = "\
ESTAB 0 0 192.168.1.2:12345 203.0.113.1:443 uid:1000 ino:98765 sk:1 <->
\t ts bytes_sent:1234 bytes_received:5678 segs_out:1 segs_in:1\n";
        let traffic = parse_ss_tcp_traffic(output);
        let socket = traffic
            .get(&98765)
            .expect("socket traffic should be parsed");
        assert_eq!(socket.upload_bytes, 1234);
        assert_eq!(socket.download_bytes, 5678);
    }

    #[test]
    fn ignores_loopback_tcp_socket_traffic() {
        let output = "\
ESTAB 0 0 127.0.0.1:12345 127.0.0.1:54321 uid:1000 ino:98765 sk:1 <->
\t ts bytes_sent:1234 bytes_received:5678 segs_out:1 segs_in:1\n";
        assert!(parse_ss_tcp_traffic(output).is_empty());
    }

    #[test]
    fn counts_shared_socket_only_once_per_application() {
        let mut first = network_process(10, "example", "/usr/bin/example");
        first.socket_traffic = vec![(
            98765,
            TrafficTotals {
                upload_bytes: 1234,
                download_bytes: 5678,
            },
        )];
        let mut second = network_process(11, "example", "/usr/bin/example");
        second.socket_traffic = first.socket_traffic.clone();
        let mut application = ApplicationAccumulator {
            identity: AppIdentity::ProcessName("example".to_string()),
            display_name: "example".to_string(),
            icon_name: None,
            primary_exe_path: "/usr/bin/example".to_string(),
            uid: 1000,
            cgroup_path: String::new(),
            pids: Vec::new(),
            processes: Vec::new(),
            traffic: TrafficTotals::default(),
            accounted_socket_inodes: HashSet::new(),
            download_flows: Vec::new(),
            accounted_download_flow_inodes: HashSet::new(),
        };

        application.add_network_pid(&first);
        application.add_network_pid(&second);

        assert_eq!(application.traffic.upload_bytes, 1234);
        assert_eq!(application.traffic.download_bytes, 5678);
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
            traffic: TrafficTotals::default(),
            socket_traffic: Vec::new(),
            download_flows: Vec::new(),
        }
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

    fn snapshot(
        display_name: &str,
        path: &str,
        state: RuleState,
        matched_rule_ids: Vec<String>,
    ) -> ApplicationSnapshot {
        ApplicationSnapshot {
            identity: AppIdentity::DesktopId(display_name.to_string()),
            display_name: display_name.to_string(),
            icon_name: None,
            primary_exe_path: path.to_string(),
            uid: 1000,
            cgroup_path: "/user.slice/test.scope".to_string(),
            pids: vec![],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids,
            state,
            error_message: None,
            processes: vec![],
        }
    }

    #[test]
    fn sorts_active_rules_above_inactive_and_no_rules() {
        let mut apps = [
            snapshot("NoRule", "/a", RuleState::Active, vec![]),
            snapshot("PendingApp", "/c", RuleState::Pending, vec!["r".into()]),
            snapshot("ActiveApp", "/b", RuleState::Active, vec!["r".into()]),
        ];
        apps.sort_by(|a, b| {
            sort_group(a)
                .cmp(&sort_group(b))
                .then_with(|| {
                    a.display_name
                        .to_lowercase()
                        .cmp(&b.display_name.to_lowercase())
                })
                .then_with(|| a.primary_exe_path.cmp(&b.primary_exe_path))
                .then_with(|| a.identity.to_string().cmp(&b.identity.to_string()))
        });
        assert_eq!(apps[0].display_name, "ActiveApp");
        assert_eq!(apps[1].display_name, "PendingApp");
        assert_eq!(apps[2].display_name, "NoRule");
    }

    #[test]
    fn sorts_inactive_rules_above_no_rules() {
        let mut apps = [
            snapshot("NoRuleApp", "/a", RuleState::Active, vec![]),
            snapshot("StaleApp", "/c", RuleState::Stale, vec!["r".into()]),
            snapshot("FailedApp", "/b", RuleState::Failed, vec!["r".into()]),
        ];
        apps.sort_by(|a, b| {
            sort_group(a)
                .cmp(&sort_group(b))
                .then_with(|| {
                    a.display_name
                        .to_lowercase()
                        .cmp(&b.display_name.to_lowercase())
                })
                .then_with(|| a.primary_exe_path.cmp(&b.primary_exe_path))
                .then_with(|| a.identity.to_string().cmp(&b.identity.to_string()))
        });
        assert_eq!(apps[0].display_name, "FailedApp");
        assert_eq!(apps[1].display_name, "StaleApp");
        assert_eq!(apps[2].display_name, "NoRuleApp");
    }

    #[test]
    fn sorts_alphabetically_within_active_group() {
        let mut apps = [
            snapshot("Zebra", "/a", RuleState::Active, vec!["r".into()]),
            snapshot("apple", "/b", RuleState::Active, vec!["r".into()]),
            snapshot("Beta", "/c", RuleState::Active, vec!["r".into()]),
        ];
        apps.sort_by(|a, b| {
            sort_group(a)
                .cmp(&sort_group(b))
                .then_with(|| {
                    a.display_name
                        .to_lowercase()
                        .cmp(&b.display_name.to_lowercase())
                })
                .then_with(|| a.primary_exe_path.cmp(&b.primary_exe_path))
                .then_with(|| a.identity.to_string().cmp(&b.identity.to_string()))
        });
        assert_eq!(apps[0].display_name, "apple");
        assert_eq!(apps[1].display_name, "Beta");
        assert_eq!(apps[2].display_name, "Zebra");
    }

    #[test]
    fn tie_breaker_uses_path_and_identity() {
        let mut apps = [
            snapshot("App", "/b", RuleState::Active, vec!["r".into()]),
            snapshot("App", "/a", RuleState::Active, vec!["r".into()]),
        ];
        apps.sort_by(|a, b| {
            sort_group(a)
                .cmp(&sort_group(b))
                .then_with(|| {
                    a.display_name
                        .to_lowercase()
                        .cmp(&b.display_name.to_lowercase())
                })
                .then_with(|| a.primary_exe_path.cmp(&b.primary_exe_path))
                .then_with(|| a.identity.to_string().cmp(&b.identity.to_string()))
        });
        assert_eq!(apps[0].primary_exe_path, "/a");
        assert_eq!(apps[1].primary_exe_path, "/b");
    }
}
