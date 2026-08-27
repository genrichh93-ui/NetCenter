//! eBPF socket-layer firewall enforcement (M1).
//!
//! Loads `netcenter_firewall.bpf.o` via aya and attaches the
//! cgroup and TC hooks with **unpinned** links (ADR-8): on modern kernels the
//! daemon owns TCX file descriptors, so a crash detaches every hook
//! immediately (fail-open). Dropping [`FirewallBpfEnforcer`] detaches as well.

use aya::maps::{Array, HashMap as AyaHashMap, LpmTrie};
use aya::programs::Link;
use aya::programs::tc::SchedClassifierLinkId;
use aya::programs::tc::TcAttachOptions;
use aya::programs::{
    CgroupAttachMode, CgroupSockAddr, CgroupSockAddrAttachType, LinkOrder, SchedClassifier,
    TcAttachType,
};
use netcenter_core::{
    ApplicationSnapshot, FirewallEndpoint, FirewallPortSpec, FirewallRule, FirewallTarget,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

pub const FIREWALL_OBJECT_NAME: &str = "netcenter_firewall.bpf.o";
const CONNECT4_PROGRAM: &str = "firewall_connect4";
const CONNECT6_PROGRAM: &str = "firewall_connect6";
const SENDMSG4_PROGRAM: &str = "firewall_sendmsg4";
const SENDMSG6_PROGRAM: &str = "firewall_sendmsg6";
const SNI_FILTER_PROGRAM: &str = "firewall_sni_filter";
const CONFIG_MAP: &str = "firewall_config_map";
const L4_RULES_MAP: &str = "firewall_l4_rules_map";
const DOMAIN_RULES_MAP: &str = "domain_rules_map";
const DOMAIN_SCOPE_MAP: &str = "domain_scope_map";
const DOMAIN_CGROUP_BYTES: usize = 8;
const DOMAIN_NAME_BYTES: usize = 128;
const DOMAIN_KEY_DATA_SIZE: usize = DOMAIN_CGROUP_BYTES + DOMAIN_NAME_BYTES;
const GLOBAL_CGROUP_ID: u64 = 0;
pub const FAMILY_INET: u8 = 2;
pub const FAMILY_INET6: u8 = 10;
const VERDICT_BLOCK: u8 = 0;
const KEY_SIZE: usize = 32;
const VALUE_SIZE: usize = 8;

/// One L3/L4 rule entry as encoded into `firewall_l4_rules_map`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FirewallL4Entry {
    pub cgroup_id: u64,
    pub family: u8,
    pub addr: [u8; 16],
    pub port: u16, // host order, 0 = any
    pub rule_id: u32,
    pub block: bool,
    pub strict: bool,
}

/// Encodes an entry into the wire format of `struct firewall_l4_key`.
/// Layout (little endian): cgroup_id u64, addr[16], port u16, family u8, pad 5.
pub fn l4_key_bytes(entry: &FirewallL4Entry) -> [u8; KEY_SIZE] {
    let mut key = [0u8; KEY_SIZE];
    key[0..8].copy_from_slice(&entry.cgroup_id.to_le_bytes());
    key[8..24].copy_from_slice(&entry.addr);
    key[24..26].copy_from_slice(&entry.port.to_le_bytes());
    key[26] = entry.family;
    key
}

/// Encodes `struct firewall_rule_verdict` (rule_id, action, flags).
pub fn verdict_bytes(entry: &FirewallL4Entry) -> [u8; VALUE_SIZE] {
    let mut value = [0u8; VALUE_SIZE];
    value[0..4].copy_from_slice(&entry.rule_id.to_le_bytes());
    value[4] = if entry.block { VERDICT_BLOCK } else { 1 };
    value[5] = u8::from(entry.strict);
    value
}

/// True when any enabled rule targets a hostname. While set, the BPF layer
/// drops QUIC (UDP/443) so browsers fall back to inspectable TCP (ADR-1).
pub fn domain_rules_active(rules: &[FirewallRule]) -> bool {
    rules
        .iter()
        .any(|rule| rule.enabled && matches!(rule.endpoint, FirewallEndpoint::Hostname(_)))
}

fn endpoint_ip(rule: &FirewallRule) -> Option<IpAddr> {
    match &rule.endpoint {
        FirewallEndpoint::Ip(ip) => Some(*ip),
        _ => None,
    }
}

fn port_variants(rule: &FirewallRule) -> Vec<u16> {
    match rule.port {
        FirewallPortSpec::Any => vec![0],
        FirewallPortSpec::Single(port) => vec![port, 0],
        FirewallPortSpec::Range { start, end } => {
            let mut ports: Vec<u16> = (start..=end).collect();
            ports.push(0);
            ports
        }
    }
}

/// Resolves the cgroup id for a cgroup path. On cgroup v2 the inode number
/// of the cgroup directory is the id used by `bpf_get_current_cgroup_id`
/// (same mechanism as the limiter's eBPF backend).
pub fn cgroup_id_for_path(cgroup_root: &Path, cgroup_path: &str) -> Result<u64, String> {
    let normalized = cgroup_path.trim().trim_start_matches('/');
    if normalized.is_empty() {
        return Err("application cgroup path is empty".to_string());
    }
    let absolute = cgroup_root.join(normalized);
    let metadata =
        std::fs::metadata(&absolute).map_err(|e| format!("{}: {e}", absolute.display()))?;
    Ok(metadata.ino())
}

/// Builds the L4 map entries for IP-based rules. Hostname/CIDR rules are
/// intentionally skipped here: hostnames are enforced via the domain trie
/// (M2) and CIDRs via LPM (M2) — the nftables backend covers them until then.
pub fn build_l4_entries(
    rules: &[FirewallRule],
    apps: &[ApplicationSnapshot],
    cgroup_root: &Path,
    handles: &HashMap<String, u32>,
    strict_targets: &HashSet<String>,
) -> Vec<FirewallL4Entry> {
    let mut entries = Vec::new();
    for rule in rules {
        if !rule.enabled || rule.action != netcenter_core::FirewallAction::Block {
            continue;
        }
        let Some(ip) = endpoint_ip(rule) else {
            continue;
        };
        let (family, mut addr) = match ip {
            IpAddr::V4(v4) => (FAMILY_INET, {
                let mut addr = [0u8; 16];
                addr[..4].copy_from_slice(&v4.octets());
                addr
            }),
            IpAddr::V6(v6) => (FAMILY_INET6, v6.octets()),
        };
        let cgroup_ids: Vec<u64> = match &rule.target {
            FirewallTarget::Global => vec![GLOBAL_CGROUP_ID],
            FirewallTarget::Application(identity) => apps
                .iter()
                .filter(|app| &app.identity == identity)
                .filter_map(|app| cgroup_id_for_path(cgroup_root, &app.cgroup_path).ok())
                .collect(),
        };
        let rule_id = handles
            .get(&rule.id)
            .copied()
            .unwrap_or_else(|| rule_bpf_handle(rule));
        let strict = strict_targets.contains(&rule.target.to_string());
        for cgroup_id in cgroup_ids {
            for port in port_variants(rule) {
                entries.push(FirewallL4Entry {
                    cgroup_id,
                    family,
                    addr,
                    port,
                    rule_id,
                    block: true,
                    strict,
                });
                let _ = &mut addr;
            }
        }
        let _ = family;
    }
    entries.sort();
    entries.dedup();
    entries
}

/// Expands stored hostname resolutions into ordinary IP rules for the
/// connect hooks. The domain trie/SNI hook remains authoritative for TLS;
/// these entries additionally cover non-TLS traffic and connections whose
/// destination was resolved before the first ClientHello is observed.
pub fn build_l4_entries_with_resolutions(
    rules: &[FirewallRule],
    resolutions: &HashMap<String, crate::firewall::hostname_refresh::HostnameResolutionRecord>,
    apps: &[ApplicationSnapshot],
    cgroup_root: &Path,
    handles: &HashMap<String, u32>,
    strict_targets: &HashSet<String>,
) -> Vec<FirewallL4Entry> {
    let mut expanded = Vec::new();
    for rule in rules {
        let FirewallEndpoint::Hostname(hostname) = &rule.endpoint else {
            expanded.push(rule.clone());
            continue;
        };
        let Some(resolution) = resolutions.get(hostname) else {
            continue;
        };
        for address in &resolution.addresses {
            let mut resolved = rule.clone();
            resolved.endpoint = FirewallEndpoint::Ip(*address);
            expanded.push(resolved);
        }
    }
    build_l4_entries(&expanded, apps, cgroup_root, handles, strict_targets)
}

/// One domain trie entry (exact or wildcard suffix rule).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainEntry {
    pub cgroup_id: u64,
    pub key: Vec<u8>,
    pub prefix_len_bits: u32,
    pub rule_id: u32,
    pub strict: bool,
}

/// Builds the domain trie entries for enabled hostname block rules.
/// Hostnames starting with `*.` become suffix (wildcard) rules.
pub fn build_domain_entries(
    rules: &[FirewallRule],
    apps: &[ApplicationSnapshot],
    cgroup_root: &Path,
    handles: &HashMap<String, u32>,
    strict_targets: &HashSet<String>,
) -> Vec<DomainEntry> {
    let mut entries = Vec::new();
    for rule in rules {
        if !rule.enabled || rule.action != netcenter_core::FirewallAction::Block {
            continue;
        }
        let FirewallEndpoint::Hostname(hostname) = &rule.endpoint else {
            continue;
        };
        let wildcard = hostname.starts_with("*.");
        let key = match netcenter_core::domain_trie::encode_domain_trie_key(hostname, wildcard) {
            Ok(key) => key,
            Err(_) => continue,
        };
        let cgroup_ids: Vec<u64> = match &rule.target {
            FirewallTarget::Global => vec![GLOBAL_CGROUP_ID],
            FirewallTarget::Application(identity) => apps
                .iter()
                .filter(|app| &app.identity == identity)
                .filter_map(|app| cgroup_id_for_path(cgroup_root, &app.cgroup_path).ok())
                .collect(),
        };
        let prefix_len_bits = (DOMAIN_CGROUP_BYTES + key.len()) as u32 * 8;
        let rule_id = handles
            .get(&rule.id)
            .copied()
            .unwrap_or_else(|| rule_bpf_handle(rule));
        let strict = strict_targets.contains(&rule.target.to_string());
        for cgroup_id in cgroup_ids {
            entries.push(DomainEntry {
                cgroup_id,
                key: key.clone(),
                prefix_len_bits,
                rule_id,
                strict,
            });
        }
    }
    entries.sort_by(|left, right| {
        left.cgroup_id
            .cmp(&right.cgroup_id)
            .then_with(|| left.prefix_len_bits.cmp(&right.prefix_len_bits))
            .then_with(|| left.key.cmp(&right.key))
            .then_with(|| left.rule_id.cmp(&right.rule_id))
    });
    entries
}

fn domain_key_data(entry: &DomainEntry) -> Option<[u8; DOMAIN_KEY_DATA_SIZE]> {
    if entry.key.len() > DOMAIN_NAME_BYTES {
        return None;
    }
    let mut data = [0u8; DOMAIN_KEY_DATA_SIZE];
    data[..DOMAIN_CGROUP_BYTES].copy_from_slice(&entry.cgroup_id.to_le_bytes());
    data[DOMAIN_CGROUP_BYTES..DOMAIN_CGROUP_BYTES + entry.key.len()].copy_from_slice(&entry.key);
    Some(data)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainScopeEntry {
    pub cgroup_id: u64,
    pub strict: bool,
}

/// Collapses domain rules into the per-target fast path used by the kernel
/// before a hostname is available (QUIC, ECH and strict-mode decisions).
pub fn build_domain_scopes(entries: &[DomainEntry]) -> Vec<DomainScopeEntry> {
    let mut scopes = std::collections::BTreeMap::<u64, bool>::new();
    for entry in entries {
        scopes
            .entry(entry.cgroup_id)
            .and_modify(|strict| *strict |= entry.strict)
            .or_insert(entry.strict);
    }
    scopes
        .into_iter()
        .map(|(cgroup_id, strict)| DomainScopeEntry { cgroup_id, strict })
        .collect()
}

/// Deterministic fallback handle for legacy state without the persistent M2b
/// rule-handle mapping. New rules receive a persisted handle in DaemonState.
pub fn rule_bpf_handle(rule: &FirewallRule) -> u32 {
    let mut hash: u32 = 0x811c9dc5;
    for byte in rule.id.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x01000193);
    }
    hash
}

/// Attached TC filter links plus their interface (M4 lifecycle).
struct TcAttachment {
    interface: String,
    links: Vec<(&'static str, SchedClassifierLinkId)>,
}

fn detach_tc_links(bpf: &mut aya::Ebpf, links: Vec<(&'static str, SchedClassifierLinkId)>) {
    for (program_name, link_id) in links {
        let Some(program) = bpf.program_mut(program_name) else {
            continue;
        };
        let Ok(program) = <&mut SchedClassifier>::try_from(program) else {
            continue;
        };
        if let Ok(link) = program.take_link(link_id) {
            let _ = link.detach();
        }
    }
}

/// Attached firewall hooks. Dropping this value detaches them (fail-open).
pub struct FirewallBpfEnforcer {
    bpf: aya::Ebpf,
    previous_entries: Vec<FirewallL4Entry>,
    previous_domain_keys: Vec<(u32, [u8; DOMAIN_KEY_DATA_SIZE])>,
    previous_domain_scopes: Vec<u64>,
    tc_attachment: Option<TcAttachment>,
}

impl FirewallBpfEnforcer {
    /// Loads the object and attaches connect plus UDP sendmsg hooks to
    /// `cgroup_path`. The sendmsg hooks close the unconnected-UDP gap left by
    /// connect4/connect6 (M6).
    pub fn load_and_attach(
        object_path: &Path,
        cgroup_path: &Path,
        interface: Option<&str>,
    ) -> Result<Self, String> {
        let data = std::fs::read(object_path)
            .map_err(|e| format!("failed to read {}: {e}", object_path.display()))?;
        let mut bpf = aya::Ebpf::load(&data)
            .map_err(|e| format!("failed to load firewall BPF object: {e}"))?;

        let cgroup_file = std::fs::File::open(cgroup_path)
            .map_err(|e| format!("failed to open cgroup {}: {e}", cgroup_path.display()))?;

        for (name, _attach_type) in [
            (CONNECT4_PROGRAM, CgroupSockAddrAttachType::Connect4),
            (CONNECT6_PROGRAM, CgroupSockAddrAttachType::Connect6),
            (SENDMSG4_PROGRAM, CgroupSockAddrAttachType::UDPSendMsg4),
            (SENDMSG6_PROGRAM, CgroupSockAddrAttachType::UDPSendMsg6),
        ] {
            let program: &mut CgroupSockAddr = bpf
                .program_mut(name)
                .ok_or_else(|| format!("BPF object is missing program {name}"))?
                .try_into()
                .map_err(|e| format!("program {name} has unexpected type: {e}"))?;
            program
                .load()
                .map_err(|e| format!("failed to load {name}: {e}"))?;
            program
                .attach(&cgroup_file, CgroupAttachMode::Single)
                .map_err(|e| format!("failed to attach {name}: {e}"))?;
        }

        let mut enforcer = Self {
            bpf,
            previous_entries: Vec::new(),
            previous_domain_keys: Vec::new(),
            previous_domain_scopes: Vec::new(),
            tc_attachment: None,
        };

        if let Some(interface) = interface
            && let Err(error) = enforcer.attach_tc(interface)
        {
            // Connect-layer enforcement still works; the TC lifecycle
            // retries through the sync loop (M4). Log and continue.
            eprintln!("netcenterd: firewall TC attach to {interface} failed: {error}");
        }

        Ok(enforcer)
    }

    /// Currently attached TC interface, if any.
    pub fn attached_interface(&self) -> Option<&str> {
        self.tc_attachment
            .as_ref()
            .map(|attachment| attachment.interface.as_str())
    }

    /// Moves the TC filters to `interface` when they are elsewhere (ADR-7).
    /// Same-interface calls are a no-op.
    pub fn ensure_tc_interface(&mut self, interface: &str) -> Result<(), String> {
        if self.attached_interface() == Some(interface) {
            return Ok(());
        }
        self.detach_tc();
        self.attach_tc(interface)
            .map(|_| println!("netcenterd: firewall TC filters moved to {interface}"))
    }

    fn detach_tc(&mut self) {
        let Some(attachment) = self.tc_attachment.take() else {
            return;
        };
        // The interface may already be gone; ignore detach errors.
        detach_tc_links(&mut self.bpf, attachment.links);
    }

    /// Attaches the SNI filter (egress) and records its link for the M4
    /// interface lifecycle. The experimental DNS sniffer is deliberately not
    /// part of the loaded object because it exceeds the verifier complexity
    /// budget on real-world kernels.
    fn attach_tc(&mut self, interface: &str) -> Result<(), String> {
        // Builds before the TCX migration used classic netlink attachments.
        // Those survive process exit, retain their maps and accumulated on
        // every daemon restart. Remove only filters identified by our BPF
        // program name before establishing the managed link.
        let stale_count =
            netcenter_system::firewall_tc::remove_netcenter_firewall_tc_filters(interface)?;
        if stale_count > 0 {
            println!(
                "netcenterd: removed {stale_count} stale firewall TC filter(s) from {interface}"
            );
        }

        let name = SNI_FILTER_PROGRAM;
        let program: &mut SchedClassifier = self
            .bpf
            .program_mut(name)
            .ok_or_else(|| format!("BPF object is missing program {name}"))?
            .try_into()
            .map_err(|e| format!("program {name} has unexpected type: {e}"))?;
        if program.fd().is_err() {
            program
                .load()
                .map_err(|e| format!("failed to load {name}: {e}"))?;
        }
        // TCX is a real BPF link: closing the unpinned FD on daemon exit
        // removes the classifier immediately. Requiring TCX (Linux >= 6.6)
        // is intentional; silently falling back to persistent netlink filters
        // would violate the firewall's fail-open guarantee. Run before other
        // TCX consumers so blocked traffic never reaches shaping programs.
        let link_id = program
            .attach_with_options(
                interface,
                TcAttachType::Egress,
                TcAttachOptions::TcxOrder(LinkOrder::first()),
            )
            .map_err(|e| format!("failed to attach {name} to {interface}: {e}"))?;
        self.tc_attachment = Some(TcAttachment {
            interface: interface.to_string(),
            links: vec![(name, link_id)],
        });
        Ok(())
    }

    /// Moves the ringbuf map out of the object and spawns a consumer thread
    /// that forwards kernel events into the shared event store (M3). Returns
    /// `false` if the map was already taken or the thread could not start.
    pub fn spawn_ringbuf_consumer(
        &mut self,
        store: Arc<crate::firewall::events::FirewallEventStore>,
        state: Arc<tokio::sync::Mutex<crate::state::DaemonState>>,
    ) -> bool {
        use aya::maps::ring_buf::RingBuf;

        let Some(map) = self.bpf.take_map("firewall_events_map") else {
            return false;
        };
        let Ok(ring) = RingBuf::try_from(map) else {
            return false;
        };
        std::thread::Builder::new()
            .name("firewall-ringbuf".to_string())
            .spawn(move || {
                let mut ring = ring;
                loop {
                    let unix_now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|duration| duration.as_secs())
                        .unwrap_or(0);
                    let mut batch: Vec<netcenter_core::FirewallEvent> = Vec::new();
                    while let Some(item) = ring.next() {
                        if let Some(mut event) = events::kernel_event_from_bytes(&item, unix_now) {
                            // Resolve the numeric BPF handle back to the rule
                            // UUID; fall back to the raw handle on lock
                            // contention or unknown rules.
                            if let Some(handle) = event
                                .rule_id
                                .strip_prefix("bpf:")
                                .and_then(|handle| handle.parse::<u32>().ok())
                                && let Ok(state_guard) = state.try_lock()
                                && let Some((uuid, _)) = state_guard
                                    .firewall_rule_handles
                                    .iter()
                                    .find(|(_, handle_value)| **handle_value == handle)
                            {
                                event.rule_id = uuid.clone();
                            }
                            batch.push(event);
                        }
                    }
                    if !batch.is_empty() {
                        store.push_batch(batch);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            })
            .is_ok()
    }

    /// Updates the runtime configuration map.
    pub fn set_config(
        &mut self,
        enabled: bool,
        domain_rules_active: bool,
        strict_global: bool,
        debug: bool,
    ) -> Result<(), String> {
        let map = self
            .bpf
            .map_mut(CONFIG_MAP)
            .ok_or_else(|| format!("{CONFIG_MAP} not found in BPF object"))?;
        let mut config: Array<_, [u8; 8]> =
            Array::try_from(map).map_err(|e| format!("{CONFIG_MAP}: {e}"))?;
        let mut value = [0u8; 8];
        value[0] = u8::from(enabled);
        value[1] = u8::from(domain_rules_active);
        value[2] = u8::from(strict_global);
        value[3] = u8::from(debug);
        config
            .set(0, value, 0)
            .map_err(|e| format!("failed to update {CONFIG_MAP}: {e}"))
    }

    /// Replaces the full L4 rule set. Previous entries are removed first so
    /// disabled/deleted rules stop matching immediately.
    pub fn sync_l4_rules(&mut self, entries: &[FirewallL4Entry]) -> Result<(), String> {
        let map = self
            .bpf
            .map_mut(L4_RULES_MAP)
            .ok_or_else(|| format!("{L4_RULES_MAP} not found in BPF object"))?;
        let mut map: AyaHashMap<_, [u8; KEY_SIZE], [u8; VALUE_SIZE]> =
            AyaHashMap::try_from(map).map_err(|e| format!("{L4_RULES_MAP}: {e}"))?;

        for previous in &self.previous_entries {
            let _ = map.remove(&l4_key_bytes(previous));
        }
        for entry in entries {
            map.insert(l4_key_bytes(entry), verdict_bytes(entry), 0)
                .map_err(|e| format!("failed to insert firewall L4 rule: {e}"))?;
        }
        self.previous_entries = entries.to_vec();
        Ok(())
    }

    /// Replaces the domain trie contents with the given entries (M2).
    pub fn sync_domain_rules(&mut self, entries: &[DomainEntry]) -> Result<(), String> {
        {
            let map = self
                .bpf
                .map_mut(DOMAIN_RULES_MAP)
                .ok_or_else(|| format!("{DOMAIN_RULES_MAP} not found in BPF object"))?;
            let mut trie: LpmTrie<_, [u8; DOMAIN_KEY_DATA_SIZE], [u8; VALUE_SIZE]> =
                LpmTrie::try_from(map).map_err(|e| format!("{DOMAIN_RULES_MAP}: {e}"))?;

            for (prefix_len, data) in &self.previous_domain_keys {
                let _ = trie.remove(&aya::maps::lpm_trie::Key::new(*prefix_len, *data));
            }
            let mut current = Vec::with_capacity(entries.len());
            for entry in entries {
                let Some(data) = domain_key_data(entry) else {
                    continue;
                };
                let mut value = [0u8; VALUE_SIZE];
                value[0..4].copy_from_slice(&entry.rule_id.to_le_bytes());
                value[4] = VERDICT_BLOCK;
                value[5] = u8::from(entry.strict);
                trie.insert(
                    &aya::maps::lpm_trie::Key::new(entry.prefix_len_bits, data),
                    value,
                    0,
                )
                .map_err(|e| format!("failed to insert domain rule: {e}"))?;
                current.push((entry.prefix_len_bits, data));
            }
            self.previous_domain_keys = current;
        }

        let map = self
            .bpf
            .map_mut(DOMAIN_SCOPE_MAP)
            .ok_or_else(|| format!("{DOMAIN_SCOPE_MAP} not found in BPF object"))?;
        let mut scopes: AyaHashMap<_, u64, [u8; VALUE_SIZE]> =
            AyaHashMap::try_from(map).map_err(|e| format!("{DOMAIN_SCOPE_MAP}: {e}"))?;
        for cgroup_id in &self.previous_domain_scopes {
            let _ = scopes.remove(cgroup_id);
        }
        let current_scopes = build_domain_scopes(entries);
        for entry in &current_scopes {
            let mut value = [0u8; VALUE_SIZE];
            value[0] = 1;
            value[1] = u8::from(entry.strict);
            scopes
                .insert(entry.cgroup_id, value, 0)
                .map_err(|e| format!("failed to insert domain scope: {e}"))?;
        }
        self.previous_domain_scopes = current_scopes.iter().map(|entry| entry.cgroup_id).collect();
        Ok(())
    }
}

impl Drop for FirewallBpfEnforcer {
    fn drop(&mut self) {
        self.detach_tc();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::{
        AppIdentity, FirewallAction, FirewallDirection, FirewallProtocol, FirewallTarget,
    };

    fn rule(id: &str, endpoint: FirewallEndpoint, port: FirewallPortSpec) -> FirewallRule {
        FirewallRule {
            id: id.to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint,
            port,
            priority: 0,
            enabled: true,
            description: None,
        }
    }

    #[test]
    fn l4_key_bytes_layout_matches_bpf_struct() {
        let entry = FirewallL4Entry {
            cgroup_id: 0x0102030405060708,
            family: FAMILY_INET,
            addr: {
                let mut addr = [0u8; 16];
                addr[..4].copy_from_slice(&[1, 2, 3, 4]);
                addr
            },
            port: 443,
            rule_id: 7,
            block: true,
            strict: false,
        };
        let key = l4_key_bytes(&entry);
        assert_eq!(key.len(), 32);
        assert_eq!(
            &key[0..8],
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert_eq!(&key[8..12], &[1, 2, 3, 4]);
        assert!(key[12..24].iter().all(|byte| *byte == 0));
        assert_eq!(&key[24..26], &[0xbb, 0x01]); // 443 little endian
        assert_eq!(key[26], FAMILY_INET);
        assert!(key[27..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn verdict_bytes_encodes_block_and_allow() {
        let mut entry = FirewallL4Entry {
            cgroup_id: 0,
            family: FAMILY_INET,
            addr: [0; 16],
            port: 0,
            rule_id: 0xdeadbeef,
            block: true,
            strict: false,
        };
        assert_eq!(verdict_bytes(&entry)[0..4], [0xef, 0xbe, 0xad, 0xde]);
        assert_eq!(verdict_bytes(&entry)[4], 0);

        entry.block = false;
        assert_eq!(verdict_bytes(&entry)[4], 1);
    }

    #[test]
    fn domain_rules_active_requires_enabled_hostname_rule() {
        let disabled_host = rule(
            "a",
            FirewallEndpoint::Hostname("example.com".to_string()),
            FirewallPortSpec::Any,
        );
        let mut disabled = disabled_host.clone();
        disabled.enabled = false;
        assert!(!domain_rules_active(&[disabled]));

        let ip_rule = rule(
            "b",
            FirewallEndpoint::Ip("1.2.3.4".parse().unwrap()),
            FirewallPortSpec::Any,
        );
        assert!(!domain_rules_active(&[ip_rule]));

        assert!(domain_rules_active(&[disabled_host]));
    }

    #[test]
    fn build_l4_entries_covers_global_ip_rule_port_variants() {
        let rules = vec![rule(
            "fw-ip",
            FirewallEndpoint::Ip("8.8.8.8".parse().unwrap()),
            FirewallPortSpec::Single(443),
        )];
        let entries = build_l4_entries(
            &rules,
            &[],
            Path::new("/sys/fs/cgroup"),
            &HashMap::new(),
            &HashSet::new(),
        );

        assert_eq!(entries.len(), 2); // exact port + any-port wildcard
        assert!(
            entries
                .iter()
                .all(|entry| entry.cgroup_id == GLOBAL_CGROUP_ID
                    && entry.family == FAMILY_INET
                    && entry.addr[..4] == [8, 8, 8, 8]
                    && entry.block)
        );
        assert!(entries.iter().any(|entry| entry.port == 443));
        assert!(entries.iter().any(|entry| entry.port == 0));
    }

    #[test]
    fn resolved_hostname_addresses_are_mirrored_into_l4_entries() {
        let rules = vec![rule(
            "fw-host",
            FirewallEndpoint::Hostname("example.com".to_string()),
            FirewallPortSpec::Any,
        )];
        let mut resolutions = HashMap::new();
        resolutions.insert(
            "example.com".to_string(),
            crate::firewall::hostname_refresh::HostnameResolutionRecord {
                addresses: vec!["1.2.3.4".parse().unwrap(), "2001:db8::1".parse().unwrap()],
                stale: false,
            },
        );
        let entries = build_l4_entries_with_resolutions(
            &rules,
            &resolutions,
            &[],
            Path::new("/sys/fs/cgroup"),
            &HashMap::new(),
            &HashSet::new(),
        );

        assert_eq!(entries.len(), 2);
        assert!(
            entries
                .iter()
                .any(|entry| { entry.family == FAMILY_INET && entry.addr[..4] == [1, 2, 3, 4] })
        );
        assert!(entries.iter().any(|entry| {
            entry.family == FAMILY_INET6
                && entry.addr
                    == "2001:db8::1"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets()
        }));
    }

    #[test]
    fn build_l4_entries_skips_hostname_cidr_and_allow_rules() {
        let mut rules = vec![
            rule(
                "host",
                FirewallEndpoint::Hostname("example.com".to_string()),
                FirewallPortSpec::Any,
            ),
            rule(
                "cidr",
                FirewallEndpoint::Cidr(netcenter_core::IpCidr::V4 {
                    addr: "10.0.0.0".parse().unwrap(),
                    prefix: 8,
                }),
                FirewallPortSpec::Any,
            ),
        ];
        let mut allow = rule(
            "allow",
            FirewallEndpoint::Ip("1.1.1.1".parse().unwrap()),
            FirewallPortSpec::Any,
        );
        allow.action = FirewallAction::Allow;
        rules.push(allow);
        let disabled = rule(
            "off",
            FirewallEndpoint::Ip("2.2.2.2".parse().unwrap()),
            FirewallPortSpec::Any,
        );
        let mut disabled = disabled;
        disabled.enabled = false;
        rules.push(disabled);

        assert!(
            build_l4_entries(
                &rules,
                &[],
                Path::new("/sys/fs/cgroup"),
                &HashMap::new(),
                &HashSet::new(),
            )
            .is_empty()
        );
    }

    #[test]
    fn build_l4_entries_scopes_app_rules_to_running_cgroup() {
        let cgroup_root =
            std::env::temp_dir().join(format!("netcenter-bpf-enforcer-{}", std::process::id()));
        let app_cgroup = cgroup_root.join("user.slice/app-chrome");
        std::fs::create_dir_all(&app_cgroup).unwrap();

        let mut app_rule = rule(
            "app-rule",
            FirewallEndpoint::Ip("9.9.9.9".parse().unwrap()),
            FirewallPortSpec::Any,
        );
        app_rule.target = FirewallTarget::Application(AppIdentity::DesktopId("chrome".to_string()));

        let app = netcenter_core::ApplicationSnapshot {
            identity: AppIdentity::DesktopId("chrome".to_string()),
            display_name: "chrome".to_string(),
            icon_name: None,
            primary_exe_path: "/usr/bin/chrome".to_string(),
            uid: 1000,
            cgroup_path: "user.slice/app-chrome".to_string(),
            pids: vec![1],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: vec![],
            state: netcenter_core::RuleState::Active,
            error_message: None,
            processes: vec![],
        };

        let entries = build_l4_entries(
            &[app_rule],
            &[app],
            &cgroup_root,
            &HashMap::new(),
            &HashSet::new(),
        );
        let expected_id = std::fs::metadata(&app_cgroup).unwrap().ino();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].cgroup_id, expected_id);

        std::fs::remove_dir_all(&cgroup_root).ok();
    }

    #[test]
    fn rule_bpf_handle_is_deterministic_and_distinct() {
        let a = rule(
            "rule-a",
            FirewallEndpoint::Ip("1.1.1.1".parse().unwrap()),
            FirewallPortSpec::Any,
        );
        let b = rule(
            "rule-b",
            FirewallEndpoint::Ip("1.1.1.1".parse().unwrap()),
            FirewallPortSpec::Any,
        );
        assert_eq!(rule_bpf_handle(&a), rule_bpf_handle(&a));
        assert_ne!(rule_bpf_handle(&a), rule_bpf_handle(&b));
    }
}

#[cfg(test)]
mod m2_tests {
    use super::*;
    use netcenter_core::{AppIdentity, FirewallAction, FirewallDirection, FirewallProtocol};

    fn host_rule(id: &str, hostname: &str, enabled: bool) -> FirewallRule {
        FirewallRule {
            id: id.to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Any,
            endpoint: FirewallEndpoint::Hostname(hostname.to_string()),
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled,
            description: None,
        }
    }

    #[test]
    fn builds_exact_and_wildcard_entries() {
        let rules = vec![
            host_rule("exact", "nexusstream.de", true),
            host_rule("wild", "*.nexusstream.de", true),
        ];
        let entries = build_domain_entries(
            &rules,
            &[],
            Path::new("/sys/fs/cgroup"),
            &HashMap::new(),
            &HashSet::new(),
        );
        assert_eq!(entries.len(), 2);

        let exact = &entries[0];
        let wild = &entries[1];
        // Exact keys end in NUL; wildcard keys end in a label-separator dot.
        assert_eq!(wild.key.last(), Some(&b'.'));
        assert_eq!(exact.key.last(), Some(&0));
        assert_eq!(
            wild.key[..wild.key.len() - 1],
            exact.key[..exact.key.len() - 1]
        );
        assert_eq!(exact.cgroup_id, GLOBAL_CGROUP_ID);
        assert_eq!(wild.cgroup_id, GLOBAL_CGROUP_ID);
        assert_eq!(
            exact.prefix_len_bits,
            (DOMAIN_CGROUP_BYTES + exact.key.len()) as u32 * 8
        );
        assert_eq!(
            wild.prefix_len_bits,
            (DOMAIN_CGROUP_BYTES + wild.key.len()) as u32 * 8
        );
        let exact_data = domain_key_data(exact).unwrap();
        assert_eq!(&exact_data[..DOMAIN_CGROUP_BYTES], &[0; 8]);
        assert_eq!(
            &exact_data[DOMAIN_CGROUP_BYTES..DOMAIN_CGROUP_BYTES + exact.key.len()],
            exact.key.as_slice()
        );
        assert_eq!(
            build_domain_scopes(&entries),
            vec![DomainScopeEntry {
                cgroup_id: GLOBAL_CGROUP_ID,
                strict: false,
            }]
        );
        assert_ne!(exact.rule_id, wild.rule_id);
    }

    #[test]
    fn skips_disabled_allow_and_ip_rules() {
        let mut rules = vec![
            host_rule("off", "example.com", false),
            {
                let mut rule = host_rule("allow", "example.com", true);
                rule.action = FirewallAction::Allow;
                rule
            },
            {
                let mut rule = host_rule("ip", "example.com", true);
                rule.endpoint = FirewallEndpoint::Ip("1.2.3.4".parse().unwrap());
                rule
            },
        ];
        rules.push({
            let mut rule = host_rule("app", "*.example.com", true);
            rule.target = FirewallTarget::Application(AppIdentity::DesktopId("chrome".to_string()));
            rule
        });
        // App-scoped rules without a running target must not become global.
        let entries = build_domain_entries(
            &rules,
            &[],
            Path::new("/sys/fs/cgroup"),
            &HashMap::new(),
            &HashSet::new(),
        );
        assert!(entries.is_empty());
    }

    #[test]
    fn app_domain_rule_is_scoped_to_the_running_cgroup() {
        let cgroup_root =
            std::env::temp_dir().join(format!("netcenter-domain-scope-{}", std::process::id()));
        let relative_cgroup = "user.slice/app-chrome";
        let app_cgroup = cgroup_root.join(relative_cgroup);
        std::fs::create_dir_all(&app_cgroup).unwrap();

        let identity = AppIdentity::DesktopId("chrome".to_string());
        let mut rule = host_rule("app", "*.example.com", true);
        rule.target = FirewallTarget::Application(identity.clone());
        let app = ApplicationSnapshot {
            identity,
            display_name: "Chrome".to_string(),
            icon_name: None,
            primary_exe_path: "/usr/bin/chrome".to_string(),
            uid: 1000,
            cgroup_path: relative_cgroup.to_string(),
            pids: vec![1],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: Vec::new(),
            state: netcenter_core::RuleState::Active,
            error_message: None,
            processes: Vec::new(),
        };

        let entries = build_domain_entries(
            &[rule],
            &[app],
            &cgroup_root,
            &HashMap::new(),
            &HashSet::new(),
        );
        let expected_cgroup_id = std::fs::metadata(&app_cgroup).unwrap().ino();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].cgroup_id, expected_cgroup_id);
        let data = domain_key_data(&entries[0]).unwrap();
        assert_eq!(
            &data[..DOMAIN_CGROUP_BYTES],
            &expected_cgroup_id.to_le_bytes()
        );
        assert_eq!(
            build_domain_scopes(&entries),
            vec![DomainScopeEntry {
                cgroup_id: expected_cgroup_id,
                strict: false,
            }]
        );
        assert_ne!(entries[0].cgroup_id, GLOBAL_CGROUP_ID);

        std::fs::remove_dir_all(cgroup_root).ok();
    }

    #[test]
    fn invalid_hostnames_are_skipped_without_failing_the_sync() {
        let rules = vec![
            host_rule("bad", "a..b", true),
            host_rule("good", "example.com", true),
        ];
        let entries = build_domain_entries(
            &rules,
            &[],
            Path::new("/sys/fs/cgroup"),
            &HashMap::new(),
            &HashSet::new(),
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, b"moc.elpmaxe\0".to_vec());
    }
}

#[cfg(test)]
mod m2b_tests {
    use super::*;
    use netcenter_core::{FirewallAction, FirewallDirection, FirewallProtocol};
    use std::collections::{HashMap, HashSet};

    fn block_rule(id: &str, target: FirewallTarget, endpoint: FirewallEndpoint) -> FirewallRule {
        FirewallRule {
            id: id.to_string(),
            target,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Any,
            endpoint,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        }
    }

    #[test]
    fn entries_use_persisted_handles_and_strict_flag() {
        let mut handles = HashMap::new();
        handles.insert("fw-1".to_string(), 42u32);
        handles.insert("fw-2".to_string(), 43u32);
        let mut strict = HashSet::new();
        strict.insert("global".to_string());

        let rules = vec![
            block_rule(
                "fw-1",
                FirewallTarget::Global,
                FirewallEndpoint::Ip("1.2.3.4".parse().unwrap()),
            ),
            block_rule(
                "fw-2",
                FirewallTarget::Global,
                FirewallEndpoint::Hostname("example.com".to_string()),
            ),
            block_rule(
                "fw-3",
                FirewallTarget::Global,
                FirewallEndpoint::Ip("5.6.7.8".parse().unwrap()),
            ),
        ];

        let l4 = build_l4_entries(&rules, &[], Path::new("/sys/fs/cgroup"), &handles, &strict);
        // fw-1 uses the persisted handle, is strict; fw-3 falls back to the
        // deterministic hash and is non-strict.
        assert!(l4.iter().all(|entry| entry.strict));
        assert!(
            l4.iter()
                .any(|entry| entry.rule_id == 42 && entry.addr[..4] == [1, 2, 3, 4])
        );
        assert!(
            l4.iter()
                .any(|entry| entry.rule_id != 42 && entry.addr[..4] == [5, 6, 7, 8])
        );

        let domains =
            build_domain_entries(&rules, &[], Path::new("/sys/fs/cgroup"), &handles, &strict);
        assert_eq!(domains.len(), 1);
        assert_eq!(domains[0].rule_id, 43);
        assert!(domains[0].strict);
    }

    #[test]
    fn non_strict_targets_encode_without_flag() {
        let rules = vec![block_rule(
            "fw-global",
            FirewallTarget::Global,
            FirewallEndpoint::Ip("1.2.3.4".parse().unwrap()),
        )];
        let l4 = build_l4_entries(
            &rules,
            &[],
            Path::new("/sys/fs/cgroup"),
            &HashMap::new(),
            &HashSet::new(),
        );
        assert!(!l4.is_empty());
        assert!(!l4.iter().any(|entry| entry.strict));
    }
}

/// M3: kernel event consumption.
pub mod events {
    use netcenter_core::FirewallEvent;

    pub const REASON_L4_RULE: u8 = 1;
    pub const REASON_QUIC_FALLBACK: u8 = 2;
    pub const REASON_LEARNED_BLOCK: u8 = 3;
    pub const REASON_SNI_BLOCK: u8 = 4;
    pub const REASON_ECH_DROP: u8 = 5;
    pub const REASON_NO_SNI_STRICT: u8 = 6;

    /// Maps the BPF `firewall_event.reason` byte to a stable label.
    pub fn reason_label(reason: u8) -> Option<&'static str> {
        match reason {
            REASON_L4_RULE => Some("l4_rule"),
            REASON_QUIC_FALLBACK => Some("quic_fallback"),
            REASON_LEARNED_BLOCK => Some("learned_block"),
            REASON_SNI_BLOCK => Some("sni_block"),
            REASON_ECH_DROP => Some("ech_drop"),
            REASON_NO_SNI_STRICT => Some("no_sni_strict"),
            _ => None,
        }
    }

    /// Parses one `struct firewall_event` ringbuf record (48 bytes with
    /// trailing alignment padding). `rule_handle` is the numeric BPF handle;
    /// resolution to the rule UUID happens in the consumer.
    pub fn kernel_event_from_bytes(bytes: &[u8], unix_now: u64) -> Option<FirewallEvent> {
        if bytes.len() < 46 {
            return None;
        }
        let rule_handle = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
        let reason_byte = bytes[26];

        Some(FirewallEvent {
            rule_id: format!("bpf:{rule_handle}"),
            timestamp: unix_now,
            packets_delta: 1,
            bytes_delta: 0,
            reason: reason_label(reason_byte).map(str::to_string),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn sample_record() -> Vec<u8> {
            let mut bytes = vec![0u8; 48];
            bytes[0..8].copy_from_slice(&123456u64.to_le_bytes());
            bytes[8..16].copy_from_slice(&999u64.to_le_bytes()); // cgroup
            bytes[16..20].copy_from_slice(&4242u32.to_le_bytes()); // pid
            bytes[20..24].copy_from_slice(&77u32.to_le_bytes()); // rule handle
            bytes[24] = 2; // family inet6
            bytes[25] = 6; // tcp
            bytes[26] = REASON_SNI_BLOCK;
            bytes[28..30].copy_from_slice(&443u16.to_le_bytes());
            bytes[30] = 0x20;
            bytes[31] = 0x01;
            bytes
        }

        #[test]
        fn parses_kernel_event_records() {
            let event = kernel_event_from_bytes(&sample_record(), 1_700_000_000).unwrap();
            assert_eq!(event.rule_id, "bpf:77");
            assert_eq!(event.reason.as_deref(), Some("sni_block"));
            assert_eq!(event.timestamp, 1_700_000_000);
            assert_eq!(event.packets_delta, 1);
        }

        #[test]
        fn short_records_are_rejected() {
            assert!(kernel_event_from_bytes(&sample_record()[..40], 0).is_none());
            assert!(kernel_event_from_bytes(&[], 0).is_none());
        }

        #[test]
        fn reason_labels_are_stable() {
            assert_eq!(reason_label(REASON_QUIC_FALLBACK), Some("quic_fallback"));
            assert_eq!(reason_label(REASON_NO_SNI_STRICT), Some("no_sni_strict"));
            assert_eq!(reason_label(99), None);
        }
    }
}

/// Verifies the shipped firewall object parses cleanly with aya — this guards
/// the BPF section names (`cgroup/connect4|6`, `cgroup/sendmsg4|6`,
/// `classifier`) against
/// regressions like the rejected generic `tc` section (aya-obj only accepts
/// `classifier` for SCHED_CLS). Skipped when the object was not built.
#[cfg(test)]
#[test]
fn object_parses_with_aya_if_present() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/bpf/netcenter_firewall.bpf.o");
    if !path.is_file() {
        return;
    }
    let data = std::fs::read(&path).unwrap();
    let object = aya_obj::Object::parse(&data)
        .map_err(|e| format!("aya cannot parse {}: {e}", path.display()))
        .unwrap();
    for expected in [
        "firewall_connect4",
        "firewall_connect6",
        "firewall_sendmsg4",
        "firewall_sendmsg6",
        "firewall_sni_filter",
    ] {
        assert!(
            object.programs.contains_key(expected),
            "object {path:?} is missing program {expected}"
        );
    }
    for expected in [DOMAIN_RULES_MAP, DOMAIN_SCOPE_MAP] {
        assert!(
            object.maps.contains_key(expected),
            "object {path:?} is missing map {expected}"
        );
    }
}
