use crate::applications::AppIdentity;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FirewallTarget {
    Global,
    Application(AppIdentity),
}

impl fmt::Display for FirewallTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => write!(f, "global"),
            Self::Application(app) => write!(f, "{}", app),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FirewallDirection {
    Outbound,
    Inbound,
    Both,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FirewallAction {
    Allow,
    Block,
}

impl FirewallAction {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "Allow",
            Self::Block => "Block",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FirewallProtocol {
    Tcp,
    Udp,
    Both,
    Icmp,
    Icmpv6,
    Any,
}

impl FirewallProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Both => "TCP/UDP",
            Self::Icmp => "ICMP",
            Self::Icmpv6 => "ICMPv6",
            Self::Any => "Any protocol",
        }
    }

    pub fn supports_ports(self) -> bool {
        matches!(self, Self::Tcp | Self::Udp | Self::Both)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub enum IpCidr {
    V4 {
        addr: std::net::Ipv4Addr,
        prefix: u8,
    },
    V6 {
        addr: std::net::Ipv6Addr,
        prefix: u8,
    },
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { addr, prefix } => write!(f, "{}/{}", addr, prefix),
            Self::V6 { addr, prefix } => write!(f, "{}/{}", addr, prefix),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FirewallEndpoint {
    Any,
    Ip(IpAddr),
    Cidr(IpCidr),
    Hostname(String),
}

impl fmt::Display for FirewallEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => write!(f, "*"),
            Self::Ip(ip) => write!(f, "{}", ip),
            Self::Cidr(cidr) => write!(f, "{}", cidr),
            Self::Hostname(host) => write!(f, "{}", host),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FirewallPortSpec {
    Any,
    Single(u16),
    Range { start: u16, end: u16 },
}

impl fmt::Display for FirewallPortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Any => write!(f, "*"),
            Self::Single(port) => write!(f, "{}", port),
            Self::Range { start, end } => write!(f, "{}-{}", start, end),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirewallRule {
    pub id: String,
    pub target: FirewallTarget,
    pub direction: FirewallDirection,
    pub action: FirewallAction,
    pub protocol: FirewallProtocol,
    pub endpoint: FirewallEndpoint,
    pub port: FirewallPortSpec,
    pub priority: u32,
    pub enabled: bool,
    pub description: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FirewallRuleState {
    Inactive,
    Active,
    Pending,
    Failed,
    Degraded,
    Unsupported,
    Stale,
    /// eBPF backend: the rule is synced into kernel maps and waits for the
    /// first connection (DNS snooping / SNI inspection) — no userspace DNS.
    Armed,
}

/// Firewall enforcement backend selection (ADR-12). `Auto` uses the eBPF
/// socket layer when the compiled object is available and falls back to the
/// nftables path otherwise.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FirewallBackendMode {
    #[default]
    Auto,
    Bpf,
    Nftables,
}

impl fmt::Display for FirewallBackendMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::Bpf => write!(f, "bpf"),
            Self::Nftables => write!(f, "nftables"),
        }
    }
}

impl FirewallBackendMode {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "bpf" | "ebpf" => Some(Self::Bpf),
            "nftables" | "nft" | "legacy" => Some(Self::Nftables),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirewallRuleStatus {
    pub rule_id: String,
    pub state: FirewallRuleState,
    pub message: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirewallRuleCounter {
    pub rule_id: String,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirewallEvent {
    pub rule_id: String,
    /// Unix timestamp (seconds) when the delta was observed.
    pub timestamp: u64,
    pub packets_delta: u64,
    pub bytes_delta: u64,
    /// Kernel event reason (eBPF ringbuf events): e.g. "sni_block",
    /// "quic_fallback", "learned_block", "ech_drop", "l4_rule",
    /// "no_sni_strict". Counter-delta events leave this unset.
    #[serde(default)]
    pub reason: Option<String>,
}

/// Coalesces adjacent events emitted for the same rule and kernel reason.
///
/// Kernel enforcement may report one event per packet while a connection is
/// being rejected. The activity feed is easier to read when such bursts are
/// represented by one row. Input order is preserved; events are only merged
/// when their timestamps are monotonic and at most `window_secs` apart.
pub fn aggregate_firewall_events(events: &[FirewallEvent], window_secs: u64) -> Vec<FirewallEvent> {
    let mut aggregated: Vec<FirewallEvent> = Vec::with_capacity(events.len());

    for event in events {
        if let Some(previous) = aggregated.last_mut()
            && previous.rule_id == event.rule_id
            && previous.reason == event.reason
            && event.timestamp >= previous.timestamp
            && event.timestamp.saturating_sub(previous.timestamp) <= window_secs
        {
            previous.timestamp = event.timestamp;
            previous.packets_delta = previous.packets_delta.saturating_add(event.packets_delta);
            previous.bytes_delta = previous.bytes_delta.saturating_add(event.bytes_delta);
            continue;
        }

        aggregated.push(event.clone());
    }

    aggregated
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirewallStatus {
    pub enforcement_supported: bool,
    pub enforcement_enabled: bool,
    pub active: bool,
    pub backend: String,
    pub rule_statuses: Vec<FirewallRuleStatus>,
    pub message: Option<String>,
    #[serde(default)]
    pub rule_counters: Vec<FirewallRuleCounter>,
    /// Unix timestamp (seconds) of the last counter refresh, if any.
    #[serde(default)]
    pub counters_refreshed_at: Option<u64>,
    /// Target keys ("global" or an AppIdentity string) with strict-mode
    /// enabled (ADR-11).
    #[serde(default)]
    pub strict_targets: Vec<String>,
}

fn validate_hostname(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("Hostname is empty".to_string());
    }
    if host.len() > 255 {
        return Err("Hostname is too long (max 255 characters)".to_string());
    }
    if host.chars().any(|c| c.is_whitespace()) {
        return Err("Hostname cannot contain whitespace".to_string());
    }
    let hostname = if let Some(hostname) = host.strip_prefix("*.") {
        hostname
    } else {
        if host.contains('*') {
            return Err(
                "Hostname wildcard is only allowed as a leading '*.': e.g. *.example.com"
                    .to_string(),
            );
        }
        host
    };
    if hostname.contains('*') {
        return Err(
            "Hostname wildcard is only allowed as a leading '*.': e.g. *.example.com".to_string(),
        );
    }
    let parts: Vec<&str> = hostname.split('.').collect();
    if parts.len() < 2 {
        return Err("Hostname must contain at least one dot (e.g. google.de)".to_string());
    }
    for part in parts {
        if part.is_empty() {
            return Err("Hostname cannot contain empty labels".to_string());
        }
        if part.starts_with('-') || part.ends_with('-') {
            return Err("Hostname labels cannot start or end with a dash".to_string());
        }
        if part.len() > 63 {
            return Err("Hostname labels cannot exceed 63 characters".to_string());
        }
        if !part.chars().all(|c| c.is_alphanumeric() || c == '-') {
            return Err("Hostname can only contain alphanumeric characters and dashes".to_string());
        }
    }
    if host.chars().any(|c| c.is_uppercase()) {
        return Err("Hostname must be normalized to lowercase".to_string());
    }
    Ok(())
}

pub fn parse_firewall_endpoint(input: &str) -> Result<FirewallEndpoint, String> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(FirewallEndpoint::Any);
    }

    // Wildcard domain: "*.example.com" is stored as Hostname("*.example.com");
    // the eBPF domain trie encoder turns it into a suffix rule (M2).
    if input.starts_with("*.") {
        let normalized = input.to_lowercase();
        validate_hostname(&normalized)?;
        return Ok(FirewallEndpoint::Hostname(normalized));
    }

    // Check CIDR block
    if let Some((ip_part, mask_part)) = input.split_once('/') {
        let ip_str = ip_part.trim();
        let mask_str = mask_part.trim();
        let mask = mask_str
            .parse::<u8>()
            .map_err(|_| format!("CIDR mask must be a number: '{}'", mask_str))?;

        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    if mask > 32 {
                        return Err("IPv4 CIDR mask must be between 0 and 32".to_string());
                    }
                    return Ok(FirewallEndpoint::Cidr(IpCidr::V4 {
                        addr: v4,
                        prefix: mask,
                    }));
                }
                IpAddr::V6(v6) => {
                    if mask > 128 {
                        return Err("IPv6 CIDR mask must be between 0 and 128".to_string());
                    }
                    return Ok(FirewallEndpoint::Cidr(IpCidr::V6 {
                        addr: v6,
                        prefix: mask,
                    }));
                }
            }
        } else {
            return Err("CIDR block has an invalid IP address".to_string());
        }
    }

    // Check direct IP address
    if let Ok(ip) = input.parse::<IpAddr>() {
        return Ok(FirewallEndpoint::Ip(ip));
    }

    // Check domain/hostname
    let normalized = input.to_lowercase();
    validate_hostname(&normalized)?;
    Ok(FirewallEndpoint::Hostname(normalized))
}

pub fn parse_firewall_port(input: &str) -> Result<FirewallPortSpec, String> {
    let input = input.trim();
    if input.is_empty() {
        return Ok(FirewallPortSpec::Any);
    }

    if let Some((start_str, end_str)) = input.split_once('-') {
        let start = start_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "Start port must be a number between 1 and 65535".to_string())?;
        let end = end_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "End port must be a number between 1 and 65535".to_string())?;
        if start == 0 || end == 0 {
            return Err("Port 0 is reserved".to_string());
        }
        if start > end {
            return Err("Start port must be less than or equal to end port".to_string());
        }
        Ok(FirewallPortSpec::Range { start, end })
    } else {
        let port = input
            .parse::<u16>()
            .map_err(|_| "Port must be a number between 1 and 65535".to_string())?;
        if port == 0 {
            return Err("Port 0 is reserved".to_string());
        }
        Ok(FirewallPortSpec::Single(port))
    }
}

pub fn validate_firewall_rule(rule: &FirewallRule) -> Result<(), String> {
    if rule.id.is_empty() {
        return Err("Rule ID cannot be empty".to_string());
    }

    // Validate endpoint
    match &rule.endpoint {
        FirewallEndpoint::Any => {}
        FirewallEndpoint::Ip(_) => {}
        FirewallEndpoint::Cidr(IpCidr::V4 { prefix, .. }) => {
            if *prefix > 32 {
                return Err("IPv4 CIDR mask must be between 0 and 32".to_string());
            }
        }
        FirewallEndpoint::Cidr(IpCidr::V6 { prefix, .. }) => {
            if *prefix > 128 {
                return Err("IPv6 CIDR mask must be between 0 and 128".to_string());
            }
        }
        FirewallEndpoint::Hostname(host) => {
            validate_hostname(host)?;
        }
    }

    // Validate port
    match rule.port {
        FirewallPortSpec::Any => {}
        FirewallPortSpec::Single(p) => {
            if p == 0 {
                return Err("Port 0 is reserved".to_string());
            }
        }
        FirewallPortSpec::Range { start, end } => {
            if start == 0 || end == 0 {
                return Err("Port 0 is reserved".to_string());
            }
            if start > end {
                return Err("Start port must be less than or equal to end port".to_string());
            }
        }
    }

    // Validate protocol and port combination
    if !rule.protocol.supports_ports() && !matches!(rule.port, FirewallPortSpec::Any) {
        return Err("Ports can only be specified for TCP, UDP, or TCP/UDP rules".to_string());
    }

    // Validate protocol and IP family combination
    match rule.protocol {
        FirewallProtocol::Icmp => match &rule.endpoint {
            FirewallEndpoint::Ip(IpAddr::V6(_)) | FirewallEndpoint::Cidr(IpCidr::V6 { .. }) => {
                return Err("ICMP rules cannot be used with IPv6 addresses".to_string());
            }
            _ => {}
        },
        FirewallProtocol::Icmpv6 => match &rule.endpoint {
            FirewallEndpoint::Ip(IpAddr::V4(_)) | FirewallEndpoint::Cidr(IpCidr::V4 { .. }) => {
                return Err("ICMPv6 rules cannot be used with IPv4 addresses".to_string());
            }
            _ => {}
        },
        _ => {}
    }

    Ok(())
}

pub fn firewall_rule_id(target: &FirewallTarget, nonce_or_hash: &str) -> String {
    let prefix = match target {
        FirewallTarget::Global => "global".to_string(),
        FirewallTarget::Application(app) => app.to_string(),
    };
    format!("{}-{}", prefix, nonce_or_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_empty_endpoint() {
        assert_eq!(parse_firewall_endpoint("").unwrap(), FirewallEndpoint::Any);
        assert_eq!(
            parse_firewall_endpoint("   ").unwrap(),
            FirewallEndpoint::Any
        );
    }

    #[test]
    fn test_parse_ipv4() {
        let ep = parse_firewall_endpoint("1.1.1.1").unwrap();
        assert_eq!(ep, FirewallEndpoint::Ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn test_parse_ipv6() {
        let ep = parse_firewall_endpoint("2606:4700:4700::1111").unwrap();
        assert_eq!(
            ep,
            FirewallEndpoint::Ip("2606:4700:4700::1111".parse().unwrap())
        );
    }

    #[test]
    fn test_parse_ipv4_cidr() {
        let ep = parse_firewall_endpoint("192.168.1.0/24").unwrap();
        assert_eq!(
            ep,
            FirewallEndpoint::Cidr(IpCidr::V4 {
                addr: "192.168.1.0".parse().unwrap(),
                prefix: 24,
            })
        );
    }

    #[test]
    fn test_parse_ipv6_cidr() {
        let ep = parse_firewall_endpoint("2001:db8::/32").unwrap();
        assert_eq!(
            ep,
            FirewallEndpoint::Cidr(IpCidr::V6 {
                addr: "2001:db8::".parse().unwrap(),
                prefix: 32,
            })
        );
    }

    #[test]
    fn test_reject_bad_cidr_masks() {
        assert!(parse_firewall_endpoint("192.168.1.0/33").is_err());
        assert!(parse_firewall_endpoint("2001:db8::/129").is_err());
        assert!(parse_firewall_endpoint("192.168.1.0/abc").is_err());
        assert!(parse_firewall_endpoint("invalid/24").is_err());
    }

    #[test]
    fn test_parse_hostname_normalization() {
        let ep = parse_firewall_endpoint("GOOGLE.COM").unwrap();
        assert_eq!(ep, FirewallEndpoint::Hostname("google.com".to_string()));
    }

    #[test]
    fn test_parse_leading_hostname_wildcard() {
        let endpoint = parse_firewall_endpoint("*.NEXUSSTREAM.DE").unwrap();
        assert_eq!(
            endpoint,
            FirewallEndpoint::Hostname("*.nexusstream.de".to_string())
        );

        let mut rule = FirewallRule {
            id: "wildcard".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Any,
            endpoint,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        assert!(validate_firewall_rule(&rule).is_ok());

        for invalid in ["foo.*.example.com", "*.*.example.com", "example.*"] {
            assert!(parse_firewall_endpoint(invalid).is_err());
            rule.endpoint = FirewallEndpoint::Hostname(invalid.to_string());
            assert!(validate_firewall_rule(&rule).is_err());
        }
    }

    #[test]
    fn test_reject_invalid_hostnames() {
        assert!(parse_firewall_endpoint("google").is_err()); // Needs at least one dot
        assert!(parse_firewall_endpoint("google.com/path").is_err());
        assert!(parse_firewall_endpoint("google..com").is_err());
        assert!(parse_firewall_endpoint("-google.com").is_err());
        assert!(parse_firewall_endpoint("google-.com").is_err());
        assert!(parse_firewall_endpoint(&("a".repeat(256) + ".com")).is_err());
        assert!(parse_firewall_endpoint(&format!("google.{}", "a".repeat(64))).is_err()); // label too long
        assert!(parse_firewall_endpoint("google. com").is_err()); // whitespace
    }

    #[test]
    fn test_parse_empty_port() {
        assert_eq!(parse_firewall_port("").unwrap(), FirewallPortSpec::Any);
        assert_eq!(parse_firewall_port("  ").unwrap(), FirewallPortSpec::Any);
    }

    #[test]
    fn test_parse_single_port() {
        assert_eq!(
            parse_firewall_port("80").unwrap(),
            FirewallPortSpec::Single(80)
        );
    }

    #[test]
    fn test_parse_port_range() {
        assert_eq!(
            parse_firewall_port("80-443").unwrap(),
            FirewallPortSpec::Range {
                start: 80,
                end: 443
            }
        );
    }

    #[test]
    fn test_new_protocols_as_str() {
        assert_eq!(FirewallProtocol::Tcp.as_str(), "TCP");
        assert_eq!(FirewallProtocol::Udp.as_str(), "UDP");
        assert_eq!(FirewallProtocol::Both.as_str(), "TCP/UDP");
        assert_eq!(FirewallProtocol::Icmp.as_str(), "ICMP");
        assert_eq!(FirewallProtocol::Icmpv6.as_str(), "ICMPv6");
        assert_eq!(FirewallProtocol::Any.as_str(), "Any protocol");
    }

    #[test]
    fn test_supports_ports() {
        assert!(FirewallProtocol::Tcp.supports_ports());
        assert!(FirewallProtocol::Udp.supports_ports());
        assert!(FirewallProtocol::Both.supports_ports());
        assert!(!FirewallProtocol::Icmp.supports_ports());
        assert!(!FirewallProtocol::Icmpv6.supports_ports());
        assert!(!FirewallProtocol::Any.supports_ports());
    }

    #[test]
    fn test_new_protocols_validation() {
        let base_rule = FirewallRule {
            id: "test-rule".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Icmp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 10,
            enabled: true,
            description: None,
        };

        // ICMP, ICMPv6, Any without port is valid
        let mut r = base_rule.clone();
        assert!(validate_firewall_rule(&r).is_ok());

        r.protocol = FirewallProtocol::Icmpv6;
        assert!(validate_firewall_rule(&r).is_ok());

        r.protocol = FirewallProtocol::Any;
        assert!(validate_firewall_rule(&r).is_ok());

        // ICMP, ICMPv6, Any with port is rejected
        r.protocol = FirewallProtocol::Icmp;
        r.port = FirewallPortSpec::Single(80);
        let res = validate_firewall_rule(&r);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "Ports can only be specified for TCP, UDP, or TCP/UDP rules"
        );

        r.protocol = FirewallProtocol::Icmpv6;
        let res = validate_firewall_rule(&r);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "Ports can only be specified for TCP, UDP, or TCP/UDP rules"
        );

        r.protocol = FirewallProtocol::Any;
        let res = validate_firewall_rule(&r);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "Ports can only be specified for TCP, UDP, or TCP/UDP rules"
        );

        // ICMP with IPv6 is rejected
        r.port = FirewallPortSpec::Any;
        r.protocol = FirewallProtocol::Icmp;
        r.endpoint = FirewallEndpoint::Ip("2606:4700:4700::1111".parse().unwrap());
        let res = validate_firewall_rule(&r);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "ICMP rules cannot be used with IPv6 addresses"
        );

        r.endpoint = FirewallEndpoint::Cidr(IpCidr::V6 {
            addr: "2606:4700:4700::".parse().unwrap(),
            prefix: 64,
        });
        let res = validate_firewall_rule(&r);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "ICMP rules cannot be used with IPv6 addresses"
        );

        // ICMPv6 with IPv4 is rejected
        r.protocol = FirewallProtocol::Icmpv6;
        r.endpoint = FirewallEndpoint::Ip("8.8.8.8".parse().unwrap());
        let res = validate_firewall_rule(&r);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "ICMPv6 rules cannot be used with IPv4 addresses"
        );

        r.endpoint = FirewallEndpoint::Cidr(IpCidr::V4 {
            addr: "192.168.0.0".parse().unwrap(),
            prefix: 24,
        });
        let res = validate_firewall_rule(&r);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err(),
            "ICMPv6 rules cannot be used with IPv4 addresses"
        );

        // Hostname rules are allowed for ICMP/ICMPv6
        r.endpoint = FirewallEndpoint::Hostname("example.com".to_string());
        assert!(validate_firewall_rule(&r).is_ok());

        r.protocol = FirewallProtocol::Icmp;
        assert!(validate_firewall_rule(&r).is_ok());

        // Any protocol rules with various endpoints are allowed
        r.protocol = FirewallProtocol::Any;
        r.endpoint = FirewallEndpoint::Ip("8.8.8.8".parse().unwrap());
        assert!(validate_firewall_rule(&r).is_ok());
        r.endpoint = FirewallEndpoint::Ip("2606:4700:4700::1111".parse().unwrap());
        assert!(validate_firewall_rule(&r).is_ok());
        r.endpoint = FirewallEndpoint::Any;
        assert!(validate_firewall_rule(&r).is_ok());
    }

    #[test]
    fn test_new_protocols_serde() {
        let rule = FirewallRule {
            id: "test-rule-1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Icmp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 10,
            enabled: true,
            description: None,
        };

        let serialized = serde_json::to_string(&rule).unwrap();
        let deserialized: FirewallRule = serde_json::from_str(&serialized).unwrap();
        assert_eq!(rule, deserialized);
    }

    #[test]
    fn test_reject_port_0() {
        assert!(parse_firewall_port("0").is_err());
        assert!(parse_firewall_port("0-80").is_err());
        assert!(parse_firewall_port("80-0").is_err());
    }

    #[test]
    fn test_status_serde_round_trip_and_legacy_compatibility() {
        let status = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: true,
            backend: "nftables".to_string(),
            rule_statuses: vec![FirewallRuleStatus {
                rule_id: "fw-1".to_string(),
                state: FirewallRuleState::Active,
                message: None,
            }],
            message: None,
            rule_counters: vec![FirewallRuleCounter {
                rule_id: "fw-1".to_string(),
                packets: 12,
                bytes: 3456,
            }],
            counters_refreshed_at: Some(1_700_000_000),
            strict_targets: Vec::new(),
        };

        let serialized = serde_json::to_string(&status).unwrap();
        let deserialized: FirewallStatus = serde_json::from_str(&serialized).unwrap();
        assert_eq!(status, deserialized);

        // Status JSON from older daemons without counter fields must load.
        let legacy = r#"{
            "enforcement_supported": true,
            "enforcement_enabled": true,
            "active": true,
            "backend": "nftables",
            "rule_statuses": [],
            "message": null
        }"#;
        let legacy_status: FirewallStatus = serde_json::from_str(legacy).unwrap();
        assert!(legacy_status.rule_counters.is_empty());
        assert_eq!(legacy_status.counters_refreshed_at, None);
    }

    #[test]
    fn test_reject_reversed_range() {
        assert!(parse_firewall_port("443-80").is_err());
    }

    #[test]
    fn test_serialize_deserialize_rules() {
        let rule = FirewallRule {
            id: "test-rule-1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Hostname("example.com".to_string()),
            port: FirewallPortSpec::Single(443),
            priority: 10,
            enabled: true,
            description: Some("Block example.com".to_string()),
        };

        let serialized = serde_json::to_string(&rule).unwrap();
        let deserialized: FirewallRule = serde_json::from_str(&serialized).unwrap();
        assert_eq!(rule, deserialized);
    }

    #[test]
    fn validates_complete_firewall_rule() {
        let rule = FirewallRule {
            id: "test-rule-1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Cidr(IpCidr::V4 {
                addr: "192.168.0.0".parse().unwrap(),
                prefix: 24,
            }),
            port: FirewallPortSpec::Range {
                start: 8000,
                end: 8010,
            },
            priority: 10,
            enabled: true,
            description: None,
        };

        assert!(validate_firewall_rule(&rule).is_ok());
    }

    #[test]
    fn rejects_invalid_manually_constructed_firewall_rules() {
        let mut rule = FirewallRule {
            id: "test-rule-1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Hostname("Example.COM".to_string()),
            port: FirewallPortSpec::Single(443),
            priority: 10,
            enabled: true,
            description: None,
        };

        assert!(validate_firewall_rule(&rule).is_err());

        rule.endpoint = FirewallEndpoint::Hostname("example.com".to_string());
        rule.port = FirewallPortSpec::Range {
            start: 9000,
            end: 8000,
        };
        assert!(validate_firewall_rule(&rule).is_err());

        rule.port = FirewallPortSpec::Single(0);
        assert!(validate_firewall_rule(&rule).is_err());

        rule.port = FirewallPortSpec::Single(443);
        rule.id.clear();
        assert!(validate_firewall_rule(&rule).is_err());
    }

    #[test]
    fn aggregates_adjacent_firewall_event_bursts() {
        let events = vec![
            FirewallEvent {
                rule_id: "rule-a".to_string(),
                timestamp: 100,
                packets_delta: 1,
                bytes_delta: 10,
                reason: Some("sni_block".to_string()),
            },
            FirewallEvent {
                rule_id: "rule-a".to_string(),
                timestamp: 102,
                packets_delta: 2,
                bytes_delta: 20,
                reason: Some("sni_block".to_string()),
            },
            FirewallEvent {
                rule_id: "rule-a".to_string(),
                timestamp: 103,
                packets_delta: 1,
                bytes_delta: 30,
                reason: Some("learned_block".to_string()),
            },
            FirewallEvent {
                rule_id: "rule-a".to_string(),
                timestamp: 110,
                packets_delta: 4,
                bytes_delta: 40,
                reason: Some("learned_block".to_string()),
            },
        ];

        let aggregated = aggregate_firewall_events(&events, 5);
        assert_eq!(aggregated.len(), 3);
        assert_eq!(aggregated[0].timestamp, 102);
        assert_eq!(aggregated[0].packets_delta, 3);
        assert_eq!(aggregated[0].bytes_delta, 30);
        assert_eq!(aggregated[1].timestamp, 103);
        assert_eq!(aggregated[2].timestamp, 110);
    }

    #[test]
    fn aggregation_does_not_merge_interleaved_or_out_of_order_events() {
        let event = |rule_id: &str, timestamp| FirewallEvent {
            rule_id: rule_id.to_string(),
            timestamp,
            packets_delta: 1,
            bytes_delta: 0,
            reason: None,
        };
        let events = vec![
            event("rule-a", 100),
            event("rule-b", 101),
            event("rule-a", 102),
            event("rule-a", 99),
        ];

        assert_eq!(aggregate_firewall_events(&events, 5), events);
    }
}
