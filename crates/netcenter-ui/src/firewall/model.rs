#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirewallAction {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirewallProtocol {
    Tcp,
    Udp,
    Both,
}

impl FirewallProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
            Self::Both => "TCP/UDP",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FirewallRule {
    pub id: String,
    pub action: FirewallAction,
    pub protocol: FirewallProtocol,
    pub port: Option<String>,
    pub ip_cidr: Option<String>,
    pub enabled: bool,
}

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

/// Validates a port or port-range input string.
/// Returns Ok(()) if valid (including empty string), or an Err(String) description.
pub(crate) fn validate_port(port: &str) -> Result<(), String> {
    let port = port.trim();
    if port.is_empty() {
        return Ok(());
    }
    if let Some((start_str, end_str)) = port.split_once('-') {
        let start = start_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "Start port must be a number between 1 and 65535".to_string())?;
        let end = end_str
            .trim()
            .parse::<u16>()
            .map_err(|_| "End port must be a number between 1 and 65535".to_string())?;
        if start > end {
            return Err("Start port must be less than or equal to end port".to_string());
        }
        if start == 0 || end == 0 {
            return Err("Port 0 is reserved".to_string());
        }
    } else {
        let p = port
            .parse::<u16>()
            .map_err(|_| "Port must be a number between 1 and 65535".to_string())?;
        if p == 0 {
            return Err("Port 0 is reserved".to_string());
        }
    }
    Ok(())
}

/// Validates a hostname, IP address, or CIDR block.
/// Returns Ok(()) if valid (including empty string), or an Err(String) description.
pub(crate) fn validate_host_ip_cidr(addr: &str) -> Result<(), String> {
    let addr = addr.trim();
    if addr.is_empty() {
        return Ok(());
    }

    // Check if it's a CIDR block
    if let Some((ip_part, mask_part)) = addr.split_once('/') {
        let mask = mask_part
            .trim()
            .parse::<u32>()
            .map_err(|_| "CIDR mask must be a number".to_string())?;
        if ip_part.trim().parse::<std::net::IpAddr>().is_ok() {
            let is_v4 = ip_part.contains('.');
            if is_v4 && mask > 32 {
                return Err("IPv4 CIDR mask must be between 0 and 32".to_string());
            } else if !is_v4 && mask > 128 {
                return Err("IPv6 CIDR mask must be between 0 and 128".to_string());
            }
            return Ok(());
        } else {
            return Err("CIDR block has an invalid IP address".to_string());
        }
    }

    // Check if it's a direct IP
    if addr.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }

    // Check domain/hostname validation
    if addr.len() > 255 {
        return Err("Hostname is too long (max 255 characters)".to_string());
    }
    let parts: Vec<&str> = addr.split('.').collect();
    if parts.len() < 2 {
        return Err("Hostname must contain at least one dot (e.g. google.de)".to_string());
    }
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            return Err("Hostname cannot contain empty labels".to_string());
        }
        if part.starts_with('-') || part.ends_with('-') {
            return Err("Hostname labels cannot start or end with a dash".to_string());
        }
        if !part.chars().all(|c| c.is_alphanumeric() || c == '-') {
            return Err("Hostname can only contain alphanumeric characters and dashes".to_string());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_port() {
        assert!(validate_port("").is_ok());
        assert!(validate_port("80").is_ok());
        assert!(validate_port("8000-8010").is_ok());
        assert!(validate_port("0").is_err());
        assert!(validate_port("abc").is_err());
        assert!(validate_port("8000-7999").is_err());
    }

    #[test]
    fn test_validate_host_ip_cidr() {
        assert!(validate_host_ip_cidr("").is_ok());
        assert!(validate_host_ip_cidr("1.1.1.1").is_ok());
        assert!(validate_host_ip_cidr("192.168.1.0/24").is_ok());
        assert!(validate_host_ip_cidr("google.com").is_ok());
        assert!(validate_host_ip_cidr("sub.domain.co.uk").is_ok());
        assert!(validate_host_ip_cidr("invalid_domain").is_err());
        assert!(validate_host_ip_cidr("192.168.1.0/33").is_err());
    }
}
