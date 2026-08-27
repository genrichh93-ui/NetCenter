//! Character-reversed domain encoding for `BPF_MAP_TYPE_LPM_TRIE` matching.
//!
//! Encoding (ADR-5): all hostname bytes are reversed. Exact keys end in a
//! `0x00` terminator; wildcard keys end in `.`. The wildcard separator makes
//! matching label-boundary safe (`*.nexus.de` cannot match
//! `nexusstream.de`):
//!
//! - `example.com`        (exact)    -> `moc.elpmaxe\0`
//! - `*.example.com`      (wildcard) -> `moc.elpmaxe.`
//!
//! A lookup key for an observed SNI always carries the terminator, so the
//! exact entry only matches the identical domain while the wildcard entry
//! (a byte prefix) matches every subdomain.
//!
//! The buffer is capped at 128 bytes (`domain_trie_key.name[128]` in
//! the BPF program).

pub const DOMAIN_TRIE_KEY_CAP: usize = 128;
const TERMINATOR: u8 = 0x00;

/// Encodes a hostname for the LPM trie.
///
/// `wildcard = true` encodes `*.host` semantics: the leftmost label is
/// dropped and no terminator is appended, so any subdomain matches.
pub fn encode_domain_trie_key(host: &str, wildcard: bool) -> Result<Vec<u8>, String> {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if host.is_empty() {
        return Err("domain is empty".to_string());
    }
    if host.len() > DOMAIN_TRIE_KEY_CAP {
        return Err(format!(
            "domain exceeds {DOMAIN_TRIE_KEY_CAP} bytes: {}",
            host.len()
        ));
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.iter().any(|label| label.is_empty()) {
        return Err("domain contains empty labels".to_string());
    }
    let encoded_host = if wildcard {
        if labels.len() < 3 {
            return Err("wildcard domain needs at least '*.' and two labels".to_string());
        }
        if labels[0] != "*" {
            return Err("wildcard domains must start with '*.'".to_string());
        }
        &host[2..]
    } else {
        host.as_str()
    };

    for label in encoded_host.split('.') {
        if label.len() > 63 {
            return Err(format!("domain label exceeds 63 characters: {label}"));
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(format!("domain label contains invalid characters: {label}"));
        }
    }

    let mut encoded: Vec<u8> = encoded_host.bytes().rev().collect();
    encoded.push(if wildcard { b'.' } else { TERMINATOR });

    if encoded.len() > DOMAIN_TRIE_KEY_CAP {
        return Err(format!(
            "encoded domain exceeds {DOMAIN_TRIE_KEY_CAP} bytes: {}",
            encoded.len()
        ));
    }
    Ok(encoded)
}

/// Encodes the lookup key for an observed SNI hostname (always exact, always
/// terminated).
pub fn encode_domain_lookup_key(sni: &str) -> Result<Vec<u8>, String> {
    encode_domain_trie_key(sni, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_exact_domain_reversed_and_terminated() {
        let key = encode_domain_trie_key("nexusstream.de", false).unwrap();
        assert_eq!(key, b"ed.maertssuxen\0");
    }

    #[test]
    fn encodes_wildcard_without_leftmost_label_and_terminator() {
        let key = encode_domain_trie_key("*.nexusstream.de", true).unwrap();
        assert_eq!(key, b"ed.maertssuxen.");
        // Wildcard entry is a byte prefix of any subdomain lookup key.
        let sub = encode_domain_lookup_key("www.nexusstream.de").unwrap();
        assert!(sub.starts_with(&key));

        // ...but NOT of an unrelated domain sharing a prefix string.
        let other = encode_domain_lookup_key("nexusstream.de.evil.com").unwrap();
        assert!(!other.starts_with(&key));
    }

    #[test]
    fn exact_entry_does_not_match_subdomain_keys() {
        let exact = encode_domain_trie_key("example.com", false).unwrap();
        let sub = encode_domain_lookup_key("www.example.com").unwrap();
        assert!(!sub.starts_with(&exact));
        let same = encode_domain_lookup_key("example.com").unwrap();
        assert_eq!(exact, same);
    }

    #[test]
    fn wildcard_separator_prevents_cross_label_false_positives() {
        // `*.nexus.de` must not match `nexusstream.de`: the wildcard key's
        // trailing dot requires a real label boundary.
        let wildcard = encode_domain_trie_key("*.nexus.de", true).unwrap();
        let key = encode_domain_lookup_key("nexusstream.de").unwrap();
        assert!(!key.starts_with(&wildcard));
    }

    #[test]
    fn normalizes_case_and_trailing_dot() {
        let key = encode_domain_lookup_key("WWW.Example.COM.").unwrap();
        assert_eq!(key, encode_domain_lookup_key("www.example.com").unwrap());
    }

    #[test]
    fn rejects_invalid_domains() {
        assert!(encode_domain_lookup_key("").is_err());
        assert!(encode_domain_lookup_key("a..b").is_err());
        assert!(encode_domain_lookup_key("under_score.com").is_err());
        assert!(encode_domain_trie_key("com", true).is_err());
        let long_label = "a".repeat(64);
        assert!(encode_domain_lookup_key(&format!("{long_label}.com")).is_err());
        let wide = format!(
            "{}.{}.{}.{}",
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63),
            "e".repeat(63)
        );
        assert!(encode_domain_lookup_key(&wide).is_err());
    }
}
