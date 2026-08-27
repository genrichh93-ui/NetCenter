use netcenter_core::FirewallRuleCounter;
use std::collections::HashMap;

const COMMENT_PREFIX: &str = "netcenter:firewall:";

/// Extracts per-rule hit counters from `nft list table inet netcenter_firewall`
/// output. Rules are mapped to IDs through their
/// `comment "netcenter:firewall:<id>"` statement.
pub fn parse_firewall_counters(nft_output: &str) -> Vec<FirewallRuleCounter> {
    let mut totals: HashMap<String, (u64, u64)> = HashMap::new();

    for line in nft_output.lines() {
        let Some(comment_id) = extract_rule_comment(line) else {
            continue;
        };
        let (packets, bytes) = parse_counter_values(line);
        let entry = totals.entry(comment_id).or_insert((0, 0));
        entry.0 += packets;
        entry.1 += bytes;
    }

    let mut counters: Vec<FirewallRuleCounter> = totals
        .into_iter()
        .map(|(rule_id, (packets, bytes))| FirewallRuleCounter {
            rule_id,
            packets,
            bytes,
        })
        .collect();
    counters.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
    counters
}

fn extract_rule_comment(line: &str) -> Option<String> {
    let start = line.find(COMMENT_PREFIX)?;
    let rest = &line[start + COMMENT_PREFIX.len()..];
    let end = rest.find('"').unwrap_or(rest.len());
    let id = rest[..end].trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn parse_counter_values(line: &str) -> (u64, u64) {
    let counter_start = match line.find("counter") {
        Some(index) => index + "counter".len(),
        // Rules without a visible counter statement contribute nothing.
        None => return (0, 0),
    };
    let rest = &line[counter_start..];

    let packets = find_number_after(rest, "packets").unwrap_or(0);
    let bytes = find_number_after(rest, "bytes").unwrap_or(0);
    (packets, bytes)
}

fn find_number_after(haystack: &str, keyword: &str) -> Option<u64> {
    let start = haystack.find(keyword)? + keyword.len();
    let rest = haystack[start..].trim_start();
    let number: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if number.is_empty() {
        return None;
    }
    number.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_OUTPUT: &str = r#"table inet netcenter_firewall {
	chain global_output {
		ip daddr 1.2.3.4 counter packets 42 bytes 123456 drop comment "netcenter:firewall:rule-a"
		meta l4proto tcp counter packets 7 bytes 700 drop comment "netcenter:firewall:rule-b"
		ip6 daddr 2001:db8::1 counter packets 0 bytes 0 drop comment "netcenter:firewall:rule-c"
	}
	chain global_input {
		ip saddr 5.6.7.8 counter packets 12 bytes 900 drop comment "netcenter:firewall:rule-a"
	}
}
"#;

    #[test]
    fn parses_counters_and_maps_comments_to_rule_ids() {
        let counters = parse_firewall_counters(SAMPLE_OUTPUT);
        assert_eq!(counters.len(), 3);

        let rule_a = counters.iter().find(|c| c.rule_id == "rule-a").unwrap();
        assert_eq!(rule_a.packets, 54);
        assert_eq!(rule_a.bytes, 124356);

        let rule_b = counters.iter().find(|c| c.rule_id == "rule-b").unwrap();
        assert_eq!(rule_b.packets, 7);
        assert_eq!(rule_b.bytes, 700);

        let rule_c = counters.iter().find(|c| c.rule_id == "rule-c").unwrap();
        assert_eq!(rule_c.packets, 0);
        assert_eq!(rule_c.bytes, 0);

        assert!(counters.windows(2).all(|w| w[0].rule_id <= w[1].rule_id));
    }

    #[test]
    fn empty_or_foreign_output_yields_no_counters() {
        assert!(parse_firewall_counters("").is_empty());
        assert!(parse_firewall_counters("table inet foreign {}").is_empty());
    }

    #[test]
    fn rules_without_counter_contribute_zero_but_are_listed() {
        let output = r#"
	table inet netcenter_firewall {
		chain global_output {
			ip daddr 1.2.3.4 drop comment "netcenter:firewall:no-counter"
		}
	}
"#;
        let counters = parse_firewall_counters(output);
        assert_eq!(counters.len(), 1);
        assert_eq!(counters[0].rule_id, "no-counter");
        assert_eq!(counters[0].packets, 0);
        assert_eq!(counters[0].bytes, 0);
    }

    #[test]
    fn handles_large_counter_values() {
        let output = r#"ip daddr 1.2.3.4 counter packets 18446744073709551615 bytes 999999999999 drop comment "netcenter:firewall:huge""#;
        let counters = parse_firewall_counters(output);
        assert_eq!(counters[0].packets, u64::MAX);
        assert_eq!(counters[0].bytes, 999999999999);
    }
}
