use gtk::prelude::*;

pub(crate) const BANDWIDTH_UNITS: [&str; 4] = ["KB/s", "MB/s", "Kbit/s", "Mbit/s"];

pub(crate) fn editable_bandwidth(bytes_per_second: u64, unit_index: u32) -> String {
    let divisor = match unit_index {
        0 => 1000.0,
        1 => 1_000_000.0,
        2 => 1000.0 / 8.0,
        3 => 1_000_000.0 / 8.0,
        _ => 1_000_000.0,
    };
    format_decimal(bytes_per_second as f64 / divisor)
}

pub(crate) fn limit_from_controls(entry: &gtk::Entry, dropdown: &gtk::DropDown) -> Option<String> {
    let value = entry.text();
    let value = value.trim();
    if value.is_empty() {
        return None;
    }

    let unit = BANDWIDTH_UNITS
        .get(dropdown.selected() as usize)
        .copied()
        .unwrap_or("Mbit/s");
    Some(format!("{value} {unit}"))
}

pub(crate) fn format_rule_summary(
    download_limit: Option<u64>,
    upload_limit: Option<u64>,
    download_unit: u32,
    upload_unit: u32,
) -> String {
    format!(
        "↓ {}   ↑ {}",
        format_limit_summary(download_limit, download_unit),
        format_limit_summary(upload_limit, upload_unit),
    )
}

fn format_limit_summary(limit: Option<u64>, unit_index: u32) -> String {
    match limit {
        Some(limit) => format!(
            "{} {}",
            editable_bandwidth(limit, unit_index),
            BANDWIDTH_UNITS
                .get(unit_index as usize)
                .copied()
                .unwrap_or("Mbit/s")
        ),
        None => "Unlimited".to_string(),
    }
}

pub(crate) fn format_traffic_rates(
    download_bytes_per_second: u64,
    upload_bytes_per_second: u64,
) -> String {
    format!(
        "↓ {}   ↑ {}",
        format_traffic_rate(download_bytes_per_second),
        format_traffic_rate(upload_bytes_per_second)
    )
}

fn format_traffic_rate(bytes_per_second: u64) -> String {
    let bits_per_second = bytes_per_second.saturating_mul(8);
    if bits_per_second >= 1_000_000 {
        format!(
            "{} Mbit/s",
            format_decimal(bits_per_second as f64 / 1_000_000.0)
        )
    } else {
        format!("{} Kbit/s", format_decimal(bits_per_second as f64 / 1000.0))
    }
}

fn format_decimal(value: f64) -> String {
    let formatted = format!("{value:.3}");
    formatted
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_limit_in_selected_decimal_byte_unit() {
        assert_eq!(editable_bandwidth(10_000_000, 1), "10");
    }

    #[test]
    fn formats_limit_in_selected_decimal_bit_unit() {
        assert_eq!(editable_bandwidth(10_000_000, 3), "80");
    }

    #[test]
    fn trims_unnecessary_decimal_zeroes() {
        assert_eq!(editable_bandwidth(1500, 0), "1.5");
    }

    #[test]
    fn summarizes_global_limits_in_selected_units() {
        assert_eq!(
            format_rule_summary(Some(25_000_000), Some(125_000), 3, 3),
            "↓ 200 Mbit/s   ↑ 1 Mbit/s"
        );
    }

    #[test]
    fn formats_live_traffic_rates_in_decimal_bits() {
        assert_eq!(format_traffic_rate(3_125_000), "25 Mbit/s");
        assert_eq!(format_traffic_rate(125), "1 Kbit/s");
    }
}
