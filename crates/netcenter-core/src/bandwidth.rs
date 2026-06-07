/// Parses a human-readable bandwidth string into bytes per second.
/// Supported units:
/// - `B/s` or no unit
/// - `KB/s`, `MB/s`, `GB/s` (decimal, 1000-based)
/// - `KiB/s`, `MiB/s`, `GiB/s` (binary, 1024-based)
/// - `Kibit/s`, `Mibit/s` (bits, 1024-based / 8)
pub fn parse_bandwidth(input: &str) -> Result<u64, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err("Empty bandwidth string".to_string());
    }

    // Find the boundary between digits/points and characters
    let mut num_end = 0;
    let chars: Vec<char> = input.chars().collect();
    while num_end < chars.len() && (chars[num_end].is_ascii_digit() || chars[num_end] == '.') {
        num_end += 1;
    }

    if num_end == 0 {
        return Err(format!("No numeric value found in '{}'", input));
    }

    let num_str = &input[..num_end];
    let unit_str = input[num_end..].trim();

    let value: f64 = num_str
        .parse()
        .map_err(|e| format!("Failed to parse numeric part '{}': {}", num_str, e))?;

    if value < 0.0 {
        return Err("Bandwidth cannot be negative".to_string());
    }

    let multiplier = match unit_str.to_lowercase().as_str() {
        "" | "b/s" | "b" => 1.0,
        "kb/s" | "kb" => 1000.0,
        "mb/s" | "mb" => 1_000_000.0,
        "gb/s" | "gb" => 1_000_000_000.0,
        "kib/s" | "kib" => 1024.0,
        "mib/s" | "mib" => 1024.0 * 1024.0,
        "gib/s" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "kbit/s" | "kbps" | "kbit" => 1000.0 / 8.0,
        "mbit/s" | "mbps" | "mbit" => 1_000_000.0 / 8.0,
        "kibit/s" => 1024.0 / 8.0,
        "mibit/s" => (1024.0 * 1024.0) / 8.0,
        _ => return Err(format!("Unknown unit '{}'", unit_str)),
    };

    Ok((value * multiplier).round() as u64)
}

/// Formats bandwidth in bytes per second to a clean human-readable binary unit.
pub fn format_bandwidth(bytes_per_second: u64) -> String {
    let bytes = bytes_per_second as f64;
    if bytes < 1024.0 {
        format!("{} B/s", bytes_per_second)
    } else if bytes < 1024.0 * 1024.0 {
        format!("{:.1} KiB/s", bytes / 1024.0)
    } else if bytes < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MiB/s", bytes / (1024.0 * 1024.0))
    } else {
        format!("{:.1} GiB/s", bytes / (1024.0 * 1024.0 * 1024.0))
    }
}
