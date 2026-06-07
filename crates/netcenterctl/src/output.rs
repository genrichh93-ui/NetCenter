use netcenter_core::DiagnosticState;

pub(crate) fn print_probe(label: &str, result: Result<String, String>) {
    match result {
        Ok(output) => {
            let detail = output.trim();
            if detail.is_empty() {
                println!("OK   {label}");
            } else {
                println!("OK   {label}: {detail}");
            }
        }
        Err(error) => println!("WARN {label}: {error}"),
    }
}

pub(crate) fn print_output_block(output: &str) {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        println!("     none");
        return;
    }
    for line in trimmed.lines() {
        println!("     {line}");
    }
}

pub(crate) fn print_diagnostic_state(ok_label: &str, missing_label: &str, state: &DiagnosticState) {
    match state {
        DiagnosticState::Ok => println!("OK   {ok_label}"),
        DiagnosticState::Missing => println!("INFO {missing_label}"),
        DiagnosticState::Warning(message) => println!("WARN {message}"),
        DiagnosticState::Error(message) => println!("WARN {message}"),
    }
}

pub(crate) fn print_optional_output_block(label: &str, result: &Result<String, String>) {
    if let Ok(output) = result {
        println!("{label}");
        print_output_block(output);
    }
}

pub(crate) fn get_backend_status(ebpf_active: bool, active: bool) -> &'static str {
    if !active {
        "INFO Backend: inactive"
    } else if ebpf_active {
        "OK   Backend: eBPF action + fw filters"
    } else {
        "OK   Backend: Legacy flower filters"
    }
}

pub(crate) fn format_bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", value / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", value / 1024.0 / 1024.0)
    } else {
        format!("{:.1} GiB", value / 1024.0 / 1024.0 / 1024.0)
    }
}
