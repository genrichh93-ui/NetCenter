use std::fs;
use std::process::Command;

use crate::command_output;
use crate::output::print_probe;

pub(crate) fn run_capabilities() {
    println!("NetCenter capabilities");
    println!();

    println!("Kernel");
    kernel_version_check();
    cgroup_v2_check();
    bpffs_check();
    println!();

    println!("Traffic control");
    print_probe("tc available", command_output("tc", &["-V"]));
    print_tc_qdisc_capability("clsact");
    print_tc_qdisc_capability("cake");
    print_tc_qdisc_capability("htb");
    print_tc_filter_capability("fw");
    print_tc_filter_capability("flower");
    println!();

    println!("Application upload enforcement");
    print_probe("nft available", command_output("nft", &["--version"]));
    socket_cgroupv2_check();
    println!();

    println!("Application download eBPF spike");
    bpf_toolchain_check();
    kernel_btf_check();
    bpftool_kernel_feature_checks();
    println!();

    println!("Process attribution");
    proc_readable_check();
    cgroup_readable_check();
    systemd_user_slices_check();
    desktop_metadata_check();
}

fn kernel_version_check() {
    match fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(release) => println!("OK   kernel release: {}", release.trim()),
        Err(_) => match command_output("uname", &["-r"]) {
            Ok(release) => println!("OK   kernel release: {}", release.trim()),
            Err(error) => println!("WARN could not determine kernel release: {error}"),
        },
    }
}

fn cgroup_v2_check() {
    match probe_mount("cgroup2") {
        Some(path) => println!("OK   cgroup v2 mounted at {path}"),
        None => println!("WARN cgroup v2 not found in /proc/mounts"),
    }
}

fn bpffs_check() {
    match probe_mount("bpf") {
        Some(path) => println!("OK   bpffs mounted at {path}"),
        None => println!("WARN bpffs not found in /proc/mounts"),
    }
}

fn kernel_btf_check() {
    match fs::metadata("/sys/kernel/btf/vmlinux") {
        Ok(metadata) if metadata.is_file() => {
            println!("OK   kernel BTF available at /sys/kernel/btf/vmlinux")
        }
        Ok(_) => println!("WARN /sys/kernel/btf/vmlinux exists but is not a regular file"),
        Err(error) => println!("WARN kernel BTF unavailable: {error}"),
    }
}

fn probe_mount(fs_type: &str) -> Option<String> {
    let content = fs::read_to_string("/proc/mounts").ok()?;
    probe_mount_in(fs_type, &content)
}

pub(crate) fn probe_mount_in(fs_type: &str, mounts_content: &str) -> Option<String> {
    mounts_content
        .lines()
        .find(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            fields.len() >= 3 && fields[2] == fs_type
        })
        .and_then(|line| line.split_whitespace().nth(1))
        .map(ToOwned::to_owned)
}

fn print_tc_qdisc_capability(kind: &str) {
    match Command::new("tc").args(["qdisc", "help", kind]).output() {
        Ok(output) if output.status.success() => {
            println!("OK   {kind} qdisc supported");
        }
        Ok(_) => println!("INFO {kind} qdisc not recognized by this tc version"),
        Err(error) => println!("WARN could not probe {kind} qdisc: {error}"),
    }
}

fn print_tc_filter_capability(kind: &str) {
    match Command::new("tc").args(["filter", "help", kind]).output() {
        Ok(output) if output.status.success() => {
            println!("OK   {kind} filter supported");
        }
        Ok(_) => println!("INFO {kind} filter not recognized by this tc version"),
        Err(error) => println!("WARN could not probe {kind} filter: {error}"),
    }
}

fn bpf_toolchain_check() {
    print_probe("bpftool available", command_output("bpftool", &["version"]));
    match command_output("clang", &["-print-targets"]) {
        Ok(output) if clang_supports_bpf_target(&output) => {
            println!("OK   clang BPF target supported");
        }
        Ok(_) => println!("WARN clang BPF target not listed by this clang"),
        Err(error) => println!("WARN clang unavailable: {error}"),
    }
}

pub(crate) fn clang_supports_bpf_target(output: &str) -> bool {
    output.lines().any(|line| {
        line.split_whitespace()
            .next()
            .is_some_and(|target| target == "bpf")
    })
}

fn bpftool_kernel_feature_checks() {
    let output = match command_output("bpftool", &["feature", "probe", "kernel"]) {
        Ok(output) => output,
        Err(error)
            if error.contains("missing CAP_SYS_ADMIN")
                || error.contains("required for full feature probing") =>
        {
            println!(
                "INFO kernel BPF feature details require root; run `sudo netcenterctl doctor capabilities`"
            );
            return;
        }
        Err(error) => {
            println!("WARN could not probe kernel BPF features: {error}");
            return;
        }
    };

    print_bpf_feature(
        "cgroup socket program type",
        bpf_feature_state(&output, "program_type", "cgroup_sock"),
    );
    print_bpf_feature(
        "tc action program type",
        bpf_feature_state(&output, "program_type", "sched_act"),
    );
    print_bpf_feature(
        "hash map type",
        bpf_feature_state(&output, "map_type", "hash"),
    );
}

fn print_bpf_feature(label: &str, state: Option<bool>) {
    match state {
        Some(true) => println!("OK   {label} available"),
        Some(false) => println!("WARN {label} not available"),
        None => println!("INFO {label} not reported by bpftool"),
    }
}

pub(crate) fn bpf_feature_state(output: &str, kind: &str, name: &str) -> Option<bool> {
    let available = format!("eBPF {kind} {name} is available");
    let unavailable = format!("eBPF {kind} {name} is NOT available");
    output.lines().find_map(|line| {
        if line.contains(&available) {
            Some(true)
        } else if line.contains(&unavailable) {
            Some(false)
        } else {
            None
        }
    })
}

fn socket_cgroupv2_check() {
    match command_output("nft", &["describe", "socket", "cgroupv2", "level", "1"]) {
        Ok(output) if output.contains("cgroupv2") || output.contains("cgroupsv2") => {
            println!("OK   nft socket cgroupv2 expression recognized");
        }
        Ok(output) => println!(
            "INFO nft socket cgroupv2 probe returned unexpected output: {}",
            output.trim()
        ),
        Err(error) if error.contains("Operation not permitted") => {
            println!("OK   nft socket cgroupv2 expression recognized; full probe requires root");
        }
        Err(error) => println!("WARN nft socket cgroupv2 expression unavailable: {error}"),
    }
}

fn proc_readable_check() {
    match fs::read_dir("/proc") {
        Ok(_) => println!("OK   /proc readable"),
        Err(_) => println!("WARN /proc not readable"),
    }
}

fn cgroup_readable_check() {
    match fs::read_to_string("/proc/self/cgroup") {
        Ok(content) => {
            if is_cgroup_v2_self(&content) {
                println!("OK   cgroup paths readable (v2)");
            } else {
                println!("OK   cgroup paths readable");
            }
        }
        Err(_) => println!("WARN /proc/self/cgroup not readable"),
    }
}

pub(crate) fn is_cgroup_v2_self(content: &str) -> bool {
    content.lines().any(|line| line.starts_with("0::"))
}

fn systemd_user_slices_check() {
    if probe_mount("cgroup2").is_none() {
        println!("INFO cgroup v2 not mounted; skipping user slice check");
        return;
    }
    match fs::read_to_string("/proc/self/cgroup") {
        Ok(content) if content.contains("user.slice") => {
            println!("OK   systemd user slices visible");
        }
        Ok(_) => println!("INFO no systemd user slice detected in current cgroup"),
        Err(_) => {
            let path = std::path::Path::new("/sys/fs/cgroup/user.slice");
            if path.exists() {
                println!("OK   systemd user slices visible");
            } else {
                println!("INFO systemd user slices not detected");
            }
        }
    }
}

fn desktop_metadata_check() {
    println!("INFO desktop metadata matching available through app-rummage");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cgroup_v2_mount_in_proc_mounts() {
        let mounts = "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n\
                       cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0\n\
                       bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime 0 0\n";
        assert_eq!(
            probe_mount_in("cgroup2", mounts),
            Some("/sys/fs/cgroup".to_string())
        );
    }

    #[test]
    fn detects_bpffs_mount_in_proc_mounts() {
        let mounts = "bpf /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime 0 0\n";
        assert_eq!(
            probe_mount_in("bpf", mounts),
            Some("/sys/fs/bpf".to_string())
        );
    }

    #[test]
    fn reports_missing_mount_when_not_present() {
        let mounts = "sysfs /sys sysfs rw 0 0\n";
        assert_eq!(probe_mount_in("cgroup2", mounts), None);
    }

    #[test]
    fn detects_clang_bpf_target() {
        let targets = "\
  aarch64    - AArch64 (little endian)
  bpf        - BPF (host endian)
  x86        - 32-bit X86: Pentium-Pro and above\n";

        assert!(clang_supports_bpf_target(targets));
        assert!(!clang_supports_bpf_target("x86 - 32-bit X86\n"));
    }

    #[test]
    fn parses_bpftool_feature_state() {
        let output = "\
eBPF program_type sched_act is available
eBPF program_type cgroup_sock is NOT available
eBPF map_type hash is available\n";

        assert_eq!(
            bpf_feature_state(output, "program_type", "sched_act"),
            Some(true)
        );
        assert_eq!(
            bpf_feature_state(output, "program_type", "cgroup_sock"),
            Some(false)
        );
        assert_eq!(bpf_feature_state(output, "map_type", "hash"), Some(true));
        assert_eq!(bpf_feature_state(output, "map_type", "array"), None);
    }

    #[test]
    fn recognizes_cgroup_v2_self_line() {
        assert!(is_cgroup_v2_self(
            "0::/user.slice/user-1000.slice/session-1.scope\n"
        ));
    }

    #[test]
    fn rejects_cgroup_v1_style_self_line() {
        assert!(!is_cgroup_v2_self(
            "12:pids:/user.slice/user-1000.slice/session-1.scope\n"
        ));
    }
}
