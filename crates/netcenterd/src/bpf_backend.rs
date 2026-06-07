use netcenter_core::{DownloadBackendMode, DownloadBackendStatus, ResolvedBackend};
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;
use std::time::Duration;

const DEFAULT_BPFTOOL: &str = "bpftool";
pub const DEFAULT_OBJECT_PATH: &str = "/usr/lib/netcenter/netcenter_mark.bpf.o";
const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/netcenter";

pub const SOCKET_PROGRAM_NAME: &str = "netcenter_mark_socket";
pub const LEGACY_TCX_PROGRAM_NAME: &str = "netcenter_ingress_mark";
pub const INGRESS_ACTION_PROGRAM_NAME: &str = "netcenter_ingress_action";
pub const CGROUP_MARK_MAP_NAME: &str = "cgroup_mark_map";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfBackendLoadReport {
    pub object_path: PathBuf,
    pub pin_dir: PathBuf,
    pub loaded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfBackendAttachReport {
    pub interface: String,
    pub cgroup_root: PathBuf,
    pub cgroup_attached: bool,
    pub stale_cgroup_detached: usize,
    pub legacy_tcx_detached: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfCgroupMarkEntry {
    pub cgroup_path: String,
    pub mark: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfCgroupMarkSyncReport {
    pub desired_entries: usize,
    pub updated_entries: usize,
    pub deleted_entries: usize,
    pub skipped_missing_cgroups: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct BpfBackend {
    bpftool_binary: String,
    object_path: PathBuf,
    pub(crate) pin_dir: PathBuf,
    cgroup_root: PathBuf,
}

impl BpfBackend {
    pub fn from_environment() -> Self {
        Self {
            bpftool_binary: std::env::var("NETCENTER_BPFTOOL")
                .unwrap_or_else(|_| DEFAULT_BPFTOOL.to_string()),
            object_path: std::env::var("NETCENTER_BPF_OBJECT")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from(DEFAULT_OBJECT_PATH)),
            pin_dir: std::env::var("NETCENTER_BPF_PIN_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from(DEFAULT_PIN_DIR)),
            cgroup_root: std::env::var("NETCENTER_BPF_CGROUP_ROOT")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from(DEFAULT_CGROUP_ROOT)),
        }
    }

    #[cfg(test)]
    fn new(
        bpftool_binary: impl Into<String>,
        object_path: PathBuf,
        pin_dir: PathBuf,
        cgroup_root: PathBuf,
    ) -> Self {
        Self {
            bpftool_binary: bpftool_binary.into(),
            object_path,
            pin_dir,
            cgroup_root,
        }
    }

    pub fn ensure_loaded(&self) -> Result<BpfBackendLoadReport, String> {
        if !self.object_path.is_file() {
            return Err(format!(
                "BPF object not found: {}. Build it with `just build-bpf-mark` or set NETCENTER_BPF_OBJECT.",
                self.object_path.display()
            ));
        }

        let pins = BpfPins::new(&self.pin_dir);
        match pins.state() {
            BpfPinState::Complete => {
                return Ok(BpfBackendLoadReport {
                    object_path: self.object_path.clone(),
                    pin_dir: self.pin_dir.clone(),
                    loaded: false,
                });
            }
            BpfPinState::Partial(missing) => {
                println!(
                    "netcenterd: stale/partial BPF pin directory detected (missing pins: {}). Removing and reloading: {}",
                    missing.join(", "),
                    self.pin_dir.display()
                );
                fs::remove_dir_all(&self.pin_dir).map_err(|e| {
                    format!(
                        "failed to remove stale BPF pin directory {}: {e}",
                        self.pin_dir.display()
                    )
                })?;
            }
            BpfPinState::Absent => {}
        }

        fs::create_dir_all(pins.program_dir())
            .map_err(|e| format!("failed to create {}: {e}", pins.program_dir().display()))?;
        fs::create_dir_all(pins.map_dir())
            .map_err(|e| format!("failed to create {}: {e}", pins.map_dir().display()))?;

        self.run_bpftool(&[
            "prog",
            "loadall",
            path_arg(&self.object_path).as_str(),
            path_arg(pins.program_dir()).as_str(),
            "pinmaps",
            path_arg(pins.map_dir()).as_str(),
        ])?;

        match pins.state() {
            BpfPinState::Complete => Ok(BpfBackendLoadReport {
                object_path: self.object_path.clone(),
                pin_dir: self.pin_dir.clone(),
                loaded: true,
            }),
            BpfPinState::Partial(missing) => Err(format!(
                "bpftool loaded the object but expected pins are missing: {}",
                missing.join(", ")
            )),
            BpfPinState::Absent => Err("bpftool did not create any expected BPF pins".to_string()),
        }
    }

    fn run_bpftool(&self, args: &[&str]) -> Result<(), String> {
        let output = command_output_with_retry(&self.bpftool_binary, args)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error(&self.bpftool_binary, args, &output))
        }
    }

    fn bpftool_output(&self, args: &[&str]) -> Result<String, String> {
        let output = command_output_with_retry(&self.bpftool_binary, args)?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(&self.bpftool_binary, args, &output))
        }
    }

    fn run_bpftool_owned(&self, args: &[String]) -> Result<(), String> {
        let arg_refs = args.iter().map(String::as_str).collect::<Vec<_>>();
        self.run_bpftool(&arg_refs)
    }

    pub fn ensure_attached(&self, interface: &str) -> Result<BpfBackendAttachReport, String> {
        let pins = BpfPins::new(&self.pin_dir);
        if !matches!(pins.state(), BpfPinState::Complete) {
            return Err("eBPF download backend is not loaded".to_string());
        }

        let socket_program = pins.socket_program_pin();
        let socket_program_id = self.pinned_program_id(&socket_program)?;
        let attached_socket_ids = self.attached_cgroup_socket_program_ids()?;
        let mut stale_cgroup_detached = 0usize;
        for program_id in attached_socket_ids
            .iter()
            .copied()
            .filter(|program_id| *program_id != socket_program_id)
        {
            let program_id_arg = program_id.to_string();
            self.run_bpftool(&[
                "cgroup",
                "detach",
                path_arg(&self.cgroup_root).as_str(),
                "cgroup_inet_sock_create",
                "id",
                program_id_arg.as_str(),
            ])?;
            stale_cgroup_detached += 1;
        }

        let cgroup_attached = if attached_socket_ids.contains(&socket_program_id) {
            false
        } else {
            self.run_bpftool(&[
                "cgroup",
                "attach",
                path_arg(&self.cgroup_root).as_str(),
                "cgroup_inet_sock_create",
                "pinned",
                path_arg(&socket_program).as_str(),
                "multi",
            ])?;
            true
        };

        let legacy_tcx_detached = if self.tcx_ingress_attached(interface)? {
            self.run_bpftool(&["net", "detach", "tcx_ingress", "dev", interface])?;
            true
        } else {
            false
        };

        Ok(BpfBackendAttachReport {
            interface: interface.to_string(),
            cgroup_root: self.cgroup_root.clone(),
            cgroup_attached,
            stale_cgroup_detached,
            legacy_tcx_detached,
        })
    }

    fn rollback_initialization(&self) -> Result<(), String> {
        if !self.pin_dir.exists() {
            return Ok(());
        }

        let mut errors = Vec::new();
        match self.attached_cgroup_socket_program_ids() {
            Ok(program_ids) => {
                for program_id in program_ids {
                    let program_id_arg = program_id.to_string();
                    if let Err(error) = self.run_bpftool(&[
                        "cgroup",
                        "detach",
                        path_arg(&self.cgroup_root).as_str(),
                        "cgroup_inet_sock_create",
                        "id",
                        program_id_arg.as_str(),
                    ]) {
                        errors.push(error);
                    }
                }
            }
            Err(error) => errors.push(error),
        }

        if let Err(error) = fs::remove_dir_all(&self.pin_dir) {
            errors.push(format!(
                "failed to remove BPF pin directory {}: {error}",
                self.pin_dir.display()
            ));
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    fn attached_cgroup_socket_program_ids(&self) -> Result<Vec<u32>, String> {
        let output =
            self.bpftool_output(&["cgroup", "show", path_arg(&self.cgroup_root).as_str()])?;
        Ok(attached_program_ids(&output, SOCKET_PROGRAM_NAME))
    }

    fn tcx_ingress_attached(&self, interface: &str) -> Result<bool, String> {
        let output = self.bpftool_output(&["net", "show", "dev", interface])?;
        Ok(bpf_attachment_present(&output, LEGACY_TCX_PROGRAM_NAME))
    }

    fn pinned_program_id(&self, program_pin: &Path) -> Result<u32, String> {
        let output =
            self.bpftool_output(&["prog", "show", "pinned", path_arg(program_pin).as_str()])?;
        parse_pinned_program_id(&output).ok_or_else(|| {
            format!(
                "could not parse BPF program id from {}",
                program_pin.display()
            )
        })
    }

    pub fn sync_cgroup_mark_map(
        &self,
        entries: &[BpfCgroupMarkEntry],
    ) -> Result<BpfCgroupMarkSyncReport, String> {
        let pins = BpfPins::new(&self.pin_dir);
        if !matches!(pins.state(), BpfPinState::Complete) {
            return Err("eBPF download backend is not loaded".to_string());
        }

        let map_pin = pins.cgroup_mark_map_pin();
        let existing_keys = self.cgroup_mark_map_keys(&map_pin)?;
        let mut desired_keys = HashSet::new();
        let mut updates = Vec::new();
        let mut skipped_missing_cgroups = Vec::new();

        for entry in entries {
            match self.cgroup_id_for_path(&entry.cgroup_path) {
                Ok(cgroup_id) => {
                    let key = cgroup_id.to_ne_bytes().to_vec();
                    desired_keys.insert(key.clone());
                    updates.push((key, entry.mark));
                }
                Err(error) => {
                    skipped_missing_cgroups.push(format!("{} ({error})", entry.cgroup_path));
                }
            }
        }

        let mut deleted_entries = 0usize;
        for key in existing_keys {
            if !desired_keys.contains(&key) {
                self.delete_cgroup_mark_map_key(&map_pin, &key)?;
                deleted_entries += 1;
            }
        }

        let mut updated_entries = 0usize;
        for (key, mark) in updates {
            self.update_cgroup_mark_map_key(&map_pin, &key, mark)?;
            updated_entries += 1;
        }

        Ok(BpfCgroupMarkSyncReport {
            desired_entries: entries.len(),
            updated_entries,
            deleted_entries,
            skipped_missing_cgroups,
        })
    }

    fn cgroup_mark_map_keys(&self, map_pin: &Path) -> Result<Vec<Vec<u8>>, String> {
        let map_pin = path_arg(map_pin);
        let output = self.bpftool_output(&["-j", "map", "dump", "pinned", &map_pin])?;
        parse_bpftool_map_dump_keys(&output)
    }

    fn update_cgroup_mark_map_key(
        &self,
        map_pin: &Path,
        key: &[u8],
        mark: u32,
    ) -> Result<(), String> {
        let mut args = vec![
            "map".to_string(),
            "update".to_string(),
            "pinned".to_string(),
            path_arg(map_pin),
            "key".to_string(),
            "hex".to_string(),
        ];
        args.extend(hex_bytes(key));
        args.extend(["value".to_string(), "hex".to_string()]);
        args.extend(hex_bytes(&mark.to_ne_bytes()));
        args.push("any".to_string());
        self.run_bpftool_owned(&args)
    }

    fn delete_cgroup_mark_map_key(&self, map_pin: &Path, key: &[u8]) -> Result<(), String> {
        let mut args = vec![
            "map".to_string(),
            "delete".to_string(),
            "pinned".to_string(),
            path_arg(map_pin),
            "key".to_string(),
            "hex".to_string(),
        ];
        args.extend(hex_bytes(key));
        self.run_bpftool_owned(&args)
    }

    fn cgroup_id_for_path(&self, cgroup_path: &str) -> Result<u64, String> {
        let normalized = normalized_cgroup_path(cgroup_path)?;
        let absolute_path = self.cgroup_root.join(&normalized);
        let metadata = fs::metadata(&absolute_path)
            .map_err(|e| format!("{}: {e}", absolute_path.display()))?;
        Ok(metadata.ino())
    }
}
fn path_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

struct BpfPins {
    program_dir: PathBuf,
    map_dir: PathBuf,
}

impl BpfPins {
    fn new(pin_dir: &Path) -> Self {
        Self {
            program_dir: pin_dir.join("programs"),
            map_dir: pin_dir.join("maps"),
        }
    }

    fn program_dir(&self) -> &Path {
        &self.program_dir
    }

    fn map_dir(&self) -> &Path {
        &self.map_dir
    }

    fn socket_program_pin(&self) -> PathBuf {
        self.program_dir.join(SOCKET_PROGRAM_NAME)
    }

    fn ingress_action_program_pin(&self) -> PathBuf {
        self.program_dir.join(INGRESS_ACTION_PROGRAM_NAME)
    }

    fn cgroup_mark_map_pin(&self) -> PathBuf {
        self.map_dir.join(CGROUP_MARK_MAP_NAME)
    }

    fn state(&self) -> BpfPinState {
        let expected = [
            self.socket_program_pin(),
            self.ingress_action_program_pin(),
            self.map_dir.join(CGROUP_MARK_MAP_NAME),
        ];
        let missing = expected
            .iter()
            .filter(|path| !path.exists())
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>();

        if missing.is_empty() {
            BpfPinState::Complete
        } else if missing.len() == expected.len() {
            BpfPinState::Absent
        } else {
            BpfPinState::Partial(missing)
        }
    }
}

fn bpf_attachment_present(output: &str, program_name: &str) -> bool {
    output.lines().any(|line| line.contains(program_name))
}

fn attached_program_ids(output: &str, program_name: &str) -> Vec<u32> {
    output
        .lines()
        .filter(|line| line.contains(program_name))
        .filter_map(|line| line.split_whitespace().next())
        .filter_map(|token| token.parse::<u32>().ok())
        .collect()
}

fn parse_pinned_program_id(output: &str) -> Option<u32> {
    output
        .split_once(':')
        .and_then(|(id, _)| id.trim().parse::<u32>().ok())
}

fn normalized_cgroup_path(path: &str) -> Result<String, String> {
    let normalized = path.trim().trim_start_matches('/').trim_end_matches('/');
    if normalized.is_empty() {
        Err("application cgroup path is empty".to_string())
    } else {
        Ok(normalized.to_string())
    }
}

fn hex_bytes(bytes: &[u8]) -> Vec<String> {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_bpftool_map_dump_keys(output: &str) -> Result<Vec<Vec<u8>>, String> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let value: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("failed to parse bpftool map dump JSON: {e}"))?;
    let entries = value
        .as_array()
        .ok_or_else(|| "bpftool map dump JSON is not an array".to_string())?;
    entries
        .iter()
        .map(|entry| {
            let key = entry
                .get("key")
                .ok_or_else(|| "bpftool map dump entry is missing key".to_string())?;
            parse_bpftool_hex_bytes(key)
        })
        .collect()
}

fn parse_bpftool_hex_bytes(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    match value {
        serde_json::Value::Array(bytes) => bytes
            .iter()
            .map(|byte| match byte {
                serde_json::Value::String(hex) => parse_hex_byte(hex),
                serde_json::Value::Number(number) => number
                    .as_u64()
                    .filter(|value| *value <= u64::from(u8::MAX))
                    .map(|value| value as u8)
                    .ok_or_else(|| format!("invalid bpftool byte value: {number}")),
                other => Err(format!("invalid bpftool byte value: {other}")),
            })
            .collect(),
        serde_json::Value::String(hex) => hex
            .split_whitespace()
            .map(parse_hex_byte)
            .collect::<Result<Vec<_>, _>>(),
        other => Err(format!("invalid bpftool key format: {other}")),
    }
}

fn parse_hex_byte(value: &str) -> Result<u8, String> {
    let value = value.trim().trim_start_matches("0x");
    u8::from_str_radix(value, 16).map_err(|e| format!("invalid hex byte {value}: {e}"))
}

enum BpfPinState {
    Complete,
    Partial(Vec<String>),
    Absent,
}

fn command_output_with_retry(binary: &str, args: &[&str]) -> Result<Output, String> {
    let mut last_error = None;
    for _ in 0..3 {
        match Command::new(binary).args(args).output() {
            Ok(output) => return Ok(output),
            Err(error) if error.raw_os_error() == Some(libc::ETXTBSY) => {
                last_error = Some(error);
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(format!("failed to run {binary}: {error}")),
        }
    }
    let error = last_error
        .map(|error| error.to_string())
        .unwrap_or_else(|| "unknown error".to_string());
    Err(format!("failed to run {binary}: {error}"))
}

fn command_error(binary: &str, args: &[&str], output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    let command = std::iter::once(binary)
        .chain(args.iter().copied())
        .collect::<Vec<_>>()
        .join(" ");
    format!("{command} failed: {}", stderr.trim())
}

pub fn initialize_download_backend(
    mode: DownloadBackendMode,
    backend: &BpfBackend,
    get_interface: impl FnOnce() -> Result<String, String>,
) -> Result<(Option<BpfBackend>, DownloadBackendStatus), String> {
    match mode {
        DownloadBackendMode::Legacy => {
            backend.rollback_initialization().map_err(|error| {
                format!("could not disable existing eBPF download backend for legacy mode: {error}")
            })?;
            println!("netcenterd: application download backend: legacy flower");
            Ok((
                None,
                DownloadBackendStatus {
                    configured_mode: mode,
                    resolved_backend: ResolvedBackend::Legacy,
                    fallback_reason: None,
                    bpf_object_path: backend.object_path.display().to_string(),
                    bpf_object_exists: backend.object_path.is_file(),
                    bpf_object_loaded: false,
                    restart_required: false,
                    environment_override_active: false,
                },
            ))
        }
        DownloadBackendMode::Ebpf => {
            if let Err(error) = backend.ensure_loaded() {
                let cleanup = backend
                    .rollback_initialization()
                    .err()
                    .map(|cleanup| {
                        format!("; additionally failed to roll back eBPF state: {cleanup}")
                    })
                    .unwrap_or_default();
                let err_msg = format!("could not load eBPF download backend: {error}{cleanup}");
                eprintln!("netcenterd: {err_msg}");
                return Err(err_msg);
            }
            let interface = match get_interface() {
                Ok(interface) => interface,
                Err(error) => {
                    let cleanup = backend
                        .rollback_initialization()
                        .err()
                        .map(|cleanup| {
                            format!("; additionally failed to roll back eBPF state: {cleanup}")
                        })
                        .unwrap_or_default();
                    let err_msg =
                        format!("could not determine default interface: {error}{cleanup}");
                    eprintln!("netcenterd: {err_msg}");
                    return Err(err_msg);
                }
            };
            if let Err(error) = backend.ensure_attached(&interface) {
                let cleanup = backend
                    .rollback_initialization()
                    .err()
                    .map(|cleanup| {
                        format!("; additionally failed to roll back eBPF state: {cleanup}")
                    })
                    .unwrap_or_default();
                let err_msg = format!("could not attach eBPF download backend: {error}{cleanup}");
                eprintln!("netcenterd: {err_msg}");
                return Err(err_msg);
            }
            println!("netcenterd: application download backend: eBPF");
            Ok((
                Some(backend.clone()),
                DownloadBackendStatus {
                    configured_mode: mode,
                    resolved_backend: ResolvedBackend::Ebpf,
                    fallback_reason: None,
                    bpf_object_path: backend.object_path.display().to_string(),
                    bpf_object_exists: backend.object_path.is_file(),
                    bpf_object_loaded: true,
                    restart_required: false,
                    environment_override_active: false,
                },
            ))
        }
        DownloadBackendMode::Auto => {
            let fallback_reason = match backend.ensure_loaded() {
                Ok(_) => match get_interface() {
                    Ok(interface) => match backend.ensure_attached(&interface) {
                        Ok(_) => {
                            println!("netcenterd: application download backend: eBPF");
                            return Ok((
                                Some(backend.clone()),
                                DownloadBackendStatus {
                                    configured_mode: mode,
                                    resolved_backend: ResolvedBackend::Ebpf,
                                    fallback_reason: None,
                                    bpf_object_path: backend.object_path.display().to_string(),
                                    bpf_object_exists: backend.object_path.is_file(),
                                    bpf_object_loaded: true,
                                    restart_required: false,
                                    environment_override_active: false,
                                },
                            ));
                        }
                        Err(error) => format!("attach failed: {error}"),
                    },
                    Err(error) => format!("default interface detection failed: {error}"),
                },
                Err(error) => format!("load failed: {error}"),
            };

            if let Err(error) = backend.rollback_initialization() {
                let error = format!(
                    "could not safely fall back to legacy after {fallback_reason}: {error}"
                );
                eprintln!("netcenterd: {error}");
                return Err(error);
            }
            eprintln!(
                "netcenterd: eBPF unavailable in auto mode; using legacy flower: {fallback_reason}"
            );
            Ok((
                None,
                DownloadBackendStatus {
                    configured_mode: mode,
                    resolved_backend: ResolvedBackend::Legacy,
                    fallback_reason: Some(fallback_reason),
                    bpf_object_path: backend.object_path.display().to_string(),
                    bpf_object_exists: backend.object_path.is_file(),
                    bpf_object_loaded: false,
                    restart_required: false,
                    environment_override_active: false,
                },
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn reports_complete_existing_pins_without_running_bpftool() {
        let temp_dir = temp_dir("bpf-existing-pins");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        fs::write(&object_path, "object").unwrap();
        create_expected_pins(&pin_dir);

        let backend = BpfBackend::new(
            "/missing-bpftool",
            object_path.clone(),
            pin_dir.clone(),
            temp_dir.join("cgroup"),
        );
        let report = backend.ensure_loaded().unwrap();

        assert_eq!(
            report,
            BpfBackendLoadReport {
                object_path,
                pin_dir,
                loaded: false
            }
        );
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn loads_object_and_pins_with_bpftool() {
        let temp_dir = temp_dir("bpf-load");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nmkdir -p '{}/programs' '{}/maps'\ntouch '{}/programs/{}' '{}/programs/{}' '{}/maps/{}'\n",
                log_path.display(),
                pin_dir.display(),
                pin_dir.display(),
                pin_dir.display(),
                SOCKET_PROGRAM_NAME,
                pin_dir.display(),
                INGRESS_ACTION_PROGRAM_NAME,
                pin_dir.display(),
                CGROUP_MARK_MAP_NAME
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path.clone(),
            pin_dir.clone(),
            temp_dir.join("cgroup"),
        );
        let report = backend.ensure_loaded().unwrap();

        assert_eq!(
            report,
            BpfBackendLoadReport {
                object_path: object_path.clone(),
                pin_dir: pin_dir.clone(),
                loaded: true
            }
        );
        let log = fs::read_to_string(log_path).unwrap();
        assert!(log.contains(&format!(
            "prog loadall {} {}/programs pinmaps {}/maps",
            object_path.display(),
            pin_dir.display(),
            pin_dir.display()
        )));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn reloads_partial_pin_state() {
        let temp_dir = temp_dir("bpf-partial-pins");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        fs::create_dir_all(pin_dir.join("programs")).unwrap();
        fs::write(pin_dir.join("programs").join(SOCKET_PROGRAM_NAME), "").unwrap();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nmkdir -p '{}/programs' '{}/maps'\ntouch '{}/programs/{}' '{}/programs/{}' '{}/maps/{}'\n",
                log_path.display(),
                pin_dir.display(),
                pin_dir.display(),
                pin_dir.display(),
                SOCKET_PROGRAM_NAME,
                pin_dir.display(),
                INGRESS_ACTION_PROGRAM_NAME,
                pin_dir.display(),
                CGROUP_MARK_MAP_NAME
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path.clone(),
            pin_dir.clone(),
            temp_dir.join("cgroup"),
        );
        let report = backend.ensure_loaded().unwrap();

        assert_eq!(
            report,
            BpfBackendLoadReport {
                object_path,
                pin_dir,
                loaded: true,
            }
        );
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn attaches_cgroup_and_leaves_tcx_detached_when_missing() {
        let temp_dir = temp_dir("bpf-attach-missing");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let cgroup_root = temp_dir.join("cgroup");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        fs::create_dir_all(&cgroup_root).unwrap();
        create_expected_pins(&pin_dir);
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  prog\\ show\\ pinned*) echo '42: cgroup_sock  name {}' ;;\n  cgroup\\ show*) exit 0 ;;\n  net\\ show*) exit 0 ;;\nesac\nexit 0\n",
                log_path.display(),
                SOCKET_PROGRAM_NAME
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path,
            pin_dir.clone(),
            cgroup_root.clone(),
        );
        let report = backend.ensure_attached("wlan0").unwrap();

        assert_eq!(
            report,
            BpfBackendAttachReport {
                interface: "wlan0".to_string(),
                cgroup_root: cgroup_root.clone(),
                cgroup_attached: true,
                stale_cgroup_detached: 0,
                legacy_tcx_detached: false,
            }
        );
        let log = fs::read_to_string(log_path).unwrap();
        assert!(log.contains(&format!(
            "cgroup attach {} cgroup_inet_sock_create pinned {}/programs/{} multi",
            cgroup_root.display(),
            pin_dir.display(),
            SOCKET_PROGRAM_NAME
        )));
        assert!(!log.contains("net attach tcx_ingress"));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn skips_existing_current_cgroup_attachment() {
        let temp_dir = temp_dir("bpf-attach-existing");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let cgroup_root = temp_dir.join("cgroup");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        fs::create_dir_all(&cgroup_root).unwrap();
        create_expected_pins(&pin_dir);
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  prog\\ show\\ pinned*) echo '42: cgroup_sock  name {}' ;;\n  cgroup\\ show*) echo '42 cgroup_inet_sock_create multi {}' ;;\n  net\\ show*) exit 0 ;;\nesac\nexit 0\n",
                log_path.display(),
                SOCKET_PROGRAM_NAME,
                SOCKET_PROGRAM_NAME
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path,
            pin_dir,
            cgroup_root.clone(),
        );
        let report = backend.ensure_attached("wlan0").unwrap();

        assert_eq!(
            report,
            BpfBackendAttachReport {
                interface: "wlan0".to_string(),
                cgroup_root,
                cgroup_attached: false,
                stale_cgroup_detached: 0,
                legacy_tcx_detached: false,
            }
        );
        let log = fs::read_to_string(log_path).unwrap();
        assert!(!log.contains("cgroup attach"));
        assert!(!log.contains("net attach"));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn detaches_stale_cgroup_program_and_legacy_tcx_attachment() {
        let temp_dir = temp_dir("bpf-detach-stale");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let cgroup_root = temp_dir.join("cgroup");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        fs::create_dir_all(&cgroup_root).unwrap();
        create_expected_pins(&pin_dir);
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  prog\\ show\\ pinned*) echo '42: cgroup_sock  name {}' ;;\n  cgroup\\ show*) echo '41 cgroup_inet_sock_create multi {}' ;;\n  net\\ show*) echo 'wlan0 tcx/ingress {} prog_id 90' ;;\nesac\nexit 0\n",
                log_path.display(),
                SOCKET_PROGRAM_NAME,
                SOCKET_PROGRAM_NAME,
                LEGACY_TCX_PROGRAM_NAME
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path,
            pin_dir.clone(),
            cgroup_root.clone(),
        );
        let report = backend.ensure_attached("wlan0").unwrap();

        assert_eq!(
            report,
            BpfBackendAttachReport {
                interface: "wlan0".to_string(),
                cgroup_root: cgroup_root.clone(),
                cgroup_attached: true,
                stale_cgroup_detached: 1,
                legacy_tcx_detached: true,
            }
        );
        let log = fs::read_to_string(log_path).unwrap();
        assert!(log.contains(&format!(
            "cgroup detach {} cgroup_inet_sock_create id 41",
            cgroup_root.display()
        )));
        assert!(log.contains(&format!(
            "cgroup attach {} cgroup_inet_sock_create pinned {}/programs/{} multi",
            cgroup_root.display(),
            pin_dir.display(),
            SOCKET_PROGRAM_NAME
        )));
        assert!(log.contains("net detach tcx_ingress dev wlan0"));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn detects_attachment_by_program_name() {
        assert!(bpf_attachment_present(
            "91: sched_cls name netcenter_ingress_mark tag abc",
            LEGACY_TCX_PROGRAM_NAME
        ));
        assert!(!bpf_attachment_present(
            "91: sched_cls name other_program tag abc",
            LEGACY_TCX_PROGRAM_NAME
        ));
    }

    #[test]
    fn syncs_cgroup_mark_map_and_deletes_stale_keys() {
        let temp_dir = temp_dir("bpf-map-sync");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let cgroup_root = temp_dir.join("cgroup");
        let cgroup_path = cgroup_root.join("user.slice/app-example.scope");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        fs::create_dir_all(&cgroup_path).unwrap();
        create_expected_pins(&pin_dir);
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  -j\\ map\\ dump*) echo '[{{\"key\":[\"0x01\",\"0x02\",\"0x03\",\"0x04\",\"0x05\",\"0x06\",\"0x07\",\"0x08\"]}}]' ;;\nesac\nexit 0\n",
                log_path.display()
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path,
            pin_dir.clone(),
            cgroup_root,
        );
        let report = backend
            .sync_cgroup_mark_map(&[BpfCgroupMarkEntry {
                cgroup_path: "/user.slice/app-example.scope".to_string(),
                mark: 0x4e43_1234,
            }])
            .unwrap();

        assert_eq!(
            report,
            BpfCgroupMarkSyncReport {
                desired_entries: 1,
                updated_entries: 1,
                deleted_entries: 1,
                skipped_missing_cgroups: Vec::new(),
            }
        );
        let cgroup_id = fs::metadata(&cgroup_path).unwrap().ino();
        let expected_key = hex_bytes(&cgroup_id.to_ne_bytes()).join(" ");
        let expected_value = hex_bytes(&0x4e43_1234u32.to_ne_bytes()).join(" ");
        let log = fs::read_to_string(log_path).unwrap();
        assert!(log.contains(&format!(
            "map delete pinned {}/maps/{} key hex 01 02 03 04 05 06 07 08",
            pin_dir.display(),
            CGROUP_MARK_MAP_NAME
        )));
        assert!(log.contains(&format!(
            "map update pinned {}/maps/{} key hex {} value hex {} any",
            pin_dir.display(),
            CGROUP_MARK_MAP_NAME,
            expected_key,
            expected_value
        )));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn sync_cgroup_mark_map_reports_missing_cgroups() {
        let temp_dir = temp_dir("bpf-map-missing-cgroup");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let cgroup_root = temp_dir.join("cgroup");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        fs::create_dir_all(&cgroup_root).unwrap();
        create_expected_pins(&pin_dir);
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  -j\\ map\\ dump*) echo '[]' ;;\nesac\nexit 0\n",
                log_path.display()
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path,
            pin_dir,
            cgroup_root,
        );
        let report = backend
            .sync_cgroup_mark_map(&[BpfCgroupMarkEntry {
                cgroup_path: "/missing.scope".to_string(),
                mark: 0x4e43_1234,
            }])
            .unwrap();

        assert_eq!(report.desired_entries, 1);
        assert_eq!(report.updated_entries, 0);
        assert_eq!(report.deleted_entries, 0);
        assert_eq!(report.skipped_missing_cgroups.len(), 1);
        assert!(report.skipped_missing_cgroups[0].contains("/missing.scope"));
        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn parses_bpftool_map_dump_keys() {
        let keys =
            parse_bpftool_map_dump_keys(r#"[{"key":["0x01","0x02"]},{"key":"03 04"}]"#).unwrap();

        assert_eq!(keys, vec![vec![1, 2], vec![3, 4]]);
    }

    fn create_expected_pins(pin_dir: &Path) {
        fs::create_dir_all(pin_dir.join("programs")).unwrap();
        fs::create_dir_all(pin_dir.join("maps")).unwrap();
        fs::write(pin_dir.join("programs").join(SOCKET_PROGRAM_NAME), "").unwrap();
        fs::write(
            pin_dir.join("programs").join(INGRESS_ACTION_PROGRAM_NAME),
            "",
        )
        .unwrap();
        fs::write(pin_dir.join("maps").join(CGROUP_MARK_MAP_NAME), "").unwrap();
    }

    fn write_executable_script(path: &Path, content: &str) {
        fs::write(path, content).unwrap();
        let mut permissions = fs::metadata(path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();
    }

    #[test]
    fn default_backend_uses_installed_bpf_object_path_and_allows_env_override() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap();
        let previous = std::env::var_os("NETCENTER_BPF_OBJECT");

        unsafe {
            std::env::remove_var("NETCENTER_BPF_OBJECT");
        }
        assert_eq!(
            BpfBackend::from_environment().object_path,
            PathBuf::from(DEFAULT_OBJECT_PATH)
        );

        unsafe {
            std::env::set_var("NETCENTER_BPF_OBJECT", "/tmp/netcenter-test.bpf.o");
        }
        assert_eq!(
            BpfBackend::from_environment().object_path,
            PathBuf::from("/tmp/netcenter-test.bpf.o")
        );

        unsafe {
            match previous {
                Some(value) => std::env::set_var("NETCENTER_BPF_OBJECT", value),
                None => std::env::remove_var("NETCENTER_BPF_OBJECT"),
            }
        }
    }

    #[test]
    fn test_initialize_backend_legacy() {
        let temp_dir = temp_dir("backend-legacy-test");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        write_executable_script(
            &script_path,
            &format!("echo hello >> '{}'", log_path.display()),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            temp_dir.join("nonexistent.o"),
            temp_dir.join("pins"),
            temp_dir.join("cgroup"),
        );

        let res = initialize_download_backend(DownloadBackendMode::Legacy, &backend, || {
            Ok("wlan0".to_string())
        });

        assert!(res.is_ok());
        let (opt, status) = res.unwrap();
        assert!(opt.is_none());
        assert_eq!(status.configured_mode, DownloadBackendMode::Legacy);
        assert_eq!(status.resolved_backend, ResolvedBackend::Legacy);
        assert_eq!(status.fallback_reason, None);

        // Legacy mode should not run BPF load/attach commands
        assert!(!log_path.exists());

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn test_initialize_backend_ebpf_loud_fail() {
        let temp_dir = temp_dir("backend-ebpf-test");
        let script_path = temp_dir.join("fake-bpftool");
        write_executable_script(&script_path, "exit 1");

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            temp_dir.join("nonexistent.o"),
            temp_dir.join("pins"),
            temp_dir.join("cgroup"),
        );

        let res = initialize_download_backend(DownloadBackendMode::Ebpf, &backend, || {
            Ok("wlan0".to_string())
        });

        assert!(res.is_err());
        assert!(res.unwrap_err().contains("BPF object not found"));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn test_initialize_backend_auto_fallback() {
        let temp_dir = temp_dir("backend-auto-test");
        let script_path = temp_dir.join("fake-bpftool");
        write_executable_script(&script_path, "exit 1");

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            temp_dir.join("nonexistent.o"),
            temp_dir.join("pins"),
            temp_dir.join("cgroup"),
        );

        let res = initialize_download_backend(DownloadBackendMode::Auto, &backend, || {
            Ok("wlan0".to_string())
        });

        assert!(res.is_ok());
        let (opt, status) = res.unwrap();
        assert!(opt.is_none());
        assert_eq!(status.configured_mode, DownloadBackendMode::Auto);
        assert_eq!(status.resolved_backend, ResolvedBackend::Legacy);
        assert!(
            status
                .fallback_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("BPF object not found"))
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn auto_fallback_removes_pins_and_detaches_socket_program() {
        let temp_dir = temp_dir("backend-auto-rollback");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let cgroup_root = temp_dir.join("cgroup");
        let log_path = temp_dir.join("bpftool-args");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        fs::create_dir_all(&cgroup_root).unwrap();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$*\" in\n  prog\\ loadall*) mkdir -p '{}/programs' '{}/maps'; touch '{}/programs/{}' '{}/programs/{}' '{}/maps/{}' ;;\n  prog\\ show\\ pinned*) echo '42: cgroup_sock name {}' ;;\n  cgroup\\ show*) echo '42 cgroup_inet_sock_create multi {}' ;;\n  net\\ show*) exit 1 ;;\nesac\nexit 0\n",
                log_path.display(),
                pin_dir.display(),
                pin_dir.display(),
                pin_dir.display(),
                SOCKET_PROGRAM_NAME,
                pin_dir.display(),
                INGRESS_ACTION_PROGRAM_NAME,
                pin_dir.display(),
                CGROUP_MARK_MAP_NAME,
                SOCKET_PROGRAM_NAME,
                SOCKET_PROGRAM_NAME,
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path,
            pin_dir.clone(),
            cgroup_root.clone(),
        );

        let (_, status) = initialize_download_backend(DownloadBackendMode::Auto, &backend, || {
            Ok("wlan0".to_string())
        })
        .unwrap();

        assert_eq!(status.resolved_backend, ResolvedBackend::Legacy);
        assert!(!pin_dir.exists());
        let log = fs::read_to_string(log_path).unwrap();
        assert!(log.contains(&format!(
            "cgroup detach {} cgroup_inet_sock_create id 42",
            cgroup_root.display()
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn auto_mode_fails_when_partial_state_cannot_be_safely_rolled_back() {
        let temp_dir = temp_dir("backend-auto-rollback-failure");
        let object_path = temp_dir.join("netcenter_mark.bpf.o");
        let pin_dir = temp_dir.join("pins");
        let cgroup_root = temp_dir.join("cgroup");
        let script_path = temp_dir.join("fake-bpftool");
        fs::write(&object_path, "object").unwrap();
        fs::create_dir_all(&cgroup_root).unwrap();
        write_executable_script(
            &script_path,
            &format!(
                "#!/bin/sh\ncase \"$*\" in\n  prog\\ loadall*) mkdir -p '{}/programs' '{}/maps'; touch '{}/programs/{}' '{}/programs/{}' '{}/maps/{}'; exit 0 ;;\n  prog\\ show\\ pinned*) echo '42: cgroup_sock name {}'; exit 0 ;;\n  cgroup\\ show*) exit 1 ;;\nesac\nexit 0\n",
                pin_dir.display(),
                pin_dir.display(),
                pin_dir.display(),
                SOCKET_PROGRAM_NAME,
                pin_dir.display(),
                INGRESS_ACTION_PROGRAM_NAME,
                pin_dir.display(),
                CGROUP_MARK_MAP_NAME,
                SOCKET_PROGRAM_NAME,
            ),
        );

        let backend = BpfBackend::new(
            script_path.to_string_lossy().into_owned(),
            object_path,
            pin_dir.clone(),
            cgroup_root,
        );

        let error = initialize_download_backend(DownloadBackendMode::Auto, &backend, || {
            Ok("wlan0".to_string())
        })
        .unwrap_err();

        assert!(error.contains("could not safely fall back to legacy"));
        assert!(!pin_dir.exists());

        fs::remove_dir_all(temp_dir).unwrap();
    }

    fn temp_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }
}
