use netcenter_core::{Direction, LimitMode, Rule, RuleTarget};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use tokio::sync::Mutex;
use zbus::interface;
use zbus::message::Header;

const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";
const MODIFY_RULES_ACTION_ID: &str = "io.github.netcenter.modify-rules";
const DOWNLOAD_IFB: &str = "ifb-netcenter";
const DOWNLOAD_FILTER_PREF: &str = "49152";

struct DaemonState {
    rules: Vec<Rule>,
    rules_path: PathBuf,
}

impl DaemonState {
    fn load(path: PathBuf) -> Result<Self, String> {
        let rules = if path.exists() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            serde_json::from_str(&content)
                .map_err(|e| format!("failed to parse {}: {e}", path.display()))?
        } else {
            Vec::new()
        };

        Ok(Self {
            rules,
            rules_path: path,
        })
    }

    fn save(&self) -> Result<(), String> {
        let parent = self
            .rules_path
            .parent()
            .ok_or_else(|| "rules path has no parent directory".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;

        let json = serde_json::to_vec_pretty(&self.rules)
            .map_err(|e| format!("failed to serialize rules: {e}"))?;
        let temp_path = self.rules_path.with_extension("tmp");
        let mut temp = File::create(&temp_path)
            .map_err(|e| format!("failed to create {}: {e}", temp_path.display()))?;
        temp.write_all(&json)
            .map_err(|e| format!("failed to write {}: {e}", temp_path.display()))?;
        temp.sync_all()
            .map_err(|e| format!("failed to sync {}: {e}", temp_path.display()))?;
        fs::rename(&temp_path, &self.rules_path).map_err(|e| {
            format!(
                "failed to rename {} to {}: {e}",
                temp_path.display(),
                self.rules_path.display()
            )
        })?;
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|e| format!("failed to sync {}: {e}", parent.display()))?;
        Ok(())
    }
}

#[derive(Clone)]
struct TrafficControl {
    tc_binary: String,
    ip_binary: String,
}

impl TrafficControl {
    fn from_environment() -> Self {
        Self {
            tc_binary: std::env::var("NETCENTER_TC").unwrap_or_else(|_| "tc".to_string()),
            ip_binary: std::env::var("NETCENTER_IP").unwrap_or_else(|_| "ip".to_string()),
        }
    }

    fn apply_global_upload(&self, bytes_per_second: u64) -> Result<String, String> {
        if bytes_per_second == 0 {
            return Err("upload limit must be greater than zero".to_string());
        }
        let bits_per_second = bytes_per_second
            .checked_mul(8)
            .ok_or_else(|| "upload limit is too large".to_string())?;
        let interface = default_interface()?;
        self.run_tc(&[
            "qdisc",
            "replace",
            "dev",
            &interface,
            "root",
            "cake",
            "bandwidth",
            &format!("{bits_per_second}bit"),
        ])?;
        Ok(interface)
    }

    fn clear_global_upload(&self) -> Result<Option<String>, String> {
        let interface = default_interface()?;
        if !self.has_root_cake_qdisc(&interface)? {
            return Ok(None);
        }
        self.run_tc(&["qdisc", "del", "dev", &interface, "root"])?;
        Ok(Some(interface))
    }

    fn apply_global_download(&self, bytes_per_second: u64) -> Result<String, String> {
        if bytes_per_second == 0 {
            return Err("download limit must be greater than zero".to_string());
        }
        let bits_per_second = bytes_per_second
            .checked_mul(8)
            .ok_or_else(|| "download limit is too large".to_string())?;
        let interface = default_interface()?;

        let created_ifb = if !self.ifb_exists()? {
            if self.has_ingress_qdisc(&interface)? {
                return Err(format!(
                    "{interface} already has ingress traffic-control configuration; refusing to overwrite it"
                ));
            }
            self.run_ip(&["link", "add", DOWNLOAD_IFB, "type", "ifb"])?;
            true
        } else {
            false
        };

        let setup_result = (|| {
            if created_ifb {
                self.run_ip(&["link", "set", "dev", DOWNLOAD_IFB, "up"])?;
                self.run_tc(&[
                    "qdisc", "add", "dev", &interface, "handle", "ffff:", "ingress",
                ])?;
            }

            self.run_tc(&[
                "filter",
                "replace",
                "dev",
                &interface,
                "parent",
                "ffff:",
                "protocol",
                "all",
                "pref",
                DOWNLOAD_FILTER_PREF,
                "u32",
                "match",
                "u32",
                "0",
                "0",
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                DOWNLOAD_IFB,
            ])?;
            self.run_tc(&[
                "qdisc",
                "replace",
                "dev",
                DOWNLOAD_IFB,
                "root",
                "cake",
                "bandwidth",
                &format!("{bits_per_second}bit"),
            ])
        })();

        if let Err(error) = setup_result {
            if created_ifb {
                self.cleanup_partial_download_setup(&interface);
            }
            return Err(error);
        }
        Ok(interface)
    }

    fn clear_global_download(&self) -> Result<Option<String>, String> {
        let interface = default_interface()?;
        if !self.ifb_exists()? {
            return Ok(None);
        }

        self.run_tc(&[
            "filter",
            "del",
            "dev",
            &interface,
            "parent",
            "ffff:",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ])?;
        if !self.has_ingress_filters(&interface)? {
            self.run_tc(&["qdisc", "del", "dev", &interface, "ingress"])?;
        }
        self.run_tc(&["qdisc", "del", "dev", DOWNLOAD_IFB, "root"])?;
        self.run_ip(&["link", "del", DOWNLOAD_IFB])?;
        Ok(Some(interface))
    }

    fn has_root_cake_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = Command::new(&self.tc_binary)
            .args(["qdisc", "show", "dev", interface])
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.tc_binary))?;
        if !output.status.success() {
            return Err(command_error(&self.tc_binary, &output));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout
            .lines()
            .any(|line| line.contains("qdisc cake ") && line.contains(" root ")))
    }

    fn cleanup_partial_download_setup(&self, interface: &str) {
        let _ = self.run_tc(&[
            "filter",
            "del",
            "dev",
            interface,
            "parent",
            "ffff:",
            "pref",
            DOWNLOAD_FILTER_PREF,
        ]);
        let _ = self.run_tc(&["qdisc", "del", "dev", interface, "ingress"]);
        let _ = self.run_ip(&["link", "del", DOWNLOAD_IFB]);
    }

    fn ifb_exists(&self) -> Result<bool, String> {
        let output = Command::new(&self.ip_binary)
            .args(["link", "show", "dev", DOWNLOAD_IFB])
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.ip_binary))?;
        Ok(output.status.success())
    }

    fn has_ingress_qdisc(&self, interface: &str) -> Result<bool, String> {
        let output = self.tc_output(&["qdisc", "show", "dev", interface])?;
        Ok(output.lines().any(|line| line.contains(" ingress ")))
    }

    fn has_ingress_filters(&self, interface: &str) -> Result<bool, String> {
        Ok(!self
            .tc_output(&["filter", "show", "dev", interface, "parent", "ffff:"])?
            .trim()
            .is_empty())
    }

    fn tc_output(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new(&self.tc_binary)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.tc_binary))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(command_error(&self.tc_binary, &output))
        }
    }

    fn run_tc(&self, args: &[&str]) -> Result<(), String> {
        self.tc_output(args).map(|_| ())
    }

    fn run_ip(&self, args: &[&str]) -> Result<(), String> {
        let output = Command::new(&self.ip_binary)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run {}: {e}", self.ip_binary))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(command_error(&self.ip_binary, &output))
        }
    }
}

fn command_error(binary: &str, output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    format!("{binary} failed: {}", stderr.trim())
}

fn default_interface() -> Result<String, String> {
    let routes = fs::read_to_string("/proc/net/route")
        .map_err(|e| format!("failed to read /proc/net/route: {e}"))?;

    routes
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 4 && fields[1] == "00000000").then(|| fields[0].to_string())
        })
        .next()
        .ok_or_else(|| "could not find an IPv4 default route".to_string())
}

fn validate_global_rule(rule: &Rule) -> Result<u64, String> {
    let expected_id = match rule.direction {
        Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
        Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
    };
    if rule.id != expected_id {
        return Err(format!("rule direction requires id '{expected_id}'"));
    }
    if rule.target != RuleTarget::Global {
        return Err("only global rules are supported by the current prototype".to_string());
    }
    if !rule.enabled {
        return Err("disabled rules are not supported; remove the rule instead".to_string());
    }
    match rule.limit {
        LimitMode::Rate {
            bytes_per_second, ..
        } if bytes_per_second > 0 => Ok(bytes_per_second),
        LimitMode::Rate { .. } => Err("limit must be greater than zero".to_string()),
        LimitMode::Unlimited => Err("remove the rule to disable the limit".to_string()),
    }
}

fn authorize_rule_change(header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
    let sender = header
        .sender()
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("D-Bus caller is unknown".to_string()))?;
    let output = Command::new("pkcheck")
        .args([
            "--action-id",
            MODIFY_RULES_ACTION_ID,
            "--system-bus-name",
            sender.as_str(),
            "--allow-user-interaction",
        ])
        .output()
        .map_err(|e| zbus::fdo::Error::Failed(format!("failed to run pkcheck: {e}")))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(zbus::fdo::Error::AccessDenied(format!(
            "authorization denied: {}",
            stderr.trim()
        )))
    }
}

struct NetCenterManager {
    state: Arc<Mutex<DaemonState>>,
    traffic_control: TrafficControl,
}

#[interface(name = "io.github.netcenter.NetCenter1.Manager")]
impl NetCenterManager {
    async fn get_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    async fn get_rules(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        serde_json::to_string(&state.rules)
            .map_err(|e| zbus::fdo::Error::Failed(format!("failed to serialize rules: {e}")))
    }

    async fn get_default_interface(&self) -> Result<String, zbus::fdo::Error> {
        default_interface().map_err(zbus::fdo::Error::Failed)
    }

    async fn set_rule(
        &self,
        rule_json: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_rule_change(&header)?;
        let rule: Rule = serde_json::from_str(&rule_json)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("invalid rule format: {e}")))?;
        let bytes_per_second =
            validate_global_rule(&rule).map_err(zbus::fdo::Error::InvalidArgs)?;
        let direction = rule.direction;

        let mut state = self.state.lock().await;
        let previous_rules = state.rules.clone();
        state.rules.retain(|existing| existing.id != rule.id);
        state.rules.push(rule);
        state.save().map_err(zbus::fdo::Error::Failed)?;

        let apply_result = match direction {
            Direction::Upload => self.traffic_control.apply_global_upload(bytes_per_second),
            Direction::Download => self.traffic_control.apply_global_download(bytes_per_second),
        };
        let interface = match apply_result {
            Ok(interface) => interface,
            Err(error) => {
                state.rules = previous_rules;
                state.save().map_err(|rollback_error| {
                    zbus::fdo::Error::Failed(format!(
                        "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                    ))
                })?;
                return Err(zbus::fdo::Error::Failed(error));
            }
        };

        println!("netcenterd: applied global {direction} limit on {interface}");
        Ok(true)
    }

    async fn remove_rule(
        &self,
        rule_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_rule_change(&header)?;
        if rule_id != GLOBAL_UPLOAD_RULE_ID && rule_id != GLOBAL_DOWNLOAD_RULE_ID {
            return Err(zbus::fdo::Error::InvalidArgs(format!(
                "unsupported rule id '{rule_id}'"
            )));
        }

        let mut state = self.state.lock().await;
        let Some(position) = state.rules.iter().position(|rule| rule.id == rule_id) else {
            return Ok(false);
        };

        let removed_rule = state.rules.remove(position);
        state.save().map_err(zbus::fdo::Error::Failed)?;

        let clear_result = match removed_rule.direction {
            Direction::Upload => self.traffic_control.clear_global_upload(),
            Direction::Download => self.traffic_control.clear_global_download(),
        };
        let cleared_interface = match clear_result {
            Ok(interface) => interface,
            Err(error) => {
                state.rules.push(removed_rule);
                state.save().map_err(|rollback_error| {
                    zbus::fdo::Error::Failed(format!(
                        "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                    ))
                })?;
                return Err(zbus::fdo::Error::Failed(error));
            }
        };

        if let Some(interface) = cleared_interface {
            println!(
                "netcenterd: removed global {} limit from {interface}",
                removed_rule.direction
            );
        } else {
            println!(
                "netcenterd: removed stored {} rule; no managed qdisc was present",
                removed_rule.direction
            );
        }
        Ok(true)
    }
}

fn state_path() -> PathBuf {
    std::env::var_os("NETCENTER_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/netcenter"))
        .join("rules.json")
}

fn reapply_persisted_rules(state: &DaemonState, tc: &TrafficControl) -> Result<(), String> {
    for rule in &state.rules {
        let bytes_per_second = validate_global_rule(rule)?;
        let interface = match rule.direction {
            Direction::Upload => tc.apply_global_upload(bytes_per_second)?,
            Direction::Download => tc.apply_global_download(bytes_per_second)?,
        };
        println!(
            "netcenterd: restored global {} limit on {interface}",
            rule.direction
        );
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "netcenterd must run as root. Install the development D-Bus policy and \
             start the daemon with sudo. See the Development section in README.md."
                .into(),
        );
    }

    let state = Arc::new(Mutex::new(DaemonState::load(state_path())?));
    let traffic_control = TrafficControl::from_environment();
    {
        let state_guard = state.lock().await;
        reapply_persisted_rules(&state_guard, &traffic_control)?;
    }

    let manager = NetCenterManager {
        state,
        traffic_control,
    };
    let _connection = zbus::connection::Builder::system()?
        .name("io.github.netcenter.NetCenter1")?
        .serve_at("/io/github/netcenter/NetCenter1", manager)?
        .build()
        .await?;

    println!("netcenterd: registered D-Bus interface on the system bus");
    std::future::pending::<()>().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn global_rule(direction: Direction, bytes_per_second: u64) -> Rule {
        Rule {
            id: match direction {
                Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
                Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
            }
            .to_string(),
            target: RuleTarget::Global,
            direction,
            limit: LimitMode::Rate {
                bytes_per_second,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }
    }

    #[test]
    fn accepts_global_upload_rule() {
        assert_eq!(
            validate_global_rule(&global_rule(Direction::Upload, 1024)).unwrap(),
            1024
        );
    }

    #[test]
    fn accepts_global_download_rule() {
        assert_eq!(
            validate_global_rule(&global_rule(Direction::Download, 1024)).unwrap(),
            1024
        );
    }

    #[test]
    fn rejects_zero_rate() {
        assert!(validate_global_rule(&global_rule(Direction::Upload, 0)).is_err());
    }

    #[test]
    fn invokes_tc_for_global_upload() {
        let temp_dir = std::env::temp_dir().join(format!("netcenter-test-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let script_path = temp_dir.join("fake-tc");
        let args_path = temp_dir.join("args");
        fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > '{}'\n",
                args_path.display()
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&script_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&script_path, permissions).unwrap();

        let tc = TrafficControl {
            tc_binary: script_path.to_string_lossy().into_owned(),
            ip_binary: "ip".to_string(),
        };
        let interface = tc.apply_global_upload(1024).unwrap();
        let args = fs::read_to_string(&args_path).unwrap();
        assert_eq!(
            args.trim(),
            format!("qdisc replace dev {interface} root cake bandwidth 8192bit")
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn invokes_ifb_setup_for_global_download() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-download-test-{}", std::process::id()));
        fs::create_dir_all(&temp_dir).unwrap();
        let tc_script = temp_dir.join("fake-tc");
        let ip_script = temp_dir.join("fake-ip");
        let tc_args = temp_dir.join("tc-args");
        let ip_args = temp_dir.join("ip-args");

        fs::write(
            &tc_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                tc_args.display()
            ),
        )
        .unwrap();
        fs::write(
            &ip_script,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 [ \"$1 $2 $3 $4\" = \"link show dev {}\" ] && exit 1\n\
                 exit 0\n",
                ip_args.display(),
                DOWNLOAD_IFB
            ),
        )
        .unwrap();
        for path in [&tc_script, &ip_script] {
            let mut permissions = fs::metadata(path).unwrap().permissions();
            permissions.set_mode(0o755);
            fs::set_permissions(path, permissions).unwrap();
        }

        let tc = TrafficControl {
            tc_binary: tc_script.to_string_lossy().into_owned(),
            ip_binary: ip_script.to_string_lossy().into_owned(),
        };
        let interface = tc.apply_global_download(1024).unwrap();
        let tc_log = fs::read_to_string(tc_args).unwrap();
        let ip_log = fs::read_to_string(ip_args).unwrap();

        assert!(ip_log.contains(&format!("link add {DOWNLOAD_IFB} type ifb")));
        assert!(ip_log.contains(&format!("link set dev {DOWNLOAD_IFB} up")));
        assert!(tc_log.contains(&format!("qdisc add dev {interface} handle ffff: ingress")));
        assert!(tc_log.contains(&format!(
            "filter replace dev {interface} parent ffff: protocol all pref {DOWNLOAD_FILTER_PREF} u32 match u32 0 0 action mirred egress redirect dev {DOWNLOAD_IFB}"
        )));
        assert!(tc_log.contains(&format!(
            "qdisc replace dev {DOWNLOAD_IFB} root cake bandwidth 8192bit"
        )));

        fs::remove_dir_all(temp_dir).unwrap();
    }
}
