use netcenter_core::Rule;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use zbus::interface;
use zbus::zvariant::OwnedFd;

struct DaemonState {
    rules: Vec<Rule>,
    rules_path: PathBuf,
    telemetry_clients: Vec<UnixStream>,
}

impl DaemonState {
    fn load(path: PathBuf) -> Self {
        let mut rules = Vec::new();
        if path.exists() {
            if let Ok(content) = fs::read_to_string(&path) {
                if let Ok(parsed) = serde_json::from_str::<Vec<Rule>>(&content) {
                    rules = parsed;
                }
            }
        }
        Self {
            rules,
            rules_path: path,
            telemetry_clients: Vec::new(),
        }
    }

    fn save(&self) -> Result<(), String> {
        let json_str = serde_json::to_string_pretty(&self.rules).map_err(|e| e.to_string())?;
        let temp_path = self.rules_path.with_extension("tmp");
        fs::write(&temp_path, json_str).map_err(|e| e.to_string())?;
        fs::rename(&temp_path, &self.rules_path).map_err(|e| e.to_string())?;
        Ok(())
    }
}

struct NetCenterManager {
    state: Arc<Mutex<DaemonState>>,
}

#[interface(name = "io.github.netcenter.NetCenter1.Manager")]
impl NetCenterManager {
    async fn get_version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    async fn get_rules(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        serde_json::to_string(&state.rules)
            .map_err(|e| zbus::fdo::Error::Failed(format!("Failed to serialize rules: {}", e)))
    }

    async fn set_rule(&self, rule_json: String) -> Result<bool, zbus::fdo::Error> {
        let rule: Rule = serde_json::from_str(&rule_json)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("Invalid rule format: {}", e)))?;

        let mut state = self.state.lock().await;

        if rule.id.is_empty() {
            return Err(zbus::fdo::Error::InvalidArgs("Rule ID cannot be empty".to_string()));
        }

        if let Some(pos) = state.rules.iter().position(|r| r.id == rule.id) {
            state.rules[pos] = rule;
        } else {
            state.rules.push(rule);
        }

        if let Err(e) = state.save() {
            return Err(zbus::fdo::Error::Failed(format!("Failed to persist rules: {}", e)));
        }

        println!("netcenterd: Rule successfully set & persisted.");
        Ok(true)
    }

    async fn remove_rule(&self, rule_id: String) -> Result<bool, zbus::fdo::Error> {
        let mut state = self.state.lock().await;

        if let Some(pos) = state.rules.iter().position(|r| r.id == rule_id) {
            state.rules.remove(pos);
            if let Err(e) = state.save() {
                return Err(zbus::fdo::Error::Failed(format!("Failed to persist rules: {}", e)));
            }
            println!("netcenterd: Rule successfully removed.");
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn open_telemetry_stream(&self) -> Result<OwnedFd, zbus::fdo::Error> {
        let (sock1, sock2) = match std::os::unix::net::UnixStream::pair() {
            Ok(pair) => pair,
            Err(e) => return Err(zbus::fdo::Error::Failed(format!("Failed to create socketpair: {}", e))),
        };

        sock1.set_nonblocking(true).unwrap();
        let tokio_stream = UnixStream::from_std(sock1).unwrap();

        let mut state = self.state.lock().await;
        state.telemetry_clients.push(tokio_stream);

        use std::os::fd::{FromRawFd, IntoRawFd};
        let raw_fd = sock2.into_raw_fd();
        let std_owned_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };
        let owned_fd: OwnedFd = std_owned_fd.into();

        println!("netcenterd: Telemetry stream opened successfully.");
        Ok(owned_fd)
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("========================================================");
    println!("netcenterd: Starting NetCenter Privileged System Service...");
    println!("Version: {}", env!("CARGO_PKG_VERSION"));
    println!("========================================================");

    let rules_path = PathBuf::from("rules.json");
    let state = Arc::new(Mutex::new(DaemonState::load(rules_path)));

    let manager = NetCenterManager {
        state: state.clone(),
    };

    let _connection = zbus::connection::Builder::session()?
        .name("io.github.netcenter.NetCenter1")?
        .serve_at("/io/github/netcenter/NetCenter1", manager)?
        .build()
        .await?;

    println!("netcenterd: Registered D-Bus interface on session bus.");
    println!("netcenterd: Ready. Press Ctrl+C to exit.");

    loop {
        tokio::time::sleep(tokio::time::Duration::from_secs(60)).await;
    }
}
