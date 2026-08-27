use netcenter_core::{Direction, DownloadBackendMode, FirewallRule, LimitMode, Rule, RuleTarget};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

pub const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
pub const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";

#[derive(serde::Serialize, serde::Deserialize)]
pub struct PersistentState {
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub enforcement_paused: bool,
    #[serde(default)]
    pub download_backend_mode: DownloadBackendMode,
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRule>,
    #[serde(default)]
    pub firewall_enforcement_enabled: bool,
    /// Persisted numeric BPF handles per firewall rule id (M2b). Restart
    /// stable so map entries and diagnostics keep referring to the same rule.
    #[serde(default)]
    pub firewall_rule_handles: HashMap<String, u32>,
    #[serde(default)]
    pub firewall_handle_next: u32,
    /// Target keys ("global" or an AppIdentity string) with strict-mode
    /// enabled (ADR-11).
    #[serde(default)]
    pub firewall_strict_targets: HashSet<String>,
    /// Firewall backend selection (ADR-12).
    #[serde(default)]
    pub firewall_backend_mode: netcenter_core::FirewallBackendMode,
}

pub struct DaemonState {
    pub rules: Vec<Rule>,
    pub enforcement_paused: bool,
    pub download_backend_mode: DownloadBackendMode,
    pub firewall_rules: Vec<FirewallRule>,
    pub firewall_enforcement_enabled: bool,
    pub firewall_rule_handles: HashMap<String, u32>,
    pub firewall_handle_next: u32,
    pub firewall_strict_targets: HashSet<String>,
    pub firewall_backend_mode: netcenter_core::FirewallBackendMode,
    pub rules_path: PathBuf,
}

impl DaemonState {
    pub fn load(path: PathBuf) -> Result<Self, String> {
        let (
            rules,
            enforcement_paused,
            download_backend_mode,
            firewall_rules,
            firewall_enforcement_enabled,
            firewall_rule_handles,
            mut firewall_handle_next,
            firewall_strict_targets,
            firewall_backend_mode,
        ) = if path.exists() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let trimmed = content.trim();
            if trimmed.starts_with('[') {
                let rules: Vec<Rule> = serde_json::from_str(trimmed)
                    .map_err(|e| format!("failed to parse legacy rules {}: {e}", path.display()))?;
                (
                    rules,
                    false,
                    DownloadBackendMode::Auto,
                    Vec::new(),
                    false,
                    HashMap::new(),
                    0,
                    HashSet::new(),
                    netcenter_core::FirewallBackendMode::Auto,
                )
            } else {
                let state: PersistentState = serde_json::from_str(trimmed)
                    .map_err(|e| format!("failed to parse state {}: {e}", path.display()))?;
                (
                    state.rules,
                    state.enforcement_paused,
                    state.download_backend_mode,
                    state.firewall_rules,
                    state.firewall_enforcement_enabled,
                    state.firewall_rule_handles,
                    state.firewall_handle_next,
                    state.firewall_strict_targets,
                    state.firewall_backend_mode,
                )
            }
        } else {
            (
                Vec::new(),
                false,
                DownloadBackendMode::Auto,
                Vec::new(),
                false,
                HashMap::new(),
                0,
                HashSet::new(),
                netcenter_core::FirewallBackendMode::Auto,
            )
        };

        // Keep the counter ahead of every persisted handle (handles start at 1).
        for handle in firewall_rule_handles.values() {
            firewall_handle_next = firewall_handle_next.max(*handle);
        }

        Ok(Self {
            rules,
            enforcement_paused,
            download_backend_mode,
            firewall_rules,
            firewall_enforcement_enabled,
            firewall_rule_handles,
            firewall_handle_next,
            firewall_strict_targets,
            firewall_backend_mode,
            rules_path: path,
        })
    }

    /// Returns the persisted handle for a rule, allocating the next one if
    /// the rule is unknown. Handles start at 1; 0 is reserved.
    pub fn firewall_handle_for(&mut self, rule_id: &str) -> u32 {
        if let Some(handle) = self.firewall_rule_handles.get(rule_id) {
            return *handle;
        }
        self.firewall_handle_next += 1;
        let handle = self.firewall_handle_next;
        self.firewall_rule_handles
            .insert(rule_id.to_string(), handle);
        handle
    }

    /// Drops the handle of a removed rule (the number is never reused).
    pub fn firewall_release_handle(&mut self, rule_id: &str) {
        self.firewall_rule_handles.remove(rule_id);
    }

    pub fn save(&self) -> Result<(), String> {
        let parent = self
            .rules_path
            .parent()
            .ok_or_else(|| "rules path has no parent directory".to_string())?;
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;

        let state = PersistentState {
            rules: self.rules.clone(),
            enforcement_paused: self.enforcement_paused,
            download_backend_mode: self.download_backend_mode,
            firewall_rules: self.firewall_rules.clone(),
            firewall_enforcement_enabled: self.firewall_enforcement_enabled,
            firewall_rule_handles: self.firewall_rule_handles.clone(),
            firewall_handle_next: self.firewall_handle_next,
            firewall_strict_targets: self.firewall_strict_targets.clone(),
            firewall_backend_mode: self.firewall_backend_mode,
        };
        let json = serde_json::to_vec_pretty(&state)
            .map_err(|e| format!("failed to serialize state: {e}"))?;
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

pub fn validate_global_rule(rule: &Rule) -> Result<u64, String> {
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

pub fn validate_application_rule(rule: &Rule) -> Result<u64, String> {
    let RuleTarget::Application(_) = &rule.target else {
        return Err("rule target must be an application".to_string());
    };
    if !rule.id.starts_with("application-") {
        return Err("application rule id must start with 'application-'".to_string());
    }
    match rule.limit {
        LimitMode::Rate {
            bytes_per_second, ..
        } if bytes_per_second > 0 => Ok(bytes_per_second),
        LimitMode::Rate { .. } => Err("limit must be greater than zero".to_string()),
        LimitMode::Unlimited => Err("remove the rule to disable the limit".to_string()),
    }
}

pub fn validate_supported_rule(rule: &Rule) -> Result<Option<u64>, String> {
    match &rule.target {
        RuleTarget::Global => validate_global_rule(rule).map(Some),
        RuleTarget::Application(_) => validate_application_rule(rule).map(|_| None),
        RuleTarget::ProcessGroup(_) => Err("process group rules are not supported yet".to_string()),
    }
}

pub fn state_path() -> PathBuf {
    std::env::var_os("NETCENTER_STATE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/netcenter"))
        .join("rules.json")
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn accepts_application_rule_for_persistence() {
        let rule = Rule {
            id: "application-upload-proc:example".to_string(),
            target: RuleTarget::Application(netcenter_core::AppIdentity::ProcessName(
                "example".to_string(),
            )),
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        };

        assert_eq!(validate_application_rule(&rule).unwrap(), 1024);
        assert_eq!(validate_supported_rule(&rule).unwrap(), None);
    }

    #[test]
    fn accepts_disabled_application_rule_for_persistence() {
        let rule = Rule {
            id: "application-upload-proc:example".to_string(),
            target: RuleTarget::Application(netcenter_core::AppIdentity::ProcessName(
                "example".to_string(),
            )),
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: false,
        };

        assert_eq!(validate_application_rule(&rule).unwrap(), 1024);
        assert_eq!(validate_supported_rule(&rule).unwrap(), None);
    }

    #[test]
    fn rejects_process_group_rules() {
        let rule = Rule {
            id: "group-upload-example".to_string(),
            target: RuleTarget::ProcessGroup(netcenter_core::ProcessGroupId("example".to_string())),
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        };

        assert!(validate_supported_rule(&rule).is_err());
    }

    #[test]
    fn test_legacy_migration_and_paused_persistence() {
        let temp_dir = std::env::temp_dir().join(format!("netcenter-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let path = temp_dir.join("rules_test.json");

        // 1. Write legacy format (JSON array of rules)
        let legacy_json = r#"[
            {
                "id": "global-upload",
                "target": "Global",
                "direction": "Upload",
                "limit": {
                    "Rate": {
                        "bytes_per_second": 1000,
                        "burst_bytes": null
                    }
                },
                "priority": 100,
                "enabled": true
            }
        ]"#;
        std::fs::write(&path, legacy_json).unwrap();

        // Load legacy format
        let state = DaemonState::load(path.clone()).unwrap();
        assert_eq!(state.rules.len(), 1);
        assert_eq!(state.rules[0].id, "global-upload");
        assert!(!state.enforcement_paused); // defaults to false

        // 2. Modify to paused and save
        let mut state = state;
        state.enforcement_paused = true;
        state.save().unwrap();

        // Load again and check that paused state survived
        let state2 = DaemonState::load(path.clone()).unwrap();
        assert_eq!(state2.rules.len(), 1);
        assert!(state2.enforcement_paused);

        // Clean up
        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_pause_does_not_modify_rules() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-rules-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let path = temp_dir.join("rules_test_intact.json");

        let rule = Rule {
            id: "global-upload".to_string(),
            target: RuleTarget::Global,
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1000,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        };

        let state = DaemonState {
            rules: vec![rule.clone()],
            enforcement_paused: false,
            download_backend_mode: DownloadBackendMode::Auto,
            firewall_rules: Vec::new(),
            firewall_enforcement_enabled: false,
            firewall_rule_handles: HashMap::new(),
            firewall_handle_next: 0,
            firewall_strict_targets: HashSet::new(),
            firewall_backend_mode: netcenter_core::FirewallBackendMode::Auto,
            rules_path: path.clone(),
        };
        state.save().unwrap();

        // 1. Pause
        let mut state = DaemonState::load(path.clone()).unwrap();
        assert_eq!(state.rules.len(), 1);
        assert_eq!(state.rules[0].id, "global-upload");
        state.enforcement_paused = true;
        state.save().unwrap();

        // Check that rules are intact after pausing
        let state2 = DaemonState::load(path.clone()).unwrap();
        assert_eq!(state2.rules.len(), 1);
        assert_eq!(state2.rules[0].id, "global-upload");
        assert!(state2.enforcement_paused);

        // 2. Resume
        let mut state2 = state2;
        state2.enforcement_paused = false;
        state2.save().unwrap();

        // Check that rules are intact after resuming
        let state3 = DaemonState::load(path.clone()).unwrap();
        assert_eq!(state3.rules.len(), 1);
        assert_eq!(state3.rules[0].id, "global-upload");
        assert!(!state3.enforcement_paused);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_legacy_state_file_migrates_download_backend_mode_to_auto() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-legacy-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let path = temp_dir.join("rules_test.json");

        let legacy_json = r#"[
            {
                "id": "global-upload",
                "target": "Global",
                "direction": "Upload",
                "limit": {
                    "Rate": {
                        "bytes_per_second": 1000,
                        "burst_bytes": null
                    }
                },
                "priority": 100,
                "enabled": true
            }
        ]"#;
        std::fs::write(&path, legacy_json).unwrap();

        let state = DaemonState::load(path.clone()).unwrap();
        assert_eq!(state.download_backend_mode, DownloadBackendMode::Auto);
        assert_eq!(state.rules.len(), 1);
        assert!(!state.enforcement_paused);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_backend_mode_is_persisted() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-mode-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let path = temp_dir.join("rules_test.json");

        let state = DaemonState {
            rules: Vec::new(),
            enforcement_paused: false,
            download_backend_mode: DownloadBackendMode::Legacy,
            firewall_rules: Vec::new(),
            firewall_enforcement_enabled: false,
            firewall_rule_handles: HashMap::new(),
            firewall_handle_next: 0,
            firewall_strict_targets: HashSet::new(),
            firewall_backend_mode: netcenter_core::FirewallBackendMode::Auto,
            rules_path: path.clone(),
        };
        state.save().unwrap();

        let loaded = DaemonState::load(path.clone()).unwrap();
        assert_eq!(loaded.download_backend_mode, DownloadBackendMode::Legacy);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_legacy_state_without_backend_mode_defaults_to_auto() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-no-mode-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let path = temp_dir.join("rules_test.json");

        let state_without_mode = r#"{"rules":[],"enforcement_paused":false}"#;
        std::fs::write(&path, state_without_mode).unwrap();

        let state = DaemonState::load(path.clone()).unwrap();
        assert_eq!(state.download_backend_mode, DownloadBackendMode::Auto);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_backend_mode_change_preserves_rules_and_pause_state() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-preserve-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let path = temp_dir.join("rules_test.json");

        let rule = Rule {
            id: "global-upload".to_string(),
            target: RuleTarget::Global,
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1000,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        };

        let state = DaemonState {
            rules: vec![rule.clone()],
            enforcement_paused: true,
            download_backend_mode: DownloadBackendMode::Auto,
            firewall_rules: Vec::new(),
            firewall_enforcement_enabled: false,
            firewall_rule_handles: HashMap::new(),
            firewall_handle_next: 0,
            firewall_strict_targets: HashSet::new(),
            firewall_backend_mode: netcenter_core::FirewallBackendMode::Auto,
            rules_path: path.clone(),
        };
        state.save().unwrap();

        let mut loaded = DaemonState::load(path.clone()).unwrap();
        assert_eq!(loaded.rules.len(), 1);
        assert_eq!(loaded.rules[0].id, "global-upload");
        assert!(loaded.enforcement_paused);
        assert_eq!(loaded.download_backend_mode, DownloadBackendMode::Auto);

        loaded.download_backend_mode = DownloadBackendMode::Ebpf;
        loaded.save().unwrap();

        let reloaded = DaemonState::load(path.clone()).unwrap();
        assert_eq!(reloaded.rules.len(), 1);
        assert_eq!(reloaded.rules[0].id, "global-upload");
        assert!(reloaded.enforcement_paused);
        assert_eq!(reloaded.download_backend_mode, DownloadBackendMode::Ebpf);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_firewall_state_loading_and_saving() {
        let temp_dir = std::env::temp_dir().join(format!(
            "netcenter-test-firewall-state-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let path = temp_dir.join("rules_test.json");

        // 1. Old state file without firewall fields loads with empty vec & false
        let old_state = r#"{"rules":[],"enforcement_paused":true,"download_backend_mode":"Auto"}"#;
        std::fs::write(&path, old_state).unwrap();
        let loaded = DaemonState::load(path.clone()).unwrap();
        assert!(loaded.firewall_rules.is_empty());
        assert!(!loaded.firewall_enforcement_enabled);
        assert!(loaded.enforcement_paused);
        assert_eq!(loaded.download_backend_mode, DownloadBackendMode::Auto);

        // 2. Legacy array state loads with empty firewall fields
        let legacy_array = r#"[{"id":"global-upload","target":"Global","direction":"Upload","limit":{"Rate":{"bytes_per_second":1000,"burst_bytes":null}},"priority":100,"enabled":true}]"#;
        std::fs::write(&path, legacy_array).unwrap();
        let loaded_legacy = DaemonState::load(path.clone()).unwrap();
        assert_eq!(loaded_legacy.rules.len(), 1);
        assert!(loaded_legacy.firewall_rules.is_empty());
        assert!(!loaded_legacy.firewall_enforcement_enabled);

        // 3. Save firewall rules and firewall_enforcement_enabled and reload them
        let f_rule = netcenter_core::FirewallRule {
            id: "fw-rule-1".to_string(),
            target: netcenter_core::FirewallTarget::Global,
            direction: netcenter_core::FirewallDirection::Outbound,
            action: netcenter_core::FirewallAction::Block,
            protocol: netcenter_core::FirewallProtocol::Tcp,
            endpoint: netcenter_core::FirewallEndpoint::Any,
            port: netcenter_core::FirewallPortSpec::Single(443),
            priority: 5,
            enabled: true,
            description: Some("Block outgoing HTTPS".to_string()),
        };

        let state_to_save = DaemonState {
            rules: loaded_legacy.rules.clone(),
            enforcement_paused: true,
            download_backend_mode: DownloadBackendMode::Ebpf,
            firewall_rules: vec![f_rule.clone()],
            firewall_enforcement_enabled: true,
            firewall_rule_handles: HashMap::new(),
            firewall_handle_next: 0,
            firewall_strict_targets: HashSet::new(),
            firewall_backend_mode: netcenter_core::FirewallBackendMode::Auto,
            rules_path: path.clone(),
        };
        state_to_save.save().unwrap();

        let reloaded = DaemonState::load(path.clone()).unwrap();
        assert_eq!(reloaded.rules.len(), 1);
        assert_eq!(reloaded.rules[0].id, "global-upload");
        assert!(reloaded.enforcement_paused);
        assert_eq!(reloaded.download_backend_mode, DownloadBackendMode::Ebpf);
        assert_eq!(reloaded.firewall_rules.len(), 1);
        assert_eq!(reloaded.firewall_rules[0].id, "fw-rule-1");
        assert!(reloaded.firewall_enforcement_enabled);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_firewall_rule_mutations_and_validation() {
        use netcenter_core::{
            FirewallAction, FirewallDirection, FirewallEndpoint, FirewallPortSpec,
            FirewallProtocol, FirewallRule, FirewallTarget, validate_firewall_rule,
        };

        let temp_dir = std::env::temp_dir().join(format!(
            "netcenter-test-fw-mutations-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&temp_dir);
        let path = temp_dir.join("rules_test.json");

        let mut state = DaemonState::load(path.clone()).unwrap();

        // 1. Valid rule is accepted
        let rule_valid = FirewallRule {
            id: "fw-rule-1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Single(80),
            priority: 0,
            enabled: true,
            description: None,
        };
        assert!(validate_firewall_rule(&rule_valid).is_ok());

        // 2. Invalid rule is rejected (empty ID or port 0)
        let rule_invalid = FirewallRule {
            id: "".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Single(0),
            priority: 0,
            enabled: true,
            description: None,
        };
        assert!(validate_firewall_rule(&rule_invalid).is_err());

        // 3. Add valid rule
        state.firewall_rules.push(rule_valid.clone());
        state.save().unwrap();
        assert_eq!(state.firewall_rules.len(), 1);

        // 4. Duplicate ID replaces existing rule (logic check)
        let rule_dup = FirewallRule {
            id: "fw-rule-1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Allow, // change action
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Single(80),
            priority: 0,
            enabled: true,
            description: None,
        };
        state
            .firewall_rules
            .retain(|existing| existing.id != rule_dup.id);
        state.firewall_rules.push(rule_dup.clone());
        state.save().unwrap();
        assert_eq!(state.firewall_rules.len(), 1);
        assert_eq!(state.firewall_rules[0].action, FirewallAction::Allow);

        // 5. Toggle existing rule changes enabled
        let rule_to_toggle_id = "fw-rule-1";
        if let Some(r) = state
            .firewall_rules
            .iter_mut()
            .find(|r| r.id == rule_to_toggle_id)
        {
            r.enabled = false;
        }
        state.save().unwrap();
        let loaded = DaemonState::load(path.clone()).unwrap();
        assert_eq!(loaded.firewall_rules.len(), 1);
        assert!(!loaded.firewall_rules[0].enabled);

        // 6. Remove existing rule -> true (logic check)
        let remove_id = "fw-rule-1";
        let existed = if let Some(pos) = state.firewall_rules.iter().position(|r| r.id == remove_id)
        {
            state.firewall_rules.remove(pos);
            true
        } else {
            false
        };
        assert!(existed);
        state.save().unwrap();

        // 7. Remove missing rule -> false
        let remove_missing_id = "fw-rule-missing";
        let existed_missing = if let Some(pos) = state
            .firewall_rules
            .iter()
            .position(|r| r.id == remove_missing_id)
        {
            state.firewall_rules.remove(pos);
            true
        } else {
            false
        };
        assert!(!existed_missing);

        let _ = std::fs::remove_dir_all(temp_dir);
    }
}

#[cfg(test)]
mod m2b_tests {
    use super::*;

    fn temp_state() -> (DaemonState, PathBuf) {
        let path = std::env::temp_dir().join(format!(
            "netcenter-m2b-state-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = DaemonState::load(path.clone()).unwrap();
        (state, path)
    }

    #[test]
    fn handles_are_allocated_monotonically_and_restart_stable() {
        let (mut state, path) = temp_state();
        assert_eq!(state.firewall_handle_for("rule-a"), 1);
        assert_eq!(state.firewall_handle_for("rule-b"), 2);
        // Known rules keep their handle.
        assert_eq!(state.firewall_handle_for("rule-a"), 1);
        state.save().unwrap();

        let mut reloaded = DaemonState::load(path.clone()).unwrap();
        assert_eq!(reloaded.firewall_handle_for("rule-a"), 1);
        assert_eq!(reloaded.firewall_handle_for("rule-b"), 2);
        // The counter stays ahead after reload; new handles never collide.
        assert_eq!(reloaded.firewall_handle_for("rule-c"), 3);

        // Released handles are never reused.
        reloaded.firewall_release_handle("rule-b");
        assert_eq!(reloaded.firewall_handle_for("rule-d"), 4);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn legacy_state_without_handles_loads_with_defaults() {
        let path = std::env::temp_dir().join(format!(
            "netcenter-m2b-legacy-{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &path,
            r#"{"rules":[],"firewall_rules":[],"firewall_enforcement_enabled":false}"#,
        )
        .unwrap();
        let state = DaemonState::load(path.clone()).unwrap();
        assert!(state.firewall_rule_handles.is_empty());
        assert_eq!(state.firewall_handle_next, 0);
        assert!(state.firewall_strict_targets.is_empty());
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn strict_targets_persist() {
        let (mut state, path) = temp_state();
        state.firewall_strict_targets.insert("global".to_string());
        state
            .firewall_strict_targets
            .insert("desktop://chrome".to_string());
        state.save().unwrap();

        let reloaded = DaemonState::load(path.clone()).unwrap();
        assert!(reloaded.firewall_strict_targets.contains("global"));
        assert!(
            reloaded
                .firewall_strict_targets
                .contains("desktop://chrome")
        );
        std::fs::remove_file(path).ok();
    }
}
