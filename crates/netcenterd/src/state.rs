use netcenter_core::{Direction, DownloadBackendMode, LimitMode, Rule, RuleTarget};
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
}

pub struct DaemonState {
    pub rules: Vec<Rule>,
    pub enforcement_paused: bool,
    pub download_backend_mode: DownloadBackendMode,
    pub rules_path: PathBuf,
}

impl DaemonState {
    pub fn load(path: PathBuf) -> Result<Self, String> {
        let (rules, enforcement_paused, download_backend_mode) = if path.exists() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let trimmed = content.trim();
            if trimmed.starts_with('[') {
                let rules: Vec<Rule> = serde_json::from_str(trimmed)
                    .map_err(|e| format!("failed to parse legacy rules {}: {e}", path.display()))?;
                (rules, false, DownloadBackendMode::Auto)
            } else {
                let state: PersistentState = serde_json::from_str(trimmed)
                    .map_err(|e| format!("failed to parse state {}: {e}", path.display()))?;
                (
                    state.rules,
                    state.enforcement_paused,
                    state.download_backend_mode,
                )
            }
        } else {
            (Vec::new(), false, DownloadBackendMode::Auto)
        };

        Ok(Self {
            rules,
            enforcement_paused,
            download_backend_mode,
            rules_path: path,
        })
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
}
