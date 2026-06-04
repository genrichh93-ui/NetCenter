use netcenter_core::{Direction, LimitMode, Rule, RuleTarget};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;

pub const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
pub const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";

pub struct DaemonState {
    pub rules: Vec<Rule>,
    pub rules_path: PathBuf,
}

impl DaemonState {
    pub fn load(path: PathBuf) -> Result<Self, String> {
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

    pub fn save(&self) -> Result<(), String> {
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
}
