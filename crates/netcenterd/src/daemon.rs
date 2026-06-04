use crate::application_enforcement::{ApplicationUploadPlanEntry, CgroupApplicationEnforcer};
use crate::applications::collect_applications;
use crate::state::{
    DaemonState, GLOBAL_DOWNLOAD_RULE_ID, GLOBAL_UPLOAD_RULE_ID, validate_supported_rule,
};
use crate::telemetry::ApplicationTrafficSampler;
use crate::traffic_control::{TrafficControl, default_interface};
use netcenter_core::{Direction, RuleTarget};
use std::process::Command;
use std::sync::Arc;
use tokio::sync::Mutex;
use zbus::interface;
use zbus::message::Header;

const MODIFY_RULES_ACTION_ID: &str = "io.github.netcenter.modify-rules";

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

pub struct NetCenterManager {
    pub state: Arc<Mutex<DaemonState>>,
    pub application_enforcer: CgroupApplicationEnforcer,
    pub application_upload_signature: std::sync::Mutex<Option<Vec<ApplicationUploadPlanEntry>>>,
    pub telemetry: std::sync::Mutex<ApplicationTrafficSampler>,
    pub traffic_control: TrafficControl,
}

pub(crate) fn application_upload_signature(
    entries: &[ApplicationUploadPlanEntry],
) -> Vec<ApplicationUploadPlanEntry> {
    entries
        .iter()
        .map(|entry| ApplicationUploadPlanEntry {
            rule_id: entry.rule_id.clone(),
            identity: entry.identity.clone(),
            display_name: String::new(),
            bytes_per_second: entry.bytes_per_second,
            cgroup_paths: entry.cgroup_paths.clone(),
            skipped_broad_cgroup_paths: Vec::new(),
            pids: Vec::new(),
        })
        .collect()
}

impl NetCenterManager {
    fn remember_application_upload_signature(
        &self,
        entries: &[ApplicationUploadPlanEntry],
    ) -> Result<(), zbus::fdo::Error> {
        let mut cached_signature = self.application_upload_signature.lock().map_err(|_| {
            zbus::fdo::Error::Failed("application upload signature lock poisoned".to_string())
        })?;
        *cached_signature = Some(application_upload_signature(entries));
        Ok(())
    }

    fn reconcile_application_upload(
        &self,
        applications: &[netcenter_core::ApplicationSnapshot],
        rules: &[netcenter_core::Rule],
    ) -> Result<(), zbus::fdo::Error> {
        let plan = self.application_enforcer.upload_plan(applications, rules);
        let signature = application_upload_signature(&plan.entries);
        let mut cached_signature = self.application_upload_signature.lock().map_err(|_| {
            zbus::fdo::Error::Failed("application upload signature lock poisoned".to_string())
        })?;
        if cached_signature.as_ref() == Some(&signature) {
            return Ok(());
        }

        if plan.entries.is_empty() {
            self.traffic_control
                .clear_application_upload()
                .map_err(zbus::fdo::Error::Failed)?;
        } else {
            self.traffic_control
                .apply_application_upload(&plan)
                .map_err(zbus::fdo::Error::Failed)?;
        }
        *cached_signature = Some(signature);
        Ok(())
    }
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

    async fn get_diagnostics(&self) -> Result<String, zbus::fdo::Error> {
        serde_json::to_string(&self.traffic_control.diagnostics())
            .map_err(|e| zbus::fdo::Error::Failed(format!("failed to serialize diagnostics: {e}")))
    }

    async fn get_applications(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        let rules = state.rules.clone();
        drop(state);
        let mut applications = collect_applications(&rules, &self.application_enforcer)
            .map_err(zbus::fdo::Error::Failed)?;
        self.reconcile_application_upload(&applications, &rules)?;
        self.telemetry
            .lock()
            .map_err(|_| zbus::fdo::Error::Failed("telemetry sampler lock poisoned".to_string()))?
            .enrich(&mut applications);
        serde_json::to_string(&applications)
            .map_err(|e| zbus::fdo::Error::Failed(format!("failed to serialize applications: {e}")))
    }

    async fn set_rule(
        &self,
        rule_json: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_rule_change(&header)?;
        let rule: netcenter_core::Rule = serde_json::from_str(&rule_json)
            .map_err(|e| zbus::fdo::Error::InvalidArgs(format!("invalid rule format: {e}")))?;
        let active_global_limit =
            validate_supported_rule(&rule).map_err(zbus::fdo::Error::InvalidArgs)?;
        let direction = rule.direction;
        let target = rule.target.clone();

        let mut state = self.state.lock().await;
        let previous_rules = state.rules.clone();
        state.rules.retain(|existing| existing.id != rule.id);
        state.rules.push(rule);
        state.save().map_err(zbus::fdo::Error::Failed)?;

        let Some(bytes_per_second) = active_global_limit else {
            let rules = state.rules.clone();
            let applications = match collect_applications(&rules, &self.application_enforcer) {
                Ok(applications) => applications,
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
            let plan = self.application_enforcer.upload_plan(&applications, &rules);
            if !plan.entries.is_empty()
                && rules.iter().any(|rule| {
                    rule.enabled
                        && matches!(rule.target, RuleTarget::Global)
                        && rule.direction == Direction::Upload
                })
            {
                state.rules = previous_rules;
                state.save().map_err(zbus::fdo::Error::Failed)?;
                return Err(zbus::fdo::Error::Failed(
                    "application upload limits cannot be enabled while a global upload limit is active"
                        .to_string(),
                ));
            }
            if !plan.entries.is_empty() {
                match self.traffic_control.apply_application_upload(&plan) {
                    Ok(result) => {
                        self.remember_application_upload_signature(&plan.entries)?;
                        println!(
                            "netcenterd: applied application upload limits on {}",
                            result.interface
                        );
                    }
                    Err(error) => {
                        state.rules = previous_rules;
                        state.save().map_err(|rollback_error| {
                            zbus::fdo::Error::Failed(format!(
                                "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                            ))
                        })?;
                        return Err(zbus::fdo::Error::Failed(error));
                    }
                }
            } else {
                if let Err(error) = self.traffic_control.clear_application_upload() {
                    state.rules = previous_rules;
                    state.save().map_err(|rollback_error| {
                        zbus::fdo::Error::Failed(format!(
                            "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                        ))
                    })?;
                    return Err(zbus::fdo::Error::Failed(error));
                }
                self.remember_application_upload_signature(&[])?;
                println!("netcenterd: stored application {direction} rule; no active upload plan");
            }
            return Ok(true);
        };

        if matches!(target, RuleTarget::Global) && direction == Direction::Upload {
            let rules = state.rules.clone();
            let applications = match collect_applications(&rules, &self.application_enforcer) {
                Ok(applications) => applications,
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
            let plan = self.application_enforcer.upload_plan(&applications, &rules);
            if !plan.entries.is_empty() {
                state.rules = previous_rules;
                state.save().map_err(zbus::fdo::Error::Failed)?;
                return Err(zbus::fdo::Error::Failed(
                    "global upload limits cannot be enabled while application upload limits are active"
                        .to_string(),
                ));
            }
        }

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

        if matches!(target, RuleTarget::Global) {
            println!("netcenterd: applied global {direction} limit on {interface}");
        }
        Ok(true)
    }

    async fn remove_rule(
        &self,
        rule_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_rule_change(&header)?;
        let mut state = self.state.lock().await;
        let Some(position) = state.rules.iter().position(|rule| rule.id == rule_id) else {
            return Ok(false);
        };

        let removed_rule = state.rules.remove(position);
        state.save().map_err(zbus::fdo::Error::Failed)?;

        if !matches!(removed_rule.target, RuleTarget::Global) {
            let rules = state.rules.clone();
            let applications = match collect_applications(&rules, &self.application_enforcer) {
                Ok(applications) => applications,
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
            let plan = self.application_enforcer.upload_plan(&applications, &rules);
            let update_result = if plan.entries.is_empty() {
                self.traffic_control.clear_application_upload().map(|_| ())
            } else {
                self.traffic_control
                    .apply_application_upload(&plan)
                    .map(|_| ())
            };
            if let Err(error) = update_result {
                state.rules.push(removed_rule);
                state.save().map_err(|rollback_error| {
                    zbus::fdo::Error::Failed(format!(
                        "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                    ))
                })?;
                return Err(zbus::fdo::Error::Failed(error));
            }
            self.remember_application_upload_signature(&plan.entries)?;
            println!(
                "netcenterd: removed stored application rule {}",
                removed_rule.id
            );
            return Ok(true);
        }

        if removed_rule.id != GLOBAL_UPLOAD_RULE_ID && removed_rule.id != GLOBAL_DOWNLOAD_RULE_ID {
            return Err(zbus::fdo::Error::InvalidArgs(format!(
                "unsupported global rule id '{}'",
                removed_rule.id
            )));
        }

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

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::AppIdentity;

    #[test]
    fn application_upload_signature_ignores_non_enforcement_fields() {
        let mut left = application_upload_entry();
        left.display_name = "Chrome".to_string();
        left.pids = vec![1, 2];
        left.skipped_broad_cgroup_paths = vec!["/user.slice/user-1000.slice/app.slice".to_string()];

        let mut right = application_upload_entry();
        right.display_name = "Google Chrome".to_string();
        right.pids = vec![3, 4, 5];

        assert_eq!(
            application_upload_signature(&[left]),
            application_upload_signature(&[right])
        );
    }

    fn application_upload_entry() -> ApplicationUploadPlanEntry {
        ApplicationUploadPlanEntry {
            rule_id: "application-upload-desktop://com.google.Chrome".to_string(),
            identity: AppIdentity::DesktopId("com.google.Chrome".to_string()),
            display_name: String::new(),
            bytes_per_second: 1024,
            cgroup_paths: vec![
                "/user.slice/user-1000.slice/app.slice/app-google.scope".to_string(),
            ],
            skipped_broad_cgroup_paths: Vec::new(),
            pids: Vec::new(),
        }
    }
}
