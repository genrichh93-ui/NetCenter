use crate::application_enforcement::{
    ApplicationDownloadPlanEntry, ApplicationUploadPlanEntry, CgroupApplicationEnforcer,
};
use crate::applications::collect_application_state;
use crate::state::{
    DaemonState, GLOBAL_DOWNLOAD_RULE_ID, GLOBAL_UPLOAD_RULE_ID, validate_supported_rule,
};
use crate::telemetry::ApplicationTrafficSampler;
use crate::traffic_control::{TrafficControl, default_interface};
use netcenter_core::{Direction, RuleTarget};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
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
    pub application_upload_signature:
        Arc<std::sync::Mutex<Option<Vec<ApplicationUploadPlanEntry>>>>,
    pub application_download_signature:
        Arc<std::sync::Mutex<Option<Vec<ApplicationDownloadPlanEntry>>>>,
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

pub(crate) fn application_download_signature(
    entries: &[ApplicationDownloadPlanEntry],
) -> Vec<ApplicationDownloadPlanEntry> {
    entries
        .iter()
        .map(|entry| ApplicationDownloadPlanEntry {
            rule_id: entry.rule_id.clone(),
            identity: entry.identity.clone(),
            display_name: String::new(),
            bytes_per_second: entry.bytes_per_second,
            flows: entry.flows.clone(),
        })
        .collect()
}

fn has_active_global_rule(rules: &[netcenter_core::Rule], direction: Direction) -> bool {
    rules.iter().any(|rule| {
        rule.enabled && matches!(rule.target, RuleTarget::Global) && rule.direction == direction
    })
}

fn active_global_limit(rules: &[netcenter_core::Rule], direction: Direction) -> Option<u64> {
    rules
        .iter()
        .find(|rule| {
            rule.enabled && matches!(rule.target, RuleTarget::Global) && rule.direction == direction
        })
        .and_then(|rule| match rule.limit {
            netcenter_core::LimitMode::Rate {
                bytes_per_second, ..
            } => Some(bytes_per_second),
            netcenter_core::LimitMode::Unlimited => None,
        })
}

fn has_enabled_application_download_rule(rules: &[netcenter_core::Rule]) -> bool {
    rules.iter().any(|rule| {
        rule.enabled
            && rule.direction == Direction::Download
            && matches!(rule.target, RuleTarget::Application(_))
    })
}

pub(crate) fn spawn_application_download_reconciler(
    state: Arc<Mutex<DaemonState>>,
    traffic_control: TrafficControl,
    application_download_signature_cache: Arc<
        std::sync::Mutex<Option<Vec<ApplicationDownloadPlanEntry>>>,
    >,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_millis(500));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let enforcer = CgroupApplicationEnforcer;

        loop {
            interval.tick().await;
            let rules = {
                let state = state.lock().await;
                state.rules.clone()
            };

            if !has_enabled_application_download_rule(&rules) {
                continue;
            }
            let global_download_limit = active_global_limit(&rules, Direction::Download);

            let collected = match collect_application_state(&rules, &enforcer) {
                Ok(collected) => collected,
                Err(error) => {
                    eprintln!("netcenterd: could not refresh application download flows: {error}");
                    continue;
                }
            };
            let plan =
                enforcer.download_plan(&collected.applications, &collected.download_flows, &rules);
            let signature = application_download_signature(&plan.entries);
            {
                let Ok(cached_signature) = application_download_signature_cache.lock() else {
                    eprintln!(
                        "netcenterd: could not refresh application download flows: signature lock poisoned"
                    );
                    continue;
                };
                if cached_signature.as_ref() == Some(&signature) {
                    continue;
                }
            }

            let refresh_result = if plan.entries.is_empty() {
                match global_download_limit {
                    Some(limit) => traffic_control.apply_global_download(limit).map(|_| ()),
                    None => traffic_control.clear_application_download().map(|_| ()),
                }
            } else {
                traffic_control
                    .refresh_application_download(&plan, global_download_limit)
                    .map(|_| ())
            };
            match refresh_result {
                Ok(()) => match application_download_signature_cache.lock() {
                    Ok(mut cached_signature) => *cached_signature = Some(signature),
                    Err(_) => {
                        eprintln!(
                            "netcenterd: could not refresh application download flows: signature lock poisoned"
                        );
                        continue;
                    }
                },
                Err(error) => {
                    eprintln!("netcenterd: could not refresh application download flows: {error}");
                }
            }
        }
    })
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

    fn remember_application_download_signature(
        &self,
        entries: &[ApplicationDownloadPlanEntry],
    ) -> Result<(), zbus::fdo::Error> {
        let mut cached_signature = self.application_download_signature.lock().map_err(|_| {
            zbus::fdo::Error::Failed("application download signature lock poisoned".to_string())
        })?;
        *cached_signature = Some(application_download_signature(entries));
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

    fn reconcile_application_download(
        &self,
        applications: &[netcenter_core::ApplicationSnapshot],
        flows: &[crate::application_enforcement::ApplicationFlowSnapshot],
        rules: &[netcenter_core::Rule],
    ) -> Result<(), zbus::fdo::Error> {
        let plan = self
            .application_enforcer
            .download_plan(applications, flows, rules);
        let signature = application_download_signature(&plan.entries);
        let mut cached_signature = self.application_download_signature.lock().map_err(|_| {
            zbus::fdo::Error::Failed("application download signature lock poisoned".to_string())
        })?;
        let global_download_limit = active_global_limit(rules, Direction::Download);
        if cached_signature.as_ref() == Some(&signature) {
            return Ok(());
        }

        if plan.entries.is_empty() {
            match global_download_limit {
                Some(limit) => self
                    .traffic_control
                    .apply_global_download(limit)
                    .map(|_| ())
                    .map_err(zbus::fdo::Error::Failed)?,
                None => self
                    .traffic_control
                    .clear_application_download()
                    .map(|_| ())
                    .map_err(zbus::fdo::Error::Failed)?,
            }
        } else {
            self.traffic_control
                .refresh_application_download(&plan, global_download_limit)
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
        let collected = collect_application_state(&rules, &self.application_enforcer)
            .map_err(zbus::fdo::Error::Failed)?;
        let mut applications = collected.applications;
        if let Err(error) = self.reconcile_application_upload(&applications, &rules) {
            eprintln!("netcenterd: could not reconcile application upload limits: {error}");
        }
        if let Err(error) =
            self.reconcile_application_download(&applications, &collected.download_flows, &rules)
        {
            eprintln!("netcenterd: could not reconcile application download limits: {error}");
        }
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
        let active_global_rule_limit =
            validate_supported_rule(&rule).map_err(zbus::fdo::Error::InvalidArgs)?;
        let direction = rule.direction;
        let target = rule.target.clone();

        let mut state = self.state.lock().await;
        let previous_rules = state.rules.clone();
        state.rules.retain(|existing| existing.id != rule.id);
        state.rules.push(rule);
        state.save().map_err(zbus::fdo::Error::Failed)?;

        let Some(bytes_per_second) = active_global_rule_limit else {
            let rules = state.rules.clone();
            let collected = match collect_application_state(&rules, &self.application_enforcer) {
                Ok(collected) => collected,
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
            let upload_plan = self
                .application_enforcer
                .upload_plan(&collected.applications, &rules);
            let download_plan = self.application_enforcer.download_plan(
                &collected.applications,
                &collected.download_flows,
                &rules,
            );
            if !upload_plan.entries.is_empty() && has_active_global_rule(&rules, Direction::Upload)
            {
                state.rules = previous_rules;
                state.save().map_err(zbus::fdo::Error::Failed)?;
                return Err(zbus::fdo::Error::Failed(
                    "application upload limits cannot be enabled while a global upload limit is active"
                        .to_string(),
                ));
            }
            let global_download_limit = active_global_limit(&rules, Direction::Download);

            if !upload_plan.entries.is_empty() {
                match self.traffic_control.apply_application_upload(&upload_plan) {
                    Ok(result) => {
                        self.remember_application_upload_signature(&upload_plan.entries)?;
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
            }

            if !download_plan.entries.is_empty() {
                match self
                    .traffic_control
                    .apply_application_download(&download_plan, global_download_limit)
                {
                    Ok(result) => {
                        self.remember_application_download_signature(&download_plan.entries)?;
                        println!(
                            "netcenterd: applied application download limits on {}",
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
            } else if let Some(global_limit) = global_download_limit {
                if let Err(error) = self.traffic_control.apply_global_download(global_limit) {
                    state.rules = previous_rules;
                    state.save().map_err(|rollback_error| {
                        zbus::fdo::Error::Failed(format!(
                            "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                        ))
                    })?;
                    return Err(zbus::fdo::Error::Failed(error));
                }
                self.remember_application_download_signature(&[])?;
            } else {
                if let Err(error) = self.traffic_control.clear_application_download() {
                    state.rules = previous_rules;
                    state.save().map_err(|rollback_error| {
                        zbus::fdo::Error::Failed(format!(
                            "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                        ))
                    })?;
                    return Err(zbus::fdo::Error::Failed(error));
                }
                self.remember_application_download_signature(&[])?;
            }

            if upload_plan.entries.is_empty() && download_plan.entries.is_empty() {
                println!("netcenterd: stored application {direction} rule; no active traffic plan");
            }
            return Ok(true);
        };

        if matches!(target, RuleTarget::Global) {
            let rules = state.rules.clone();
            let collected = match collect_application_state(&rules, &self.application_enforcer) {
                Ok(collected) => collected,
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
            let upload_plan = self
                .application_enforcer
                .upload_plan(&collected.applications, &rules);
            let download_plan = self.application_enforcer.download_plan(
                &collected.applications,
                &collected.download_flows,
                &rules,
            );
            if direction == Direction::Upload && !upload_plan.entries.is_empty() {
                state.rules = previous_rules;
                state.save().map_err(zbus::fdo::Error::Failed)?;
                return Err(zbus::fdo::Error::Failed(
                    "global upload limits cannot be enabled while application upload limits are active"
                        .to_string(),
                ));
            }
            if direction == Direction::Download && !download_plan.entries.is_empty() {
                match self
                    .traffic_control
                    .apply_application_download(&download_plan, Some(bytes_per_second))
                {
                    Ok(result) => {
                        self.remember_application_download_signature(&download_plan.entries)?;
                        println!(
                            "netcenterd: applied global {direction} limit on {}",
                            result.interface
                        );
                        return Ok(true);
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
            let collected = match collect_application_state(&rules, &self.application_enforcer) {
                Ok(collected) => collected,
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
            let upload_plan = self
                .application_enforcer
                .upload_plan(&collected.applications, &rules);
            let download_plan = self.application_enforcer.download_plan(
                &collected.applications,
                &collected.download_flows,
                &rules,
            );
            let global_download_limit = active_global_limit(&rules, Direction::Download);
            let upload_update_result = if upload_plan.entries.is_empty() {
                self.traffic_control.clear_application_upload().map(|_| ())
            } else {
                self.traffic_control
                    .apply_application_upload(&upload_plan)
                    .map(|_| ())
            };
            if let Err(error) = upload_update_result {
                state.rules.push(removed_rule);
                state.save().map_err(|rollback_error| {
                    zbus::fdo::Error::Failed(format!(
                        "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                    ))
                })?;
                return Err(zbus::fdo::Error::Failed(error));
            }
            self.remember_application_upload_signature(&upload_plan.entries)?;

            let download_update_result = if download_plan.entries.is_empty() {
                match global_download_limit {
                    Some(limit) => self
                        .traffic_control
                        .apply_global_download(limit)
                        .map(|_| ()),
                    None => self
                        .traffic_control
                        .clear_application_download()
                        .map(|_| ()),
                }
            } else {
                self.traffic_control
                    .apply_application_download(&download_plan, global_download_limit)
                    .map(|_| ())
            };
            if let Err(error) = download_update_result {
                state.rules.push(removed_rule);
                state.save().map_err(|rollback_error| {
                    zbus::fdo::Error::Failed(format!(
                        "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                    ))
                })?;
                return Err(zbus::fdo::Error::Failed(error));
            }
            self.remember_application_download_signature(&download_plan.entries)?;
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

        if removed_rule.direction == Direction::Download {
            let rules = state.rules.clone();
            let collected = match collect_application_state(&rules, &self.application_enforcer) {
                Ok(collected) => collected,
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
            let download_plan = self.application_enforcer.download_plan(
                &collected.applications,
                &collected.download_flows,
                &rules,
            );
            if !download_plan.entries.is_empty() {
                if let Err(error) = self
                    .traffic_control
                    .apply_application_download(&download_plan, None)
                {
                    state.rules.push(removed_rule);
                    state.save().map_err(|rollback_error| {
                        zbus::fdo::Error::Failed(format!(
                            "{error}; additionally failed to roll back persisted rules: {rollback_error}"
                        ))
                    })?;
                    return Err(zbus::fdo::Error::Failed(error));
                }
                self.remember_application_download_signature(&download_plan.entries)?;
                println!(
                    "netcenterd: removed global Download limit; application download limits remain active"
                );
                return Ok(true);
            }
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
