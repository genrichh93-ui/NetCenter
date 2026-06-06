use netcenter_core::{
    AppIdentity, ApplicationSnapshot, Direction, LimitMode, Rule, RuleState, RuleTarget,
};
use std::net::IpAddr;

pub struct ApplicationRuleEvaluation {
    pub matched_rule_ids: Vec<String>,
    pub state: RuleState,
    pub error_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationUploadPlan {
    pub entries: Vec<ApplicationUploadPlanEntry>,
    pub skipped: Vec<ApplicationUploadPlanSkip>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDownloadPlan {
    pub entries: Vec<ApplicationDownloadPlanEntry>,
    pub skipped: Vec<ApplicationDownloadPlanSkip>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationUploadPlanEntry {
    pub rule_id: String,
    pub identity: AppIdentity,
    pub display_name: String,
    pub bytes_per_second: u64,
    pub cgroup_paths: Vec<String>,
    pub skipped_broad_cgroup_paths: Vec<String>,
    pub pids: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDownloadPlanEntry {
    pub rule_id: String,
    pub identity: AppIdentity,
    pub display_name: String,
    pub bytes_per_second: u64,
    pub cgroup_paths: Vec<String>,
    pub flows: Vec<ApplicationSocketFlow>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationUploadPlanSkip {
    pub rule_id: String,
    pub identity: AppIdentity,
    pub reason: ApplicationUploadPlanSkipReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationDownloadPlanSkip {
    pub rule_id: String,
    pub identity: AppIdentity,
    pub reason: ApplicationDownloadPlanSkipReason,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApplicationSocketFlow {
    pub protocol: TransportProtocol,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationUploadPlanSkipReason {
    Disabled,
    Unlimited,
    UnsupportedIdentity,
    ApplicationNotRunning,
    NoMatchingProcesses,
    MissingCgroupPath,
    NoPreciseCgroupPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicationDownloadPlanSkipReason {
    Disabled,
    Unlimited,
    UnsupportedIdentity,
    ApplicationNotRunning,
    NoMatchingFlows,
}

pub trait ApplicationEnforcer {
    fn evaluate(&self, identity: &AppIdentity, rules: &[Rule]) -> ApplicationRuleEvaluation;

    fn enrich(
        &self,
        _applications: &mut [ApplicationSnapshot],
        _flows: &[ApplicationFlowSnapshot],
        _rules: &[Rule],
    ) {
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplicationEnforcementSupport {
    Candidate,
    Unsupported,
}

#[derive(Default)]
pub struct CgroupApplicationEnforcer;

impl CgroupApplicationEnforcer {
    pub fn upload_plan(
        &self,
        applications: &[ApplicationSnapshot],
        rules: &[Rule],
    ) -> ApplicationUploadPlan {
        application_upload_plan(applications, rules)
    }

    pub fn download_plan(
        &self,
        applications: &[ApplicationSnapshot],
        flows: &[ApplicationFlowSnapshot],
        rules: &[Rule],
    ) -> ApplicationDownloadPlan {
        application_download_plan(applications, flows, rules)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationFlowSnapshot {
    pub identity: AppIdentity,
    pub flow: ApplicationSocketFlow,
}

impl ApplicationEnforcer for CgroupApplicationEnforcer {
    fn evaluate(&self, identity: &AppIdentity, rules: &[Rule]) -> ApplicationRuleEvaluation {
        let matched_rule_ids = matching_application_rule_ids(identity, rules);
        if matched_rule_ids.is_empty() {
            return ApplicationRuleEvaluation {
                matched_rule_ids,
                state: RuleState::Active,
                error_message: None,
            };
        }

        let upload_support = upload_enforcement_support(identity);
        let download_support = download_enforcement_support(identity);
        let has_enabled_upload_rule =
            has_enabled_application_rule(identity, Direction::Upload, rules);
        let has_enabled_download_rule =
            has_enabled_application_rule(identity, Direction::Download, rules);
        if !has_enabled_upload_rule && !has_enabled_download_rule {
            return ApplicationRuleEvaluation {
                matched_rule_ids,
                state: RuleState::Inactive,
                error_message: None,
            };
        }

        let upload_candidate = has_enabled_upload_rule
            && matches!(upload_support, ApplicationEnforcementSupport::Candidate);
        let download_candidate = has_enabled_download_rule
            && matches!(download_support, ApplicationEnforcementSupport::Candidate);
        let upload_unsupported = has_enabled_upload_rule
            && matches!(upload_support, ApplicationEnforcementSupport::Unsupported);
        let download_unsupported = has_enabled_download_rule
            && matches!(download_support, ApplicationEnforcementSupport::Unsupported);
        let unsupported = upload_unsupported || download_unsupported;

        let state = match (upload_candidate || download_candidate, unsupported) {
            (true, true) => RuleState::Degraded,
            (true, false) => RuleState::Pending,
            (false, true) => RuleState::Unsupported,
            (false, false) => RuleState::Active,
        };

        ApplicationRuleEvaluation {
            matched_rule_ids,
            state,
            error_message: application_rule_error(
                state,
                has_enabled_upload_rule,
                has_enabled_download_rule,
                upload_unsupported,
                download_unsupported,
            ),
        }
    }

    fn enrich(
        &self,
        applications: &mut [ApplicationSnapshot],
        flows: &[ApplicationFlowSnapshot],
        rules: &[Rule],
    ) {
        let upload_plan = self.upload_plan(applications, rules);
        let download_plan = self.download_plan(applications, flows, rules);
        for entry in upload_plan.entries {
            let Some(application) = applications
                .iter_mut()
                .find(|application| application.identity == entry.identity)
            else {
                continue;
            };
            let skipped_broad_cgroups = entry.skipped_broad_cgroup_paths.len();
            match application.state {
                RuleState::Pending if skipped_broad_cgroups == 0 => {
                    application.state = RuleState::Active;
                    application.error_message = Some(format!(
                        "Application upload limit is active for {} process(es) across {} cgroup(s) at {} B/s.",
                        entry.pids.len(),
                        entry.cgroup_paths.len(),
                        entry.bytes_per_second
                    ));
                }
                RuleState::Pending => {
                    application.state = RuleState::Degraded;
                    application.error_message = Some(format!(
                        "Application upload limit is active for {} process(es) across {} precise cgroup(s) at {} B/s; {} broad app.slice cgroup(s) were not enforced to avoid affecting other apps.",
                        entry.pids.len(),
                        entry.cgroup_paths.len(),
                        entry.bytes_per_second,
                        skipped_broad_cgroups
                    ));
                }
                RuleState::Active | RuleState::Degraded => {
                    let broad_note = if skipped_broad_cgroups == 0 {
                        String::new()
                    } else {
                        format!(
                            "; {skipped_broad_cgroups} broad app.slice cgroup(s) were not enforced to avoid affecting other apps"
                        )
                    };
                    application.error_message = Some(format!(
                        "Application upload limit is active for {} process(es) across {} precise cgroup(s) at {} B/s{}.",
                        entry.pids.len(),
                        entry.cgroup_paths.len(),
                        entry.bytes_per_second,
                        broad_note
                    ));
                }
                _ => {}
            }
        }

        for entry in download_plan.entries {
            let Some(application) = applications
                .iter_mut()
                .find(|application| application.identity == entry.identity)
            else {
                continue;
            };
            match application.state {
                RuleState::Pending => {
                    application.state = RuleState::Active;
                    application.error_message = Some(format!(
                        "Application download limit is active for {} socket flow(s) at {} B/s.",
                        entry.flows.len(),
                        entry.bytes_per_second
                    ));
                }
                RuleState::Active | RuleState::Degraded => {
                    let existing = application.error_message.take().unwrap_or_default();
                    application.error_message = Some(if existing.is_empty() {
                        format!(
                            "Application download limit is active for {} socket flow(s) at {} B/s.",
                            entry.flows.len(),
                            entry.bytes_per_second
                        )
                    } else {
                        format!(
                            "{existing} Download limit is active for {} socket flow(s) at {} B/s.",
                            entry.flows.len(),
                            entry.bytes_per_second
                        )
                    });
                }
                _ => {}
            }
        }

        for skipped in upload_plan.skipped {
            let Some(application) = applications
                .iter_mut()
                .find(|application| application.identity == skipped.identity)
            else {
                continue;
            };
            match skipped.reason {
                ApplicationUploadPlanSkipReason::NoMatchingProcesses => {
                    application.state = RuleState::Stale;
                    application.error_message = Some(
                        "Application upload rule has no matching running processes.".to_string(),
                    );
                }
                ApplicationUploadPlanSkipReason::MissingCgroupPath => {
                    application.state = RuleState::Stale;
                    application.error_message = Some(
                        "Application upload rule cannot be planned because no cgroup path is available."
                            .to_string(),
                    );
                }
                ApplicationUploadPlanSkipReason::NoPreciseCgroupPath => {
                    application.state = RuleState::Stale;
                    application.error_message = Some(
                        "Application upload rule cannot be enforced safely because only broad app.slice cgroup paths are available."
                            .to_string(),
                    );
                }
                ApplicationUploadPlanSkipReason::Disabled
                | ApplicationUploadPlanSkipReason::Unlimited
                | ApplicationUploadPlanSkipReason::UnsupportedIdentity
                | ApplicationUploadPlanSkipReason::ApplicationNotRunning => {}
            }
        }

        for skipped in download_plan.skipped {
            let Some(application) = applications
                .iter_mut()
                .find(|application| application.identity == skipped.identity)
            else {
                continue;
            };
            match skipped.reason {
                ApplicationDownloadPlanSkipReason::NoMatchingFlows => {
                    application.state = RuleState::Stale;
                    application.error_message = Some(
                        "Application download rule has no active socket flows to classify."
                            .to_string(),
                    );
                }
                ApplicationDownloadPlanSkipReason::Disabled
                | ApplicationDownloadPlanSkipReason::Unlimited
                | ApplicationDownloadPlanSkipReason::UnsupportedIdentity
                | ApplicationDownloadPlanSkipReason::ApplicationNotRunning => {}
            }
        }
    }
}

fn application_upload_plan(
    applications: &[ApplicationSnapshot],
    rules: &[Rule],
) -> ApplicationUploadPlan {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();

    for rule in rules
        .iter()
        .filter(|rule| rule.direction == Direction::Upload)
    {
        let RuleTarget::Application(identity) = &rule.target else {
            continue;
        };

        let skip = |reason| ApplicationUploadPlanSkip {
            rule_id: rule.id.clone(),
            identity: identity.clone(),
            reason,
        };

        if !rule.enabled {
            skipped.push(skip(ApplicationUploadPlanSkipReason::Disabled));
            continue;
        }

        let LimitMode::Rate {
            bytes_per_second, ..
        } = rule.limit
        else {
            skipped.push(skip(ApplicationUploadPlanSkipReason::Unlimited));
            continue;
        };

        if matches!(
            upload_enforcement_support(identity),
            ApplicationEnforcementSupport::Unsupported
        ) {
            skipped.push(skip(ApplicationUploadPlanSkipReason::UnsupportedIdentity));
            continue;
        }

        let Some(application) = applications.iter().find(|app| &app.identity == identity) else {
            skipped.push(skip(ApplicationUploadPlanSkipReason::ApplicationNotRunning));
            continue;
        };

        let mut pids = application.pids.clone();
        pids.sort_unstable();
        pids.dedup();
        if pids.is_empty() {
            skipped.push(skip(ApplicationUploadPlanSkipReason::NoMatchingProcesses));
            continue;
        }

        let ApplicationCgroupPaths {
            precise: cgroup_paths,
            broad: skipped_broad_cgroup_paths,
            raw,
        } = application_cgroup_paths(application);

        if cgroup_paths.is_empty() {
            let reason = if raw.is_empty() {
                ApplicationUploadPlanSkipReason::MissingCgroupPath
            } else {
                ApplicationUploadPlanSkipReason::NoPreciseCgroupPath
            };
            skipped.push(skip(reason));
            continue;
        }

        entries.push(ApplicationUploadPlanEntry {
            rule_id: rule.id.clone(),
            identity: identity.clone(),
            display_name: application.display_name.clone(),
            bytes_per_second,
            cgroup_paths,
            skipped_broad_cgroup_paths,
            pids,
        });
    }

    entries.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
    skipped.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));

    ApplicationUploadPlan { entries, skipped }
}

fn application_download_plan(
    applications: &[ApplicationSnapshot],
    flows: &[ApplicationFlowSnapshot],
    rules: &[Rule],
) -> ApplicationDownloadPlan {
    let mut entries = Vec::new();
    let mut skipped = Vec::new();

    for rule in rules
        .iter()
        .filter(|rule| rule.direction == Direction::Download)
    {
        let RuleTarget::Application(identity) = &rule.target else {
            continue;
        };

        let skip = |reason| ApplicationDownloadPlanSkip {
            rule_id: rule.id.clone(),
            identity: identity.clone(),
            reason,
        };

        if !rule.enabled {
            skipped.push(skip(ApplicationDownloadPlanSkipReason::Disabled));
            continue;
        }

        let LimitMode::Rate {
            bytes_per_second, ..
        } = rule.limit
        else {
            skipped.push(skip(ApplicationDownloadPlanSkipReason::Unlimited));
            continue;
        };

        if matches!(
            download_enforcement_support(identity),
            ApplicationEnforcementSupport::Unsupported
        ) {
            skipped.push(skip(ApplicationDownloadPlanSkipReason::UnsupportedIdentity));
            continue;
        }

        let Some(application) = applications.iter().find(|app| &app.identity == identity) else {
            skipped.push(skip(
                ApplicationDownloadPlanSkipReason::ApplicationNotRunning,
            ));
            continue;
        };

        let mut rule_flows = flows
            .iter()
            .filter(|flow| &flow.identity == identity)
            .map(|flow| flow.flow.clone())
            .collect::<Vec<_>>();
        rule_flows.sort();
        rule_flows.dedup();
        let cgroup_paths = application_cgroup_paths(application).precise;
        if rule_flows.is_empty() && cgroup_paths.is_empty() {
            skipped.push(skip(ApplicationDownloadPlanSkipReason::NoMatchingFlows));
            continue;
        }

        entries.push(ApplicationDownloadPlanEntry {
            rule_id: rule.id.clone(),
            identity: identity.clone(),
            display_name: application.display_name.clone(),
            bytes_per_second,
            cgroup_paths,
            flows: rule_flows,
        });
    }

    entries.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));
    skipped.sort_by(|left, right| left.rule_id.cmp(&right.rule_id));

    ApplicationDownloadPlan { entries, skipped }
}

fn application_rule_error(
    state: RuleState,
    has_upload_rule: bool,
    has_download_rule: bool,
    upload_unsupported: bool,
    download_unsupported: bool,
) -> Option<String> {
    match state {
        RuleState::Pending if has_upload_rule && has_download_rule => {
            Some("Application upload and download rules saved; enforcement is pending.".to_string())
        }
        RuleState::Pending if has_download_rule => {
            Some("Application download rule saved; socket-flow enforcement is pending.".to_string())
        }
        RuleState::Pending => {
            Some("Application upload rule saved; cgroup enforcement is not active yet.".to_string())
        }
        RuleState::Unsupported if upload_unsupported && download_unsupported => {
            Some("Application identity is not stable enough for kernel enforcement.".to_string())
        }
        RuleState::Unsupported if upload_unsupported => {
            Some("Application identity is not stable enough for upload enforcement.".to_string())
        }
        RuleState::Unsupported if download_unsupported => {
            Some("Application identity is not stable enough for download enforcement.".to_string())
        }
        RuleState::Degraded => {
            Some("Application rule is partially enforceable for this identity.".to_string())
        }
        _ => None,
    }
}

fn upload_enforcement_support(identity: &AppIdentity) -> ApplicationEnforcementSupport {
    match identity {
        AppIdentity::DesktopId(_) | AppIdentity::SystemdScope(_) | AppIdentity::CgroupPath(_) => {
            ApplicationEnforcementSupport::Candidate
        }
        AppIdentity::ExePath(_) | AppIdentity::ProcessName(_) => {
            ApplicationEnforcementSupport::Unsupported
        }
    }
}

fn download_enforcement_support(_identity: &AppIdentity) -> ApplicationEnforcementSupport {
    ApplicationEnforcementSupport::Candidate
}

fn has_enabled_application_rule(
    identity: &AppIdentity,
    direction: Direction,
    rules: &[Rule],
) -> bool {
    rules.iter().any(|rule| {
        rule.enabled
            && rule.direction == direction
            && matches!(&rule.target, RuleTarget::Application(rule_identity) if rule_identity == identity)
    })
}

fn matching_application_rule_ids(identity: &AppIdentity, rules: &[Rule]) -> Vec<String> {
    rules
        .iter()
        .filter_map(|rule| match &rule.target {
            RuleTarget::Application(rule_identity) if rule_identity == identity => {
                Some(rule.id.clone())
            }
            _ => None,
        })
        .collect()
}

fn is_broad_user_app_slice_cgroup(path: &str) -> bool {
    let normalized = path.trim().trim_start_matches('/').trim_end_matches('/');
    normalized.is_empty() || normalized == "app.slice" || normalized.ends_with("/app.slice")
}

struct ApplicationCgroupPaths {
    raw: Vec<String>,
    precise: Vec<String>,
    broad: Vec<String>,
}

fn application_cgroup_paths(application: &ApplicationSnapshot) -> ApplicationCgroupPaths {
    let mut raw = application
        .processes
        .iter()
        .map(|process| process.cgroup_path.trim())
        .filter(|path| !path.is_empty())
        .map(ToOwned::to_owned)
        .collect::<Vec<_>>();
    if !application.cgroup_path.trim().is_empty() {
        raw.push(application.cgroup_path.clone());
    }

    raw.sort();
    raw.dedup();

    let mut precise = raw
        .iter()
        .filter(|path| !is_broad_user_app_slice_cgroup(path))
        .cloned()
        .collect::<Vec<_>>();
    precise.sort();
    precise.dedup();

    let mut broad = raw
        .iter()
        .filter(|path| is_broad_user_app_slice_cgroup(path))
        .cloned()
        .collect::<Vec<_>>();
    broad.sort();
    broad.dedup();

    ApplicationCgroupPaths {
        raw,
        precise,
        broad,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::ProcessSnapshot;

    #[test]
    fn evaluates_applications_without_rules_as_active() {
        let enforcer = CgroupApplicationEnforcer;
        let evaluation = enforcer.evaluate(&AppIdentity::ProcessName("example".to_string()), &[]);

        assert!(evaluation.matched_rule_ids.is_empty());
        assert_eq!(evaluation.state, RuleState::Active);
        assert_eq!(evaluation.error_message, None);
    }

    #[test]
    fn evaluates_cgroup_candidate_rules_as_pending() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let rules = vec![Rule {
            id: "application-upload-desktop://org.example.App".to_string(),
            target: RuleTarget::Application(identity.clone()),
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];

        let evaluation = CgroupApplicationEnforcer.evaluate(&identity, &rules);

        assert_eq!(
            evaluation.matched_rule_ids,
            vec!["application-upload-desktop://org.example.App"]
        );
        assert_eq!(evaluation.state, RuleState::Pending);
        assert_eq!(
            evaluation.error_message,
            Some(
                "Application upload rule saved; cgroup enforcement is not active yet.".to_string()
            )
        );
    }

    #[test]
    fn evaluates_disabled_application_rules_as_inactive() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity.clone(),
            Direction::Upload,
            1024,
        )];
        rules[0].enabled = false;

        let evaluation = CgroupApplicationEnforcer.evaluate(&identity, &rules);

        assert_eq!(
            evaluation.matched_rule_ids,
            vec!["application-upload-desktop://org.example.App"]
        );
        assert_eq!(evaluation.state, RuleState::Inactive);
        assert_eq!(evaluation.error_message, None);
    }

    #[test]
    fn evaluates_cgroup_candidate_download_rules_as_pending() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let rules = vec![Rule {
            id: "application-download-desktop://org.example.App".to_string(),
            target: RuleTarget::Application(identity.clone()),
            direction: Direction::Download,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];

        let evaluation = CgroupApplicationEnforcer.evaluate(&identity, &rules);

        assert_eq!(evaluation.state, RuleState::Pending);
        assert_eq!(
            evaluation.error_message,
            Some(
                "Application download rule saved; socket-flow enforcement is pending.".to_string()
            )
        );
    }

    #[test]
    fn evaluates_mixed_upload_and_download_rules_as_pending() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let rules = vec![
            Rule {
                id: "application-upload-desktop://org.example.App".to_string(),
                target: RuleTarget::Application(identity.clone()),
                direction: Direction::Upload,
                limit: LimitMode::Rate {
                    bytes_per_second: 1024,
                    burst_bytes: None,
                },
                priority: 100,
                enabled: true,
            },
            Rule {
                id: "application-download-desktop://org.example.App".to_string(),
                target: RuleTarget::Application(identity.clone()),
                direction: Direction::Download,
                limit: LimitMode::Rate {
                    bytes_per_second: 2048,
                    burst_bytes: None,
                },
                priority: 100,
                enabled: true,
            },
        ];

        let evaluation = CgroupApplicationEnforcer.evaluate(&identity, &rules);

        assert_eq!(evaluation.state, RuleState::Pending);
        assert_eq!(
            evaluation.error_message,
            Some(
                "Application upload and download rules saved; enforcement is pending.".to_string()
            )
        );
    }

    #[test]
    fn evaluates_process_name_upload_rules_as_unsupported() {
        let identity = AppIdentity::ProcessName("example".to_string());
        let rules = vec![Rule {
            id: "application-upload-proc:example".to_string(),
            target: RuleTarget::Application(identity.clone()),
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];

        let evaluation = CgroupApplicationEnforcer.evaluate(&identity, &rules);

        assert_eq!(evaluation.state, RuleState::Unsupported);
        assert_eq!(
            evaluation.error_message,
            Some("Application identity is not stable enough for upload enforcement.".to_string())
        );
    }

    #[test]
    fn evaluates_process_name_download_rules_as_pending() {
        let identity = AppIdentity::ProcessName("steam".to_string());
        let rules = vec![Rule {
            id: "application-download-proc:steam".to_string(),
            target: RuleTarget::Application(identity.clone()),
            direction: Direction::Download,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];

        let evaluation = CgroupApplicationEnforcer.evaluate(&identity, &rules);

        assert_eq!(evaluation.state, RuleState::Pending);
        assert_eq!(
            evaluation.error_message,
            Some(
                "Application download rule saved; socket-flow enforcement is pending.".to_string()
            )
        );
    }

    #[test]
    fn ignores_rules_for_other_targets() {
        let identity = AppIdentity::ProcessName("example".to_string());
        let rules = vec![Rule {
            id: "global-upload".to_string(),
            target: RuleTarget::Global,
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];

        let evaluation = CgroupApplicationEnforcer.evaluate(&identity, &rules);

        assert!(evaluation.matched_rule_ids.is_empty());
        assert_eq!(evaluation.state, RuleState::Active);
    }

    #[test]
    fn classifies_upload_enforcement_candidates() {
        assert_eq!(
            upload_enforcement_support(&AppIdentity::DesktopId("org.example.App".to_string())),
            ApplicationEnforcementSupport::Candidate
        );
        assert_eq!(
            upload_enforcement_support(&AppIdentity::SystemdScope(
                "app-org.example.App.scope".to_string()
            )),
            ApplicationEnforcementSupport::Candidate
        );
        assert_eq!(
            upload_enforcement_support(&AppIdentity::CgroupPath(
                "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string()
            )),
            ApplicationEnforcementSupport::Candidate
        );
    }

    #[test]
    fn classifies_upload_fallback_identities_as_unsupported() {
        assert_eq!(
            upload_enforcement_support(&AppIdentity::ExePath("/usr/bin/example".to_string())),
            ApplicationEnforcementSupport::Unsupported
        );
        assert_eq!(
            upload_enforcement_support(&AppIdentity::ProcessName("example".to_string())),
            ApplicationEnforcementSupport::Unsupported
        );
    }

    #[test]
    fn classifies_download_fallback_identities_as_candidates() {
        assert_eq!(
            download_enforcement_support(&AppIdentity::ExePath("/usr/bin/example".to_string())),
            ApplicationEnforcementSupport::Candidate
        );
        assert_eq!(
            download_enforcement_support(&AppIdentity::ProcessName("steam".to_string())),
            ApplicationEnforcementSupport::Candidate
        );
    }

    #[test]
    fn plans_supported_application_upload_rule() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let applications = vec![application_snapshot(identity.clone())];
        let rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity.clone(),
            Direction::Upload,
            1024,
        )];

        let plan = CgroupApplicationEnforcer.upload_plan(&applications, &rules);

        assert_eq!(plan.skipped, Vec::new());
        assert_eq!(
            plan.entries,
            vec![ApplicationUploadPlanEntry {
                rule_id: "application-upload-desktop://org.example.App".to_string(),
                identity,
                display_name: "Example".to_string(),
                bytes_per_second: 1024,
                cgroup_paths: vec![
                    "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
                ],
                skipped_broad_cgroup_paths: Vec::new(),
                pids: vec![42, 43],
            }]
        );
    }

    #[test]
    fn plans_all_child_process_cgroups_for_application_upload_rule() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut application = application_snapshot(identity.clone());
        application.processes = vec![
            process_snapshot(
                42,
                "/user.slice/user-1000.slice/app.slice/app-example-a.scope",
                true,
            ),
            process_snapshot(
                43,
                "/user.slice/user-1000.slice/app.slice/app-example-b.scope",
                true,
            ),
            process_snapshot(
                44,
                "/user.slice/user-1000.slice/app.slice/app-example-idle.scope",
                false,
            ),
        ];
        let rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity,
            Direction::Upload,
            1024,
        )];

        let plan = CgroupApplicationEnforcer.upload_plan(&[application], &rules);

        assert_eq!(
            plan.entries[0].cgroup_paths,
            vec![
                "/user.slice/user-1000.slice/app.slice/app-example-a.scope".to_string(),
                "/user.slice/user-1000.slice/app.slice/app-example-b.scope".to_string(),
                "/user.slice/user-1000.slice/app.slice/app-example-idle.scope".to_string(),
                "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
            ]
        );
        assert!(plan.entries[0].skipped_broad_cgroup_paths.is_empty());
    }

    #[test]
    fn plans_precise_cgroups_and_records_broad_app_slice_paths() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut application = application_snapshot(identity.clone());
        application.cgroup_path =
            "/user.slice/user-1000.slice/user@1000.service/app.slice".to_string();
        application.processes = vec![
            process_snapshot(
                42,
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-example.scope",
                true,
            ),
            process_snapshot(
                43,
                "/user.slice/user-1000.slice/user@1000.service/app.slice",
                true,
            ),
        ];
        let rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity,
            Direction::Upload,
            1024,
        )];

        let plan = CgroupApplicationEnforcer.upload_plan(&[application], &rules);

        assert_eq!(
            plan.entries[0].cgroup_paths,
            vec![
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-example.scope"
                    .to_string(),
            ]
        );
        assert_eq!(
            plan.entries[0].skipped_broad_cgroup_paths,
            vec!["/user.slice/user-1000.slice/user@1000.service/app.slice".to_string()]
        );
    }

    #[test]
    fn skips_upload_rule_with_only_broad_app_slice_paths() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut application = application_snapshot(identity.clone());
        application.cgroup_path =
            "/user.slice/user-1000.slice/user@1000.service/app.slice".to_string();
        application.processes = vec![process_snapshot(
            42,
            "/user.slice/user-1000.slice/user@1000.service/app.slice",
            true,
        )];
        let rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity.clone(),
            Direction::Upload,
            1024,
        )];

        let plan = CgroupApplicationEnforcer.upload_plan(&[application], &rules);

        assert_eq!(plan.entries, Vec::new());
        assert_eq!(
            plan.skipped,
            vec![ApplicationUploadPlanSkip {
                rule_id: "application-upload-desktop://org.example.App".to_string(),
                identity,
                reason: ApplicationUploadPlanSkipReason::NoPreciseCgroupPath,
            }]
        );
    }

    #[test]
    fn ignores_application_download_rule_in_upload_plan() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let applications = vec![application_snapshot(identity.clone())];
        let rules = vec![application_rule(
            "application-download-desktop://org.example.App",
            identity,
            Direction::Download,
            1024,
        )];

        let plan = CgroupApplicationEnforcer.upload_plan(&applications, &rules);

        assert_eq!(plan.entries, Vec::new());
        assert_eq!(plan.skipped, Vec::new());
    }

    #[test]
    fn plans_supported_application_download_rule_from_socket_flows() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let applications = vec![application_snapshot(identity.clone())];
        let flows = vec![application_flow(identity.clone(), 40_000, 443)];
        let rules = vec![application_rule(
            "application-download-desktop://org.example.App",
            identity.clone(),
            Direction::Download,
            2048,
        )];

        let plan = CgroupApplicationEnforcer.download_plan(&applications, &flows, &rules);

        assert_eq!(plan.skipped, Vec::new());
        assert_eq!(
            plan.entries,
            vec![ApplicationDownloadPlanEntry {
                rule_id: "application-download-desktop://org.example.App".to_string(),
                identity,
                display_name: "Example".to_string(),
                bytes_per_second: 2048,
                cgroup_paths: vec![
                    "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
                ],
                flows: vec![socket_flow(40_000, 443)],
            }]
        );
    }

    #[test]
    fn plans_process_name_application_download_rule_from_socket_flows() {
        let identity = AppIdentity::ProcessName("steam".to_string());
        let applications = vec![application_snapshot(identity.clone())];
        let flows = vec![application_flow(identity.clone(), 40_000, 443)];
        let rules = vec![application_rule(
            "application-download-proc:steam",
            identity.clone(),
            Direction::Download,
            2048,
        )];

        let plan = CgroupApplicationEnforcer.download_plan(&applications, &flows, &rules);

        assert_eq!(plan.skipped, Vec::new());
        assert_eq!(
            plan.entries,
            vec![ApplicationDownloadPlanEntry {
                rule_id: "application-download-proc:steam".to_string(),
                identity,
                display_name: "Example".to_string(),
                bytes_per_second: 2048,
                cgroup_paths: vec![
                    "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
                ],
                flows: vec![socket_flow(40_000, 443)],
            }]
        );
    }

    #[test]
    fn plans_application_download_rule_from_cgroup_before_socket_flows_exist() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let applications = vec![application_snapshot(identity.clone())];
        let rules = vec![application_rule(
            "application-download-desktop://org.example.App",
            identity.clone(),
            Direction::Download,
            2048,
        )];

        let plan = CgroupApplicationEnforcer.download_plan(&applications, &[], &rules);

        assert_eq!(plan.skipped, Vec::new());
        assert_eq!(
            plan.entries,
            vec![ApplicationDownloadPlanEntry {
                rule_id: "application-download-desktop://org.example.App".to_string(),
                identity,
                display_name: "Example".to_string(),
                bytes_per_second: 2048,
                cgroup_paths: vec![
                    "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
                ],
                flows: Vec::new(),
            }]
        );
    }

    #[test]
    fn excludes_root_cgroup_from_application_download_plan() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut application = application_snapshot(identity.clone());
        application.cgroup_path = "/".to_string();
        let rules = vec![application_rule(
            "application-download-desktop://org.example.App",
            identity,
            Direction::Download,
            2048,
        )];

        let plan = CgroupApplicationEnforcer.download_plan(&[application], &[], &rules);

        assert!(plan.entries.is_empty());
        assert_eq!(
            plan.skipped[0].reason,
            ApplicationDownloadPlanSkipReason::NoMatchingFlows
        );
    }

    #[test]
    fn plans_upload_side_of_mixed_application_rules() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let applications = vec![application_snapshot(identity.clone())];
        let rules = vec![
            application_rule(
                "application-upload-desktop://org.example.App",
                identity.clone(),
                Direction::Upload,
                1024,
            ),
            application_rule(
                "application-download-desktop://org.example.App",
                identity.clone(),
                Direction::Download,
                2048,
            ),
        ];

        let evaluation = CgroupApplicationEnforcer.evaluate(&identity, &rules);
        let plan = CgroupApplicationEnforcer.upload_plan(&applications, &rules);

        assert_eq!(evaluation.state, RuleState::Pending);
        assert_eq!(plan.entries.len(), 1);
        assert_eq!(plan.entries[0].bytes_per_second, 1024);
        assert_eq!(plan.skipped, Vec::new());
    }

    #[test]
    fn sorts_application_upload_plan_entries_by_rule_id() {
        let first_identity = AppIdentity::DesktopId("org.example.First".to_string());
        let second_identity = AppIdentity::DesktopId("org.example.Second".to_string());
        let applications = vec![
            application_snapshot(first_identity.clone()),
            application_snapshot(second_identity.clone()),
        ];
        let rules = vec![
            application_rule(
                "application-upload-desktop://org.example.Second",
                second_identity,
                Direction::Upload,
                2048,
            ),
            application_rule(
                "application-upload-desktop://org.example.First",
                first_identity,
                Direction::Upload,
                1024,
            ),
        ];

        let plan = CgroupApplicationEnforcer.upload_plan(&applications, &rules);

        assert_eq!(
            plan.entries
                .iter()
                .map(|entry| entry.rule_id.as_str())
                .collect::<Vec<_>>(),
            vec![
                "application-upload-desktop://org.example.First",
                "application-upload-desktop://org.example.Second",
            ]
        );
    }

    #[test]
    fn skips_unstable_application_identity_in_upload_plan() {
        let identity = AppIdentity::ProcessName("example".to_string());
        let applications = vec![application_snapshot(identity.clone())];
        let rules = vec![application_rule(
            "application-upload-proc:example",
            identity.clone(),
            Direction::Upload,
            1024,
        )];

        let plan = CgroupApplicationEnforcer.upload_plan(&applications, &rules);

        assert_eq!(plan.entries, Vec::new());
        assert_eq!(
            plan.skipped,
            vec![ApplicationUploadPlanSkip {
                rule_id: "application-upload-proc:example".to_string(),
                identity,
                reason: ApplicationUploadPlanSkipReason::UnsupportedIdentity,
            }]
        );
    }

    #[test]
    fn skips_upload_rule_for_application_that_is_not_running() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity.clone(),
            Direction::Upload,
            1024,
        )];

        let plan = CgroupApplicationEnforcer.upload_plan(&[], &rules);

        assert_eq!(plan.entries, Vec::new());
        assert_eq!(
            plan.skipped,
            vec![ApplicationUploadPlanSkip {
                rule_id: "application-upload-desktop://org.example.App".to_string(),
                identity,
                reason: ApplicationUploadPlanSkipReason::ApplicationNotRunning,
            }]
        );
    }

    #[test]
    fn skips_upload_rule_without_processes_or_cgroup_path() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut application = application_snapshot(identity.clone());
        application.pids.clear();
        let rule = application_rule(
            "application-upload-desktop://org.example.App",
            identity.clone(),
            Direction::Upload,
            1024,
        );

        let plan = CgroupApplicationEnforcer.upload_plan(
            std::slice::from_ref(&application),
            std::slice::from_ref(&rule),
        );

        assert_eq!(
            plan.skipped[0].reason,
            ApplicationUploadPlanSkipReason::NoMatchingProcesses
        );

        application.pids = vec![42];
        application.cgroup_path.clear();
        let plan = CgroupApplicationEnforcer.upload_plan(&[application], &[rule]);

        assert_eq!(
            plan.skipped[0].reason,
            ApplicationUploadPlanSkipReason::MissingCgroupPath
        );
    }

    #[test]
    fn enrich_marks_planned_upload_rule_as_active() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut applications = vec![application_snapshot(identity.clone())];
        applications[0].state = RuleState::Pending;
        let rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity,
            Direction::Upload,
            1024,
        )];

        CgroupApplicationEnforcer.enrich(&mut applications, &[], &rules);

        assert_eq!(applications[0].state, RuleState::Active);
        assert!(
            applications[0]
                .error_message
                .as_deref()
                .is_some_and(|message| message.contains("active for 2 process(es)")),
            "expected active upload details, got: {:?}",
            applications[0].error_message
        );
    }

    #[test]
    fn enrich_marks_partially_planned_upload_rule_as_degraded() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut applications = vec![application_snapshot(identity.clone())];
        applications[0].state = RuleState::Pending;
        applications[0].cgroup_path =
            "/user.slice/user-1000.slice/user@1000.service/app.slice".to_string();
        applications[0].processes = vec![
            process_snapshot(
                42,
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-example.scope",
                true,
            ),
            process_snapshot(
                43,
                "/user.slice/user-1000.slice/user@1000.service/app.slice",
                true,
            ),
        ];
        let rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity,
            Direction::Upload,
            1024,
        )];

        CgroupApplicationEnforcer.enrich(&mut applications, &[], &rules);

        assert_eq!(applications[0].state, RuleState::Degraded);
        assert!(
            applications[0]
                .error_message
                .as_deref()
                .is_some_and(|message| message.contains("were not enforced")),
            "expected broad cgroup warning, got: {:?}",
            applications[0].error_message
        );
    }

    #[test]
    fn enrich_marks_missing_cgroup_upload_plan_as_stale() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut applications = vec![application_snapshot(identity.clone())];
        applications[0].state = RuleState::Pending;
        applications[0].cgroup_path.clear();
        let rules = vec![application_rule(
            "application-upload-desktop://org.example.App",
            identity,
            Direction::Upload,
            1024,
        )];

        CgroupApplicationEnforcer.enrich(&mut applications, &[], &rules);

        assert_eq!(applications[0].state, RuleState::Stale);
        assert_eq!(
            applications[0].error_message,
            Some(
                "Application upload rule cannot be planned because no cgroup path is available."
                    .to_string()
            )
        );
    }

    #[test]
    fn enrich_marks_planned_download_rule_as_active() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut applications = vec![application_snapshot(identity.clone())];
        applications[0].state = RuleState::Pending;
        let flows = vec![application_flow(identity.clone(), 40_000, 443)];
        let rules = vec![application_rule(
            "application-download-desktop://org.example.App",
            identity,
            Direction::Download,
            2048,
        )];

        CgroupApplicationEnforcer.enrich(&mut applications, &flows, &rules);

        assert_eq!(applications[0].state, RuleState::Active);
        assert!(
            applications[0]
                .error_message
                .as_deref()
                .is_some_and(|message| message.contains("download limit is active")),
            "expected active download details, got: {:?}",
            applications[0].error_message
        );
    }

    #[test]
    fn enrich_marks_combined_upload_and_download_rules_as_active() {
        let identity = AppIdentity::DesktopId("org.example.App".to_string());
        let mut applications = vec![application_snapshot(identity.clone())];
        applications[0].state = RuleState::Pending;
        let flows = vec![application_flow(identity.clone(), 40_000, 443)];
        let rules = vec![
            application_rule(
                "application-upload-desktop://org.example.App",
                identity.clone(),
                Direction::Upload,
                1024,
            ),
            application_rule(
                "application-download-desktop://org.example.App",
                identity,
                Direction::Download,
                2048,
            ),
        ];

        CgroupApplicationEnforcer.enrich(&mut applications, &flows, &rules);

        assert_eq!(applications[0].state, RuleState::Active);
        let message = applications[0].error_message.as_deref().unwrap_or_default();
        assert!(
            message.contains("Application upload limit is active"),
            "expected upload detail, got: {message}"
        );
        assert!(
            message.contains("Download limit is active"),
            "expected download detail, got: {message}"
        );
    }

    fn application_rule(
        id: &str,
        identity: AppIdentity,
        direction: Direction,
        bytes_per_second: u64,
    ) -> Rule {
        Rule {
            id: id.to_string(),
            target: RuleTarget::Application(identity),
            direction,
            limit: LimitMode::Rate {
                bytes_per_second,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }
    }

    fn application_flow(
        identity: AppIdentity,
        local_port: u16,
        remote_port: u16,
    ) -> ApplicationFlowSnapshot {
        ApplicationFlowSnapshot {
            identity,
            flow: socket_flow(local_port, remote_port),
        }
    }

    fn socket_flow(local_port: u16, remote_port: u16) -> ApplicationSocketFlow {
        ApplicationSocketFlow {
            protocol: TransportProtocol::Tcp,
            local_addr: "192.168.1.2".parse().unwrap(),
            local_port,
            remote_addr: "203.0.113.1".parse().unwrap(),
            remote_port,
        }
    }

    fn application_snapshot(identity: AppIdentity) -> ApplicationSnapshot {
        ApplicationSnapshot {
            identity,
            display_name: "Example".to_string(),
            icon_name: Some("example".to_string()),
            primary_exe_path: "/usr/bin/example".to_string(),
            uid: 1000,
            cgroup_path: "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
            pids: vec![43, 42, 42],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: Vec::new(),
            state: RuleState::Active,
            error_message: None,
            processes: Vec::new(),
        }
    }

    fn process_snapshot(pid: u32, cgroup_path: &str, network_active: bool) -> ProcessSnapshot {
        ProcessSnapshot {
            pid,
            parent_pid: None,
            name: "example".to_string(),
            exe_path: "/usr/bin/example".to_string(),
            cgroup_path: cgroup_path.to_string(),
            network_active,
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
        }
    }
}
