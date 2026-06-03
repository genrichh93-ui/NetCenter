use netcenter_core::{AppIdentity, ApplicationSnapshot, Direction, Rule, RuleState, RuleTarget};

pub struct ApplicationRuleEvaluation {
    pub matched_rule_ids: Vec<String>,
    pub state: RuleState,
    pub error_message: Option<String>,
}

pub trait ApplicationEnforcer {
    fn evaluate(&self, identity: &AppIdentity, rules: &[Rule]) -> ApplicationRuleEvaluation;

    fn enrich(&self, _applications: &mut [ApplicationSnapshot], _rules: &[Rule]) {}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApplicationEnforcementSupport {
    Candidate,
    Unsupported,
}

#[derive(Default)]
pub struct CgroupApplicationEnforcer;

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

        let support = application_enforcement_support(identity);
        let has_upload_rule = has_application_rule(identity, Direction::Upload, rules);
        let has_download_rule = has_application_rule(identity, Direction::Download, rules);
        let upload_candidate =
            has_upload_rule && matches!(support, ApplicationEnforcementSupport::Candidate);
        let unsupported = has_download_rule
            || (has_upload_rule && matches!(support, ApplicationEnforcementSupport::Unsupported));

        let state = match (upload_candidate, unsupported) {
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
                support,
                has_upload_rule,
                has_download_rule,
            ),
        }
    }
}

fn application_rule_error(
    state: RuleState,
    support: ApplicationEnforcementSupport,
    has_upload_rule: bool,
    has_download_rule: bool,
) -> Option<String> {
    match state {
        RuleState::Pending => {
            Some("Application upload rule saved; cgroup enforcement is not active yet.".to_string())
        }
        RuleState::Unsupported if has_download_rule && !has_upload_rule => {
            Some("Application download enforcement is not supported yet.".to_string())
        }
        RuleState::Unsupported if matches!(support, ApplicationEnforcementSupport::Unsupported) => {
            Some("Application identity is not stable enough for cgroup enforcement.".to_string())
        }
        RuleState::Degraded => Some(
            "Application upload enforcement is pending; download enforcement is unsupported."
                .to_string(),
        ),
        _ => None,
    }
}

fn application_enforcement_support(identity: &AppIdentity) -> ApplicationEnforcementSupport {
    match identity {
        AppIdentity::DesktopId(_) | AppIdentity::SystemdScope(_) | AppIdentity::CgroupPath(_) => {
            ApplicationEnforcementSupport::Candidate
        }
        AppIdentity::ExePath(_) | AppIdentity::ProcessName(_) => {
            ApplicationEnforcementSupport::Unsupported
        }
    }
}

fn has_application_rule(identity: &AppIdentity, direction: Direction, rules: &[Rule]) -> bool {
    rules.iter().any(|rule| {
        rule.direction == direction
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

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::{Direction, LimitMode};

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
    fn evaluates_cgroup_candidate_download_rules_as_unsupported() {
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

        assert_eq!(evaluation.state, RuleState::Unsupported);
        assert_eq!(
            evaluation.error_message,
            Some("Application download enforcement is not supported yet.".to_string())
        );
    }

    #[test]
    fn evaluates_mixed_upload_and_download_rules_as_degraded() {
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

        assert_eq!(evaluation.state, RuleState::Degraded);
        assert_eq!(
            evaluation.error_message,
            Some(
                "Application upload enforcement is pending; download enforcement is unsupported."
                    .to_string()
            )
        );
    }

    #[test]
    fn evaluates_process_name_rules_as_unsupported() {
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
            Some("Application identity is not stable enough for cgroup enforcement.".to_string())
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
    fn classifies_enforcement_candidates() {
        assert_eq!(
            application_enforcement_support(&AppIdentity::DesktopId("org.example.App".to_string())),
            ApplicationEnforcementSupport::Candidate
        );
        assert_eq!(
            application_enforcement_support(&AppIdentity::SystemdScope(
                "app-org.example.App.scope".to_string()
            )),
            ApplicationEnforcementSupport::Candidate
        );
        assert_eq!(
            application_enforcement_support(&AppIdentity::CgroupPath(
                "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string()
            )),
            ApplicationEnforcementSupport::Candidate
        );
    }

    #[test]
    fn classifies_fallback_identities_as_unsupported() {
        assert_eq!(
            application_enforcement_support(&AppIdentity::ExePath("/usr/bin/example".to_string())),
            ApplicationEnforcementSupport::Unsupported
        );
        assert_eq!(
            application_enforcement_support(&AppIdentity::ProcessName("example".to_string())),
            ApplicationEnforcementSupport::Unsupported
        );
    }
}
