use netcenter_core::{AppIdentity, ApplicationSnapshot, Rule, RuleState, RuleTarget};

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
        ApplicationRuleEvaluation {
            matched_rule_ids,
            state: match support {
                ApplicationEnforcementSupport::Candidate => RuleState::Pending,
                ApplicationEnforcementSupport::Unsupported => RuleState::Unsupported,
            },
            error_message: Some(match support {
                ApplicationEnforcementSupport::Candidate => {
                    "Application rule saved; cgroup upload enforcement is not active yet."
                        .to_string()
                }
                ApplicationEnforcementSupport::Unsupported => {
                    "Application identity is not stable enough for cgroup enforcement.".to_string()
                }
            }),
        }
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
                "Application rule saved; cgroup upload enforcement is not active yet.".to_string()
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
