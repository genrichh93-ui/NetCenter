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

#[derive(Default)]
pub struct NoopApplicationEnforcer;

impl ApplicationEnforcer for NoopApplicationEnforcer {
    fn evaluate(&self, identity: &AppIdentity, rules: &[Rule]) -> ApplicationRuleEvaluation {
        let matched_rule_ids = matching_application_rule_ids(identity, rules);
        let has_rule = !matched_rule_ids.is_empty();
        ApplicationRuleEvaluation {
            matched_rule_ids,
            state: if has_rule {
                RuleState::Pending
            } else {
                RuleState::Active
            },
            error_message: has_rule
                .then(|| "Application rule saved; enforcement is pending.".to_string()),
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
        let enforcer = NoopApplicationEnforcer;
        let evaluation = enforcer.evaluate(&AppIdentity::ProcessName("example".to_string()), &[]);

        assert!(evaluation.matched_rule_ids.is_empty());
        assert_eq!(evaluation.state, RuleState::Active);
        assert_eq!(evaluation.error_message, None);
    }

    #[test]
    fn evaluates_saved_application_rules_as_pending() {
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

        let evaluation = NoopApplicationEnforcer.evaluate(&identity, &rules);

        assert_eq!(
            evaluation.matched_rule_ids,
            vec!["application-upload-proc:example"]
        );
        assert_eq!(evaluation.state, RuleState::Pending);
        assert_eq!(
            evaluation.error_message,
            Some("Application rule saved; enforcement is pending.".to_string())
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

        let evaluation = NoopApplicationEnforcer.evaluate(&identity, &rules);

        assert!(evaluation.matched_rule_ids.is_empty());
        assert_eq!(evaluation.state, RuleState::Active);
    }
}
