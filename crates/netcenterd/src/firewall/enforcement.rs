use super::nft::FirewallNftPlan;
use netcenter_core::{FirewallRuleCounter, FirewallRuleState, FirewallRuleStatus};
use std::process::Command;

const FIREWALL_TABLE_FAMILY: &str = "inet";
const FIREWALL_TABLE_NAME: &str = "netcenter_firewall";
const OWNED_CHAINS: &[(&str, &str)] = &[
    ("global_output", "output"),
    ("global_input", "input"),
    ("app_output", "output"),
    ("app_input", "input"),
];

pub struct FirewallEnforcer {
    nft_binary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallApplyReport {
    pub active: bool,
    pub setup_error: Option<String>,
    pub rule_statuses: Vec<FirewallRuleStatus>,
}

impl FirewallEnforcer {
    pub fn new(nft_binary: impl Into<String>) -> Self {
        Self {
            nft_binary: nft_binary.into(),
        }
    }

    fn run_setup_cmd(&self, args: &[&str]) -> Result<(), String> {
        match Command::new(&self.nft_binary).args(args).output() {
            Ok(output) => {
                if output.status.success() {
                    Ok(())
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if stderr.contains("File exists") {
                        Ok(())
                    } else {
                        Err(stderr.trim().to_string())
                    }
                }
            }
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn apply_plan(
        &self,
        plan: &FirewallNftPlan,
        planned_statuses: &[FirewallRuleStatus],
    ) -> FirewallApplyReport {
        // 1. Table
        if let Err(e) =
            self.run_setup_cmd(&["add", "table", FIREWALL_TABLE_FAMILY, FIREWALL_TABLE_NAME])
        {
            return FirewallApplyReport {
                active: false,
                setup_error: Some(format!("failed to add table: {}", e)),
                rule_statuses: planned_statuses.to_vec(),
            };
        }

        // 2. Chains
        for &(name, hook) in OWNED_CHAINS {
            if let Err(e) = self.run_setup_cmd(&[
                "add",
                "chain",
                FIREWALL_TABLE_FAMILY,
                FIREWALL_TABLE_NAME,
                name,
                "{",
                "type",
                "filter",
                "hook",
                hook,
                "priority",
                "filter;",
                "policy",
                "accept;",
                "}",
            ]) {
                return FirewallApplyReport {
                    active: false,
                    setup_error: Some(format!("failed to add chain {}: {}", name, e)),
                    rule_statuses: planned_statuses.to_vec(),
                };
            }
        }

        // 3. Flush chains
        for &(name, _) in OWNED_CHAINS {
            if let Err(e) = self.run_setup_cmd(&[
                "flush",
                "chain",
                FIREWALL_TABLE_FAMILY,
                FIREWALL_TABLE_NAME,
                name,
            ]) {
                return FirewallApplyReport {
                    active: false,
                    setup_error: Some(format!("failed to flush chain {}: {}", name, e)),
                    rule_statuses: planned_statuses.to_vec(),
                };
            }
        }

        // 4. Apply rules
        let mut rule_statuses = planned_statuses.to_vec();

        for chain_plan in &plan.chains {
            for rule_plan in &chain_plan.rules {
                if let Err(error) = validate_owned_rule_plan(rule_plan) {
                    mark_rule_failed(&mut rule_statuses, &rule_plan.rule_id, error);
                    continue;
                }

                match Command::new(&self.nft_binary)
                    .args(&rule_plan.argv)
                    .output()
                {
                    Ok(output) => {
                        if output.status.success() {
                            if let Some(status) = rule_statuses.iter_mut().find(|r| {
                                r.rule_id == rule_plan.rule_id
                                    && r.state != FirewallRuleState::Failed
                            }) {
                                status.state = FirewallRuleState::Active;
                                status.message = None;
                            }
                        } else {
                            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                            mark_rule_failed(&mut rule_statuses, &rule_plan.rule_id, stderr);
                        }
                    }
                    Err(e) => {
                        mark_rule_failed(&mut rule_statuses, &rule_plan.rule_id, e.to_string());
                    }
                }
            }
        }

        FirewallApplyReport {
            active: true,
            setup_error: None,
            rule_statuses,
        }
    }

    pub fn clear(&self) -> Result<(), String> {
        match Command::new(&self.nft_binary)
            .args([
                "delete",
                "table",
                FIREWALL_TABLE_FAMILY,
                FIREWALL_TABLE_NAME,
            ])
            .output()
        {
            Ok(output) => {
                if output.status.success() {
                    Ok(())
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if stderr.contains("No such file or directory")
                        || stderr.contains("does not exist")
                        || stderr.contains("not found")
                    {
                        Ok(())
                    } else {
                        Err(stderr.trim().to_string())
                    }
                }
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// Reads live per-rule hit counters from the owned firewall table.
    /// Returns an empty vector when the table does not exist yet.
    pub fn read_rule_counters(&self) -> Result<Vec<FirewallRuleCounter>, String> {
        let output = match Command::new(&self.nft_binary)
            .args(["list", "table", FIREWALL_TABLE_FAMILY, FIREWALL_TABLE_NAME])
            .output()
        {
            Ok(output) => output,
            Err(e) => return Err(e.to_string()),
        };

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such file or directory")
                || stderr.contains("does not exist")
                || stderr.contains("not found")
            {
                return Ok(Vec::new());
            }
            return Err(stderr.trim().to_string());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(super::counters::parse_firewall_counters(&stdout))
    }
}

fn validate_owned_rule_plan(rule_plan: &super::nft::FirewallNftRulePlan) -> Result<(), String> {
    if !OWNED_CHAINS
        .iter()
        .any(|(chain_name, _)| *chain_name == rule_plan.chain)
    {
        return Err(format!(
            "refusing to apply firewall rule '{}' for unmanaged chain '{}'",
            rule_plan.rule_id, rule_plan.chain
        ));
    }

    let expected_prefix = [
        "add",
        "rule",
        FIREWALL_TABLE_FAMILY,
        FIREWALL_TABLE_NAME,
        &rule_plan.chain,
    ];
    let actual_prefix = rule_plan
        .argv
        .iter()
        .take(expected_prefix.len())
        .map(String::as_str)
        .collect::<Vec<_>>();
    if actual_prefix != expected_prefix {
        return Err(format!(
            "refusing to apply firewall rule '{}' outside owned table/chain",
            rule_plan.rule_id
        ));
    }

    Ok(())
}

fn mark_rule_failed(
    statuses: &mut [FirewallRuleStatus],
    rule_id: &str,
    message: impl Into<String>,
) {
    if let Some(status) = statuses.iter_mut().find(|r| r.rule_id == rule_id) {
        status.state = FirewallRuleState::Failed;
        status.message = Some(message.into());
    }
}

#[cfg(test)]
mod tests {
    use super::super::nft::{FirewallChainPlan, FirewallNftRulePlan};
    use super::*;
    use netcenter_core::FirewallTarget;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn enforcement_test_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::test_support::env_lock::lock()
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "netcenter-firewall-{name}-{}-{counter}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_fake_nft(
        temp_dir: &Path,
        args_file: &Path,
        exit_code: i32,
        stdout: &str,
        stderr: &str,
    ) -> String {
        let script_path = temp_dir.join("fake-nft");
        let args_path = args_file.display();
        let escaped_stdout = stdout.replace('\'', "'\\''");
        let escaped_stderr = stderr.replace('\'', "'\\''");
        let content = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{args_path}'\n\
             if [ \"{exit_code}\" -ne 0 ]; then\n\
                 printf '%s\\n' '{escaped_stderr}' >&2\n\
                 exit {exit_code}\n\
             fi\n\
             printf '%s\\n' '{escaped_stdout}'\n\
             exit 0\n"
        );
        let temp_path = script_path.with_extension("tmp");
        {
            let mut file = fs::File::create(&temp_path).unwrap();
            file.write_all(content.as_bytes()).unwrap();
        }
        let mut permissions = fs::metadata(&temp_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&temp_path, permissions).unwrap();
        fs::rename(&temp_path, &script_path).unwrap();
        script_path.to_string_lossy().into_owned()
    }

    #[test]
    fn apply_creates_table_and_owned_chains() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("apply-creates");
        let nft_args = temp_dir.join("nft-args");
        let fake_nft_path = write_fake_nft(&temp_dir, &nft_args, 0, "", "");

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        let plan = FirewallNftPlan {
            table: "inet netcenter_firewall".to_string(),
            chains: vec![],
        };
        let report = enforcer.apply_plan(&plan, &[]);

        assert!(report.active);
        assert!(report.setup_error.is_none());

        let log = fs::read_to_string(&nft_args).unwrap();
        assert!(log.contains("add table inet netcenter_firewall"));
        assert!(log.contains("add chain inet netcenter_firewall global_output"));
        assert!(log.contains("add chain inet netcenter_firewall global_input"));
        assert!(log.contains("add chain inet netcenter_firewall app_output"));
        assert!(log.contains("add chain inet netcenter_firewall app_input"));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn apply_flushes_only_owned_chains() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("flush-owned");
        let nft_args = temp_dir.join("nft-args");
        let fake_nft_path = write_fake_nft(&temp_dir, &nft_args, 0, "", "");

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        let plan = FirewallNftPlan {
            table: "inet netcenter_firewall".to_string(),
            chains: vec![],
        };
        let report = enforcer.apply_plan(&plan, &[]);

        assert!(report.active);

        let log = fs::read_to_string(&nft_args).unwrap();
        assert!(log.contains("flush chain inet netcenter_firewall global_output"));
        assert!(log.contains("flush chain inet netcenter_firewall global_input"));
        assert!(log.contains("flush chain inet netcenter_firewall app_output"));
        assert!(log.contains("flush chain inet netcenter_firewall app_input"));
        // Ensure no other chains are flushed
        let flushes: Vec<&str> = log.lines().filter(|l| l.contains("flush chain")).collect();
        assert_eq!(flushes.len(), 4);

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn apply_adds_planned_rules_as_argv() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("apply-rules");
        let nft_args = temp_dir.join("nft-args");
        let fake_nft_path = write_fake_nft(&temp_dir, &nft_args, 0, "", "");

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        let rule_plan = FirewallNftRulePlan {
            rule_id: "rule1".to_string(),
            target: FirewallTarget::Global,
            chain: "global_output".to_string(),
            argv: vec![
                "add".to_string(),
                "rule".to_string(),
                "inet".to_string(),
                "netcenter_firewall".to_string(),
                "global_output".to_string(),
                "ip".to_string(),
                "daddr".to_string(),
                "1.1.1.1".to_string(),
                "drop".to_string(),
            ],
            status: FirewallRuleStatus {
                rule_id: "rule1".to_string(),
                state: FirewallRuleState::Active,
                message: None,
            },
        };
        let plan = FirewallNftPlan {
            table: "inet netcenter_firewall".to_string(),
            chains: vec![FirewallChainPlan {
                name: "global_output".to_string(),
                rules: vec![rule_plan],
            }],
        };

        let planned_statuses = vec![FirewallRuleStatus {
            rule_id: "rule1".to_string(),
            state: FirewallRuleState::Active,
            message: None,
        }];

        let report = enforcer.apply_plan(&plan, &planned_statuses);
        assert!(report.active);
        assert_eq!(report.rule_statuses[0].state, FirewallRuleState::Active);

        let log = fs::read_to_string(&nft_args).unwrap();
        assert!(
            log.contains("add rule inet netcenter_firewall global_output ip daddr 1.1.1.1 drop")
        );

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn existing_table_or_chain_is_not_fatal() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("existing-table-chain");
        let nft_args = temp_dir.join("nft-args");
        let script_path = temp_dir.join("fake-nft");
        let args_path = nft_args.display();
        let content = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{args_path}'\n\
             case \"$*\" in\n\
               add\\ table*|add\\ chain*) echo \"Error: File exists\" >&2 ; exit 1 ;;\n\
             esac\n\
             exit 0\n"
        );
        let temp_path = script_path.with_extension("tmp");
        {
            let mut file = fs::File::create(&temp_path).unwrap();
            file.write_all(content.as_bytes()).unwrap();
        }
        let mut permissions = fs::metadata(&temp_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&temp_path, permissions).unwrap();
        fs::rename(&temp_path, &script_path).unwrap();

        let enforcer = FirewallEnforcer::new(script_path.to_string_lossy().into_owned());
        let plan = FirewallNftPlan {
            table: "inet netcenter_firewall".to_string(),
            chains: vec![],
        };
        let report = enforcer.apply_plan(&plan, &[]);

        assert!(report.active);
        assert!(report.setup_error.is_none());

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn single_rule_failure_marks_only_that_rule_failed() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("single-rule-failure");
        let nft_args = temp_dir.join("nft-args");

        // We want a fake nft that succeeds on setup, but fails on rules.
        // Or we can write a script that checks arguments: if it contains "add rule", it prints error and exits 1.
        let script_path = temp_dir.join("fake-nft");
        let args_path = nft_args.display();
        let content = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> '{args_path}'\n\
             case \"$*\" in\n\
               *add\\ rule*rule1*) echo \"Error: ip address invalid\" >&2 ; exit 1 ;;\n\
             esac\n\
             exit 0\n"
        );
        let temp_path = script_path.with_extension("tmp");
        {
            let mut file = fs::File::create(&temp_path).unwrap();
            file.write_all(content.as_bytes()).unwrap();
        }
        let mut permissions = fs::metadata(&temp_path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&temp_path, permissions).unwrap();
        fs::rename(&temp_path, &script_path).unwrap();

        let enforcer = FirewallEnforcer::new(script_path.to_string_lossy().into_owned());
        let rule1 = FirewallNftRulePlan {
            rule_id: "rule1".to_string(),
            target: FirewallTarget::Global,
            chain: "global_output".to_string(),
            argv: vec![
                "add".to_string(),
                "rule".to_string(),
                "inet".to_string(),
                "netcenter_firewall".to_string(),
                "global_output".to_string(),
                "rule1".to_string(),
            ],
            status: FirewallRuleStatus {
                rule_id: "rule1".to_string(),
                state: FirewallRuleState::Active,
                message: None,
            },
        };
        let rule2 = FirewallNftRulePlan {
            rule_id: "rule2".to_string(),
            target: FirewallTarget::Global,
            chain: "global_output".to_string(),
            argv: vec![
                "add".to_string(),
                "rule".to_string(),
                "inet".to_string(),
                "netcenter_firewall".to_string(),
                "global_output".to_string(),
                "rule2".to_string(),
            ],
            status: FirewallRuleStatus {
                rule_id: "rule2".to_string(),
                state: FirewallRuleState::Active,
                message: None,
            },
        };
        let plan = FirewallNftPlan {
            table: "inet netcenter_firewall".to_string(),
            chains: vec![FirewallChainPlan {
                name: "global_output".to_string(),
                rules: vec![rule1, rule2],
            }],
        };

        let planned_statuses = vec![
            FirewallRuleStatus {
                rule_id: "rule1".to_string(),
                state: FirewallRuleState::Active,
                message: None,
            },
            FirewallRuleStatus {
                rule_id: "rule2".to_string(),
                state: FirewallRuleState::Active,
                message: None,
            },
        ];

        let report = enforcer.apply_plan(&plan, &planned_statuses);
        assert!(report.active);
        assert_eq!(report.rule_statuses[0].state, FirewallRuleState::Failed);
        assert_eq!(
            report.rule_statuses[0].message,
            Some("Error: ip address invalid".to_string())
        );
        assert_eq!(report.rule_statuses[1].state, FirewallRuleState::Active);

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn refuses_to_apply_rule_plan_for_foreign_table_or_chain() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("foreign-plan");
        let nft_args = temp_dir.join("nft-args");
        let fake_nft_path = write_fake_nft(&temp_dir, &nft_args, 0, "", "");

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        let rule_plan = FirewallNftRulePlan {
            rule_id: "foreign-rule".to_string(),
            target: FirewallTarget::Global,
            chain: "foreign_output".to_string(),
            argv: vec![
                "add".to_string(),
                "rule".to_string(),
                "inet".to_string(),
                "foreign_table".to_string(),
                "foreign_output".to_string(),
                "drop".to_string(),
            ],
            status: FirewallRuleStatus {
                rule_id: "foreign-rule".to_string(),
                state: FirewallRuleState::Active,
                message: None,
            },
        };
        let plan = FirewallNftPlan {
            table: "inet netcenter_firewall".to_string(),
            chains: vec![FirewallChainPlan {
                name: "foreign_output".to_string(),
                rules: vec![rule_plan],
            }],
        };
        let planned_statuses = vec![FirewallRuleStatus {
            rule_id: "foreign-rule".to_string(),
            state: FirewallRuleState::Active,
            message: None,
        }];

        let report = enforcer.apply_plan(&plan, &planned_statuses);
        assert!(report.active);
        assert_eq!(report.rule_statuses[0].state, FirewallRuleState::Failed);
        assert!(
            report.rule_statuses[0]
                .message
                .as_deref()
                .unwrap()
                .contains("unmanaged chain")
        );

        let log = fs::read_to_string(&nft_args).unwrap();
        assert!(!log.contains("foreign_table"));
        assert!(!log.contains("foreign_output"));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn setup_failure_marks_report_inactive() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("setup-failure");
        let nft_args = temp_dir.join("nft-args");
        let fake_nft_path = write_fake_nft(&temp_dir, &nft_args, 1, "", "Error: Permission denied");

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        let plan = FirewallNftPlan {
            table: "inet netcenter_firewall".to_string(),
            chains: vec![],
        };
        let report = enforcer.apply_plan(&plan, &[]);

        assert!(!report.active);
        let setup_error = report.setup_error.unwrap();
        assert!(!setup_error.is_empty());

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn clear_deletes_only_netcenter_firewall_table() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("clear");
        let nft_args = temp_dir.join("nft-args");
        let fake_nft_path = write_fake_nft(&temp_dir, &nft_args, 0, "", "");

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        assert!(enforcer.clear().is_ok());

        let log = fs::read_to_string(&nft_args).unwrap();
        assert!(log.contains("delete table inet netcenter_firewall"));

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn missing_table_clear_is_ok() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("missing-clear");
        let nft_args = temp_dir.join("nft-args");
        let fake_nft_path = write_fake_nft(
            &temp_dir,
            &nft_args,
            1,
            "",
            "Error: No such file or directory",
        );

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        assert!(enforcer.clear().is_ok());

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn read_rule_counters_parses_fake_table_output() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("read-counters");
        let nft_args = temp_dir.join("nft-args");
        let stdout = "table inet netcenter_firewall {\n\
                      \tchain global_output {\n\
                      \t\tip daddr 1.2.3.4 counter packets 5 bytes 640 drop comment \"netcenter:firewall:fw-1\"\n\
                      \t}\n\
                      }\n";
        let fake_nft_path = write_fake_nft(&temp_dir, &nft_args, 0, stdout, "");

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        let counters = enforcer.read_rule_counters().unwrap();
        assert_eq!(counters.len(), 1);
        assert_eq!(counters[0].rule_id, "fw-1");
        assert_eq!(counters[0].packets, 5);
        assert_eq!(counters[0].bytes, 640);

        fs::remove_dir_all(temp_dir).unwrap();
    }

    #[test]
    fn read_rule_counters_missing_table_returns_empty() {
        let _guard = enforcement_test_lock();
        let temp_dir = temp_dir("read-counters-missing");
        let nft_args = temp_dir.join("nft-args");
        let fake_nft_path = write_fake_nft(
            &temp_dir,
            &nft_args,
            1,
            "",
            "Error: No such file or directory",
        );

        let enforcer = FirewallEnforcer::new(fake_nft_path);
        let counters = enforcer.read_rule_counters().unwrap();
        assert!(counters.is_empty());

        fs::remove_dir_all(temp_dir).unwrap();
    }
}
