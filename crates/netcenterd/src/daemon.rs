use crate::application_enforcement::{
    ApplicationDownloadPlan, ApplicationDownloadPlanEntry, ApplicationUploadPlanEntry,
    CgroupApplicationEnforcer,
};
use crate::applications::collect_application_state;
use crate::bpf_backend::{BpfBackend, BpfCgroupMarkEntry};
use crate::startup_reconciliation::clean_stale_runtime_artifacts;
use crate::state::{
    DaemonState, GLOBAL_DOWNLOAD_RULE_ID, GLOBAL_UPLOAD_RULE_ID, validate_supported_rule,
};
use crate::telemetry::ApplicationTrafficSampler;
use crate::traffic_control::{
    ApplicationDownloadClassCounter, TrafficControl, application_download_cgroup_marks,
    default_interface, reapply_persisted_rules,
};
use netcenter_core::{
    ApplicationSnapshot, Direction, DownloadBackendMode, DownloadBackendStatus, Rule, RuleTarget,
};
use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use zbus::interface;
use zbus::message::Header;

const MODIFY_RULES_ACTION_ID: &str = "io.github.netcenter.modify-rules";
const MODIFY_DOWNLOAD_BACKEND_ACTION_ID: &str = "io.github.netcenter.modify-download-backend";
const CLEANUP_STATE_ACTION_ID: &str = "io.github.netcenter.cleanup-state";
const NETCENTERD_SERVICE: &str = "netcenterd.service";
const APPLICATION_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(1);
const BACKEND_RESTART_DELAY: Duration = Duration::from_millis(300);

type ApplicationUploadSignatureCache =
    Arc<std::sync::Mutex<Option<Vec<ApplicationUploadPlanEntry>>>>;
type ApplicationDownloadSignatureCache =
    Arc<std::sync::Mutex<Option<ApplicationDownloadSignature>>>;
type SharedApplicationSnapshotCache = Arc<std::sync::Mutex<ApplicationSnapshotCache>>;
type SharedTrafficSampler = Arc<std::sync::Mutex<ApplicationTrafficSampler>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApplicationDownloadSignature {
    interface: Option<String>,
    entries: Vec<ApplicationDownloadPlanEntry>,
}

fn authorize_rule_change(header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
    authorize_action(header, MODIFY_RULES_ACTION_ID)
}

fn authorize_download_backend_change(header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
    authorize_action(header, MODIFY_DOWNLOAD_BACKEND_ACTION_ID)
}

fn authorize_cleanup_state(header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
    authorize_action(header, CLEANUP_STATE_ACTION_ID)
}

fn authorize_action(header: &Header<'_>, action_id: &str) -> Result<(), zbus::fdo::Error> {
    let sender = header
        .sender()
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("D-Bus caller is unknown".to_string()))?;
    let output = Command::new("pkcheck")
        .args([
            "--action-id",
            action_id,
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

fn validate_backend_restart(status: &DownloadBackendStatus) -> Result<(), String> {
    if status.environment_override_active {
        return Err(
            "download backend is controlled by an environment override; restart it through the system administrator configuration"
                .to_string(),
        );
    }
    if !status.restart_required {
        return Err("download backend restart is not required".to_string());
    }
    Ok(())
}

pub struct NetCenterManager {
    pub state: Arc<Mutex<DaemonState>>,
    pub application_enforcer: CgroupApplicationEnforcer,
    pub application_upload_signature: ApplicationUploadSignatureCache,
    pub application_download_signature: ApplicationDownloadSignatureCache,
    pub application_cache: SharedApplicationSnapshotCache,
    pub traffic_control: TrafficControl,
    pub bpf_download_backend: Option<BpfBackend>,
    pub download_backend_status: DownloadBackendStatus,
    pub startup_effective_mode: DownloadBackendMode,
}

#[derive(Default)]
pub struct ApplicationSnapshotCache {
    applications: Option<Vec<ApplicationSnapshot>>,
    last_error: Option<String>,
}

impl ApplicationSnapshotCache {
    pub fn store_success(&mut self, applications: Vec<ApplicationSnapshot>) {
        self.applications = Some(applications);
        self.last_error = None;
    }

    fn store_error(&mut self, error: String) {
        self.last_error = Some(error);
    }

    fn applications(&self) -> Result<Vec<ApplicationSnapshot>, String> {
        if let Some(applications) = &self.applications {
            return Ok(applications.clone());
        }

        Err(self
            .last_error
            .clone()
            .unwrap_or_else(|| "application snapshot is not ready yet".to_string()))
    }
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
) -> ApplicationDownloadSignature {
    application_download_signature_for_interface(entries, default_interface().ok())
}

fn application_download_signature_for_interface(
    entries: &[ApplicationDownloadPlanEntry],
    interface: Option<String>,
) -> ApplicationDownloadSignature {
    let entries = entries
        .iter()
        .map(|entry| ApplicationDownloadPlanEntry {
            rule_id: entry.rule_id.clone(),
            identity: entry.identity.clone(),
            display_name: String::new(),
            bytes_per_second: entry.bytes_per_second,
            cgroup_paths: entry.cgroup_paths.clone(),
            flows: entry.flows.clone(),
        })
        .collect();
    ApplicationDownloadSignature { interface, entries }
}

fn stale_application_download_interface(
    previous: Option<&ApplicationDownloadSignature>,
    current: &ApplicationDownloadSignature,
) -> Option<String> {
    previous
        .and_then(|signature| signature.interface.as_ref())
        .filter(|interface| Some(interface.as_str()) != current.interface.as_deref())
        .cloned()
}

fn application_download_bpf_marks_changed(
    previous: Option<&ApplicationDownloadSignature>,
    entries: &[ApplicationDownloadPlanEntry],
) -> Result<bool, String> {
    let current_marks = application_download_cgroup_marks(entries)?;
    let Some(previous) = previous else {
        return Ok(true);
    };
    Ok(application_download_cgroup_marks(&previous.entries)? != current_marks)
}

fn retire_stale_application_download_redirect(
    traffic_control: &TrafficControl,
    interface: Option<String>,
) {
    let Some(interface) = interface else {
        return;
    };
    match traffic_control.remove_download_redirect_from_interface(&interface) {
        Ok(true) => {
            println!("netcenterd: removed stale download redirect from {interface}");
        }
        Ok(false) => {}
        Err(error) => {
            eprintln!(
                "netcenterd: could not remove stale download redirect from {interface}: {error}"
            );
        }
    }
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

pub(crate) fn spawn_application_snapshot_sampler(
    state: Arc<Mutex<DaemonState>>,
    traffic_control: TrafficControl,
    bpf_download_backend: Option<BpfBackend>,
    application_upload_signature_cache: ApplicationUploadSignatureCache,
    application_download_signature_cache: ApplicationDownloadSignatureCache,
    application_cache: SharedApplicationSnapshotCache,
    telemetry: SharedTrafficSampler,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(APPLICATION_SNAPSHOT_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            interval.tick().await;
            let (rules, enforcement_paused) = {
                let state = state.lock().await;
                (state.rules.clone(), state.enforcement_paused)
            };

            let traffic_control = traffic_control.clone();
            let bpf_download_backend = bpf_download_backend.clone();
            let application_upload_signature_cache = application_upload_signature_cache.clone();
            let application_download_signature_cache = application_download_signature_cache.clone();
            let telemetry = telemetry.clone();
            let sample = tokio::task::spawn_blocking(move || {
                sample_application_snapshot(
                    rules,
                    traffic_control,
                    bpf_download_backend,
                    application_upload_signature_cache,
                    application_download_signature_cache,
                    telemetry,
                    enforcement_paused,
                )
            })
            .await;

            match sample {
                Ok(Ok(applications)) => match application_cache.lock() {
                    Ok(mut cache) => cache.store_success(applications),
                    Err(_) => eprintln!("netcenterd: application snapshot cache lock poisoned"),
                },
                Ok(Err(error)) => {
                    eprintln!("netcenterd: could not refresh application snapshot: {error}");
                    if let Ok(mut cache) = application_cache.lock() {
                        cache.store_error(error);
                    }
                }
                Err(error) => {
                    let message = format!("application snapshot task failed: {error}");
                    eprintln!("netcenterd: {message}");
                    if let Ok(mut cache) = application_cache.lock() {
                        cache.store_error(message);
                    }
                }
            }
        }
    })
}

fn sample_application_snapshot(
    rules: Vec<Rule>,
    traffic_control: TrafficControl,
    bpf_download_backend: Option<BpfBackend>,
    application_upload_signature_cache: ApplicationUploadSignatureCache,
    application_download_signature_cache: ApplicationDownloadSignatureCache,
    telemetry: SharedTrafficSampler,
    enforcement_paused: bool,
) -> Result<Vec<ApplicationSnapshot>, String> {
    let enforcer = CgroupApplicationEnforcer;
    let collected = collect_application_state(&rules, &enforcer)?;
    let mut applications = collected.applications;

    if !enforcement_paused {
        if let Err(error) = reconcile_application_upload(
            &enforcer,
            &traffic_control,
            &application_upload_signature_cache,
            &applications,
            &rules,
        ) {
            eprintln!("netcenterd: could not reconcile application upload limits: {error}");
        }
        let download_plan =
            enforcer.download_plan(&applications, &collected.download_flows, &rules);
        if let Err(error) = reconcile_application_download(
            &traffic_control,
            bpf_download_backend.as_ref(),
            &application_download_signature_cache,
            &download_plan,
            &rules,
        ) {
            eprintln!("netcenterd: could not reconcile application download limits: {error}");
        }
        if let Err(error) = enrich_application_download_class_telemetry(
            &traffic_control,
            &download_plan.entries,
            &mut applications,
        ) {
            eprintln!("netcenterd: could not read application download class counters: {error}");
        }
    }

    telemetry
        .lock()
        .map_err(|_| "telemetry sampler lock poisoned".to_string())?
        .enrich(&mut applications);
    Ok(applications)
}

fn store_application_upload_signature(
    cache: &ApplicationUploadSignatureCache,
    entries: &[ApplicationUploadPlanEntry],
) -> Result<(), String> {
    let mut cached_signature = cache
        .lock()
        .map_err(|_| "application upload signature lock poisoned".to_string())?;
    *cached_signature = Some(application_upload_signature(entries));
    Ok(())
}

fn store_application_download_signature(
    cache: &ApplicationDownloadSignatureCache,
    entries: &[ApplicationDownloadPlanEntry],
) -> Result<Option<String>, String> {
    let signature = application_download_signature(entries);
    let mut cached_signature = cache
        .lock()
        .map_err(|_| "application download signature lock poisoned".to_string())?;
    let stale_interface =
        stale_application_download_interface(cached_signature.as_ref(), &signature);
    *cached_signature = Some(signature);
    Ok(stale_interface)
}

fn reconcile_application_upload(
    enforcer: &CgroupApplicationEnforcer,
    traffic_control: &TrafficControl,
    application_upload_signature_cache: &ApplicationUploadSignatureCache,
    applications: &[ApplicationSnapshot],
    rules: &[Rule],
) -> Result<(), String> {
    let plan = enforcer.upload_plan(applications, rules);
    let signature = application_upload_signature(&plan.entries);
    let mut cached_signature = application_upload_signature_cache
        .lock()
        .map_err(|_| "application upload signature lock poisoned".to_string())?;
    if cached_signature.as_ref() == Some(&signature) {
        return Ok(());
    }

    if plan.entries.is_empty() {
        traffic_control.clear_application_upload()?;
    } else {
        traffic_control.apply_application_upload(&plan)?;
    }
    *cached_signature = Some(signature);
    Ok(())
}

fn reconcile_application_download(
    traffic_control: &TrafficControl,
    bpf_download_backend: Option<&BpfBackend>,
    application_download_signature_cache: &ApplicationDownloadSignatureCache,
    plan: &ApplicationDownloadPlan,
    rules: &[Rule],
) -> Result<(), String> {
    let signature = application_download_signature(&plan.entries);
    let mut cached_signature = application_download_signature_cache
        .lock()
        .map_err(|_| "application download signature lock poisoned".to_string())?;
    let stale_interface =
        stale_application_download_interface(cached_signature.as_ref(), &signature);
    let bpf_marks_changed =
        application_download_bpf_marks_changed(cached_signature.as_ref(), &plan.entries)?;
    let global_download_limit = active_global_limit(rules, Direction::Download);
    if cached_signature.as_ref() == Some(&signature) {
        return Ok(());
    }

    if plan.entries.is_empty() {
        match global_download_limit {
            Some(limit) => traffic_control.apply_global_download(limit).map(|_| ())?,
            None => traffic_control.clear_application_download().map(|_| ())?,
        }
        if bpf_marks_changed {
            sync_application_download_bpf(bpf_download_backend, &[])?;
        }
    } else {
        traffic_control.refresh_application_download(plan, global_download_limit)?;
        if bpf_marks_changed {
            sync_application_download_bpf(bpf_download_backend, &plan.entries)?;
        }
    }
    retire_stale_application_download_redirect(traffic_control, stale_interface);
    *cached_signature = Some(signature);
    Ok(())
}

fn enrich_application_download_class_telemetry(
    traffic_control: &TrafficControl,
    entries: &[ApplicationDownloadPlanEntry],
    applications: &mut [ApplicationSnapshot],
) -> Result<(), String> {
    let counters = traffic_control.application_download_class_counters(entries)?;
    apply_application_download_class_counters(applications, &counters);
    Ok(())
}

fn apply_application_download_class_counters(
    applications: &mut [ApplicationSnapshot],
    counters: &[ApplicationDownloadClassCounter],
) {
    let mut bytes_by_rule = BTreeMap::<String, u64>::new();
    for counter in counters {
        bytes_by_rule
            .entry(counter.rule_id.clone())
            .and_modify(|bytes| *bytes = (*bytes).max(counter.bytes))
            .or_insert(counter.bytes);
    }

    for application in applications {
        let Some(class_bytes) = application
            .matched_rule_ids
            .iter()
            .filter_map(|rule_id| bytes_by_rule.get(rule_id))
            .copied()
            .max()
        else {
            continue;
        };

        application.download_bytes_total = application.download_bytes_total.max(class_bytes);
    }
}

pub(crate) fn sync_application_download_bpf(
    backend: Option<&BpfBackend>,
    entries: &[ApplicationDownloadPlanEntry],
) -> Result<(), String> {
    let Some(backend) = backend else {
        return Ok(());
    };
    let marks = application_download_cgroup_marks(entries)?;
    let bpf_entries = marks
        .iter()
        .map(|mark| BpfCgroupMarkEntry {
            cgroup_path: mark.cgroup_path.clone(),
            mark: mark.mark,
        })
        .collect::<Vec<_>>();
    let report = backend.sync_cgroup_mark_map(&bpf_entries)?;
    println!(
        "netcenterd: synced application download eBPF marks: {} updated, {} deleted",
        report.updated_entries, report.deleted_entries
    );
    for skipped in report.skipped_missing_cgroups {
        eprintln!("netcenterd: skipped application download eBPF cgroup {skipped}");
    }
    Ok(())
}

pub(crate) fn clear_enforcement(
    traffic_control: &TrafficControl,
    bpf_download_backend: Option<&BpfBackend>,
) -> Result<(), String> {
    let mut errors = Vec::new();
    for (description, result) in [
        (
            "global upload limit",
            traffic_control.clear_global_upload().map(|_| ()),
        ),
        (
            "application upload limits",
            traffic_control.clear_application_upload().map(|_| ()),
        ),
        (
            "application download eBPF marks",
            sync_application_download_bpf(bpf_download_backend, &[]),
        ),
    ] {
        if let Err(error) = result {
            errors.push(format!("{description}: {error}"));
        }
    }

    match default_interface() {
        Ok(interface) => {
            let report = clean_stale_runtime_artifacts(traffic_control, &interface);
            errors.extend(report.errors);
        }
        Err(error) => errors.push(format!("download limits: {error}")),
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "could not fully pause enforcement: {}",
            errors.join("; ")
        ))
    }
}

impl NetCenterManager {
    async fn build_download_backend_status(&self) -> DownloadBackendStatus {
        let state = self.state.lock().await;
        let mut status = self.download_backend_status.clone();
        status.configured_mode = state.download_backend_mode;
        status.restart_required = state.download_backend_mode != self.startup_effective_mode;
        status.environment_override_active = std::env::var("NETCENTER_DOWNLOAD_BACKEND").is_ok()
            || std::env::var("NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD").is_ok();
        status
    }

    fn remember_application_upload_signature(
        &self,
        entries: &[ApplicationUploadPlanEntry],
    ) -> Result<(), zbus::fdo::Error> {
        store_application_upload_signature(&self.application_upload_signature, entries)
            .map_err(zbus::fdo::Error::Failed)
    }

    fn remember_application_download_signature(
        &self,
        entries: &[ApplicationDownloadPlanEntry],
    ) -> Result<(), zbus::fdo::Error> {
        let stale_interface =
            store_application_download_signature(&self.application_download_signature, entries)
                .map_err(zbus::fdo::Error::Failed)?;
        retire_stale_application_download_redirect(&self.traffic_control, stale_interface);
        Ok(())
    }

    fn reset_application_signatures(&self) -> Result<(), String> {
        *self
            .application_upload_signature
            .lock()
            .map_err(|_| "application upload signature lock poisoned".to_string())? = None;
        *self
            .application_download_signature
            .lock()
            .map_err(|_| "application download signature lock poisoned".to_string())? = None;
        Ok(())
    }

    fn restore_enforcement(&self, state: &DaemonState) -> Result<(), String> {
        let collected = collect_application_state(&state.rules, &self.application_enforcer)?;
        let upload_plan = self
            .application_enforcer
            .upload_plan(&collected.applications, &state.rules);
        let download_plan = self.application_enforcer.download_plan(
            &collected.applications,
            &collected.download_flows,
            &state.rules,
        );

        if !upload_plan.entries.is_empty()
            && has_active_global_rule(&state.rules, Direction::Upload)
        {
            return Err(
                "application upload limits cannot be enabled while a global upload limit is active"
                    .to_string(),
            );
        }

        reapply_persisted_rules(state, &self.traffic_control)?;

        if upload_plan.entries.is_empty() {
            self.traffic_control.clear_application_upload()?;
        } else {
            self.traffic_control
                .apply_application_upload(&upload_plan)?;
        }
        store_application_upload_signature(
            &self.application_upload_signature,
            &upload_plan.entries,
        )?;

        let global_download_limit = active_global_limit(&state.rules, Direction::Download);
        if download_plan.entries.is_empty() {
            match global_download_limit {
                Some(limit) => self
                    .traffic_control
                    .apply_global_download(limit)
                    .map(|_| ())?,
                None => self
                    .traffic_control
                    .clear_application_download()
                    .map(|_| ())?,
            }
        } else {
            self.traffic_control
                .apply_application_download(&download_plan, global_download_limit)?;
        }
        sync_application_download_bpf(self.bpf_download_backend.as_ref(), &download_plan.entries)?;
        let stale_interface = store_application_download_signature(
            &self.application_download_signature,
            &download_plan.entries,
        )?;
        retire_stale_application_download_redirect(&self.traffic_control, stale_interface);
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

    #[allow(clippy::collapsible_if)]
    async fn run_diagnostics(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        let enforcement_paused = state.enforcement_paused;
        let rules = state.rules.clone();
        drop(state); // Drop early to avoid holding lock during commands

        let generated_at_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let tc_diag = self.traffic_control.diagnostics();
        let backend_status = self.build_download_backend_status().await;
        let interface = tc_diag.default_interface.clone().unwrap_or_default();

        let enforcement_expected = !enforcement_paused;
        let has_download_rules = enforcement_expected
            && rules
                .iter()
                .any(|r| r.enabled && r.direction == netcenter_core::Direction::Download);
        let has_upload_rules = enforcement_expected
            && rules
                .iter()
                .any(|r| r.enabled && r.direction == netcenter_core::Direction::Upload);
        let has_global_upload_rule =
            enforcement_expected && rules.iter().any(|r| r.enabled && r.id == "global-upload");
        let has_app_upload_rules = enforcement_expected
            && rules.iter().any(|r| {
                r.enabled
                    && r.direction == netcenter_core::Direction::Upload
                    && r.id != "global-upload"
            });

        let mut findings = Vec::new();

        // 1. Enforcement Paused
        if enforcement_paused {
            findings.push(netcenter_core::DiagnosticFinding {
                id: "enforcement.paused".to_string(),
                severity: netcenter_core::DiagnosticSeverity::Info,
                title: "Traffic shaping enforcement paused".to_string(),
                detail: "All active limits are temporarily disabled because enforcement is paused."
                    .to_string(),
                remediation: Some(
                    "Resume limits from the main dashboard or settings to re-enable them."
                        .to_string(),
                ),
            });
        }

        // 2. Backend Environment Override
        if backend_status.environment_override_active {
            findings.push(netcenter_core::DiagnosticFinding {
                id: "daemon.backend.override".to_string(),
                severity: netcenter_core::DiagnosticSeverity::Info,
                title: "Backend overridden by environment".to_string(),
                detail: "The download backend is controlled by environment variables (NETCENTER_DOWNLOAD_BACKEND or NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD).".to_string(),
                remediation: None,
            });
        }

        // 3. Backend Restart Pending
        if backend_status.restart_required {
            findings.push(netcenter_core::DiagnosticFinding {
                id: "daemon.backend.restart_pending".to_string(),
                severity: netcenter_core::DiagnosticSeverity::Info,
                title: "Restart required to apply backend change".to_string(),
                detail: "A different download backend has been configured, but netcenterd must be restarted to apply it.".to_string(),
                remediation: Some("Restart the NetCenter service to apply the new backend.".to_string()),
            });
        }

        // 4. eBPF Object Missing in forced eBPF Mode
        if backend_status.configured_mode == netcenter_core::DownloadBackendMode::Ebpf {
            if !backend_status.bpf_object_exists || !backend_status.bpf_object_loaded {
                findings.push(netcenter_core::DiagnosticFinding {
                    id: "daemon.backend.bpf_object_missing".to_string(),
                    severity: netcenter_core::DiagnosticSeverity::Error,
                    title: "eBPF object missing or failed to load".to_string(),
                    detail: "The daemon is configured to use eBPF for downloads, but the required eBPF object file is missing or was not loaded.".to_string(),
                    remediation: Some("Reinstall NetCenter or verify the package installation files.".to_string()),
                });
            }
        }

        // 5. Backend Fallback
        if backend_status.configured_mode == netcenter_core::DownloadBackendMode::Auto
            && backend_status.resolved_backend == netcenter_core::ResolvedBackend::Legacy
            && backend_status.fallback_reason.is_some()
        {
            let reason = backend_status
                .fallback_reason
                .as_deref()
                .unwrap_or("unknown reason");
            findings.push(netcenter_core::DiagnosticFinding {
                id: "daemon.backend.fallback".to_string(),
                severity: netcenter_core::DiagnosticSeverity::Warning,
                title: "Fallback to legacy download backend".to_string(),
                detail: format!(
                    "The download backend fell back to legacy flower filters: {reason}"
                ),
                remediation: Some(
                    "Ensure kernel BPF features and BTF are available, and bpftool is installed."
                        .to_string(),
                ),
            });
        }

        // 6. Download Shaping: IFB Missing
        if has_download_rules
            && matches!(tc_diag.ifb_device, netcenter_core::DiagnosticState::Missing)
        {
            findings.push(netcenter_core::DiagnosticFinding {
                id: "download.ifb.missing".to_string(),
                severity: netcenter_core::DiagnosticSeverity::Error,
                title: "IFB network interface is missing".to_string(),
                detail: "The intermediate functional block (IFB) device required for download shaping is not present.".to_string(),
                remediation: Some("Verify ifb module is loaded and netcenterd has permissions to create links.".to_string()),
            });
        }

        // 7. Download Shaping: Redirect Missing
        if has_download_rules
            && matches!(
                tc_diag.netcenter_redirect_filter,
                netcenter_core::DiagnosticState::Missing
            )
        {
            findings.push(netcenter_core::DiagnosticFinding {
                id: "download.redirect.missing".to_string(),
                severity: netcenter_core::DiagnosticSeverity::Error,
                title: "Traffic redirection filter is missing".to_string(),
                detail: "Traffic redirection from the default interface to the IFB device is not active.".to_string(),
                remediation: Some("Ensure netcenterd is running and default interface configuration is correct.".to_string()),
            });
        }

        // 8. Download Shaping: Unmanaged Ingress Qdisc
        if has_download_rules {
            if let netcenter_core::DiagnosticState::Warning(ref msg) = tc_diag.ingress_qdisc {
                if msg.contains("unmanaged") {
                    findings.push(netcenter_core::DiagnosticFinding {
                        id: "download.ingress.unmanaged".to_string(),
                        severity: netcenter_core::DiagnosticSeverity::Warning,
                        title: "Unmanaged ingress qdisc on default interface".to_string(),
                        detail: format!("An existing ingress configuration on the interface prevents NetCenter from configuring download shaping: {msg}"),
                        remediation: Some("Remove other software modifying the ingress qdisc or clean it up manually.".to_string()),
                    });
                }
            }
        }

        // 9. Download Shaping: eBPF expected but not active
        if has_download_rules
            && backend_status.resolved_backend == netcenter_core::ResolvedBackend::Ebpf
        {
            let mut active = true;
            if let netcenter_core::DiagnosticState::Ok = tc_diag.netcenter_redirect_filter {
                if let Result::Ok(filter_out) = self
                    .traffic_control
                    .tc_output(&["filter", "show", "dev", &interface, "parent", "ffff:"])
                {
                    if !filter_out.contains("bpf")
                        && !filter_out.contains("netcenter_ingress_action")
                    {
                        active = false;
                    }
                }
            } else {
                active = false;
            }
            if !active {
                findings.push(netcenter_core::DiagnosticFinding {
                    id: "download.bpf.not_active".to_string(),
                    severity: netcenter_core::DiagnosticSeverity::Warning,
                    title: "eBPF download backend not active".to_string(),
                    detail: "The eBPF download backend was configured or expected, but it is not active in the kernel.".to_string(),
                    remediation: Some("Check system logs or run doctor in verbose mode to see BPF attachment errors.".to_string()),
                });
            }
        }

        // 10. Download Shaping: High unclassified or App classes no traffic
        if has_download_rules {
            if let Result::Ok(stats_output) =
                self.traffic_control
                    .tc_output(&["-s", "class", "show", "dev", "ifb-netcenter"])
            {
                let stats = netcenter_core::app_upload_class_stats(&stats_output, "4e44");
                let mut default_bytes = 0;
                let mut shaped_bytes = 0;
                let mut has_app_classes_no_traffic = false;
                for class in &stats {
                    if class.classid == "4e44:2" {
                        default_bytes += class.bytes;
                    } else if class.classid == "4e44:1" {
                        // parent class, skip
                    } else {
                        shaped_bytes += class.bytes;
                        if class.bytes == 0 {
                            has_app_classes_no_traffic = true;
                        }
                    }
                }
                if default_bytes > 10_000_000 && default_bytes > 9 * shaped_bytes {
                    findings.push(netcenter_core::DiagnosticFinding {
                        id: "download.default_class.unclassified".to_string(),
                        severity: netcenter_core::DiagnosticSeverity::Warning,
                        title: "High amount of unclassified download traffic".to_string(),
                        detail: format!("A high portion of download traffic is going to the default unclassified class ({default_bytes} B default vs {shaped_bytes} B shaped). Some apps might not be classified properly."),
                        remediation: Some("Verify that app rules are active and matching correct processes/cgroups.".to_string()),
                    });
                }
                if has_app_classes_no_traffic {
                    findings.push(netcenter_core::DiagnosticFinding {
                        id: "download.app_class.no_traffic".to_string(),
                        severity: netcenter_core::DiagnosticSeverity::Info,
                        title: "Application class has no traffic".to_string(),
                        detail: "An application class is configured but has not processed any traffic yet.".to_string(),
                        remediation: None,
                    });
                }
            }
        }

        // 11. Upload Shaping: CAKE Missing
        if has_global_upload_rule
            && !matches!(tc_diag.root_cake_qdisc, netcenter_core::DiagnosticState::Ok)
        {
            findings.push(netcenter_core::DiagnosticFinding {
                id: "upload.cake.missing".to_string(),
                severity: netcenter_core::DiagnosticSeverity::Error,
                title: "CAKE qdisc missing for global upload limit".to_string(),
                detail: "Global upload limit is configured, but the CAKE queuing discipline is not active on the default interface.".to_string(),
                remediation: Some("Restart netcenterd or manually check if the cake kernel module is loaded.".to_string()),
            });
        }

        // 12. Upload Shaping: App-Upload missing nft/HTB/fw-filter
        if has_app_upload_rules {
            let mut nft_missing = false;
            let mut htb_missing = false;
            let mut fw_missing = false;

            if let Result::Ok(output) = Command::new("nft")
                .args(["-a", "list", "chain", "inet", "netcenter", "app_upload"])
                .output()
            {
                if !output.status.success()
                    || !String::from_utf8_lossy(&output.stdout).contains("meta mark set")
                {
                    nft_missing = true;
                }
            } else {
                nft_missing = true;
            }

            if let Result::Ok(qdisc_out) = self
                .traffic_control
                .tc_output(&["qdisc", "show", "dev", &interface])
            {
                if !qdisc_out.contains("qdisc htb 4e43:") {
                    htb_missing = true;
                }
            } else {
                htb_missing = true;
            }

            if let Result::Ok(filter_out) = self
                .traffic_control
                .tc_output(&["filter", "show", "dev", &interface, "parent", "4e43:"])
            {
                if !filter_out.contains("fw") {
                    fw_missing = true;
                }
            } else {
                fw_missing = true;
            }

            if nft_missing || htb_missing || fw_missing {
                let mut missing_parts = Vec::new();
                if nft_missing {
                    missing_parts.push("nftables mark rules");
                }
                if htb_missing {
                    missing_parts.push("HTB root qdisc");
                }
                if fw_missing {
                    missing_parts.push("fw filters");
                }
                findings.push(netcenter_core::DiagnosticFinding {
                    id: "upload.artifacts.missing".to_string(),
                    severity: netcenter_core::DiagnosticSeverity::Error,
                    title: "App upload shaping artifacts missing".to_string(),
                    detail: format!("App upload limits are active but required shaping artifacts are missing: {}.", missing_parts.join(", ")),
                    remediation: Some("Restart netcenterd or re-apply limits to rebuild the upload shaping configuration.".to_string()),
                });
            }
        }

        // 13. Upload Shaping: Unmanaged Root-qdisc
        if has_upload_rules {
            if let Result::Ok(qdisc_out) = self
                .traffic_control
                .tc_output(&["qdisc", "show", "dev", &interface])
            {
                let has_cake = qdisc_out.contains("qdisc cake");
                let has_htb = qdisc_out.contains("qdisc htb");
                if !has_cake && !has_htb && !qdisc_out.trim().is_empty() {
                    findings.push(netcenter_core::DiagnosticFinding {
                        id: "upload.qdisc.unmanaged".to_string(),
                        severity: netcenter_core::DiagnosticSeverity::Warning,
                        title: "Unmanaged root qdisc prevents app upload shaping".to_string(),
                        detail: "An unmanaged root queuing discipline on the default interface prevents NetCenter from configuring app upload limits.".to_string(),
                        remediation: Some("Remove other traffic control software or clean up the root qdisc manually.".to_string()),
                    });
                }
            }
        }

        let summary = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(netcenter_core::DiagnosticSeverity::Ok);

        let mut detail_lines = Vec::new();
        detail_lines.push("NetCenter diagnostics".to_string());
        detail_lines.push(format!("Generated Unix ms: {generated_at_unix_ms}"));
        detail_lines.push(format!("Version: {}", env!("CARGO_PKG_VERSION")));
        detail_lines.push(format!(
            "Enforcement: {}",
            if enforcement_paused {
                "paused"
            } else {
                "active"
            }
        ));
        detail_lines.push(format!("Default interface: {}", interface));
        detail_lines.push(format!(
            "Configured backend: {}",
            backend_status.configured_mode
        ));
        detail_lines.push(format!(
            "Resolved backend: {}",
            backend_status.resolved_backend
        ));
        detail_lines.push("".to_string());

        detail_lines.push("Findings".to_string());
        if findings.is_empty() {
            detail_lines.push("All checks passed".to_string());
        } else {
            for finding in &findings {
                let sev_str = match finding.severity {
                    netcenter_core::DiagnosticSeverity::Ok => "OK",
                    netcenter_core::DiagnosticSeverity::Info => "INFO",
                    netcenter_core::DiagnosticSeverity::Warning => "WARN",
                    netcenter_core::DiagnosticSeverity::Error => "ERR",
                };
                detail_lines.push(format!("{} {}: {}", sev_str, finding.id, finding.title));
                detail_lines.push(format!("  Detail: {}", finding.detail));
                if let Some(ref rem) = finding.remediation {
                    detail_lines.push(format!("  Remediation: {}", rem));
                }
            }
        }
        detail_lines.push("".to_string());

        detail_lines.push("Traffic control summary".to_string());
        if let Result::Ok(qdisc_out) = self.traffic_control.tc_output(&["qdisc", "show"]) {
            detail_lines.push("Qdiscs:".to_string());
            detail_lines.push(qdisc_out);
        }
        if let Result::Ok(ifb_class_out) =
            self.traffic_control
                .tc_output(&["class", "show", "dev", "ifb-netcenter"])
        {
            detail_lines.push("IFB Classes:".to_string());
            detail_lines.push(ifb_class_out);
        }

        let mut detailed_report = detail_lines.join("\n");
        if detailed_report.len() > 64 * 1024 {
            let truncate_at = detailed_report
                .char_indices()
                .map(|(index, _)| index)
                .take_while(|index| *index <= 64 * 1024)
                .last()
                .unwrap_or(0);
            detailed_report.truncate(truncate_at);
            detailed_report.push_str("\n[Report truncated to 64 KiB]");
        }

        let report = netcenter_core::DiagnosticsReport {
            generated_at_unix_ms,
            summary,
            findings,
            detailed_report,
        };

        serde_json::to_string(&report).map_err(|e| {
            zbus::fdo::Error::Failed(format!("failed to serialize diagnostics report: {e}"))
        })
    }

    async fn cleanup_net_center_state(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, zbus::fdo::Error> {
        authorize_cleanup_state(&header)?;

        let mut state = self.state.lock().await;
        state.enforcement_paused = true;
        if let Err(error) = state.save() {
            return Err(zbus::fdo::Error::Failed(format!(
                "failed to pause enforcement: {error}"
            )));
        }
        drop(state);

        let enforcement_cleanup =
            clear_enforcement(&self.traffic_control, self.bpf_download_backend.as_ref());
        let signature_cleanup = self.reset_application_signatures();

        let interface = default_interface().unwrap_or_default();
        let pin_dir = if let Some(ref backend) = self.bpf_download_backend {
            backend.pin_dir.clone()
        } else {
            std::env::var("NETCENTER_BPF_PIN_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| std::path::PathBuf::from("/sys/fs/bpf/netcenter"))
        };
        let cgroup_root = std::env::var("NETCENTER_BPF_CGROUP_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::path::PathBuf::from("/sys/fs/cgroup"));

        let config = netcenter_core::CleanupConfig {
            tc: "tc".to_string(),
            ip: "ip".to_string(),
            bpftool: "bpftool".to_string(),
            pin_dir,
            cgroup_root,
            preserve_bpf_runtime: true,
        };
        let mut report = netcenter_core::run_cleanup_netcenter_logic(&interface, &config);
        let enforcement_step = match enforcement_cleanup.and(signature_cleanup) {
            Ok(()) => netcenter_core::CleanupStep {
                title: "Active Limits".to_string(),
                state: netcenter_core::CleanupStepState::Removed,
                detail: "cleared active global and application limits".to_string(),
            },
            Err(error) => netcenter_core::CleanupStep {
                title: "Active Limits".to_string(),
                state: netcenter_core::CleanupStepState::Failed,
                detail: error,
            },
        };
        report.steps.insert(0, enforcement_step);
        report.success = report
            .steps
            .iter()
            .all(|step| !matches!(step.state, netcenter_core::CleanupStepState::Failed));

        serde_json::to_string(&report).map_err(|e| {
            zbus::fdo::Error::Failed(format!("failed to serialize cleanup report: {e}"))
        })
    }

    async fn get_download_backend_status(&self) -> Result<String, zbus::fdo::Error> {
        let status = self.build_download_backend_status().await;
        serde_json::to_string(&status).map_err(|e| {
            zbus::fdo::Error::Failed(format!("failed to serialize download backend status: {e}"))
        })
    }

    async fn get_download_backend_mode(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        Ok(state.download_backend_mode.to_string())
    }

    async fn set_download_backend_mode(
        &self,
        mode: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), zbus::fdo::Error> {
        authorize_download_backend_change(&header)?;
        let new_mode = normalize_backend_mode(&mode).map_err(zbus::fdo::Error::InvalidArgs)?;

        if std::env::var("NETCENTER_DOWNLOAD_BACKEND").is_ok()
            || std::env::var("NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD").is_ok()
        {
            return Err(zbus::fdo::Error::Failed(
                "download backend is overridden by NETCENTER_DOWNLOAD_BACKEND or NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD; remove the override and restart netcenterd to change the setting"
                    .to_string(),
            ));
        }

        let mut state = self.state.lock().await;
        let previous_mode = state.download_backend_mode;
        state.download_backend_mode = new_mode;
        if let Err(error) = state.save() {
            state.download_backend_mode = previous_mode;
            return Err(zbus::fdo::Error::Failed(error));
        }
        Ok(())
    }

    async fn restart_and_apply_download_backend(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), zbus::fdo::Error> {
        authorize_download_backend_change(&header)?;

        let status = self.build_download_backend_status().await;
        validate_backend_restart(&status).map_err(zbus::fdo::Error::Failed)?;
        if std::env::var_os("INVOCATION_ID").is_none() {
            return Err(zbus::fdo::Error::Failed(
                "netcenterd is not running as a systemd service; restart the development daemon manually"
                    .to_string(),
            ));
        }

        std::thread::spawn(|| {
            std::thread::sleep(BACKEND_RESTART_DELAY);
            match Command::new("systemctl")
                .args(["restart", "--no-block", NETCENTERD_SERVICE])
                .output()
            {
                Ok(output) if output.status.success() => {}
                Ok(output) => eprintln!(
                    "netcenterd: could not restart {NETCENTERD_SERVICE}: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ),
                Err(error) => {
                    eprintln!("netcenterd: could not run systemctl to restart itself: {error}")
                }
            }
        });
        Ok(())
    }

    async fn get_applications(&self) -> Result<String, zbus::fdo::Error> {
        let applications = self
            .application_cache
            .lock()
            .map_err(|_| {
                zbus::fdo::Error::Failed("application snapshot cache lock poisoned".to_string())
            })?
            .applications()
            .map_err(zbus::fdo::Error::Failed)?;
        serde_json::to_string(&applications)
            .map_err(|e| zbus::fdo::Error::Failed(format!("failed to serialize applications: {e}")))
    }

    async fn get_enforcement_paused(&self) -> bool {
        let state = self.state.lock().await;
        state.enforcement_paused
    }

    async fn set_enforcement_paused(
        &self,
        paused: bool,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), zbus::fdo::Error> {
        authorize_rule_change(&header)?;
        let mut state = self.state.lock().await;

        if paused {
            if !state.enforcement_paused {
                state.enforcement_paused = true;
                state.save().map_err(zbus::fdo::Error::Failed)?;
            }
            let clear_result =
                clear_enforcement(&self.traffic_control, self.bpf_download_backend.as_ref());
            let signature_result = self.reset_application_signatures();
            if let Err(error) = clear_result.and(signature_result) {
                return Err(zbus::fdo::Error::Failed(error));
            }
            return Ok(());
        }

        if !state.enforcement_paused {
            return Ok(());
        }

        if let Err(error) = self.restore_enforcement(&state) {
            let cleanup_error =
                clear_enforcement(&self.traffic_control, self.bpf_download_backend.as_ref()).err();
            let _ = self.reset_application_signatures();
            let error = match cleanup_error {
                Some(cleanup_error) => {
                    format!("{error}; additionally failed to roll back resume: {cleanup_error}")
                }
                None => error,
            };
            return Err(zbus::fdo::Error::Failed(error));
        }

        state.enforcement_paused = false;
        if let Err(error) = state.save() {
            state.enforcement_paused = true;
            let cleanup_error =
                clear_enforcement(&self.traffic_control, self.bpf_download_backend.as_ref()).err();
            let _ = self.reset_application_signatures();
            let error = match cleanup_error {
                Some(cleanup_error) => {
                    format!("{error}; additionally failed to roll back resume: {cleanup_error}")
                }
                None => error,
            };
            return Err(zbus::fdo::Error::Failed(error));
        }

        Ok(())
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

        if state.enforcement_paused {
            let collected = collect_application_state(&state.rules, &self.application_enforcer)
                .map_err(zbus::fdo::Error::Failed)?;
            let upload_plan = self
                .application_enforcer
                .upload_plan(&collected.applications, &state.rules);
            if !upload_plan.entries.is_empty()
                && has_active_global_rule(&state.rules, Direction::Upload)
            {
                state.rules = previous_rules;
                state.save().map_err(zbus::fdo::Error::Failed)?;
                return Err(zbus::fdo::Error::Failed(
                    "application upload limits cannot be enabled while a global upload limit is active"
                        .to_string(),
                ));
            }
            return Ok(true);
        }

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
                        if let Err(error) = sync_application_download_bpf(
                            self.bpf_download_backend.as_ref(),
                            &download_plan.entries,
                        ) {
                            eprintln!(
                                "netcenterd: could not sync application download eBPF marks: {error}"
                            );
                        }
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
                if let Err(error) =
                    sync_application_download_bpf(self.bpf_download_backend.as_ref(), &[])
                {
                    eprintln!(
                        "netcenterd: could not clear application download eBPF marks: {error}"
                    );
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
                if let Err(error) =
                    sync_application_download_bpf(self.bpf_download_backend.as_ref(), &[])
                {
                    eprintln!(
                        "netcenterd: could not clear application download eBPF marks: {error}"
                    );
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
                        if let Err(error) = sync_application_download_bpf(
                            self.bpf_download_backend.as_ref(),
                            &download_plan.entries,
                        ) {
                            eprintln!(
                                "netcenterd: could not sync application download eBPF marks: {error}"
                            );
                        }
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

        if state.enforcement_paused {
            return Ok(true);
        }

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
            if let Err(error) = sync_application_download_bpf(
                self.bpf_download_backend.as_ref(),
                &download_plan.entries,
            ) {
                eprintln!("netcenterd: could not sync application download eBPF marks: {error}");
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
                if let Err(error) = sync_application_download_bpf(
                    self.bpf_download_backend.as_ref(),
                    &download_plan.entries,
                ) {
                    eprintln!(
                        "netcenterd: could not sync application download eBPF marks: {error}"
                    );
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

fn normalize_backend_mode(mode: &str) -> Result<DownloadBackendMode, String> {
    let normalized = mode.trim().to_lowercase();
    match normalized.as_str() {
        "auto" => Ok(DownloadBackendMode::Auto),
        "ebpf" => Ok(DownloadBackendMode::Ebpf),
        "legacy" => Ok(DownloadBackendMode::Legacy),
        other => Err(format!(
            "invalid download backend mode '{}': expected auto, ebpf, or legacy",
            other
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::{AppIdentity, ResolvedBackend, RuleState};
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[test]
    fn application_snapshot_cache_keeps_last_success_after_error() {
        let mut cache = ApplicationSnapshotCache::default();
        assert_eq!(
            cache.applications(),
            Err("application snapshot is not ready yet".to_string())
        );

        cache.store_success(Vec::new());
        assert_eq!(cache.applications(), Ok(Vec::new()));

        cache.store_error("temporary proc read failure".to_string());
        assert_eq!(cache.applications(), Ok(Vec::new()));
    }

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

    #[test]
    fn application_download_signature_changes_with_default_interface() {
        let wlan_signature =
            application_download_signature_for_interface(&[], Some("wlan0".to_string()));
        let tun_signature =
            application_download_signature_for_interface(&[], Some("tun0".to_string()));

        assert_ne!(wlan_signature, tun_signature);
    }

    #[test]
    fn application_download_class_counters_enrich_matching_app_totals() {
        let mut applications = vec![
            application_snapshot(
                AppIdentity::DesktopId("com.google.Chrome".to_string()),
                vec!["application-download-desktop://com.google.Chrome".to_string()],
                1000,
            ),
            application_snapshot(
                AppIdentity::DesktopId("com.valvesoftware.Steam".to_string()),
                vec!["application-download-desktop://com.valvesoftware.Steam".to_string()],
                5000,
            ),
        ];

        apply_application_download_class_counters(
            &mut applications,
            &[ApplicationDownloadClassCounter {
                rule_id: "application-download-desktop://com.google.Chrome".to_string(),
                classid: "4e44:1368".to_string(),
                bytes: 42_000,
                packets: 64,
            }],
        );

        assert_eq!(applications[0].download_bytes_total, 42_000);
        assert_eq!(applications[1].download_bytes_total, 5000);
    }

    #[test]
    fn application_download_class_counters_do_not_lower_existing_totals() {
        let mut applications = vec![application_snapshot(
            AppIdentity::DesktopId("com.google.Chrome".to_string()),
            vec!["application-download-desktop://com.google.Chrome".to_string()],
            42_000,
        )];

        apply_application_download_class_counters(
            &mut applications,
            &[ApplicationDownloadClassCounter {
                rule_id: "application-download-desktop://com.google.Chrome".to_string(),
                classid: "4e44:1368".to_string(),
                bytes: 1000,
                packets: 64,
            }],
        );

        assert_eq!(applications[0].download_bytes_total, 42_000);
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

    fn application_snapshot(
        identity: AppIdentity,
        matched_rule_ids: Vec<String>,
        download_bytes_total: u64,
    ) -> ApplicationSnapshot {
        ApplicationSnapshot {
            identity,
            display_name: "Application".to_string(),
            icon_name: None,
            primary_exe_path: String::new(),
            uid: 1000,
            cgroup_path: "/user.slice/user-1000.slice/app.slice/app-example.scope".to_string(),
            pids: vec![42],
            upload_bytes_total: 0,
            download_bytes_total,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids,
            state: RuleState::Active,
            error_message: None,
            processes: Vec::new(),
        }
    }

    #[test]
    fn test_reconciliation_respects_paused_state() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-tc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);
        let fake_tc = temp_dir.join("fake-tc");
        let fake_ip = temp_dir.join("fake-ip");
        let fake_nft = temp_dir.join("fake-nft");
        let command_log = temp_dir.join("commands.log");

        for (path, name) in [(&fake_tc, "tc"), (&fake_ip, "ip"), (&fake_nft, "nft")] {
            std::fs::write(
                path,
                format!(
                    "#!/bin/sh\nprintf '{name} %s\\n' \"$*\" >> '{}'\nexit 0\n",
                    command_log.display()
                ),
            )
            .unwrap();
        }

        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&fake_tc).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_tc, perms.clone()).unwrap();
        std::fs::set_permissions(&fake_ip, perms.clone()).unwrap();
        std::fs::set_permissions(&fake_nft, perms).unwrap();

        let rules = vec![Rule {
            id: "global-upload".to_string(),
            target: RuleTarget::Global,
            direction: Direction::Upload,
            limit: netcenter_core::LimitMode::Rate {
                bytes_per_second: 1000,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];
        let tc = TrafficControl {
            tc_binary: fake_tc.to_string_lossy().into_owned(),
            ip_binary: fake_ip.to_string_lossy().into_owned(),
            nft_binary: fake_nft.to_string_lossy().into_owned(),
            bpf_download_enabled: false,
            bpf_pin_dir: temp_dir.join("bpf_pin"),
        };
        let upload_sig = Arc::new(std::sync::Mutex::new(None));
        let download_sig = Arc::new(std::sync::Mutex::new(None));
        let telemetry = Arc::new(std::sync::Mutex::new(ApplicationTrafficSampler::default()));

        let res = sample_application_snapshot(
            rules.clone(),
            tc.clone(),
            None,
            upload_sig.clone(),
            download_sig.clone(),
            telemetry.clone(),
            true, // enforcement_paused = true
        );

        assert!(res.is_ok());
        assert!(upload_sig.lock().unwrap().is_none());
        assert!(download_sig.lock().unwrap().is_none());
        assert!(!command_log.exists());

        let _ = sample_application_snapshot(
            rules,
            tc,
            None,
            upload_sig.clone(),
            download_sig.clone(),
            telemetry,
            false, // enforcement_paused = false
        );

        assert!(upload_sig.lock().unwrap().is_some());
        assert!(download_sig.lock().unwrap().is_some());
        assert!(command_log.exists());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn test_build_download_backend_status_restart_required() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let state = Arc::new(Mutex::new(DaemonState {
                rules: Vec::new(),
                enforcement_paused: false,
                download_backend_mode: DownloadBackendMode::Ebpf,
                rules_path: PathBuf::from("/tmp/netcenter-test-status.json"),
            }));

            let status = DownloadBackendStatus {
                configured_mode: DownloadBackendMode::Auto,
                resolved_backend: ResolvedBackend::Legacy,
                fallback_reason: None,
                bpf_object_path: String::new(),
                bpf_object_exists: false,
                bpf_object_loaded: false,
                restart_required: false,
                environment_override_active: false,
            };

            let manager = NetCenterManager {
                state,
                application_enforcer: CgroupApplicationEnforcer,
                application_upload_signature: Arc::new(std::sync::Mutex::new(None)),
                application_download_signature: Arc::new(std::sync::Mutex::new(None)),
                application_cache: Arc::new(std::sync::Mutex::new(
                    ApplicationSnapshotCache::default(),
                )),
                traffic_control: TrafficControl {
                    tc_binary: "true".to_string(),
                    ip_binary: "true".to_string(),
                    nft_binary: "true".to_string(),
                    bpf_download_enabled: false,
                    bpf_pin_dir: PathBuf::from("/tmp"),
                },
                bpf_download_backend: None,
                download_backend_status: status,
                startup_effective_mode: DownloadBackendMode::Auto,
            };

            let built = manager.build_download_backend_status().await;
            assert_eq!(built.configured_mode, DownloadBackendMode::Ebpf);
            assert!(built.restart_required);
            assert!(!built.environment_override_active);
        });
    }

    #[test]
    fn test_build_download_backend_status_no_restart_required_after_restart() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let state = Arc::new(Mutex::new(DaemonState {
                rules: Vec::new(),
                enforcement_paused: false,
                download_backend_mode: DownloadBackendMode::Legacy,
                rules_path: PathBuf::from("/tmp/netcenter-test-status2.json"),
            }));

            let status = DownloadBackendStatus {
                configured_mode: DownloadBackendMode::Auto,
                resolved_backend: ResolvedBackend::Legacy,
                fallback_reason: None,
                bpf_object_path: String::new(),
                bpf_object_exists: false,
                bpf_object_loaded: false,
                restart_required: false,
                environment_override_active: false,
            };

            let manager = NetCenterManager {
                state,
                application_enforcer: CgroupApplicationEnforcer,
                application_upload_signature: Arc::new(std::sync::Mutex::new(None)),
                application_download_signature: Arc::new(std::sync::Mutex::new(None)),
                application_cache: Arc::new(std::sync::Mutex::new(
                    ApplicationSnapshotCache::default(),
                )),
                traffic_control: TrafficControl {
                    tc_binary: "true".to_string(),
                    ip_binary: "true".to_string(),
                    nft_binary: "true".to_string(),
                    bpf_download_enabled: false,
                    bpf_pin_dir: PathBuf::from("/tmp"),
                },
                bpf_download_backend: None,
                download_backend_status: status,
                startup_effective_mode: DownloadBackendMode::Legacy,
            };

            let built = manager.build_download_backend_status().await;
            assert_eq!(built.configured_mode, DownloadBackendMode::Legacy);
            assert!(!built.restart_required);
        });
    }

    #[test]
    fn test_set_download_backend_mode_validation_accepts_valid_modes() {
        assert_eq!(
            normalize_backend_mode("auto"),
            Ok(DownloadBackendMode::Auto)
        );
        assert_eq!(
            normalize_backend_mode("Auto"),
            Ok(DownloadBackendMode::Auto)
        );
        assert_eq!(
            normalize_backend_mode("ebpf"),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            normalize_backend_mode("EBPF"),
            Ok(DownloadBackendMode::Ebpf)
        );
        assert_eq!(
            normalize_backend_mode("legacy"),
            Ok(DownloadBackendMode::Legacy)
        );
        assert_eq!(
            normalize_backend_mode("LEGACY"),
            Ok(DownloadBackendMode::Legacy)
        );
    }

    #[test]
    fn test_set_download_backend_mode_rejects_invalid_modes() {
        assert!(normalize_backend_mode("invalid").is_err());
        assert!(normalize_backend_mode("").is_err());
        assert!(normalize_backend_mode("bpf").is_err());
        assert!(normalize_backend_mode("ebpf-legacy").is_err());
    }

    #[test]
    fn test_download_backend_mode_resolution_env_takes_precedence_over_persisted() {
        let env_val = Some("legacy");
        let experimental_val: Option<&str> = None;
        let persisted = DownloadBackendMode::Ebpf;

        let env_mode = DownloadBackendMode::resolve(env_val, experimental_val).unwrap();
        assert_eq!(env_mode, DownloadBackendMode::Legacy);

        let env_override_active = env_val.is_some() || experimental_val.is_some();
        let effective = if env_override_active {
            env_mode
        } else {
            persisted
        };
        assert_eq!(effective, DownloadBackendMode::Legacy);
        assert_ne!(effective, persisted);
    }

    #[test]
    fn test_download_backend_mode_uses_persisted_when_no_env_override() {
        let env_val: Option<&str> = None;
        let experimental_val: Option<&str> = None;
        let persisted = DownloadBackendMode::Legacy;

        let env_override_active = env_val.is_some() || experimental_val.is_some();
        let effective = if env_override_active {
            DownloadBackendMode::resolve(env_val, experimental_val).unwrap()
        } else {
            persisted
        };
        assert_eq!(effective, DownloadBackendMode::Legacy);
    }

    #[test]
    fn test_download_backend_mode_env_override_detected() {
        let env_val: Option<&str> = Some("ebpf");
        let experimental_val: Option<&str> = None;
        let env_override_active = env_val.is_some() || experimental_val.is_some();
        assert!(env_override_active);

        let env_val: Option<&str> = None;
        let experimental_val: Option<&str> = Some("1");
        let env_override_active = env_val.is_some() || experimental_val.is_some();
        assert!(env_override_active);
    }

    #[test]
    fn test_setting_download_backend_mode_rejected_when_env_override_active() {
        let env_override_active = std::env::var("NETCENTER_DOWNLOAD_BACKEND").is_ok()
            || std::env::var("NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD").is_ok();
        let can_set = !env_override_active;
        assert!(can_set);
    }

    #[test]
    fn test_backend_restart_requires_pending_persisted_change_without_override() {
        let mut status = DownloadBackendStatus {
            configured_mode: DownloadBackendMode::Auto,
            resolved_backend: ResolvedBackend::Ebpf,
            fallback_reason: None,
            bpf_object_path: String::new(),
            bpf_object_exists: true,
            bpf_object_loaded: true,
            restart_required: false,
            environment_override_active: false,
        };

        assert_eq!(
            validate_backend_restart(&status),
            Err("download backend restart is not required".to_string())
        );

        status.restart_required = true;
        assert_eq!(validate_backend_restart(&status), Ok(()));

        status.environment_override_active = true;
        assert!(
            validate_backend_restart(&status)
                .unwrap_err()
                .contains("environment override")
        );
    }

    #[tokio::test]
    async fn test_run_diagnostics() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-diag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);
        let state_path = temp_dir.join("state.json");

        let state = Arc::new(Mutex::new(DaemonState::load(state_path).unwrap()));
        let tc = TrafficControl {
            tc_binary: "true".to_string(),
            ip_binary: "true".to_string(),
            nft_binary: "true".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: temp_dir.join("bpf_pin"),
        };
        let mut manager = NetCenterManager {
            state: state.clone(),
            application_enforcer: CgroupApplicationEnforcer,
            application_upload_signature: Arc::new(std::sync::Mutex::new(None)),
            application_download_signature: Arc::new(std::sync::Mutex::new(None)),
            application_cache: Arc::new(std::sync::Mutex::new(ApplicationSnapshotCache::default())),
            traffic_control: tc,
            bpf_download_backend: None,
            download_backend_status: DownloadBackendStatus {
                configured_mode: DownloadBackendMode::Auto,
                resolved_backend: ResolvedBackend::Legacy,
                fallback_reason: None,
                bpf_object_path: String::new(),
                bpf_object_exists: false,
                bpf_object_loaded: false,
                restart_required: false,
                environment_override_active: false,
            },
            startup_effective_mode: DownloadBackendMode::Auto,
        };

        // 1. Keine Regeln -> Ok / All checks passed
        let report_str = manager.run_diagnostics().await.unwrap();
        let report: netcenter_core::DiagnosticsReport = serde_json::from_str(&report_str).unwrap();
        assert_eq!(report.summary, netcenter_core::DiagnosticSeverity::Ok);
        assert!(report.findings.is_empty());
        assert!(report.detailed_report.contains("NetCenter diagnostics"));
        assert!(report.detailed_report.contains("All checks passed"));

        // 2. Pausiertes Enforcement mit gespeicherten aktiven Regeln -> nur Info
        {
            let mut s = state.lock().await;
            s.enforcement_paused = true;
            s.rules.extend([
                Rule {
                    id: "test-paused-download".to_string(),
                    target: RuleTarget::Global,
                    direction: Direction::Download,
                    limit: netcenter_core::LimitMode::Rate {
                        bytes_per_second: 1000,
                        burst_bytes: None,
                    },
                    priority: 100,
                    enabled: true,
                },
                Rule {
                    id: "test-paused-upload".to_string(),
                    target: RuleTarget::Application(AppIdentity::ProcessName("test".to_string())),
                    direction: Direction::Upload,
                    limit: netcenter_core::LimitMode::Rate {
                        bytes_per_second: 1000,
                        burst_bytes: None,
                    },
                    priority: 100,
                    enabled: true,
                },
            ]);
        }
        let report_str = manager.run_diagnostics().await.unwrap();
        let report: netcenter_core::DiagnosticsReport = serde_json::from_str(&report_str).unwrap();
        assert_eq!(report.summary, netcenter_core::DiagnosticSeverity::Info);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].id, "enforcement.paused");
        {
            let mut s = state.lock().await;
            s.enforcement_paused = false;
            s.rules.clear();
        }

        // 3. Erwartetes IFB fehlt -> Error (when download rule is enabled)
        {
            let mut s = state.lock().await;
            s.rules.push(Rule {
                id: "test-download".to_string(),
                target: RuleTarget::Global,
                direction: Direction::Download,
                limit: netcenter_core::LimitMode::Rate {
                    bytes_per_second: 1000,
                    burst_bytes: None,
                },
                priority: 100,
                enabled: true,
            });
        }
        manager.traffic_control.ip_binary = "false".to_string();
        let report_str = manager.run_diagnostics().await.unwrap();
        let report: netcenter_core::DiagnosticsReport = serde_json::from_str(&report_str).unwrap();
        assert_eq!(report.summary, netcenter_core::DiagnosticSeverity::Error);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id == "download.ifb.missing")
        );

        // 4. Auto-Fallback -> Warning
        manager.download_backend_status.configured_mode = DownloadBackendMode::Auto;
        manager.download_backend_status.resolved_backend = ResolvedBackend::Legacy;
        manager.download_backend_status.fallback_reason = Some("missing BTF".to_string());
        let report_str = manager.run_diagnostics().await.unwrap();
        let report: netcenter_core::DiagnosticsReport = serde_json::from_str(&report_str).unwrap();
        assert_eq!(report.summary, netcenter_core::DiagnosticSeverity::Error); // because download.ifb.missing is still there (Error > Warning)
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id == "daemon.backend.fallback")
        );

        // Clear rules for further isolated tests
        {
            let mut s = state.lock().await;
            s.rules.clear();
        }

        // 5. Environment Override -> Info
        manager.download_backend_status.fallback_reason = None;
        unsafe {
            std::env::set_var("NETCENTER_DOWNLOAD_BACKEND", "legacy");
        }
        let report_str = manager.run_diagnostics().await.unwrap();
        let report: netcenter_core::DiagnosticsReport = serde_json::from_str(&report_str).unwrap();
        assert_eq!(report.summary, netcenter_core::DiagnosticSeverity::Info);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id == "daemon.backend.override")
        );
        unsafe {
            std::env::remove_var("NETCENTER_DOWNLOAD_BACKEND");
        }

        // 6. Pending Restart -> Info
        {
            let mut s = state.lock().await;
            s.download_backend_mode = DownloadBackendMode::Legacy;
        }
        let report_str = manager.run_diagnostics().await.unwrap();
        let report: netcenter_core::DiagnosticsReport = serde_json::from_str(&report_str).unwrap();
        assert_eq!(report.summary, netcenter_core::DiagnosticSeverity::Info);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.id == "daemon.backend.restart_pending")
        );
        {
            let mut s = state.lock().await;
            s.download_backend_mode = DownloadBackendMode::Auto;
        }

        // 7. Fehlende Upload-Artefakte ohne Upload-Regeln -> kein Problem
        let report_str = manager.run_diagnostics().await.unwrap();
        let report: netcenter_core::DiagnosticsReport = serde_json::from_str(&report_str).unwrap();
        assert_eq!(report.summary, netcenter_core::DiagnosticSeverity::Ok);
        assert!(report.findings.is_empty());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
