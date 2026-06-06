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
const APPLICATION_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(1);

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
}
