use crate::application_enforcement::{
    ApplicationDownloadPlan, ApplicationDownloadPlanEntry, ApplicationUploadPlan,
    ApplicationUploadPlanEntry, CgroupApplicationEnforcer,
};
use crate::applications::collect_application_state;
use crate::bpf_backend::BpfBackend;
use crate::dbus::authorization::{
    authorize_cleanup_state, authorize_download_backend_change, authorize_firewall_change,
    authorize_rule_change,
};
use crate::firewall::status::{apply_event_activity, build_firewall_status};
use crate::sampling::reconciliation::{
    ApplicationDownloadSignatureCache, ApplicationUploadSignatureCache, active_global_limit,
    clear_enforcement, enrich_application_download_class_telemetry, reconcile_application_download,
    reconcile_application_upload, retire_stale_application_download_redirect,
    store_application_download_signature, store_application_upload_signature,
    sync_application_download_bpf,
};
use crate::service::backend_settings::{normalize_backend_mode, validate_backend_restart};
use crate::service::enforcement::{reset_application_signatures, restore_enforcement};
use crate::state::{
    DaemonState, GLOBAL_DOWNLOAD_RULE_ID, GLOBAL_UPLOAD_RULE_ID, validate_supported_rule,
};
use crate::telemetry::ApplicationTrafficSampler;
use crate::traffic_control::{TrafficControl, default_interface};
use netcenter_core::{
    ApplicationSnapshot, Direction, DownloadBackendMode, DownloadBackendStatus, Rule, RuleTarget,
};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use zbus::interface;
use zbus::message::Header;

const NETCENTERD_SERVICE: &str = "netcenterd.service";
const APPLICATION_SNAPSHOT_INTERVAL: Duration = Duration::from_secs(1);
const BACKEND_RESTART_DELAY: Duration = Duration::from_millis(300);

type SharedApplicationSnapshotCache = Arc<std::sync::Mutex<ApplicationSnapshotCache>>;
type SharedTrafficSampler = Arc<std::sync::Mutex<ApplicationTrafficSampler>>;

const FIREWALL_HOSTNAME_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
pub(crate) const FIREWALL_COUNTER_MIN_INTERVAL: Duration = Duration::from_secs(2);
pub(crate) const FIREWALL_EVENT_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// Plans and applies the current firewall rules to nftables. No-op while
/// enforcement is disabled or paused.
async fn apply_firewall_plan(
    state: &Arc<Mutex<DaemonState>>,
    application_cache: &SharedApplicationSnapshotCache,
    traffic_control: &TrafficControl,
    firewall_apply_report: &Arc<
        std::sync::Mutex<Option<crate::firewall::enforcement::FirewallApplyReport>>,
    >,
    hostname_state: &Arc<crate::firewall::hostname_refresh::HostnameRefreshState>,
) {
    let (enabled, paused, rules, backend_mode) = {
        let state_guard = state.lock().await;
        (
            state_guard.firewall_enforcement_enabled,
            state_guard.enforcement_paused,
            state_guard.firewall_rules.clone(),
            state_guard.firewall_backend_mode,
        )
    };
    if !enabled || paused {
        // No active enforcement: drop any stale apply report so status
        // queries do not report a phantom active firewall.
        if let Ok(mut report_guard) = firewall_apply_report.lock() {
            *report_guard = None;
        }
        return;
    }
    // ADR-12: the eBPF layer owns enforcement in Bpf mode; the nftables path
    // (including its userspace DNS resolution) stays out of the way.
    if effective_firewall_backend(backend_mode) != netcenter_core::FirewallBackendMode::Nftables {
        if let Ok(mut report_guard) = firewall_apply_report.lock() {
            *report_guard = None;
        }
        return;
    }
    let applications = application_cache
        .lock()
        .ok()
        .and_then(|cache| cache.applications().ok())
        .unwrap_or_default();
    let resolutions = hostname_state.snapshot();
    let (plan, planned_statuses) = crate::firewall::planner::plan_firewall_with_resolutions(
        &rules,
        &applications,
        &resolutions,
    );
    let enforcer = crate::firewall::enforcement::FirewallEnforcer::new(&traffic_control.nft_binary);
    let report = enforcer.apply_plan(&plan, &planned_statuses);
    if let Ok(mut report_guard) = firewall_apply_report.lock() {
        *report_guard = Some(report);
    }
}

/// Object path for the firewall eBPF program (M1): explicit env override,
/// installed location, or the development build output.
pub(crate) fn firewall_bpf_object_path() -> std::path::PathBuf {
    if let Ok(path) = std::env::var("NETCENTER_FIREWALL_BPF_OBJECT") {
        return std::path::PathBuf::from(path);
    }
    let installed = std::path::PathBuf::from("/usr/lib/netcenter")
        .join(crate::firewall::bpf_enforcer::FIREWALL_OBJECT_NAME);
    if installed.is_file() {
        return installed;
    }
    std::path::PathBuf::from("target/bpf").join(crate::firewall::bpf_enforcer::FIREWALL_OBJECT_NAME)
}

/// True when the effective firewall backend is the nftables path.
#[cfg(test)]
pub(crate) async fn uses_nftables_firewall_backend(state: &Arc<Mutex<DaemonState>>) -> bool {
    uses_nftables_firewall_backend_mode(state.lock().await.firewall_backend_mode)
}

/// Lock-free variant for contexts that already hold the state lock.
pub(crate) fn uses_nftables_firewall_backend_mode(
    mode: netcenter_core::FirewallBackendMode,
) -> bool {
    effective_firewall_backend(mode) == netcenter_core::FirewallBackendMode::Nftables
}

/// Verifier logs are multi-KB; journald renders them as dozens of truncated
/// lines and the actual rejection reason sits at the END. Log the tail only.
fn tail_of_multiline(message: &str, lines: usize) -> String {
    let mut collected: Vec<&str> = message.lines().rev().take(lines).collect::<Vec<_>>();
    collected.reverse();
    if message.lines().count() > lines {
        format!("…\n{}", collected.join("\n"))
    } else {
        message.to_string()
    }
}

/// Resolves the configured firewall backend (ADR-12). `Auto` selects the
/// eBPF socket layer when the compiled object is present, otherwise the
/// nftables path remains responsible.
pub(crate) fn effective_firewall_backend(
    mode: netcenter_core::FirewallBackendMode,
) -> netcenter_core::FirewallBackendMode {
    match mode {
        netcenter_core::FirewallBackendMode::Auto => {
            if firewall_bpf_object_path().is_file() {
                netcenter_core::FirewallBackendMode::Bpf
            } else {
                netcenter_core::FirewallBackendMode::Nftables
            }
        }
        other => other,
    }
}

/// Applies the live eBPF hook state to the API status. Hostname rules are
/// not enforceable with the connect hooks alone: they also need the TC SNI
/// program attached to the active interface.
fn apply_firewall_bpf_hook_status(
    status: &mut netcenter_core::FirewallStatus,
    enforcement_enabled: bool,
    enforcement_paused: bool,
    domain_hooks_required: bool,
    connect_hooks_attached: bool,
    tc_hooks_attached: bool,
) {
    let hooks_ready = connect_hooks_attached && (!domain_hooks_required || tc_hooks_attached);
    status.active = enforcement_enabled && !enforcement_paused && hooks_ready;
    status.message = if !enforcement_enabled {
        None
    } else if enforcement_paused {
        Some("Enforcement is paused".to_string())
    } else if !connect_hooks_attached {
        Some(
            "eBPF hooks are not attached — check the journal for 'firewall eBPF unavailable'"
                .to_string(),
        )
    } else if domain_hooks_required && !tc_hooks_attached {
        Some("eBPF domain hooks are not attached — check the journal for 'firewall TC'".to_string())
    } else {
        None
    };

    if status.active {
        for status_entry in &mut status.rule_statuses {
            if status_entry.state == netcenter_core::FirewallRuleState::Pending {
                status_entry.state = netcenter_core::FirewallRuleState::Armed;
                status_entry.message =
                    Some("Synced into kernel maps; waits for the first connection".to_string());
            }
        }
    }
}

fn firewall_bpf_cgroup_root() -> std::path::PathBuf {
    std::env::var_os("NETCENTER_BPF_CGROUP_ROOT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("/sys/fs/cgroup"))
}

/// Attaches, re-syncs or detaches the eBPF socket-layer firewall when it is
/// the effective backend (ADR-12); failures are logged and never affect the
/// nftables path. Called from mutation paths and a periodic loop (M2b) so
/// app churn updates the cgroup-scoped entries.
pub(crate) fn sync_firewall_bpf_with(
    state: &Arc<Mutex<DaemonState>>,
    application_cache: &SharedApplicationSnapshotCache,
    hostname_state: &Arc<crate::firewall::hostname_refresh::HostnameRefreshState>,
    firewall_bpf: &Arc<
        std::sync::Mutex<Option<crate::firewall::bpf_enforcer::FirewallBpfEnforcer>>,
    >,
    firewall_event_store: &Arc<crate::firewall::events::FirewallEventStore>,
    cgroup_root: &std::path::Path,
    interface: Option<&str>,
) {
    let (enabled, paused, rules, handles, strict_targets, backend_mode) = {
        let state_guard = match state.try_lock() {
            Ok(state) => state,
            Err(_) => return,
        };
        (
            state_guard.firewall_enforcement_enabled,
            state_guard.enforcement_paused,
            state_guard.firewall_rules.clone(),
            state_guard.firewall_rule_handles.clone(),
            state_guard.firewall_strict_targets.clone(),
            state_guard.firewall_backend_mode,
        )
    };

    let mut guard = match firewall_bpf.lock() {
        Ok(guard) => guard,
        Err(_) => return,
    };

    // ADR-12: the eBPF layer only runs when it is the effective backend.
    if effective_firewall_backend(backend_mode) != netcenter_core::FirewallBackendMode::Bpf {
        if guard.take().is_some() {
            println!("netcenterd: firewall eBPF hooks detached (backend switched)");
        }
        return;
    }

    if !enabled || paused {
        if guard.take().is_some() {
            println!("netcenterd: firewall eBPF hooks detached");
        }
        return;
    }

    if guard.is_none() {
        let object_path = firewall_bpf_object_path();
        match crate::firewall::bpf_enforcer::FirewallBpfEnforcer::load_and_attach(
            &object_path,
            cgroup_root,
            interface,
        ) {
            Ok(mut enforcer) => {
                if enforcer.spawn_ringbuf_consumer(firewall_event_store.clone(), state.clone()) {
                    println!("netcenterd: firewall ringbuf consumer started");
                }
                println!(
                    "netcenterd: firewall eBPF hooks attached ({} -> {})",
                    object_path.display(),
                    cgroup_root.display()
                );
                *guard = Some(enforcer);
            }
            Err(error) => {
                eprintln!(
                    "netcenterd: firewall eBPF unavailable: {}",
                    tail_of_multiline(&error, 20)
                );
                return;
            }
        }
    }

    let Some(enforcer) = guard.as_mut() else {
        return;
    };
    // M4: follow default-interface/VPN changes for the TC hooks.
    if let Some(interface) = interface
        && let Err(error) = enforcer.ensure_tc_interface(interface)
    {
        eprintln!(
            "netcenterd: firewall TC interface update failed: {}",
            tail_of_multiline(&error, 8)
        );
    }
    let domain_active = crate::firewall::bpf_enforcer::domain_rules_active(&rules);
    let strict_global = strict_targets.contains("global");
    let debug = std::env::var("NETCENTER_FIREWALL_DEBUG").ok().as_deref() == Some("1");
    if let Err(error) = enforcer.set_config(true, domain_active, strict_global, debug) {
        eprintln!("netcenterd: firewall eBPF config sync failed: {error}");
    }
    let applications = application_cache
        .lock()
        .ok()
        .and_then(|cache| cache.applications().ok())
        .unwrap_or_default();
    let domain_entries = crate::firewall::bpf_enforcer::build_domain_entries(
        &rules,
        &applications,
        cgroup_root,
        &handles,
        &strict_targets,
    );
    if let Err(error) = enforcer.sync_domain_rules(&domain_entries) {
        eprintln!("netcenterd: firewall eBPF domain sync failed: {error}");
    }
    let resolutions = hostname_state.snapshot();
    let entries = crate::firewall::bpf_enforcer::build_l4_entries_with_resolutions(
        &rules,
        &resolutions,
        &applications,
        cgroup_root,
        &handles,
        &strict_targets,
    );
    if let Err(error) = enforcer.sync_l4_rules(&entries) {
        eprintln!("netcenterd: firewall eBPF rule sync failed: {error}");
    }
}

/// Periodically re-syncs the eBPF firewall so application churn (start/exit)
/// updates the cgroup-scoped entries without waiting for rule mutations.
pub(crate) fn spawn_firewall_bpf_sync_loop(
    state: Arc<Mutex<DaemonState>>,
    application_cache: SharedApplicationSnapshotCache,
    hostname_state: Arc<crate::firewall::hostname_refresh::HostnameRefreshState>,
    firewall_bpf: Arc<std::sync::Mutex<Option<crate::firewall::bpf_enforcer::FirewallBpfEnforcer>>>,
    firewall_event_store: Arc<crate::firewall::events::FirewallEventStore>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            sync_firewall_bpf_with(
                &state,
                &application_cache,
                &hostname_state,
                &firewall_bpf,
                &firewall_event_store,
                &firewall_bpf_cgroup_root(),
                default_interface().ok().as_deref(),
            );
        }
    })
}

/// Re-resolves persisted hostname rules for both firewall backends. nftables
/// consumes the stored addresses in its plan; eBPF mirrors them into its L4
/// map on the next sync while retaining SNI matching for TLS.
async fn refresh_hostnames_and_reapply_firewall(
    state: &Arc<Mutex<DaemonState>>,
    application_cache: &SharedApplicationSnapshotCache,
    traffic_control: &TrafficControl,
    firewall_apply_report: &Arc<
        std::sync::Mutex<Option<crate::firewall::enforcement::FirewallApplyReport>>,
    >,
    hostname_state: &Arc<crate::firewall::hostname_refresh::HostnameRefreshState>,
) {
    let hostnames = {
        let state_guard = state.lock().await;
        if state_guard.firewall_enforcement_enabled && !state_guard.enforcement_paused {
            crate::firewall::hostname_refresh::collect_hostname_rules(&state_guard.firewall_rules)
        } else {
            Vec::new()
        }
    };

    if !hostnames.is_empty() {
        // D-Bus method futures can be polled by zbus's executor thread,
        // outside a Tokio runtime context; tokio::spawn_blocking would panic
        // there. Resolution is infrequent and bounded to configured hosts.
        let _ = crate::firewall::hostname_refresh::refresh_hostname_resolutions(
            &hostnames,
            hostname_state,
            &crate::firewall::planner::SystemHostnameResolver,
        );
    }

    apply_firewall_plan(
        state,
        application_cache,
        traffic_control,
        firewall_apply_report,
        hostname_state,
    )
    .await;
}

/// Periodically re-resolves hostname firewall rules so stale DNS answers are
/// refreshed without user action. The first tick fires immediately.
pub(crate) fn spawn_firewall_hostname_refresh_loop(
    state: Arc<Mutex<DaemonState>>,
    application_cache: SharedApplicationSnapshotCache,
    traffic_control: TrafficControl,
    firewall_apply_report: Arc<
        std::sync::Mutex<Option<crate::firewall::enforcement::FirewallApplyReport>>,
    >,
    hostname_state: Arc<crate::firewall::hostname_refresh::HostnameRefreshState>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(FIREWALL_HOSTNAME_REFRESH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut tick_index: u64 = 0;
        loop {
            ticker.tick().await;
            // Resolve immediately on startup. Deterministic jitter only
            // spreads subsequent refreshes across long-running daemons.
            let jitter_secs = if tick_index == 0 {
                0
            } else {
                (tick_index + u64::from(std::process::id())) % 60
            };
            tick_index += 1;
            tokio::time::sleep(Duration::from_secs(jitter_secs)).await;
            refresh_hostnames_and_reapply_firewall(
                &state,
                &application_cache,
                &traffic_control,
                &firewall_apply_report,
                &hostname_state,
            )
            .await;
        }
    })
}

/// Periodically samples firewall rule counters so rule-match events accrue
/// without clients polling. While enforcement is inactive the counter cache
/// and the event store are cleared instead.
pub(crate) fn spawn_firewall_event_sampler(
    state: Arc<Mutex<DaemonState>>,
    traffic_control: TrafficControl,
    counter_cache: Arc<crate::firewall::status::FirewallCounterCache>,
    event_store: Arc<crate::firewall::events::FirewallEventStore>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(FIREWALL_EVENT_SAMPLE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let active = {
                let state_guard = state.lock().await;
                state_guard.firewall_enforcement_enabled && !state_guard.enforcement_paused
            };
            if !active {
                counter_cache.reset();
                event_store.clear();
                continue;
            }
            let enforcer =
                crate::firewall::enforcement::FirewallEnforcer::new(&traffic_control.nft_binary);
            let events = counter_cache.refresh(&enforcer, true);
            event_store.push_batch(events);
        }
    })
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
    pub firewall_apply_report:
        Arc<std::sync::Mutex<Option<crate::firewall::enforcement::FirewallApplyReport>>>,
    pub firewall_counter_cache: Arc<crate::firewall::status::FirewallCounterCache>,
    pub firewall_event_store: Arc<crate::firewall::events::FirewallEventStore>,
    pub firewall_hostname_state: Arc<crate::firewall::hostname_refresh::HostnameRefreshState>,
    /// Optional eBPF socket-layer enforcement (M1, opt-in via
    /// backend resolves to `bpf`). Dropping the enforcer detaches the hooks
    /// (fail-open, ADR-8).
    pub firewall_bpf:
        Arc<std::sync::Mutex<Option<crate::firewall::bpf_enforcer::FirewallBpfEnforcer>>>,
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

fn has_active_global_rule(rules: &[netcenter_core::Rule], direction: Direction) -> bool {
    rules.iter().any(|rule| {
        rule.enabled && matches!(rule.target, RuleTarget::Global) && rule.direction == direction
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiagnosticLimiterActivity {
    has_download_rules: bool,
    has_upload_rules: bool,
    has_global_upload_rule: bool,
    has_app_upload_rules: bool,
}

fn diagnostic_limiter_activity(
    enforcement_paused: bool,
    rules: &[Rule],
    upload_plan: &ApplicationUploadPlan,
    download_plan: &ApplicationDownloadPlan,
) -> DiagnosticLimiterActivity {
    if enforcement_paused {
        return DiagnosticLimiterActivity {
            has_download_rules: false,
            has_upload_rules: false,
            has_global_upload_rule: false,
            has_app_upload_rules: false,
        };
    }

    let has_global_download_rule = active_global_limit(rules, Direction::Download).is_some();
    let has_global_upload_rule = active_global_limit(rules, Direction::Upload).is_some();
    let has_app_download_rules = !download_plan.entries.is_empty();
    let has_app_upload_rules = !upload_plan.entries.is_empty();

    DiagnosticLimiterActivity {
        has_download_rules: has_global_download_rule || has_app_download_rules,
        has_upload_rules: has_global_upload_rule || has_app_upload_rules,
        has_global_upload_rule,
        has_app_upload_rules,
    }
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

impl NetCenterManager {
    /// Attaches, re-syncs or detaches the optional eBPF socket-layer
    /// firewall (M1–M4). Failures are
    /// logged and never affect the nftables path.
    pub(crate) fn sync_firewall_bpf(&self) {
        sync_firewall_bpf_with(
            &self.state,
            &self.application_cache,
            &self.firewall_hostname_state,
            &self.firewall_bpf,
            &self.firewall_event_store,
            &firewall_bpf_cgroup_root(),
            default_interface().ok().as_deref(),
        );
    }

    async fn reapply_firewall_if_enabled(&self) -> Result<(), zbus::fdo::Error> {
        refresh_hostnames_and_reapply_firewall(
            &self.state,
            &self.application_cache,
            &self.traffic_control,
            &self.firewall_apply_report,
            &self.firewall_hostname_state,
        )
        .await;
        Ok(())
    }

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

    async fn persist_firewall_rule_json(
        &self,
        rule_json: String,
    ) -> Result<bool, zbus::fdo::Error> {
        let rule: netcenter_core::FirewallRule = serde_json::from_str(&rule_json).map_err(|e| {
            zbus::fdo::Error::InvalidArgs(format!("invalid firewall rule format: {e}"))
        })?;

        netcenter_core::validate_firewall_rule(&rule).map_err(zbus::fdo::Error::InvalidArgs)?;

        let mut state = self.state.lock().await;
        state.firewall_handle_for(&rule.id);
        if let Some(existing) = state
            .firewall_rules
            .iter_mut()
            .find(|existing| existing.id == rule.id)
        {
            *existing = rule;
        } else {
            state.firewall_rules.push(rule);
        }
        state.save().map_err(zbus::fdo::Error::Failed)?;
        Ok(true)
    }

    async fn remove_persisted_firewall_rule(
        &self,
        rule_id: String,
    ) -> Result<bool, zbus::fdo::Error> {
        let mut state = self.state.lock().await;
        let Some(position) = state.firewall_rules.iter().position(|r| r.id == rule_id) else {
            return Ok(false);
        };
        state.firewall_rules.remove(position);
        state.firewall_release_handle(&rule_id);
        state.save().map_err(zbus::fdo::Error::Failed)?;
        Ok(true)
    }

    async fn set_persisted_firewall_rule_enabled(
        &self,
        rule_id: String,
        enabled: bool,
    ) -> Result<bool, zbus::fdo::Error> {
        let mut state = self.state.lock().await;
        let Some(rule) = state.firewall_rules.iter_mut().find(|r| r.id == rule_id) else {
            return Ok(false);
        };
        rule.enabled = enabled;
        state.save().map_err(zbus::fdo::Error::Failed)?;
        Ok(true)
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

    async fn run_diagnostics(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        let rules = state.rules.clone();
        let firewall_rules = state.firewall_rules.clone();
        let firewall_enforcement_enabled = state.firewall_enforcement_enabled;
        let enforcement_paused = state.enforcement_paused;
        drop(state);

        let backend_status = self.build_download_backend_status().await;
        let tc_diag = self.traffic_control.diagnostics();
        let interface = tc_diag.default_interface.clone().unwrap_or_default();
        let (applications, download_flows) =
            match collect_application_state(&rules, &self.application_enforcer) {
                Ok(collected) => (collected.applications, collected.download_flows),
                Err(_) => (
                    self.application_cache
                        .lock()
                        .ok()
                        .and_then(|cache| cache.applications().ok())
                        .unwrap_or_default(),
                    Vec::new(),
                ),
            };
        let application_upload_plan = self.application_enforcer.upload_plan(&applications, &rules);
        let application_download_plan =
            self.application_enforcer
                .download_plan(&applications, &download_flows, &rules);
        let firewall_status = {
            let report_opt = self.firewall_apply_report.lock().unwrap().clone();
            let resolutions = self.firewall_hostname_state.snapshot();
            if firewall_enforcement_enabled {
                if let Some(report) = report_opt {
                    build_firewall_status(
                        true,
                        report.active,
                        report.rule_statuses,
                        report.setup_error,
                    )
                } else {
                    let (_firewall_plan, firewall_rule_statuses) =
                        crate::firewall::planner::plan_firewall_with_resolutions(
                            &firewall_rules,
                            &applications,
                            &resolutions,
                        );
                    let message = if enforcement_paused {
                        Some("Enforcement is paused".to_string())
                    } else {
                        Some("Firewall status not applied yet".to_string())
                    };
                    build_firewall_status(true, false, firewall_rule_statuses, message)
                }
            } else {
                let resolutions = self.firewall_hostname_state.snapshot();
                let (_firewall_plan, firewall_rule_statuses) =
                    crate::firewall::planner::plan_firewall_with_resolutions(
                        &firewall_rules,
                        &applications,
                        &resolutions,
                    );
                build_firewall_status(false, false, firewall_rule_statuses, None)
            }
        };
        // Diagnostics reuse the cached counters without spawning `nft`.
        let (counters_refreshed_at, rule_counters) = self.firewall_counter_cache.snapshot();
        let mut firewall_status = firewall_status;
        firewall_status.counters_refreshed_at = counters_refreshed_at;
        firewall_status.rule_counters = rule_counters;
        {
            let effective =
                effective_firewall_backend(self.state.lock().await.firewall_backend_mode);
            firewall_status.backend = match effective {
                netcenter_core::FirewallBackendMode::Bpf => "ebpf".to_string(),
                _ => "nftables".to_string(),
            };
            if effective == netcenter_core::FirewallBackendMode::Bpf {
                let (connect_hooks_attached, tc_hooks_attached) = self
                    .firewall_bpf
                    .lock()
                    .map(|guard| {
                        guard
                            .as_ref()
                            .map(|enforcer| (true, enforcer.attached_interface().is_some()))
                            .unwrap_or((false, false))
                    })
                    .unwrap_or((false, false));
                let domain_hooks_required =
                    crate::firewall::bpf_enforcer::domain_rules_active(&firewall_rules);
                apply_firewall_bpf_hook_status(
                    &mut firewall_status,
                    firewall_enforcement_enabled,
                    enforcement_paused,
                    domain_hooks_required,
                    connect_hooks_attached,
                    tc_hooks_attached,
                );
            }
        }
        firewall_status.strict_targets = self
            .state
            .lock()
            .await
            .firewall_strict_targets
            .iter()
            .cloned()
            .collect();
        apply_event_activity(&mut firewall_status, &self.firewall_event_store.snapshot());
        let firewall_table_present = std::process::Command::new(&self.traffic_control.nft_binary)
            .args(["list", "table", "inet", "netcenter_firewall"])
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);

        let limiter_activity = diagnostic_limiter_activity(
            enforcement_paused,
            &rules,
            &application_upload_plan,
            &application_download_plan,
        );
        let has_download_rules = limiter_activity.has_download_rules;
        let has_upload_rules = limiter_activity.has_upload_rules;
        let has_global_upload_rule = limiter_activity.has_global_upload_rule;
        let has_app_upload_rules = limiter_activity.has_app_upload_rules;

        let bpf_filter_active = if has_download_rules
            && backend_status.resolved_backend == netcenter_core::ResolvedBackend::Ebpf
        {
            if let netcenter_core::DiagnosticState::Ok = tc_diag.netcenter_redirect_filter {
                self.traffic_control
                    .tc_output(&["filter", "show", "dev", &interface, "ingress"])
                    .map(|out| out.contains("bpf") || out.contains("netcenter_ingress_action"))
                    .unwrap_or(false)
            } else {
                false
            }
        } else {
            true
        };

        let download_class_output = if has_download_rules {
            self.traffic_control
                .tc_output(&["-s", "class", "show", "dev", "ifb-netcenter"])
                .ok()
        } else {
            None
        };

        let nft_app_upload_active = if has_app_upload_rules {
            std::process::Command::new("nft")
                .args(["-a", "list", "chain", "inet", "netcenter", "app_upload"])
                .output()
                .map(|o| {
                    o.status.success()
                        && String::from_utf8_lossy(&o.stdout).contains("meta mark set")
                })
                .unwrap_or(false)
        } else {
            true
        };

        let upload_qdisc_output = if has_upload_rules || has_app_upload_rules {
            self.traffic_control
                .tc_output(&["qdisc", "show", "dev", &interface])
                .ok()
        } else {
            None
        };

        let upload_filter_output = if has_app_upload_rules {
            self.traffic_control
                .tc_output(&["filter", "show", "dev", &interface, "parent", "4e43:"])
                .ok()
        } else {
            None
        };

        let stale_firewall_tc_filters = self
            .traffic_control
            .tc_output(&["-j", "filter", "show", "dev", &interface, "egress"])
            .ok()
            .and_then(|output| {
                netcenter_system::firewall_tc::netcenter_firewall_filter_preferences(&output).ok()
            })
            .map(|preferences| preferences.len())
            .unwrap_or(0);

        let probe = crate::service::diagnostics::DiagnosticsProbeData {
            enforcement_paused,
            has_download_rules,
            has_upload_rules,
            has_global_upload_rule,
            has_app_upload_rules,
            firewall_status,
            firewall_table_present,
            interface,
            tc_diag,
            backend_status,
            bpf_filter_active,
            download_class_output,
            nft_app_upload_active,
            upload_qdisc_output,
            upload_filter_output,
            stale_firewall_tc_filters,
        };

        let report = crate::service::diagnostics::build_report(&probe, &self.traffic_control);

        serde_json::to_string(&report).map_err(|e| {
            zbus::fdo::Error::Failed(format!("failed to serialize diagnostics report: {e}"))
        })
    }

    async fn cleanup_net_center_state(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, zbus::fdo::Error> {
        authorize_cleanup_state(&header).await?;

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
        let signature_cleanup = reset_application_signatures(
            &self.application_upload_signature,
            &self.application_download_signature,
        );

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

        let config = netcenter_system::cleanup::CleanupConfig {
            tc: "tc".to_string(),
            ip: "ip".to_string(),
            bpftool: "bpftool".to_string(),
            nft: "nft".to_string(),
            pin_dir,
            cgroup_root,
            preserve_bpf_runtime: true,
        };
        let mut report =
            netcenter_system::cleanup::run_cleanup_netcenter_logic(&interface, &config);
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
        authorize_download_backend_change(&header).await?;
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
        authorize_download_backend_change(&header).await?;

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
        authorize_rule_change(&header).await?;
        let mut state = self.state.lock().await;

        if paused {
            if !state.enforcement_paused {
                state.enforcement_paused = true;
                state.save().map_err(zbus::fdo::Error::Failed)?;
            }
            drop(state);

            if let Err(error) =
                clear_enforcement(&self.traffic_control, self.bpf_download_backend.as_ref())
            {
                return Err(zbus::fdo::Error::Failed(format!(
                    "failed to pause enforcement: {error}"
                )));
            }
            let _ = reset_application_signatures(
                &self.application_upload_signature,
                &self.application_download_signature,
            );
            let enforcer = crate::firewall::enforcement::FirewallEnforcer::new(
                &self.traffic_control.nft_binary,
            );
            if let Err(error) = enforcer.clear() {
                return Err(zbus::fdo::Error::Failed(format!(
                    "failed to clear firewall while pausing enforcement: {error}"
                )));
            }
            self.firewall_counter_cache.reset();
            self.firewall_event_store.clear();
            *self.firewall_apply_report.lock().unwrap() = None;
            self.sync_firewall_bpf();
            return Ok(());
        }

        if !state.enforcement_paused {
            return Ok(());
        }

        if let Err(error) = restore_enforcement(
            &state,
            &self.application_enforcer,
            &self.traffic_control,
            self.bpf_download_backend.as_ref(),
            &self.application_upload_signature,
            &self.application_download_signature,
        ) {
            let cleanup_error =
                clear_enforcement(&self.traffic_control, self.bpf_download_backend.as_ref()).err();
            let _ = reset_application_signatures(
                &self.application_upload_signature,
                &self.application_download_signature,
            );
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
            let _ = reset_application_signatures(
                &self.application_upload_signature,
                &self.application_download_signature,
            );
            let error = match cleanup_error {
                Some(cleanup_error) => {
                    format!("{error}; additionally failed to roll back resume: {cleanup_error}")
                }
                None => error,
            };
            return Err(zbus::fdo::Error::Failed(error));
        }

        let firewall_enforcement_enabled = state.firewall_enforcement_enabled;
        drop(state);

        if firewall_enforcement_enabled {
            // Refresh hostname resolutions immediately so resumed rules
            // enforce current DNS answers.
            refresh_hostnames_and_reapply_firewall(
                &self.state,
                &self.application_cache,
                &self.traffic_control,
                &self.firewall_apply_report,
                &self.firewall_hostname_state,
            )
            .await;
            self.sync_firewall_bpf();
        }

        Ok(())
    }

    async fn set_rule(
        &self,
        rule_json: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_rule_change(&header).await?;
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
        authorize_rule_change(&header).await?;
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

    async fn get_firewall_rules(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        serde_json::to_string(&state.firewall_rules).map_err(|e| {
            zbus::fdo::Error::Failed(format!("failed to serialize firewall rules: {e}"))
        })
    }

    async fn set_firewall_rule(
        &self,
        rule_json: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_firewall_change(&header).await?;
        let res = self.persist_firewall_rule_json(rule_json).await?;
        self.reapply_firewall_if_enabled().await?;
        self.sync_firewall_bpf();
        Ok(res)
    }

    async fn remove_firewall_rule(
        &self,
        rule_id: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_firewall_change(&header).await?;
        let res = self.remove_persisted_firewall_rule(rule_id).await?;
        self.reapply_firewall_if_enabled().await?;
        self.sync_firewall_bpf();
        Ok(res)
    }

    async fn set_firewall_rule_enabled(
        &self,
        rule_id: String,
        enabled: bool,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_firewall_change(&header).await?;
        let res = self
            .set_persisted_firewall_rule_enabled(rule_id, enabled)
            .await?;
        self.reapply_firewall_if_enabled().await?;
        self.sync_firewall_bpf();
        Ok(res)
    }

    async fn set_firewall_enforcement_enabled(
        &self,
        enabled: bool,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_firewall_change(&header).await?;

        {
            let mut state = self.state.lock().await;
            state.firewall_enforcement_enabled = enabled;
            state.save().map_err(zbus::fdo::Error::Failed)?;
        }

        if enabled {
            // Resolve hostname rules first so newly enabled enforcement
            // reflects current DNS answers.
            refresh_hostnames_and_reapply_firewall(
                &self.state,
                &self.application_cache,
                &self.traffic_control,
                &self.firewall_apply_report,
                &self.firewall_hostname_state,
            )
            .await;
            self.sync_firewall_bpf();
        } else {
            // Clear
            let enforcer = crate::firewall::enforcement::FirewallEnforcer::new(
                &self.traffic_control.nft_binary,
            );
            if let Err(e) = enforcer.clear() {
                return Err(zbus::fdo::Error::Failed(format!(
                    "failed to clear firewall: {}",
                    e
                )));
            }

            {
                let mut report_guard = self.firewall_apply_report.lock().unwrap();
                *report_guard = None;
            }
            self.firewall_counter_cache.reset();
            self.firewall_event_store.clear();
            self.sync_firewall_bpf();
        }

        Ok(true)
    }

    async fn get_firewall_status(&self) -> Result<String, zbus::fdo::Error> {
        let (rules, enforcement_enabled, enforcement_paused, effective_backend) = {
            let state = self.state.lock().await;
            (
                state.firewall_rules.clone(),
                state.firewall_enforcement_enabled,
                state.enforcement_paused,
                effective_firewall_backend(state.firewall_backend_mode),
            )
        };

        let applications = self
            .application_cache
            .lock()
            .ok()
            .and_then(|cache| cache.applications().ok())
            .unwrap_or_default();

        let mut status = {
            let report_opt = self.firewall_apply_report.lock().unwrap().clone();
            let resolutions = self.firewall_hostname_state.snapshot();
            if enforcement_enabled {
                if let Some(report) = report_opt {
                    build_firewall_status(
                        true,
                        report.active,
                        report.rule_statuses,
                        report.setup_error,
                    )
                } else {
                    let (_plan, rule_statuses) =
                        crate::firewall::planner::plan_firewall_with_resolutions(
                            &rules,
                            &applications,
                            &resolutions,
                        );
                    let message = if enforcement_paused {
                        Some("Enforcement is paused".to_string())
                    } else {
                        Some("Firewall status not applied yet".to_string())
                    };
                    build_firewall_status(true, false, rule_statuses, message)
                }
            } else {
                let (_plan, rule_statuses) =
                    crate::firewall::planner::plan_firewall_with_resolutions(
                        &rules,
                        &applications,
                        &resolutions,
                    );
                build_firewall_status(false, false, rule_statuses, None)
            }
        };

        // ADR-12: in eBPF mode there is no nft apply report.  Connect hooks
        // are sufficient for L3/L4 rules, but hostname rules additionally
        // require the TC SNI egress classifier.
        if effective_backend == netcenter_core::FirewallBackendMode::Bpf {
            let (connect_hooks_attached, tc_hooks_attached) = self
                .firewall_bpf
                .lock()
                .map(|guard| {
                    guard
                        .as_ref()
                        .map(|enforcer| (true, enforcer.attached_interface().is_some()))
                        .unwrap_or((false, false))
                })
                .unwrap_or((false, false));
            let domain_hooks_required = crate::firewall::bpf_enforcer::domain_rules_active(&rules);
            apply_firewall_bpf_hook_status(
                &mut status,
                enforcement_enabled,
                enforcement_paused,
                domain_hooks_required,
                connect_hooks_attached,
                tc_hooks_attached,
            );
        }

        // Rate-limited live counter read; no `nft` process while inactive.
        if status.active {
            let enforcer = crate::firewall::enforcement::FirewallEnforcer::new(
                &self.traffic_control.nft_binary,
            );
            let events = self.firewall_counter_cache.refresh(&enforcer, true);
            self.firewall_event_store.push_batch(events);
        } else {
            self.firewall_counter_cache.reset();
        }
        let (counters_refreshed_at, rule_counters) = self.firewall_counter_cache.snapshot();
        status.counters_refreshed_at = counters_refreshed_at;
        status.rule_counters = rule_counters;
        status.backend = match effective_backend {
            netcenter_core::FirewallBackendMode::Bpf => "ebpf".to_string(),
            _ => "nftables".to_string(),
        };
        status.strict_targets = {
            let state = self.state.lock().await;
            state.firewall_strict_targets.iter().cloned().collect()
        };
        apply_event_activity(&mut status, &self.firewall_event_store.snapshot());

        serde_json::to_string(&status).map_err(|e| {
            zbus::fdo::Error::Failed(format!("failed to serialize firewall status: {e}"))
        })
    }

    async fn get_firewall_events(&self) -> Result<String, zbus::fdo::Error> {
        serde_json::to_string(&self.firewall_event_store.snapshot()).map_err(|e| {
            zbus::fdo::Error::Failed(format!("failed to serialize firewall events: {e}"))
        })
    }

    async fn clear_firewall_events(
        &self,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_firewall_change(&header).await?;
        self.firewall_event_store.clear();
        Ok(true)
    }

    async fn get_firewall_strict_targets(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        let targets: Vec<String> = state.firewall_strict_targets.iter().cloned().collect();
        serde_json::to_string(&targets).map_err(|e| {
            zbus::fdo::Error::Failed(format!("failed to serialize strict targets: {e}"))
        })
    }

    async fn get_firewall_backend_mode(&self) -> Result<String, zbus::fdo::Error> {
        let state = self.state.lock().await;
        Ok(state.firewall_backend_mode.to_string())
    }

    async fn set_firewall_backend_mode(
        &self,
        mode: String,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_firewall_change(&header).await?;
        let Some(mode) = netcenter_core::FirewallBackendMode::parse(&mode) else {
            return Err(zbus::fdo::Error::InvalidArgs(format!(
                "invalid firewall backend mode: {mode} (use auto, bpf or nftables)"
            )));
        };
        {
            let mut state = self.state.lock().await;
            state.firewall_backend_mode = mode;
            state.save().map_err(zbus::fdo::Error::Failed)?;
        }
        // Detach/attach the eBPF layer and reapply the nftables path for the
        // new backend.
        if let Ok(mut guard) = self.firewall_bpf.lock() {
            guard.take();
        }
        *self.firewall_apply_report.lock().unwrap() = None;
        // Switching to the eBPF layer leaves the nftables table behind —
        // clean it so doctor does not report a stale table.
        if effective_firewall_backend(mode) == netcenter_core::FirewallBackendMode::Bpf {
            let enforcer = crate::firewall::enforcement::FirewallEnforcer::new(
                &self.traffic_control.nft_binary,
            );
            if let Err(error) = enforcer.clear() {
                eprintln!("netcenterd: could not clear nftables firewall table: {error}");
            }
        }
        let (enabled, paused) = {
            let state = self.state.lock().await;
            (state.firewall_enforcement_enabled, state.enforcement_paused)
        };
        if enabled && !paused {
            self.reapply_firewall_if_enabled().await?;
            self.sync_firewall_bpf();
        }
        Ok(true)
    }

    async fn set_firewall_strict(
        &self,
        target_key: String,
        strict: bool,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, zbus::fdo::Error> {
        authorize_firewall_change(&header).await?;
        {
            let mut state = self.state.lock().await;
            if strict {
                state.firewall_strict_targets.insert(target_key.clone());
            } else {
                state.firewall_strict_targets.remove(&target_key);
            }
            state.save().map_err(zbus::fdo::Error::Failed)?;
        }
        self.sync_firewall_bpf();
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sampling::reconciliation::{
        application_download_signature_for_interface, application_upload_signature,
        apply_application_download_class_counters,
    };
    use crate::traffic_control::ApplicationDownloadClassCounter;
    use netcenter_core::{AppIdentity, ResolvedBackend, RuleState};
    use std::collections::{HashMap, HashSet};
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
                firewall_rules: Vec::new(),
                firewall_enforcement_enabled: false,
                firewall_rule_handles: HashMap::new(),
                firewall_handle_next: 0,
                firewall_strict_targets: HashSet::new(),
                firewall_backend_mode: netcenter_core::FirewallBackendMode::Auto,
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
                firewall_apply_report: Arc::new(std::sync::Mutex::new(None)),
                firewall_counter_cache: Arc::new(
                    crate::firewall::status::FirewallCounterCache::new(
                        std::time::Duration::from_secs(2),
                    ),
                ),
                firewall_event_store: Arc::new(
                    crate::firewall::events::FirewallEventStore::default(),
                ),
                firewall_bpf: Arc::new(std::sync::Mutex::new(None)),
                firewall_hostname_state: Arc::new(
                    crate::firewall::hostname_refresh::HostnameRefreshState::new(),
                ),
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
                firewall_rules: Vec::new(),
                firewall_enforcement_enabled: false,
                firewall_rule_handles: HashMap::new(),
                firewall_handle_next: 0,
                firewall_strict_targets: HashSet::new(),
                firewall_backend_mode: netcenter_core::FirewallBackendMode::Auto,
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
                firewall_apply_report: Arc::new(std::sync::Mutex::new(None)),
                firewall_counter_cache: Arc::new(
                    crate::firewall::status::FirewallCounterCache::new(
                        std::time::Duration::from_secs(2),
                    ),
                ),
                firewall_event_store: Arc::new(
                    crate::firewall::events::FirewallEventStore::default(),
                ),
                firewall_bpf: Arc::new(std::sync::Mutex::new(None)),
                firewall_hostname_state: Arc::new(
                    crate::firewall::hostname_refresh::HostnameRefreshState::new(),
                ),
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
            nft_binary: "false".to_string(),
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
            firewall_apply_report: Arc::new(std::sync::Mutex::new(None)),
            firewall_counter_cache: Arc::new(crate::firewall::status::FirewallCounterCache::new(
                std::time::Duration::from_secs(2),
            )),
            firewall_event_store: Arc::new(crate::firewall::events::FirewallEventStore::default()),
            firewall_bpf: Arc::new(std::sync::Mutex::new(None)),
            firewall_hostname_state: Arc::new(
                crate::firewall::hostname_refresh::HostnameRefreshState::new(),
            ),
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

        // 3. Gespeicherte App-Regeln ohne laufende Ziel-App erwarten keine
        // Kernel-Artefakte. Der Reconciler hält diese Regeln absichtlich aus
        // dem aktuellen Enforcement-Plan heraus.
        {
            let mut s = state.lock().await;
            let missing_app = AppIdentity::DesktopId(
                "io.github.netcenter.DiagnosticsMissingApplication".to_string(),
            );
            s.rules.extend([
                Rule {
                    id: "test-inactive-app-download".to_string(),
                    target: RuleTarget::Application(missing_app.clone()),
                    direction: Direction::Download,
                    limit: netcenter_core::LimitMode::Rate {
                        bytes_per_second: 1000,
                        burst_bytes: None,
                    },
                    priority: 100,
                    enabled: true,
                },
                Rule {
                    id: "test-inactive-app-upload".to_string(),
                    target: RuleTarget::Application(missing_app),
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
        assert_eq!(report.summary, netcenter_core::DiagnosticSeverity::Ok);
        assert!(report.findings.is_empty());
        {
            let mut s = state.lock().await;
            s.rules.clear();
        }

        // 4. Erwartetes IFB fehlt -> Error (when download rule is enabled)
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

        // 5. Auto-Fallback -> Warning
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

        // 6. Environment Override -> Info
        manager.download_backend_status.fallback_reason = None;
        {
            let _env_guard = crate::test_support::env_lock::lock();
            unsafe {
                std::env::set_var("NETCENTER_DOWNLOAD_BACKEND", "legacy");
            }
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
        {
            let _env_guard = crate::test_support::env_lock::lock();
            unsafe {
                std::env::remove_var("NETCENTER_DOWNLOAD_BACKEND");
            }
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

    #[tokio::test]
    async fn test_firewall_dbus_api() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-fw-dbus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);
        let state_path = temp_dir.join("state.json");

        let state = Arc::new(Mutex::new(DaemonState::load(state_path).unwrap()));
        // Deterministic backend: force nftables so the effective backend does
        // not depend on whether a firewall BPF object exists in the test env.
        state.lock().await.firewall_backend_mode = netcenter_core::FirewallBackendMode::Nftables;
        let tc = TrafficControl {
            tc_binary: "true".to_string(),
            ip_binary: "true".to_string(),
            nft_binary: "true".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir: temp_dir.join("bpf_pin"),
        };
        let manager = NetCenterManager {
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
            firewall_apply_report: Arc::new(std::sync::Mutex::new(None)),
            firewall_counter_cache: Arc::new(crate::firewall::status::FirewallCounterCache::new(
                std::time::Duration::from_secs(2),
            )),
            firewall_event_store: Arc::new(crate::firewall::events::FirewallEventStore::default()),
            firewall_bpf: Arc::new(std::sync::Mutex::new(None)),
            firewall_hostname_state: Arc::new(
                crate::firewall::hostname_refresh::HostnameRefreshState::new(),
            ),
        };

        // Create a dummy message to get a zbus::message::Header
        let msg = zbus::message::Message::method("/io/github/netcenter/NetCenter1", "GetVersion")
            .unwrap()
            .build(&())
            .unwrap();
        let header = msg.header().clone();

        // 1. GetFirewallStatus (Read-only, no auth check)
        let status_str = manager.get_firewall_status().await.unwrap();
        let status: netcenter_core::FirewallStatus = serde_json::from_str(&status_str).unwrap();
        assert!(status.enforcement_supported);
        assert!(!status.enforcement_enabled);
        assert!(!status.active);
        assert_eq!(status.backend, "nftables");
        assert!(status.message.is_none());

        // 1b. SetFirewallEnforcementEnabled should fail with AccessDenied because authorize_firewall_change will fail (missing sender in header)
        let enable_enforce_res = manager
            .set_firewall_enforcement_enabled(true, header.clone())
            .await;
        assert!(matches!(
            enable_enforce_res,
            Err(zbus::fdo::Error::AccessDenied(_))
        ));

        // 1c. Get status when enabled but no report yet
        {
            let mut state_guard = manager.state.lock().await;
            state_guard.firewall_enforcement_enabled = true;
        }
        let status_str = manager.get_firewall_status().await.unwrap();
        let status: netcenter_core::FirewallStatus = serde_json::from_str(&status_str).unwrap();
        assert!(status.enforcement_supported);
        assert!(status.enforcement_enabled);
        assert!(!status.active);
        assert_eq!(status.backend, "nftables");
        assert_eq!(
            status.message.as_deref(),
            Some("Firewall status not applied yet")
        );

        // 1d. Get status when enabled and successful report exists
        {
            let mut report_guard = manager.firewall_apply_report.lock().unwrap();
            *report_guard = Some(crate::firewall::enforcement::FirewallApplyReport {
                active: true,
                setup_error: None,
                rule_statuses: vec![],
            });
        }
        let status_str = manager.get_firewall_status().await.unwrap();
        let status: netcenter_core::FirewallStatus = serde_json::from_str(&status_str).unwrap();
        assert!(status.active);
        assert!(status.message.is_none());

        // Reset state
        {
            let mut state_guard = manager.state.lock().await;
            state_guard.firewall_enforcement_enabled = false;
        }
        {
            let mut report_guard = manager.firewall_apply_report.lock().unwrap();
            *report_guard = None;
        }

        // 2. SetFirewallRule should fail with AccessDenied because authorize_firewall_change will fail (missing sender in header)
        let rule = netcenter_core::FirewallRule {
            id: "fw-rule-1".to_string(),
            target: netcenter_core::FirewallTarget::Global,
            direction: netcenter_core::FirewallDirection::Outbound,
            action: netcenter_core::FirewallAction::Block,
            protocol: netcenter_core::FirewallProtocol::Tcp,
            endpoint: netcenter_core::FirewallEndpoint::Any,
            port: netcenter_core::FirewallPortSpec::Single(443),
            priority: 5,
            enabled: true,
            description: Some("Block outgoing HTTPS".to_string()),
        };
        let rule_json = serde_json::to_string(&rule).unwrap();
        let set_res = manager
            .set_firewall_rule(rule_json.clone(), header.clone())
            .await;
        assert!(matches!(set_res, Err(zbus::fdo::Error::AccessDenied(_))));

        // 3. RemoveFirewallRule should fail with AccessDenied
        let remove_res = manager
            .remove_firewall_rule("fw-rule-1".to_string(), header.clone())
            .await;
        assert!(matches!(remove_res, Err(zbus::fdo::Error::AccessDenied(_))));

        // 4. SetFirewallRuleEnabled should fail with AccessDenied
        let enable_res = manager
            .set_firewall_rule_enabled("fw-rule-1".to_string(), false, header.clone())
            .await;
        assert!(matches!(enable_res, Err(zbus::fdo::Error::AccessDenied(_))));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    fn firewall_test_rule(
        id: &str,
        action: netcenter_core::FirewallAction,
        enabled: bool,
    ) -> netcenter_core::FirewallRule {
        netcenter_core::FirewallRule {
            id: id.to_string(),
            target: netcenter_core::FirewallTarget::Global,
            direction: netcenter_core::FirewallDirection::Outbound,
            action,
            protocol: netcenter_core::FirewallProtocol::Tcp,
            endpoint: netcenter_core::FirewallEndpoint::Any,
            port: netcenter_core::FirewallPortSpec::Single(443),
            priority: 5,
            enabled,
            description: Some("test firewall rule".to_string()),
        }
    }

    fn firewall_test_manager(state_path: PathBuf) -> NetCenterManager {
        let bpf_pin_dir = state_path
            .parent()
            .map(|parent| parent.join("bpf_pin"))
            .unwrap_or_else(|| PathBuf::from("/tmp/netcenter-test-bpf-pin"));
        let state = Arc::new(Mutex::new(DaemonState::load(state_path).unwrap()));
        let tc = TrafficControl {
            tc_binary: "true".to_string(),
            ip_binary: "true".to_string(),
            nft_binary: "true".to_string(),
            bpf_download_enabled: false,
            bpf_pin_dir,
        };

        NetCenterManager {
            state,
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
            firewall_apply_report: Arc::new(std::sync::Mutex::new(None)),
            firewall_counter_cache: Arc::new(crate::firewall::status::FirewallCounterCache::new(
                std::time::Duration::from_secs(2),
            )),
            firewall_event_store: Arc::new(crate::firewall::events::FirewallEventStore::default()),
            firewall_bpf: Arc::new(std::sync::Mutex::new(None)),
            firewall_hostname_state: Arc::new(
                crate::firewall::hostname_refresh::HostnameRefreshState::new(),
            ),
        }
    }

    #[tokio::test]
    async fn test_firewall_persistence_helpers_without_enforcement() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-fw-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);
        let state_path = temp_dir.join("state.json");
        let manager = firewall_test_manager(state_path.clone());

        let rule = firewall_test_rule("fw-rule-1", netcenter_core::FirewallAction::Block, true);
        let rule_json = serde_json::to_string(&rule).unwrap();
        assert!(manager.persist_firewall_rule_json(rule_json).await.unwrap());

        let reloaded = DaemonState::load(state_path.clone()).unwrap();
        assert_eq!(reloaded.firewall_rules, vec![rule.clone()]);

        let second_rule =
            firewall_test_rule("fw-rule-2", netcenter_core::FirewallAction::Block, true);
        let second_rule_json = serde_json::to_string(&second_rule).unwrap();
        assert!(
            manager
                .persist_firewall_rule_json(second_rule_json)
                .await
                .unwrap()
        );

        let replacement =
            firewall_test_rule("fw-rule-1", netcenter_core::FirewallAction::Allow, true);
        let replacement_json = serde_json::to_string(&replacement).unwrap();
        assert!(
            manager
                .persist_firewall_rule_json(replacement_json)
                .await
                .unwrap()
        );

        let reloaded = DaemonState::load(state_path.clone()).unwrap();
        assert_eq!(reloaded.firewall_rules.len(), 2);
        assert_eq!(reloaded.firewall_rules[0].id, "fw-rule-1");
        assert_eq!(reloaded.firewall_rules[1].id, "fw-rule-2");
        assert_eq!(
            reloaded.firewall_rules[0].action,
            netcenter_core::FirewallAction::Allow
        );

        assert!(
            manager
                .set_persisted_firewall_rule_enabled("fw-rule-1".to_string(), false)
                .await
                .unwrap()
        );
        assert!(
            !manager
                .set_persisted_firewall_rule_enabled("missing-rule".to_string(), false)
                .await
                .unwrap()
        );

        let status_json = manager.get_firewall_status().await.unwrap();
        let status: netcenter_core::FirewallStatus = serde_json::from_str(&status_json).unwrap();
        let fw_rule_1_status = status
            .rule_statuses
            .iter()
            .find(|status| status.rule_id == "fw-rule-1")
            .unwrap();
        assert_eq!(
            fw_rule_1_status.state,
            netcenter_core::FirewallRuleState::Inactive
        );

        assert!(
            manager
                .set_persisted_firewall_rule_enabled("fw-rule-1".to_string(), true)
                .await
                .unwrap()
        );
        let status_json = manager.get_firewall_status().await.unwrap();
        let status: netcenter_core::FirewallStatus = serde_json::from_str(&status_json).unwrap();
        let fw_rule_1_status = status
            .rule_statuses
            .iter()
            .find(|status| status.rule_id == "fw-rule-1")
            .unwrap();
        assert_eq!(
            fw_rule_1_status.state,
            netcenter_core::FirewallRuleState::Active
        );

        let mut invalid_rule =
            firewall_test_rule("fw-invalid", netcenter_core::FirewallAction::Block, true);
        invalid_rule.port = netcenter_core::FirewallPortSpec::Single(0);
        let invalid_rule_json = serde_json::to_string(&invalid_rule).unwrap();
        let invalid_rule_result = manager.persist_firewall_rule_json(invalid_rule_json).await;
        assert!(matches!(
            invalid_rule_result,
            Err(zbus::fdo::Error::InvalidArgs(_))
        ));

        let invalid_json_result = manager.persist_firewall_rule_json("{".to_string()).await;
        assert!(matches!(
            invalid_json_result,
            Err(zbus::fdo::Error::InvalidArgs(_))
        ));

        assert!(
            manager
                .remove_persisted_firewall_rule("fw-rule-1".to_string())
                .await
                .unwrap()
        );
        assert!(
            !manager
                .remove_persisted_firewall_rule("fw-rule-1".to_string())
                .await
                .unwrap()
        );
        let reloaded = DaemonState::load(state_path).unwrap();
        assert_eq!(reloaded.firewall_rules.len(), 1);
        assert_eq!(reloaded.firewall_rules[0].id, "fw-rule-2");

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    fn write_fake_nft(temp_dir: &std::path::Path, log_file: &std::path::Path) -> String {
        let fake_nft = temp_dir.join("fake-nft");
        std::fs::write(
            &fake_nft,
            format!(
                "#!/bin/sh\nprintf 'nft %s\\n' \"$*\" >> '{}'\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&fake_nft).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_nft, perms).unwrap();
        fake_nft.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn test_startup_restores_firewall_when_enabled() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-fw-startup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);
        let state_path = temp_dir.join("state.json");

        {
            let mut state = DaemonState::load(state_path.clone()).unwrap();
            state.firewall_enforcement_enabled = true;
            state.firewall_rules = vec![netcenter_core::FirewallRule {
                id: "fw-rule-1".to_string(),
                target: netcenter_core::FirewallTarget::Global,
                direction: netcenter_core::FirewallDirection::Outbound,
                action: netcenter_core::FirewallAction::Block,
                protocol: netcenter_core::FirewallProtocol::Tcp,
                endpoint: netcenter_core::FirewallEndpoint::Any,
                port: netcenter_core::FirewallPortSpec::Single(443),
                priority: 5,
                enabled: true,
                description: Some("Block outgoing HTTPS".to_string()),
            }];
            state.save().unwrap();
        }

        let state = Arc::new(Mutex::new(DaemonState::load(state_path.clone()).unwrap()));
        let nft_args = temp_dir.join("nft-args");
        let nft_path = write_fake_nft(&temp_dir, &nft_args);

        let firewall_apply_report = Arc::new(std::sync::Mutex::new(None));
        {
            let state_guard = state.lock().await;
            if state_guard.firewall_enforcement_enabled {
                let (plan, planned_statuses) =
                    crate::firewall::planner::plan_firewall(&state_guard.firewall_rules, &[]);
                let enforcer = crate::firewall::enforcement::FirewallEnforcer::new(&nft_path);
                let report = enforcer.apply_plan(&plan, &planned_statuses);
                *firewall_apply_report.lock().unwrap() = Some(report);
            }
        }

        let report = firewall_apply_report.lock().unwrap().clone().unwrap();
        assert!(report.active);
        assert_eq!(
            report.rule_statuses[0].state,
            netcenter_core::FirewallRuleState::Active
        );

        let nft_log = std::fs::read_to_string(&nft_args).unwrap();
        assert!(nft_log.contains("add table inet netcenter_firewall"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_firewall_reapply_respects_paused_enforcement() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-test-fw-paused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let _ = std::fs::create_dir_all(&temp_dir);
        let state_path = temp_dir.join("state.json");
        let nft_args = temp_dir.join("nft-args");
        let nft_path = write_fake_nft(&temp_dir, &nft_args);
        let mut manager = firewall_test_manager(state_path);
        manager.traffic_control.nft_binary = nft_path;

        {
            let mut state = manager.state.lock().await;
            state.enforcement_paused = true;
            state.firewall_enforcement_enabled = true;
            state.firewall_rules = vec![firewall_test_rule(
                "fw-paused",
                netcenter_core::FirewallAction::Block,
                true,
            )];
        }
        {
            let mut report = manager.firewall_apply_report.lock().unwrap();
            *report = Some(crate::firewall::enforcement::FirewallApplyReport {
                active: true,
                setup_error: None,
                rule_statuses: Vec::new(),
            });
        }

        manager.reapply_firewall_if_enabled().await.unwrap();

        assert!(
            manager.firewall_apply_report.lock().unwrap().is_none(),
            "paused reapply should clear stale firewall apply report"
        );
        assert!(
            !nft_args.exists(),
            "paused reapply must not execute nft commands"
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}

#[cfg(test)]
mod m5_tests {
    use super::*;
    use netcenter_core::FirewallBackendMode;

    #[test]
    fn bpf_status_requires_tc_hooks_for_domain_rules() {
        let rule_status = netcenter_core::FirewallRuleStatus {
            rule_id: "domain-rule".to_string(),
            state: netcenter_core::FirewallRuleState::Pending,
            message: None,
        };
        let mut status = build_firewall_status(true, false, vec![rule_status], None);

        apply_firewall_bpf_hook_status(&mut status, true, false, true, true, false);
        assert!(!status.active);
        assert!(status.message.as_deref().unwrap().contains("domain hooks"));
        assert_eq!(
            status.rule_statuses[0].state,
            netcenter_core::FirewallRuleState::Pending
        );

        apply_firewall_bpf_hook_status(&mut status, true, false, true, true, true);
        assert!(status.active);
        assert!(status.message.is_none());
        assert_eq!(
            status.rule_statuses[0].state,
            netcenter_core::FirewallRuleState::Armed
        );
    }

    #[test]
    fn parses_backend_modes() {
        assert_eq!(
            FirewallBackendMode::parse("auto"),
            Some(FirewallBackendMode::Auto)
        );
        assert_eq!(
            FirewallBackendMode::parse("BPF"),
            Some(FirewallBackendMode::Bpf)
        );
        assert_eq!(
            FirewallBackendMode::parse("nft"),
            Some(FirewallBackendMode::Nftables)
        );
        assert_eq!(FirewallBackendMode::parse("bogus"), None);
    }

    #[test]
    fn auto_falls_back_to_nftables_without_object() {
        // The test environment has no firewall object at the default paths
        // unless one was built; both outcomes are valid, but the result must
        // be a concrete backend, never Auto.
        let effective = effective_firewall_backend(FirewallBackendMode::Auto);
        assert_ne!(effective, FirewallBackendMode::Auto);
        assert_eq!(
            effective_firewall_backend(FirewallBackendMode::Nftables),
            FirewallBackendMode::Nftables
        );
        assert_eq!(
            effective_firewall_backend(FirewallBackendMode::Bpf),
            FirewallBackendMode::Bpf
        );
    }

    #[tokio::test]
    async fn nftables_backend_gate_distinguishes_explicit_modes() {
        let temp_dir =
            std::env::temp_dir().join(format!("netcenter-m5-backend-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        std::fs::create_dir_all(&temp_dir).unwrap();
        let state = Arc::new(Mutex::new(
            DaemonState::load(temp_dir.join("state.json")).unwrap(),
        ));
        {
            let mut state_guard = state.lock().await;
            state_guard.firewall_backend_mode = FirewallBackendMode::Bpf;
            state_guard.firewall_enforcement_enabled = true;
        }
        assert!(!uses_nftables_firewall_backend(&state).await);
        {
            let mut state_guard = state.lock().await;
            state_guard.firewall_backend_mode = FirewallBackendMode::Nftables;
        }
        assert!(uses_nftables_firewall_backend(&state).await);
        std::fs::remove_dir_all(&temp_dir).ok();
    }
}
