mod application_enforcement;
mod applications;
mod bpf_backend;
mod cgroup_match;
mod daemon;
mod dbus;
mod firewall;
mod sampling;
mod service;
mod startup_reconciliation;
mod state;
mod telemetry;
#[cfg(test)]
mod test_support;
mod traffic_control;

use crate::application_enforcement::CgroupApplicationEnforcer;
use crate::applications::collect_application_state;
use crate::daemon::{
    ApplicationSnapshotCache, NetCenterManager, spawn_application_snapshot_sampler,
};
use crate::sampling::reconciliation::{
    application_download_signature, application_upload_signature, clear_enforcement,
    sync_application_download_bpf,
};
use crate::state::{DaemonState, state_path};
use crate::telemetry::ApplicationTrafficSampler;
use crate::traffic_control::{TrafficControl, default_interface, reapply_persisted_rules};
use netcenter_core::{Direction, RuleTarget};
use std::sync::Arc;
use tokio::sync::Mutex;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "netcenterd must run as root. Install the development D-Bus policy and \
             start the daemon with sudo. See the Development section in README.md."
                .into(),
        );
    }

    let state = Arc::new(Mutex::new(DaemonState::load(state_path())?));

    let env_override_active = std::env::var("NETCENTER_DOWNLOAD_BACKEND").is_ok()
        || std::env::var("NETCENTER_EXPERIMENTAL_BPF_DOWNLOAD").is_ok();

    let env_mode = if env_override_active {
        Some(
            match netcenter_core::DownloadBackendMode::from_environment() {
                Ok(mode) => mode,
                Err(error) => {
                    eprintln!("netcenterd: {error}");
                    return Err(error.into());
                }
            },
        )
    } else {
        None
    };

    let startup_effective_mode = {
        let state_guard = state.lock().await;
        if env_override_active {
            env_mode.unwrap()
        } else {
            state_guard.download_backend_mode
        }
    };

    let bpf_backend = bpf_backend::BpfBackend::from_environment();
    let (bpf_download_backend, mut download_backend_status) =
        match bpf_backend::initialize_download_backend(startup_effective_mode, &bpf_backend, || {
            default_interface().map_err(|e| e.to_string())
        }) {
            Ok(res) => res,
            Err(error) => {
                return Err(error.into());
            }
        };

    {
        let state_guard = state.lock().await;
        download_backend_status.restart_required =
            state_guard.download_backend_mode != startup_effective_mode;
        download_backend_status.environment_override_active = env_override_active;
    }

    let mut traffic_control = TrafficControl::from_environment();
    traffic_control.set_bpf_download_enabled(
        download_backend_status.resolved_backend == netcenter_core::ResolvedBackend::Ebpf,
    );

    let reconciliation_report = startup_reconciliation::clean_stale_runtime_artifacts(
        &traffic_control,
        &default_interface()?,
    );

    let application_enforcer = CgroupApplicationEnforcer;
    let application_cache = Arc::new(std::sync::Mutex::new(ApplicationSnapshotCache::default()));
    let telemetry = Arc::new(std::sync::Mutex::new(ApplicationTrafficSampler::default()));
    let mut initial_application_upload_signature = None;
    let mut initial_application_download_signature = None;
    {
        let state_guard = state.lock().await;
        if state_guard.enforcement_paused {
            clear_enforcement(&traffic_control, bpf_download_backend.as_ref())?;
            initial_application_upload_signature = Some(Vec::new());
            initial_application_download_signature = Some(application_download_signature(&[]));

            let collected = collect_application_state(&state_guard.rules, &application_enforcer)?;
            let mut initial_applications = collected.applications.clone();
            if let Ok(mut telemetry) = telemetry.lock() {
                telemetry.enrich(&mut initial_applications);
            }
            if let Ok(mut cache) = application_cache.lock() {
                cache.store_success(initial_applications);
            }
        } else {
            reapply_persisted_rules(&state_guard, &traffic_control)?;
            let collected = collect_application_state(&state_guard.rules, &application_enforcer)?;
            let application_upload_plan =
                application_enforcer.upload_plan(&collected.applications, &state_guard.rules);
            if !application_upload_plan.entries.is_empty() {
                match traffic_control.apply_application_upload(&application_upload_plan) {
                    Ok(result) => {
                        initial_application_upload_signature = Some(application_upload_signature(
                            &application_upload_plan.entries,
                        ));
                        println!(
                            "netcenterd: restored application upload limits on {}",
                            result.interface
                        );
                    }
                    Err(error) => {
                        eprintln!(
                            "netcenterd: could not restore application upload limits: {error}"
                        );
                    }
                }
            } else {
                match traffic_control.clear_application_upload() {
                    Ok(_) => initial_application_upload_signature = Some(Vec::new()),
                    Err(error) => {
                        eprintln!(
                            "netcenterd: could not clear stale application upload limits: {error}"
                        );
                    }
                }
            }

            let application_download_plan = application_enforcer.download_plan(
                &collected.applications,
                &collected.download_flows,
                &state_guard.rules,
            );
            let global_download_limit = state_guard
                .rules
                .iter()
                .find(|rule| {
                    rule.enabled
                        && matches!(rule.target, RuleTarget::Global)
                        && rule.direction == Direction::Download
                })
                .and_then(|rule| match rule.limit {
                    netcenter_core::LimitMode::Rate {
                        bytes_per_second, ..
                    } => Some(bytes_per_second),
                    netcenter_core::LimitMode::Unlimited => None,
                });
            if !application_download_plan.entries.is_empty() {
                match traffic_control
                    .apply_application_download(&application_download_plan, global_download_limit)
                {
                    Ok(result) => {
                        if let Err(error) = sync_application_download_bpf(
                            bpf_download_backend.as_ref(),
                            &application_download_plan.entries,
                        ) {
                            eprintln!(
                                "netcenterd: could not restore application download eBPF marks: {error}"
                            );
                        }
                        initial_application_download_signature = Some(
                            application_download_signature(&application_download_plan.entries),
                        );
                        println!(
                            "netcenterd: restored/applied application download limits on {}",
                            result.interface
                        );
                    }
                    Err(error) => {
                        eprintln!(
                            "netcenterd: could not restore application download limits: {error}"
                        );
                    }
                }
            } else if global_download_limit.is_none() {
                match traffic_control.clear_application_download() {
                    Ok(_) => {
                        if let Err(error) =
                            sync_application_download_bpf(bpf_download_backend.as_ref(), &[])
                        {
                            eprintln!(
                                "netcenterd: could not clear application download eBPF marks: {error}"
                            );
                        }
                        initial_application_download_signature =
                            Some(application_download_signature(&[]));
                    }
                    Err(error) => {
                        eprintln!(
                            "netcenterd: could not clear stale application download limits: {error}"
                        );
                    }
                }
            }

            let mut initial_applications = collected.applications.clone();
            if let Ok(mut telemetry) = telemetry.lock() {
                telemetry.enrich(&mut initial_applications);
            }
            if let Ok(mut cache) = application_cache.lock() {
                cache.store_success(initial_applications);
            }
        }
    }

    reconciliation_report.print_summary();

    let application_upload_signature =
        Arc::new(std::sync::Mutex::new(initial_application_upload_signature));
    let application_download_signature = Arc::new(std::sync::Mutex::new(
        initial_application_download_signature,
    ));
    let firewall_apply_report = Arc::new(std::sync::Mutex::new(None));
    let firewall_counter_cache = Arc::new(firewall::status::FirewallCounterCache::new(
        daemon::FIREWALL_COUNTER_MIN_INTERVAL,
    ));
    let firewall_event_store = Arc::new(firewall::events::FirewallEventStore::default());
    let firewall_hostname_state = Arc::new(firewall::hostname_refresh::HostnameRefreshState::new());
    {
        let state_guard = state.lock().await;
        let uses_nft =
            daemon::uses_nftables_firewall_backend_mode(state_guard.firewall_backend_mode);
        if state_guard.firewall_enforcement_enabled && !state_guard.enforcement_paused {
            // Resolve hostname rules once at startup so they can be enforced
            // (nftables backend only — the eBPF layer needs no userspace DNS).
            let hostnames =
                firewall::hostname_refresh::collect_hostname_rules(&state_guard.firewall_rules);
            if uses_nft && !hostnames.is_empty() {
                let hostname_state = firewall_hostname_state.clone();
                let resolved = tokio::task::spawn_blocking(move || {
                    firewall::hostname_refresh::refresh_hostname_resolutions(
                        &hostnames,
                        &hostname_state,
                        &firewall::planner::SystemHostnameResolver,
                    )
                })
                .await
                .unwrap_or_default();
                println!(
                    "netcenterd: firewall hostname resolution at startup: {} ok, {} failed",
                    resolved.resolved, resolved.failed
                );
            }
            if uses_nft {
                let resolutions = firewall_hostname_state.snapshot();
                let (plan, planned_statuses) = firewall::planner::plan_firewall_with_resolutions(
                    &state_guard.firewall_rules,
                    &[],
                    &resolutions,
                );
                let enforcer =
                    firewall::enforcement::FirewallEnforcer::new(&traffic_control.nft_binary);
                let report = enforcer.apply_plan(&plan, &planned_statuses);
                *firewall_apply_report.lock().unwrap() = Some(report);
                println!("netcenterd: restored firewall rules at startup");
            }
        }
    }

    let _application_snapshot_sampler = spawn_application_snapshot_sampler(
        state.clone(),
        traffic_control.clone(),
        bpf_download_backend.clone(),
        application_upload_signature.clone(),
        application_download_signature.clone(),
        application_cache.clone(),
        telemetry,
    );

    // The DNS-based hostname refresh only belongs to the nftables backend
    // (ADR-12): the eBPF layer learns domains via DNS snooping / SNI.
    let _firewall_hostname_refresh_loop = daemon::spawn_firewall_hostname_refresh_loop(
        state.clone(),
        application_cache.clone(),
        traffic_control.clone(),
        firewall_apply_report.clone(),
        firewall_hostname_state.clone(),
    );

    let _firewall_event_sampler = daemon::spawn_firewall_event_sampler(
        state.clone(),
        traffic_control.clone(),
        firewall_counter_cache.clone(),
        firewall_event_store.clone(),
    );

    let firewall_bpf_slot: Arc<
        std::sync::Mutex<Option<firewall::bpf_enforcer::FirewallBpfEnforcer>>,
    > = Arc::new(std::sync::Mutex::new(None));

    let _firewall_bpf_sync_loop = daemon::spawn_firewall_bpf_sync_loop(
        state.clone(),
        application_cache.clone(),
        firewall_hostname_state.clone(),
        firewall_bpf_slot.clone(),
        firewall_event_store.clone(),
    );

    let manager = NetCenterManager {
        state,
        application_enforcer,
        application_upload_signature,
        application_download_signature,
        application_cache,
        traffic_control,
        bpf_download_backend,
        download_backend_status,
        startup_effective_mode,
        firewall_apply_report,
        firewall_counter_cache: firewall_counter_cache.clone(),
        firewall_event_store,
        firewall_hostname_state,
        firewall_bpf: firewall_bpf_slot,
    };
    manager.sync_firewall_bpf();
    let _connection = zbus::connection::Builder::system()?
        .name("io.github.netcenter.NetCenter1")?
        .serve_at("/io/github/netcenter/NetCenter1", manager)?
        .build()
        .await?;

    println!("netcenterd: registered D-Bus interface on the system bus");
    std::future::pending::<()>().await;
    Ok(())
}
