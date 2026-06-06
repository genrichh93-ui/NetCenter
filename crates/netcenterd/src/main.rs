mod application_enforcement;
mod applications;
mod bpf_backend;
mod daemon;
mod state;
mod telemetry;
mod traffic_control;

use crate::application_enforcement::CgroupApplicationEnforcer;
use crate::applications::collect_application_state;
use crate::daemon::{
    ApplicationSnapshotCache, NetCenterManager, application_download_signature,
    application_upload_signature, spawn_application_snapshot_sampler,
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
    let traffic_control = TrafficControl::from_environment();
    let bpf_download_backend = if bpf_backend::experimental_bpf_download_enabled() {
        let bpf_backend = bpf_backend::BpfBackend::from_environment();
        match bpf_backend.ensure_loaded() {
            Ok(report) if report.loaded => {
                println!(
                    "netcenterd: loaded experimental eBPF download backend from {} into {}",
                    report.object_path.display(),
                    report.pin_dir.display()
                );
            }
            Ok(report) => {
                println!(
                    "netcenterd: experimental eBPF download backend already pinned at {}",
                    report.pin_dir.display()
                );
            }
            Err(error) => {
                let err_msg = format!("could not load experimental eBPF download backend: {error}");
                eprintln!("netcenterd: {err_msg}");
                return Err(err_msg.into());
            }
        }
        let interface = default_interface().map_err(|error| {
            let err_msg = format!("could not determine default interface: {error}");
            eprintln!("netcenterd: {err_msg}");
            err_msg
        })?;
        match bpf_backend.ensure_attached(&interface) {
            Ok(report) => {
                println!(
                    "netcenterd: prepared experimental eBPF download backend on {} and {}",
                    report.cgroup_root.display(),
                    report.interface
                );
                if report.stale_cgroup_detached > 0 {
                    println!(
                        "netcenterd: detached {} stale application download cgroup program(s)",
                        report.stale_cgroup_detached
                    );
                }
                if report.legacy_tcx_detached {
                    println!(
                        "netcenterd: detached legacy experimental eBPF TCX ingress hook from {}",
                        report.interface
                    );
                }
                println!("netcenterd: loaded/prepared experimental eBPF download backend");
                Some(bpf_backend)
            }
            Err(error) => {
                let err_msg =
                    format!("could not attach experimental eBPF download backend: {error}");
                eprintln!("netcenterd: {err_msg}");
                return Err(err_msg.into());
            }
        }
    } else {
        None
    };
    let application_enforcer = CgroupApplicationEnforcer;
    let application_cache = Arc::new(std::sync::Mutex::new(ApplicationSnapshotCache::default()));
    let telemetry = Arc::new(std::sync::Mutex::new(ApplicationTrafficSampler::default()));
    let mut initial_application_upload_signature = None;
    let mut initial_application_download_signature = None;
    {
        let state_guard = state.lock().await;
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
                    eprintln!("netcenterd: could not restore application upload limits: {error}");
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
                    initial_application_download_signature = Some(application_download_signature(
                        &application_download_plan.entries,
                    ));
                    println!(
                        "netcenterd: restored/applied application download limits on {}",
                        result.interface
                    );
                }
                Err(error) => {
                    eprintln!("netcenterd: could not restore application download limits: {error}");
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

    let application_upload_signature =
        Arc::new(std::sync::Mutex::new(initial_application_upload_signature));
    let application_download_signature = Arc::new(std::sync::Mutex::new(
        initial_application_download_signature,
    ));
    let _application_snapshot_sampler = spawn_application_snapshot_sampler(
        state.clone(),
        traffic_control.clone(),
        bpf_download_backend.clone(),
        application_upload_signature.clone(),
        application_download_signature.clone(),
        application_cache.clone(),
        telemetry,
    );

    let manager = NetCenterManager {
        state,
        application_enforcer,
        application_upload_signature,
        application_download_signature,
        application_cache,
        traffic_control,
        bpf_download_backend,
    };
    let _connection = zbus::connection::Builder::system()?
        .name("io.github.netcenter.NetCenter1")?
        .serve_at("/io/github/netcenter/NetCenter1", manager)?
        .build()
        .await?;

    println!("netcenterd: registered D-Bus interface on the system bus");
    std::future::pending::<()>().await;
    Ok(())
}
