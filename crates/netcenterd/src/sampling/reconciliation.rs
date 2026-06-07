use crate::application_enforcement::{
    ApplicationDownloadPlan, ApplicationDownloadPlanEntry, ApplicationUploadPlanEntry,
    CgroupApplicationEnforcer,
};
use crate::bpf_backend::{BpfBackend, BpfCgroupMarkEntry};
use crate::startup_reconciliation::clean_stale_runtime_artifacts;
use crate::traffic_control::{
    ApplicationDownloadClassCounter, TrafficControl, application_download_cgroup_marks,
    default_interface,
};
use netcenter_core::{ApplicationSnapshot, Direction, Rule, RuleTarget};
use std::collections::BTreeMap;
use std::sync::Arc;

pub(crate) type ApplicationUploadSignatureCache =
    Arc<std::sync::Mutex<Option<Vec<ApplicationUploadPlanEntry>>>>;
pub(crate) type ApplicationDownloadSignatureCache =
    Arc<std::sync::Mutex<Option<ApplicationDownloadSignature>>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApplicationDownloadSignature {
    pub(crate) interface: Option<String>,
    pub(crate) entries: Vec<ApplicationDownloadPlanEntry>,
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

pub(crate) fn application_download_signature_for_interface(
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

pub(crate) fn application_download_signature(
    entries: &[ApplicationDownloadPlanEntry],
) -> ApplicationDownloadSignature {
    application_download_signature_for_interface(entries, default_interface().ok())
}

pub(crate) fn stale_application_download_interface(
    previous: Option<&ApplicationDownloadSignature>,
    current: &ApplicationDownloadSignature,
) -> Option<String> {
    previous
        .and_then(|signature| signature.interface.as_ref())
        .filter(|interface| Some(interface.as_str()) != current.interface.as_deref())
        .cloned()
}

pub(crate) fn application_download_bpf_marks_changed(
    previous: Option<&ApplicationDownloadSignature>,
    entries: &[ApplicationDownloadPlanEntry],
) -> Result<bool, String> {
    let current_marks = application_download_cgroup_marks(entries)?;
    let Some(previous) = previous else {
        return Ok(true);
    };
    Ok(application_download_cgroup_marks(&previous.entries)? != current_marks)
}

pub(crate) fn retire_stale_application_download_redirect(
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

pub(crate) fn active_global_limit(
    rules: &[netcenter_core::Rule],
    direction: Direction,
) -> Option<u64> {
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

pub(crate) fn store_application_upload_signature(
    cache: &ApplicationUploadSignatureCache,
    entries: &[ApplicationUploadPlanEntry],
) -> Result<(), String> {
    let mut cached_signature = cache
        .lock()
        .map_err(|_| "application upload signature lock poisoned".to_string())?;
    *cached_signature = Some(application_upload_signature(entries));
    Ok(())
}

pub(crate) fn store_application_download_signature(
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

pub(crate) fn reconcile_application_upload(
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

pub(crate) fn reconcile_application_download(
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

pub(crate) fn enrich_application_download_class_telemetry(
    traffic_control: &TrafficControl,
    entries: &[ApplicationDownloadPlanEntry],
    applications: &mut [ApplicationSnapshot],
) -> Result<(), String> {
    let counters = traffic_control.application_download_class_counters(entries)?;
    apply_application_download_class_counters(applications, &counters);
    Ok(())
}

pub(crate) fn apply_application_download_class_counters(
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
