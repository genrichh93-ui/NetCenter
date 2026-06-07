use crate::application_enforcement::CgroupApplicationEnforcer;
use crate::applications::collect_application_state;
use crate::sampling::reconciliation::{
    ApplicationDownloadSignatureCache, ApplicationUploadSignatureCache,
    retire_stale_application_download_redirect, store_application_download_signature,
    store_application_upload_signature, sync_application_download_bpf,
};
use crate::state::DaemonState;
use crate::traffic_control::{TrafficControl, reapply_persisted_rules};
use netcenter_core::Direction;

use crate::bpf_backend::BpfBackend;

pub(crate) fn reset_application_signatures(
    upload_sig: &ApplicationUploadSignatureCache,
    download_sig: &ApplicationDownloadSignatureCache,
) -> Result<(), String> {
    *upload_sig
        .lock()
        .map_err(|_| "application upload signature lock poisoned".to_string())? = None;
    *download_sig
        .lock()
        .map_err(|_| "application download signature lock poisoned".to_string())? = None;
    Ok(())
}

fn has_active_global_rule(rules: &[netcenter_core::Rule], direction: Direction) -> bool {
    rules.iter().any(|rule| {
        rule.enabled
            && matches!(rule.target, netcenter_core::RuleTarget::Global)
            && rule.direction == direction
    })
}

fn active_global_limit(rules: &[netcenter_core::Rule], direction: Direction) -> Option<u64> {
    rules
        .iter()
        .find(|rule| {
            rule.enabled
                && matches!(rule.target, netcenter_core::RuleTarget::Global)
                && rule.direction == direction
        })
        .and_then(|rule| match rule.limit {
            netcenter_core::LimitMode::Rate {
                bytes_per_second, ..
            } => Some(bytes_per_second),
            netcenter_core::LimitMode::Unlimited => None,
        })
}

pub(crate) fn restore_enforcement(
    state: &DaemonState,
    enforcer: &CgroupApplicationEnforcer,
    traffic_control: &TrafficControl,
    bpf_download_backend: Option<&BpfBackend>,
    upload_sig: &ApplicationUploadSignatureCache,
    download_sig: &ApplicationDownloadSignatureCache,
) -> Result<(), String> {
    let collected = collect_application_state(&state.rules, enforcer)?;
    let upload_plan = enforcer.upload_plan(&collected.applications, &state.rules);
    let download_plan = enforcer.download_plan(
        &collected.applications,
        &collected.download_flows,
        &state.rules,
    );

    if !upload_plan.entries.is_empty() && has_active_global_rule(&state.rules, Direction::Upload) {
        return Err(
            "application upload limits cannot be enabled while a global upload limit is active"
                .to_string(),
        );
    }

    reapply_persisted_rules(state, traffic_control)?;

    if upload_plan.entries.is_empty() {
        traffic_control.clear_application_upload()?;
    } else {
        traffic_control.apply_application_upload(&upload_plan)?;
    }
    store_application_upload_signature(upload_sig, &upload_plan.entries)?;

    let global_download_limit = active_global_limit(&state.rules, Direction::Download);
    if download_plan.entries.is_empty() {
        match global_download_limit {
            Some(limit) => traffic_control.apply_global_download(limit).map(|_| ())?,
            None => traffic_control.clear_application_download().map(|_| ())?,
        }
    } else {
        traffic_control.apply_application_download(&download_plan, global_download_limit)?;
    }
    sync_application_download_bpf(bpf_download_backend, &download_plan.entries)?;
    let stale_interface =
        store_application_download_signature(download_sig, &download_plan.entries)?;
    retire_stale_application_download_redirect(traffic_control, stale_interface);
    Ok(())
}
