use crate::client::operations;
use netcenter_core::AppIdentity;
use std::sync::mpsc;
use std::time::Duration;

pub(crate) use crate::client::snapshot::ServiceSnapshot;
pub(crate) use crate::config::{ExitAction, UiConfig};

pub(crate) enum UiMessage {
    Snapshot(Box<Result<ServiceSnapshot, String>>),
    Mutation(Result<String, String>),
    ExitPauseFinished(Result<(), String>),
    BackendModeSaved(Result<(), String>),
    BackendRestartRequested(Result<(), String>),
    DiagnosticsResult(Result<String, String>),
    CleanupResult(Result<String, String>),
    FirewallMutation(Result<String, String>),
}

pub(crate) fn request_snapshot(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Snapshot(Box::new(
            runtime.block_on(crate::client::snapshot::fetch_snapshot()),
        ))
    });
}

pub(crate) fn save_firewall_rule(
    sender: mpsc::Sender<UiMessage>,
    rule: netcenter_core::FirewallRule,
) {
    run_async_firewall(sender, move |runtime| {
        UiMessage::FirewallMutation(runtime.block_on(operations::save_firewall_rule(rule)))
    });
}

pub(crate) fn remove_firewall_rule(sender: mpsc::Sender<UiMessage>, rule_id: String) {
    run_async_firewall(sender, move |runtime| {
        UiMessage::FirewallMutation(runtime.block_on(operations::remove_firewall_rule(rule_id)))
    });
}

pub(crate) fn set_firewall_rule_enabled(
    sender: mpsc::Sender<UiMessage>,
    rule_id: String,
    enabled: bool,
) {
    run_async_firewall(sender, move |runtime| {
        UiMessage::FirewallMutation(
            runtime.block_on(operations::set_firewall_rule_enabled(rule_id, enabled)),
        )
    });
}

pub(crate) fn set_firewall_enforcement(sender: mpsc::Sender<UiMessage>, enabled: bool) {
    run_async_firewall(sender, move |runtime| {
        UiMessage::FirewallMutation(runtime.block_on(operations::set_firewall_enforcement(enabled)))
    });
}

pub(crate) fn clear_firewall_events(sender: mpsc::Sender<UiMessage>) {
    run_async_firewall(sender, |runtime| {
        UiMessage::FirewallMutation(runtime.block_on(operations::clear_firewall_events()))
    });
}

fn run_async_firewall(
    sender: mpsc::Sender<UiMessage>,
    operation: impl FnOnce(&tokio::runtime::Runtime) -> UiMessage + Send + 'static,
) {
    run_async_with_fallback(sender, UiMessage::FirewallMutation, operation);
}

pub(crate) fn apply_global_limits(
    sender: mpsc::Sender<UiMessage>,
    download_limit: Option<String>,
    upload_limit: Option<String>,
) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(
            runtime.block_on(operations::set_global_limits(download_limit, upload_limit)),
        )
    });
}

pub(crate) fn remove_global_limits(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Mutation(runtime.block_on(operations::clear_global_limits()))
    });
}

pub(crate) fn apply_application_limits(
    sender: mpsc::Sender<UiMessage>,
    identity: AppIdentity,
    download_limit: Option<String>,
    upload_limit: Option<String>,
    enabled: bool,
) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(operations::set_application_limits(
            identity,
            download_limit,
            upload_limit,
            enabled,
        )))
    });
}

pub(crate) fn remove_application_limits(sender: mpsc::Sender<UiMessage>, identity: AppIdentity) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(operations::clear_application_limits(identity)))
    });
}

pub(crate) fn set_application_limits_enabled(
    sender: mpsc::Sender<UiMessage>,
    identity: AppIdentity,
    enabled: bool,
) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(
            runtime.block_on(operations::toggle_application_limits(identity, enabled)),
        )
    });
}

pub(crate) fn resume_enforcement(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Mutation(runtime.block_on(operations::set_paused_state(false)))
    });
}

pub(crate) fn set_download_backend_mode(sender: mpsc::Sender<UiMessage>, mode: String) {
    run_async(sender, move |runtime| {
        UiMessage::BackendModeSaved(runtime.block_on(operations::set_backend_mode(mode)))
    });
}

pub(crate) fn restart_and_apply_download_backend(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::BackendRestartRequested(runtime.block_on(operations::restart_backend()))
    });
}

pub(crate) fn pause_enforcement_for_exit(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        let result = runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), operations::set_paused_state(true))
                .await
                .map_err(|_| "Timed out while pausing limits on exit.".to_string())?
                .map(|_| ())
        });
        UiMessage::ExitPauseFinished(result)
    });
}

pub(crate) fn run_diagnostics(sender: mpsc::Sender<UiMessage>) {
    run_async_with_fallback(sender, UiMessage::DiagnosticsResult, |runtime| {
        UiMessage::DiagnosticsResult(runtime.block_on(operations::run_diagnostics()))
    });
}

pub(crate) fn cleanup_net_center_state(sender: mpsc::Sender<UiMessage>) {
    run_async_with_fallback(sender, UiMessage::CleanupResult, |runtime| {
        UiMessage::CleanupResult(runtime.block_on(operations::cleanup_net_center_state()))
    });
}

fn run_async(
    sender: mpsc::Sender<UiMessage>,
    operation: impl FnOnce(&tokio::runtime::Runtime) -> UiMessage + Send + 'static,
) {
    run_async_with_fallback(sender, UiMessage::Mutation, operation);
}

fn run_async_with_fallback(
    sender: mpsc::Sender<UiMessage>,
    fallback: impl FnOnce(Result<String, String>) -> UiMessage + Send + 'static,
    operation: impl FnOnce(&tokio::runtime::Runtime) -> UiMessage + Send + 'static,
) {
    std::thread::spawn(move || {
        let message = match tokio::runtime::Runtime::new() {
            Ok(runtime) => operation(&runtime),
            Err(error) => fallback(Err(error.to_string())),
        };
        let _ = sender.send(message);
    });
}
