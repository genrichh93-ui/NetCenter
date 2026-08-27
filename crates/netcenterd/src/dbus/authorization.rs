use std::process::Command;
use zbus::message::Header;

pub(crate) const MODIFY_RULES_ACTION_ID: &str = "io.github.netcenter.modify-rules";
pub(crate) const MODIFY_DOWNLOAD_BACKEND_ACTION_ID: &str =
    "io.github.netcenter.modify-download-backend";
pub(crate) const CLEANUP_STATE_ACTION_ID: &str = "io.github.netcenter.cleanup-state";
pub(crate) const MODIFY_FIREWALL_ACTION_ID: &str = "io.github.netcenter.modify-firewall";

pub(crate) async fn authorize_rule_change(header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
    authorize_action(header, MODIFY_RULES_ACTION_ID).await
}

pub(crate) async fn authorize_firewall_change(header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
    authorize_action(header, MODIFY_FIREWALL_ACTION_ID).await
}

pub(crate) async fn authorize_download_backend_change(
    header: &Header<'_>,
) -> Result<(), zbus::fdo::Error> {
    authorize_action(header, MODIFY_DOWNLOAD_BACKEND_ACTION_ID).await
}

pub(crate) async fn authorize_cleanup_state(header: &Header<'_>) -> Result<(), zbus::fdo::Error> {
    authorize_action(header, CLEANUP_STATE_ACTION_ID).await
}

pub(crate) async fn authorize_action(
    header: &Header<'_>,
    action_id: &str,
) -> Result<(), zbus::fdo::Error> {
    let sender = header
        .sender()
        .ok_or_else(|| zbus::fdo::Error::AccessDenied("D-Bus caller is unknown".to_string()))?
        .to_owned();

    // pkcheck can block for many seconds while waiting for an authentication
    // dialog (--allow-user-interaction). It must never block the async
    // executor serving D-Bus requests.
    let action_id = action_id.to_string();
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let res = Command::new("pkcheck")
            .args([
                "--action-id",
                &action_id,
                "--system-bus-name",
                sender.as_str(),
                "--allow-user-interaction",
            ])
            .output()
            .map_err(|e| format!("failed to run pkcheck: {e}"));
        let _ = tx.send(res);
    });

    let output = rx
        .await
        .map_err(|e| zbus::fdo::Error::Failed(format!("pkcheck task failed: {e}")))?
        .map_err(zbus::fdo::Error::Failed)?;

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
