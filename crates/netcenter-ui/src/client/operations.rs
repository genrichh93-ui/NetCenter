use super::proxy::manager_proxy;
use netcenter_core::{AppIdentity, Direction, FirewallRule, LimitMode, Rule, RuleTarget};
use std::time::Duration;

pub(crate) const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
pub(crate) const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";

pub(crate) fn application_rule_id(identity: &AppIdentity, direction: Direction) -> String {
    format!(
        "application-{}-{}",
        match direction {
            Direction::Upload => "upload",
            Direction::Download => "download",
        },
        identity
    )
}

fn user_facing_error(error: impl std::fmt::Display) -> String {
    let message = error.to_string();
    if message.contains("authorization denied") || message.contains("AccessDenied") {
        return "Authentication failed or was denied.".to_string();
    }
    if message.contains(
        "application upload limits cannot be enabled while a global upload limit is active",
    ) {
        return "Application upload limits cannot be enabled while a global upload limit is active. Disable the global upload limit first.".to_string();
    }
    if message.contains(
        "global upload limits cannot be enabled while application upload limits are active",
    ) {
        return "Global upload limits cannot be enabled while application upload limits are active. Disable application upload limits first.".to_string();
    }
    message
}

pub(crate) async fn save_firewall_rule(rule: FirewallRule) -> Result<String, String> {
    netcenter_core::validate_firewall_rule(&rule)?;
    let rule_json = serde_json::to_string(&rule).map_err(|error| error.to_string())?;
    let proxy = manager_proxy().await?;
    proxy
        .set_firewall_rule(&rule_json)
        .await
        .map_err(user_facing_error)?;
    Ok("Saved firewall rule.".to_string())
}

pub(crate) async fn remove_firewall_rule(rule_id: String) -> Result<String, String> {
    let proxy = manager_proxy().await?;
    if proxy
        .remove_firewall_rule(&rule_id)
        .await
        .map_err(user_facing_error)?
    {
        Ok("Removed firewall rule.".to_string())
    } else {
        Ok("Firewall rule was already removed.".to_string())
    }
}

pub(crate) async fn set_firewall_rule_enabled(
    rule_id: String,
    enabled: bool,
) -> Result<String, String> {
    let proxy = manager_proxy().await?;
    if proxy
        .set_firewall_rule_enabled(&rule_id, enabled)
        .await
        .map_err(user_facing_error)?
    {
        Ok(if enabled {
            "Enabled firewall rule.".to_string()
        } else {
            "Disabled firewall rule.".to_string()
        })
    } else {
        Err("Firewall rule not found.".to_string())
    }
}

pub(crate) async fn set_firewall_enforcement(enabled: bool) -> Result<String, String> {
    let proxy = manager_proxy().await?;
    if proxy
        .set_firewall_enforcement_enabled(enabled)
        .await
        .map_err(user_facing_error)?
    {
        Ok(if enabled {
            "Firewall enforcement enabled.".to_string()
        } else {
            "Firewall enforcement disabled.".to_string()
        })
    } else {
        Err("Failed to change firewall enforcement state.".to_string())
    }
}

pub(crate) async fn clear_firewall_events() -> Result<String, String> {
    let proxy = manager_proxy().await?;
    if proxy
        .clear_firewall_events()
        .await
        .map_err(user_facing_error)?
    {
        Ok("Cleared firewall activity logs.".to_string())
    } else {
        Err("Failed to clear firewall activity logs.".to_string())
    }
}

pub(crate) async fn set_global_limits(
    download_limit: Option<String>,
    upload_limit: Option<String>,
) -> Result<String, String> {
    if download_limit.is_none() && upload_limit.is_none() {
        return Err("Enter at least one limit value before applying the rule.".to_string());
    }
    for limit in [&download_limit, &upload_limit].into_iter().flatten() {
        netcenter_core::parse_bandwidth(limit)?;
    }

    match download_limit {
        Some(limit) => set_global_limit(Direction::Download, limit).await?,
        None => clear_global_limit(Direction::Download).await?,
    };
    match upload_limit {
        Some(limit) => set_global_limit(Direction::Upload, limit).await?,
        None => clear_global_limit(Direction::Upload).await?,
    };
    Ok("Applied global traffic rule.".to_string())
}

async fn set_global_limit(direction: Direction, limit: String) -> Result<String, String> {
    let bytes_per_second = netcenter_core::parse_bandwidth(&limit)?;
    let rule_id = match direction {
        Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
        Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
    };
    let rule = Rule {
        id: rule_id.to_string(),
        target: RuleTarget::Global,
        direction,
        limit: LimitMode::Rate {
            bytes_per_second,
            burst_bytes: None,
        },
        priority: 100,
        enabled: true,
    };
    let proxy = manager_proxy().await?;
    proxy
        .set_rule(&serde_json::to_string(&rule).map_err(|error| error.to_string())?)
        .await
        .map_err(user_facing_error)?;
    Ok(format!("Applied global {} limit: {limit}", direction))
}

pub(crate) async fn clear_global_limits() -> Result<String, String> {
    clear_global_limit(Direction::Download).await?;
    clear_global_limit(Direction::Upload).await?;
    Ok("Disabled global traffic rule.".to_string())
}

async fn clear_global_limit(direction: Direction) -> Result<String, String> {
    let rule_id = match direction {
        Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
        Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
    };
    let proxy = manager_proxy().await?;
    if proxy
        .remove_rule(rule_id)
        .await
        .map_err(user_facing_error)?
    {
        Ok(format!("Removed global {} limit.", direction))
    } else {
        Ok(format!("No global {} limit was stored.", direction))
    }
}

pub(crate) async fn set_application_limits(
    identity: AppIdentity,
    download_limit: Option<String>,
    upload_limit: Option<String>,
    enabled: bool,
) -> Result<String, String> {
    if download_limit.is_none() && upload_limit.is_none() {
        return Err("Enter at least one limit value before applying the rule.".to_string());
    }
    match download_limit {
        Some(limit) => {
            set_application_limit(identity.clone(), Direction::Download, limit, enabled).await?
        }
        None => clear_application_limit(identity.clone(), Direction::Download).await?,
    };
    match upload_limit {
        Some(limit) => {
            set_application_limit(identity.clone(), Direction::Upload, limit, enabled).await?
        }
        None => clear_application_limit(identity.clone(), Direction::Upload).await?,
    };
    Ok("Saved application traffic rule.".to_string())
}

async fn set_application_limit(
    identity: AppIdentity,
    direction: Direction,
    limit: String,
    enabled: bool,
) -> Result<String, String> {
    let bytes_per_second = netcenter_core::parse_bandwidth(&limit)?;
    let rule = Rule {
        id: application_rule_id(&identity, direction),
        target: RuleTarget::Application(identity),
        direction,
        limit: LimitMode::Rate {
            bytes_per_second,
            burst_bytes: None,
        },
        priority: 100,
        enabled,
    };
    let proxy = manager_proxy().await?;
    proxy
        .set_rule(&serde_json::to_string(&rule).map_err(|error| error.to_string())?)
        .await
        .map_err(user_facing_error)?;
    Ok(format!("Saved application {direction} limit: {limit}"))
}

pub(crate) async fn clear_application_limits(identity: AppIdentity) -> Result<String, String> {
    clear_application_limit(identity.clone(), Direction::Download).await?;
    clear_application_limit(identity, Direction::Upload).await?;
    Ok("Removed application traffic rule.".to_string())
}

pub(crate) async fn toggle_application_limits(
    identity: AppIdentity,
    enabled: bool,
) -> Result<String, String> {
    let proxy = manager_proxy().await?;
    let rules_json = proxy.get_rules().await.map_err(user_facing_error)?;
    let rules: Vec<Rule> = serde_json::from_str(&rules_json).map_err(|error| error.to_string())?;
    let mut matched_rules = rules
        .into_iter()
        .filter(|rule| {
            matches!(&rule.target, RuleTarget::Application(rule_identity) if rule_identity == &identity)
        })
        .collect::<Vec<_>>();

    if matched_rules.is_empty() {
        return Err("No application traffic rule was stored.".to_string());
    }

    for rule in &mut matched_rules {
        rule.enabled = enabled;
        proxy
            .set_rule(&serde_json::to_string(rule).map_err(|error| error.to_string())?)
            .await
            .map_err(user_facing_error)?;
    }

    Ok(if enabled {
        "Enabled application traffic rule.".to_string()
    } else {
        "Disabled application traffic rule.".to_string()
    })
}

async fn clear_application_limit(
    identity: AppIdentity,
    direction: Direction,
) -> Result<String, String> {
    let proxy = manager_proxy().await?;
    let rule_id = application_rule_id(&identity, direction);
    proxy
        .remove_rule(&rule_id)
        .await
        .map_err(user_facing_error)?;
    Ok(format!("Removed application {direction} limit."))
}

pub(crate) async fn set_paused_state(paused: bool) -> Result<String, String> {
    let proxy = manager_proxy().await?;
    proxy
        .set_enforcement_paused(paused)
        .await
        .map_err(user_facing_error)?;
    Ok(if paused {
        "Paused all limits.".to_string()
    } else {
        "Resumed limits.".to_string()
    })
}

pub(crate) async fn set_backend_mode(mode: String) -> Result<(), String> {
    let proxy = manager_proxy().await?;
    proxy
        .set_download_backend_mode(&mode)
        .await
        .map_err(user_facing_error)
}

pub(crate) async fn restart_backend() -> Result<(), String> {
    let proxy = manager_proxy().await?;
    tokio::time::timeout(
        Duration::from_secs(10),
        proxy.restart_and_apply_download_backend(),
    )
    .await
    .map_err(|_| "Timed out while requesting the netcenterd restart.".to_string())?
    .map_err(user_facing_error)
}

pub(crate) async fn run_diagnostics() -> Result<String, String> {
    let proxy = manager_proxy().await?;
    proxy.run_diagnostics().await.map_err(user_facing_error)
}

pub(crate) async fn cleanup_net_center_state() -> Result<String, String> {
    let proxy = manager_proxy().await?;
    proxy
        .cleanup_net_center_state()
        .await
        .map_err(user_facing_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_application_upload_global_upload_conflict() {
        let error = user_facing_error(
            "org.freedesktop.DBus.ErrorFailed: application upload limits cannot be enabled while a global upload limit is active",
        );
        assert_eq!(
            error,
            "Application upload limits cannot be enabled while a global upload limit is active. Disable the global upload limit first."
        );
    }

    #[test]
    fn maps_global_upload_application_upload_conflict() {
        let error = user_facing_error(
            "org.freedesktop.DBus.ErrorFailed: global upload limits cannot be enabled while application upload limits are active",
        );
        assert_eq!(
            error,
            "Global upload limits cannot be enabled while application upload limits are active. Disable application upload limits first."
        );
    }

    #[test]
    fn keeps_unknown_errors_unchanged() {
        assert_eq!(user_facing_error("other failure"), "other failure");
    }
}
