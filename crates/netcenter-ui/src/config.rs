#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) enum ExitAction {
    KeepActive,
    PauseAll,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(crate) struct UiConfig {
    pub(crate) exit_action: ExitAction,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            exit_action: ExitAction::KeepActive,
        }
    }
}

impl UiConfig {
    pub(crate) fn load() -> Self {
        let path = Self::path();
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|content| serde_json::from_str::<UiConfig>(&content).ok())
            .unwrap_or_default()
    }

    pub(crate) fn save(&self) {
        let path = Self::path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(content) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(&path, content);
        }
    }

    fn path() -> std::path::PathBuf {
        glib::user_config_dir().join("netcenter-ui.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ui_config_defaults_to_keep_active() {
        let default_config = UiConfig::default();
        assert_eq!(default_config.exit_action, ExitAction::KeepActive);
    }
}
