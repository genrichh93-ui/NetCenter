use adw::prelude::*;

pub(crate) struct GeneralSettings {}

impl GeneralSettings {
    pub(crate) fn new(general_page: &adw::PreferencesPage) -> Self {
        let general_group = adw::PreferencesGroup::builder()
            .title("NetCenter Behavior")
            .description("Configure application-wide settings.")
            .build();
        general_page.add(&general_group);

        let config = crate::dbus::UiConfig::load();
        let exit_action_row = adw::ComboRow::builder()
            .title("Beim Beenden von NetCenter")
            .model(&gtk::StringList::new(&[
                "Limits aktiv lassen",
                "Alle Limits pausieren",
            ]))
            .selected(match config.exit_action {
                crate::dbus::ExitAction::KeepActive => 0,
                crate::dbus::ExitAction::PauseAll => 1,
            })
            .build();

        exit_action_row.connect_selected_notify(|row| {
            let selected = row.selected();
            let mut config = crate::dbus::UiConfig::load();
            config.exit_action = if selected == 1 {
                crate::dbus::ExitAction::PauseAll
            } else {
                crate::dbus::ExitAction::KeepActive
            };
            config.save();
        });
        general_group.add(&exit_action_row);

        Self {}
    }
}
