use crate::dbus::ServiceSnapshot;
use adw::prelude::*;

pub(crate) struct SettingsView {
    pub(crate) window: adw::PreferencesWindow,
    backend_mode_row: adw::ActionRow,
    resolved_backend_row: adw::ActionRow,
    bpf_object_path_row: adw::ActionRow,
    bpf_object_loaded_row: adw::ActionRow,
    interface_row: adw::ActionRow,
}

impl SettingsView {
    pub(crate) fn new(parent: &impl IsA<gtk::Window>) -> Self {
        let window = adw::PreferencesWindow::builder()
            .title("Settings")
            .transient_for(parent)
            .modal(true)
            .default_width(550)
            .default_height(400)
            .build();

        let general_page = adw::PreferencesPage::builder()
            .title("General")
            .icon_name("preferences-system-symbolic")
            .build();
        window.add(&general_page);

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

        let backend_page = adw::PreferencesPage::builder()
            .title("Backend")
            .icon_name("network-server-symbolic")
            .build();
        window.add(&backend_page);

        let interface_page = adw::PreferencesPage::builder()
            .title("Interface")
            .icon_name("network-wireless-symbolic")
            .build();
        window.add(&interface_page);

        let diagnostics_page = adw::PreferencesPage::builder()
            .title("Diagnostics")
            .icon_name("dialog-diagnostic-symbolic")
            .build();
        window.add(&diagnostics_page);

        // --- Backend Section ---
        let backend_group = adw::PreferencesGroup::builder()
            .title("Download Backend")
            .description("Verify the mechanism used to capture and throttle download traffic.")
            .build();
        backend_page.add(&backend_group);

        let backend_mode_row = adw::ActionRow::builder()
            .title("Configured mode")
            .subtitle("Unknown")
            .build();
        backend_group.add(&backend_mode_row);

        let resolved_backend_row = adw::ActionRow::builder()
            .title("Resolved backend")
            .subtitle("Unknown")
            .build();
        backend_group.add(&resolved_backend_row);

        let bpf_object_path_row = adw::ActionRow::builder()
            .title("eBPF object path")
            .subtitle("Unknown")
            .build();
        backend_group.add(&bpf_object_path_row);

        let bpf_object_loaded_row = adw::ActionRow::builder()
            .title("eBPF status")
            .subtitle("Unknown")
            .build();
        backend_group.add(&bpf_object_loaded_row);

        // --- Interface Section ---
        let interface_group = adw::PreferencesGroup::builder()
            .title("Interface")
            .description(
                "NetCenter automatically detects the default network interface to apply shaping.",
            )
            .build();
        interface_page.add(&interface_group);

        let interface_row = adw::ActionRow::builder()
            .title("Active interface")
            .subtitle("Unknown")
            .icon_name("network-wireless-symbolic")
            .build();
        interface_group.add(&interface_row);

        // --- Diagnostics Section ---
        let diagnostics_group = adw::PreferencesGroup::builder()
            .title("Diagnostics")
            .description("Verify kernel traffic control settings and run internal doctor tools.")
            .build();
        diagnostics_page.add(&diagnostics_group);

        let doctor_row = adw::ActionRow::builder()
            .title("Run doctor diagnostics")
            .subtitle(
                "Diagnostic checks are currently run on the command line via netcenterctl doctor",
            )
            .build();
        let run_doctor_button = gtk::Button::builder()
            .label("Run Doctor")
            .valign(gtk::Align::Center)
            .sensitive(false)
            .build();
        doctor_row.add_suffix(&run_doctor_button);
        diagnostics_group.add(&doctor_row);

        Self {
            window,
            backend_mode_row,
            resolved_backend_row,
            bpf_object_path_row,
            bpf_object_loaded_row,
            interface_row,
        }
    }

    pub(crate) fn present(&self) {
        self.window.present();
    }

    pub(crate) fn update(&self, snapshot: &ServiceSnapshot) {
        // Update Interface
        self.interface_row.set_subtitle(&snapshot.interface);

        // Update Backend Section
        if let Some(ref status) = snapshot.download_backend_status {
            self.backend_mode_row
                .set_subtitle(&status.configured_mode.to_string());

            let resolved_text = if let Some(ref reason) = status.fallback_reason {
                format!("{} (Fallback: {})", status.resolved_backend, reason)
            } else {
                status.resolved_backend.to_string()
            };
            self.resolved_backend_row.set_subtitle(&resolved_text);

            if status.bpf_object_path.is_empty() {
                self.bpf_object_path_row
                    .set_subtitle("Not set (using default)");
            } else {
                self.bpf_object_path_row
                    .set_subtitle(&status.bpf_object_path);
            }

            let loaded_status = match (status.bpf_object_exists, status.bpf_object_loaded) {
                (true, true) => "Found and loaded successfully into kernel",
                (true, false) => "Found, but not loaded",
                (false, _) => "BPF Object file not found",
            };
            self.bpf_object_loaded_row.set_subtitle(loaded_status);
        } else {
            self.backend_mode_row.set_subtitle("Unavailable");
            self.resolved_backend_row.set_subtitle("Unavailable");
            self.bpf_object_path_row.set_subtitle("Unavailable");
            self.bpf_object_loaded_row
                .set_subtitle("Daemon offline or status missing");
        }
    }

    pub(crate) fn clear(&self) {
        self.interface_row.set_subtitle("Offline");
        self.backend_mode_row.set_subtitle("Offline");
        self.resolved_backend_row.set_subtitle("Offline");
        self.bpf_object_path_row.set_subtitle("Offline");
        self.bpf_object_loaded_row
            .set_subtitle("netcenterd is offline");
    }
}
