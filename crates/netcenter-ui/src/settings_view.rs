use crate::dbus::ServiceSnapshot;
use adw::prelude::*;
use netcenter_core::DownloadBackendMode;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc;

pub(crate) struct SettingsView {
    pub(crate) window: adw::PreferencesWindow,
    backend_combo: adw::ComboRow,
    active_backend_row: adw::ActionRow,
    fallback_reason_row: adw::ActionRow,
    restart_notice_row: adw::ActionRow,
    env_override_row: adw::ActionRow,
    interface_row: adw::ActionRow,
    pending_save: Rc<Cell<bool>>,
    previous_selection: Rc<Cell<u32>>,
    environment_override_active: Rc<Cell<bool>>,
    sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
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

        // --- NetCenter Behavior (existing, unchanged) ---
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

        // --- Download Backend ---
        let backend_group = adw::PreferencesGroup::builder()
            .title("Download Backend")
            .description("Select the mechanism used to capture and throttle download traffic.")
            .build();
        general_page.add(&backend_group);

        let pending_save = Rc::new(Cell::new(false));
        let previous_selection = Rc::new(Cell::new(0u32));
        let environment_override_active = Rc::new(Cell::new(false));
        let sender = Rc::new(RefCell::new(None::<mpsc::Sender<crate::dbus::UiMessage>>));

        let combo = adw::ComboRow::builder()
            .title("Download Backend")
            .model(&gtk::StringList::new(&["Automatic", "eBPF", "Legacy"]))
            .selected(0)
            .build();

        {
            let pending = pending_save.clone();
            let prev = previous_selection.clone();
            let sender_cell = sender.clone();
            combo.connect_selected_notify(move |row| {
                if pending.get() {
                    return;
                }
                let selected = row.selected();
                if selected == prev.get() {
                    return;
                }
                let mode = match selected {
                    0 => "auto",
                    1 => "ebpf",
                    2 => "legacy",
                    _ => return,
                };
                pending.set(true);
                row.set_sensitive(false);
                if let Some(sender) = sender_cell.borrow().as_ref() {
                    crate::dbus::set_download_backend_mode(sender.clone(), mode.to_string());
                } else {
                    pending.set(false);
                    row.set_selected(prev.get());
                    row.set_sensitive(true);
                }
            });
        }

        backend_group.add(&combo);

        let active_backend_row = adw::ActionRow::builder()
            .title("Active backend")
            .subtitle("Unknown")
            .build();
        backend_group.add(&active_backend_row);

        let fallback_reason_row = adw::ActionRow::builder()
            .title("Fallback reason")
            .subtitle("None")
            .visible(false)
            .build();
        backend_group.add(&fallback_reason_row);

        let restart_notice_row = adw::ActionRow::builder()
            .title("Restart required")
            .subtitle("To apply the selected backend, restart netcenterd.")
            .icon_name("dialog-warning-symbolic")
            .visible(false)
            .build();
        backend_group.add(&restart_notice_row);

        let env_override_row = adw::ActionRow::builder()
            .title("Environment override")
            .subtitle("The download backend is overridden by the NETCENTER_DOWNLOAD_BACKEND environment variable.")
            .icon_name("dialog-information-symbolic")
            .visible(false)
            .build();
        backend_group.add(&env_override_row);

        let restart_info_row = adw::ActionRow::builder()
            .title("")
            .subtitle("Changes take effect after restarting netcenterd.")
            .build();
        backend_group.add(&restart_info_row);

        // --- Interface ---
        let interface_page = adw::PreferencesPage::builder()
            .title("Interface")
            .icon_name("network-wireless-symbolic")
            .build();
        window.add(&interface_page);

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

        // --- Diagnostics ---
        let diagnostics_page = adw::PreferencesPage::builder()
            .title("Diagnostics")
            .icon_name("dialog-diagnostic-symbolic")
            .build();
        window.add(&diagnostics_page);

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
            backend_combo: combo,
            active_backend_row,
            fallback_reason_row,
            restart_notice_row,
            env_override_row,
            pending_save,
            previous_selection,
            environment_override_active,
            sender,
            interface_row,
        }
    }

    pub(crate) fn set_sender(&self, sender: mpsc::Sender<crate::dbus::UiMessage>) {
        self.sender.replace(Some(sender));
    }

    pub(crate) fn present(&self) {
        self.window.present();
    }

    pub(crate) fn update(&self, snapshot: &ServiceSnapshot) {
        self.interface_row.set_subtitle(&snapshot.interface);

        if let Some(ref status) = snapshot.download_backend_status {
            let configured_idx = match status.configured_mode {
                DownloadBackendMode::Auto => 0u32,
                DownloadBackendMode::Ebpf => 1,
                DownloadBackendMode::Legacy => 2,
            };
            if !self.pending_save.get() {
                self.previous_selection.set(configured_idx);
                self.backend_combo.set_selected(configured_idx);
            }

            let backend_label = status.resolved_backend.to_string();
            self.active_backend_row.set_subtitle(&backend_label);

            if let Some(ref reason) = status.fallback_reason {
                self.fallback_reason_row.set_subtitle(reason);
                self.fallback_reason_row.set_visible(true);
            } else {
                self.fallback_reason_row.set_visible(false);
            }

            let restart = status.restart_required;
            self.restart_notice_row.set_visible(restart);

            let env_override = status.environment_override_active;
            self.environment_override_active.set(env_override);
            self.env_override_row.set_visible(env_override);
            if env_override {
                self.backend_combo.set_sensitive(false);
            } else if !self.pending_save.get() {
                self.backend_combo.set_sensitive(true);
            }
        } else {
            self.backend_combo.set_sensitive(false);
            self.active_backend_row.set_subtitle("Unavailable");
            self.fallback_reason_row.set_visible(false);
            self.restart_notice_row.set_visible(false);
            self.env_override_row.set_visible(false);
        }
    }

    pub(crate) fn handle_backend_save_result(&self, result: Result<(), String>) {
        match result {
            Ok(()) => {
                self.previous_selection.set(self.backend_combo.selected());
                self.pending_save.set(false);
            }
            Err(error) => {
                self.backend_combo
                    .set_selected(self.previous_selection.get());
                self.pending_save.set(false);
                eprintln!("netcenter-ui: failed to save download backend mode: {error}");
            }
        }
        self.backend_combo
            .set_sensitive(!self.environment_override_active.get());
    }

    pub(crate) fn clear(&self) {
        self.interface_row.set_subtitle("Offline");
        self.active_backend_row.set_subtitle("Offline");
        self.backend_combo.set_sensitive(false);
        self.environment_override_active.set(false);
        self.fallback_reason_row.set_visible(false);
        self.restart_notice_row.set_visible(false);
        self.env_override_row.set_visible(false);
    }
}
