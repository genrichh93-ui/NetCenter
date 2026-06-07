use adw::prelude::*;
use netcenter_core::DownloadBackendMode;
use std::cell::Cell;
use std::rc::Rc;
use std::sync::mpsc;

pub(crate) struct BackendSettings {
    backend_combo: adw::ComboRow,
    active_backend_row: adw::ActionRow,
    fallback_reason_row: adw::ActionRow,
    restart_notice_row: adw::ActionRow,
    restart_button: gtk::Button,
    env_override_row: adw::ActionRow,
    pending_save: Rc<Cell<bool>>,
    previous_selection: Rc<Cell<u32>>,
    environment_override_active: Rc<Cell<bool>>,
    restart_in_progress: Rc<Cell<bool>>,
}

impl BackendSettings {
    pub(crate) fn new(
        general_page: &adw::PreferencesPage,
        sender: Rc<std::cell::RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
    ) -> Self {
        let backend_group = adw::PreferencesGroup::builder()
            .title("Download Backend")
            .description("Select the mechanism used to capture and throttle download traffic.")
            .build();
        general_page.add(&backend_group);

        let pending_save = Rc::new(Cell::new(false));
        let previous_selection = Rc::new(Cell::new(0u32));
        let environment_override_active = Rc::new(Cell::new(false));
        let restart_in_progress = Rc::new(Cell::new(false));

        let backend_combo = adw::ComboRow::builder()
            .title("Download Backend")
            .model(&gtk::StringList::new(&["Automatic", "eBPF", "Legacy"]))
            .selected(0)
            .build();

        {
            let pending = pending_save.clone();
            let prev = previous_selection.clone();
            let sender_cell = sender.clone();
            backend_combo.connect_selected_notify(move |row| {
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
                if let Some(s) = sender_cell.borrow().as_ref() {
                    crate::dbus::set_download_backend_mode(s.clone(), mode.to_string());
                } else {
                    pending.set(false);
                    row.set_selected(prev.get());
                    row.set_sensitive(true);
                }
            });
        }

        backend_group.add(&backend_combo);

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
            .subtitle("Restart netcenterd to apply the selected backend.")
            .icon_name("dialog-warning-symbolic")
            .visible(false)
            .build();
        let restart_button = gtk::Button::builder()
            .label("Restart and Apply")
            .css_classes(["suggested-action"])
            .valign(gtk::Align::Center)
            .build();
        {
            let sender_clone = sender.clone();
            let restart_in_prog = restart_in_progress.clone();
            let notice_row = restart_notice_row.clone();
            restart_button.connect_clicked(move |button| {
                if restart_in_prog.replace(true) {
                    return;
                }
                button.set_sensitive(false);
                button.set_label("Restarting...");
                notice_row.set_subtitle("Waiting for netcenterd to restart...");
                if let Some(s) = sender_clone.borrow().as_ref() {
                    crate::dbus::restart_and_apply_download_backend(s.clone());
                } else {
                    restart_in_prog.set(false);
                    button.set_sensitive(true);
                    button.set_label("Restart and Apply");
                    notice_row.set_subtitle(
                        "Could not request restart because the UI connection is unavailable.",
                    );
                }
            });
        }
        restart_notice_row.add_suffix(&restart_button);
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

        Self {
            backend_combo,
            active_backend_row,
            fallback_reason_row,
            restart_notice_row,
            restart_button,
            env_override_row,
            pending_save,
            previous_selection,
            environment_override_active,
            restart_in_progress,
        }
    }

    pub(crate) fn update(&self, status: Option<&crate::dbus::ServiceSnapshot>) {
        let Some(snapshot) = status else {
            self.backend_combo.set_sensitive(false);
            self.active_backend_row.set_subtitle("Unavailable");
            self.fallback_reason_row.set_visible(false);
            self.restart_notice_row.set_visible(false);
            self.env_override_row.set_visible(false);
            return;
        };

        let Some(ref status) = snapshot.download_backend_status else {
            self.backend_combo.set_sensitive(false);
            self.active_backend_row.set_subtitle("Unavailable");
            self.fallback_reason_row.set_visible(false);
            self.restart_notice_row.set_visible(false);
            self.env_override_row.set_visible(false);
            return;
        };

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
        if !restart {
            self.restart_in_progress.set(false);
            self.restart_button.set_label("Restart and Apply");
            self.restart_notice_row
                .set_subtitle("Restart netcenterd to apply the selected backend.");
        }
        self.restart_notice_row
            .set_visible(restart || self.restart_in_progress.get());

        let env_override = status.environment_override_active;
        self.environment_override_active.set(env_override);
        self.env_override_row.set_visible(env_override);
        if env_override {
            self.backend_combo.set_sensitive(false);
        } else if !self.pending_save.get() {
            self.backend_combo.set_sensitive(true);
        }
        self.restart_button
            .set_sensitive(restart && !self.restart_in_progress.get() && !env_override);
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

    pub(crate) fn handle_backend_restart_result(&self, result: Result<(), String>) {
        if let Err(error) = result {
            self.restart_in_progress.set(false);
            self.restart_button.set_sensitive(true);
            self.restart_button.set_label("Restart and Apply");
            self.restart_notice_row
                .set_subtitle(&format!("Could not restart netcenterd: {error}"));
        }
    }

    pub(crate) fn set_offline(&self) {
        self.active_backend_row.set_subtitle("Offline");
        self.backend_combo.set_sensitive(false);
        self.environment_override_active.set(false);
        self.fallback_reason_row.set_visible(false);
        self.restart_notice_row
            .set_visible(self.restart_in_progress.get());
        self.env_override_row.set_visible(false);
    }
}
