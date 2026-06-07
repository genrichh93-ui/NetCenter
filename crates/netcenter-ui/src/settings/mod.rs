use crate::dbus::ServiceSnapshot;
use adw::prelude::*;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;

mod backend;
mod diagnostics;
mod general;
use backend::BackendSettings;
use diagnostics::DiagnosticsSettings;
use general::GeneralSettings;

pub(crate) struct SettingsView {
    pub(crate) window: adw::PreferencesWindow,
    backend: BackendSettings,
    diagnostics: DiagnosticsSettings,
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

        let sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>> =
            Rc::new(RefCell::new(None));

        let general_page = adw::PreferencesPage::builder()
            .title("General")
            .icon_name("preferences-system-symbolic")
            .build();
        window.add(&general_page);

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

        let _general = GeneralSettings::new(&general_page);
        let backend = BackendSettings::new(&general_page, sender.clone());
        let diagnostics =
            DiagnosticsSettings::new(&interface_page, &diagnostics_page, &window, sender.clone());

        Self {
            window,
            backend,
            diagnostics,
            sender,
        }
    }

    pub(crate) fn set_sender(&self, s: mpsc::Sender<crate::dbus::UiMessage>) {
        self.sender.replace(Some(s));
    }

    pub(crate) fn present(&self) {
        self.window.present();
    }

    pub(crate) fn update(&self, snapshot: &ServiceSnapshot) {
        self.backend.update(Some(snapshot));
        self.diagnostics.update(snapshot);
    }

    pub(crate) fn handle_backend_save_result(&self, result: Result<(), String>) {
        self.backend.handle_backend_save_result(result);
    }

    pub(crate) fn handle_backend_restart_result(&self, result: Result<(), String>) {
        self.backend.handle_backend_restart_result(result);
    }

    pub(crate) fn handle_diagnostics_result(&self, result: Result<String, String>) {
        self.diagnostics.handle_diagnostics_result(result);
    }

    pub(crate) fn handle_cleanup_result(&self, result: Result<String, String>) {
        self.diagnostics
            .handle_cleanup_result(self.sender.clone(), result);
    }

    pub(crate) fn clear(&self) {
        self.backend.set_offline();
        self.diagnostics.set_offline();
    }
}
