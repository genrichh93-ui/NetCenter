use adw::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc;

pub(crate) struct DiagnosticsSettings {
    interface_row: adw::ActionRow,
    status_row: adw::ActionRow,
    last_checked_row: adw::ActionRow,
    issues_list: gtk::ListBox,
    run_diagnostics_button: gtk::Button,
    copy_report_button: gtk::Button,
    cleanup_button: gtk::Button,
    last_report: Rc<RefCell<Option<netcenter_core::DiagnosticsReport>>>,
    report_outdated: Rc<Cell<bool>>,
    cleanup_in_progress: Rc<Cell<bool>>,
    window: adw::PreferencesWindow,
}

impl DiagnosticsSettings {
    pub(crate) fn new(
        interface_page: &adw::PreferencesPage,
        diagnostics_page: &adw::PreferencesPage,
        window: &adw::PreferencesWindow,
        sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
    ) -> Self {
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

        let diagnostics_group = adw::PreferencesGroup::builder()
            .title("Diagnostics")
            .description("Verify kernel traffic control settings and run internal doctor tools.")
            .build();
        diagnostics_page.add(&diagnostics_group);

        let status_row = adw::ActionRow::builder()
            .title("System status")
            .subtitle("No diagnostics run yet")
            .icon_name("dialog-question-symbolic")
            .build();
        diagnostics_group.add(&status_row);

        let last_checked_row = adw::ActionRow::builder()
            .title("Last checked")
            .subtitle("Never")
            .icon_name("preferences-system-time-symbolic")
            .build();
        diagnostics_group.add(&last_checked_row);

        let issues_group = adw::PreferencesGroup::builder().title("Issues").build();
        diagnostics_page.add(&issues_group);

        let issues_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .build();
        let no_problems_row = adw::ActionRow::builder()
            .title("No problems detected")
            .build();
        issues_list.append(&no_problems_row);
        issues_group.add(&issues_list);

        let actions_group = adw::PreferencesGroup::builder().build();
        diagnostics_page.add(&actions_group);

        let actions_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .halign(gtk::Align::Start)
            .build();

        let run_diagnostics_button = gtk::Button::builder()
            .label("Run Diagnostics")
            .css_classes(["suggested-action"])
            .build();
        actions_box.append(&run_diagnostics_button);

        let copy_report_button = gtk::Button::builder()
            .label("Copy Detailed Report")
            .sensitive(false)
            .build();
        actions_box.append(&copy_report_button);
        actions_group.add(&actions_box);

        let recovery_group = adw::PreferencesGroup::builder()
            .title("Recovery")
            .description("Remove NetCenter-owned network configuration. This temporarily disables all active limits.")
            .build();
        diagnostics_page.add(&recovery_group);

        let cleanup_row = adw::ActionRow::builder()
            .title("Cleanup NetCenter State")
            .subtitle("Remove NetCenter configuration from the kernel")
            .build();
        let cleanup_button = gtk::Button::builder()
            .label("Cleanup NetCenter State...")
            .valign(gtk::Align::Center)
            .css_classes(["destructive-action"])
            .build();
        cleanup_row.add_suffix(&cleanup_button);
        recovery_group.add(&cleanup_row);

        let last_report = Rc::new(RefCell::new(None::<netcenter_core::DiagnosticsReport>));
        let report_outdated = Rc::new(Cell::new(false));
        let cleanup_in_progress = Rc::new(Cell::new(false));

        {
            let sender_cell = sender.clone();
            let run_btn = run_diagnostics_button.clone();
            let copy_btn = copy_report_button.clone();
            let cleanup_btn = cleanup_button.clone();
            run_diagnostics_button.connect_clicked(move |_| {
                run_btn.set_sensitive(false);
                run_btn.set_label("Running Diagnostics...");
                copy_btn.set_sensitive(false);
                cleanup_btn.set_sensitive(false);
                if let Some(s) = sender_cell.borrow().as_ref() {
                    crate::dbus::run_diagnostics(s.clone());
                } else {
                    run_btn.set_sensitive(true);
                    run_btn.set_label("Run Diagnostics");
                    cleanup_btn.set_sensitive(true);
                }
            });
        }

        {
            let last_rep = last_report.clone();
            let win = window.clone();
            copy_report_button.connect_clicked(move |_| {
                if let (Some(report), Some(display)) =
                    (last_rep.borrow().as_ref(), gtk::gdk::Display::default())
                {
                    let clipboard = display.clipboard();
                    clipboard.set_text(&report.detailed_report);

                    let toast = adw::Toast::new("Detailed report copied");
                    win.add_toast(toast);
                }
            });
        }

        {
            let sender_cell = sender.clone();
            let win = window.clone();
            let run_btn = run_diagnostics_button.clone();
            let copy_btn = copy_report_button.clone();
            let cleanup_btn = cleanup_button.clone();
            let cleanup_in_prog = cleanup_in_progress.clone();
            cleanup_button.connect_clicked(move |_| {
                let dialog = adw::MessageDialog::builder()
                    .transient_for(&win)
                    .heading("Remove NetCenter network state?")
                    .body("This removes active NetCenter traffic-control, nftables, IFB, and eBPF classification state. The loaded eBPF runtime and saved rules are kept so limits can be resumed without restarting netcenterd.")
                    .build();
                dialog.add_response("cancel", "Cancel");
                dialog.add_response("remove", "Remove and Pause Limits");
                dialog.set_response_appearance("remove", adw::ResponseAppearance::Destructive);
                dialog.set_default_response(Some("cancel"));
                dialog.set_close_response("cancel");

                let sender_cell_dialog = sender_cell.clone();
                let run_btn_dialog = run_btn.clone();
                let copy_btn_dialog = copy_btn.clone();
                let cleanup_btn_dialog = cleanup_btn.clone();
                let cleanup_in_prog_dialog = cleanup_in_prog.clone();
                dialog.connect_response(None, move |_dialog, response| {
                    if response == "remove" {
                        if cleanup_in_prog_dialog.replace(true) {
                            return;
                        }
                        cleanup_btn_dialog.set_sensitive(false);
                        cleanup_btn_dialog.set_label("Cleaning up...");
                        run_btn_dialog.set_sensitive(false);
                        copy_btn_dialog.set_sensitive(false);
                        if let Some(s) = sender_cell_dialog.borrow().as_ref() {
                            crate::dbus::cleanup_net_center_state(s.clone());
                        } else {
                            cleanup_in_prog_dialog.set(false);
                            cleanup_btn_dialog.set_sensitive(true);
                            cleanup_btn_dialog.set_label("Cleanup NetCenter State...");
                            run_btn_dialog.set_sensitive(true);
                        }
                    }
                });
                dialog.present();
            });
        }

        Self {
            interface_row,
            status_row,
            last_checked_row,
            issues_list,
            run_diagnostics_button,
            copy_report_button,
            cleanup_button,
            last_report,
            report_outdated,
            cleanup_in_progress,
            window: window.clone(),
        }
    }

    pub(crate) fn update(&self, snapshot: &crate::dbus::ServiceSnapshot) {
        self.interface_row.set_subtitle(&snapshot.interface);

        if !self.cleanup_in_progress.get() {
            let running = self
                .run_diagnostics_button
                .label()
                .map(|l| l.as_str() == "Running Diagnostics...")
                .unwrap_or(false);
            if !running {
                self.run_diagnostics_button.set_sensitive(true);
                self.cleanup_button.set_sensitive(true);
                if self.last_report.borrow().is_some() {
                    self.copy_report_button.set_sensitive(true);
                }
            }
        }
    }

    pub(crate) fn handle_diagnostics_result(&self, result: Result<String, String>) {
        self.run_diagnostics_button.set_sensitive(true);
        self.run_diagnostics_button.set_label("Run Diagnostics");
        self.cleanup_button.set_sensitive(true);

        match result {
            Ok(report_json) => {
                match serde_json::from_str::<netcenter_core::DiagnosticsReport>(&report_json) {
                    Ok(report) => {
                        self.last_report.replace(Some(report.clone()));
                        self.report_outdated.set(false);
                        self.copy_report_button.set_sensitive(true);

                        self.display_report(&report, false);
                    }
                    Err(e) => {
                        self.status_row
                            .set_subtitle(&format!("Failed to parse report: {e}"));
                        self.status_row.set_icon_name(Some("dialog-error-symbolic"));
                    }
                }
            }
            Err(e) => {
                self.status_row
                    .set_subtitle(&format!("Diagnostics failed: {e}"));
                self.status_row.set_icon_name(Some("dialog-error-symbolic"));
                if self.last_report.borrow().is_some() {
                    self.copy_report_button.set_sensitive(true);
                }
            }
        }
    }

    pub(crate) fn handle_cleanup_result(
        &self,
        sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
        result: Result<String, String>,
    ) {
        self.cleanup_in_progress.set(false);
        self.cleanup_button.set_label("Cleanup NetCenter State...");
        self.cleanup_button.set_sensitive(true);
        self.run_diagnostics_button.set_sensitive(true);
        if self.last_report.borrow().is_some() {
            self.copy_report_button.set_sensitive(true);
        }

        match result {
            Ok(report_json) => {
                if let Ok(report) =
                    serde_json::from_str::<netcenter_core::CleanupReport>(&report_json)
                {
                    let mut summary = String::new();
                    if report.success {
                        summary.push_str("Cleanup successfully completed.\n\n");
                    } else {
                        summary.push_str("Cleanup completed with some errors.\n\n");
                    }
                    for step in &report.steps {
                        let state_str = match step.state {
                            netcenter_core::CleanupStepState::Removed => "Removed",
                            netcenter_core::CleanupStepState::AlreadyAbsent => "Already absent",
                            netcenter_core::CleanupStepState::Warning => "Warning",
                            netcenter_core::CleanupStepState::Failed => "Failed",
                        };
                        summary.push_str(&format!(
                            "• {}: {} ({})\n",
                            step.title, state_str, step.detail
                        ));
                    }

                    let dialog = adw::MessageDialog::builder()
                        .transient_for(&self.window)
                        .heading("Cleanup Result")
                        .body(&summary)
                        .build();
                    dialog.add_response("ok", "OK");
                    dialog.present();
                } else {
                    let dialog = adw::MessageDialog::builder()
                        .transient_for(&self.window)
                        .heading("Cleanup Result")
                        .body("Cleanup executed but failed to parse report.")
                        .build();
                    dialog.add_response("ok", "OK");
                    dialog.present();
                }
            }
            Err(err) => {
                let dialog = adw::MessageDialog::builder()
                    .transient_for(&self.window)
                    .heading("Cleanup Failed")
                    .body(format!("Cleanup failed: {err}"))
                    .build();
                dialog.add_response("ok", "OK");
                dialog.present();
            }
        }

        if let Some(s) = sender.borrow().as_ref() {
            self.run_diagnostics_button.set_sensitive(false);
            self.run_diagnostics_button
                .set_label("Running Diagnostics...");
            self.copy_report_button.set_sensitive(false);
            self.cleanup_button.set_sensitive(false);
            crate::dbus::run_diagnostics(s.clone());
        }
    }

    pub(crate) fn set_offline(&self) {
        self.interface_row.set_subtitle("Offline");
        self.report_outdated.set(true);
        if let Some(ref report) = *self.last_report.borrow() {
            self.display_report(report, true);
        } else {
            self.status_row.set_subtitle("Daemon offline");
            self.status_row.set_icon_name(Some("dialog-error-symbolic"));
        }
        self.run_diagnostics_button.set_sensitive(false);
        self.cleanup_button.set_sensitive(false);
    }

    fn display_report(&self, report: &netcenter_core::DiagnosticsReport, outdated: bool) {
        while let Some(row) = self.issues_list.first_child() {
            self.issues_list.remove(&row);
        }

        let (status_text, icon_name) = match report.summary {
            netcenter_core::DiagnosticSeverity::Ok => ("All checks passed", "emblem-ok-symbolic"),
            netcenter_core::DiagnosticSeverity::Info => {
                ("Information notes", "dialog-information-symbolic")
            }
            netcenter_core::DiagnosticSeverity::Warning => {
                ("Warnings detected", "dialog-warning-symbolic")
            }
            netcenter_core::DiagnosticSeverity::Error => {
                ("Errors detected", "dialog-error-symbolic")
            }
        };
        self.status_row.set_subtitle(status_text);
        self.status_row.set_icon_name(Some(icon_name));

        let mut time_str =
            glib::DateTime::from_unix_local(report.generated_at_unix_ms as i64 / 1000)
                .ok()
                .and_then(|d| d.format("%H:%M:%S").ok())
                .map(|s| s.to_string())
                .unwrap_or_else(|| "Unknown".to_string());
        if outdated {
            time_str.push_str(" (outdated)");
        }
        self.last_checked_row.set_subtitle(&time_str);

        let mut displayed_any = false;
        for finding in &report.findings {
            if matches!(finding.severity, netcenter_core::DiagnosticSeverity::Ok) {
                continue;
            }
            displayed_any = true;

            let severity_icon = match finding.severity {
                netcenter_core::DiagnosticSeverity::Ok => "emblem-ok-symbolic",
                netcenter_core::DiagnosticSeverity::Info => "dialog-information-symbolic",
                netcenter_core::DiagnosticSeverity::Warning => "dialog-warning-symbolic",
                netcenter_core::DiagnosticSeverity::Error => "dialog-error-symbolic",
            };

            let mut subtitle = finding.detail.clone();
            if let Some(ref rem) = finding.remediation {
                subtitle.push_str(&format!("\nRemediation: {rem}"));
            }

            let row = adw::ActionRow::builder()
                .title(&finding.title)
                .subtitle(&subtitle)
                .icon_name(severity_icon)
                .build();
            row.set_subtitle_lines(0);
            self.issues_list.append(&row);
        }

        if !displayed_any {
            let row = adw::ActionRow::builder()
                .title("No problems detected")
                .build();
            self.issues_list.append(&row);
        }
    }
}
