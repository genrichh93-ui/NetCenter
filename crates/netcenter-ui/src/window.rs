use crate::applications_view::{
    ApplicationFilter, ApplicationUpdate, create_application_rows,
    update_application_filter_counts, update_application_rows,
};
use crate::global_rules_view::{
    BANDWIDTH_UNITS, editable_bandwidth, format_rule_summary, limit_from_controls,
};
use adw::prelude::*;
use netcenter_core::{DiagnosticState, ServiceDiagnostics};
use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

pub(crate) fn build_ui(app: &adw::Application) {
    let main_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();

    let header = adw::HeaderBar::builder()
        .title_widget(&adw::WindowTitle::new(
            "NetCenter",
            "Network Bandwidth Control",
        ))
        .build();
    let refresh_button = gtk::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text("Refresh service status")
        .build();
    header.pack_end(&refresh_button);
    main_box.append(&header);

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(18)
        .vexpand(true)
        .margin_start(24)
        .margin_end(24)
        .margin_top(18)
        .margin_bottom(18)
        .build();
    main_box.append(&content);

    let overview = adw::PreferencesGroup::builder()
        .title("Overview")
        .description("Verified service state from netcenterd")
        .build();
    content.append(&overview);

    let service_row = adw::ActionRow::builder()
        .title("netcenterd service")
        .subtitle("Connecting...")
        .icon_name("network-server-symbolic")
        .build();
    overview.add(&service_row);

    let interface_row = adw::ActionRow::builder()
        .title("Default interface")
        .subtitle("Waiting for service...")
        .icon_name("network-wireless-symbolic")
        .build();
    overview.add(&interface_row);

    let shaping_status_row = adw::ActionRow::builder()
        .title("Traffic shaping")
        .subtitle("Waiting for diagnostics...")
        .icon_name("emblem-ok-symbolic")
        .build();
    overview.add(&shaping_status_row);

    let rules_group = adw::PreferencesGroup::builder()
        .title("Rules")
        .description("Enable a rule and expand it to edit traffic limits.")
        .build();
    content.append(&rules_group);

    let global_row = adw::ActionRow::builder()
        .title("Global")
        .subtitle("Waiting for service...")
        .build();
    let global_enabled = gtk::CheckButton::builder()
        .tooltip_text("Enable or disable the global traffic rule")
        .build();
    global_row.add_prefix(&gtk::Image::from_icon_name("network-workgroup-symbolic"));
    global_row.add_prefix(&global_enabled);
    let rule_summary = gtk::Label::builder()
        .label("Unlimited")
        .css_classes(["dim-label"])
        .valign(gtk::Align::Center)
        .build();
    global_row.add_suffix(&rule_summary);
    let detail_button = gtk::MenuButton::builder()
        .icon_name("emblem-system-symbolic")
        .tooltip_text("Edit global traffic rule")
        .valign(gtk::Align::Center)
        .build();
    global_row.add_suffix(&detail_button);
    rules_group.add(&global_row);

    let popover = gtk::Popover::new();
    let popover_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(10)
        .margin_start(12)
        .margin_end(12)
        .margin_top(12)
        .margin_bottom(12)
        .width_request(320)
        .build();

    let download_title = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    let download_icon = gtk::Image::from_icon_name("go-down-symbolic");
    download_icon.set_tooltip_text(Some("Download limit (experimental)"));
    download_title.append(&download_icon);
    download_title.append(
        &gtk::Label::builder()
            .label("Download")
            .css_classes(["heading"])
            .build(),
    );
    popover_box.append(&download_title);
    let download_controls = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    let download_entry = gtk::Entry::builder()
        .placeholder_text("25")
        .input_purpose(gtk::InputPurpose::Number)
        .width_chars(8)
        .hexpand(true)
        .build();
    download_controls.append(&download_entry);
    let download_dropdown = gtk::DropDown::from_strings(&BANDWIDTH_UNITS);
    download_dropdown.set_selected(3);
    download_controls.append(&download_dropdown);
    popover_box.append(&download_controls);

    let upload_title = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    let upload_icon = gtk::Image::from_icon_name("go-up-symbolic");
    upload_icon.set_tooltip_text(Some("Upload limit"));
    upload_title.append(&upload_icon);
    upload_title.append(
        &gtk::Label::builder()
            .label("Upload")
            .css_classes(["heading"])
            .build(),
    );
    popover_box.append(&upload_title);
    let upload_controls = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    let upload_entry = gtk::Entry::builder()
        .placeholder_text("10")
        .input_purpose(gtk::InputPurpose::Number)
        .width_chars(8)
        .hexpand(true)
        .build();
    upload_controls.append(&upload_entry);
    let upload_dropdown = gtk::DropDown::from_strings(&BANDWIDTH_UNITS);
    upload_dropdown.set_selected(3);
    upload_controls.append(&upload_dropdown);
    popover_box.append(&upload_controls);

    let apply_button = gtk::Button::builder()
        .label("Apply")
        .halign(gtk::Align::End)
        .css_classes(["suggested-action"])
        .build();
    popover_box.append(&apply_button);
    popover.set_child(Some(&popover_box));
    detail_button.set_popover(Some(&popover));

    let applications_group = adw::PreferencesGroup::builder()
        .title("Applications")
        .description(
            "Processes with active network sockets. Live rates cover active non-loopback TCP sockets.",
        )
        .vexpand(true)
        .build();
    content.append(&applications_group);

    let application_filter_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(12)
        .margin_bottom(8)
        .build();
    let application_filter_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(0)
        .css_classes(["linked"])
        .build();
    let apps_button = gtk::ToggleButton::builder()
        .label("Apps")
        .active(true)
        .build();
    let services_button = gtk::ToggleButton::builder().label("Services").build();
    services_button.set_group(Some(&apps_button));
    application_filter_box.append(&apps_button);
    application_filter_box.append(&services_button);
    application_filter_row.append(&application_filter_box);
    let application_search = gtk::SearchEntry::builder()
        .placeholder_text("Search")
        .hexpand(true)
        .build();
    application_filter_row.append(&application_search);
    applications_group.add(&application_filter_row);

    let application_list = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .vexpand(true)
        .build();
    let application_scroller = gtk::ScrolledWindow::builder()
        .child(&application_list)
        .min_content_height(180)
        .vexpand(true)
        .vscrollbar_policy(gtk::PolicyType::Automatic)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .build();
    applications_group.add(&application_scroller);

    let (sender, receiver) = mpsc::channel::<crate::dbus::UiMessage>();
    crate::dbus::request_snapshot(sender.clone());

    let application_rows = create_application_rows(&application_list, 64, sender.clone());

    let feedback = gtk::Label::builder()
        .label("Application rules can be saved now. Per-application kernel enforcement is next.")
        .wrap(true)
        .xalign(0.0)
        .css_classes(["dim-label"])
        .build();
    content.append(&feedback);

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .content(&main_box)
        .default_width(900)
        .default_height(460)
        .build();

    let selected_application_filter = Rc::new(Cell::new(ApplicationFilter::Apps));
    let latest_applications = Rc::new(RefCell::new(
        Vec::<netcenter_core::ApplicationSnapshot>::new(),
    ));
    let latest_rules = Rc::new(RefCell::new(Vec::<netcenter_core::Rule>::new()));
    let application_search_query = Rc::new(RefCell::new(String::new()));

    let refresh_sender = sender.clone();
    refresh_button.connect_clicked(move |_| crate::dbus::request_snapshot(refresh_sender.clone()));

    let apps_filter = selected_application_filter.clone();
    let apps_latest = latest_applications.clone();
    let apps_rules = latest_rules.clone();
    let apps_rows = application_rows.clone();
    let apps_search_query = application_search_query.clone();
    let apps_button_for_counts = apps_button.clone();
    let services_button_for_apps = services_button.clone();
    apps_button.connect_toggled(move |button| {
        if !button.is_active() {
            return;
        }
        apps_filter.set(ApplicationFilter::Apps);
        update_application_rows(
            &apps_rows,
            ApplicationUpdate {
                applications: &apps_latest.borrow(),
                filter: ApplicationFilter::Apps,
                search_query: &apps_search_query.borrow(),
                rules: &apps_rules.borrow(),
                apps_button: &apps_button_for_counts,
                services_button: &services_button_for_apps,
                force_collapse: true,
            },
        );
    });

    let services_filter = selected_application_filter.clone();
    let services_latest = latest_applications.clone();
    let services_rules = latest_rules.clone();
    let services_rows = application_rows.clone();
    let services_search_query = application_search_query.clone();
    let apps_button_for_services = apps_button.clone();
    let services_button_for_counts = services_button.clone();
    services_button.connect_toggled(move |button| {
        if !button.is_active() {
            return;
        }
        services_filter.set(ApplicationFilter::Services);
        update_application_rows(
            &services_rows,
            ApplicationUpdate {
                applications: &services_latest.borrow(),
                filter: ApplicationFilter::Services,
                search_query: &services_search_query.borrow(),
                rules: &services_rules.borrow(),
                apps_button: &apps_button_for_services,
                services_button: &services_button_for_counts,
                force_collapse: true,
            },
        );
    });

    let search_filter = selected_application_filter.clone();
    let search_latest = latest_applications.clone();
    let search_rules = latest_rules.clone();
    let search_rows = application_rows.clone();
    let search_query = application_search_query.clone();
    let apps_button_for_search = apps_button.clone();
    let services_button_for_search = services_button.clone();
    application_search.connect_search_changed(move |entry| {
        search_query.replace(entry.text().trim().to_lowercase());
        update_application_rows(
            &search_rows,
            ApplicationUpdate {
                applications: &search_latest.borrow(),
                filter: search_filter.get(),
                search_query: &search_query.borrow(),
                rules: &search_rules.borrow(),
                apps_button: &apps_button_for_search,
                services_button: &services_button_for_search,
                force_collapse: true,
            },
        );
    });

    let apply_sender = sender.clone();
    let upload_entry_for_apply = upload_entry.clone();
    let upload_dropdown_for_apply = upload_dropdown.clone();
    let download_entry_for_apply = download_entry.clone();
    let download_dropdown_for_apply = download_dropdown.clone();
    let popover_for_apply = popover.clone();
    apply_button.connect_clicked(move |_| {
        let upload = limit_from_controls(&upload_entry_for_apply, &upload_dropdown_for_apply);
        let download = limit_from_controls(&download_entry_for_apply, &download_dropdown_for_apply);
        crate::dbus::apply_global_limits(apply_sender.clone(), download, upload);
        popover_for_apply.popdown();
    });

    let updating_enabled = Rc::new(Cell::new(false));
    let toggle_sender = sender.clone();
    let toggle_guard = updating_enabled.clone();
    let upload_entry_for_toggle = upload_entry.clone();
    let upload_dropdown_for_toggle = upload_dropdown.clone();
    let download_entry_for_toggle = download_entry.clone();
    let download_dropdown_for_toggle = download_dropdown.clone();
    global_enabled.connect_toggled(move |button| {
        if toggle_guard.get() {
            return;
        }

        if button.is_active() {
            let upload = limit_from_controls(&upload_entry_for_toggle, &upload_dropdown_for_toggle);
            let download =
                limit_from_controls(&download_entry_for_toggle, &download_dropdown_for_toggle);
            if download.is_none() && upload.is_none() {
                let _ = toggle_sender.send(crate::dbus::UiMessage::Mutation(Err(
                    "Open the rule details and enter at least one limit before enabling Global."
                        .to_string(),
                )));
                crate::dbus::request_snapshot(toggle_sender.clone());
            } else {
                crate::dbus::apply_global_limits(toggle_sender.clone(), download, upload);
            }
        } else {
            crate::dbus::remove_global_limits(toggle_sender.clone());
        }
    });

    let status_sender = sender.clone();
    glib::timeout_add_local(Duration::from_millis(200), move || {
        while let Ok(message) = receiver.try_recv() {
            match message {
                crate::dbus::UiMessage::Snapshot(snapshot) => match *snapshot {
                    Ok(snapshot) => {
                        service_row.set_subtitle(&format!("Online, version {}", snapshot.version));
                        interface_row.set_subtitle(&snapshot.interface);
                        shaping_status_row.set_subtitle(&format_diagnostics_summary(
                            snapshot.diagnostics.as_ref(),
                            &snapshot.interface,
                            snapshot.download_limit.is_some(),
                            snapshot.upload_limit.is_some(),
                        ));
                        global_row.set_sensitive(true);
                        global_row.set_subtitle("Download and upload limits");
                        if let Some(limit) = snapshot.upload_limit {
                            let value = editable_bandwidth(limit, upload_dropdown.selected());
                            upload_entry.set_text(&value);
                        }
                        if let Some(limit) = snapshot.download_limit {
                            let value = editable_bandwidth(limit, download_dropdown.selected());
                            download_entry.set_text(&value);
                        }
                        updating_enabled.set(true);
                        global_enabled.set_active(
                            snapshot.download_limit.is_some() || snapshot.upload_limit.is_some(),
                        );
                        updating_enabled.set(false);
                        rule_summary.set_text(&format_rule_summary(
                            snapshot.download_limit,
                            snapshot.upload_limit,
                            download_dropdown.selected(),
                            upload_dropdown.selected(),
                        ));
                        latest_applications.replace(snapshot.applications);
                        latest_rules.replace(snapshot.rules);
                        update_application_rows(
                            &application_rows,
                            ApplicationUpdate {
                                applications: &latest_applications.borrow(),
                                filter: selected_application_filter.get(),
                                search_query: &application_search_query.borrow(),
                                rules: &latest_rules.borrow(),
                                apps_button: &apps_button,
                                services_button: &services_button,
                                force_collapse: false,
                            },
                        );
                    }
                    Err(error) => {
                        service_row.set_subtitle(&format!("Offline or inaccessible: {error}"));
                        interface_row.set_subtitle("Unavailable");
                        shaping_status_row.set_subtitle("Diagnostics unavailable");
                        global_row.set_sensitive(false);
                        global_row.set_subtitle("Unavailable while netcenterd is offline");
                        updating_enabled.set(true);
                        global_enabled.set_active(false);
                        updating_enabled.set(false);
                        rule_summary.set_text("Offline");
                        crate::applications_view::clear_application_rows(&application_rows);
                        latest_applications.borrow_mut().clear();
                        latest_rules.borrow_mut().clear();
                        update_application_filter_counts(&apps_button, &services_button, &[]);
                    }
                },
                crate::dbus::UiMessage::Mutation(Ok(message)) => {
                    feedback.set_text(&message);
                    feedback.set_css_classes(&["success"]);
                    crate::dbus::request_snapshot(status_sender.clone());
                }
                crate::dbus::UiMessage::Mutation(Err(error)) => {
                    feedback.set_text(&error);
                    feedback.set_css_classes(&["error"]);
                }
            }
        }
        glib::ControlFlow::Continue
    });
    let telemetry_sender = sender.clone();
    glib::timeout_add_local(Duration::from_secs(1), move || {
        crate::dbus::request_snapshot(telemetry_sender.clone());
        glib::ControlFlow::Continue
    });

    window.present();
}

fn format_diagnostics_summary(
    diagnostics: Option<&ServiceDiagnostics>,
    fallback_interface: &str,
    download_rule_enabled: bool,
    upload_rule_enabled: bool,
) -> String {
    let mut parts = Vec::new();

    let interface = diagnostics
        .and_then(|diagnostics| diagnostics.default_interface.as_deref())
        .unwrap_or(fallback_interface);
    if interface.is_empty() {
        parts.push("No default interface".to_string());
    } else {
        parts.push(interface.to_string());
    }

    if upload_rule_enabled {
        let label = diagnostics
            .map(|diagnostics| diagnostic_activity_label(&diagnostics.root_cake_qdisc))
            .unwrap_or("unknown");
        parts.push(format!("Upload {label}"));
    } else {
        parts.push("Upload idle".to_string());
    }

    if download_rule_enabled {
        let label = diagnostics
            .map(download_diagnostic_label)
            .unwrap_or("unknown");
        parts.push(format!("Download {label}"));
    } else {
        parts.push("Download idle".to_string());
    }

    parts.join(" • ")
}

fn diagnostic_activity_label(state: &DiagnosticState) -> &'static str {
    match state {
        DiagnosticState::Ok => "active",
        DiagnosticState::Missing => "inactive",
        DiagnosticState::Warning(_) => "warning",
        DiagnosticState::Error(_) => "error",
    }
}

fn download_diagnostic_label(diagnostics: &ServiceDiagnostics) -> &'static str {
    if matches!(
        diagnostics.ifb_device,
        DiagnosticState::Warning(_) | DiagnosticState::Error(_)
    ) || matches!(
        diagnostics.ingress_qdisc,
        DiagnosticState::Warning(_) | DiagnosticState::Error(_)
    ) || matches!(
        diagnostics.netcenter_redirect_filter,
        DiagnosticState::Warning(_) | DiagnosticState::Error(_)
    ) || matches!(
        diagnostics.ifb_cake_qdisc,
        DiagnosticState::Warning(_) | DiagnosticState::Error(_)
    ) {
        return "warning";
    }

    if matches!(diagnostics.ifb_device, DiagnosticState::Ok)
        && matches!(diagnostics.ingress_qdisc, DiagnosticState::Ok)
        && matches!(diagnostics.netcenter_redirect_filter, DiagnosticState::Ok)
        && matches!(diagnostics.ifb_cake_qdisc, DiagnosticState::Ok)
    {
        "active"
    } else {
        "inactive"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diagnostics(state: DiagnosticState) -> ServiceDiagnostics {
        ServiceDiagnostics {
            default_interface: Some("wlan0".to_string()),
            root_cake_qdisc: state.clone(),
            ifb_device: state.clone(),
            ingress_qdisc: state.clone(),
            netcenter_redirect_filter: state.clone(),
            ifb_cake_qdisc: state,
        }
    }

    #[test]
    fn summarizes_active_upload_and_download_diagnostics() {
        assert_eq!(
            format_diagnostics_summary(Some(&diagnostics(DiagnosticState::Ok)), "eth0", true, true),
            "wlan0 • Upload active • Download active"
        );
    }

    #[test]
    fn summarizes_idle_rules_without_reporting_missing_qdiscs_as_errors() {
        assert_eq!(
            format_diagnostics_summary(
                Some(&diagnostics(DiagnosticState::Missing)),
                "eth0",
                false,
                false
            ),
            "wlan0 • Upload idle • Download idle"
        );
    }

    #[test]
    fn summarizes_without_diagnostics_using_known_interface() {
        assert_eq!(
            format_diagnostics_summary(None, "wlan0", true, true),
            "wlan0 • Upload unknown • Download unknown"
        );
    }

    #[test]
    fn summarizes_download_warning_when_rule_is_enabled() {
        assert_eq!(
            format_diagnostics_summary(
                Some(&diagnostics(DiagnosticState::Warning(
                    "unmanaged ingress filters present".to_string()
                ))),
                "eth0",
                true,
                true
            ),
            "wlan0 • Upload warning • Download warning"
        );
    }
}
