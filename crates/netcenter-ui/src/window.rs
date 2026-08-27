use crate::applications_view::{
    ApplicationFilter, ApplicationUpdate, create_application_rows,
    update_application_filter_counts, update_application_rows,
};
use crate::global_rules_view::{
    BANDWIDTH_UNITS, editable_bandwidth, format_rule_summary, global_enabled_for_apply,
    global_rule_note, global_rule_subtitle, limit_from_controls,
};
use adw::prelude::*;
use netcenter_core::ServiceDiagnostics;
use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

pub(crate) fn build_ui(app: &adw::Application) {
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .default_width(900)
        .default_height(650)
        .build();
    window.set_size_request(375, 650);

    let view_stack = adw::ViewStack::builder().vexpand(true).build();

    let view_switcher = adw::ViewSwitcher::builder().stack(&view_stack).build();

    let main_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .height_request(650)
        .build();

    let header = adw::HeaderBar::builder()
        .title_widget(&view_switcher)
        .build();
    let drawer_button = gtk::ToggleButton::builder()
        .icon_name("sidebar-show-symbolic")
        .tooltip_text("Show network graphs")
        .build();
    header.pack_start(&drawer_button);
    let refresh_button = gtk::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text("Refresh service status")
        .build();
    header.pack_end(&refresh_button);
    let settings_button = gtk::Button::builder()
        .icon_name("preferences-system-symbolic")
        .tooltip_text("Settings")
        .build();
    header.pack_end(&settings_button);
    main_box.append(&header);

    let banner = adw::Banner::builder()
        .title("All limits are paused")
        .button_label("Resume limits")
        .revealed(false)
        .build();
    main_box.append(&banner);

    let network_drawer = Rc::new(crate::network_drawer::create_network_drawer());

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(18)
        .vexpand(true)
        .margin_start(24)
        .margin_end(24)
        .margin_top(18)
        .margin_bottom(18)
        .build();

    let split_view = adw::OverlaySplitView::builder()
        .show_sidebar(false)
        .sidebar_width_fraction(0.35)
        .min_sidebar_width(320.0)
        .max_sidebar_width(360.0)
        .vexpand(true)
        .build();

    split_view.set_sidebar(Some(&network_drawer.widget()));

    let content_scroller = gtk::ScrolledWindow::builder()
        .child(&content)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vscrollbar_policy(gtk::PolicyType::Automatic)
        .vexpand(true)
        .build();

    let limiter_page = view_stack.add_titled(&content_scroller, Some("limiter"), "Limiter");
    limiter_page.set_icon_name(Some("network-wireless-symbolic"));

    let firewall_view =
        crate::firewall_view::FirewallView::new(window.clone().upcast::<gtk::Window>());
    let firewall_page = view_stack.add_titled(&firewall_view.widget, Some("firewall"), "Firewall");
    firewall_page.set_icon_name(Some("security-high-symbolic"));

    split_view.set_content(Some(&view_stack));

    main_box.append(&split_view);

    let sv_toggle = split_view.clone();
    drawer_button.connect_toggled(move |btn| {
        sv_toggle.set_show_sidebar(btn.is_active());
    });

    let btn_sync = drawer_button.clone();
    split_view.connect_show_sidebar_notify(move |sv| {
        btn_sync.set_active(sv.shows_sidebar());
    });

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

    let rules_group = adw::PreferencesGroup::builder().title("Rules").build();
    content.append(&rules_group);

    let global_row = adw::ActionRow::builder()
        .title("Global")
        .subtitle("Waiting for service...")
        .build();
    global_row.add_prefix(&gtk::Image::from_icon_name("network-workgroup-symbolic"));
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

    let global_enabled = gtk::CheckButton::builder()
        .label("Enabled")
        .tooltip_text("Enable or disable the global traffic rule")
        .sensitive(false)
        .build();
    popover_box.append(&global_enabled);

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

    let global_note = gtk::Label::builder()
        .label(global_rule_note(false))
        .wrap(true)
        .xalign(0.0)
        .css_classes(["dim-label"])
        .build();
    popover_box.append(&global_note);

    let button_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .halign(gtk::Align::End)
        .build();
    let remove_button = gtk::Button::builder().label("Remove").build();
    remove_button.set_sensitive(false);
    let apply_button = gtk::Button::builder()
        .label("Apply")
        .css_classes(["suggested-action"])
        .build();
    button_box.append(&remove_button);
    button_box.append(&apply_button);
    popover_box.append(&button_box);
    popover.set_child(Some(&popover_box));
    detail_button.set_popover(Some(&popover));

    let applications_group = adw::PreferencesGroup::builder().vexpand(true).build();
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
    firewall_view.set_sender(sender.clone());
    crate::dbus::request_snapshot(sender.clone());

    let banner_sender = sender.clone();
    banner.connect_button_clicked(move |_| {
        crate::dbus::resume_enforcement(banner_sender.clone());
    });

    let latest_settings_view = Rc::new(RefCell::new(None::<crate::settings_view::SettingsView>));

    let application_rows = create_application_rows(&application_list, 64, sender.clone());

    let feedback = gtk::Label::builder()
        .label("")
        .wrap(true)
        .xalign(0.0)
        .css_classes(["dim-label"])
        .build();
    content.append(&feedback);

    window.set_content(Some(&main_box));

    let exit_pause_in_progress = Rc::new(Cell::new(false));
    let exit_allowed = Rc::new(Cell::new(false));
    let close_pause_in_progress = exit_pause_in_progress.clone();
    let close_exit_allowed = exit_allowed.clone();
    let close_sender = sender.clone();
    window.connect_close_request(move |_| {
        if close_exit_allowed.get() {
            return glib::Propagation::Proceed;
        }
        let config = crate::dbus::UiConfig::load();
        if config.exit_action == crate::dbus::ExitAction::KeepActive {
            return glib::Propagation::Proceed;
        }
        if !close_pause_in_progress.replace(true) {
            crate::dbus::pause_enforcement_for_exit(close_sender.clone());
        }
        glib::Propagation::Stop
    });

    let sv_notify = split_view.clone();
    window.connect_default_width_notify(move |win| {
        let width = win.default_width();
        if width > 0 {
            let should_collapse = width < 750;
            if sv_notify.is_collapsed() != should_collapse {
                sv_notify.set_collapsed(should_collapse);
            }
        }
    });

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
    let apply_global_enabled = global_enabled.clone();
    let popover_for_apply = popover.clone();
    apply_button.connect_clicked(move |_| {
        if global_enabled_for_apply(
            apply_global_enabled.is_sensitive(),
            apply_global_enabled.is_active(),
        ) {
            let upload = limit_from_controls(&upload_entry_for_apply, &upload_dropdown_for_apply);
            let download =
                limit_from_controls(&download_entry_for_apply, &download_dropdown_for_apply);
            crate::dbus::apply_global_limits(apply_sender.clone(), download, upload);
        } else {
            crate::dbus::remove_global_limits(apply_sender.clone());
        }
        popover_for_apply.popdown();
    });

    let remove_sender = sender.clone();
    let popover_for_remove = popover.clone();
    remove_button.connect_clicked(move |_| {
        crate::dbus::remove_global_limits(remove_sender.clone());
        popover_for_remove.popdown();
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
    let popover_for_snapshot = popover.clone();
    let timeout_settings_view = latest_settings_view.clone();
    let timeout_drawer = network_drawer.clone();
    let timeout_banner = banner.clone();
    let timeout_window = window.clone();
    let timeout_exit_allowed = exit_allowed.clone();
    let firewall_view_snapshot = firewall_view.clone();
    glib::timeout_add_local(Duration::from_millis(200), move || {
        while let Ok(message) = receiver.try_recv() {
            match message {
                crate::dbus::UiMessage::Snapshot(snapshot) => match *snapshot {
                    Ok(snapshot) => {
                        timeout_banner.set_revealed(snapshot.enforcement_paused);
                        if let Some(ref view) = *timeout_settings_view.borrow() {
                            view.update(&snapshot);
                        }
                        timeout_drawer.update(&snapshot);
                        service_row.set_subtitle(&format!("Online, version {}", snapshot.version));
                        interface_row.set_subtitle(&snapshot.interface);
                        shaping_status_row.set_subtitle(
                            &ServiceDiagnostics::traffic_shaping_summary(
                                snapshot.diagnostics.as_ref(),
                                &snapshot.interface,
                                snapshot.download_limit.is_some(),
                                snapshot.upload_limit.is_some(),
                            ),
                        );
                        global_row.set_sensitive(true);
                        let has_global_rule =
                            snapshot.download_limit.is_some() || snapshot.upload_limit.is_some();
                        global_row.set_subtitle(global_rule_subtitle(has_global_rule));
                        if !popover_for_snapshot.is_visible() {
                            upload_entry.set_text(
                                &snapshot
                                    .upload_limit
                                    .map(|limit| {
                                        editable_bandwidth(limit, upload_dropdown.selected())
                                    })
                                    .unwrap_or_default(),
                            );
                            download_entry.set_text(
                                &snapshot
                                    .download_limit
                                    .map(|limit| {
                                        editable_bandwidth(limit, download_dropdown.selected())
                                    })
                                    .unwrap_or_default(),
                            );
                            updating_enabled.set(true);
                            global_enabled.set_sensitive(has_global_rule);
                            global_enabled.set_active(has_global_rule);
                            updating_enabled.set(false);
                            global_note.set_label(global_rule_note(has_global_rule));
                        }
                        remove_button.set_sensitive(has_global_rule);
                        detail_button.set_tooltip_text(Some(if has_global_rule {
                            "Global rule saved."
                        } else {
                            "Edit global traffic rule"
                        }));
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
                        firewall_view_snapshot.update_firewall(
                            &snapshot.firewall_rules,
                            snapshot.firewall_status.as_ref(),
                            snapshot.firewall_error.as_deref(),
                            &latest_applications.borrow(),
                            &snapshot.firewall_events,
                        );
                    }
                    Err(error) => {
                        timeout_banner.set_revealed(false);
                        if let Some(ref view) = *timeout_settings_view.borrow() {
                            view.clear();
                        }
                        timeout_drawer.clear();
                        service_row.set_subtitle(&format!("Offline or inaccessible: {error}"));
                        interface_row.set_subtitle("Unavailable");
                        shaping_status_row.set_subtitle("Diagnostics unavailable");
                        global_row.set_sensitive(false);
                        global_row.set_subtitle("Unavailable while netcenterd is offline");
                        if !popover_for_snapshot.is_visible() {
                            upload_entry.set_text("");
                            download_entry.set_text("");
                            updating_enabled.set(true);
                            global_enabled.set_sensitive(false);
                            global_enabled.set_active(false);
                            updating_enabled.set(false);
                            global_note.set_label(
                                "Global limits are unavailable while netcenterd is offline.",
                            );
                        }
                        remove_button.set_sensitive(false);
                        rule_summary.set_text("Offline");
                        crate::applications_view::clear_application_rows(&application_rows);
                        latest_applications.borrow_mut().clear();
                        latest_rules.borrow_mut().clear();
                        update_application_filter_counts(&apps_button, &services_button, &[]);
                        firewall_view_snapshot.update_firewall(&[], None, Some(&error), &[], &[]);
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
                crate::dbus::UiMessage::FirewallMutation(Ok(message)) => {
                    feedback.set_text(&message);
                    feedback.set_css_classes(&["success"]);
                    crate::dbus::request_snapshot(status_sender.clone());
                }
                crate::dbus::UiMessage::FirewallMutation(Err(error)) => {
                    feedback.set_text(&error);
                    feedback.set_css_classes(&["error"]);
                    crate::dbus::request_snapshot(status_sender.clone());
                }
                crate::dbus::UiMessage::ExitPauseFinished(result) => {
                    if let Err(error) = result {
                        eprintln!("Failed to pause enforcement on exit: {error}");
                    }
                    timeout_exit_allowed.set(true);
                    timeout_window.close();
                }
                crate::dbus::UiMessage::BackendModeSaved(result) => {
                    if let Some(ref view) = *timeout_settings_view.borrow() {
                        view.handle_backend_save_result(result);
                    }
                    crate::dbus::request_snapshot(status_sender.clone());
                }
                crate::dbus::UiMessage::BackendRestartRequested(result) => {
                    if let Some(ref view) = *timeout_settings_view.borrow() {
                        view.handle_backend_restart_result(result);
                    }
                    crate::dbus::request_snapshot(status_sender.clone());
                }
                crate::dbus::UiMessage::DiagnosticsResult(result) => {
                    if let Some(ref view) = *timeout_settings_view.borrow() {
                        view.handle_diagnostics_result(result);
                    }
                }
                crate::dbus::UiMessage::CleanupResult(result) => {
                    if let Some(ref view) = *timeout_settings_view.borrow() {
                        view.handle_cleanup_result(result);
                    }
                    crate::dbus::request_snapshot(status_sender.clone());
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

    let settings_view_ref = latest_settings_view.clone();
    let window_ref = window.clone();
    let settings_sender = sender.clone();
    settings_button.connect_clicked(move |_| {
        let view = crate::settings_view::SettingsView::new(&window_ref);

        view.set_sender(settings_sender.clone());

        crate::dbus::request_snapshot(settings_sender.clone());

        let view_cleanup = settings_view_ref.clone();
        view.window.connect_destroy(move |_| {
            view_cleanup.replace(None);
        });

        view.present();
        settings_view_ref.replace(Some(view));
    });

    window.present();
}
