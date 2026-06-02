use adw::prelude::*;
use netcenter_core::{
    AppIdentity, ApplicationSnapshot, Direction, LimitMode, ProcessSnapshot, Rule, RuleTarget,
};
use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;
use zbus::proxy;

const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";
const GLOBAL_DOWNLOAD_RULE_ID: &str = "global-download";
const BANDWIDTH_UNITS: [&str; 4] = ["KB/s", "MB/s", "Kbit/s", "Mbit/s"];

#[proxy(
    interface = "io.github.netcenter.NetCenter1.Manager",
    default_service = "io.github.netcenter.NetCenter1",
    default_path = "/io/github/netcenter/NetCenter1"
)]
trait NetCenterManager {
    fn get_version(&self) -> zbus::Result<String>;
    fn get_rules(&self) -> zbus::Result<String>;
    fn get_default_interface(&self) -> zbus::Result<String>;
    fn get_applications(&self) -> zbus::Result<String>;
    fn set_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_rule(&self, rule_id: &str) -> zbus::Result<bool>;
}

struct ServiceSnapshot {
    version: String,
    interface: String,
    upload_limit: Option<u64>,
    download_limit: Option<u64>,
    applications: Vec<ApplicationSnapshot>,
}

enum UiMessage {
    Snapshot(Result<ServiceSnapshot, String>),
    Mutation(Result<String, String>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ApplicationFilter {
    Apps,
    Services,
}

fn main() {
    let application = adw::Application::builder()
        .application_id("io.github.netcenter.NetCenter1")
        .build();
    application.connect_activate(build_ui);
    application.run();
}

fn build_ui(app: &adw::Application) {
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
        .icon_name("pan-down-symbolic")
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

    let application_rows = (0..64)
        .map(|_| {
            let row = adw::ExpanderRow::builder()
                .title("Waiting for telemetry...")
                .subtitle("")
                .expanded(false)
                .build();
            row.add_prefix(&gtk::Image::from_icon_name(
                "application-x-executable-symbolic",
            ));
            row.set_enable_expansion(false);
            let process_list = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(0)
                .build();
            process_list.set_visible(false);
            let process_list_for_expansion = process_list.clone();
            row.connect_expanded_notify(move |row| {
                process_list_for_expansion.set_visible(row.is_expanded());
            });
            row.add_row(&process_list);
            let summary = gtk::Label::builder()
                .css_classes(["dim-label"])
                .valign(gtk::Align::Center)
                .build();
            row.add_action(&summary);
            row.set_visible(false);
            application_list.append(&row);
            ApplicationRow {
                row,
                summary,
                process_list,
                identity_key: RefCell::new(None),
            }
        })
        .collect::<Vec<_>>();

    let feedback = gtk::Label::builder()
        .label("Application telemetry is read-only in this build. Per-application rules are next.")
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

    let (sender, receiver) = mpsc::channel::<UiMessage>();
    request_snapshot(sender.clone());
    let selected_application_filter = Rc::new(Cell::new(ApplicationFilter::Apps));
    let latest_applications = Rc::new(RefCell::new(Vec::<ApplicationSnapshot>::new()));
    let application_search_query = Rc::new(RefCell::new(String::new()));

    let refresh_sender = sender.clone();
    refresh_button.connect_clicked(move |_| request_snapshot(refresh_sender.clone()));

    let apps_filter = selected_application_filter.clone();
    let apps_latest = latest_applications.clone();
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
            &apps_latest.borrow(),
            ApplicationFilter::Apps,
            &apps_search_query.borrow(),
            &apps_button_for_counts,
            &services_button_for_apps,
            true,
        );
    });

    let services_filter = selected_application_filter.clone();
    let services_latest = latest_applications.clone();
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
            &services_latest.borrow(),
            ApplicationFilter::Services,
            &services_search_query.borrow(),
            &apps_button_for_services,
            &services_button_for_counts,
            true,
        );
    });

    let search_filter = selected_application_filter.clone();
    let search_latest = latest_applications.clone();
    let search_rows = application_rows.clone();
    let search_query = application_search_query.clone();
    let apps_button_for_search = apps_button.clone();
    let services_button_for_search = services_button.clone();
    application_search.connect_search_changed(move |entry| {
        search_query.replace(entry.text().trim().to_lowercase());
        update_application_rows(
            &search_rows,
            &search_latest.borrow(),
            search_filter.get(),
            &search_query.borrow(),
            &apps_button_for_search,
            &services_button_for_search,
            true,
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
        apply_global_limits(apply_sender.clone(), download, upload);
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
                let _ = toggle_sender.send(UiMessage::Mutation(Err(
                    "Open the rule details and enter at least one limit before enabling Global."
                        .to_string(),
                )));
                request_snapshot(toggle_sender.clone());
            } else {
                apply_global_limits(toggle_sender.clone(), download, upload);
            }
        } else {
            remove_global_limits(toggle_sender.clone());
        }
    });

    let status_sender = sender.clone();
    glib::timeout_add_local(Duration::from_millis(200), move || {
        while let Ok(message) = receiver.try_recv() {
            match message {
                UiMessage::Snapshot(Ok(snapshot)) => {
                    service_row.set_subtitle(&format!("Online, version {}", snapshot.version));
                    interface_row.set_subtitle(&snapshot.interface);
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
                    update_application_rows(
                        &application_rows,
                        &latest_applications.borrow(),
                        selected_application_filter.get(),
                        &application_search_query.borrow(),
                        &apps_button,
                        &services_button,
                        false,
                    );
                }
                UiMessage::Snapshot(Err(error)) => {
                    service_row.set_subtitle(&format!("Offline or inaccessible: {error}"));
                    interface_row.set_subtitle("Unavailable");
                    global_row.set_sensitive(false);
                    global_row.set_subtitle("Unavailable while netcenterd is offline");
                    updating_enabled.set(true);
                    global_enabled.set_active(false);
                    updating_enabled.set(false);
                    rule_summary.set_text("Offline");
                    clear_application_rows(&application_rows);
                    latest_applications.borrow_mut().clear();
                    update_application_filter_counts(&apps_button, &services_button, &[]);
                }
                UiMessage::Mutation(Ok(message)) => {
                    feedback.set_text(&message);
                    feedback.set_css_classes(&["success"]);
                    request_snapshot(status_sender.clone());
                }
                UiMessage::Mutation(Err(error)) => {
                    feedback.set_text(&error);
                    feedback.set_css_classes(&["error"]);
                }
            }
        }
        glib::ControlFlow::Continue
    });
    let telemetry_sender = sender.clone();
    glib::timeout_add_local(Duration::from_secs(1), move || {
        request_snapshot(telemetry_sender.clone());
        glib::ControlFlow::Continue
    });

    window.present();
}

fn editable_bandwidth(bytes_per_second: u64, unit_index: u32) -> String {
    let divisor = match unit_index {
        0 => 1000.0,
        1 => 1_000_000.0,
        2 => 1000.0 / 8.0,
        3 => 1_000_000.0 / 8.0,
        _ => 1_000_000.0,
    };
    format_decimal(bytes_per_second as f64 / divisor)
}

fn limit_from_controls(entry: &gtk::Entry, dropdown: &gtk::DropDown) -> Option<String> {
    let value = entry.text();
    let value = value.trim();
    if value.is_empty() {
        return None;
    }

    let unit = BANDWIDTH_UNITS
        .get(dropdown.selected() as usize)
        .copied()
        .unwrap_or("Mbit/s");
    Some(format!("{value} {unit}"))
}

fn format_rule_summary(
    download_limit: Option<u64>,
    upload_limit: Option<u64>,
    download_unit: u32,
    upload_unit: u32,
) -> String {
    format!(
        "↓ {}   ↑ {}",
        format_limit_summary(download_limit, download_unit),
        format_limit_summary(upload_limit, upload_unit),
    )
}

fn format_limit_summary(limit: Option<u64>, unit_index: u32) -> String {
    match limit {
        Some(limit) => format!(
            "{} {}",
            editable_bandwidth(limit, unit_index),
            BANDWIDTH_UNITS
                .get(unit_index as usize)
                .copied()
                .unwrap_or("Mbit/s")
        ),
        None => "Unlimited".to_string(),
    }
}

fn update_application_rows(
    rows: &[ApplicationRow],
    applications: &[ApplicationSnapshot],
    filter: ApplicationFilter,
    search_query: &str,
    apps_button: &gtk::ToggleButton,
    services_button: &gtk::ToggleButton,
    force_collapse: bool,
) {
    update_application_filter_counts(apps_button, services_button, applications);

    let filtered_applications = applications
        .iter()
        .filter(|application| match filter {
            ApplicationFilter::Apps => !is_service_application(application),
            ApplicationFilter::Services => is_service_application(application),
        })
        .filter(|application| application_matches_search(application, search_query))
        .collect::<Vec<_>>();

    for (widgets, application) in rows.iter().zip(filtered_applications.iter()) {
        let identity_key = application.identity.to_string();
        let identity_changed = force_collapse
            || widgets.identity_key.borrow().as_deref() != Some(identity_key.as_str());
        if identity_changed {
            widgets.identity_key.replace(Some(identity_key));
        }
        widgets.row.set_title(&application.display_name);
        widgets
            .row
            .set_subtitle(&format_application_subtitle(application));
        widgets.summary.set_text(&format_traffic_rates(
            application.download_rate_bps,
            application.upload_rate_bps,
        ));
        update_process_rows(&widgets.process_list, &application.processes);
        widgets
            .row
            .set_enable_expansion(!application.processes.is_empty());
        widgets.row.set_visible(true);
        if identity_changed {
            widgets.row.set_expanded(false);
            widgets.process_list.set_visible(false);
        }
    }
    for widgets in rows.iter().skip(filtered_applications.len()) {
        widgets.row.set_title("");
        widgets.row.set_subtitle("");
        widgets.summary.set_text("");
        clear_box(&widgets.process_list);
        widgets.identity_key.replace(None);
        widgets.row.set_enable_expansion(false);
        widgets.row.set_expanded(false);
        widgets.row.set_visible(false);
    }
}

#[derive(Clone)]
struct ApplicationRow {
    row: adw::ExpanderRow,
    summary: gtk::Label,
    process_list: gtk::Box,
    identity_key: RefCell<Option<String>>,
}

fn update_application_filter_counts(
    apps_button: &gtk::ToggleButton,
    services_button: &gtk::ToggleButton,
    applications: &[ApplicationSnapshot],
) {
    let service_count = applications
        .iter()
        .filter(|application| is_service_application(application))
        .count();
    let app_count = applications.len().saturating_sub(service_count);
    apps_button.set_label(&format!("Apps ({app_count})"));
    services_button.set_label(&format!("Services ({service_count})"));
}

fn is_service_application(application: &ApplicationSnapshot) -> bool {
    if is_user_application(application) {
        return false;
    }

    application.uid < 1000
        || application.cgroup_path.contains(".service")
        || application.cgroup_path.contains("/system.slice/")
        || application.cgroup_path.contains("/init.scope")
}

fn is_user_application(application: &ApplicationSnapshot) -> bool {
    if matches!(&application.identity, AppIdentity::DesktopId(_)) {
        return true;
    }

    let cgroup_path = application.cgroup_path.as_str();
    let exe_path = application.primary_exe_path.as_str();
    application.uid >= 1000
        && (cgroup_path.contains("/app.slice/")
            || cgroup_path.contains(".scope")
            || cgroup_path.contains("app-flatpak-")
            || exe_path.starts_with("/home/")
            || exe_path.starts_with("/var/lib/flatpak/")
            || exe_path.starts_with("/usr/bin/steam")
            || exe_path.starts_with("/usr/bin/firefox")
            || exe_path.starts_with("/usr/lib/steam/")
            || exe_path.starts_with("/opt/"))
}

fn application_matches_search(application: &ApplicationSnapshot, search_query: &str) -> bool {
    if search_query.is_empty() {
        return true;
    }

    application
        .display_name
        .to_lowercase()
        .contains(search_query)
        || application
            .primary_exe_path
            .to_lowercase()
            .contains(search_query)
        || application
            .cgroup_path
            .to_lowercase()
            .contains(search_query)
        || application.processes.iter().any(|process| {
            process.name.to_lowercase().contains(search_query)
                || process.exe_path.to_lowercase().contains(search_query)
        })
}

fn clear_application_rows(rows: &[ApplicationRow]) {
    for widgets in rows {
        widgets.row.set_title("");
        widgets.row.set_subtitle("");
        widgets.summary.set_text("");
        clear_box(&widgets.process_list);
        widgets.identity_key.replace(None);
        widgets.row.set_enable_expansion(false);
        widgets.row.set_expanded(false);
        widgets.row.set_visible(false);
    }
}

fn update_process_rows(process_list: &gtk::Box, processes: &[ProcessSnapshot]) {
    clear_box(process_list);

    for process in processes {
        let process_row = adw::ActionRow::builder()
            .title(format_process_title(process))
            .subtitle(format_process_subtitle(process))
            .build();
        process_row.add_prefix(&gtk::Image::from_icon_name(if process.network_active {
            "network-transmit-receive-symbolic"
        } else {
            "application-x-executable-symbolic"
        }));
        process_list.append(&process_row);
    }
}

fn clear_box(box_: &gtk::Box) {
    while let Some(child) = box_.first_child() {
        box_.remove(&child);
    }
}

fn format_process_title(process: &ProcessSnapshot) -> String {
    format!("{} ({})", process.name, process.pid)
}

fn format_process_subtitle(process: &ProcessSnapshot) -> String {
    let parent = process
        .parent_pid
        .map(|pid| format!("parent {pid}"))
        .unwrap_or_else(|| "no parent".to_string());
    let exe_path = if process.exe_path.is_empty() {
        "unknown executable"
    } else {
        &process.exe_path
    };
    format!(
        "{exe_path} • {parent} • {}",
        format_traffic_rates(process.download_rate_bps, process.upload_rate_bps)
    )
}

fn format_traffic_rates(download_bytes_per_second: u64, upload_bytes_per_second: u64) -> String {
    format!(
        "↓ {}   ↑ {}",
        format_traffic_rate(download_bytes_per_second),
        format_traffic_rate(upload_bytes_per_second)
    )
}

fn format_traffic_rate(bytes_per_second: u64) -> String {
    let bits_per_second = bytes_per_second.saturating_mul(8);
    if bits_per_second >= 1_000_000 {
        format!(
            "{} Mbit/s",
            format_decimal(bits_per_second as f64 / 1_000_000.0)
        )
    } else {
        format!("{} Kbit/s", format_decimal(bits_per_second as f64 / 1000.0))
    }
}

fn format_application_subtitle(application: &ApplicationSnapshot) -> String {
    if application.primary_exe_path.is_empty() {
        format!("uid {} • active sockets detected", application.uid)
    } else {
        format!(
            "{} • uid {} • active sockets detected",
            application.primary_exe_path, application.uid
        )
    }
}

fn format_decimal(value: f64) -> String {
    let formatted = format!("{value:.3}");
    formatted
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string()
}

fn request_snapshot(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Snapshot(runtime.block_on(fetch_snapshot()))
    });
}

fn apply_global_limits(
    sender: mpsc::Sender<UiMessage>,
    download_limit: Option<String>,
    upload_limit: Option<String>,
) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(set_global_limits(download_limit, upload_limit)))
    });
}

fn remove_global_limits(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Mutation(runtime.block_on(clear_global_limits()))
    });
}

fn run_async(
    sender: mpsc::Sender<UiMessage>,
    operation: impl FnOnce(&tokio::runtime::Runtime) -> UiMessage + Send + 'static,
) {
    std::thread::spawn(move || {
        let message = match tokio::runtime::Runtime::new() {
            Ok(runtime) => operation(&runtime),
            Err(error) => UiMessage::Mutation(Err(error.to_string())),
        };
        let _ = sender.send(message);
    });
}

async fn manager_proxy() -> Result<NetCenterManagerProxy<'static>, String> {
    let connection = zbus::Connection::system()
        .await
        .map_err(|error| error.to_string())?;
    NetCenterManagerProxy::new(&connection)
        .await
        .map_err(|error| error.to_string())
}

async fn fetch_snapshot() -> Result<ServiceSnapshot, String> {
    let proxy = manager_proxy().await?;
    let version = proxy
        .get_version()
        .await
        .map_err(|error| error.to_string())?;
    let interface = proxy
        .get_default_interface()
        .await
        .map_err(|error| error.to_string())?;
    let rules_json = proxy.get_rules().await.map_err(|error| error.to_string())?;
    let rules: Vec<Rule> = serde_json::from_str(&rules_json).map_err(|error| error.to_string())?;
    let applications = match proxy.get_applications().await {
        Ok(applications_json) => {
            serde_json::from_str(&applications_json).map_err(|error| error.to_string())?
        }
        Err(_) => Vec::new(),
    };
    let upload_limit = rules
        .iter()
        .find(|rule| rule.id == GLOBAL_UPLOAD_RULE_ID)
        .and_then(|rule| match rule.limit {
            LimitMode::Rate {
                bytes_per_second, ..
            } => Some(bytes_per_second),
            LimitMode::Unlimited => None,
        });
    let download_limit = rules
        .iter()
        .find(|rule| rule.id == GLOBAL_DOWNLOAD_RULE_ID)
        .and_then(|rule| match rule.limit {
            LimitMode::Rate {
                bytes_per_second, ..
            } => Some(bytes_per_second),
            LimitMode::Unlimited => None,
        });

    Ok(ServiceSnapshot {
        version,
        interface,
        upload_limit,
        download_limit,
        applications,
    })
}

async fn set_global_limits(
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
    let rule = Rule {
        id: match direction {
            Direction::Upload => GLOBAL_UPLOAD_RULE_ID,
            Direction::Download => GLOBAL_DOWNLOAD_RULE_ID,
        }
        .to_string(),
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
        .map_err(|error| error.to_string())?;
    Ok(format!("Applied global {} limit: {limit}", direction))
}

async fn clear_global_limits() -> Result<String, String> {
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
        .map_err(|error| error.to_string())?
    {
        Ok(format!("Removed global {} limit.", direction))
    } else {
        Ok(format!("No global {} limit was stored.", direction))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::{AppIdentity, RuleState};

    #[test]
    fn formats_limit_in_selected_decimal_byte_unit() {
        assert_eq!(editable_bandwidth(10_000_000, 1), "10");
    }

    #[test]
    fn formats_limit_in_selected_decimal_bit_unit() {
        assert_eq!(editable_bandwidth(10_000_000, 3), "80");
    }

    #[test]
    fn trims_unnecessary_decimal_zeroes() {
        assert_eq!(editable_bandwidth(1500, 0), "1.5");
    }

    #[test]
    fn summarizes_global_limits_in_selected_units() {
        assert_eq!(
            format_rule_summary(Some(25_000_000), Some(125_000), 3, 3),
            "↓ 200 Mbit/s   ↑ 1 Mbit/s"
        );
    }

    #[test]
    fn formats_live_traffic_rates_in_decimal_bits() {
        assert_eq!(format_traffic_rate(3_125_000), "25 Mbit/s");
        assert_eq!(format_traffic_rate(125), "1 Kbit/s");
    }

    #[test]
    fn classifies_systemd_units_as_services() {
        let application = application_snapshot(1000, "/system.slice/NetworkManager.service");
        assert!(is_service_application(&application));
    }

    #[test]
    fn classifies_user_processes_as_apps() {
        let application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        assert!(!is_service_application(&application));
    }

    #[test]
    fn classifies_user_scopes_as_apps() {
        let application = application_snapshot(
            1000,
            "/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.kde.konsole.scope",
        );
        assert!(!is_service_application(&application));
    }

    #[test]
    fn classifies_desktop_identity_as_app() {
        let mut application = application_snapshot(0, "/system.slice/something.service");
        application.identity = AppIdentity::DesktopId("org.example.App".to_string());
        assert!(!is_service_application(&application));
    }

    #[test]
    fn classifies_root_owned_processes_as_services() {
        let application = application_snapshot(0, "/system.slice/systemd-resolved.service");
        assert!(is_service_application(&application));
    }

    #[test]
    fn searches_application_name_path_and_cgroup() {
        let mut application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        application.processes.push(ProcessSnapshot {
            pid: 43,
            parent_pid: Some(42),
            name: "codex".to_string(),
            exe_path: "/usr/bin/codex".to_string(),
            network_active: true,
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
        });
        assert!(application_matches_search(&application, "example"));
        assert!(application_matches_search(&application, "usr/bin"));
        assert!(application_matches_search(&application, "app.slice"));
        assert!(application_matches_search(&application, "codex"));
        assert!(!application_matches_search(&application, "steam"));
    }

    fn application_snapshot(uid: u32, cgroup_path: &str) -> ApplicationSnapshot {
        ApplicationSnapshot {
            identity: AppIdentity::ProcessName("example".to_string()),
            display_name: "example".to_string(),
            icon_name: None,
            primary_exe_path: "/usr/bin/example".to_string(),
            uid,
            cgroup_path: cgroup_path.to_string(),
            pids: vec![42],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: Vec::new(),
            state: RuleState::Active,
            error_message: None,
            processes: Vec::new(),
        }
    }
}
