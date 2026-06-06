use crate::global_rules_view::{
    BANDWIDTH_UNITS, editable_bandwidth, format_traffic_rates, limit_from_controls,
};
use adw::prelude::*;
use netcenter_core::{
    AppIdentity, ApplicationSnapshot, Direction, LimitMode, ProcessSnapshot, Rule, RuleState,
    RuleTarget,
};
use std::cell::Cell;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::mpsc;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApplicationFilter {
    Apps,
    Services,
}

#[derive(Clone)]
pub(crate) struct ApplicationRow {
    pub row: adw::ExpanderRow,
    pub icon: gtk::Image,
    pub summary: gtk::Label,
    pub process_list: gtk::Box,
    pub identity_key: RefCell<Option<String>>,
    identity: Rc<RefCell<Option<AppIdentity>>>,
    rule_button: gtk::MenuButton,
    rule_enabled: gtk::CheckButton,
    rule_enabled_guard: Rc<Cell<bool>>,
    rule_note: gtk::Label,
    download_entry: gtk::Entry,
    download_dropdown: gtk::DropDown,
    upload_entry: gtk::Entry,
    upload_dropdown: gtk::DropDown,
}

fn enable_row_subtitle_markup(row: &adw::ExpanderRow) {
    fn traverse(widget: &gtk::Widget) {
        if let Some(label) = widget.downcast_ref::<gtk::Label>()
            && label.has_css_class("subtitle")
        {
            label.set_use_markup(true);
        }
        let mut child = widget.first_child();
        while let Some(c) = child {
            traverse(&c);
            child = c.next_sibling();
        }
    }
    traverse(row.upcast_ref::<gtk::Widget>());
}

pub(crate) fn create_application_rows(
    list_box: &gtk::ListBox,
    count: usize,
    sender: mpsc::Sender<crate::dbus::UiMessage>,
) -> Vec<ApplicationRow> {
    (0..count)
        .map(|_| {
            let row = adw::ExpanderRow::builder()
                .title("Waiting for telemetry...")
                .subtitle("")
                .expanded(false)
                .build();
            enable_row_subtitle_markup(&row);
            let icon = gtk::Image::from_icon_name("application-x-executable-symbolic");
            icon.set_pixel_size(24);
            row.add_prefix(&icon);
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
            let rule_button = gtk::MenuButton::builder()
                .icon_name("emblem-system-symbolic")
                .tooltip_text("Edit application traffic rule")
                .valign(gtk::Align::Center)
                .build();
            let rule_popover = gtk::Popover::new();
            let rule_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Vertical)
                .spacing(10)
                .margin_start(12)
                .margin_end(12)
                .margin_top(12)
                .margin_bottom(12)
                .width_request(320)
                .build();
            let rule_enabled = gtk::CheckButton::builder()
                .label("Enabled")
                .tooltip_text("Enable or disable the saved application rule")
                .sensitive(false)
                .build();
            rule_box.append(&rule_enabled);
            rule_box.append(&rule_heading("Download", "go-down-symbolic"));
            let download_entry = gtk::Entry::builder()
                .placeholder_text("25")
                .input_purpose(gtk::InputPurpose::Number)
                .width_chars(8)
                .hexpand(true)
                .build();
            let download_dropdown = gtk::DropDown::from_strings(&BANDWIDTH_UNITS);
            download_dropdown.set_selected(3);
            rule_box.append(&limit_controls(&download_entry, &download_dropdown));
            rule_box.append(&rule_heading("Upload", "go-up-symbolic"));
            let upload_entry = gtk::Entry::builder()
                .placeholder_text("10")
                .input_purpose(gtk::InputPurpose::Number)
                .width_chars(8)
                .hexpand(true)
                .build();
            let upload_dropdown = gtk::DropDown::from_strings(&BANDWIDTH_UNITS);
            upload_dropdown.set_selected(3);
            rule_box.append(&limit_controls(&upload_entry, &upload_dropdown));
            let note = gtk::Label::builder()
                .label("Set an application limit.")
                .wrap(true)
                .xalign(0.0)
                .css_classes(["dim-label"])
                .build();
            rule_box.append(&note);
            let button_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(8)
                .halign(gtk::Align::End)
                .build();
            let remove_button = gtk::Button::builder().label("Remove").build();
            let apply_button = gtk::Button::builder()
                .label("Apply")
                .css_classes(["suggested-action"])
                .build();
            button_box.append(&remove_button);
            button_box.append(&apply_button);
            rule_box.append(&button_box);
            rule_popover.set_child(Some(&rule_box));
            rule_button.set_popover(Some(&rule_popover));
            row.add_action(&rule_button);
            row.add_action(&summary);

            let identity = Rc::new(RefCell::new(None::<AppIdentity>));
            let apply_sender = sender.clone();
            let apply_identity = identity.clone();
            let apply_download_entry = download_entry.clone();
            let apply_download_dropdown = download_dropdown.clone();
            let apply_upload_entry = upload_entry.clone();
            let apply_upload_dropdown = upload_dropdown.clone();
            let apply_rule_enabled = rule_enabled.clone();
            let apply_popover = rule_popover.clone();
            apply_button.connect_clicked(move |_| {
                let Some(identity) = apply_identity.borrow().clone() else {
                    return;
                };
                crate::dbus::apply_application_limits(
                    apply_sender.clone(),
                    identity,
                    limit_from_controls(&apply_download_entry, &apply_download_dropdown),
                    limit_from_controls(&apply_upload_entry, &apply_upload_dropdown),
                    rule_enabled_for_apply(
                        apply_rule_enabled.is_sensitive(),
                        apply_rule_enabled.is_active(),
                    ),
                );
                apply_popover.popdown();
            });

            let remove_sender = sender.clone();
            let remove_identity = identity.clone();
            let remove_popover = rule_popover.clone();
            remove_button.connect_clicked(move |_| {
                let Some(identity) = remove_identity.borrow().clone() else {
                    return;
                };
                crate::dbus::remove_application_limits(remove_sender.clone(), identity);
                remove_popover.popdown();
            });

            let enabled_sender = sender.clone();
            let enabled_identity = identity.clone();
            let enabled_guard = Rc::new(Cell::new(false));
            let enabled_guard_for_toggle = enabled_guard.clone();
            rule_enabled.connect_toggled(move |button| {
                if enabled_guard_for_toggle.get() {
                    return;
                }
                let Some(identity) = enabled_identity.borrow().clone() else {
                    return;
                };
                crate::dbus::set_application_limits_enabled(
                    enabled_sender.clone(),
                    identity,
                    button.is_active(),
                );
            });

            row.set_visible(false);
            list_box.append(&row);
            ApplicationRow {
                row,
                icon,
                summary,
                process_list,
                identity_key: RefCell::new(None),
                identity,
                rule_button,
                rule_enabled,
                rule_enabled_guard: enabled_guard,
                rule_note: note,
                download_entry,
                download_dropdown,
                upload_entry,
                upload_dropdown,
            }
        })
        .collect::<Vec<_>>()
}

fn update_rule_controls(
    widgets: &ApplicationRow,
    application: &ApplicationSnapshot,
    rules: &[Rule],
) {
    if widgets
        .rule_button
        .popover()
        .is_some_and(|popover| popover.is_visible())
    {
        return;
    }

    let download_limit = application_rule_limit(&application.identity, Direction::Download, rules);
    let upload_limit = application_rule_limit(&application.identity, Direction::Upload, rules);
    let has_rule = application_has_rule(&application.identity, rules);
    let has_enabled_rule = application_has_enabled_rule(&application.identity, rules);
    widgets.rule_enabled_guard.set(true);
    widgets.rule_enabled.set_sensitive(has_rule);
    widgets.rule_enabled.set_active(has_enabled_rule);
    widgets.rule_enabled_guard.set(false);
    widgets.download_entry.set_text(
        &download_limit
            .map(|limit| editable_bandwidth(limit, widgets.download_dropdown.selected()))
            .unwrap_or_default(),
    );
    widgets.upload_entry.set_text(
        &upload_limit
            .map(|limit| editable_bandwidth(limit, widgets.upload_dropdown.selected()))
            .unwrap_or_default(),
    );
    widgets.rule_note.set_label(application_popover_note(
        application,
        download_limit.is_some(),
        upload_limit.is_some(),
    ));
    if !has_rule {
        widgets
            .rule_button
            .set_tooltip_text(Some("Edit application traffic rule"));
    } else {
        widgets
            .rule_button
            .set_tooltip_text(Some("Application rule saved."));
    }
}

fn format_application_subtitle(application: &ApplicationSnapshot) -> String {
    let traffic = format_traffic_rates(application.download_rate_bps, application.upload_rate_bps);
    match application_rule_status_text(application) {
        Some(status) => {
            let color = match application.state {
                RuleState::Active => "#26a269", // Success Green
                RuleState::Inactive | RuleState::Pending | RuleState::Degraded => "#c09553", // Warning Yellow
                RuleState::Failed | RuleState::Unsupported | RuleState::Stale => "#c01c1c", // Error Red
            };
            format!(
                "<span foreground='{}'>{}</span> • {}",
                color, status, traffic
            )
        }
        None => traffic,
    }
}

fn application_rule_status_text(application: &ApplicationSnapshot) -> Option<&'static str> {
    if application.matched_rule_ids.is_empty() {
        return None;
    }

    Some(match application.state {
        RuleState::Active => "Rule active",
        RuleState::Pending => "Rule saved, enforcement pending",
        RuleState::Failed => "Rule failed",
        RuleState::Degraded => "Rule partially supported",
        RuleState::Unsupported => "Rule unsupported",
        RuleState::Stale => "Rule stale",
        RuleState::Inactive => "Rule inactive",
    })
}

fn application_rule_note(
    state: RuleState,
    has_download: bool,
    has_upload: bool,
    matched_rule_ids: &[String],
) -> &'static str {
    if matched_rule_ids.is_empty() {
        return "Set an application limit.";
    }

    match state {
        RuleState::Active => "Application rule is active.",
        RuleState::Pending => "Application rule saved. Enforcement is pending.",
        RuleState::Failed => "Application rule failed.",
        RuleState::Stale => "Application rule is stale.",
        RuleState::Inactive => "Application rule is inactive.",
        RuleState::Unsupported => {
            if has_download && !has_upload {
                "This application identity is not stable enough for download enforcement."
            } else {
                "This application identity is not stable enough for upload enforcement."
            }
        }
        RuleState::Degraded => "Application rule is partially supported.",
    }
}

fn application_popover_note(
    application: &ApplicationSnapshot,
    has_download: bool,
    has_upload: bool,
) -> &str {
    match application.state {
        RuleState::Failed | RuleState::Stale | RuleState::Unsupported => {
            application.error_message.as_deref().unwrap_or_else(|| {
                application_rule_note(
                    application.state,
                    has_download,
                    has_upload,
                    &application.matched_rule_ids,
                )
            })
        }
        RuleState::Active | RuleState::Pending | RuleState::Degraded | RuleState::Inactive => {
            application_rule_note(
                application.state,
                has_download,
                has_upload,
                &application.matched_rule_ids,
            )
        }
    }
}

fn format_application_rule_summary(
    identity: &AppIdentity,
    rules: &[Rule],
    download_unit: u32,
    upload_unit: u32,
) -> String {
    let mut parts = Vec::new();
    if let Some(limit) = application_rule_limit(identity, Direction::Download, rules) {
        parts.push(format!(
            "↓ {} {}",
            editable_bandwidth(limit, download_unit),
            bandwidth_unit_label(download_unit)
        ));
    }
    if let Some(limit) = application_rule_limit(identity, Direction::Upload, rules) {
        parts.push(format!(
            "↑ {} {}",
            editable_bandwidth(limit, upload_unit),
            bandwidth_unit_label(upload_unit)
        ));
    }
    parts.join("   ")
}

fn bandwidth_unit_label(selected: u32) -> &'static str {
    BANDWIDTH_UNITS
        .get(selected as usize)
        .copied()
        .unwrap_or(BANDWIDTH_UNITS[0])
}

fn application_rule_limit(
    identity: &AppIdentity,
    direction: Direction,
    rules: &[Rule],
) -> Option<u64> {
    rules.iter().find_map(|rule| {
        if rule.direction != direction {
            return None;
        }
        let RuleTarget::Application(rule_identity) = &rule.target else {
            return None;
        };
        if rule_identity != identity {
            return None;
        }
        match rule.limit {
            LimitMode::Rate {
                bytes_per_second, ..
            } => Some(bytes_per_second),
            LimitMode::Unlimited => None,
        }
    })
}

fn application_has_rule(identity: &AppIdentity, rules: &[Rule]) -> bool {
    rules.iter().any(|rule| {
        matches!(&rule.target, RuleTarget::Application(rule_identity) if rule_identity == identity)
    })
}

fn application_has_enabled_rule(identity: &AppIdentity, rules: &[Rule]) -> bool {
    rules.iter().any(|rule| {
        rule.enabled
            && matches!(&rule.target, RuleTarget::Application(rule_identity) if rule_identity == identity)
    })
}

fn rule_enabled_for_apply(toggle_sensitive: bool, toggle_active: bool) -> bool {
    !toggle_sensitive || toggle_active
}

fn rule_heading(label: &str, icon_name: &str) -> gtk::Box {
    let heading = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    heading.append(&gtk::Image::from_icon_name(icon_name));
    heading.append(
        &gtk::Label::builder()
            .label(label)
            .css_classes(["heading"])
            .build(),
    );
    heading
}

fn limit_controls(entry: &gtk::Entry, dropdown: &gtk::DropDown) -> gtk::Box {
    let controls = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    controls.append(entry);
    controls.append(dropdown);
    controls
}

pub(crate) struct ApplicationUpdate<'a> {
    pub applications: &'a [ApplicationSnapshot],
    pub filter: ApplicationFilter,
    pub search_query: &'a str,
    pub rules: &'a [Rule],
    pub apps_button: &'a gtk::ToggleButton,
    pub services_button: &'a gtk::ToggleButton,
    pub force_collapse: bool,
}

pub(crate) fn update_application_rows(rows: &[ApplicationRow], update: ApplicationUpdate<'_>) {
    update_application_filter_counts(
        update.apps_button,
        update.services_button,
        update.applications,
    );

    let filtered_applications = update
        .applications
        .iter()
        .filter(|application| match update.filter {
            ApplicationFilter::Apps => !is_service_application(application),
            ApplicationFilter::Services => is_service_application(application),
        })
        .filter(|application| application_matches_search(application, update.search_query))
        .collect::<Vec<_>>();

    for (widgets, application) in rows.iter().zip(filtered_applications.iter()) {
        let identity_key = application.identity.to_string();
        let identity_changed = update.force_collapse
            || widgets.identity_key.borrow().as_deref() != Some(identity_key.as_str());
        if identity_changed {
            widgets.identity_key.replace(Some(identity_key));
            widgets.identity.replace(Some(application.identity.clone()));
        }
        widgets.row.set_title(&application.display_name);
        widgets
            .icon
            .set_icon_name(Some(application_icon_name(application)));
        widgets
            .row
            .set_subtitle(&format_application_subtitle(application));
        widgets.summary.set_text(&format_application_rule_summary(
            &application.identity,
            update.rules,
            widgets.download_dropdown.selected(),
            widgets.upload_dropdown.selected(),
        ));
        update_rule_controls(widgets, application, update.rules);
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
        widgets
            .icon
            .set_icon_name(Some("application-x-executable-symbolic"));
        widgets.row.set_subtitle("");
        widgets.summary.set_text("");
        clear_box(&widgets.process_list);
        widgets.identity_key.replace(None);
        widgets.identity.replace(None);
        widgets.row.set_enable_expansion(false);
        widgets.row.set_expanded(false);
        widgets.row.set_visible(false);
    }
}

pub(crate) fn update_application_filter_counts(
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

pub(crate) fn clear_application_rows(rows: &[ApplicationRow]) {
    for widgets in rows {
        widgets.row.set_title("");
        widgets
            .icon
            .set_icon_name(Some("application-x-executable-symbolic"));
        widgets.row.set_subtitle("");
        widgets.summary.set_text("");
        clear_box(&widgets.process_list);
        widgets.identity_key.replace(None);
        widgets.identity.replace(None);
        widgets.row.set_enable_expansion(false);
        widgets.row.set_expanded(false);
        widgets.row.set_visible(false);
    }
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

fn application_icon_name(application: &ApplicationSnapshot) -> &str {
    application
        .icon_name
        .as_deref()
        .filter(|icon| !icon.trim().is_empty())
        .unwrap_or("application-x-executable-symbolic")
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

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::{AppIdentity, RuleState};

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
            cgroup_path: String::new(),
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

    #[test]
    fn uses_application_icon_when_available() {
        let mut application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        application.icon_name = Some("org.example.App".to_string());

        assert_eq!(application_icon_name(&application), "org.example.App");
    }

    #[test]
    fn falls_back_to_placeholder_for_missing_application_icon() {
        let application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");

        assert_eq!(
            application_icon_name(&application),
            "application-x-executable-symbolic"
        );
    }

    #[test]
    fn falls_back_to_placeholder_for_blank_application_icon() {
        let mut application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        application.icon_name = Some("  ".to_string());

        assert_eq!(
            application_icon_name(&application),
            "application-x-executable-symbolic"
        );
    }

    #[test]
    fn finds_application_rule_limit_by_identity_and_direction() {
        let identity = AppIdentity::ProcessName("example".to_string());
        let rules = vec![Rule {
            id: "application-download-proc:example".to_string(),
            target: RuleTarget::Application(identity.clone()),
            direction: Direction::Download,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];

        assert_eq!(
            application_rule_limit(&identity, Direction::Download, &rules),
            Some(1024)
        );
        assert_eq!(
            application_rule_limit(&identity, Direction::Upload, &rules),
            None
        );
    }

    #[test]
    fn detects_saved_application_rule_even_when_disabled() {
        let identity = AppIdentity::ProcessName("example".to_string());
        let rules = vec![Rule {
            id: "application-upload-proc:example".to_string(),
            target: RuleTarget::Application(identity.clone()),
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: false,
        }];

        assert!(application_has_rule(&identity, &rules));
        assert!(!application_has_enabled_rule(&identity, &rules));
    }

    #[test]
    fn detects_enabled_application_rule_by_identity() {
        let identity = AppIdentity::ProcessName("example".to_string());
        let other_identity = AppIdentity::ProcessName("other".to_string());
        let rules = vec![Rule {
            id: "application-upload-proc:example".to_string(),
            target: RuleTarget::Application(identity.clone()),
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 1024,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];

        assert!(application_has_enabled_rule(&identity, &rules));
        assert!(!application_has_rule(&other_identity, &rules));
        assert!(!application_has_enabled_rule(&other_identity, &rules));
    }

    #[test]
    fn applies_new_application_rules_enabled_by_default() {
        assert!(rule_enabled_for_apply(false, false));
    }

    #[test]
    fn applies_existing_application_rules_with_toggle_state() {
        assert!(!rule_enabled_for_apply(true, false));
        assert!(rule_enabled_for_apply(true, true));
    }

    #[test]
    fn formats_application_rule_summary_without_unlimited_entries() {
        let identity = AppIdentity::ProcessName("example".to_string());
        let rules = vec![Rule {
            id: "application-upload-proc:example".to_string(),
            target: RuleTarget::Application(identity.clone()),
            direction: Direction::Upload,
            limit: LimitMode::Rate {
                bytes_per_second: 125_000,
                burst_bytes: None,
            },
            priority: 100,
            enabled: true,
        }];

        let summary = format_application_rule_summary(&identity, &rules, 3, 3);

        assert_eq!(summary, "↑ 1 Mbit/s");
        assert!(!summary.contains("Unlimited"));
        assert!(!summary.contains('↓'));
    }

    #[test]
    fn formats_application_subtitle_with_pending_rule_hint() {
        let mut application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        application.matched_rule_ids = vec!["application-upload-proc:example".to_string()];
        application.state = RuleState::Pending;
        application.download_rate_bps = 42;
        application.upload_rate_bps = 84;

        let subtitle = format_application_subtitle(&application);

        assert!(
            subtitle.starts_with(
                "<span foreground='#c09553'>Rule saved, enforcement pending</span> • "
            )
        );
        assert!(subtitle.contains('↓'));
        assert!(subtitle.contains('↑'));
    }

    #[test]
    fn formats_application_subtitle_from_rule_state() {
        let mut application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        application.matched_rule_ids = vec!["application-upload-proc:example".to_string()];
        application.state = RuleState::Failed;

        let subtitle = format_application_subtitle(&application);

        assert!(subtitle.starts_with("<span foreground='#c01c1c'>Rule failed</span> • "));
    }

    #[test]
    fn formats_application_subtitle_for_partially_supported_rules() {
        let mut application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        application.matched_rule_ids = vec![
            "application-upload-proc:example".to_string(),
            "application-download-proc:example".to_string(),
        ];
        application.state = RuleState::Degraded;

        let subtitle = format_application_subtitle(&application);

        assert!(
            subtitle.starts_with("<span foreground='#c09553'>Rule partially supported</span> • ")
        );
    }

    #[test]
    fn formats_application_subtitle_without_hint_when_no_rule_is_saved() {
        let application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");

        let subtitle = format_application_subtitle(&application);

        assert!(!subtitle.contains("Rule saved"));
        assert!(subtitle.contains('↓'));
        assert!(subtitle.contains('↑'));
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

    #[test]
    fn rule_note_for_no_rule_describes_supported_upload_enforcement() {
        let note = application_rule_note(RuleState::Active, false, false, &[]);
        assert_eq!(note, "Set an application limit.");
    }

    #[test]
    fn rule_note_for_pending_upload_only() {
        let note =
            application_rule_note(RuleState::Pending, false, true, &["some-rule".to_string()]);
        assert!(
            note.contains("pending"),
            "expected pending note, got: {note}"
        );
    }

    #[test]
    fn rule_note_for_unsupported_download_identity() {
        let note = application_rule_note(
            RuleState::Unsupported,
            true,
            false,
            &["some-rule".to_string()],
        );
        assert!(
            note.contains("not stable enough for download enforcement"),
            "expected download identity unsupported, got: {note}"
        );
    }

    #[test]
    fn rule_note_for_degraded_mixed() {
        let note =
            application_rule_note(RuleState::Degraded, true, true, &["some-rule".to_string()]);
        assert!(
            note.contains("partially supported"),
            "expected mixed degraded note, got: {note}"
        );
    }

    #[test]
    fn rule_note_for_active_rule() {
        let note =
            application_rule_note(RuleState::Active, false, true, &["some-rule".to_string()]);
        assert_eq!(note, "Application rule is active.");
    }

    #[test]
    fn popover_note_hides_active_enforcement_details() {
        let mut application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        application.state = RuleState::Active;
        application.matched_rule_ids = vec!["application-upload-proc:example".to_string()];
        application.error_message = Some(
            "Application upload limit is active for 2 process(es) across 2 cgroup(s) at 250000 B/s. Download limit is active for 11 socket flow(s) at 250000 B/s."
                .to_string(),
        );

        let note = application_popover_note(&application, true, true);

        assert_eq!(note, "Application rule is active.");
    }

    #[test]
    fn popover_note_keeps_actionable_error_details() {
        let mut application = application_snapshot(1000, "/user.slice/user-1000.slice/app.slice");
        application.state = RuleState::Failed;
        application.matched_rule_ids = vec!["application-upload-proc:example".to_string()];
        application.error_message = Some("tc failed: permission denied".to_string());

        let note = application_popover_note(&application, false, true);

        assert_eq!(note, "tc failed: permission denied");
    }
}
