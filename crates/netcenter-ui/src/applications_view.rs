use crate::global_rules_view::format_traffic_rates;
use adw::prelude::*;
use netcenter_core::{AppIdentity, ApplicationSnapshot, ProcessSnapshot};
use std::cell::RefCell;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ApplicationFilter {
    Apps,
    Services,
}

#[derive(Clone)]
pub(crate) struct ApplicationRow {
    pub row: adw::ExpanderRow,
    pub summary: gtk::Label,
    pub process_list: gtk::Box,
    pub identity_key: RefCell<Option<String>>,
}

pub(crate) fn create_application_rows(
    list_box: &gtk::ListBox,
    count: usize,
) -> Vec<ApplicationRow> {
    (0..count)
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
            list_box.append(&row);
            ApplicationRow {
                row,
                summary,
                process_list,
                identity_key: RefCell::new(None),
            }
        })
        .collect::<Vec<_>>()
}

pub(crate) fn update_application_rows(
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
        widgets.row.set_subtitle("");
        widgets.summary.set_text("");
        clear_box(&widgets.process_list);
        widgets.identity_key.replace(None);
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
