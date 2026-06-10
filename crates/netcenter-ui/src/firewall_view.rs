use adw::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc;
use std::time::Duration;

use crate::firewall::model::FirewallLogEvent;
use netcenter_core::{
    AppIdentity, FirewallAction, FirewallDirection, FirewallEndpoint, FirewallPortSpec,
    FirewallProtocol, FirewallRule, FirewallStatus, FirewallTarget, IpCidr,
    parse_firewall_endpoint, parse_firewall_port, validate_firewall_rule,
};

#[derive(Clone)]
pub(crate) struct FirewallAppRow {
    pub row: adw::ActionRow,
    pub icon: gtk::Image,
    pub identity_key: Rc<RefCell<Option<String>>>,
    pub display_name: Rc<RefCell<Option<String>>>,
}

#[allow(dead_code)]
pub(crate) struct FirewallView {
    pub widget: gtk::Box,
    pub app_rows: Vec<FirewallAppRow>,
    pub rules: Rc<RefCell<Vec<FirewallRule>>>,
    pub selected_target: Rc<RefCell<String>>,
    pub selected_display_name: Rc<RefCell<String>>,
    pub apps_list: gtk::ListBox,
    pub global_list: gtk::ListBox,
    pub rules_list_box: gtk::ListBox,
    pub rules_header_label: gtk::Label,
    pub log_list_box: gtk::ListBox,
    pub logging_active: Rc<Cell<bool>>,
    pub logging_timeout_id: Rc<RefCell<Option<glib::SourceId>>>,
    pub sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
    pub prototype_banner: adw::Banner,
}

// Pure helper functions
pub(crate) fn firewall_target_key(target: &FirewallTarget) -> String {
    target.to_string()
}

pub(crate) fn rule_matches_target(rule: &FirewallRule, target_key: &str) -> bool {
    firewall_target_key(&rule.target) == target_key
}

pub(crate) fn rules_for_target<'a>(
    rules: &'a [FirewallRule],
    target_key: &str,
) -> Vec<&'a FirewallRule> {
    rules
        .iter()
        .filter(|rule| rule_matches_target(rule, target_key))
        .collect()
}

pub(crate) fn firewall_rule_summary(rule: &FirewallRule) -> String {
    let dir_str = match rule.direction {
        FirewallDirection::Inbound => "inbound",
        FirewallDirection::Outbound => "outbound",
        FirewallDirection::Both => "inbound/outbound",
    };
    let mut desc = format!(
        "{} {} {}",
        rule.action.as_str(),
        dir_str,
        rule.protocol.as_str()
    );
    match &rule.endpoint {
        FirewallEndpoint::Any => {}
        FirewallEndpoint::Ip(ip) => desc.push_str(&format!(" to {ip}")),
        FirewallEndpoint::Cidr(cidr) => desc.push_str(&format!(" to {cidr}")),
        FirewallEndpoint::Hostname(host) => desc.push_str(&format!(" to {host}")),
    }
    match &rule.port {
        FirewallPortSpec::Any => {}
        FirewallPortSpec::Single(port) => desc.push_str(&format!(" on port {port}")),
        FirewallPortSpec::Range { start, end } => {
            desc.push_str(&format!(" on ports {start}-{end}"))
        }
    }
    desc
}

pub(crate) fn firewall_status_banner_text(
    status: Option<&FirewallStatus>,
    error: Option<&str>,
) -> String {
    if error.is_some() {
        "Firewall rules could not be loaded from netcenterd.".to_string()
    } else if let Some(s) = status {
        if !s.enforcement_supported {
            "Firewall rules are saved, but enforcement is not implemented yet.".to_string()
        } else if s.active {
            "Firewall enforcement is active.".to_string()
        } else {
            "Firewall enforcement is inactive.".to_string()
        }
    } else {
        "Firewall rules are saved, but enforcement is not implemented yet.".to_string()
    }
}

impl FirewallView {
    pub(crate) fn new(parent_window: gtk::Window) -> Rc<Self> {
        let rules = Rc::new(RefCell::new(Vec::<FirewallRule>::new()));
        let selected_target = Rc::new(RefCell::new("global".to_string()));
        let selected_display_name = Rc::new(RefCell::new("Global".to_string()));
        let sender = Rc::new(RefCell::new(None::<mpsc::Sender<crate::dbus::UiMessage>>));

        let main_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(18)
            .vexpand(true)
            .margin_start(24)
            .margin_end(24)
            .margin_top(18)
            .margin_bottom(18)
            .build();

        // Add a Banner to clearly mark the Firewall UI as a preview/prototype
        let prototype_banner = adw::Banner::builder()
            .title("Firewall UI Prototype - Preview Only (No actual rules are active or enforced)")
            .revealed(true)
            .build();
        main_box.append(&prototype_banner);

        // Top Split Layout (left: 1/3, right: 2/3)
        let split_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(18)
            .vexpand(true)
            .build();

        // Left column (1/3 width, approx width request 260)
        let left_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .width_request(260)
            .build();

        // Global list
        let global_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .css_classes(["boxed-list"])
            .build();
        let global_row = adw::ActionRow::builder()
            .title("Global")
            .subtitle("System-wide firewall rules")
            .icon_name("network-workgroup-symbolic")
            .build();
        global_list.append(&global_row);
        global_list.select_row(Some(global_row.upcast_ref::<gtk::ListBoxRow>()));
        left_box.append(&global_list);

        // Apps header
        let apps_header = gtk::Label::builder()
            .label("Applications")
            .xalign(0.0)
            .css_classes(["heading"])
            .margin_top(8)
            .build();
        left_box.append(&apps_header);

        // Search entry
        let search_entry = gtk::SearchEntry::builder()
            .placeholder_text("Search applications...")
            .build();
        left_box.append(&search_entry);

        // Apps List
        let apps_list = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .css_classes(["boxed-list"])
            .vexpand(true)
            .build();
        let apps_scroller = gtk::ScrolledWindow::builder()
            .child(&apps_list)
            .vscrollbar_policy(gtk::PolicyType::Automatic)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .build();
        left_box.append(&apps_scroller);

        split_box.append(&left_box);

        // Right column (2/3 width)
        let right_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .hexpand(true)
            .build();

        // Rules Header: selected target label & Add Rule button
        let rules_header = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .margin_bottom(4)
            .build();
        let rules_header_label = gtk::Label::builder()
            .label("Global Rules")
            .css_classes(["title-4"])
            .hexpand(true)
            .xalign(0.0)
            .build();
        let add_rule_button = gtk::Button::builder()
            .label("Add Rule")
            .css_classes(["suggested-action"])
            .valign(gtk::Align::Center)
            .build();
        rules_header.append(&rules_header_label);
        rules_header.append(&add_rule_button);
        right_box.append(&rules_header);

        // Rules List
        let rules_list_box = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::None)
            .css_classes(["boxed-list"])
            .vexpand(true)
            .build();
        let rules_scroller = gtk::ScrolledWindow::builder()
            .child(&rules_list_box)
            .vscrollbar_policy(gtk::PolicyType::Automatic)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .build();
        right_box.append(&rules_scroller);

        split_box.append(&right_box);
        main_box.append(&split_box);

        // Bottom Monitor/Logging Panel
        let log_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(8)
            .height_request(180)
            .build();
        let log_header_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .build();
        let log_header = gtk::Label::builder()
            .label("Monitor / Logging")
            .xalign(0.0)
            .css_classes(["heading"])
            .hexpand(true)
            .build();
        log_header_box.append(&log_header);

        // Filter / Search Input for logs
        let log_search = gtk::SearchEntry::builder()
            .placeholder_text("Filter logs...")
            .width_request(200)
            .valign(gtk::Align::Center)
            .build();
        log_header_box.append(&log_search);

        // Logging Toggle Switch/Button
        let logging_switch = gtk::Switch::builder()
            .active(false)
            .valign(gtk::Align::Center)
            .build();
        let logging_label = gtk::Label::builder()
            .label("Active")
            .valign(gtk::Align::Center)
            .css_classes(["dim-label"])
            .build();
        log_header_box.append(&logging_label);
        log_header_box.append(&logging_switch);

        // Clear Logs Button
        let clear_logs_btn = gtk::Button::builder()
            .label("Clear Logs")
            .css_classes(["flat"])
            .valign(gtk::Align::Center)
            .build();
        log_header_box.append(&clear_logs_btn);

        log_box.append(&log_header_box);

        // Log ListBox
        let log_list_box = gtk::ListBox::builder()
            .selection_mode(gtk::SelectionMode::Single)
            .css_classes(["boxed-list"])
            .build();

        // Placeholder row
        let placeholder_row = gtk::ListBoxRow::new();
        let placeholder_label = gtk::Label::builder()
            .label("Logging inactive. Turn on to monitor traffic.")
            .css_classes(["dim-label"])
            .margin_top(12)
            .margin_bottom(12)
            .build();
        placeholder_row.set_child(Some(&placeholder_label));
        log_list_box.append(&placeholder_row);

        let log_scroller = gtk::ScrolledWindow::builder()
            .child(&log_list_box)
            .vscrollbar_policy(gtk::PolicyType::Automatic)
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .build();
        log_box.append(&log_scroller);
        main_box.append(&log_box);

        // Preallocate App Rows
        let mut app_rows = Vec::new();
        for _ in 0..64 {
            let row = adw::ActionRow::builder().title("App").subtitle("").build();
            let icon = gtk::Image::from_icon_name("application-x-executable-symbolic");
            icon.set_pixel_size(24);
            row.add_prefix(&icon);
            row.set_visible(false);
            apps_list.append(&row);

            app_rows.push(FirewallAppRow {
                row,
                icon,
                identity_key: Rc::new(RefCell::new(None)),
                display_name: Rc::new(RefCell::new(None)),
            });
        }

        let logging_active = Rc::new(Cell::new(false));
        let logging_timeout_id = Rc::new(RefCell::new(None::<glib::SourceId>));
        let log_search_query = Rc::new(RefCell::new(String::new()));

        // Set native filter function for connection logs
        let log_search_query_filter = log_search_query.clone();
        log_list_box.set_filter_func(move |row| {
            let query = log_search_query_filter.borrow();
            if query.is_empty() {
                return true;
            }
            let event_opt: Option<FirewallLogEvent> = unsafe {
                row.data::<FirewallLogEvent>("event")
                    .map(|e| e.as_ref().clone())
            };
            if let Some(event) = event_opt {
                event.app_display_name.to_lowercase().contains(&**query)
                    || event.dest_ip.contains(&**query)
                    || event.dest_port.to_string().contains(&**query)
                    || event.protocol.as_str().to_lowercase().contains(&**query)
                    || event.action.as_str().to_lowercase().contains(&**query)
            } else {
                true
            }
        });

        let view = Rc::new(Self {
            widget: main_box.clone(),
            app_rows,
            rules: rules.clone(),
            selected_target: selected_target.clone(),
            selected_display_name: selected_display_name.clone(),
            apps_list,
            global_list,
            rules_list_box: rules_list_box.clone(),
            rules_header_label: rules_header_label.clone(),
            log_list_box: log_list_box.clone(),
            logging_active: logging_active.clone(),
            logging_timeout_id: logging_timeout_id.clone(),
            sender: sender.clone(),
            prototype_banner: prototype_banner.clone(),
        });

        // Setup Selection Signals
        let apps_list_clone = view.apps_list.clone();
        let selected_target_clone = view.selected_target.clone();
        let selected_display_name_clone = view.selected_display_name.clone();
        let rules_list_box_clone = view.rules_list_box.clone();
        let rules_header_label_clone = view.rules_header_label.clone();
        let rules_clone = view.rules.clone();
        let sender_clone = view.sender.clone();
        let global_active = Rc::new(Cell::new(true));
        let global_active_clone = global_active.clone();

        view.global_list.connect_row_selected(move |_list, row| {
            if row.is_some() {
                if !global_active_clone.get() {
                    return;
                }
                apps_list_clone.select_row(None::<&gtk::ListBoxRow>);
                selected_target_clone.replace("global".to_string());
                selected_display_name_clone.replace("Global".to_string());
                Self::refresh_rules_ui(
                    &rules_list_box_clone,
                    &rules_header_label_clone,
                    "Global",
                    "global",
                    rules_clone.clone(),
                    sender_clone.clone(),
                );
            }
        });

        let global_list_app = view.global_list.clone();
        let selected_target_app = view.selected_target.clone();
        let selected_display_name_app = view.selected_display_name.clone();
        let rules_list_box_app = view.rules_list_box.clone();
        let rules_header_label_app = view.rules_header_label.clone();
        let rules_app = view.rules.clone();
        let sender_app = view.sender.clone();
        let app_rows_clone = view.app_rows.clone();
        let global_active_app = global_active.clone();

        view.apps_list.connect_row_selected(move |_list, row| {
            if let Some(r) = row {
                global_active_app.set(false);
                global_list_app.select_row(None::<&gtk::ListBoxRow>);
                global_active_app.set(true);

                if let Some(matching) = app_rows_clone
                    .iter()
                    .find(|ar| ar.row.upcast_ref::<gtk::ListBoxRow>() == r)
                {
                    let key = matching.identity_key.borrow().clone().unwrap_or_default();
                    let name = matching.display_name.borrow().clone().unwrap_or_default();
                    selected_target_app.replace(key.clone());
                    selected_display_name_app.replace(name.clone());
                    Self::refresh_rules_ui(
                        &rules_list_box_app,
                        &rules_header_label_app,
                        &name,
                        &key,
                        rules_app.clone(),
                        sender_app.clone(),
                    );
                }
            }
        });

        // Add Rule Button Action
        let selected_target_add = view.selected_target.clone();
        let selected_display_name_add = view.selected_display_name.clone();
        let sender_add = view.sender.clone();
        let parent_window_add = parent_window.clone();

        add_rule_button.connect_clicked(move |_| {
            Self::show_add_rule_dialog(
                &parent_window_add,
                selected_target_add.clone(),
                selected_display_name_add.clone(),
                sender_add.clone(),
            );
        });

        // Search Signal (applications list)
        let search_rows = view.app_rows.clone();
        search_entry.connect_search_changed(move |entry| {
            let query = entry.text().trim().to_lowercase();
            for ar in &search_rows {
                if let Some(ref name) = *ar.display_name.borrow() {
                    let visible = query.is_empty() || name.to_lowercase().contains(&query);
                    if ar.identity_key.borrow().is_some() {
                        ar.row.set_visible(visible);
                    }
                }
            }
        });

        // Search/Filter Signal (connection logs)
        let log_list_box_search = log_list_box.clone();
        let log_search_query_search = log_search_query.clone();
        log_search.connect_search_changed(move |entry| {
            let query = entry.text().trim().to_lowercase();
            log_search_query_search.replace(query);
            log_list_box_search.invalidate_filter();
        });

        // Logging Toggle Switch Logic
        let log_list_box_toggle = log_list_box.clone();
        let logging_active_toggle = logging_active.clone();
        let logging_timeout_id_toggle = logging_timeout_id.clone();
        let rules_toggle_capture = rules.clone();
        let parent_window_capture = parent_window.clone();
        let selected_target_capture = selected_target.clone();
        let selected_display_name_capture = selected_display_name.clone();
        let sender_toggle_capture = sender.clone();

        logging_switch.connect_state_set(move |_, state| {
            logging_active_toggle.set(state);

            if let Some(source_id) = logging_timeout_id_toggle.borrow_mut().take() {
                source_id.remove();
            }

            while let Some(child) = log_list_box_toggle.first_child() {
                log_list_box_toggle.remove(&child);
            }

            if state {
                let init_row = gtk::ListBoxRow::new();
                let init_lbl = gtk::Label::builder()
                    .label("Logging active. Waiting for traffic...")
                    .css_classes(["dim-label"])
                    .margin_top(12)
                    .margin_bottom(12)
                    .build();
                init_row.set_child(Some(&init_lbl));
                log_list_box_toggle.append(&init_row);

                let log_list_box_timeout = log_list_box_toggle.clone();
                let rules_timeout = rules_toggle_capture.clone();
                let parent_window_timeout = parent_window_capture.clone();
                let selected_target_timeout = selected_target_capture.clone();
                let selected_display_name_timeout = selected_display_name_capture.clone();
                let sender_timeout = sender_toggle_capture.clone();

                let source_id = glib::timeout_add_local(Duration::from_millis(2500), move || {
                    Self::generate_mock_log_event(
                        &log_list_box_timeout,
                        rules_timeout.clone(),
                        parent_window_timeout.clone(),
                        selected_target_timeout.clone(),
                        selected_display_name_timeout.clone(),
                        sender_timeout.clone(),
                    );
                    glib::ControlFlow::Continue
                });
                logging_timeout_id_toggle.replace(Some(source_id));
            } else {
                let placeholder = gtk::ListBoxRow::new();
                let placeholder_lbl = gtk::Label::builder()
                    .label("Logging inactive. Turn on to monitor traffic.")
                    .css_classes(["dim-label"])
                    .margin_top(12)
                    .margin_bottom(12)
                    .build();
                placeholder.set_child(Some(&placeholder_lbl));
                log_list_box_toggle.append(&placeholder);
            }

            glib::Propagation::Proceed
        });

        // Clear Logs Action
        let log_list_box_clear = log_list_box.clone();
        let logging_active_clear = logging_active.clone();
        clear_logs_btn.connect_clicked(move |_| {
            while let Some(child) = log_list_box_clear.first_child() {
                log_list_box_clear.remove(&child);
            }
            if !logging_active_clear.get() {
                let placeholder = gtk::ListBoxRow::new();
                let placeholder_lbl = gtk::Label::builder()
                    .label("Logging inactive. Turn on to monitor traffic.")
                    .css_classes(["dim-label"])
                    .margin_top(12)
                    .margin_bottom(12)
                    .build();
                placeholder.set_child(Some(&placeholder_lbl));
                log_list_box_clear.append(&placeholder);
            }
        });

        // Row Activated Details Dialog Action
        let parent_window_act = parent_window.clone();
        log_list_box.connect_row_activated(move |_, row| {
            let event_opt: Option<FirewallLogEvent> = unsafe {
                row.data::<FirewallLogEvent>("event")
                    .map(|e| e.as_ref().clone())
            };
            if let Some(event) = event_opt {
                Self::show_log_details_dialog(&parent_window_act, &event);
            }
        });

        // Leak-proof timeout cleanup
        let logging_timeout_id_destroy = logging_timeout_id.clone();
        main_box.connect_destroy(move |_| {
            if let Some(source_id) = logging_timeout_id_destroy.borrow_mut().take() {
                source_id.remove();
            }
        });

        view
    }

    pub(crate) fn set_sender(&self, sender: mpsc::Sender<crate::dbus::UiMessage>) {
        self.sender.replace(Some(sender));
    }

    pub(crate) fn update_firewall(
        &self,
        rules: &[FirewallRule],
        status: Option<&FirewallStatus>,
        error: Option<&str>,
        apps: &[netcenter_core::ApplicationSnapshot],
    ) {
        // Update preallocated app rows
        self.update_applications(apps);

        // Update local rules cache
        self.rules.replace(rules.to_vec());

        // Refresh currently active target rules view
        let display_name = self.selected_display_name.borrow();
        let target_key = self.selected_target.borrow();
        Self::refresh_rules_ui(
            &self.rules_list_box,
            &self.rules_header_label,
            &display_name,
            &target_key,
            self.rules.clone(),
            self.sender.clone(),
        );

        // Update the status banner text
        let banner_text = firewall_status_banner_text(status, error);
        self.prototype_banner.set_title(&banner_text);
    }

    pub(crate) fn update_applications(&self, apps: &[netcenter_core::ApplicationSnapshot]) {
        // Update preallocated app rows
        for (i, ar) in self.app_rows.iter().enumerate() {
            if let Some(app) = apps.get(i) {
                ar.identity_key.replace(Some(app.identity.to_string()));
                ar.display_name.replace(Some(app.display_name.clone()));
                ar.row.set_title(&app.display_name);
                ar.row.set_subtitle(&app.primary_exe_path);

                let icon_name = app
                    .icon_name
                    .as_deref()
                    .unwrap_or("application-x-executable-symbolic");
                ar.icon.set_icon_name(Some(icon_name));
                ar.row.set_visible(true);
            } else {
                ar.identity_key.replace(None);
                ar.display_name.replace(None);
                ar.row.set_visible(false);
            }
        }
    }

    fn refresh_rules_ui(
        list_box: &gtk::ListBox,
        header_label: &gtk::Label,
        display_name: &str,
        target_key: &str,
        rules: Rc<RefCell<Vec<FirewallRule>>>,
        sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
    ) {
        // Update header label
        header_label.set_label(&format!("{display_name} Rules"));

        // Clear existing children in rules_list_box
        while let Some(child) = list_box.first_child() {
            list_box.remove(&child);
        }

        let rules_list = rules.borrow();
        let target_rules = rules_for_target(&rules_list, target_key);

        for r in target_rules {
            let row = gtk::ListBoxRow::new();
            let hbox = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(12)
                .margin_start(12)
                .margin_end(12)
                .margin_top(8)
                .margin_bottom(8)
                .build();

            // Icon indicating Allow/Block
            let icon_name = match r.action {
                FirewallAction::Allow => "emblem-ok-symbolic",
                FirewallAction::Block => "dialog-error-symbolic",
            };
            let icon = gtk::Image::from_icon_name(icon_name);
            icon.set_pixel_size(20);
            if r.action == FirewallAction::Allow {
                icon.add_css_class("success");
            } else {
                icon.add_css_class("error");
            }
            hbox.append(&icon);

            // Summary Text using firewall_rule_summary
            let desc = firewall_rule_summary(r);
            let desc_label = gtk::Label::builder()
                .label(&desc)
                .hexpand(true)
                .xalign(0.0)
                .build();
            hbox.append(&desc_label);

            // Switch
            let sw = gtk::Switch::builder()
                .active(r.enabled)
                .valign(gtk::Align::Center)
                .build();
            let sender_toggle = sender.clone();
            let rule_id = r.id.clone();
            sw.connect_state_set(move |_, state| {
                let Some(snd) = sender_toggle.borrow().as_ref().cloned() else {
                    return glib::Propagation::Stop;
                };
                crate::dbus::set_firewall_rule_enabled(snd, rule_id.clone(), state);
                glib::Propagation::Proceed
            });
            hbox.append(&sw);

            // Trash/Delete Button
            let del_btn = gtk::Button::builder()
                .icon_name("user-trash-symbolic")
                .css_classes(["flat"])
                .valign(gtk::Align::Center)
                .build();
            let sender_del = sender.clone();
            let rule_id_del = r.id.clone();
            del_btn.connect_clicked(move |_| {
                if let Some(snd) = sender_del.borrow().as_ref().cloned() {
                    crate::dbus::remove_firewall_rule(snd, rule_id_del.clone());
                }
            });
            hbox.append(&del_btn);

            row.set_child(Some(&hbox));
            list_box.append(&row);
        }
    }

    fn show_add_rule_dialog(
        parent: &gtk::Window,
        target_key: Rc<RefCell<String>>,
        display_name: Rc<RefCell<String>>,
        sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
    ) {
        Self::show_add_rule_dialog_prefilled(
            parent,
            target_key,
            display_name,
            FirewallProtocol::Tcp,
            None,
            None,
            sender,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn show_add_rule_dialog_prefilled(
        parent: &gtk::Window,
        target_key: Rc<RefCell<String>>,
        display_name: Rc<RefCell<String>>,
        prefill_proto: FirewallProtocol,
        prefill_port: Option<String>,
        prefill_ip: Option<String>,
        sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
    ) {
        let dialog = gtk::Window::builder()
            .title("Add Firewall Rule")
            .transient_for(parent)
            .modal(true)
            .default_width(340)
            .destroy_with_parent(true)
            .build();

        let vbox = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .margin_start(18)
            .margin_end(18)
            .margin_top(18)
            .margin_bottom(18)
            .build();

        // Target Info Row
        let target_info_label = gtk::Label::builder()
            .label(format!("Adding rule for: {}", display_name.borrow()))
            .css_classes(["dim-label"])
            .xalign(0.0)
            .build();
        vbox.append(&target_info_label);

        // Action selector
        let action_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        action_box.append(&gtk::Label::builder().label("Action").xalign(0.0).build());
        let action_dropdown = gtk::DropDown::from_strings(&["Allow", "Block"]);
        action_box.append(&action_dropdown);
        vbox.append(&action_box);

        // Protocol selector
        let proto_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        proto_box.append(&gtk::Label::builder().label("Protocol").xalign(0.0).build());
        let proto_dropdown = gtk::DropDown::from_strings(&["TCP", "UDP", "TCP/UDP"]);
        proto_box.append(&proto_dropdown);
        vbox.append(&proto_box);

        let proto_idx = match prefill_proto {
            FirewallProtocol::Tcp => 0,
            FirewallProtocol::Udp => 1,
            FirewallProtocol::Both => 2,
        };
        proto_dropdown.set_selected(proto_idx);

        // Host / IP / CIDR entry
        let ip_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        ip_box.append(
            &gtk::Label::builder()
                .label("Host / IP / CIDR Address (Optional)")
                .xalign(0.0)
                .build(),
        );
        let ip_entry = gtk::Entry::builder()
            .placeholder_text("e.g., microsoft.com, 1.1.1.1, 192.168.0.0/16")
            .build();
        if let Some(ip) = prefill_ip {
            ip_entry.set_text(&ip);
        }
        ip_box.append(&ip_entry);
        vbox.append(&ip_box);

        // Port entry
        let port_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        port_box.append(
            &gtk::Label::builder()
                .label("Port / Port Range (Optional)")
                .xalign(0.0)
                .build(),
        );
        let port_entry = gtk::Entry::builder()
            .placeholder_text("e.g., 443, 8080, 8000-8010")
            .build();
        if let Some(port) = prefill_port {
            port_entry.set_text(&port);
        }
        port_box.append(&port_entry);
        vbox.append(&port_box);

        // Button Box
        let btn_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .halign(gtk::Align::End)
            .margin_top(8)
            .build();

        let cancel_btn = gtk::Button::builder().label("Cancel").build();
        let add_btn = gtk::Button::builder()
            .label("Add")
            .css_classes(["suggested-action"])
            .build();
        btn_box.append(&cancel_btn);
        btn_box.append(&add_btn);

        let error_label = gtk::Label::builder()
            .xalign(0.0)
            .visible(false)
            .wrap(true)
            .css_classes(["error"])
            .build();
        vbox.append(&error_label);

        vbox.append(&btn_box);

        dialog.set_child(Some(&vbox));

        // Signal handlers
        let dialog_cancel = dialog.clone();
        cancel_btn.connect_clicked(move |_| {
            dialog_cancel.close();
        });

        let dialog_add = dialog.clone();
        let target_key_add = target_key.clone();
        let error_label_add = error_label.clone();
        let sender_add = sender.clone();

        add_btn.connect_clicked(move |_| {
            let action_idx = action_dropdown.selected();
            let action = if action_idx == 0 {
                FirewallAction::Allow
            } else {
                FirewallAction::Block
            };

            let proto_idx = proto_dropdown.selected();
            let protocol = match proto_idx {
                0 => FirewallProtocol::Tcp,
                1 => FirewallProtocol::Udp,
                _ => FirewallProtocol::Both,
            };

            let port = port_entry.text().trim().to_string();
            let ip = ip_entry.text().trim().to_string();

            let port_spec = match parse_firewall_port(&port) {
                Ok(p) => p,
                Err(err) => {
                    error_label_add.set_text(&format!("Error: {}", err));
                    error_label_add.set_visible(true);
                    return;
                }
            };

            let endpoint = match parse_firewall_endpoint(&ip) {
                Ok(ep) => ep,
                Err(err) => {
                    error_label_add.set_text(&format!("Error: {}", err));
                    error_label_add.set_visible(true);
                    return;
                }
            };

            let key = target_key_add.borrow().clone();
            let target = if key == "global" {
                FirewallTarget::Global
            } else {
                match key.parse::<AppIdentity>() {
                    Ok(app) => FirewallTarget::Application(app),
                    Err(err) => {
                        error_label_add.set_text(&format!("Error: {}", err));
                        error_label_add.set_visible(true);
                        return;
                    }
                }
            };

            let rule = FirewallRule {
                id: glib::uuid_string_random().to_string(),
                target,
                direction: FirewallDirection::Outbound,
                action,
                protocol,
                endpoint,
                port: port_spec,
                priority: 0,
                enabled: true,
                description: None,
            };

            if let Err(err) = validate_firewall_rule(&rule) {
                error_label_add.set_text(&format!("Error: {}", err));
                error_label_add.set_visible(true);
                return;
            }

            let Some(snd) = sender_add.borrow().as_ref().cloned() else {
                error_label_add.set_text("Error: Firewall service is not connected yet.");
                error_label_add.set_visible(true);
                return;
            };
            crate::dbus::save_firewall_rule(snd, rule);

            dialog_add.close();
        });

        dialog.present();
    }

    #[allow(clippy::too_many_arguments, clippy::collapsible_if)]
    fn generate_mock_log_event(
        log_list_box: &gtk::ListBox,
        rules: Rc<RefCell<Vec<FirewallRule>>>,
        parent_window: gtk::Window,
        selected_target: Rc<RefCell<String>>,
        selected_display_name: Rc<RefCell<String>>,
        sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
    ) {
        // 1. Remove initial placeholder if present
        if let Some(row) = log_list_box
            .first_child()
            .and_then(|c| c.downcast::<gtk::ListBoxRow>().ok())
        {
            if let Some(lbl) = row.child().and_then(|c| c.downcast::<gtk::Label>().ok()) {
                let text = lbl.label();
                if text.contains("active") || text.contains("inactive") {
                    log_list_box.remove(&row);
                }
            }
        }

        // Limit logs list length to 50
        let mut count = 0;
        let mut child = log_list_box.first_child();
        while child.is_some() {
            count += 1;
            child = child.unwrap().next_sibling();
        }
        if count >= 50 {
            let _ = log_list_box
                .first_child()
                .map(|first| log_list_box.remove(&first));
        }

        // 2. Mock connection details
        let mocks = crate::firewall::mock_data::MOCK_CONNECTIONS;
        let idx = glib::random_int_range(0, mocks.len() as i32) as usize;
        let mock = &mocks[idx];
        let app_name = mock.app_name;
        let app_identity = mock.app_identity;
        let dest_ip = mock.dest_ip;
        let dest_port = mock.dest_port;
        let protocol = mock.protocol;

        // Check if blocked by rules
        let app_rules = rules.borrow();
        let matches_rule = |r: &FirewallRule| {
            if !r.enabled {
                return false;
            }
            let direction_matches = matches!(
                r.direction,
                FirewallDirection::Outbound | FirewallDirection::Both
            );
            if !direction_matches {
                return false;
            }
            // Check protocol
            let proto_matches = r.protocol == FirewallProtocol::Both
                || protocol == FirewallProtocol::Both
                || r.protocol == protocol;
            if !proto_matches {
                return false;
            }
            // Check port
            let port_matches = match &r.port {
                FirewallPortSpec::Any => true,
                FirewallPortSpec::Single(p) => *p == dest_port,
                FirewallPortSpec::Range { start, end } => dest_port >= *start && dest_port <= *end,
            };
            if !port_matches {
                return false;
            }
            // Check endpoint
            match &r.endpoint {
                FirewallEndpoint::Any => true,
                FirewallEndpoint::Ip(ip) => {
                    if let Ok(dest) = dest_ip.parse::<std::net::IpAddr>() {
                        dest == *ip
                    } else {
                        false
                    }
                }
                FirewallEndpoint::Cidr(cidr) => {
                    if let Ok(dest) = dest_ip.parse::<std::net::IpAddr>() {
                        match (dest, cidr) {
                            (std::net::IpAddr::V4(v4), IpCidr::V4 { addr, prefix }) => {
                                let ip_u32 = u32::from(v4);
                                let subnet_u32 = u32::from(*addr);
                                let mask = if *prefix == 0 {
                                    0
                                } else {
                                    !0u32 << (32 - prefix)
                                };
                                (ip_u32 & mask) == (subnet_u32 & mask)
                            }
                            (std::net::IpAddr::V6(v6), IpCidr::V6 { addr, prefix }) => {
                                let ip_u128 = u128::from(v6);
                                let subnet_u128 = u128::from(*addr);
                                let mask = if *prefix == 0 {
                                    0
                                } else {
                                    !0u128 << (128 - prefix)
                                };
                                (ip_u128 & mask) == (subnet_u128 & mask)
                            }
                            _ => false,
                        }
                    } else {
                        false
                    }
                }
                FirewallEndpoint::Hostname(host) => dest_ip == host,
            }
        };

        let global_rules = rules_for_target(&app_rules, "global");
        let target_rules = rules_for_target(&app_rules, app_identity);

        let is_blocked = global_rules
            .iter()
            .any(|r| r.action == FirewallAction::Block && matches_rule(r))
            || target_rules
                .iter()
                .any(|r| r.action == FirewallAction::Block && matches_rule(r));

        let action = if is_blocked {
            FirewallAction::Block
        } else {
            FirewallAction::Allow
        };

        // Create log row UI
        let local_time = glib::DateTime::now_local().unwrap();
        let timestamp = local_time.format("%H:%M:%S").unwrap().to_string();

        let log_row = gtk::ListBoxRow::new();
        let hbox = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .margin_start(12)
            .margin_end(12)
            .margin_top(8)
            .margin_bottom(8)
            .build();

        let time_lbl = gtk::Label::builder()
            .label(&timestamp)
            .css_classes(["dim-label"])
            .build();
        hbox.append(&time_lbl);

        let app_lbl = gtk::Label::builder()
            .label(app_name)
            .css_classes(["heading"])
            .build();
        hbox.append(&app_lbl);

        let details_lbl = gtk::Label::builder()
            .label(format!(
                "Outbound {} to {}:{}",
                protocol.as_str(),
                dest_ip,
                dest_port
            ))
            .hexpand(true)
            .xalign(0.0)
            .build();
        hbox.append(&details_lbl);

        let badge = gtk::Label::builder()
            .label(action.as_str().to_uppercase())
            .css_classes([
                "pill",
                if action == FirewallAction::Allow {
                    "success"
                } else {
                    "error"
                },
            ])
            .build();
        hbox.append(&badge);

        log_row.set_child(Some(&hbox));

        // Store event on row
        let event = FirewallLogEvent {
            timestamp,
            app_display_name: app_name.to_string(),
            app_identity: app_identity.to_string(),
            protocol,
            dest_ip: dest_ip.to_string(),
            dest_port,
            action,
        };
        unsafe {
            log_row.set_data("event", event.clone());
        }

        // Add gesture for right-click context menu
        let gesture = gtk::GestureClick::builder().button(3).build();

        let row_capture = log_row.clone();
        let parent_window_capture = parent_window.clone();
        let selected_target_capture = selected_target.clone();
        let selected_display_name_capture = selected_display_name.clone();
        let sender_capture = sender.clone();

        gesture.connect_released(move |g, _press, x, y| {
            g.set_state(gtk::EventSequenceState::Claimed);
            let event_opt: Option<FirewallLogEvent> = unsafe {
                row_capture
                    .data::<FirewallLogEvent>("event")
                    .map(|e| e.as_ref().clone())
            };
            if let Some(event) = event_opt {
                let popover = gtk::Popover::new();
                popover.set_parent(&row_capture);
                popover.set_has_arrow(true);
                popover.set_pointing_to(Some(&gtk::gdk::Rectangle::new(x as i32, y as i32, 1, 1)));

                let menu_vbox = gtk::Box::builder()
                    .orientation(gtk::Orientation::Vertical)
                    .spacing(4)
                    .margin_start(6)
                    .margin_end(6)
                    .margin_top(6)
                    .margin_bottom(6)
                    .build();

                let copy_btn = gtk::Button::builder()
                    .label("Copy connection details")
                    .css_classes(["flat"])
                    .halign(gtk::Align::Start)
                    .build();
                let event_copy = event.clone();
                let popover_copy = popover.clone();
                copy_btn.connect_clicked(move |_| {
                    let clipboard = gtk::gdk::Display::default().unwrap().clipboard();
                    let text = format!(
                        "Connection: Outbound {} to {}:{} ({})\nAction: {}\nTime: {}",
                        event_copy.protocol.as_str(),
                        event_copy.dest_ip,
                        event_copy.dest_port,
                        event_copy.app_display_name,
                        event_copy.action.as_str(),
                        event_copy.timestamp
                    );
                    clipboard.set_text(&text);
                    popover_copy.popdown();
                });
                menu_vbox.append(&copy_btn);

                let add_rule_btn = gtk::Button::builder()
                    .label("Create Firewall Rule for this connection")
                    .css_classes(["flat"])
                    .halign(gtk::Align::Start)
                    .build();
                let event_rule = event.clone();
                let popover_rule = popover.clone();
                let parent_window_add = parent_window_capture.clone();
                let selected_target_add = selected_target_capture.clone();
                let selected_display_name_add = selected_display_name_capture.clone();
                let sender_add = sender_capture.clone();

                add_rule_btn.connect_clicked(move |_| {
                    popover_rule.popdown();
                    Self::show_add_rule_dialog_prefilled(
                        &parent_window_add,
                        selected_target_add.clone(),
                        selected_display_name_add.clone(),
                        event_rule.protocol,
                        Some(event_rule.dest_port.to_string()),
                        Some(event_rule.dest_ip.clone()),
                        sender_add.clone(),
                    );
                });
                menu_vbox.append(&add_rule_btn);

                popover.set_child(Some(&menu_vbox));
                popover.popup();
            }
        });
        log_row.add_controller(gesture);

        log_list_box.append(&log_row);
    }

    fn show_log_details_dialog(parent: &gtk::Window, event: &FirewallLogEvent) {
        let dialog = gtk::Window::builder()
            .title("Connection Log Details")
            .transient_for(parent)
            .modal(true)
            .default_width(360)
            .destroy_with_parent(true)
            .build();

        let vbox = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(12)
            .margin_start(18)
            .margin_end(18)
            .margin_top(18)
            .margin_bottom(18)
            .build();

        let add_detail = |vbox: &gtk::Box, label: &str, value: &str| {
            let row_box = gtk::Box::builder()
                .orientation(gtk::Orientation::Horizontal)
                .spacing(12)
                .build();
            let label_widget = gtk::Label::builder()
                .label(label)
                .css_classes(["dim-label"])
                .xalign(0.0)
                .build();
            let val_widget = gtk::Label::builder()
                .label(value)
                .xalign(1.0)
                .hexpand(true)
                .selectable(true)
                .build();
            row_box.append(&label_widget);
            row_box.append(&val_widget);
            vbox.append(&row_box);
        };

        add_detail(&vbox, "Timestamp:", &event.timestamp);
        add_detail(&vbox, "Application:", &event.app_display_name);
        add_detail(&vbox, "Protocol:", event.protocol.as_str());
        add_detail(&vbox, "Destination IP:", &event.dest_ip);
        add_detail(&vbox, "Destination Port:", &event.dest_port.to_string());

        let action_str = event.action.as_str().to_uppercase();
        let action_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .build();
        action_box.append(
            &gtk::Label::builder()
                .label("Action:")
                .css_classes(["dim-label"])
                .xalign(0.0)
                .build(),
        );
        let badge = gtk::Label::builder()
            .label(&action_str)
            .css_classes([
                "pill",
                if event.action == FirewallAction::Allow {
                    "success"
                } else {
                    "error"
                },
            ])
            .xalign(1.0)
            .hexpand(true)
            .build();
        action_box.append(&badge);
        vbox.append(&action_box);

        let close_btn = gtk::Button::builder().label("Close").margin_top(8).build();
        let dialog_close = dialog.clone();
        close_btn.connect_clicked(move |_| {
            dialog_close.close();
        });
        vbox.append(&close_btn);

        dialog.set_child(Some(&vbox));
        dialog.present();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::{
        AppIdentity, FirewallAction, FirewallDirection, FirewallEndpoint, FirewallPortSpec,
        FirewallProtocol, FirewallRule, FirewallStatus, FirewallTarget,
    };

    #[test]
    fn test_firewall_action_as_str() {
        assert_eq!(FirewallAction::Allow.as_str(), "Allow");
        assert_eq!(FirewallAction::Block.as_str(), "Block");
    }

    #[test]
    fn test_firewall_protocol_as_str() {
        assert_eq!(FirewallProtocol::Tcp.as_str(), "TCP");
        assert_eq!(FirewallProtocol::Udp.as_str(), "UDP");
        assert_eq!(FirewallProtocol::Both.as_str(), "TCP/UDP");
    }

    #[test]
    fn test_target_key_helper() {
        assert_eq!(firewall_target_key(&FirewallTarget::Global), "global");
        let app = AppIdentity::DesktopId("firefox".to_string());
        assert_eq!(
            firewall_target_key(&FirewallTarget::Application(app)),
            "desktop://firefox"
        );
    }

    #[test]
    fn test_rule_matches_target() {
        let rule_global = FirewallRule {
            id: "1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Allow,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        let app = AppIdentity::DesktopId("firefox".to_string());
        let rule_app = FirewallRule {
            id: "2".to_string(),
            target: FirewallTarget::Application(app),
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Udp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };

        assert!(rule_matches_target(&rule_global, "global"));
        assert!(!rule_matches_target(&rule_global, "desktop://firefox"));
        assert!(rule_matches_target(&rule_app, "desktop://firefox"));
        assert!(!rule_matches_target(&rule_app, "global"));
    }

    #[test]
    fn test_grouping_and_filtering() {
        let app_firefox = AppIdentity::DesktopId("firefox".to_string());
        let app_chrome = AppIdentity::DesktopId("chrome".to_string());

        let rules = vec![
            FirewallRule {
                id: "1".to_string(),
                target: FirewallTarget::Global,
                direction: FirewallDirection::Outbound,
                action: FirewallAction::Allow,
                protocol: FirewallProtocol::Tcp,
                endpoint: FirewallEndpoint::Any,
                port: FirewallPortSpec::Any,
                priority: 0,
                enabled: true,
                description: None,
            },
            FirewallRule {
                id: "2".to_string(),
                target: FirewallTarget::Application(app_firefox.clone()),
                direction: FirewallDirection::Outbound,
                action: FirewallAction::Block,
                protocol: FirewallProtocol::Tcp,
                endpoint: FirewallEndpoint::Any,
                port: FirewallPortSpec::Any,
                priority: 0,
                enabled: false, // disabled rule
                description: None,
            },
            FirewallRule {
                id: "3".to_string(),
                target: FirewallTarget::Application(app_chrome.clone()),
                direction: FirewallDirection::Outbound,
                action: FirewallAction::Block,
                protocol: FirewallProtocol::Tcp,
                endpoint: FirewallEndpoint::Any,
                port: FirewallPortSpec::Any,
                priority: 0,
                enabled: true,
                description: None,
            },
        ];

        let global_filtered = rules_for_target(&rules, "global");
        assert_eq!(global_filtered.len(), 1);
        assert_eq!(global_filtered[0].id, "1");

        let firefox_filtered = rules_for_target(&rules, "desktop://firefox");
        assert_eq!(firefox_filtered.len(), 1);
        assert_eq!(firefox_filtered[0].id, "2"); // disabled rule still shows

        let chrome_filtered = rules_for_target(&rules, "desktop://chrome");
        assert_eq!(chrome_filtered.len(), 1);
        assert_eq!(chrome_filtered[0].id, "3");

        let non_existent_filtered = rules_for_target(&rules, "desktop://non-existent");
        assert!(non_existent_filtered.is_empty());
    }

    #[test]
    fn test_rule_summary_helper() {
        let rule1 = FirewallRule {
            id: "1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Allow,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        assert_eq!(firewall_rule_summary(&rule1), "Allow outbound TCP");

        let rule2 = FirewallRule {
            id: "2".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Inbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Udp,
            endpoint: FirewallEndpoint::Ip("8.8.8.8".parse().unwrap()),
            port: FirewallPortSpec::Single(53),
            priority: 0,
            enabled: true,
            description: None,
        };
        assert_eq!(
            firewall_rule_summary(&rule2),
            "Block inbound UDP to 8.8.8.8 on port 53"
        );

        let rule3 = FirewallRule {
            id: "3".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Both,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Both,
            endpoint: FirewallEndpoint::Hostname("example.com".to_string()),
            port: FirewallPortSpec::Range {
                start: 80,
                end: 443,
            },
            priority: 0,
            enabled: true,
            description: None,
        };
        assert_eq!(
            firewall_rule_summary(&rule3),
            "Block inbound/outbound TCP/UDP to example.com on ports 80-443"
        );
    }

    #[test]
    fn test_status_banner_text() {
        // Load error
        assert_eq!(
            firewall_status_banner_text(None, Some("some error")),
            "Firewall rules could not be loaded from netcenterd."
        );

        // Unsupported enforcement
        let status_unsupported = FirewallStatus {
            enforcement_supported: false,
            enforcement_enabled: false,
            active: false,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
        };
        assert_eq!(
            firewall_status_banner_text(Some(&status_unsupported), None),
            "Firewall rules are saved, but enforcement is not implemented yet."
        );

        // Active enforcement
        let status_active = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: true,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
        };
        assert_eq!(
            firewall_status_banner_text(Some(&status_active), None),
            "Firewall enforcement is active."
        );

        // Inactive enforcement
        let status_inactive = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: false,
            active: false,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
        };
        assert_eq!(
            firewall_status_banner_text(Some(&status_inactive), None),
            "Firewall enforcement is inactive."
        );
    }

    #[test]
    fn test_ensure_mock_data_is_not_source_of_rules() {
        let rules = vec![FirewallRule {
            id: "real-rule".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        }];

        assert!(!crate::firewall::mock_data::MOCK_CONNECTIONS.is_empty());
        assert_eq!(rules_for_target(&rules, "global").len(), 1);
        assert!(rules_for_target(&[], "global").is_empty());
    }

    #[test]
    fn test_serialization_helpers() {
        let rule = FirewallRule {
            id: "test-id".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Allow,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        let rule_json = serde_json::to_string(&rule).unwrap();
        let rule_deserialized: FirewallRule = serde_json::from_str(&rule_json).unwrap();
        assert_eq!(rule, rule_deserialized);

        let status = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: true,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
        };
        let status_json = serde_json::to_string(&status).unwrap();
        let status_deserialized: FirewallStatus = serde_json::from_str(&status_json).unwrap();
        assert_eq!(status, status_deserialized);
    }

    #[test]
    fn test_save_operation_validation() {
        // Invalid rule: empty ID
        let invalid_rule = FirewallRule {
            id: "".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Allow,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        assert!(validate_firewall_rule(&invalid_rule).is_err());
    }
}
