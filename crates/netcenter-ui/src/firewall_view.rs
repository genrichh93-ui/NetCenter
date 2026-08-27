use adw::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::mpsc;

#[cfg(test)]
use crate::firewall::model::FirewallLogEvent;
use netcenter_core::{
    AppIdentity, FirewallAction, FirewallDirection, FirewallEndpoint, FirewallPortSpec,
    FirewallProtocol, FirewallRule, FirewallStatus, FirewallTarget, IpCidr,
    aggregate_firewall_events, parse_firewall_endpoint, parse_firewall_port,
    validate_firewall_rule,
};

const PORT_FIELD_DEFAULT_LABEL: &str = "Port / Port Range (Optional)";
/// Maximum number of rule-match events shown in the live feed.
const FIREWALL_EVENT_FEED_LIMIT: usize = 30;
/// Merge packet-by-packet kernel events from the same short connection burst.
const FIREWALL_EVENT_AGGREGATION_WINDOW_SECS: u64 = 5;
const PORT_FIELD_DISABLED_LABEL: &str = "Ports are only available for TCP and UDP protocols";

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
    pub sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
    pub status_banner: adw::Banner,
    pub status_counters_label: gtk::Label,
    pub status_summary_label: gtk::Label,
    pub events_list_box: gtk::ListBox,
    pub clear_logs_button: gtk::Button,
    pub enforcement_switch: gtk::Switch,
    pub enforcement_switch_updating: Rc<Cell<bool>>,
}

// Pure helper functions
pub(crate) fn firewall_target_key(target: &FirewallTarget) -> String {
    target.to_string()
}

/// Formats a single rule-match activity event row. Uses the human-readable
/// rule summary when the rule is still known to the UI.
pub(crate) fn firewall_event_row_parts(
    event: &netcenter_core::FirewallEvent,
    rules: &[FirewallRule],
    apps: &[netcenter_core::ApplicationSnapshot],
) -> (String, String) {
    let rule = rules.iter().find(|rule| rule.id == event.rule_id);
    let title = rule
        .map(firewall_rule_summary)
        .unwrap_or_else(|| format!("Unknown rule ({})", event.rule_id));
    let origin = match rule.map(|rule| &rule.target) {
        Some(FirewallTarget::Global) => "Global rule".to_string(),
        Some(FirewallTarget::Application(identity)) => {
            let app_name = apps
                .iter()
                .find(|app| &app.identity == identity)
                .map(|app| app.display_name.clone())
                .unwrap_or_else(|| friendly_app_identity(identity));
            format!("App rule · {app_name}")
        }
        None => "Deleted or unavailable rule".to_string(),
    };
    let packet_word = if event.packets_delta == 1 {
        "packet"
    } else {
        "packets"
    };
    let mut subtitle = format!(
        "{} · {} · {} {}",
        origin,
        firewall_event_local_time(event.timestamp),
        event.packets_delta,
        packet_word
    );
    if event.bytes_delta > 0 {
        subtitle.push_str(&format!(" / {}", format_firewall_bytes(event.bytes_delta)));
    }
    if let Some(reason) = event.reason.as_deref() {
        subtitle.push_str(&format!(" · {}", firewall_event_reason_label(reason)));
    }
    (title, subtitle)
}

fn firewall_event_local_time(timestamp: u64) -> String {
    i64::try_from(timestamp)
        .ok()
        .and_then(|timestamp| glib::DateTime::from_unix_local(timestamp).ok())
        .and_then(|date_time| date_time.format("%d.%m.%Y %H:%M:%S").ok())
        .map(|formatted| formatted.to_string())
        .unwrap_or_else(|| "Unknown time".to_string())
}

fn firewall_event_reason_label(reason: &str) -> &str {
    match reason {
        "sni_block" => "TLS hostname blocked",
        "learned_block" => "Learned domain address blocked",
        "l4_rule" => "IP/port rule matched",
        "ech_drop" => "Encrypted ClientHello retry",
        "no_sni_strict" => "Uninspectable TLS blocked",
        "quic_fallback" => "QUIC fallback",
        _ => reason,
    }
}

fn friendly_app_identity(identity: &AppIdentity) -> String {
    match identity {
        AppIdentity::DesktopId(name)
        | AppIdentity::SystemdScope(name)
        | AppIdentity::ProcessName(name) => name.clone(),
        AppIdentity::ExePath(path) | AppIdentity::CgroupPath(path) => std::path::Path::new(path)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(path)
            .to_string(),
    }
}

/// Events with the synthetic `bpf:0` handle are enforcement mechanisms such
/// as QUIC fallback or ECH retry, not matches of a user-created rule. Keep
/// them available to diagnostics/CLI, but do not clutter the GUI activity
/// feed with a title that cannot identify a rule.
pub(crate) fn firewall_event_is_user_visible(event: &netcenter_core::FirewallEvent) -> bool {
    event.rule_id != "bpf:0"
}

/// The banner is only shown for conditions the user must act on: load errors
/// or enabled-but-inactive enforcement. A healthy active state stays quiet.
pub(crate) fn firewall_banner_should_reveal(
    status: Option<&FirewallStatus>,
    error: Option<&str>,
) -> bool {
    if error.is_some() {
        return true;
    }
    match status {
        None => true,
        Some(status) => status.enforcement_enabled && !status.active,
    }
}

/// Compact one-line backend/state/freshness summary.
pub(crate) fn firewall_status_summary(status: Option<&FirewallStatus>) -> String {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    firewall_status_summary_with_now(status, now_unix)
}

pub(crate) fn firewall_status_summary_with_now(
    status: Option<&FirewallStatus>,
    now_unix: u64,
) -> String {
    let freshness = status
        .and_then(|s| s.counters_refreshed_at)
        .map(|ts| relative_time(now_unix, ts))
        .unwrap_or_else(|| "never".to_string());

    match status {
        None => "Waiting for daemon status…".to_string(),
        Some(status) if !status.enforcement_enabled => {
            format!("nftables · enforcement off · updated {freshness}")
        }
        Some(status) if !status.active => {
            if let Some(ref msg) = status.message {
                if msg == "Enforcement is paused" {
                    "nftables · paused".to_string()
                } else if msg == "Firewall status not applied yet" {
                    "nftables · starting…".to_string()
                } else {
                    format!("nftables · error: {msg}")
                }
            } else {
                "nftables · starting…".to_string()
            }
        }
        Some(status) => {
            let rules_with_hits = status
                .rule_counters
                .iter()
                .filter(|c| c.packets > 0)
                .count();
            format!(
                "nftables · {} rule{} with hits · updated {}",
                rules_with_hits,
                if rules_with_hits == 1 { "" } else { "s" },
                freshness
            )
        }
    }
}

const FIREWALL_COUNTER_LINES_LIMIT: usize = 4;

/// Compact per-rule totals using human-readable rule names. Returns an empty
/// string when no counters have hits yet; more than the cap collapses into a
/// summary line.
pub(crate) fn firewall_counters_compact(
    status: Option<&FirewallStatus>,
    rules: &[FirewallRule],
) -> String {
    let Some(status) = status else {
        return String::new();
    };
    let hit_rules: Vec<_> = status
        .rule_counters
        .iter()
        .filter(|c| c.packets > 0)
        .collect();
    if hit_rules.is_empty() {
        return String::new();
    }

    let name_for = |rule_id: &str| -> String {
        rules
            .iter()
            .find(|rule| rule.id == rule_id)
            .map(firewall_rule_summary)
            .unwrap_or_else(|| format!("rule {rule_id}"))
    };

    let mut lines: Vec<String> = hit_rules
        .iter()
        .take(FIREWALL_COUNTER_LINES_LIMIT)
        .map(|counter| {
            format!(
                "{} — {} pkts / {} total",
                name_for(&counter.rule_id),
                counter.packets,
                format_firewall_bytes(counter.bytes)
            )
        })
        .collect();

    let remaining = hit_rules.len() - lines.len();
    if remaining > 0 {
        lines.push(format!("+{remaining} more rules with hits"));
    }
    lines.join("\n")
}

/// Human-readable byte count without column padding.
pub(crate) fn format_firewall_bytes(bytes: u64) -> String {
    let value = bytes as f64;
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", value / 1_000_000_000.0)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", value / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", value / 1_000.0)
    } else {
        format!("{bytes} B")
    }
}

/// Relative time for "updated …" labels. Assumes `now >= timestamp`.
pub(crate) fn relative_time(now_unix: u64, timestamp: u64) -> String {
    let elapsed = now_unix.saturating_sub(timestamp);
    match elapsed {
        0..=4 => "just now".to_string(),
        5..=59 => format!("{elapsed}s ago"),
        60..=3599 => format!("{}m ago", elapsed / 60),
        3600..=86_399 => format!("{}h ago", elapsed / 3600),
        _ => format!("{}d ago", elapsed / 86_400),
    }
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
pub(crate) fn protocol_to_dropdown_index(proto: FirewallProtocol) -> u32 {
    match proto {
        FirewallProtocol::Tcp => 0,
        FirewallProtocol::Udp => 1,
        FirewallProtocol::Both => 2,
        FirewallProtocol::Icmp => 3,
        FirewallProtocol::Icmpv6 => 4,
        FirewallProtocol::Any => 5,
    }
}

pub(crate) fn dropdown_index_to_protocol(index: u32) -> Option<FirewallProtocol> {
    match index {
        0 => Some(FirewallProtocol::Tcp),
        1 => Some(FirewallProtocol::Udp),
        2 => Some(FirewallProtocol::Both),
        3 => Some(FirewallProtocol::Icmp),
        4 => Some(FirewallProtocol::Icmpv6),
        5 => Some(FirewallProtocol::Any),
        _ => None,
    }
}

pub(crate) const DIRECTION_DROPDOWN_LABELS: [&str; 3] = ["Outbound", "Inbound", "Outbound/Inbound"];

pub(crate) fn direction_to_dropdown_index(direction: FirewallDirection) -> u32 {
    match direction {
        FirewallDirection::Outbound => 0,
        FirewallDirection::Inbound => 1,
        FirewallDirection::Both => 2,
    }
}

pub(crate) fn dropdown_index_to_direction(index: u32) -> Option<FirewallDirection> {
    match index {
        0 => Some(FirewallDirection::Outbound),
        1 => Some(FirewallDirection::Inbound),
        2 => Some(FirewallDirection::Both),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PortFieldState {
    pub sensitive: bool,
    pub label: &'static str,
    pub clear_value: bool,
}

pub(crate) fn port_field_state_for_protocol(protocol: FirewallProtocol) -> PortFieldState {
    if protocol.supports_ports() {
        PortFieldState {
            sensitive: true,
            label: PORT_FIELD_DEFAULT_LABEL,
            clear_value: false,
        }
    } else {
        PortFieldState {
            sensitive: false,
            label: PORT_FIELD_DISABLED_LABEL,
            clear_value: true,
        }
    }
}

#[cfg(test)]
pub(crate) fn protocol_matches(
    rule_protocol: FirewallProtocol,
    event_protocol: FirewallProtocol,
) -> bool {
    match rule_protocol {
        FirewallProtocol::Any => true,
        FirewallProtocol::Both => {
            event_protocol == FirewallProtocol::Tcp || event_protocol == FirewallProtocol::Udp
        }
        FirewallProtocol::Tcp => event_protocol == FirewallProtocol::Tcp,
        FirewallProtocol::Udp => event_protocol == FirewallProtocol::Udp,
        FirewallProtocol::Icmp => event_protocol == FirewallProtocol::Icmp,
        FirewallProtocol::Icmpv6 => event_protocol == FirewallProtocol::Icmpv6,
    }
}

pub(crate) fn requires_complete_block_confirmation(rule: &FirewallRule) -> bool {
    rule.target == FirewallTarget::Global
        && rule.action == FirewallAction::Block
        && rule.protocol == FirewallProtocol::Any
        && matches!(
            rule.endpoint,
            FirewallEndpoint::Any
                | FirewallEndpoint::Cidr(IpCidr::V4 { prefix: 0, .. })
                | FirewallEndpoint::Cidr(IpCidr::V6 { prefix: 0, .. })
        )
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
    if rule.protocol.supports_ports() {
        match &rule.port {
            FirewallPortSpec::Any => {}
            FirewallPortSpec::Single(port) => desc.push_str(&format!(" on port {port}")),
            FirewallPortSpec::Range { start, end } => {
                desc.push_str(&format!(" on ports {start}-{end}"))
            }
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
        } else if s.enforcement_enabled && !s.active {
            if let Some(ref msg) = s.message {
                if msg == "Enforcement is paused" {
                    "Firewall enforcement is paused.".to_string()
                } else if msg == "Firewall status not applied yet" {
                    "Firewall enforcement is starting…".to_string()
                } else {
                    format!("Firewall enforcement failed to apply: {msg}")
                }
            } else {
                "Firewall enforcement is enabled, but the backend is inactive.".to_string()
            }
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

        // Status banner. The title is replaced with the live enforcement
        // status as soon as the first daemon snapshot arrives; the initial
        // text only covers the brief loading window.
        let status_banner = adw::Banner::builder()
            .title("Firewall status: loading…")
            .revealed(true)
            .build();
        main_box.append(&status_banner);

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
            .height_request(140)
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
        // Master enforcement toggle (persisted via daemon D-Bus).
        let enforcement_label = gtk::Label::builder()
            .label("Enforcement")
            .valign(gtk::Align::Center)
            .build();
        let enforcement_switch = gtk::Switch::builder()
            .active(false)
            .valign(gtk::Align::Center)
            .tooltip_text("Enable or disable firewall enforcement")
            .build();
        rules_header.append(&rules_header_label);
        rules_header.append(&enforcement_label);
        rules_header.append(&enforcement_switch);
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

        // Bottom status panel: compact summary + bounded, scrollable activity
        // feed so the window can never grow beyond the screen.
        let status_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .build();
        let status_header_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .build();
        let status_header = gtk::Label::builder()
            .label("Firewall Activity")
            .xalign(0.0)
            .css_classes(["heading"])
            .hexpand(true)
            .build();
        status_header_box.append(&status_header);
        let clear_logs_content = adw::ButtonContent::builder()
            .icon_name("user-trash-symbolic")
            .label("Clear Logs")
            .build();
        let clear_logs_button = gtk::Button::builder()
            .child(&clear_logs_content)
            .css_classes(["flat"])
            .valign(gtk::Align::Center)
            .tooltip_text("Clear firewall activity logs")
            .build();
        status_header_box.append(&clear_logs_button);
        status_box.append(&status_header_box);

        // One-line backend/state/refresh summary.
        let status_summary_label = gtk::Label::builder()
            .label("Waiting for daemon status…")
            .xalign(0.0)
            .css_classes(["dim-label"])
            .ellipsize(gtk::pango::EllipsizeMode::End)
            .build();
        status_box.append(&status_summary_label);

        // Compact per-rule totals (only rules with hits, capped).
        let status_counters_label = gtk::Label::builder()
            .label("")
            .visible(false)
            .xalign(0.0)
            .wrap(true)
            .css_classes(["monospace", "dim-label"])
            .build();
        status_box.append(&status_counters_label);

        // Live rule-match activity feed inside a fixed-height scroll area
        // (real events derived from nftables counter deltas; newest first).
        let events_scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vscrollbar_policy(gtk::PolicyType::Automatic)
            .height_request(200)
            .build();
        let events_list_box = gtk::ListBox::builder()
            .css_classes(["boxed-list"])
            .selection_mode(gtk::SelectionMode::None)
            .build();
        events_scroller.set_child(Some(&events_list_box));
        status_box.append(&events_scroller);
        main_box.append(&status_box);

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
            sender: sender.clone(),
            status_banner: status_banner.clone(),
            status_counters_label: status_counters_label.clone(),
            status_summary_label: status_summary_label.clone(),
            events_list_box: events_list_box.clone(),
            clear_logs_button: clear_logs_button.clone(),
            enforcement_switch: enforcement_switch.clone(),
            enforcement_switch_updating: Rc::new(Cell::new(false)),
        });

        // Enforcement toggle: persist through the daemon and refresh status.
        {
            let sender_toggle = view.sender.clone();
            let updating = view.enforcement_switch_updating.clone();
            view.enforcement_switch.connect_state_set(move |_, state| {
                if updating.get() {
                    return glib::Propagation::Proceed;
                }
                let Some(snd) = sender_toggle.borrow().as_ref().cloned() else {
                    return glib::Propagation::Stop;
                };
                crate::dbus::set_firewall_enforcement(snd, state);
                glib::Propagation::Proceed
            });
        }

        // Clear the daemon's retained activity events; the mutation response
        // triggers a fresh snapshot so the list updates immediately.
        {
            let sender_clear = view.sender.clone();
            view.clear_logs_button.connect_clicked(move |_| {
                if let Some(snd) = sender_clear.borrow().as_ref().cloned() {
                    crate::dbus::clear_firewall_events(snd);
                }
            });
        }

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

        view
    }

    pub(crate) fn set_sender(&self, sender: mpsc::Sender<crate::dbus::UiMessage>) {
        self.sender.replace(Some(sender));
    }

    pub(crate) fn update_firewall(
        self: &Rc<Self>,
        rules: &[FirewallRule],
        status: Option<&FirewallStatus>,
        error: Option<&str>,
        apps: &[netcenter_core::ApplicationSnapshot],
        events: &[netcenter_core::FirewallEvent],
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

        // Banner is reserved for problems; a healthy active state stays quiet.
        let banner_revealed = firewall_banner_should_reveal(status, error);
        self.status_banner.set_revealed(banner_revealed);
        if banner_revealed {
            let banner_text = firewall_status_banner_text(status, error);
            self.status_banner.set_title(&banner_text);
        }

        // Sync the enforcement toggle with daemon state without re-triggering
        // the signal handler.
        let enforcement_enabled = status.map(|s| s.enforcement_enabled).unwrap_or(false);
        self.enforcement_switch_updating.set(true);
        self.enforcement_switch.set_active(enforcement_enabled);
        self.enforcement_switch_updating.set(false);

        // Compact one-line summary (backend · state · freshness).
        self.status_summary_label
            .set_text(&firewall_status_summary(status));

        // Per-rule totals with human-readable names, only when there are hits.
        let counters_text = firewall_counters_compact(status, rules);
        self.status_counters_label
            .set_visible(!counters_text.is_empty());
        self.status_counters_label.set_text(&counters_text);

        self.clear_logs_button
            .set_sensitive(events.iter().any(firewall_event_is_user_visible));

        // Update the live rule-match activity feed
        Self::refresh_events_ui(&self.events_list_box, events, rules, apps);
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

    /// Renders the live rule-match activity feed. Shows at most
    /// FIREWALL_EVENT_FEED_LIMIT newest user-visible events.
    fn refresh_events_ui(
        list_box: &gtk::ListBox,
        events: &[netcenter_core::FirewallEvent],
        rules: &[FirewallRule],
        apps: &[netcenter_core::ApplicationSnapshot],
    ) {
        while let Some(child) = list_box.first_child() {
            list_box.remove(&child);
        }

        let visible_events: Vec<_> = events
            .iter()
            .filter(|event| firewall_event_is_user_visible(event))
            .cloned()
            .collect();
        let visible_events =
            aggregate_firewall_events(&visible_events, FIREWALL_EVENT_AGGREGATION_WINDOW_SECS);
        let visible_events: Vec<_> = visible_events
            .iter()
            .rev()
            .take(FIREWALL_EVENT_FEED_LIMIT)
            .collect();

        if visible_events.is_empty() {
            let row = adw::ActionRow::builder()
                .title("No rule matches recorded yet.")
                .subtitle("Events appear when firewall rules match traffic.")
                .build();
            list_box.append(&row);
            return;
        }

        for event in visible_events {
            let (title, subtitle) = firewall_event_row_parts(event, rules, apps);
            let row = adw::ActionRow::builder()
                .title(title)
                .subtitle(subtitle)
                .build();
            list_box.append(&row);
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

            // Edit Button
            let edit_btn = gtk::Button::builder()
                .icon_name("document-edit-symbolic")
                .tooltip_text("Edit firewall rule")
                .css_classes(["flat"])
                .valign(gtk::Align::Center)
                .build();
            let sender_edit = sender.clone();
            let rule_edit = r.clone();
            let display_name_edit = display_name.to_string();
            edit_btn.connect_clicked(move |button| {
                let Some(parent) = button
                    .root()
                    .and_then(|root| root.downcast::<gtk::Window>().ok())
                else {
                    return;
                };
                let endpoint = match &rule_edit.endpoint {
                    FirewallEndpoint::Any => None,
                    endpoint => Some(endpoint.to_string()),
                };
                let port = match rule_edit.port {
                    FirewallPortSpec::Any => None,
                    port => Some(port.to_string()),
                };
                Self::show_add_rule_dialog_prefilled(
                    &parent,
                    Rc::new(RefCell::new(firewall_target_key(&rule_edit.target))),
                    Rc::new(RefCell::new(display_name_edit.clone())),
                    rule_edit.protocol,
                    rule_edit.direction,
                    port,
                    endpoint,
                    sender_edit.clone(),
                    Some(rule_edit.clone()),
                );
            });
            hbox.append(&edit_btn);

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
            FirewallDirection::Outbound,
            None,
            None,
            sender,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn show_add_rule_dialog_prefilled(
        parent: &gtk::Window,
        target_key: Rc<RefCell<String>>,
        display_name: Rc<RefCell<String>>,
        prefill_proto: FirewallProtocol,
        prefill_direction: FirewallDirection,
        prefill_port: Option<String>,
        prefill_ip: Option<String>,
        sender: Rc<RefCell<Option<mpsc::Sender<crate::dbus::UiMessage>>>>,
        existing_rule: Option<FirewallRule>,
    ) {
        let editing = existing_rule.is_some();
        let dialog = gtk::Window::builder()
            .title(if editing {
                "Edit Firewall Rule"
            } else {
                "Add Firewall Rule"
            })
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
            .label(format!(
                "{} rule for: {}",
                if editing { "Editing" } else { "Adding" },
                display_name.borrow()
            ))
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
        if existing_rule
            .as_ref()
            .is_some_and(|rule| rule.action == FirewallAction::Block)
        {
            action_dropdown.set_selected(1);
        }
        action_box.append(&action_dropdown);
        vbox.append(&action_box);

        // Protocol selector
        let proto_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        proto_box.append(&gtk::Label::builder().label("Protocol").xalign(0.0).build());
        let proto_dropdown = gtk::DropDown::from_strings(&[
            "TCP",
            "UDP",
            "TCP/UDP",
            "ICMP",
            "ICMPv6",
            "Any protocol",
        ]);
        proto_box.append(&proto_dropdown);
        vbox.append(&proto_box);

        let proto_idx = protocol_to_dropdown_index(prefill_proto);
        proto_dropdown.set_selected(proto_idx);

        // Direction selector. Per-application rules are outbound-only
        // because inbound traffic cannot be attributed to an app reliably.
        let is_global_target = *target_key.borrow() == "global";
        let direction_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .build();
        direction_box.append(&gtk::Label::builder().label("Direction").xalign(0.0).build());
        let direction_dropdown = gtk::DropDown::from_strings(&DIRECTION_DROPDOWN_LABELS);
        if !is_global_target {
            direction_dropdown.set_model(Some(&gtk::StringList::new(&["Outbound"])));
            direction_dropdown.set_sensitive(false);
        } else {
            direction_dropdown.set_selected(direction_to_dropdown_index(prefill_direction));
        }
        direction_box.append(&direction_dropdown);
        vbox.append(&direction_box);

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
            .placeholder_text("e.g., *.example.com, 1.1.1.1, 192.168.0.0/16")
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
        let port_label = gtk::Label::builder()
            .label(PORT_FIELD_DEFAULT_LABEL)
            .xalign(0.0)
            .build();
        port_box.append(&port_label);
        let port_entry = gtk::Entry::builder()
            .placeholder_text("e.g., 443, 8080, 8000-8010")
            .build();
        if let Some(port) = prefill_port {
            port_entry.set_text(&port);
        }
        port_box.append(&port_entry);
        vbox.append(&port_box);

        let initial_port_state = port_field_state_for_protocol(prefill_proto);
        if initial_port_state.clear_value {
            port_entry.set_text("");
        }
        port_entry.set_sensitive(initial_port_state.sensitive);
        port_label.set_label(initial_port_state.label);

        // Connect signal handler to update port field dynamically on selection change
        let port_entry_clone = port_entry.clone();
        let port_label_clone = port_label.clone();
        proto_dropdown.connect_selected_notify(move |dropdown| {
            let Some(protocol) = dropdown_index_to_protocol(dropdown.selected()) else {
                port_entry_clone.set_text("");
                port_entry_clone.set_sensitive(false);
                port_label_clone.set_label("Invalid protocol selection");
                return;
            };
            let state = port_field_state_for_protocol(protocol);
            if state.clear_value {
                port_entry_clone.set_text("");
            }
            port_entry_clone.set_sensitive(state.sensitive);
            port_label_clone.set_label(state.label);
        });

        // Button Box
        let btn_box = gtk::Box::builder()
            .orientation(gtk::Orientation::Horizontal)
            .spacing(12)
            .halign(gtk::Align::End)
            .margin_top(8)
            .build();

        let cancel_btn = gtk::Button::builder().label("Cancel").build();
        let add_btn = gtk::Button::builder()
            .label(if editing { "Save" } else { "Add" })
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
        let existing_rule_add = existing_rule.clone();

        add_btn.connect_clicked(move |_| {
            let action_idx = action_dropdown.selected();
            let action = if action_idx == 0 {
                FirewallAction::Allow
            } else {
                FirewallAction::Block
            };

            let proto_idx = proto_dropdown.selected();
            let Some(protocol) = dropdown_index_to_protocol(proto_idx) else {
                error_label_add.set_text("Error: Invalid protocol selection.");
                error_label_add.set_visible(true);
                return;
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

            let target = if let Some(existing) = existing_rule_add.as_ref() {
                existing.target.clone()
            } else {
                let key = target_key_add.borrow().clone();
                if key == "global" {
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
                }
            };

            let direction = dropdown_index_to_direction(direction_dropdown.selected())
                .unwrap_or(FirewallDirection::Outbound);

            let rule = FirewallRule {
                id: existing_rule_add
                    .as_ref()
                    .map(|rule| rule.id.clone())
                    .unwrap_or_else(|| glib::uuid_string_random().to_string()),
                target,
                direction,
                action,
                protocol,
                endpoint,
                port: port_spec,
                priority: existing_rule_add
                    .as_ref()
                    .map(|rule| rule.priority)
                    .unwrap_or(0),
                enabled: existing_rule_add
                    .as_ref()
                    .map(|rule| rule.enabled)
                    .unwrap_or(true),
                description: existing_rule_add
                    .as_ref()
                    .and_then(|rule| rule.description.clone()),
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

            if requires_complete_block_confirmation(&rule) {
                let direction_warning = match rule.direction {
                    FirewallDirection::Outbound => {
                        ("Block all outbound traffic?", "Warning: This rule will block all outgoing network traffic on this system. Do you want to proceed?")
                    }
                    FirewallDirection::Inbound => {
                        ("Block all inbound traffic?", "Warning: This rule will block all incoming network traffic on this system. Do you want to proceed?")
                    }
                    FirewallDirection::Both => {
                        ("Block all traffic?", "Warning: This rule will block ALL incoming and outgoing network traffic on this system. Do you want to proceed?")
                    }
                };
                let confirm_dialog = adw::MessageDialog::builder()
                    .transient_for(&dialog_add)
                    .heading(direction_warning.0)
                    .body(direction_warning.1)
                    .build();
                confirm_dialog.add_response("cancel", "Cancel");
                confirm_dialog.add_response("block", "Block All");
                confirm_dialog.set_response_appearance("block", adw::ResponseAppearance::Destructive);
                confirm_dialog.set_default_response(Some("cancel"));
                confirm_dialog.set_close_response("cancel");

                let rule_to_save = rule.clone();
                let snd_to_save = snd.clone();
                let dialog_to_close = dialog_add.clone();
                confirm_dialog.connect_response(None, move |_, response| {
                    if response == "block" {
                        crate::dbus::save_firewall_rule(snd_to_save.clone(), rule_to_save.clone());
                        dialog_to_close.close();
                    }
                });
                confirm_dialog.present();
            } else {
                crate::dbus::save_firewall_rule(snd, rule);
                dialog_add.close();
            }
        });

        dialog.present();
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments, clippy::collapsible_if, dead_code)]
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
            if !protocol_matches(r.protocol, protocol) {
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
                        FirewallDirection::Outbound,
                        Some(event_rule.dest_port.to_string()),
                        Some(event_rule.dest_ip.clone()),
                        sender_add.clone(),
                        None,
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

    #[cfg(test)]
    #[allow(dead_code)]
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
        FirewallProtocol, FirewallRule, FirewallRuleCounter, FirewallStatus, FirewallTarget,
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
        assert_eq!(FirewallProtocol::Icmp.as_str(), "ICMP");
        assert_eq!(FirewallProtocol::Icmpv6.as_str(), "ICMPv6");
        assert_eq!(FirewallProtocol::Any.as_str(), "Any protocol");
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

        let rule_icmp = FirewallRule {
            id: "icmp".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Icmp,
            endpoint: FirewallEndpoint::Ip("8.8.8.8".parse().unwrap()),
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        assert_eq!(
            firewall_rule_summary(&rule_icmp),
            "Block outbound ICMP to 8.8.8.8"
        );

        let rule_icmpv6 = FirewallRule {
            id: "icmpv6".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Icmpv6,
            endpoint: FirewallEndpoint::Ip("2606:4700:4700::1111".parse().unwrap()),
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        assert_eq!(
            firewall_rule_summary(&rule_icmpv6),
            "Block outbound ICMPv6 to 2606:4700:4700::1111"
        );

        let rule_any = FirewallRule {
            id: "any".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Any,
            endpoint: FirewallEndpoint::Ip("8.8.8.8".parse().unwrap()),
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        assert_eq!(
            firewall_rule_summary(&rule_any),
            "Block outbound Any protocol to 8.8.8.8"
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
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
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
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
        };
        assert_eq!(
            firewall_status_banner_text(Some(&status_active), None),
            "Firewall enforcement is active."
        );

        // Inactive enforcement (disabled by user)
        let status_inactive = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: false,
            active: false,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
        };
        assert_eq!(
            firewall_status_banner_text(Some(&status_inactive), None),
            "Firewall enforcement is inactive."
        );

        // Enabled by user but failed to apply with error message
        let status_failed = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: false,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: Some("failed to add table: Permission denied".to_string()),
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
        };
        assert_eq!(
            firewall_status_banner_text(Some(&status_failed), None),
            "Firewall enforcement failed to apply: failed to add table: Permission denied"
        );

        // Enabled by user but paused
        let status_paused = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: false,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: Some("Enforcement is paused".to_string()),
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
        };
        assert_eq!(
            firewall_status_banner_text(Some(&status_paused), None),
            "Firewall enforcement is paused."
        );

        // Enabled by user and starting/pending initial apply
        let status_starting = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: false,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: Some("Firewall status not applied yet".to_string()),
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
        };
        assert_eq!(
            firewall_status_banner_text(Some(&status_starting), None),
            "Firewall enforcement is starting…"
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
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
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

    #[test]
    fn test_dropdown_mapping() {
        let protocols = [
            FirewallProtocol::Tcp,
            FirewallProtocol::Udp,
            FirewallProtocol::Both,
            FirewallProtocol::Icmp,
            FirewallProtocol::Icmpv6,
            FirewallProtocol::Any,
        ];
        for (idx, &proto) in protocols.iter().enumerate() {
            assert_eq!(protocol_to_dropdown_index(proto), idx as u32);
            assert_eq!(dropdown_index_to_protocol(idx as u32), Some(proto));
        }
        assert_eq!(dropdown_index_to_protocol(u32::MAX), None);

        let directions = [
            FirewallDirection::Outbound,
            FirewallDirection::Inbound,
            FirewallDirection::Both,
        ];
        for (idx, &direction) in directions.iter().enumerate() {
            assert_eq!(direction_to_dropdown_index(direction), idx as u32);
            assert_eq!(dropdown_index_to_direction(idx as u32), Some(direction));
        }
        assert_eq!(dropdown_index_to_direction(u32::MAX), None);
    }

    #[test]
    fn test_requires_complete_block_confirmation_includes_directions() {
        for direction in [
            FirewallDirection::Outbound,
            FirewallDirection::Inbound,
            FirewallDirection::Both,
        ] {
            let rule = FirewallRule {
                id: "danger".to_string(),
                target: FirewallTarget::Global,
                direction,
                action: FirewallAction::Block,
                protocol: FirewallProtocol::Any,
                endpoint: FirewallEndpoint::Any,
                port: FirewallPortSpec::Any,
                priority: 0,
                enabled: true,
                description: None,
            };
            assert!(requires_complete_block_confirmation(&rule));
        }
    }

    #[test]
    fn test_mock_log_matching_protocol_rules() {
        // Both matches TCP and UDP, but not ICMP or ICMPv6
        assert!(protocol_matches(
            FirewallProtocol::Both,
            FirewallProtocol::Tcp
        ));
        assert!(protocol_matches(
            FirewallProtocol::Both,
            FirewallProtocol::Udp
        ));
        assert!(!protocol_matches(
            FirewallProtocol::Both,
            FirewallProtocol::Icmp
        ));
        assert!(!protocol_matches(
            FirewallProtocol::Both,
            FirewallProtocol::Icmpv6
        ));

        // Any matches all protocols
        assert!(protocol_matches(
            FirewallProtocol::Any,
            FirewallProtocol::Tcp
        ));
        assert!(protocol_matches(
            FirewallProtocol::Any,
            FirewallProtocol::Udp
        ));
        assert!(protocol_matches(
            FirewallProtocol::Any,
            FirewallProtocol::Icmp
        ));
        assert!(protocol_matches(
            FirewallProtocol::Any,
            FirewallProtocol::Icmpv6
        ));

        // ICMP and ICMPv6 match only themselves
        assert!(protocol_matches(
            FirewallProtocol::Icmp,
            FirewallProtocol::Icmp
        ));
        assert!(!protocol_matches(
            FirewallProtocol::Icmp,
            FirewallProtocol::Icmpv6
        ));
        assert!(protocol_matches(
            FirewallProtocol::Icmpv6,
            FirewallProtocol::Icmpv6
        ));
        assert!(!protocol_matches(
            FirewallProtocol::Icmpv6,
            FirewallProtocol::Icmp
        ));
    }

    #[test]
    fn test_port_field_state_for_protocol() {
        for protocol in [
            FirewallProtocol::Tcp,
            FirewallProtocol::Udp,
            FirewallProtocol::Both,
        ] {
            assert_eq!(
                port_field_state_for_protocol(protocol),
                PortFieldState {
                    sensitive: true,
                    label: PORT_FIELD_DEFAULT_LABEL,
                    clear_value: false,
                }
            );
        }

        for protocol in [
            FirewallProtocol::Icmp,
            FirewallProtocol::Icmpv6,
            FirewallProtocol::Any,
        ] {
            assert_eq!(
                port_field_state_for_protocol(protocol),
                PortFieldState {
                    sensitive: false,
                    label: PORT_FIELD_DISABLED_LABEL,
                    clear_value: true,
                }
            );
        }
    }

    #[test]
    fn test_complete_block_confirmation_helper() {
        let mut rule = FirewallRule {
            id: "danger".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Any,
            endpoint: FirewallEndpoint::Any,
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };

        assert!(requires_complete_block_confirmation(&rule));

        rule.endpoint = FirewallEndpoint::Cidr(IpCidr::V4 {
            addr: "0.0.0.0".parse().unwrap(),
            prefix: 0,
        });
        assert!(requires_complete_block_confirmation(&rule));

        rule.endpoint = FirewallEndpoint::Cidr(IpCidr::V6 {
            addr: "::".parse().unwrap(),
            prefix: 0,
        });
        assert!(requires_complete_block_confirmation(&rule));

        rule.endpoint = FirewallEndpoint::Ip("8.8.8.8".parse().unwrap());
        assert!(!requires_complete_block_confirmation(&rule));

        rule.endpoint = FirewallEndpoint::Any;
        rule.protocol = FirewallProtocol::Both;
        assert!(!requires_complete_block_confirmation(&rule));

        rule.protocol = FirewallProtocol::Any;
        rule.target = FirewallTarget::Application(AppIdentity::DesktopId("browser".to_string()));
        assert!(!requires_complete_block_confirmation(&rule));
    }

    #[test]
    fn test_firewall_banner_should_reveal() {
        let active = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: true,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
        };
        // Healthy active state: quiet.
        assert!(!firewall_banner_should_reveal(Some(&active), None));

        // Load error: reveal.
        assert!(firewall_banner_should_reveal(Some(&active), Some("boom")));
        assert!(firewall_banner_should_reveal(None, None));

        // Enabled but not yet active: reveal for visibility.
        let starting = FirewallStatus {
            active: false,
            ..active
        };
        assert!(firewall_banner_should_reveal(Some(&starting), None));

        // Deliberately disabled by the user: not a problem, stay quiet.
        let disabled = FirewallStatus {
            enforcement_enabled: false,
            ..starting
        };
        assert!(!firewall_banner_should_reveal(Some(&disabled), None));
    }

    #[test]
    fn test_firewall_status_summary() {
        assert_eq!(firewall_status_summary(None), "Waiting for daemon status…");

        let disabled = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: false,
            active: false,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
            rule_counters: vec![],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
        };
        assert_eq!(
            firewall_status_summary(Some(&disabled)),
            "nftables · enforcement off · updated never"
        );

        let starting = FirewallStatus {
            enforcement_enabled: true,
            ..disabled.clone()
        };
        assert_eq!(
            firewall_status_summary(Some(&starting)),
            "nftables · starting…"
        );

        let paused = FirewallStatus {
            enforcement_enabled: true,
            message: Some("Enforcement is paused".to_string()),
            ..disabled.clone()
        };
        assert_eq!(firewall_status_summary(Some(&paused)), "nftables · paused");

        let failed = FirewallStatus {
            enforcement_enabled: true,
            message: Some("failed to add table: Permission denied".to_string()),
            ..disabled
        };
        assert_eq!(
            firewall_status_summary(Some(&failed)),
            "nftables · error: failed to add table: Permission denied"
        );

        let now = 1_700_000_100;
        let active = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: true,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
            rule_counters: vec![
                FirewallRuleCounter {
                    rule_id: "fw-1".to_string(),
                    packets: 12,
                    bytes: 3456,
                },
                FirewallRuleCounter {
                    rule_id: "fw-2".to_string(),
                    packets: 0,
                    bytes: 0,
                },
            ],
            counters_refreshed_at: Some(now - 30),
            strict_targets: Vec::new(),
        };
        let summary = firewall_status_summary_with_now(Some(&active), now);
        assert_eq!(summary, "nftables · 1 rule with hits · updated 30s ago");
    }

    #[test]
    fn test_firewall_counters_compact() {
        let rules = vec![FirewallRule {
            id: "fw-1".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Ip("8.8.8.8".parse().unwrap()),
            port: FirewallPortSpec::Single(443),
            priority: 0,
            enabled: true,
            description: None,
        }];

        // No status or no hits: nothing shown.
        assert!(firewall_counters_compact(None, &rules).is_empty());
        let empty = FirewallStatus {
            enforcement_supported: true,
            enforcement_enabled: true,
            active: true,
            backend: "nftables".to_string(),
            rule_statuses: vec![],
            message: None,
            rule_counters: vec![FirewallRuleCounter {
                rule_id: "fw-zero".to_string(),
                packets: 0,
                bytes: 0,
            }],
            counters_refreshed_at: None,
            strict_targets: Vec::new(),
        };
        assert!(firewall_counters_compact(Some(&empty), &rules).is_empty());

        // Hits are rendered with the human-readable rule name and compact
        // byte units; zero-hit rules are omitted.
        let hits = FirewallStatus {
            rule_counters: vec![
                FirewallRuleCounter {
                    rule_id: "fw-1".to_string(),
                    packets: 24,
                    bytes: 1440,
                },
                FirewallRuleCounter {
                    rule_id: "fw-zero".to_string(),
                    packets: 0,
                    bytes: 0,
                },
            ],
            ..empty
        };
        let text = firewall_counters_compact(Some(&hits), &rules);
        assert_eq!(
            text,
            "Block outbound TCP to 8.8.8.8 on port 443 — 24 pkts / 1.4 KB total"
        );
    }

    #[test]
    fn test_format_firewall_bytes_and_relative_time() {
        assert_eq!(format_firewall_bytes(484), "484 B");
        assert_eq!(format_firewall_bytes(1440), "1.4 KB");
        assert_eq!(format_firewall_bytes(2_500_000), "2.5 MB");
        assert_eq!(format_firewall_bytes(3_100_000_000), "3.1 GB");

        assert_eq!(relative_time(1000, 1000), "just now");
        assert_eq!(relative_time(1000, 995), "5s ago");
        assert_eq!(relative_time(1000, 880), "2m ago");
        assert_eq!(relative_time(10_000, 1000), "2h ago");
        assert_eq!(relative_time(100_000_000, 1), "1157d ago");
        // Clock skew must not produce negative durations.
        assert_eq!(relative_time(1000, 2000), "just now");
    }

    #[test]
    fn test_firewall_event_row_parts() {
        let rule = FirewallRule {
            id: "fw-known".to_string(),
            target: FirewallTarget::Global,
            direction: FirewallDirection::Outbound,
            action: FirewallAction::Block,
            protocol: FirewallProtocol::Tcp,
            endpoint: FirewallEndpoint::Ip("8.8.8.8".parse().unwrap()),
            port: FirewallPortSpec::Any,
            priority: 0,
            enabled: true,
            description: None,
        };
        let rules = vec![rule];

        // Known rule: human-readable summary as title.
        let event = netcenter_core::FirewallEvent {
            rule_id: "fw-known".to_string(),
            timestamp: 1_700_000_123,
            packets_delta: 7,
            bytes_delta: 987,
            reason: Some("sni_block".to_string()),
        };
        let (title, subtitle) = firewall_event_row_parts(&event, &rules, &[]);
        assert_eq!(title, "Block outbound TCP to 8.8.8.8");
        assert!(subtitle.starts_with("Global rule · "));
        assert!(subtitle.contains(" · 7 packets / 987 B · TLS hostname blocked"));
        assert!(!subtitle.contains("[1700000123]"));

        // Unknown rule: fall back to the raw id.
        let unknown = netcenter_core::FirewallEvent {
            rule_id: "gone".to_string(),
            timestamp: 5,
            packets_delta: 1,
            bytes_delta: 1,
            reason: None,
        };
        let (title, subtitle) = firewall_event_row_parts(&unknown, &rules, &[]);
        assert_eq!(title, "Unknown rule (gone)");
        assert!(subtitle.starts_with("Deleted or unavailable rule · "));

        // App rules identify their application even when it is not currently
        // running and therefore absent from the application snapshot.
        let mut app_rule = rules[0].clone();
        app_rule.id = "fw-app".to_string();
        app_rule.target = FirewallTarget::Application(AppIdentity::DesktopId("chrome".to_string()));
        let app_event = netcenter_core::FirewallEvent {
            rule_id: "fw-app".to_string(),
            ..event
        };
        let (_, subtitle) = firewall_event_row_parts(&app_event, &[app_rule], &[]);
        assert!(subtitle.starts_with("App rule · chrome · "));
    }

    #[test]
    fn test_synthetic_bpf_events_are_hidden_from_activity_feed() {
        let mut event = netcenter_core::FirewallEvent {
            rule_id: "bpf:0".to_string(),
            timestamp: 5,
            packets_delta: 1,
            bytes_delta: 0,
            reason: Some("quic_fallback".to_string()),
        };
        assert!(!firewall_event_is_user_visible(&event));

        event.reason = Some("sni_block".to_string());
        assert!(!firewall_event_is_user_visible(&event));
        event.reason = Some("ech_drop".to_string());
        assert!(!firewall_event_is_user_visible(&event));

        event.rule_id = "firewall-rule-id".to_string();
        assert!(firewall_event_is_user_visible(&event));
    }

    #[test]
    fn test_firewall_event_feed_slice_bounds() {
        // Feed shows at most FIREWALL_EVENT_FEED_LIMIT newest (tail) events.
        // 40 events, feed limit 30 -> tail rule-10..rule-39 is shown.
        let events: Vec<netcenter_core::FirewallEvent> = (0..FIREWALL_EVENT_FEED_LIMIT + 10)
            .map(|i| netcenter_core::FirewallEvent {
                rule_id: format!("rule-{i}"),
                timestamp: i as u64,
                packets_delta: 1,
                bytes_delta: 1,
                reason: None,
            })
            .collect();
        assert_eq!(events.len(), FIREWALL_EVENT_FEED_LIMIT + 10);

        let start = events.len().saturating_sub(FIREWALL_EVENT_FEED_LIMIT);
        let shown = &events[start..];
        assert_eq!(shown.len(), FIREWALL_EVENT_FEED_LIMIT);
        assert_eq!(shown.last().unwrap().rule_id, "rule-39");
        assert_eq!(shown.first().unwrap().rule_id, "rule-10");

        // Fewer events than the limit: all shown.
        let start = events[..20].len().saturating_sub(FIREWALL_EVENT_FEED_LIMIT);
        assert_eq!(start, 0);
    }
}
