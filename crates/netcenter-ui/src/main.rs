use adw::prelude::*;
use netcenter_core::{Direction, LimitMode, Rule, RuleTarget};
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
    fn set_rule(&self, rule_json: &str) -> zbus::Result<bool>;
    fn remove_rule(&self, rule_id: &str) -> zbus::Result<bool>;
}

struct ServiceSnapshot {
    version: String,
    interface: String,
    upload_limit: Option<u64>,
    download_limit: Option<u64>,
}

enum UiMessage {
    Snapshot(Result<ServiceSnapshot, String>),
    Mutation(Result<String, String>),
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

    let traffic_row = adw::ActionRow::builder()
        .title("Global traffic limits")
        .subtitle("Waiting for service...")
        .icon_name("network-workgroup-symbolic")
        .build();
    let upload_badge = gtk::Label::builder()
        .label("Unknown")
        .css_classes(["pill"])
        .valign(gtk::Align::Center)
        .build();
    let download_badge = gtk::Label::builder()
        .label("Unknown")
        .css_classes(["pill"])
        .valign(gtk::Align::Center)
        .build();
    let traffic_summary = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(10)
        .valign(gtk::Align::Center)
        .build();
    traffic_summary.append(&gtk::Image::from_icon_name("network-receive-symbolic"));
    traffic_summary.append(&gtk::Label::new(Some("Download")));
    traffic_summary.append(&download_badge);
    traffic_summary.append(
        &gtk::Separator::builder()
            .orientation(gtk::Orientation::Vertical)
            .build(),
    );
    traffic_summary.append(&gtk::Image::from_icon_name("network-transmit-symbolic"));
    traffic_summary.append(&gtk::Label::new(Some("Upload")));
    traffic_summary.append(&upload_badge);
    traffic_row.add_suffix(&traffic_summary);
    overview.add(&traffic_row);

    let control_group = adw::PreferencesGroup::builder()
        .title("Global traffic limits")
        .description(
            "Upload and download are configured independently. Changes are authorized by the desktop authentication agent.",
        )
        .build();
    content.append(&control_group);

    let limits_card = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .css_classes(["card"])
        .build();
    control_group.add(&limits_card);

    let download_panel = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(10)
        .hexpand(true)
        .margin_start(16)
        .margin_end(16)
        .margin_top(14)
        .margin_bottom(14)
        .build();
    let download_title = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    download_title.append(&gtk::Image::from_icon_name("network-receive-symbolic"));
    download_title.append(
        &gtk::Label::builder()
            .label("Download")
            .css_classes(["heading"])
            .build(),
    );
    download_title.append(
        &gtk::Label::builder()
            .label("Experimental")
            .css_classes(["warning", "pill"])
            .build(),
    );
    download_panel.append(&download_title);
    download_panel.append(
        &gtk::Label::builder()
            .label("Best effort through an IFB redirect")
            .xalign(0.0)
            .css_classes(["dim-label"])
            .build(),
    );
    let limit_entry = gtk::Entry::builder()
        .placeholder_text("1")
        .input_purpose(gtk::InputPurpose::Number)
        .width_chars(8)
        .valign(gtk::Align::Center)
        .build();
    let unit_dropdown = gtk::DropDown::from_strings(&BANDWIDTH_UNITS);
    unit_dropdown.set_selected(1);
    unit_dropdown.set_valign(gtk::Align::Center);
    let apply_button = gtk::Button::builder()
        .label("Apply")
        .valign(gtk::Align::Center)
        .css_classes(["suggested-action"])
        .build();
    let clear_button = gtk::Button::builder()
        .label("Remove")
        .valign(gtk::Align::Center)
        .build();
    let upload_controls = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    upload_controls.append(&limit_entry);
    upload_controls.append(&unit_dropdown);
    upload_controls.append(&apply_button);
    upload_controls.append(&clear_button);

    let download_entry = gtk::Entry::builder()
        .placeholder_text("25")
        .input_purpose(gtk::InputPurpose::Number)
        .width_chars(8)
        .valign(gtk::Align::Center)
        .build();
    let download_dropdown = gtk::DropDown::from_strings(&BANDWIDTH_UNITS);
    download_dropdown.set_selected(3);
    download_dropdown.set_valign(gtk::Align::Center);
    let download_apply_button = gtk::Button::builder()
        .label("Apply")
        .valign(gtk::Align::Center)
        .css_classes(["suggested-action"])
        .build();
    let download_clear_button = gtk::Button::builder()
        .label("Remove")
        .valign(gtk::Align::Center)
        .build();
    let download_controls = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    download_controls.append(&download_entry);
    download_controls.append(&download_dropdown);
    download_controls.append(&download_apply_button);
    download_controls.append(&download_clear_button);
    download_panel.append(&download_controls);
    limits_card.append(&download_panel);
    limits_card.append(
        &gtk::Separator::builder()
            .orientation(gtk::Orientation::Vertical)
            .build(),
    );

    let upload_panel = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(10)
        .hexpand(true)
        .margin_start(16)
        .margin_end(16)
        .margin_top(14)
        .margin_bottom(14)
        .build();
    let upload_title = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();
    upload_title.append(&gtk::Image::from_icon_name("network-transmit-symbolic"));
    upload_title.append(
        &gtk::Label::builder()
            .label("Upload")
            .css_classes(["heading"])
            .build(),
    );
    upload_panel.append(&upload_title);
    upload_panel.append(
        &gtk::Label::builder()
            .label("Precise shaping through a CAKE queue")
            .xalign(0.0)
            .css_classes(["dim-label"])
            .build(),
    );
    upload_panel.append(&upload_controls);
    limits_card.append(&upload_panel);

    let feedback = gtk::Label::builder()
        .label("Application telemetry and per-application rules are the next implementation step.")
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

    let refresh_sender = sender.clone();
    refresh_button.connect_clicked(move |_| request_snapshot(refresh_sender.clone()));

    let apply_sender = sender.clone();
    let apply_entry = limit_entry.clone();
    let apply_dropdown = unit_dropdown.clone();
    apply_button.connect_clicked(move |_| {
        let value = apply_entry.text().to_string();
        if value.trim().is_empty() {
            let _ = apply_sender.send(UiMessage::Mutation(Err(
                "Enter an upload limit value before applying it.".to_string(),
            )));
        } else {
            let unit = BANDWIDTH_UNITS
                .get(apply_dropdown.selected() as usize)
                .copied()
                .unwrap_or("MB/s");
            let limit = format!("{} {}", value.trim(), unit);
            apply_upload_limit(apply_sender.clone(), limit);
        }
    });

    let clear_sender = sender.clone();
    clear_button.connect_clicked(move |_| remove_upload_limit(clear_sender.clone()));

    let download_apply_sender = sender.clone();
    let apply_download_entry = download_entry.clone();
    let apply_download_dropdown = download_dropdown.clone();
    download_apply_button.connect_clicked(move |_| {
        let value = apply_download_entry.text().to_string();
        if value.trim().is_empty() {
            let _ = download_apply_sender.send(UiMessage::Mutation(Err(
                "Enter a download limit value before applying it.".to_string(),
            )));
        } else {
            let unit = BANDWIDTH_UNITS
                .get(apply_download_dropdown.selected() as usize)
                .copied()
                .unwrap_or("Mbit/s");
            let limit = format!("{} {}", value.trim(), unit);
            apply_download_limit(download_apply_sender.clone(), limit);
        }
    });

    let download_clear_sender = sender.clone();
    download_clear_button
        .connect_clicked(move |_| remove_download_limit(download_clear_sender.clone()));

    let status_sender = sender.clone();
    glib::timeout_add_local(Duration::from_millis(200), move || {
        while let Ok(message) = receiver.try_recv() {
            match message {
                UiMessage::Snapshot(Ok(snapshot)) => {
                    service_row.set_subtitle(&format!("Online, version {}", snapshot.version));
                    interface_row.set_subtitle(&snapshot.interface);
                    traffic_row.set_subtitle("Download best effort via IFB • Upload via CAKE");
                    if let Some(limit) = snapshot.upload_limit {
                        upload_badge.set_text(&netcenter_core::format_bandwidth(limit));
                        upload_badge.set_css_classes(&["warning", "pill"]);
                        let value = editable_bandwidth(limit, unit_dropdown.selected());
                        limit_entry.set_text(&value);
                    } else {
                        upload_badge.set_text("Unlimited");
                        upload_badge.set_css_classes(&["success", "pill"]);
                    }
                    if let Some(limit) = snapshot.download_limit {
                        download_badge.set_text(&netcenter_core::format_bandwidth(limit));
                        download_badge.set_css_classes(&["warning", "pill"]);
                        let value = editable_bandwidth(limit, download_dropdown.selected());
                        download_entry.set_text(&value);
                    } else {
                        download_badge.set_text("Unlimited");
                        download_badge.set_css_classes(&["success", "pill"]);
                    }
                }
                UiMessage::Snapshot(Err(error)) => {
                    service_row.set_subtitle(&format!("Offline or inaccessible: {error}"));
                    interface_row.set_subtitle("Unavailable");
                    traffic_row.set_subtitle("Unavailable while netcenterd is offline");
                    upload_badge.set_text("Offline");
                    upload_badge.set_css_classes(&["error", "pill"]);
                    download_badge.set_text("Offline");
                    download_badge.set_css_classes(&["error", "pill"]);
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

fn apply_upload_limit(sender: mpsc::Sender<UiMessage>, limit: String) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(set_upload_limit(limit)))
    });
}

fn remove_upload_limit(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Mutation(runtime.block_on(clear_upload_limit()))
    });
}

fn apply_download_limit(sender: mpsc::Sender<UiMessage>, limit: String) {
    run_async(sender, move |runtime| {
        UiMessage::Mutation(runtime.block_on(set_global_limit(Direction::Download, limit)))
    });
}

fn remove_download_limit(sender: mpsc::Sender<UiMessage>) {
    run_async(sender, |runtime| {
        UiMessage::Mutation(runtime.block_on(clear_global_limit(Direction::Download)))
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
    })
}

async fn set_upload_limit(limit: String) -> Result<String, String> {
    set_global_limit(Direction::Upload, limit).await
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

async fn clear_upload_limit() -> Result<String, String> {
    clear_global_limit(Direction::Upload).await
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
}
