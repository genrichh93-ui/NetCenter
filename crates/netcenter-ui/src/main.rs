use adw::prelude::*;
use netcenter_core::{LimitMode, Rule};
use std::sync::mpsc;
use std::time::Duration;
use zbus::proxy;

const GLOBAL_UPLOAD_RULE_ID: &str = "global-upload";

#[proxy(
    interface = "io.github.netcenter.NetCenter1.Manager",
    default_service = "io.github.netcenter.NetCenter1",
    default_path = "/io/github/netcenter/NetCenter1"
)]
trait NetCenterManager {
    fn get_version(&self) -> zbus::Result<String>;
    fn get_rules(&self) -> zbus::Result<String>;
    fn get_default_interface(&self) -> zbus::Result<String>;
}

struct ServiceSnapshot {
    version: String,
    interface: String,
    upload_limit: Option<u64>,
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

    let upload_row = adw::ActionRow::builder()
        .title("Global upload limit")
        .subtitle("Waiting for service...")
        .icon_name("network-transmit-symbolic")
        .build();
    let upload_badge = gtk::Label::builder()
        .label("Unknown")
        .css_classes(["pill"])
        .valign(gtk::Align::Center)
        .build();
    upload_row.add_suffix(&upload_badge);
    overview.add(&upload_row);

    let control_group = adw::PreferencesGroup::builder()
        .title("Controls")
        .description("Rule changes remain root-only until polkit authorization is implemented.")
        .build();
    content.append(&control_group);

    let control_row = adw::ActionRow::builder()
        .title("Change global upload limit")
        .subtitle("Use netcenterctl as root during this development phase")
        .icon_name("changes-prevent-symbolic")
        .build();
    let copy_button = gtk::Button::builder()
        .label("Show command")
        .valign(gtk::Align::Center)
        .build();
    control_row.add_suffix(&copy_button);
    control_group.add(&control_row);

    let notice = gtk::Label::builder()
        .label("Application telemetry and per-application rules are the next implementation step.")
        .wrap(true)
        .xalign(0.0)
        .css_classes(["dim-label"])
        .build();
    content.append(&notice);

    let window = adw::ApplicationWindow::builder()
        .application(app)
        .content(&main_box)
        .default_width(620)
        .default_height(420)
        .build();

    let window_for_dialog = window.clone();
    copy_button.connect_clicked(move |_| {
        let dialog = gtk::MessageDialog::builder()
            .transient_for(&window_for_dialog)
            .modal(true)
            .message_type(gtk::MessageType::Info)
            .buttons(gtk::ButtonsType::Close)
            .text("Root-only development command")
            .secondary_text(
                "Set a limit:\n\
                 sudo ./target/debug/netcenterctl rules set-global-upload \"1 MiB/s\"\n\n\
                 Remove the limit:\n\
                 sudo ./target/debug/netcenterctl rules clear-global-upload",
            )
            .build();
        dialog.connect_response(|dialog, _| dialog.close());
        dialog.present();
    });

    let (sender, receiver) = mpsc::channel::<Result<ServiceSnapshot, String>>();
    request_snapshot(sender.clone());
    refresh_button.connect_clicked(move |_| request_snapshot(sender.clone()));

    glib::timeout_add_local(Duration::from_millis(200), move || {
        while let Ok(result) = receiver.try_recv() {
            match result {
                Ok(snapshot) => {
                    service_row.set_subtitle(&format!("Online, version {}", snapshot.version));
                    interface_row.set_subtitle(&snapshot.interface);
                    if let Some(limit) = snapshot.upload_limit {
                        upload_row.set_subtitle("Active CAKE shaping rule");
                        upload_badge.set_text(&netcenter_core::format_bandwidth(limit));
                        upload_badge.set_css_classes(&["warning", "pill"]);
                    } else {
                        upload_row.set_subtitle("No stored shaping rule");
                        upload_badge.set_text("Unlimited");
                        upload_badge.set_css_classes(&["success", "pill"]);
                    }
                }
                Err(error) => {
                    service_row.set_subtitle(&format!("Offline or inaccessible: {error}"));
                    interface_row.set_subtitle("Unavailable");
                    upload_row.set_subtitle("Unavailable while netcenterd is offline");
                    upload_badge.set_text("Offline");
                    upload_badge.set_css_classes(&["error", "pill"]);
                }
            }
        }
        glib::ControlFlow::Continue
    });

    window.present();
}

fn request_snapshot(sender: mpsc::Sender<Result<ServiceSnapshot, String>>) {
    std::thread::spawn(move || {
        let result = tokio::runtime::Runtime::new()
            .map_err(|error| error.to_string())
            .and_then(|runtime| runtime.block_on(fetch_snapshot()));
        let _ = sender.send(result);
    });
}

async fn fetch_snapshot() -> Result<ServiceSnapshot, String> {
    let connection = zbus::Connection::system()
        .await
        .map_err(|error| error.to_string())?;
    let proxy = NetCenterManagerProxy::new(&connection)
        .await
        .map_err(|error| error.to_string())?;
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

    Ok(ServiceSnapshot {
        version,
        interface,
        upload_limit,
    })
}
