use adw::prelude::*;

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
    main_box.append(
        &adw::HeaderBar::builder()
            .title_widget(&adw::WindowTitle::new(
                "NetCenter",
                "Network Bandwidth Control",
            ))
            .build(),
    );

    let content = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(18)
        .margin_start(24)
        .margin_end(24)
        .margin_top(18)
        .margin_bottom(18)
        .build();
    main_box.append(&content);

    let status_group = adw::PreferencesGroup::builder()
        .title("Development Status")
        .description("The native interface is being rebuilt on top of the verified service API.")
        .build();
    content.append(&status_group);

    status_group.add(
        &adw::ActionRow::builder()
            .title("Global upload limiting")
            .subtitle("Available through the root-only netcenterctl prototype")
            .icon_name("network-transmit-symbolic")
            .build(),
    );
    status_group.add(
        &adw::ActionRow::builder()
            .title("Application telemetry")
            .subtitle("Not connected yet")
            .icon_name("dialog-information-symbolic")
            .build(),
    );

    adw::ApplicationWindow::builder()
        .application(app)
        .content(&main_box)
        .default_width(580)
        .default_height(360)
        .build()
        .present();
}
