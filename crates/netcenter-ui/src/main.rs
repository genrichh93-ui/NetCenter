use adw::prelude::*;

fn main() {
    let application = adw::Application::builder()
        .application_id("io.github.netcenter.NetCenter1")
        .build();

    application.connect_activate(build_ui);
    application.run();
}

fn build_ui(app: &adw::Application) {
    // Principal vertical box layout
    let main_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .build();

    // 1. Header Bar
    let header_bar = adw::HeaderBar::builder()
        .title_widget(&adw::WindowTitle::new("NetCenter", "Network Bandwidth Control"))
        .build();
    main_box.append(&header_bar);

    // Search button (placeholder)
    let search_btn = gtk::Button::builder()
        .icon_name("system-search-symbolic")
        .tooltip_text("Search Applications")
        .build();
    header_bar.pack_start(&search_btn);

    // Menu button (placeholder)
    let menu_btn = gtk::MenuButton::builder()
        .icon_name("open-menu-symbolic")
        .tooltip_text("Menu")
        .build();
    header_bar.pack_end(&menu_btn);

    // 2. Preferences/Scrolled Window for main content
    let scrolled_window = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vexpand(true)
        .build();
    main_box.append(&scrolled_window);

    let content_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(18)
        .margin_start(24)
        .margin_end(24)
        .margin_top(18)
        .margin_bottom(18)
        .build();
    scrolled_window.set_child(Some(&content_box));

    // 3. Overview Group
    let overview_group = adw::PreferencesGroup::builder()
        .title("Overview")
        .description("Current network status and global limits")
        .build();
    content_box.append(&overview_group);

    // Status Row
    let status_row = adw::ActionRow::builder()
        .title("wlan0 (Default Interface)")
        .subtitle("Down: 12.4 MiB/s • Up: 1.2 MiB/s")
        .icon_name("network-wireless-symbolic")
        .build();
    overview_group.add(&status_row);

    // Global Upload Row
    let upload_limit_row = adw::ActionRow::builder()
        .title("Global Upload Limit")
        .subtitle("Limits all outgoing traffic")
        .build();
    let upload_switch = gtk::Switch::builder()
        .active(false)
        .valign(gtk::Align::Center)
        .build();
    upload_limit_row.add_suffix(&upload_switch);
    overview_group.add(&upload_limit_row);

    // Global Download Row
    let download_limit_row = adw::ActionRow::builder()
        .title("Global Download Limit (Experimental)")
        .subtitle("Limits all incoming traffic via ingress redirection")
        .build();
    let download_switch = gtk::Switch::builder()
        .active(false)
        .valign(gtk::Align::Center)
        .build();
    download_limit_row.add_suffix(&download_switch);
    overview_group.add(&download_limit_row);

    // 4. Applications Group
    let apps_group = adw::PreferencesGroup::builder()
        .title("Applications")
        .description("Manage bandwidth per active application")
        .build();
    content_box.append(&apps_group);

    // Mock Applications List
    let steam_row = adw::ActionRow::builder()
        .title("Steam")
        .subtitle("Down: 11.8 MiB/s • Up: 120.0 KiB/s • Limit: Upload (10.0 MiB/s)")
        .icon_name("org.gnome.Software-symbolic")
        .build();
    let steam_badge = gtk::Label::builder()
        .label("Active")
        .css_classes(["success", "pill"])
        .valign(gtk::Align::Center)
        .build();
    steam_row.add_suffix(&steam_badge);
    apps_group.add(&steam_row);

    let firefox_row = adw::ActionRow::builder()
        .title("Firefox")
        .subtitle("Down: 620.0 KiB/s • Up: 34.0 KiB/s • Limit: Unlimited")
        .icon_name("web-browser-symbolic")
        .build();
    let firefox_badge = gtk::Label::builder()
        .label("Active")
        .css_classes(["success", "pill"])
        .valign(gtk::Align::Center)
        .build();
    firefox_row.add_suffix(&firefox_badge);
    apps_group.add(&firefox_row);

    let discord_row = adw::ActionRow::builder()
        .title("Discord")
        .subtitle("Down: 12.0 KiB/s • Up: 4.0 KiB/s • Limit: Unlimited")
        .icon_name("avatar-default-symbolic")
        .build();
    let discord_badge = gtk::Label::builder()
        .label("Active")
        .css_classes(["success", "pill"])
        .valign(gtk::Align::Center)
        .build();
    discord_row.add_suffix(&discord_badge);
    apps_group.add(&discord_row);

    let unused_row = adw::ActionRow::builder()
        .title("netcenterctl")
        .subtitle("Down: 0 B/s • Up: 0 B/s • Limit: Unlimited")
        .icon_name("utilities-terminal-symbolic")
        .build();
    let unused_badge = gtk::Label::builder()
        .label("Inactive")
        .css_classes(["dim-label"])
        .valign(gtk::Align::Center)
        .build();
    unused_row.add_suffix(&unused_badge);
    apps_group.add(&unused_row);

    // Create primary window
    let window = adw::ApplicationWindow::builder()
        .application(app)
        .content(&main_box)
        .default_width(580)
        .default_height(640)
        .build();

    window.present();
}
