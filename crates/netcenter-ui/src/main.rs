#![allow(deprecated)]
use adw::prelude::*;

mod applications_view;
mod client;
mod config;
mod dbus;
mod firewall;
mod firewall_view;
mod global_rules_view;
mod network_drawer;
mod settings;
mod settings_view;
mod window;

fn main() {
    let application = adw::Application::builder()
        .application_id("io.github.netcenter.NetCenter1")
        .build();
    application.connect_activate(window::build_ui);
    application.run();
}
