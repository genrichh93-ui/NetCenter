use crate::dbus::ServiceSnapshot;
use adw::prelude::*;
use netcenter_core::{
    AppIdentity, ApplicationSnapshot, Direction, LimitMode, Rule, RuleState, RuleTarget,
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;

#[derive(Clone)]
pub(crate) struct GraphHistory {
    pub(crate) download_samples: VecDeque<f64>,
    pub(crate) upload_samples: VecDeque<f64>,
}

impl GraphHistory {
    pub(crate) fn new() -> Self {
        Self {
            download_samples: VecDeque::from(vec![0.0; 60]),
            upload_samples: VecDeque::from(vec![0.0; 60]),
        }
    }

    pub(crate) fn add_sample(&mut self, download: f64, upload: f64) {
        self.download_samples.push_back(download);
        self.download_samples.pop_front();
        self.upload_samples.push_back(upload);
        self.upload_samples.pop_front();
    }
}

pub(crate) struct NetworkDrawer {
    container: gtk::ScrolledWindow,
    global_rate_label: gtk::Label,
    global_drawing_area: gtk::DrawingArea,
    global_peak_label: gtk::Label,
    global_avg_label: gtk::Label,
    global_total_label: gtk::Label,
    app_list_box: gtk::ListBox,
    empty_state_label: gtk::Label,
    global_history: Rc<RefCell<GraphHistory>>,
    app_histories: Rc<RefCell<HashMap<AppIdentity, GraphHistory>>>,
    global_download_limit: Rc<RefCell<Option<u64>>>,
    global_upload_limit: Rc<RefCell<Option<u64>>>,
    global_paused: Rc<RefCell<bool>>,
    paused_apps: Rc<RefCell<HashSet<AppIdentity>>>,
    global_hover_x: Rc<RefCell<Option<f64>>>,
    app_hover_x: Rc<RefCell<HashMap<AppIdentity, Option<f64>>>>,
}

pub(crate) fn create_network_drawer() -> NetworkDrawer {
    let main_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(12)
        .margin_start(12)
        .margin_end(12)
        .margin_top(12)
        .margin_bottom(12)
        .build();

    let container = gtk::ScrolledWindow::builder()
        .child(&main_box)
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vscrollbar_policy(gtk::PolicyType::Automatic)
        .width_request(320)
        .build();

    let network_group = adw::PreferencesGroup::builder()
        .title("Network Throughput")
        .build();
    main_box.append(&network_group);

    let global_row = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(6)
        .margin_start(8)
        .margin_end(8)
        .margin_top(8)
        .margin_bottom(8)
        .build();

    let global_header = gtk::Box::builder()
        .orientation(gtk::Orientation::Horizontal)
        .spacing(8)
        .build();

    let global_icon = gtk::Image::from_icon_name("network-workgroup-symbolic");
    global_header.append(&global_icon);

    let global_text_box = gtk::Box::builder()
        .orientation(gtk::Orientation::Vertical)
        .spacing(2)
        .hexpand(true)
        .build();

    let global_title = gtk::Label::builder()
        .label("Global")
        .halign(gtk::Align::Start)
        .css_classes(["heading"])
        .build();
    global_text_box.append(&global_title);

    let global_rate_label = gtk::Label::builder()
        .label("↓ 0 bit/s   ↑ 0 bit/s")
        .halign(gtk::Align::Start)
        .css_classes(["dim-label"])
        .build();
    global_text_box.append(&global_rate_label);

    global_header.append(&global_text_box);
    global_row.append(&global_header);

    let global_drawing_area = gtk::DrawingArea::builder()
        .height_request(120)
        .content_width(200)
        .content_height(120)
        .build();
    global_row.append(&global_drawing_area);

    let global_stats_grid = gtk::Grid::builder()
        .column_spacing(16)
        .row_spacing(2)
        .margin_top(4)
        .column_homogeneous(true)
        .build();

    let peak_title = gtk::Label::builder().halign(gtk::Align::Start).build();
    peak_title.set_markup("<span size='x-small' weight='bold' alpha='60%'>PEAK</span>");
    global_stats_grid.attach(&peak_title, 0, 0, 1, 1);

    let global_peak_label = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .css_classes(["dim-label"])
        .build();
    global_stats_grid.attach(&global_peak_label, 0, 1, 1, 1);

    let avg_title = gtk::Label::builder().halign(gtk::Align::Start).build();
    avg_title.set_markup("<span size='x-small' weight='bold' alpha='60%'>AVERAGE</span>");
    global_stats_grid.attach(&avg_title, 1, 0, 1, 1);

    let global_avg_label = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .css_classes(["dim-label"])
        .build();
    global_stats_grid.attach(&global_avg_label, 1, 1, 1, 1);

    let total_title = gtk::Label::builder().halign(gtk::Align::Start).build();
    total_title.set_markup("<span size='x-small' weight='bold' alpha='60%'>TOTAL</span>");
    global_stats_grid.attach(&total_title, 2, 0, 1, 1);

    let global_total_label = gtk::Label::builder()
        .halign(gtk::Align::Start)
        .css_classes(["dim-label"])
        .build();
    global_stats_grid.attach(&global_total_label, 2, 1, 1, 1);

    global_row.append(&global_stats_grid);
    network_group.add(&global_row);

    let apps_group = adw::PreferencesGroup::builder()
        .title("Active Rules")
        .build();
    main_box.append(&apps_group);

    let empty_state_label = gtk::Label::builder()
        .label("No active application rules")
        .css_classes(["dim-label"])
        .halign(gtk::Align::Center)
        .margin_top(24)
        .margin_bottom(24)
        .build();
    apps_group.add(&empty_state_label);

    let app_list_box = gtk::ListBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    apps_group.add(&app_list_box);

    let global_history = Rc::new(RefCell::new(GraphHistory::new()));
    let app_histories = Rc::new(RefCell::new(HashMap::new()));
    let global_download_limit = Rc::new(RefCell::new(None::<u64>));
    let global_upload_limit = Rc::new(RefCell::new(None::<u64>));

    let global_paused = Rc::new(RefCell::new(false));
    let paused_apps = Rc::new(RefCell::new(HashSet::new()));
    let global_hover_x = Rc::new(RefCell::new(None::<f64>));
    let app_hover_x = Rc::new(RefCell::new(HashMap::new()));

    // Gestures for global drawing area (Pause on click, Hover info on motion)
    let gp_click = global_paused.clone();
    let gda_click = global_drawing_area.clone();
    let click_ctrl = gtk::GestureClick::new();
    click_ctrl.connect_pressed(move |_, _, _, _| {
        let mut p = gp_click.borrow_mut();
        *p = !*p;
        gda_click.queue_draw();
    });
    global_drawing_area.add_controller(click_ctrl);

    let gda_motion = global_drawing_area.clone();
    let ghx_motion = global_hover_x.clone();
    let motion_ctrl = gtk::EventControllerMotion::new();
    motion_ctrl.connect_motion(move |_, x, _| {
        *ghx_motion.borrow_mut() = Some(x);
        gda_motion.queue_draw();
    });
    let gda_leave = global_drawing_area.clone();
    let ghx_leave = global_hover_x.clone();
    motion_ctrl.connect_leave(move |_| {
        *ghx_leave.borrow_mut() = None;
        gda_leave.queue_draw();
    });
    global_drawing_area.add_controller(motion_ctrl);

    let gh_clone = global_history.clone();
    let dl_clone = global_download_limit.clone();
    let ul_clone = global_upload_limit.clone();
    let g_hover_clone = global_hover_x.clone();
    let g_paused_clone = global_paused.clone();
    global_drawing_area.set_draw_func(move |_, cr, width, height| {
        let hover_x = *g_hover_clone.borrow();
        let paused = *g_paused_clone.borrow();
        draw_graph(
            cr,
            width as f64,
            height as f64,
            &gh_clone.borrow(),
            *dl_clone.borrow(),
            *ul_clone.borrow(),
            hover_x,
            paused,
        );
    });

    NetworkDrawer {
        container,
        global_rate_label,
        global_drawing_area,
        global_peak_label,
        global_avg_label,
        global_total_label,
        app_list_box,
        empty_state_label,
        global_history,
        app_histories,
        global_download_limit,
        global_upload_limit,
        global_paused,
        paused_apps,
        global_hover_x,
        app_hover_x,
    }
}

impl NetworkDrawer {
    pub(crate) fn widget(&self) -> gtk::Widget {
        self.container.clone().upcast::<gtk::Widget>()
    }

    pub(crate) fn update(&self, snapshot: &ServiceSnapshot) {
        // 1. Calculate global rates
        let total_download: u64 = snapshot
            .applications
            .iter()
            .map(|app| app.download_rate_bps)
            .sum();
        let total_upload: u64 = snapshot
            .applications
            .iter()
            .map(|app| app.upload_rate_bps)
            .sum();

        // Update global label
        self.global_rate_label
            .set_text(&crate::global_rules_view::format_traffic_rates(
                total_download,
                total_upload,
            ));

        // Update global history and queue redraw
        let global_paused = *self.global_paused.borrow();
        if !global_paused {
            let mut gh = self.global_history.borrow_mut();
            gh.add_sample(total_download as f64, total_upload as f64);
        }
        *self.global_download_limit.borrow_mut() = snapshot.download_limit;
        *self.global_upload_limit.borrow_mut() = snapshot.upload_limit;
        self.global_drawing_area.queue_draw();

        // Update global stats labels (Peak, Average, Total)
        let (peak_dl, peak_ul, avg_dl, avg_ul, total_dl_bytes, total_ul_bytes) = {
            let gh = self.global_history.borrow();
            let dl_bps: Vec<f64> = gh.download_samples.iter().map(|&x| x * 8.0).collect();
            let ul_bps: Vec<f64> = gh.upload_samples.iter().map(|&x| x * 8.0).collect();
            let peak_dl = dl_bps.iter().copied().fold(0.0, f64::max);
            let peak_ul = ul_bps.iter().copied().fold(0.0, f64::max);
            let avg_dl = if dl_bps.is_empty() {
                0.0
            } else {
                dl_bps.iter().sum::<f64>() / dl_bps.len() as f64
            };
            let avg_ul = if ul_bps.is_empty() {
                0.0
            } else {
                ul_bps.iter().sum::<f64>() / ul_bps.len() as f64
            };
            let total_dl = gh.download_samples.iter().sum::<f64>();
            let total_ul = gh.upload_samples.iter().sum::<f64>();
            (peak_dl, peak_ul, avg_dl, avg_ul, total_dl, total_ul)
        };

        self.global_peak_label.set_markup(&format!(
            "<span size='small' font_family='monospace'>↓ {}\n↑ {}</span>",
            format_traffic_rate_f64(peak_dl),
            format_traffic_rate_f64(peak_ul),
        ));
        self.global_avg_label.set_markup(&format!(
            "<span size='small' font_family='monospace'>↓ {}\n↑ {}</span>",
            format_traffic_rate_f64(avg_dl),
            format_traffic_rate_f64(avg_ul),
        ));
        self.global_total_label.set_markup(&format!(
            "<span size='small' font_family='monospace'>↓ {}\n↑ {}</span>",
            format_bytes(total_dl_bytes),
            format_bytes(total_ul_bytes),
        ));

        // 2. Filter active applications and sort them alphabetically
        let mut active_apps: Vec<&ApplicationSnapshot> = snapshot
            .applications
            .iter()
            .filter(|app| is_active_rule_app(app))
            .collect();
        active_apps.sort_by(|a, b| {
            a.display_name
                .to_lowercase()
                .cmp(&b.display_name.to_lowercase())
        });

        // Update histories map: add new ones, update samples
        {
            let mut histories = self.app_histories.borrow_mut();
            let active_idents: HashSet<&AppIdentity> =
                active_apps.iter().map(|app| &app.identity).collect();
            histories.retain(|ident, _| active_idents.contains(ident));
            self.paused_apps
                .borrow_mut()
                .retain(|ident| active_idents.contains(ident));
            self.app_hover_x
                .borrow_mut()
                .retain(|ident, _| active_idents.contains(ident));

            for app in &active_apps {
                let is_paused = self.paused_apps.borrow().contains(&app.identity);
                if !is_paused {
                    let history = histories
                        .entry(app.identity.clone())
                        .or_insert_with(GraphHistory::new);
                    history.add_sample(app.download_rate_bps as f64, app.upload_rate_bps as f64);
                }
            }
        }

        // 3. Rebuild the app list box
        while let Some(child) = self.app_list_box.first_child() {
            self.app_list_box.remove(&child);
        }

        if active_apps.is_empty() {
            self.empty_state_label.set_visible(true);
        } else {
            self.empty_state_label.set_visible(false);

            for app in active_apps {
                let row = gtk::ListBoxRow::builder().selectable(false).build();

                let row_box = gtk::Box::builder()
                    .orientation(gtk::Orientation::Vertical)
                    .spacing(6)
                    .margin_start(8)
                    .margin_end(8)
                    .margin_top(8)
                    .margin_bottom(8)
                    .build();

                let header_box = gtk::Box::builder()
                    .orientation(gtk::Orientation::Horizontal)
                    .spacing(8)
                    .build();

                let icon_name = app
                    .icon_name
                    .as_deref()
                    .unwrap_or("application-x-executable-symbolic");
                let icon = gtk::Image::from_icon_name(icon_name);
                header_box.append(&icon);

                let text_box = gtk::Box::builder()
                    .orientation(gtk::Orientation::Vertical)
                    .spacing(2)
                    .hexpand(true)
                    .build();

                let name_label = gtk::Label::builder()
                    .label(&app.display_name)
                    .halign(gtk::Align::Start)
                    .css_classes(["heading"])
                    .build();
                text_box.append(&name_label);

                let rate_text = crate::global_rules_view::format_traffic_rates(
                    app.download_rate_bps,
                    app.upload_rate_bps,
                );
                let rate_label = gtk::Label::builder()
                    .label(&rate_text)
                    .halign(gtk::Align::Start)
                    .css_classes(["dim-label"])
                    .build();
                text_box.append(&rate_label);

                header_box.append(&text_box);
                row_box.append(&header_box);

                let drawing_area = gtk::DrawingArea::builder()
                    .height_request(120)
                    .content_width(200)
                    .content_height(120)
                    .build();

                let download_limit =
                    application_rule_limit(&app.identity, Direction::Download, &snapshot.rules);
                let upload_limit =
                    application_rule_limit(&app.identity, Direction::Upload, &snapshot.rules);

                let histories_clone = self.app_histories.clone();
                let identity_clone = app.identity.clone();
                let app_hover_draw = self.app_hover_x.clone();
                let app_paused_draw = self.paused_apps.clone();
                drawing_area.set_draw_func(move |_, cr, width, height| {
                    if let Some(history) = histories_clone.borrow().get(&identity_clone) {
                        let hover_x = app_hover_draw
                            .borrow()
                            .get(&identity_clone)
                            .copied()
                            .flatten();
                        let paused = app_paused_draw.borrow().contains(&identity_clone);
                        draw_graph(
                            cr,
                            width as f64,
                            height as f64,
                            history,
                            download_limit,
                            upload_limit,
                            hover_x,
                            paused,
                        );
                    }
                });

                // Gestures for app drawing area (Pause on click, Hover info on motion)
                let app_paused_click = self.paused_apps.clone();
                let identity_click = app.identity.clone();
                let da_click = drawing_area.clone();
                let click_ctrl = gtk::GestureClick::new();
                click_ctrl.connect_pressed(move |_, _, _, _| {
                    let mut paused = app_paused_click.borrow_mut();
                    if paused.contains(&identity_click) {
                        paused.remove(&identity_click);
                    } else {
                        paused.insert(identity_click.clone());
                    }
                    da_click.queue_draw();
                });
                drawing_area.add_controller(click_ctrl);

                let app_hover_motion = self.app_hover_x.clone();
                let identity_motion = app.identity.clone();
                let da_motion = drawing_area.clone();
                let motion_ctrl = gtk::EventControllerMotion::new();
                motion_ctrl.connect_motion(move |_, x, _| {
                    app_hover_motion
                        .borrow_mut()
                        .insert(identity_motion.clone(), Some(x));
                    da_motion.queue_draw();
                });
                let app_hover_leave = self.app_hover_x.clone();
                let identity_leave = app.identity.clone();
                let da_leave = drawing_area.clone();
                motion_ctrl.connect_leave(move |_| {
                    app_hover_leave
                        .borrow_mut()
                        .insert(identity_leave.clone(), None);
                    da_leave.queue_draw();
                });
                drawing_area.add_controller(motion_ctrl);

                row_box.append(&drawing_area);

                // Stats grid below the graph
                let (app_peak_dl, app_peak_ul, app_avg_dl, app_avg_ul, app_total_dl, app_total_ul) = {
                    let histories = self.app_histories.borrow();
                    if let Some(hist) = histories.get(&app.identity) {
                        let dl_bps: Vec<f64> =
                            hist.download_samples.iter().map(|&x| x * 8.0).collect();
                        let ul_bps: Vec<f64> =
                            hist.upload_samples.iter().map(|&x| x * 8.0).collect();
                        let peak_dl = dl_bps.iter().copied().fold(0.0, f64::max);
                        let peak_ul = ul_bps.iter().copied().fold(0.0, f64::max);
                        let avg_dl = if dl_bps.is_empty() {
                            0.0
                        } else {
                            dl_bps.iter().sum::<f64>() / dl_bps.len() as f64
                        };
                        let avg_ul = if ul_bps.is_empty() {
                            0.0
                        } else {
                            ul_bps.iter().sum::<f64>() / ul_bps.len() as f64
                        };
                        let total_dl = hist.download_samples.iter().sum::<f64>();
                        let total_ul = hist.upload_samples.iter().sum::<f64>();
                        (peak_dl, peak_ul, avg_dl, avg_ul, total_dl, total_ul)
                    } else {
                        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
                    }
                };

                let stats_grid = gtk::Grid::builder()
                    .column_spacing(16)
                    .row_spacing(2)
                    .margin_top(4)
                    .column_homogeneous(true)
                    .build();

                let peak_title = gtk::Label::builder().halign(gtk::Align::Start).build();
                peak_title.set_markup("<span size='x-small' weight='bold' alpha='60%'>PEAK</span>");
                stats_grid.attach(&peak_title, 0, 0, 1, 1);

                let peak_val_label = gtk::Label::builder()
                    .halign(gtk::Align::Start)
                    .css_classes(["dim-label"])
                    .build();
                peak_val_label.set_markup(&format!(
                    "<span size='small' font_family='monospace'>↓ {}\n↑ {}</span>",
                    format_traffic_rate_f64(app_peak_dl),
                    format_traffic_rate_f64(app_peak_ul),
                ));
                stats_grid.attach(&peak_val_label, 0, 1, 1, 1);

                let avg_title = gtk::Label::builder().halign(gtk::Align::Start).build();
                avg_title
                    .set_markup("<span size='x-small' weight='bold' alpha='60%'>AVERAGE</span>");
                stats_grid.attach(&avg_title, 1, 0, 1, 1);

                let avg_val_label = gtk::Label::builder()
                    .halign(gtk::Align::Start)
                    .css_classes(["dim-label"])
                    .build();
                avg_val_label.set_markup(&format!(
                    "<span size='small' font_family='monospace'>↓ {}\n↑ {}</span>",
                    format_traffic_rate_f64(app_avg_dl),
                    format_traffic_rate_f64(app_avg_ul),
                ));
                stats_grid.attach(&avg_val_label, 1, 1, 1, 1);

                let total_title = gtk::Label::builder().halign(gtk::Align::Start).build();
                total_title
                    .set_markup("<span size='x-small' weight='bold' alpha='60%'>TOTAL</span>");
                stats_grid.attach(&total_title, 2, 0, 1, 1);

                let total_val_label = gtk::Label::builder()
                    .halign(gtk::Align::Start)
                    .css_classes(["dim-label"])
                    .build();
                total_val_label.set_markup(&format!(
                    "<span size='small' font_family='monospace'>↓ {}\n↑ {}</span>",
                    format_bytes(app_total_dl),
                    format_bytes(app_total_ul),
                ));
                stats_grid.attach(&total_val_label, 2, 1, 1, 1);

                row_box.append(&stats_grid);

                row.set_child(Some(&row_box));
                self.app_list_box.append(&row);
            }
        }
    }

    pub(crate) fn clear(&self) {
        self.global_rate_label.set_text("↓ 0 bit/s   ↑ 0 bit/s");
        self.global_peak_label.set_text("");
        self.global_avg_label.set_text("");
        self.global_total_label.set_text("");
        {
            let mut gh = self.global_history.borrow_mut();
            *gh = GraphHistory::new();
        }
        *self.global_download_limit.borrow_mut() = None;
        *self.global_upload_limit.borrow_mut() = None;
        *self.global_paused.borrow_mut() = false;
        *self.global_hover_x.borrow_mut() = None;
        self.global_drawing_area.queue_draw();

        self.app_histories.borrow_mut().clear();
        self.paused_apps.borrow_mut().clear();
        self.app_hover_x.borrow_mut().clear();
        while let Some(child) = self.app_list_box.first_child() {
            self.app_list_box.remove(&child);
        }
        self.empty_state_label.set_visible(true);
    }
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

fn format_bps(bps: f64) -> String {
    if bps >= 1_000_000_000.0 {
        format!("{:.1} Gbps", bps / 1_000_000_000.0)
    } else if bps >= 1_000_000.0 {
        format!("{:.1} Mbps", bps / 1_000_000.0)
    } else if bps >= 1000.0 {
        format!("{:.0} Kbps", bps / 1000.0)
    } else {
        format!("{:.0} bps", bps)
    }
}

fn format_bytes(bytes: f64) -> String {
    if bytes >= 1_000_000_000.0 {
        format!("{:>6} GB", format_decimal(bytes / 1_000_000_000.0))
    } else if bytes >= 1_000_000.0 {
        format!("{:>6} MB", format_decimal(bytes / 1_000_000.0))
    } else if bytes >= 1000.0 {
        format!("{:>6} KB", format_decimal(bytes / 1000.0))
    } else {
        format!("{:>6} B", format_decimal(bytes))
    }
}

fn format_traffic_rate_f64(bits_per_second: f64) -> String {
    if bits_per_second >= 1_000_000.0 {
        format!(
            "{:>6} Mbit/s",
            format_decimal(bits_per_second / 1_000_000.0)
        )
    } else if bits_per_second >= 1000.0 {
        format!("{:>6} Kbit/s", format_decimal(bits_per_second / 1000.0))
    } else {
        format!("{:>6} bit/s", format_decimal(bits_per_second))
    }
}

fn format_decimal(val: f64) -> String {
    if val >= 100.0 {
        format!("{:.0}", val)
    } else if val >= 10.0 {
        format!("{:.1}", val)
    } else {
        format!("{:.2}", val)
    }
}

fn draw_round_rect(cr: &gtk::cairo::Context, x: f64, y: f64, width: f64, height: f64, radius: f64) {
    cr.new_sub_path();
    cr.arc(
        x + radius,
        y + radius,
        radius,
        180.0 * std::f64::consts::PI / 180.0,
        270.0 * std::f64::consts::PI / 180.0,
    );
    cr.arc(
        x + width - radius,
        y + radius,
        radius,
        270.0 * std::f64::consts::PI / 180.0,
        360.0 * std::f64::consts::PI / 180.0,
    );
    cr.arc(
        x + width - radius,
        y + height - radius,
        radius,
        0.0 * std::f64::consts::PI / 180.0,
        90.0 * std::f64::consts::PI / 180.0,
    );
    cr.arc(
        x + radius,
        y + height - radius,
        radius,
        90.0 * std::f64::consts::PI / 180.0,
        180.0 * std::f64::consts::PI / 180.0,
    );
    cr.close_path();
}

#[allow(clippy::too_many_arguments)]
fn draw_graph(
    cr: &gtk::cairo::Context,
    width: f64,
    height: f64,
    history: &GraphHistory,
    download_limit: Option<u64>,
    upload_limit: Option<u64>,
    hover_x: Option<f64>,
    paused: bool,
) {
    cr.set_source_rgba(0.08, 0.08, 0.1, 0.15);
    cr.paint().unwrap();

    cr.set_source_rgba(0.2, 0.2, 0.25, 0.3);
    cr.set_line_width(0.8);
    for i in 1..4 {
        let y = height * (i as f64) / 4.0;
        cr.move_to(0.0, y);
        cr.line_to(width, y);
        cr.stroke().unwrap();
    }

    // Convert samples to bits per second for consistent calculation
    let download_bps_samples: Vec<f64> =
        history.download_samples.iter().map(|&x| x * 8.0).collect();
    let upload_bps_samples: Vec<f64> = history.upload_samples.iter().map(|&x| x * 8.0).collect();

    let mut max_val = 1_000_000.0;
    for &val in download_bps_samples.iter().chain(upload_bps_samples.iter()) {
        if val > max_val {
            max_val = val;
        }
    }
    if let Some(lim) = download_limit {
        let lim_bps = (lim as f64) * 8.0;
        if lim_bps > max_val {
            max_val = lim_bps;
        }
    }
    if let Some(lim) = upload_limit {
        let lim_bps = (lim as f64) * 8.0;
        if lim_bps > max_val {
            max_val = lim_bps;
        }
    }

    // Check if limits are exceeded (>= 90%) to set throttling warnings
    let current_dl = download_bps_samples.last().copied().unwrap_or(0.0);
    let current_ul = upload_bps_samples.last().copied().unwrap_or(0.0);
    let mut dl_throttled = false;
    if let Some(lim) = download_limit {
        let lim_bps = (lim as f64) * 8.0;
        if lim_bps > 0.0 && current_dl >= 0.9 * lim_bps {
            dl_throttled = true;
        }
    }
    let mut ul_throttled = false;
    if let Some(lim) = upload_limit {
        let lim_bps = (lim as f64) * 8.0;
        if lim_bps > 0.0 && current_ul >= 0.9 * lim_bps {
            ul_throttled = true;
        }
    }

    // Determine colors
    let (dl_r, dl_g, dl_b) = if dl_throttled {
        (0.9, 0.35, 0.15) // Warning orange/red
    } else {
        (0.12, 0.53, 0.9) // Cyan/blue
    };
    let (ul_r, ul_g, ul_b) = if ul_throttled {
        (0.9, 0.35, 0.15) // Warning orange/red
    } else {
        (0.1, 0.7, 0.3) // Emerald/green
    };

    draw_sparkline(
        cr,
        width,
        height,
        &download_bps_samples,
        max_val,
        dl_r,
        dl_g,
        dl_b,
        0.15,
    );
    draw_sparkline(
        cr,
        width,
        height,
        &upload_bps_samples,
        max_val,
        ul_r,
        ul_g,
        ul_b,
        0.1,
    );

    // Draw limits as dashed lines
    cr.set_dash(&[4.0, 4.0], 0.0);
    cr.set_line_width(1.0);
    if let Some(lim) = download_limit {
        let lim_bps = (lim as f64) * 8.0;
        let y = height - (lim_bps / max_val) * (height - 4.0) - 2.0;
        cr.set_source_rgba(dl_r, dl_g, dl_b, 0.6);
        cr.move_to(0.0, y);
        cr.line_to(width, y);
        cr.stroke().unwrap();
    }
    if let Some(lim) = upload_limit {
        let lim_bps = (lim as f64) * 8.0;
        let y = height - (lim_bps / max_val) * (height - 4.0) - 2.0;
        cr.set_source_rgba(ul_r, ul_g, ul_b, 0.6);
        cr.move_to(0.0, y);
        cr.line_to(width, y);
        cr.stroke().unwrap();
    }
    cr.set_dash(&[], 0.0);

    // Draw scale label on the top right
    cr.set_source_rgba(0.6, 0.6, 0.65, 0.8);
    cr.select_font_face(
        "sans-serif",
        gtk::cairo::FontSlant::Normal,
        gtk::cairo::FontWeight::Normal,
    );
    cr.set_font_size(9.0);
    let label = format_bps(max_val);
    let extents = cr.text_extents(&label).unwrap();
    cr.move_to(width - extents.width() - 6.0, 12.0);
    cr.show_text(&label).unwrap();

    // Draw status overlays (Paused, Throttled Limit) on the top left
    let mut left_offset = 6.0;
    if paused {
        cr.set_source_rgba(0.5, 0.5, 0.5, 0.8);
        cr.select_font_face(
            "sans-serif",
            gtk::cairo::FontSlant::Normal,
            gtk::cairo::FontWeight::Bold,
        );
        cr.set_font_size(9.0);
        cr.move_to(left_offset, 12.0);
        cr.show_text("⏸ PAUSED").unwrap();
        left_offset += 65.0;
    }

    if dl_throttled || ul_throttled {
        cr.set_source_rgba(0.9, 0.35, 0.15, 1.0);
        cr.select_font_face(
            "sans-serif",
            gtk::cairo::FontSlant::Normal,
            gtk::cairo::FontWeight::Bold,
        );
        cr.set_font_size(9.0);
        cr.move_to(left_offset, 12.0);
        cr.show_text("⚠️ LIMIT").unwrap();
    }

    // Hover interactive features (Tooltip with relative time, Dn/Up rate values)
    if let Some(hx) = hover_x {
        let len = download_bps_samples.len();
        if len > 1 {
            let step = width / (len as f64 - 1.0);
            let idx = (hx / step).round() as usize;
            let idx = idx.min(len - 1);

            let dl_val = download_bps_samples[idx];
            let ul_val = upload_bps_samples[idx];

            let target_x = (idx as f64) * step;

            // Draw hover indicator line
            cr.set_source_rgba(0.7, 0.7, 0.8, 0.4);
            cr.set_line_width(1.0);
            cr.move_to(target_x, 0.0);
            cr.line_to(target_x, height);
            cr.stroke().unwrap();

            // Draw node dots on paths
            let dl_y = height - (dl_val / max_val) * (height - 4.0) - 2.0;
            let ul_y = height - (ul_val / max_val) * (height - 4.0) - 2.0;

            cr.set_source_rgb(0.12, 0.53, 0.9);
            cr.arc(target_x, dl_y, 3.0, 0.0, 2.0 * std::f64::consts::PI);
            cr.fill().unwrap();

            cr.set_source_rgb(0.1, 0.7, 0.3);
            cr.arc(target_x, ul_y, 3.0, 0.0, 2.0 * std::f64::consts::PI);
            cr.fill().unwrap();

            // Draw small badge overlay
            let rel_time = (len - 1 - idx) as i32;
            let time_str = if rel_time == 0 {
                "Jetzt".to_string()
            } else {
                format!("-{}s", rel_time)
            };
            let text = format!(
                "{}  DL: {}  UL: {}",
                time_str,
                format_bps(dl_val),
                format_bps(ul_val)
            );

            cr.select_font_face(
                "sans-serif",
                gtk::cairo::FontSlant::Normal,
                gtk::cairo::FontWeight::Bold,
            );
            cr.set_font_size(9.0);
            let extents = cr.text_extents(&text).unwrap();

            let badge_width = extents.width() + 12.0;
            let badge_height = extents.height() + 6.0;
            let mut badge_x = target_x - badge_width / 2.0;
            if badge_x < 2.0 {
                badge_x = 2.0;
            } else if badge_x + badge_width > width - 2.0 {
                badge_x = width - badge_width - 2.0;
            }
            let badge_y = 16.0; // Place it just below top label area

            cr.set_source_rgba(0.05, 0.05, 0.07, 0.85);
            draw_round_rect(cr, badge_x, badge_y, badge_width, badge_height, 4.0);
            cr.fill().unwrap();

            cr.set_source_rgba(0.3, 0.3, 0.35, 0.6);
            cr.set_line_width(0.8);
            draw_round_rect(cr, badge_x, badge_y, badge_width, badge_height, 4.0);
            cr.stroke().unwrap();

            cr.set_source_rgba(0.95, 0.95, 0.95, 1.0);
            cr.move_to(badge_x + 6.0, badge_y + extents.height() + 3.0);
            cr.show_text(&text).unwrap();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_sparkline(
    cr: &gtk::cairo::Context,
    width: f64,
    height: f64,
    samples: &[f64],
    max_val: f64,
    r: f64,
    g: f64,
    b: f64,
    fill_alpha: f64,
) {
    if samples.is_empty() {
        return;
    }

    let len = samples.len();
    let step = width / (len as f64 - 1.0);

    cr.new_path();
    for (i, &sample) in samples.iter().enumerate() {
        let x = (i as f64) * step;
        let y = height - (sample / max_val) * (height - 4.0) - 2.0;
        if i == 0 {
            cr.move_to(x, y);
        } else {
            cr.line_to(x, y);
        }
    }

    let path = cr.copy_path().unwrap();

    cr.set_source_rgb(r, g, b);
    cr.set_line_width(1.5);
    cr.stroke().unwrap();

    cr.append_path(&path);
    cr.line_to(width, height);
    cr.line_to(0.0, height);
    cr.close_path();
    cr.set_source_rgba(r, g, b, fill_alpha);
    cr.fill().unwrap();
}

pub(crate) fn is_active_rule_app(app: &ApplicationSnapshot) -> bool {
    app.state == RuleState::Active && !app.matched_rule_ids.is_empty()
}

#[allow(dead_code)]
pub(crate) fn should_show_empty_state(active_apps_count: usize) -> bool {
    active_apps_count == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use netcenter_core::AppIdentity;

    #[test]
    fn test_is_active_rule_app() {
        let mut app = ApplicationSnapshot {
            identity: AppIdentity::ProcessName("test".to_string()),
            display_name: "test".to_string(),
            icon_name: None,
            primary_exe_path: "".to_string(),
            uid: 1000,
            cgroup_path: "".to_string(),
            pids: vec![],
            upload_bytes_total: 0,
            download_bytes_total: 0,
            upload_rate_bps: 0,
            download_rate_bps: 0,
            matched_rule_ids: vec![],
            state: RuleState::Inactive,
            error_message: None,
            processes: vec![],
        };

        // Inactive rule with empty matched_rule_ids -> false
        assert!(!is_active_rule_app(&app));

        // Active rule with empty matched_rule_ids -> false
        app.state = RuleState::Active;
        assert!(!is_active_rule_app(&app));

        // Inactive rule with matched_rule_ids -> false
        app.state = RuleState::Inactive;
        app.matched_rule_ids = vec!["rule-1".to_string()];
        assert!(!is_active_rule_app(&app));

        // Active rule with matched_rule_ids -> true
        app.state = RuleState::Active;
        assert!(is_active_rule_app(&app));
    }

    #[test]
    fn test_should_show_empty_state() {
        assert!(should_show_empty_state(0));
        assert!(!should_show_empty_state(1));
        assert!(!should_show_empty_state(10));
    }
}
