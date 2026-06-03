mod application_enforcement;
mod applications;
mod daemon;
mod state;
mod telemetry;
mod traffic_control;

use crate::application_enforcement::CgroupApplicationEnforcer;
use crate::daemon::NetCenterManager;
use crate::state::{DaemonState, state_path};
use crate::telemetry::ApplicationTrafficSampler;
use crate::traffic_control::{TrafficControl, reapply_persisted_rules};
use std::sync::Arc;
use tokio::sync::Mutex;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "netcenterd must run as root. Install the development D-Bus policy and \
             start the daemon with sudo. See the Development section in README.md."
                .into(),
        );
    }

    let state = Arc::new(Mutex::new(DaemonState::load(state_path())?));
    let traffic_control = TrafficControl::from_environment();
    {
        let state_guard = state.lock().await;
        reapply_persisted_rules(&state_guard, &traffic_control)?;
    }

    let manager = NetCenterManager {
        state,
        application_enforcer: CgroupApplicationEnforcer,
        telemetry: std::sync::Mutex::new(ApplicationTrafficSampler::default()),
        traffic_control,
    };
    let _connection = zbus::connection::Builder::system()?
        .name("io.github.netcenter.NetCenter1")?
        .serve_at("/io/github/netcenter/NetCenter1", manager)?
        .build()
        .await?;

    println!("netcenterd: registered D-Bus interface on the system bus");
    std::future::pending::<()>().await;
    Ok(())
}
