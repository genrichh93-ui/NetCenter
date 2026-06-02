use netcenter_core::ApplicationSnapshot;
use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct ApplicationTrafficSampler {
    previous_applications: HashMap<String, TrafficSample>,
    previous_processes: HashMap<u32, TrafficSample>,
    sampled_at: Option<Instant>,
}

impl ApplicationTrafficSampler {
    pub fn enrich(&mut self, applications: &mut [ApplicationSnapshot]) {
        let now = Instant::now();
        let elapsed = self
            .sampled_at
            .map(|sampled_at| now.duration_since(sampled_at));
        let mut next_applications = HashMap::new();
        let mut next_processes = HashMap::new();

        for application in applications {
            let identity = application.identity.to_string();
            let current = TrafficSample::new(
                application.upload_bytes_total,
                application.download_bytes_total,
            );
            if let (Some(previous), Some(elapsed)) =
                (self.previous_applications.get(&identity), elapsed)
            {
                application.upload_rate_bps =
                    bytes_per_second(current.upload_bytes, previous.upload_bytes, elapsed);
                application.download_rate_bps =
                    bytes_per_second(current.download_bytes, previous.download_bytes, elapsed);
            }
            next_applications.insert(identity, current);

            for process in &mut application.processes {
                let current =
                    TrafficSample::new(process.upload_bytes_total, process.download_bytes_total);
                if let (Some(previous), Some(elapsed)) =
                    (self.previous_processes.get(&process.pid), elapsed)
                {
                    process.upload_rate_bps =
                        bytes_per_second(current.upload_bytes, previous.upload_bytes, elapsed);
                    process.download_rate_bps =
                        bytes_per_second(current.download_bytes, previous.download_bytes, elapsed);
                }
                next_processes.insert(process.pid, current);
            }
        }

        self.previous_applications = next_applications;
        self.previous_processes = next_processes;
        self.sampled_at = Some(now);
    }
}

#[derive(Clone, Copy)]
struct TrafficSample {
    upload_bytes: u64,
    download_bytes: u64,
}

impl TrafficSample {
    fn new(upload_bytes: u64, download_bytes: u64) -> Self {
        Self {
            upload_bytes,
            download_bytes,
        }
    }
}

fn bytes_per_second(current: u64, previous: u64, elapsed: Duration) -> u64 {
    if elapsed.is_zero() {
        return 0;
    }
    (current.saturating_sub(previous) as f64 / elapsed.as_secs_f64()) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calculates_bytes_per_second_from_delta() {
        assert_eq!(
            bytes_per_second(3000, 1000, Duration::from_millis(500)),
            4000
        );
    }

    #[test]
    fn counter_reset_does_not_create_rate_spike() {
        assert_eq!(bytes_per_second(1000, 3000, Duration::from_millis(500)), 0);
    }
}
