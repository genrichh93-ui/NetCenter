//! Shared test-only synchronization.
//!
//! Several tests mutate process environment variables while others spawn
//! child processes (fake `nft`/`tc`/`ip` scripts). Concurrent `set_var` and
//! `exec` races are undefined behavior in Rust, which made the suite flaky.
//! Every test that mutates the environment or spawns processes must hold
//! this lock.

#[cfg(test)]
pub(crate) mod env_lock {
    use std::sync::{Mutex, MutexGuard, OnceLock};

    static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

    pub(crate) fn lock() -> MutexGuard<'static, ()> {
        match ENV_LOCK.get_or_init(|| Mutex::new(())).lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}
