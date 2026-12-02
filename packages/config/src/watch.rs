//! Hot reload: a background poller, no external watcher crate, no async
//! runtime requirement.
//!
//! `kirino` is async at the edges but this crate is deliberately sync: a
//! service may be a plain `main()`, a tokio task, an actix worker or a Windows
//! service, and the reloader must not drag any of those in. A `std` thread
//! polling `metadata` costs microseconds and is the one shape that works
//! identically on every platform.

use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use crate::store::ConfigStore;

/// Tuning for the background poller.
#[derive(Debug, Clone, Copy)]
pub struct WatchOptions {
    /// How often to stat the file.
    pub interval: Duration,
    /// Stop the poller after this many consecutive failures (a reload error
    /// keeps the previous snapshot, but a permanently broken file must not
    /// spin forever).
    pub max_failures: u32,
}

impl Default for WatchOptions {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(2),
            max_failures: 8,
        }
    }
}

/// Holds the poller alive. Dropping it stops the thread.
pub struct Watcher {
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Watcher {
    pub(crate) fn spawn(
        store: Arc<ConfigStore>,
        options: WatchOptions,
    ) -> Result<Self, crate::ConfigError> {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let handle = std::thread::Builder::new()
            .name("kirino-config-watch".to_string())
            .spawn(move || {
                let mut failures = 0u32;
                while !thread_stop.load(Ordering::Relaxed) {
                    std::thread::sleep(options.interval);
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match store.reload() {
                        Ok(_) => failures = 0,
                        Err(error) => {
                            failures += 1;
                            tracing::warn!(
                                error = %error,
                                failures,
                                "configuration reload failed; previous snapshot still serving"
                            );
                            if options.max_failures != 0 && failures >= options.max_failures {
                                tracing::error!(
                                    failures,
                                    "configuration watcher stopping after repeated failures"
                                );
                                break;
                            }
                        }
                    }
                }
            })
            .map_err(|source| crate::ConfigError::WatcherSpawn { source })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }

    /// Stop the poller now (also happens on drop).
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.halt();
    }
}

impl std::fmt::Debug for Watcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Watcher")
            .field("running", &!self.stop.load(Ordering::Relaxed))
            .finish()
    }
}
