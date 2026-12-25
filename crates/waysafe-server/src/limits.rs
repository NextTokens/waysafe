//! How often one visitor may ask. Kept in memory, with a bound on its size.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use indexmap::IndexMap;

/// The data behind these locks is valid after every step, so a panic elsewhere is no
/// reason to stop.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

pub struct RateLimiter {
    max_requests: u32,
    window_ms: i64,
    max_keys: usize,
    /// Requests so far, and when the count starts again.
    windows: Mutex<IndexMap<String, (u32, i64)>>,
}

impl RateLimiter {
    pub fn new(max_requests: u32, window_ms: i64, max_keys: usize) -> Self {
        Self { max_requests, window_ms, max_keys, windows: Mutex::default() }
    }

    /// Counts a request. If there were too many, says how many seconds to wait.
    pub fn count(&self, key: &str, now: i64) -> Result<(), i64> {
        let mut windows = lock(&self.windows);
        if let Some((count, ends)) = windows.get_mut(key).filter(|(_, ends)| *ends > now) {
            if *count >= self.max_requests {
                return Err((*ends - now + 999) / 1000);
            }
            *count += 1;
            return Ok(());
        }
        if windows.len() >= self.max_keys {
            windows.retain(|_, (_, ends)| *ends > now);
        }
        if windows.len() >= self.max_keys {
            windows.shift_remove_index(0);
        }
        windows.insert(key.to_owned(), (1, now + self.window_ms));
        Ok(())
    }

    pub fn forget_old(&self, now: i64) {
        lock(&self.windows).retain(|_, (_, ends)| *ends > now);
    }
}

/// How many progress streams may be open.
pub struct StreamLimiter {
    max_per_key: usize,
    max_total: usize,
    open: Mutex<HashMap<String, usize>>,
}

/// Gives its place back when dropped.
pub struct StreamPlace {
    limiter: Arc<StreamLimiter>,
    key: String,
}

impl StreamLimiter {
    pub fn new(max_per_key: usize, max_total: usize) -> Arc<Self> {
        Arc::new(Self { max_per_key, max_total, open: Mutex::default() })
    }

    pub fn take(self: &Arc<Self>, key: &str) -> Option<StreamPlace> {
        let mut open = lock(&self.open);
        let mine = open.get(key).copied().unwrap_or(0);
        if mine >= self.max_per_key || open.values().sum::<usize>() >= self.max_total {
            return None;
        }
        open.insert(key.to_owned(), mine + 1);
        Some(StreamPlace { limiter: self.clone(), key: key.to_owned() })
    }

    pub fn count(&self) -> usize {
        lock(&self.open).values().sum()
    }
}

impl Drop for StreamPlace {
    fn drop(&mut self) {
        let mut open = lock(&self.limiter.open);
        if let Some(count) = open.get_mut(&self.key) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.key);
            }
        }
    }
}
