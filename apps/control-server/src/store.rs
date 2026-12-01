//! Ephemeral state: presence, rate-limit counters, pending login flows and
//! replay caches. Nothing here is durable. A single control node uses
//! [`MemoryStore`]; a Redis implementation of [`Store`] is added only when a
//! second replica is deployed (decision D18).

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use async_trait::async_trait;

/// Key-value store with expiry.
#[async_trait]
pub trait Store: Send + Sync + 'static {
    /// Set `key` to `value` for `ttl`.
    async fn set(&self, key: &str, value: Vec<u8>, ttl: Duration);
    /// Set only if absent. Returns whether the value was written.
    async fn set_nx(&self, key: &str, value: Vec<u8>, ttl: Duration) -> bool;
    /// Current value, if present and unexpired.
    async fn get(&self, key: &str) -> Option<Vec<u8>>;
    /// Remove `key`. Returns whether it existed.
    async fn delete(&self, key: &str) -> bool;
    /// Increment a counter, creating it with `ttl` on first use. Returns the new value.
    async fn incr(&self, key: &str, ttl: Duration) -> u64;
    /// Refresh the expiry of an existing key. Returns whether it existed.
    async fn touch(&self, key: &str, ttl: Duration) -> bool;
}

struct Entry {
    value: Vec<u8>,
    expires: Instant,
}

/// In-process store with lazy expiry and periodic sweeping.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    map: HashMap<String, Entry>,
    ops_since_sweep: u32,
}

impl MemoryStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn with<R>(&self, f: impl FnOnce(&mut HashMap<String, Entry>, Instant) -> R) -> R {
        let mut inner = self.inner.lock().expect("store lock");
        let now = Instant::now();
        inner.ops_since_sweep += 1;
        if inner.ops_since_sweep >= 1024 {
            inner.ops_since_sweep = 0;
            inner.map.retain(|_, e| e.expires > now);
        }
        f(&mut inner.map, now)
    }

    /// Number of live entries (tests and metrics).
    pub fn len(&self) -> usize {
        self.with(|m, now| m.values().filter(|e| e.expires > now).count())
    }

    /// Whether there are no live entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn live<'a>(m: &'a mut HashMap<String, Entry>, key: &str, now: Instant) -> Option<&'a mut Entry> {
    match m.get(key) {
        Some(e) if e.expires > now => m.get_mut(key),
        Some(_) => {
            m.remove(key);
            None
        }
        None => None,
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn set(&self, key: &str, value: Vec<u8>, ttl: Duration) {
        self.with(|m, now| {
            m.insert(
                key.to_owned(),
                Entry {
                    value,
                    expires: now + ttl,
                },
            );
        })
    }

    async fn set_nx(&self, key: &str, value: Vec<u8>, ttl: Duration) -> bool {
        self.with(|m, now| {
            if live(m, key, now).is_some() {
                return false;
            }
            m.insert(
                key.to_owned(),
                Entry {
                    value,
                    expires: now + ttl,
                },
            );
            true
        })
    }

    async fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.with(|m, now| live(m, key, now).map(|e| e.value.clone()))
    }

    async fn delete(&self, key: &str) -> bool {
        self.with(|m, now| {
            let existed = live(m, key, now).is_some();
            m.remove(key);
            existed
        })
    }

    async fn incr(&self, key: &str, ttl: Duration) -> u64 {
        self.with(|m, now| {
            if let Some(e) = live(m, key, now) {
                let n = u64::from_le_bytes(e.value.as_slice().try_into().unwrap_or([0; 8])) + 1;
                e.value = n.to_le_bytes().to_vec();
                n
            } else {
                m.insert(
                    key.to_owned(),
                    Entry {
                        value: 1u64.to_le_bytes().to_vec(),
                        expires: now + ttl,
                    },
                );
                1
            }
        })
    }

    async fn touch(&self, key: &str, ttl: Duration) -> bool {
        self.with(|m, now| match live(m, key, now) {
            Some(e) => {
                e.expires = now + ttl;
                true
            }
            None => false,
        })
    }
}

/// Fixed-window rate limiter on top of a [`Store`].
pub struct RateLimit<'a> {
    store: &'a dyn Store,
}

impl<'a> RateLimit<'a> {
    /// Wrap a store.
    pub fn new(store: &'a dyn Store) -> Self {
        Self { store }
    }

    /// Count one hit for `scope`/`key`; `true` while under `max` per `window`.
    pub async fn allow(&self, scope: &str, key: &str, max: u64, window: Duration) -> bool {
        self.store.incr(&format!("rl:{scope}:{key}"), window).await <= max
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn set_get_expire() {
        let s = MemoryStore::new();
        s.set("a", b"1".to_vec(), Duration::from_millis(30)).await;
        assert_eq!(s.get("a").await, Some(b"1".to_vec()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(s.get("a").await, None);
        assert!(!s.delete("a").await);
    }

    #[tokio::test]
    async fn set_nx_and_touch() {
        let s = MemoryStore::new();
        assert!(s.set_nx("n", vec![], Duration::from_secs(5)).await);
        assert!(!s.set_nx("n", vec![], Duration::from_secs(5)).await);
        assert!(s.touch("n", Duration::from_secs(5)).await);
        assert!(!s.touch("missing", Duration::from_secs(5)).await);
        assert!(s.delete("n").await);
        assert!(s.set_nx("n", vec![], Duration::from_secs(5)).await);
    }

    #[tokio::test]
    async fn counter_and_rate_limit() {
        let s = MemoryStore::new();
        assert_eq!(s.incr("c", Duration::from_secs(5)).await, 1);
        assert_eq!(s.incr("c", Duration::from_secs(5)).await, 2);
        let rl = RateLimit::new(&s);
        for _ in 0..3 {
            assert!(rl.allow("login", "ip", 3, Duration::from_secs(60)).await);
        }
        assert!(!rl.allow("login", "ip", 3, Duration::from_secs(60)).await);
        assert!(
            rl.allow("login", "other-ip", 3, Duration::from_secs(60))
                .await
        );
    }

    #[tokio::test]
    async fn sweep_removes_expired_entries() {
        let s = MemoryStore::new();
        for i in 0..1100 {
            s.set(&format!("k{i}"), vec![], Duration::from_millis(1))
                .await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        s.set("fresh", vec![], Duration::from_secs(10)).await;
        assert_eq!(s.len(), 1);
    }
}
