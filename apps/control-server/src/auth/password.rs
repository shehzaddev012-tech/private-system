//! Argon2id password hashing and password policy.
//!
//! Argon2id is deliberately slow and memory hungry, so it never runs on the
//! async runtime: [`Passwords`] moves it to the blocking pool and bounds how
//! many hashes run at once. The synchronous functions are private to this
//! module so no handler can call them directly.

use std::{sync::Arc, time::Duration};

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use tokio::sync::Semaphore;

/// Memory 64 MiB, 3 iterations, 1 lane (OWASP-recommended class of parameters).
fn hasher() -> Argon2<'static> {
    let params = Params::new(64 * 1024, 3, 1, None).expect("valid argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hash a password into a PHC string.
fn hash_blocking(password: &str) -> Result<String, argon2::password_hash::Error> {
    let salt = SaltString::generate(&mut OsRng);
    Ok(hasher()
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

/// Verify a password against a PHC string. Returns `false` for malformed hashes.
fn verify_blocking(phc: &str, password: &str) -> bool {
    match PasswordHash::new(phc) {
        Ok(parsed) => hasher()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Why a password operation could not be performed.
#[derive(Debug, thiserror::Error)]
pub enum PasswordError {
    /// Every hashing slot stayed busy for the whole queue timeout.
    #[error("password hashing is at capacity")]
    Busy,
    /// Hashing failed or its worker thread died.
    #[error("password hashing failed: {0}")]
    Failed(String),
}

/// Bounded, off-runtime password hashing. Cheap to clone.
#[derive(Clone)]
pub struct Passwords {
    slots: Arc<Semaphore>,
    queue_timeout: Duration,
    /// Hash of a random password, verified when there is no account so both cases cost the same.
    dummy: Arc<str>,
}

impl Passwords {
    /// `concurrency` hashes may run at once (each uses 64 MiB).
    pub async fn new(concurrency: usize, queue_timeout: Duration) -> Result<Self, PasswordError> {
        // Computed up front: doing it lazily would make the first unknown-account login slower.
        let dummy =
            tokio::task::spawn_blocking(|| hash_blocking(&harbor_crypto::random::token(24)))
                .await
                .map_err(|e| PasswordError::Failed(e.to_string()))?
                .map_err(|e| PasswordError::Failed(e.to_string()))?;
        Ok(Self {
            slots: Arc::new(Semaphore::new(concurrency.max(1))),
            queue_timeout,
            dummy: dummy.into(),
        })
    }

    /// Hash a new password.
    pub async fn hash(&self, password: String) -> Result<String, PasswordError> {
        self.run(move || hash_blocking(&password))
            .await?
            .map_err(|e| PasswordError::Failed(e.to_string()))
    }

    /// Verify `password` against `phc`. With no stored hash the same work is done
    /// against a dummy hash and the answer is always `false`.
    pub async fn verify(
        &self,
        phc: Option<String>,
        password: String,
    ) -> Result<bool, PasswordError> {
        let known = phc.is_some();
        let phc = phc.unwrap_or_else(|| self.dummy.to_string());
        let matched = self.run(move || verify_blocking(&phc, &password)).await?;
        Ok(known && matched)
    }

    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, PasswordError> {
        let permit = tokio::time::timeout(self.queue_timeout, self.slots.clone().acquire_owned())
            .await
            .map_err(|_| PasswordError::Busy)?
            .map_err(|e| PasswordError::Failed(e.to_string()))?;
        // The permit travels with the work: a cancelled request cannot free its slot early.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|e| PasswordError::Failed(e.to_string()))
    }
}

/// Password policy: length 12..=128, not derived from the email, not a single repeated character.
pub fn validate_new(password: &str, email: &str) -> Result<(), &'static str> {
    let n = password.chars().count();
    if n < 12 {
        return Err("password must be at least 12 characters");
    }
    if n > 128 {
        return Err("password must be at most 128 characters");
    }
    let local = email.split('@').next().unwrap_or("").to_lowercase();
    if local.len() >= 4 && password.to_lowercase().contains(&local) {
        return Err("password must not contain your email address");
    }
    let mut chars = password.chars();
    let first = chars.next();
    if chars.all(|c| Some(c) == first) {
        return Err("password must not be a single repeated character");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash_blocking("correct horse battery staple").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_blocking(&h, "correct horse battery staple"));
        assert!(!verify_blocking(&h, "correct horse battery stapl"));
        assert!(!verify_blocking("not-a-hash", "x"));
    }

    #[tokio::test]
    async fn unknown_account_never_verifies() {
        let p = Passwords::new(2, Duration::from_secs(30)).await.unwrap();
        assert!(!p.verify(None, String::new()).await.unwrap());
        let h = p.hash("correct horse battery staple".into()).await.unwrap();
        assert!(p
            .verify(Some(h), "correct horse battery staple".into())
            .await
            .unwrap());
    }

    /// Regression: on a single-threaded runtime, hashing on the runtime thread would
    /// stop every other task until it finished.
    #[tokio::test(flavor = "current_thread")]
    async fn hashing_does_not_block_other_tasks() {
        let p = Passwords::new(1, Duration::from_secs(30)).await.unwrap();
        let ticks = Arc::new(AtomicUsize::new(0));
        let counter = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(2)).await;
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        p.verify(None, "anything".into()).await.unwrap();
        let during_verify = ticks.load(Ordering::SeqCst);
        p.hash("anything at all".into()).await.unwrap();
        let during_hash = ticks.load(Ordering::SeqCst) - during_verify;
        ticker.abort();
        assert!(
            during_verify >= 3,
            "verify stalled the runtime: {during_verify} ticks"
        );
        assert!(
            during_hash >= 3,
            "hash stalled the runtime: {during_hash} ticks"
        );
    }

    #[tokio::test]
    async fn concurrency_is_bounded_and_overload_is_reported() {
        let p = Passwords::new(1, Duration::from_millis(20)).await.unwrap();
        let held = p.slots.clone().acquire_owned().await.unwrap();
        assert!(matches!(
            p.verify(None, "x".into()).await,
            Err(PasswordError::Busy)
        ));
        drop(held);
        assert!(!p.verify(None, "x".into()).await.unwrap());
    }

    #[tokio::test]
    async fn a_cancelled_request_keeps_its_slot_until_hashing_ends() {
        let p = Passwords::new(1, Duration::from_secs(30)).await.unwrap();
        let clone = p.clone();
        let request = tokio::spawn(async move { clone.verify(None, "x".into()).await });
        while p.slots.available_permits() == 1 {
            tokio::task::yield_now().await;
        }
        request.abort();
        let _ = request.await;
        assert_eq!(
            p.slots.available_permits(),
            0,
            "slot freed while work was running"
        );
        let _free = p.slots.acquire().await.unwrap();
    }

    #[test]
    fn policy() {
        assert!(validate_new("short", "a@b").is_err());
        assert!(validate_new(&"x".repeat(129), "a@b").is_err());
        assert!(validate_new("aaaaaaaaaaaaaaaa", "a@b").is_err());
        assert!(validate_new("alice.smith-is-great-1", "alice.smith@example.com").is_err());
        assert!(validate_new("correct horse battery", "alice.smith@example.com").is_ok());
    }
}
