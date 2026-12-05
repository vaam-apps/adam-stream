//! The leaf in the process and its life (adam-rs ADR 0109 decision 4):
//!
//! ```text
//! NoLeaf --issuer answers--> Active --2/3 of the life--> Renewing --new chain--> Active (old key dropped)
//! NoLeaf --refused or down--> NoLeaf (retry with backoff, not ready)
//! Renewing --no answer before notAfter--> Expired --> NoLeaf (stops signing, not ready)
//! ```
//!
//! Readiness follows the leaf: [`LeafHolder::ready`] is true only while a leaf is held and has not ended. A revoked leaf
//! is refused by every verifier; the process learns it from them, and its operator restarts it.

use std::sync::Arc;
use std::time::Duration;

use jiff::Timestamp;
use tokio::sync::watch;

use crate::error::LeafError;
use crate::leaf::Leaf;
use crate::signer::CallSigner;
use crate::source::LeafSource;

/// What time it is. Tests pass a clock that follows tokio's paused time.
pub type Clock = Arc<dyn Fn() -> Timestamp + Send + Sync>;

/// The first and the longest wait between two failed asks.
#[derive(Debug, Clone, Copy)]
pub struct Backoff {
    /// After the first failure.
    pub first: Duration,
    /// The cap.
    pub max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(1),
            max: Duration::from_secs(60),
        }
    }
}

/// Holds the current leaf, renews it, and hands out signers.
pub struct LeafHolder {
    // A watch, not a lock: readers take a clone of the `Arc` without waiting (ADR-0056: tokio::sync only).
    current: watch::Sender<Option<Arc<Leaf>>>,
    clock: Clock,
}

impl std::fmt::Debug for LeafHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeafHolder")
            .field("ready", &self.ready())
            .finish_non_exhaustive()
    }
}

impl LeafHolder {
    /// An empty holder on the system clock.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Self::with_clock(Arc::new(Timestamp::now))
    }

    /// An empty holder on `clock`.
    #[must_use]
    pub fn with_clock(clock: Clock) -> Arc<Self> {
        Arc::new(Self {
            current: watch::Sender::new(None),
            clock,
        })
    }

    fn now(&self) -> Timestamp {
        (self.clock)()
    }

    fn get(&self) -> Option<Arc<Leaf>> {
        self.current.borrow().clone()
    }

    fn set(&self, leaf: Option<Arc<Leaf>>) {
        self.current.send_replace(leaf);
    }

    /// True while a leaf is held and has not ended: the readiness check.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.get().is_some_and(|l| self.now() < l.not_after())
    }

    /// Puts `leaf` in use. The previous leaf, and its key, go when the last signer made from it is dropped.
    pub fn install(&self, leaf: Leaf) {
        tracing::info!(kid = %hex::encode(leaf.kid()), not_after = %leaf.not_after(), "leaf in use");
        self.set(Some(Arc::new(leaf)));
    }

    /// A signer over the current leaf.
    ///
    /// # Errors
    /// [`LeafError::NoLeaf`] before the first leaf; [`LeafError::Expired`] once it ended.
    pub fn signer(&self) -> Result<CallSigner, LeafError> {
        let leaf = self.get().ok_or(LeafError::NoLeaf)?;
        if self.now() >= leaf.not_after() {
            return Err(LeafError::Expired);
        }
        Ok(CallSigner::new(leaf, self.clock.clone()))
    }

    /// Asks `source` once. Success installs the leaf.
    ///
    /// # Errors
    /// The source's.
    pub async fn refresh(&self, source: &dyn LeafSource) -> Result<(), LeafError> {
        let leaf = source.leaf().await?;
        self.install(leaf);
        Ok(())
    }

    /// Keeps a leaf for as long as the task runs: asks at once, then at two thirds of each leaf's life; after a failure,
    /// again with backoff. A leaf that ends while the asks fail is dropped, so the process stops signing and is not
    /// ready. Spawn it once at start; it never returns.
    pub async fn run(self: Arc<Self>, source: Arc<dyn LeafSource>, backoff: Backoff) {
        let mut wait = backoff.first;
        loop {
            match self.refresh(source.as_ref()).await {
                Ok(()) => {
                    wait = backoff.first;
                    if let Some(leaf) = self.get() {
                        let delay = until(self.now(), leaf.renew_at());
                        tokio::time::sleep(delay).await;
                    }
                }
                Err(err) => {
                    let held = self.get();
                    if let Some(leaf) = &held
                        && self.now() >= leaf.not_after()
                    {
                        tracing::error!(kid = %hex::encode(leaf.kid()), "leaf ended without a renewal: signing stops");
                        self.set(None);
                    }
                    tracing::warn!(error = %err, retry_in = ?wait, "no new leaf");
                    // Never sleep past the end of the leaf in use: it must be dropped on time.
                    let cap = held.map_or(wait, |l| {
                        until(self.now(), l.not_after()).max(Duration::from_millis(1))
                    });
                    tokio::time::sleep(wait.min(cap)).await;
                    wait = (wait * 2).min(backoff.max);
                }
            }
        }
    }
}

/// The time from `now` to `at`, zero when `at` passed.
fn until(now: Timestamp, at: Timestamp) -> Duration {
    let ms = at.as_millisecond() - now.as_millisecond();
    Duration::from_millis(u64::try_from(ms).unwrap_or(0))
}
