//! Delivery tokens must reach the relay in the order they were minted.
//!
//! A relay checks a token against the last one it accepted on that chain: a token is a link of a hash chain, so the relay can
//! walk forward from the last accepted index but never back. A token with a lower index than one already accepted is dropped
//! without an answer (relay `check_delivery_token`: "replay or out-of-range index"), and the sender, which only learns that
//! the socket took the bytes, counts the message as relayed. The sender mints a token, then seals, then saves the ratchet
//! (a disk write), then ships. When two sends to the same contact overlap (the user's text, and the device list or the identity
//! certificate that the core offers while it handles an incoming frame), the second one can mint later and still ship first. On
//! a slow phone that happened about once in 25 first messages: the text was lost for good.
//!
//! The fix is a turn: every minted index is registered, and a frame is only written when no lower index of the same chain is
//! still waiting to be written (or given back by a rollback). Nothing here ever blocks for long: an index that is never shipped
//! (a code path that returned without a rollback, a cancelled task) is dropped from the line after [`PATIENCE`], so the worst
//! case is the old behaviour, never a stall.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// How long a send waits for the sends minted before it. A save of the ratchet takes milliseconds, a slow phone under load
/// some hundred.
pub const PATIENCE: Duration = Duration::from_secs(3);

/// The chain a token belongs to: the contact (or own) identity and the device the frame is for.
pub type ChainKey = (Vec<u8>, u8);

#[derive(Default)]
struct Line {
    pending: Mutex<HashMap<ChainKey, BTreeSet<u32>>>,
    wake: Notify,
}

/// Cheap to clone.
#[derive(Clone, Default)]
pub struct ShipOrder(Arc<Line>);

/// Held from the moment a send may write until it has written. Dropping it (also on cancellation) releases the index.
pub struct Turn {
    line: Arc<Line>,
    key: ChainKey,
    index: u32,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.line.release(&self.key, self.index);
    }
}

impl Line {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ChainKey, BTreeSet<u32>>> {
        self.pending.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn release(&self, key: &ChainKey, index: u32) {
        let mut map = self.lock();
        if let Some(set) = map.get_mut(key) {
            set.remove(&index);
            if set.is_empty() {
                map.remove(key);
            }
        }
        drop(map);
        self.wake.notify_waiters();
    }
}

impl ShipOrder {
    /// A token was minted: its frame will be written later.
    pub fn minted(&self, key: &ChainKey, index: u32) {
        self.0.lock().entry(key.clone()).or_default().insert(index);
    }

    /// The token goes back (a rollback) or its frame is not part of the ordering (a group leg that waits for its jitter).
    pub fn released(&self, key: &ChainKey, index: u32) {
        self.0.release(key, index);
    }

    /// Wait until no lower index of this chain is waiting, then return the turn. After [`PATIENCE`] the lower indices are
    /// treated as abandoned.
    pub async fn turn(&self, key: &ChainKey, index: u32) -> Turn {
        self.turn_within(key, index, PATIENCE).await
    }

    pub async fn turn_within(&self, key: &ChainKey, index: u32, patience: Duration) -> Turn {
        let deadline = Instant::now() + patience;
        // The guard exists from the first moment, so a cancelled wait leaves nothing behind.
        let turn = Turn { line: self.0.clone(), key: key.clone(), index };
        loop {
            // Subscribe before looking, so a release between the look and the wait is not missed.
            let notified = self.0.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut map = self.0.lock();
                let set = map.entry(key.clone()).or_default();
                set.insert(index);
                if set.range(..index).next().is_none() {
                    return turn;
                }
                if Instant::now() >= deadline {
                    // Whoever never came: forget them, so the next send does not wait for them again.
                    let stale: Vec<u32> = set.range(..index).copied().collect();
                    for s in stale {
                        set.remove(&s);
                    }
                    return turn;
                }
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let _ = tokio::time::timeout(left, notified).await;
        }
    }

    #[cfg(test)]
    fn waiting(&self, key: &ChainKey) -> Vec<u32> {
        self.0.lock().get(key).map(|s| s.iter().copied().collect()).unwrap_or_default()
    }
}

#[cfg(test)]
#[allow(non_snake_case)]
mod tests {
    use super::*;

    fn key() -> ChainKey {
        (vec![5; 33], 1)
    }

    /// The race of 2026-12-08: the text is minted first (index 1) but its ratchet save is slow, the device list is minted
    /// second (index 2) and is ready first. The list must not be written before the text.
    #[tokio::test]
    async fn aLaterTokenDoesNotOvertakeAnEarlierOne() {
        let order = ShipOrder::default();
        let k = key();
        order.minted(&k, 1);
        order.minted(&k, 2);
        let written = Arc::new(Mutex::new(Vec::new()));
        let list = {
            let (order, k, written) = (order.clone(), k.clone(), written.clone());
            tokio::spawn(async move {
                let _turn = order.turn(&k, 2).await;
                written.lock().unwrap().push(2);
            })
        };
        // The list is ready; the text is still being saved.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(written.lock().unwrap().is_empty(), "the list went first");
        {
            let _turn = order.turn(&k, 1).await;
            written.lock().unwrap().push(1);
        }
        list.await.unwrap();
        assert_eq!(*written.lock().unwrap(), vec![1, 2]);
        assert!(order.waiting(&k).is_empty());
    }

    #[tokio::test]
    async fn aRolledBackTokenLetsTheNextOneThrough() {
        let order = ShipOrder::default();
        let k = key();
        order.minted(&k, 1);
        order.minted(&k, 2);
        let next = {
            let (order, k) = (order.clone(), k.clone());
            tokio::spawn(async move { drop(order.turn(&k, 2).await) })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!next.is_finished());
        order.released(&k, 1);
        tokio::time::timeout(Duration::from_secs(2), next).await.expect("woken by the rollback").unwrap();
    }

    #[tokio::test]
    async fn aTokenNobodyShipsDoesNotStallTheLineForLong() {
        let order = ShipOrder::default();
        let k = key();
        order.minted(&k, 1);
        let t0 = Instant::now();
        let turn = order.turn_within(&k, 2, Duration::from_millis(200)).await;
        assert!(t0.elapsed() >= Duration::from_millis(150));
        drop(turn);
        // The abandoned index is gone: the next send does not wait for it again.
        let t1 = Instant::now();
        drop(order.turn_within(&k, 3, Duration::from_millis(200)).await);
        assert!(t1.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn chainsOfOtherDevicesDoNotWaitForEachOther() {
        let order = ShipOrder::default();
        order.minted(&(vec![5; 33], 1), 1);
        let t0 = Instant::now();
        drop(order.turn_within(&(vec![5; 33], 2), 7, Duration::from_secs(5)).await);
        drop(order.turn_within(&(vec![6; 33], 1), 7, Duration::from_secs(5)).await);
        assert!(t0.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test]
    async fn aCancelledSendReleasesItsIndex() {
        let order = ShipOrder::default();
        let k = key();
        order.minted(&k, 1);
        order.minted(&k, 2);
        let waiting = {
            let (order, k) = (order.clone(), k.clone());
            tokio::spawn(async move { drop(order.turn(&k, 2).await) })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        waiting.abort();
        let _ = waiting.await;
        // Index 2 left the line with the aborted task; index 1 is still there and ships.
        drop(order.turn(&k, 1).await);
        assert!(order.waiting(&k).is_empty());
    }
}
