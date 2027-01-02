//! Whether the device can save its state right now, and telling the host when that changes.
//!
//! A full disk, a locked database or a failing keystore must not pass unnoticed: a message that was decrypted but could
//! not be saved is shown, never dropped (the ratchet step is spent and the relay has handed the envelope over), so the
//! host has to tell the person, and the state is saved again as soon as writing works. Nothing that was not saved is lost
//! while the process lives: a failed commit puts the changes back (`requeue_view`) and the maintenance walk retries.

use super::*;
use std::sync::atomic::Ordering;

/// The shortest time between two retries of a failed save, in seconds.
const RETRY_EVERY_SECS: f64 = 5.0;

impl Messenger {
    /// Record the outcome of a save. The first failure after a good save, and the first good save after a failure, each make
    /// one `StorageHealth` event; a repeated outcome makes none.
    pub(super) fn note_storage(&self, ok: bool) {
        self.0.storage_failing.store(!ok, Ordering::SeqCst);
        self.report_storage_health_nowait();
    }

    /// `true` while the last save failed and none has worked since.
    pub fn storage_failing(&self) -> bool {
        self.0.storage_failing.load(Ordering::SeqCst)
    }

    /// Send the event if the host was told something else last. `reported` only moves when the event was queued, so a full
    /// event queue delays the news (the next save or walk tries again) and never loses it.
    fn report_storage_health_nowait(&self) {
        let failing = self.storage_failing();
        if self.0.storage_reported.load(Ordering::SeqCst) == failing {
            return;
        }
        if self.0.events.try_send(MessengerEvent::StorageHealth { failing }).is_ok() {
            self.0.storage_reported.store(failing, Ordering::SeqCst);
        }
    }

    /// Part of the maintenance walk: say what the host has not heard yet, and try the save that failed again, at most
    /// every few seconds. A good save needs no help: it already reported the way back to healthy.
    pub(super) async fn retry_failed_storage(&self) {
        let now = self.now();
        if self.storage_failing() {
            let due = {
                let mut last = self.0.storage_retry_at.lock().unwrap_or_else(|e| e.into_inner());
                let due = now - *last >= RETRY_EVERY_SECS || now < *last;
                if due {
                    *last = now;
                }
                due
            };
            if due {
                // `persist` records its own outcome.
                let _ = self.persist();
            }
        }
        let failing = self.storage_failing();
        if self.0.storage_reported.load(Ordering::SeqCst) != failing {
            self.emit(MessengerEvent::StorageHealth { failing }).await;
            self.0.storage_reported.store(failing, Ordering::SeqCst);
        }
    }
}
