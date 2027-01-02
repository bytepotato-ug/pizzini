//! What a storage layer needs from the messenger (docs/ANDROID.md stage 3): the state that has to survive a restart, handed
//! out as a [`StateView`], and the trait a store implements to take it, [`StateSink`].
//!
//! The rule the messenger keeps (ChatStore.swift `persistSession`, PROTOCOL 6.5): the ratchet is saved before a received
//! message is announced and before a ciphertext leaves, and the same commit carries every other change made so far, so the
//! outbox entry that holds the sealed bytes and the ratchet that produced them are never saved apart. A sink returns `true`
//! only when the commit is durable; on `false` nothing encrypted goes on the wire.
//!
//! Contacts, the outbox and the refresh log are small and are handed out whole on every commit (the sink writes only
//! what differs from what it wrote before). Conversation logs, groups and the ledger can be large and are handed out only
//! when they changed since the last successful commit, which [`Tracked`] and [`Logs`] record.

use std::collections::{HashMap, HashSet};
use std::ops::{Deref, DerefMut};

use crate::actions::ChatLog;
use crate::group::ChatGroup;
use crate::ledger::Ledger;
use crate::messenger::Contact;
use crate::outbox::OutboxEntry;
use crate::refresh::LogKind;

/// The state of one commit.
#[derive(Debug, Clone, Default)]
pub struct StateView {
    pub contacts: Vec<Contact>,
    pub outbox: Vec<OutboxEntry>,
    pub refresh_log: Vec<(Vec<u8>, LogKind, f64)>,
    /// `Some` only when a group changed (then all groups, they are few and small).
    pub groups: Option<Vec<ChatGroup>>,
    /// The logs that changed: `(scope, Some(log))`, or `(scope, None)` when the log was removed.
    pub logs: Vec<(Vec<u8>, Option<ChatLog>)>,
    pub ledger: Option<Ledger>,
    /// Linked devices (stage 4): the directory and its bookkeeping. `None` while the account has no linked device and nothing
    /// to remember, so a single device account writes nothing extra.
    pub devices: Option<crate::devices::directory::DeviceStateView>,
    /// Per contact, the times of the last refresh serves ([`crate::chain_refresh`]), whole on every commit. Contacts that
    /// were never served are absent.
    pub chain_refresh_served: Vec<(Vec<u8>, Vec<f64>)>,
    /// The register of the chains this device issued ([`crate::issued`]), small and whole on every commit. A row that is
    /// absent here is deleted by the store; a contact that is deleted does not take its rows along (they are revoked, not forgotten).
    pub issued: Vec<crate::issued::IssuedChain>,
}

/// A durable store for the messenger state and the libsignal snapshot.
pub trait StateSink: Send + Sync + 'static {
    /// Write `snapshot` (when given) and `view` in ONE transaction. `true` only when it is durable.
    fn commit(&self, snapshot: Option<&[u8]>, view: &StateView) -> bool;
}

/// A value that remembers it was touched mutably.
#[derive(Debug, Default)]
pub struct Tracked<T> {
    value: T,
    dirty: bool,
}

impl<T> Tracked<T> {
    pub fn new(value: T) -> Self {
        Self { value, dirty: false }
    }
    pub fn take_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.dirty, false)
    }
    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
    pub fn set_dirty(&mut self, dirty: bool) {
        self.dirty = dirty;
    }
}

impl<T> Deref for Tracked<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> DerefMut for Tracked<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.dirty = true;
        &mut self.value
    }
}

/// The conversation logs by scope (33 byte contact identity, or 16 byte group id), with the set of scopes that changed.
#[derive(Debug, Default)]
pub struct Logs {
    map: HashMap<Vec<u8>, ChatLog>,
    dirty: HashSet<Vec<u8>>,
    removed: HashSet<Vec<u8>>,
}

impl Logs {
    pub fn get(&self, scope: &[u8]) -> Option<&ChatLog> {
        self.map.get(scope)
    }
    /// Mutable access counts as a change.
    pub fn get_mut(&mut self, scope: &[u8]) -> Option<&mut ChatLog> {
        if self.map.contains_key(scope) {
            self.dirty.insert(scope.to_vec());
        }
        self.map.get_mut(scope)
    }
    pub fn entry(&mut self, scope: Vec<u8>) -> LogEntry<'_> {
        LogEntry { logs: self, scope }
    }
    pub fn insert(&mut self, scope: Vec<u8>, log: ChatLog) -> Option<ChatLog> {
        self.dirty.insert(scope.clone());
        self.removed.remove(&scope);
        self.map.insert(scope, log)
    }
    /// A log that was just read from the store: not a change.
    pub fn load(&mut self, scope: Vec<u8>, log: ChatLog) {
        self.map.insert(scope, log);
    }
    pub fn remove(&mut self, scope: &[u8]) -> Option<ChatLog> {
        let old = self.map.remove(scope);
        self.dirty.remove(scope);
        if old.is_some() {
            self.removed.insert(scope.to_vec());
        }
        old
    }
    pub fn contains_key(&self, scope: &[u8]) -> bool {
        self.map.contains_key(scope)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &ChatLog)> {
        self.map.iter()
    }
    /// The logs that changed since the last call, and the removed scopes. Clears both sets.
    pub fn take_changes(&mut self) -> Vec<(Vec<u8>, Option<ChatLog>)> {
        let mut out: Vec<(Vec<u8>, Option<ChatLog>)> =
            self.dirty.drain().filter_map(|s| self.map.get(&s).cloned().map(|l| (s, Some(l)))).collect();
        out.extend(self.removed.drain().map(|s| (s, None)));
        out
    }
    /// After a failed commit: everything is still unsaved.
    pub fn mark_all_dirty(&mut self) {
        self.dirty.extend(self.map.keys().cloned());
    }
    /// Put back what a failed commit took (changes and removals).
    pub fn requeue(&mut self, changes: &[(Vec<u8>, Option<ChatLog>)]) {
        for (scope, log) in changes {
            if log.is_some() {
                if self.map.contains_key(scope) {
                    self.dirty.insert(scope.clone());
                }
            } else {
                self.removed.insert(scope.clone());
            }
        }
    }
}

pub struct LogEntry<'a> {
    logs: &'a mut Logs,
    scope: Vec<u8>,
}

impl<'a> LogEntry<'a> {
    pub fn or_default(self) -> &'a mut ChatLog {
        self.logs.dirty.insert(self.scope.clone());
        self.logs.removed.remove(&self.scope);
        self.logs.map.entry(self.scope).or_default()
    }
}
