//! `pizzini-storage`: the SQLCipher store of the iOS app, in Rust (docs/ANDROID.md stage 3).
//!
//! One file format, one schema, one migration history with the Swift app: a database the iOS app wrote opens here byte
//! for byte, and the other way round (`tests/ios_fixtures.rs`).

pub mod chain_refresh;
pub mod db;
pub mod devices;
pub mod error;
pub mod repo;
pub mod rollback;
pub mod schema;
pub mod snapshot;
pub mod store;
#[cfg(any(feature = "cc-shim", not(target_vendor = "apple")))]
mod shim;

pub use db::Database;
pub use error::{Error, Result};
pub use rollback::{CounterRead, FileCounter, CounterStore, Status as RollbackStatus, Verdict as RollbackVerdict};
pub use store::{Loaded, Store};
