//! Device list format version 2. The parser and verifier live in the
//! `pizzini-device-list` crate, which the relay uses too (docs/PROTOCOL.md 7.13.2
//! and 11.9): there is exactly one implementation of the format.
pub use pizzini_device_list::*;
