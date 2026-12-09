//! The Pizzini review contact (docs/REVIEW-CONTACT.md): a headless client on top of `pizzini-client-core` that a store
//! reviewer with ONE device can add and talk to. It accepts a first contact from anyone who asks, echoes text, confirms
//! files, joins groups it is invited to and answers there. It keeps keys and sessions, never a message.

pub mod activity;
pub mod bot;
pub mod node;
pub mod probe;
pub mod socks;

pub use node::{start, Node, NodeConfig};

#[cfg(test)]
mod e2e_tests;
