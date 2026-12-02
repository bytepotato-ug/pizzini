//! Pizzini client core, stage 1 (docs/ANDROID.md 3.2): the relay wire codec,
//! the relay client over Tor or loopback streams, and the relay fleet. Pure
//! Rust, no UI, no platform APIs. The Swift implementation
//! (`swift/Sources/PizziniCryptoCore/RelayWire.swift`, `RelayClient.swift`,
//! `RelayRegistry.swift`) is the specification; `tests/vectors/` holds what it
//! produces and the tests here replay it.

pub mod client;
pub mod connector;
pub mod fleet;
pub mod hashcash;
pub mod wire;

pub use client::{
    Client, ClientConfig, ConfigError, Event, FanoutResult, HelloSigner, Link, LinkState, Timing,
};
pub use connector::{BoxStream, Connector, RelayStream};
pub use fleet::{
    canonical_onion, delivery_token_namespace, relay_fanout_verdict, trusted_relays, RelayDescriptor, RelayOutcome,
    SendVerdict,
};
pub use wire::{Direction, Frame, Incoming, RelayStatus, WireError};
