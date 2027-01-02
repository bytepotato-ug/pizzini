//! Pizzini client core, stage 1 (docs/ANDROID.md 3.2 and 3.4): the relay wire codec,
//! the relay client over Tor or loopback streams, the relay fleet (stage 1a), and the
//! one to one protocol on top (stage 1b): delivery token chains (`token`), the contact
//! card (`card`), every inner envelope kind (`envelope`), session refresh (`refresh`),
//! the outbox (`outbox`), the dedup ledger of message actions (`ledger`) and the
//! choreography that ties them to a `DeviceStore` (`messenger`). Pure Rust, no UI, no
//! platform APIs. The Swift implementation (`swift/Sources/PizziniCryptoCore/RelayWire.swift`,
//! `RelayClient.swift`, `RelayRegistry.swift` and the app files named in each module
//! header) is the specification; `tests/vectors/` holds what it produces and the tests
//! here replay it.

pub mod actions;
pub mod attachment;
pub mod backup;
pub mod card;
pub mod chain_refresh;
pub mod client;
pub mod clock_clamp;
pub mod connector;
pub mod devices;
mod emoji_table;
pub mod envelope;
pub mod fleet;
pub mod group;
pub mod hashcash;
pub mod issued;
pub mod ledger;
pub mod messenger;
pub mod outbox;
pub mod refresh;
pub mod replacement;
pub mod ship_order;
pub mod state;
pub mod text_clean;
pub mod token;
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
pub use messenger::{Messenger, MessengerConfig, MessengerError, MessengerEvent, Persister, SendOutcome, StoreSigner};
