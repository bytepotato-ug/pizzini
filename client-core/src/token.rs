//! Hash chained delivery tokens (PROTOCOL 8.2 to 8.4), a port of
//! `pizzini/pizzini/HashChainToken.swift`. Swift is the specification;
//! `tests/vectors/client_core.json` holds what it produces and
//! `tests/client_vectors.rs` replays it byte for byte.
//!
//! Construction: `token[i] = H^(length - i)(seed)` for `i = 1..=length`, so
//! `H(token[i + 1]) == token[i]` and `root = H^length(seed)`. `H` is a bare
//! BLAKE3 of the 32 byte value (HashChainToken.swift:317-340, the open audit
//! decision about domain separation stays open there and here).

use crate::wire::TOKEN_LEN;

pub const HASH_SIZE: usize = 32; // HashChainToken.swift:48
pub const CHAIN_ID_SIZE: usize = 16; // :49
/// Default chain length, 2^14 (HashChainToken.swift:57).
pub const DEFAULT_LENGTH: u32 = 16384;
/// `chainID(16) || seed(32) || root(32) || length(4 BE) || nextIndex(4 BE)` (HashChainToken.swift:81).
pub const CHAIN_WIRE_SIZE: usize = CHAIN_ID_SIZE + HASH_SIZE + HASH_SIZE + 4 + 4;
/// `chainID(16) || index(4 BE) || value(32)` (HashChainToken.swift:148).
pub const TOKEN_WIRE_SIZE: usize = CHAIN_ID_SIZE + 4 + HASH_SIZE;
const _: () = assert!(TOKEN_WIRE_SIZE == TOKEN_LEN);

const SCOPE_TAG: &[u8] = b"pizzini.delivery-token.relay-chain-id.v2"; // HashChainToken.swift:228

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TokenError {
    /// A relay namespace must not be empty (HashChainToken.swift:226 precondition).
    EmptyNamespace,
    /// A chain length must be positive (HashChainToken.swift:179 precondition).
    ZeroLength,
}

/// Sender side chain state (HashChainToken.swift:67-90).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub chain_id: [u8; CHAIN_ID_SIZE],
    pub seed: [u8; HASH_SIZE],
    pub length: u32,
    pub root: [u8; HASH_SIZE],
    /// 1 based cursor of the next token to reveal.
    pub next_index: u32,
}

impl Chain {
    /// Rotate once more than 80 percent is used: `(next_index - 1) > length * 4 / 5` (HashChainToken.swift:83).
    pub fn should_rotate(&self) -> bool {
        u64::from(self.next_index - 1) > (u64::from(self.length) * 4) / 5
    }
    /// All tokens spent (HashChainToken.swift:87).
    pub fn is_exhausted(&self) -> bool {
        self.next_index > self.length
    }
    /// `length - (next_index - 1)`, what the sender still has.
    pub fn remaining(&self) -> u32 {
        self.length.saturating_sub(self.next_index - 1)
    }
}

/// One presentation: chain id, 1 based index, the 32 byte value (HashChainToken.swift:136-140).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Token {
    pub chain_id: [u8; CHAIN_ID_SIZE],
    pub index: u32,
    pub value: [u8; HASH_SIZE],
}

/// `H^n(input)`, `n == 0` returns the input (HashChainToken.swift:343-352).
pub fn apply_hash(input: &[u8; HASH_SIZE], times: u32) -> [u8; HASH_SIZE] {
    let mut cur = *input;
    for _ in 0..times {
        cur = *blake3::hash(&cur).as_bytes();
    }
    cur
}

/// Recipient side: build a chain from a seed and an id (HashChainToken.swift:178-205 without the random source).
pub fn chain_from_parts(chain_id: [u8; CHAIN_ID_SIZE], seed: [u8; HASH_SIZE], length: u32) -> Result<Chain, TokenError> {
    if length == 0 {
        return Err(TokenError::ZeroLength);
    }
    Ok(Chain { chain_id, seed, length, root: apply_hash(&seed, length), next_index: 1 })
}

/// Recipient side: mint a chain with random seed and id (`mintChain`).
pub fn mint_chain(length: u32) -> Result<Chain, TokenError> {
    use rand::TryRngCore;
    let mut seed = [0u8; HASH_SIZE];
    let mut id = [0u8; CHAIN_ID_SIZE];
    let mut rng = rand::rngs::OsRng.unwrap_err();
    rand::RngCore::fill_bytes(&mut rng, &mut seed);
    rand::RngCore::fill_bytes(&mut rng, &mut id);
    chain_from_parts(id, seed, length)
}

/// Sender side: the next base token, cursor advanced; `None` when exhausted (`nextToken`, HashChainToken.swift:211-218).
pub fn next_token(chain: &mut Chain) -> Option<Token> {
    if chain.is_exhausted() {
        return None;
    }
    let index = chain.next_index;
    let value = apply_hash(&chain.seed, chain.length - index);
    chain.next_index = index + 1;
    Some(Token { chain_id: chain.chain_id, index, value })
}

/// Undo one mint when the frame never reached the wire path (ChatStore.swift `rollbackV2DeliveryToken`,
/// 3185-3200): only if the cursor still sits right behind the minted index. Returns whether it rolled back.
pub fn rollback(chain: &mut Chain, minted_index: u32) -> bool {
    if chain.next_index == minted_index.wrapping_add(1) && minted_index >= 1 {
        chain.next_index = minted_index;
        true
    } else {
        false
    }
}

pub fn encode_chain(chain: &Chain) -> [u8; CHAIN_WIRE_SIZE] {
    let mut out = [0u8; CHAIN_WIRE_SIZE];
    out[..16].copy_from_slice(&chain.chain_id);
    out[16..48].copy_from_slice(&chain.seed);
    out[48..80].copy_from_slice(&chain.root);
    out[80..84].copy_from_slice(&chain.length.to_be_bytes());
    out[84..88].copy_from_slice(&chain.next_index.to_be_bytes());
    out
}

/// `decodeChain`: exact size, `length > 0`, `1 <= next_index <= length + 1`; the root is NOT recomputed
/// (HashChainToken.swift:104-135).
pub fn decode_chain(wire: &[u8]) -> Option<Chain> {
    if wire.len() != CHAIN_WIRE_SIZE {
        return None;
    }
    let length = u32::from_be_bytes(wire[80..84].try_into().ok()?);
    let next_index = u32::from_be_bytes(wire[84..88].try_into().ok()?);
    if length == 0 || next_index < 1 || u64::from(next_index) > u64::from(length) + 1 {
        return None;
    }
    Some(Chain {
        chain_id: wire[..16].try_into().ok()?,
        seed: wire[16..48].try_into().ok()?,
        root: wire[48..80].try_into().ok()?,
        length,
        next_index,
    })
}

/// Body of inner kind 0x0B: the same 88 bytes, but a delivery must start at index 1 (HashChainToken.swift:140-148).
pub fn decode_seed_delivery(wire: &[u8]) -> Option<Chain> {
    let c = decode_chain(wire)?;
    (c.next_index == 1).then_some(c)
}

pub fn encode_token(t: &Token) -> [u8; TOKEN_WIRE_SIZE] {
    let mut out = [0u8; TOKEN_WIRE_SIZE];
    out[..16].copy_from_slice(&t.chain_id);
    out[16..20].copy_from_slice(&t.index.to_be_bytes());
    out[20..].copy_from_slice(&t.value);
    out
}

pub fn decode_token(wire: &[u8]) -> Option<Token> {
    if wire.len() != TOKEN_WIRE_SIZE {
        return None;
    }
    Some(Token {
        chain_id: wire[..16].try_into().ok()?,
        index: u32::from_be_bytes(wire[16..20].try_into().ok()?),
        value: wire[20..].try_into().ok()?,
    })
}

/// `BLAKE3(tag || u32_be(len(ns)) || ns || base_id)[..16]` (HashChainToken.swift:225-237, PROTOCOL 8.4).
pub fn relay_scoped_chain_id(base_chain_id: &[u8; CHAIN_ID_SIZE], relay_namespace: &[u8]) -> Result<[u8; CHAIN_ID_SIZE], TokenError> {
    if relay_namespace.is_empty() {
        return Err(TokenError::EmptyNamespace);
    }
    let mut h = blake3::Hasher::new();
    h.update(SCOPE_TAG);
    h.update(&(relay_namespace.len() as u32).to_be_bytes());
    h.update(relay_namespace);
    h.update(base_chain_id);
    let mut id = [0u8; CHAIN_ID_SIZE];
    id.copy_from_slice(&h.finalize().as_bytes()[..CHAIN_ID_SIZE]);
    Ok(id)
}

/// The same value and index under the relay's own chain id (HashChainToken.swift:242-251).
pub fn relay_scoped_token(t: &Token, relay_namespace: &[u8]) -> Result<Token, TokenError> {
    Ok(Token { chain_id: relay_scoped_chain_id(&t.chain_id, relay_namespace)?, index: t.index, value: t.value })
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Stateless check: `H^index(value) == root` (HashChainToken.swift:262-267).
pub fn verify(t: &Token, root: &[u8; HASH_SIZE], length: u32) -> bool {
    if t.index < 1 || t.index > length {
        return false;
    }
    ct_eq(&apply_hash(&t.value, t.index), root)
}

/// Relay style replay protected state (HashChainToken.swift:273-310). The relay's own copy is
/// `relay/src/chain_validator_store.rs`; this one serves tests and a client that checks its own chains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validator {
    pub chain_id: [u8; CHAIN_ID_SIZE],
    pub root: [u8; HASH_SIZE],
    pub length: u32,
    pub last_index: u32,
    pub last_value: [u8; HASH_SIZE],
}

impl Validator {
    pub fn new(chain_id: [u8; CHAIN_ID_SIZE], root: [u8; HASH_SIZE], length: u32) -> Self {
        Self { chain_id, root, length, last_index: 0, last_value: root }
    }

    /// True and advanced iff the presentation is fresh and chains correctly; otherwise unchanged.
    pub fn validate(&mut self, t: &Token) -> bool {
        if t.chain_id != self.chain_id || t.index <= self.last_index || t.index > self.length {
            return false;
        }
        if !ct_eq(&apply_hash(&t.value, t.index - self.last_index), &self.last_value) {
            return false;
        }
        self.last_index = t.index;
        self.last_value = t.value;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_algebra() {
        let mut c = chain_from_parts([1; 16], [2; 32], 10).unwrap();
        let t1 = next_token(&mut c).unwrap();
        let t2 = next_token(&mut c).unwrap();
        assert_eq!((t1.index, t2.index), (1, 2));
        assert_eq!(*blake3::hash(&t2.value).as_bytes(), t1.value);
        assert!(verify(&t1, &c.root, 10) && verify(&t2, &c.root, 10));
        let mut v = Validator::new(c.chain_id, c.root, 10);
        assert!(v.validate(&t2), "skipping index 1 is allowed");
        assert!(!v.validate(&t1), "replay below the cursor");
    }

    #[test]
    fn rollback_only_right_behind() {
        let mut c = chain_from_parts([1; 16], [2; 32], 10).unwrap();
        let a = next_token(&mut c).unwrap();
        let b = next_token(&mut c).unwrap();
        assert!(!rollback(&mut c, a.index), "another mint advanced the cursor");
        assert!(rollback(&mut c, b.index));
        assert_eq!(c.next_index, 2);
    }

    #[test]
    fn zero_length_and_exhaustion() {
        assert_eq!(chain_from_parts([0; 16], [0; 32], 0), Err(TokenError::ZeroLength));
        let mut c = chain_from_parts([1; 16], [2; 32], 2).unwrap();
        assert!(next_token(&mut c).is_some() && next_token(&mut c).is_some());
        assert!(c.is_exhausted() && next_token(&mut c).is_none());
    }
}
