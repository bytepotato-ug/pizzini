//! Loading the state files: what the release before this one wrote loads in
//! full, and a file the relay cannot vouch for stops the start.

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::bundle_req_rate_store::BundleReqRateStore;
use crate::chain_validator_store::{ChainValidatorStore, ValidateOutcome};
use crate::device_auth_store::DeviceAuthStore;
use crate::pending_store::PendingStore;
use crate::pq_pin_store::PqPinStore;
use crate::push_token_store::PushTokenStore;
use crate::{devices, encrypted_file};

const CHAIN_AGE: Duration = Duration::from_secs(90 * 24 * 60 * 60);

fn copy_of(fixture: &str) -> tempfile::TempDir {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(fixture);
    let dst = tempfile::tempdir().unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), dst.path().join(entry.file_name())).unwrap();
    }
    dst
}

#[test]
fn every_entry_the_previous_release_wrote_is_loaded() {
    let dir = copy_of("state-12210ca");
    let dir = dir.path();
    let alice = devices::store_key(&[0xA1; 32], 1);
    let mut peer = [0xA1u8; 33];
    peer[0] = 5;

    let push = PushTokenStore::load_or_create(dir).unwrap();
    assert_eq!(push.len(), 3);
    assert_eq!(push.get_cloned(&[[0xA1u8; 32].as_slice(), &[1]].concat()), Some(vec![0x5A; 32]));
    assert!(push.get_target(&[[0xC3u8; 32].as_slice(), &[2]].concat()).is_some());

    let mut pending = PendingStore::load_or_create(dir, 100, 1000, 1 << 24).unwrap();
    let frames = pending.drain(&alice).unwrap();
    assert_eq!(frames.len(), 1);

    let positions = {
        let mut p = vec![[0x11u8; 32]];
        for i in 0..16 {
            p.push(*blake3::hash(&p[i]).as_bytes());
        }
        p
    };
    let mut chains = ChainValidatorStore::load_or_create(dir, CHAIN_AGE).unwrap();
    assert_eq!(chains.len(), 1);
    assert_eq!(chains.journal_damaged_bytes(), 0);
    let token = |chains: &mut ChainValidatorStore, i: u32| {
        chains.validate_for(&peer, 1, &[0xBB; 16], i, &positions[16 - i as usize]).unwrap()
    };
    assert_eq!(token(&mut chains, 2), ValidateOutcome::OutOfRange, "the journalled advances were applied");
    assert_eq!(token(&mut chains, 3), ValidateOutcome::Accepted);

    let mut rate = BundleReqRateStore::load_or_create(dir, 0).unwrap();
    assert_eq!(rate.increment(alice.clone(), 1_111_111), Some(3));

    let pins = PqPinStore::load_or_create(dir).unwrap();
    assert!(pins.admit_plain(&[0xA1; 33], 4_000_000_000).is_err());
    assert!(pins.check_v5(&[0xA1; 33], &[0x42; 32], 4_000_000_000).is_ok());

    let auth = DeviceAuthStore::load_or_create(dir).unwrap();
    assert!(auth.admit_v3(&[0xA1; 33]).is_err(), "the device key is still pinned");
}

/// One store: its file and key, its AAD, the newest version it knows, the
/// body of an empty document and its loader.
struct Store {
    file: &'static str,
    key: &'static str,
    aad: &'static [u8],
    version: u32,
    body: &'static str,
    load: fn(&Path) -> std::io::Result<()>,
}

const STORES: [Store; 6] = [
    Store {
        file: "pending.bin",
        key: "pending.key",
        aad: b"pizzini.relay.pending.v1",
        version: 2,
        body: r#""queues":{}"#,
        load: |d| PendingStore::load_or_create(d, 100, 1000, 1 << 24).map(drop),
    },
    Store {
        file: "push_tokens.bin",
        key: "push_tokens.key",
        aad: b"pizzini.relay.push-tokens.v1",
        version: 2,
        body: r#""entries":{}"#,
        load: |d| PushTokenStore::load_or_create(d).map(drop),
    },
    Store {
        file: "chain_validators.bin",
        key: "chain_validators.key",
        aad: b"pizzini.relay.chain_validators.v1",
        version: 2,
        body: r#""entries":{}"#,
        load: |d| ChainValidatorStore::load_or_create(d, CHAIN_AGE).map(drop),
    },
    Store {
        file: "bundle_req_rate.bin",
        key: "bundle_req_rate.key",
        aad: b"pizzini.relay.bundle-req-rate.v1",
        version: 2,
        body: r#""counts":{}"#,
        load: |d| BundleReqRateStore::load_or_create(d, 0).map(drop),
    },
    Store {
        file: "pq_pins.bin",
        key: "pq_pins.key",
        aad: b"pizzini.relay.pq-pins.v1",
        version: 1,
        body: r#""peers":{}"#,
        load: |d| PqPinStore::load_or_create(d).map(drop),
    },
    Store {
        file: "device_auth.bin",
        key: "device_auth.key",
        aad: b"pizzini.relay.device-auth.v1",
        version: 1,
        body: r#""peers":{}"#,
        load: |d| DeviceAuthStore::load_or_create(d).map(drop),
    },
];

/// A fresh state directory holding `bytes` as the file of `store`.
fn with_file(store: &Store, seal: impl FnOnce(&[u8; 32]) -> Vec<u8>) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let key = encrypted_file::load_or_create_key(&dir.path().join(store.key), "test").unwrap();
    let path = dir.path().join(store.file);
    std::fs::write(&path, seal(&key)).unwrap();
    (dir, path)
}

/// The start fails, says why, and leaves the file as it was.
fn refused(store: &Store, dir: &Path, path: &Path, why: &str) {
    let before = std::fs::read(path).unwrap();
    let error = (store.load)(dir).expect_err(store.file).to_string();
    assert!(error.contains(why) && error.contains(store.file), "{error}");
    assert_eq!(std::fs::read(path).unwrap(), before, "{}", store.file);
}

fn document(store: &Store, version: Option<u32>) -> Vec<u8> {
    match version {
        Some(v) => format!("{{\"version\":{v},{}}}", store.body).into_bytes(),
        None => format!("{{{}}}", store.body).into_bytes(),
    }
}

#[test]
fn a_file_the_relay_cannot_vouch_for_stops_the_start() {
    const WHY: &str = "state file not readable";
    for store in &STORES {
        let doc = document(store, Some(store.version));
        // Without the domain of the store.
        let (dir, path) = with_file(store, |key| encrypted_file::encrypt(key, &doc).unwrap());
        refused(store, dir.path(), &path, WHY);
        // Sealed with another key.
        let (dir, path) = with_file(store, |_| encrypted_file::encrypt_with_aad(&[9; 32], &doc, store.aad).unwrap());
        refused(store, dir.path(), &path, WHY);
        // Changed on disk.
        let (dir, path) = with_file(store, |key| {
            let mut sealed = encrypted_file::encrypt_with_aad(key, &doc, store.aad).unwrap();
            *sealed.last_mut().unwrap() ^= 1;
            sealed
        });
        refused(store, dir.path(), &path, WHY);
        // Written by a newer relay.
        let newer = document(store, Some(store.version + 1));
        let (dir, path) = with_file(store, |key| encrypted_file::encrypt_with_aad(key, &newer, store.aad).unwrap());
        refused(store, dir.path(), &path, "newer than this relay knows");
    }
}

#[test]
fn the_known_version_and_a_document_without_one_load() {
    for store in &STORES {
        for version in [Some(store.version), None] {
            let doc = document(store, version);
            let (dir, _) = with_file(store, |key| encrypted_file::encrypt_with_aad(key, &doc, store.aad).unwrap());
            (store.load)(dir.path()).unwrap_or_else(|e| panic!("{} {version:?}: {e}", store.file));
        }
    }
}
