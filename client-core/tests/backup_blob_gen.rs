//! Writes the fixed libsignal store blob the backup golden vectors use (`tests/vectors/backup_device_store.hex`). Run once with
//! `cargo test -p pizzini-client-core --test backup_blob_gen -- --ignored`; the file is committed, so the vectors stay stable
//! (a fresh store has random keys).

use pizzini_crypto_core::DeviceStore;

#[test]
#[ignore = "writes tests/vectors/backup_device_store.hex; run on purpose"]
fn write_the_fixed_device_store_blob() {
    let mut store = DeviceStore::fresh().unwrap();
    store.register_peer(&[0x05; 33]);
    let blob = store.serialize().unwrap();
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/backup_device_store.hex");
    std::fs::write(path, pizzini_client_core::backup::to_hex(&blob) + "\n").unwrap();
}
