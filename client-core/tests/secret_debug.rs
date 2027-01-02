//! Values that hold secrets print none of them.

use pizzini_client_core::backup::recovery::RecoveryKey;
use pizzini_client_core::backup::transfer::qr::TransferQrPayload;
use pizzini_client_core::devices::linking::LinkProvisioning;
use pizzini_client_core::token::Chain;

/// A run of the byte 0xAB as `Debug` prints arrays and vectors.
const LEAK: &str = "171, 171";

#[test]
fn the_debug_output_of_secret_holders_has_no_secret_bytes() {
    let chain = Chain { chain_id: [1; 16], seed: [0xAB; 32], length: 10, root: [2; 32], next_index: 1, version: 1 };
    let qr = TransferQrPayload { public_key: [3; 32], code: [0xAB; 32], service_name: "service-name".into(), device_public: None };
    let link = LinkProvisioning {
        device_store_blob: vec![0xAB; 64],
        own_identity: vec![5; 33],
        new_device_id: 2,
        new_list: vec![],
        new_list_counter: 1,
        own_devices: vec![],
        history_days: None,
    };
    for shown in [format!("{chain:?}"), format!("{qr:?}"), format!("{link:?}"), format!("{chain:#?}{qr:#?}{link:#?}")] {
        assert!(!shown.replace(char::is_whitespace, "").contains(&LEAK.replace(' ', "")), "{shown}");
    }
}

#[test]
fn recovery_keys_compare_as_before() {
    let (a, b) = (RecoveryKey::from_bytes([7; 16]), RecoveryKey::from_bytes([7; 16]));
    let mut other = [7; 16];
    other[15] = 8;
    assert!(a == b && a != RecoveryKey::from_bytes(other));
    assert_eq!(RecoveryKey::parse(&a.display_string()), Ok(b));
}
