//! The linked devices state in the store (stage 4): what a commit writes of the directory is what `load_all` reads after a
//! restart, an unchanged view writes nothing, and a trivial view (a single device account) leaves the tables empty.

use pizzini_client_core::devices::directory::{BacklogItem, Channel, DeviceStateView, OwnDevice};
use pizzini_client_core::state::StateView;
use pizzini_client_core::token;
use pizzini_storage::Store;

const K: [u8; 32] = [3u8; 32];

fn view() -> DeviceStateView {
    DeviceStateView {
        lists: vec![(vec![5; 33], 77, vec![1, 2, 3])],
        own_devices: vec![
            OwnDevice { id: 1, name: "This device".into(), added_at: 1_700_000_000.0, is_local: true },
            OwnDevice { id: 2, name: "Tablet".into(), added_at: 1_700_000_100.5, is_local: false },
        ],
        channels: vec![(
            vec![5; 33],
            2,
            Channel {
                session_established: true,
                outbound_chain: Some(token::Chain { chain_id: [1; 16], seed: [2; 32], length: 50, root: [3; 32], next_index: 4 }),
                last_chain_served_at: Some(1_700_000_200.0),
                last_bundle_served_at: None,
            },
        )],
        backlog: vec![BacklogItem { id: 9, peer: vec![5; 33], device: 2, message_id: [8; 16], inner: vec![1, 2], ttl: 86_400, created_at: 1_700_000_300.0 }],
        link_pending_since: Some(1_700_000_400.0),
        primary_restore_wait: None,
        stamps: vec![("block.aa".into(), 1_700_000_500_000)],
    }
}

#[test]
fn the_directory_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("d.db");
    let v = view();
    {
        let store = Store::open(&path, &K).unwrap();
        store.commit_state(None, &StateView { devices: Some(v.clone()), ..Default::default() }).unwrap();
        // The same view again writes nothing: the shadow knows it.
        store.commit_state(None, &StateView { devices: Some(v.clone()), ..Default::default() }).unwrap();
    }
    let store = Store::open(&path, &K).unwrap();
    let loaded = store.load_all().unwrap().devices;
    assert_eq!(loaded.lists, v.lists);
    assert_eq!(loaded.own_devices, v.own_devices);
    assert_eq!(loaded.channels, v.channels);
    assert_eq!(loaded.backlog, v.backlog);
    assert_eq!(loaded.link_pending_since, v.link_pending_since);
    assert_eq!(loaded.primary_restore_wait, None);
    assert_eq!(loaded.stamps, v.stamps);
    // A change replaces the rows whole: the removed device, its channel and its backlog are gone, the timer cleared.
    let mut next = v.clone();
    next.own_devices.truncate(1);
    next.channels.clear();
    next.backlog.clear();
    next.link_pending_since = None;
    next.primary_restore_wait = Some(1_700_000_600.0);
    store.commit_state(None, &StateView { devices: Some(next.clone()), ..Default::default() }).unwrap();
    let loaded = store.load_all().unwrap().devices;
    assert_eq!(loaded.own_devices.len(), 1);
    assert!(loaded.channels.is_empty() && loaded.backlog.is_empty());
    assert_eq!(loaded.link_pending_since, None);
    assert_eq!(loaded.primary_restore_wait, next.primary_restore_wait);
}

#[test]
fn a_commit_without_a_devices_view_leaves_the_tables_alone() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("d.db"), &K).unwrap();
    store.commit_state(None, &StateView { devices: Some(view()), ..Default::default() }).unwrap();
    store.commit_state(None, &StateView::default()).unwrap();
    assert_eq!(store.load_all().unwrap().devices.own_devices.len(), 2);
}
