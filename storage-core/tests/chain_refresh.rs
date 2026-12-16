//! The times of the last chain refresh serves per contact (`pizzini_client_core::chain_refresh`) live in `meta` rows: what a
//! commit writes is what `load_all` reads after a restart, a row of a contact that left the view is deleted, and a commit
//! that names nothing leaves the table alone only when the view agrees with it.

use pizzini_client_core::state::StateView;
use pizzini_storage::Store;

const K: [u8; 32] = [4u8; 32];

fn rows(store: &Store) -> Vec<String> {
    store
        .with_db(|db| {
            let mut s = db
                .conn()
                .prepare("SELECT key FROM meta WHERE key LIKE 'chain_refresh.%' ORDER BY key")?;
            let found = s
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            Ok(found)
        })
        .unwrap()
}

#[test]
fn the_serve_times_survive_a_restart_and_follow_the_contact() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.db");
    let (a, b) = (vec![1u8; 33], vec![2u8; 33]);
    let times_a = vec![1_700_000_000.0, 1_700_021_600.0, 1_700_043_200.5];
    {
        let store = Store::open(&path, &K).unwrap();
        let view = StateView {
            chain_refresh_served: vec![
                (a.clone(), times_a.clone()),
                (b.clone(), vec![1_700_000_100.0]),
            ],
            ..Default::default()
        };
        store.commit_state(None, &view).unwrap();
        // The same view again writes nothing new.
        store.commit_state(None, &view).unwrap();
        assert_eq!(rows(&store).len(), 2);
    }
    let store = Store::open(&path, &K).unwrap();
    let loaded = store.load_all().unwrap().chain_refresh_served;
    assert_eq!(
        loaded,
        vec![
            (a.clone(), times_a.clone()),
            (b.clone(), vec![1_700_000_100.0])
        ]
    );
    // One more serve for a, none for b: b's row is gone, a's is replaced.
    let mut next = times_a.clone();
    next.push(1_700_064_800.0);
    store
        .commit_state(
            None,
            &StateView {
                chain_refresh_served: vec![(a.clone(), next.clone())],
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(rows(&store).len(), 1);
    assert_eq!(
        store.load_all().unwrap().chain_refresh_served,
        vec![(a, next)]
    );
    // An empty history is no row.
    store
        .commit_state(
            None,
            &StateView {
                chain_refresh_served: vec![(vec![3u8; 33], vec![])],
                ..Default::default()
            },
        )
        .unwrap();
    assert!(rows(&store).is_empty());
}
