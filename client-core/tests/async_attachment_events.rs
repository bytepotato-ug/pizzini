//! A finished file is never lost to a full event queue: the host of the receiver is slow (or stopped) and its queue holds
//! one event, and still the finished bytes arrive exactly once while the rest of the messenger keeps answering. Through
//! the real relay binary.

mod attach_support;
mod common;

use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

use attach_support::{make_peer, one_relay, pair, pid, three_members, until};
use pizzini_client_core::messenger::MessengerEvent;

fn file_bytes(n: u32) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// The calls a host makes while a file is being taken in must come back; a lock held across the wait would hang them.
fn answers_within(secs: u64, f: impl FnOnce() + Send + 'static) -> bool {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        f();
        let _ = tx.send(());
    });
    rx.recv_timeout(Duration::from_secs(secs)).is_ok()
}

#[tokio::test]
async fn a_slow_host_with_a_queue_of_one_still_gets_the_finished_file() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, 4096);
    let b = make_peer("B", &relays, 1);
    pair(&a, &b).await;
    b.pace.delay_ms.store(120, Ordering::SeqCst);
    let data = file_bytes(150_000);
    let sent = a.m.send_file(&b.id, "note.txt", Some("text/plain"), &data, None).await.expect("send");
    assert_eq!(sent.chunks, 3);
    until(90, "the finished file reaches the host", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) >= 1).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let got = b.completes();
    assert_eq!(got.len(), 1, "exactly one finished file");
    assert_eq!(got[0], data);
}

#[tokio::test]
async fn a_stopped_host_blocks_nothing_else_and_loses_nothing() {
    let (_r, relays) = one_relay();
    let a = make_peer("A", &relays, 4096);
    let b = make_peer("B", &relays, 1);
    pair(&a, &b).await;
    b.pace.stopped.store(true, Ordering::SeqCst);
    let data = file_bytes(150_000);
    a.m.send_file(&b.id, "note.txt", Some("text/plain"), &data, None).await.expect("send");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    // The receiving pipeline waits for room in the queue. Reading on the same messenger must still work: no lock is held
    // across the wait.
    let (m, aid) = (b.m.clone(), a.id.clone());
    assert!(
        answers_within(5, move || {
            let _ = m.rows(&aid);
            let _ = m.contact(&aid);
            let _ = m.contacts();
        }),
        "reads on the receiver hang while the host is stopped"
    );
    // The sender is not held up either: a second file goes out while the receiver's host is stopped.
    a.m.send_text(&b.id, "meanwhile").await.expect("A can send meanwhile");
    assert!(b.completes().is_empty());
    b.pace.stopped.store(false, Ordering::SeqCst);
    until(60, "the finished file reaches the host", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) >= 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let got = b.completes();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0], data);
}

#[tokio::test]
async fn a_group_file_reaches_a_slow_host_with_a_queue_of_one() {
    let (_r, relays) = one_relay();
    let (a, b, c, gid) = three_members(&relays, 1).await;
    b.pace.delay_ms.store(120, Ordering::SeqCst);
    let data = file_bytes(150_000);
    a.m.send_file(&gid, "photo.png", Some("image/png"), &data, None).await.expect("send");
    until(120, "the finished group file reaches the slow host", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) >= 1).await;
    until(60, "and the fast one", || c.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) >= 1).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(b.completes(), vec![data.clone()]);
    assert_eq!(c.completes(), vec![data]);
    let _ = (pid(&a), &gid);
}
