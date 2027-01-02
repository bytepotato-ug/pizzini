//! The table that remembers which group an open incoming group file belongs to holds exactly the open transfers: a chunk
//! the reassembler turns down, or a repeat of a finished file, leaves nothing behind, while a repeated chunk of a transfer
//! that is still open keeps its entry (so a later chunk from another group is still seen as a switch). A hostile member is
//! played through the loopback-only raw send hook, through the real relay binary.

mod attach_support;
mod common;

use std::time::Duration;

use attach_support::{one_relay, three_members, until, Peer};
use pizzini_client_core::attachment::FileChunkEnvelope;
use pizzini_client_core::envelope::{join_group_body, InnerKind};
use pizzini_client_core::messenger::MessengerEvent;

/// One group file chunk from A to B, encrypted with A's current sender chain like the app does.
async fn send_chunk(a: &Peer, b: &Peer, gid: [u8; 16], env: &FileChunkEnvelope) {
    let dist = a.m.group(&gid).unwrap().my_current_distribution_id.unwrap();
    let ct = a.store.lock().unwrap().group_encrypt(dist, &env.encode().unwrap()).unwrap();
    let mut inner = vec![InnerKind::GroupFileChunk.byte()];
    inner.extend_from_slice(&join_group_body(&gid, &ct));
    a.m.send_raw_inner_for_test(&b.id, &inner).await.expect("raw chunk");
}

fn chunk(id: [u8; 16], index: u32, count: u32, total: u64, bytes: &[u8]) -> FileChunkEnvelope {
    FileChunkEnvelope { attachment_id: id, total_size: total, chunk_index: index, chunk_count: count, mime: "text/plain".into(), filename: "n.txt".into(), chunk_bytes: bytes.to_vec() }
}

fn rejected(b: &Peer) -> usize {
    b.count(|e| matches!(e, MessengerEvent::Diag(d) if d.contains("group reassembler rejected chunk")))
}

#[tokio::test]
async fn rejected_openers_and_repeats_leave_no_routing_entries() {
    let (_r, relays) = one_relay();
    let (a, b, _c, gid) = three_members(&relays, 4096).await;
    assert_eq!(b.m.group_routing_entries_for_test(), 0);

    // Chunks that claim more bytes than the whole file: the reassembler turns each opener down. Far more than the
    // reassembler's own cap of open transfers per sender, so a leak would show.
    let n = 40;
    for i in 0..n {
        let mut id = [0u8; 16];
        id[0] = 0xA0;
        id[1] = i as u8;
        send_chunk(&a, &b, gid, &chunk(id, 0, 1, 4, &[7u8; 64])).await;
    }
    until(90, "B rejected every opener", || rejected(&b) >= n).await;
    assert_eq!(b.m.group_routing_entries_for_test(), 0, "a rejected opener must not stay in the table");

    // A two chunk file: the first chunk opens it, a repeat of that chunk is turned down but the transfer stays open.
    let id = [0xB1u8; 16];
    let before = rejected(&b);
    send_chunk(&a, &b, gid, &chunk(id, 0, 2, 20, &[1u8; 10])).await;
    until(60, "the entry of the open transfer", || b.m.group_routing_entries_for_test() == 1).await;
    send_chunk(&a, &b, gid, &chunk(id, 0, 2, 20, &[1u8; 10])).await;
    until(60, "the repeat is rejected", || rejected(&b) > before).await;
    assert_eq!(b.m.group_routing_entries_for_test(), 1, "a repeat of an open transfer keeps its entry");

    // The second chunk completes it: the entry goes, the file is delivered once.
    send_chunk(&a, &b, gid, &chunk(id, 1, 2, 20, &[2u8; 10])).await;
    until(60, "the finished file", || b.count(|e| matches!(e, MessengerEvent::AttachmentComplete { .. })) == 1).await;
    assert_eq!(b.m.group_routing_entries_for_test(), 0);

    // A late repeat of a finished file is turned down as a duplicate and leaves no entry.
    let before = rejected(&b);
    send_chunk(&a, &b, gid, &chunk(id, 1, 2, 20, &[2u8; 10])).await;
    until(60, "the late repeat is rejected", || rejected(&b) > before).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(b.m.group_routing_entries_for_test(), 0, "a repeat of a finished file must not stay in the table");
    assert_eq!(b.completes().len(), 1);
}
