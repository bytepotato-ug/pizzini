CREATE TABLE device_lists (
    identity_pub BLOB    PRIMARY KEY NOT NULL,
    counter      INTEGER NOT NULL,
    signed_list  BLOB    NOT NULL,
    received_at  INTEGER NOT NULL
) STRICT;

CREATE TABLE linked_devices (
    device_id INTEGER PRIMARY KEY NOT NULL CHECK (device_id BETWEEN 1 AND 5),
    name      TEXT    NOT NULL,
    added_at  INTEGER NOT NULL,
    is_local  INTEGER NOT NULL
) STRICT;

CREATE TABLE device_peers (
    peer_identity         BLOB    NOT NULL,
    device                INTEGER NOT NULL CHECK (device BETWEEN 1 AND 5),
    session_established   INTEGER NOT NULL DEFAULT 0,
    outbound_token_chain  BLOB,
    last_chain_served_at  INTEGER,
    last_bundle_served_at INTEGER,
    PRIMARY KEY (peer_identity, device)
) STRICT;

CREATE TABLE device_backlog (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    peer_identity BLOB    NOT NULL,
    device        INTEGER NOT NULL CHECK (device BETWEEN 1 AND 5),
    message_id    BLOB    NOT NULL,
    inner         BLOB    NOT NULL,
    ttl           INTEGER NOT NULL,
    created_at    INTEGER NOT NULL
) STRICT;
CREATE INDEX idx_device_backlog_peer ON device_backlog(peer_identity, device);

ALTER TABLE outbox ADD COLUMN recipient_device INTEGER;
ALTER TABLE outbox ADD COLUMN companions       BLOB;

-- Sender-key chains of the devices other than 1 of a group member (and of
-- our own other devices), docs/PROTOCOL.md 13.9. `group_members` keeps the
-- chain of device 1.
CREATE TABLE group_device_chains (
    group_id        BLOB    NOT NULL,
    peer_id         BLOB    NOT NULL,
    device          INTEGER NOT NULL CHECK (device BETWEEN 2 AND 5),
    distribution_id BLOB    NOT NULL,
    PRIMARY KEY (group_id, peer_id, device),
    FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE
) STRICT;