import Foundation
import PizziniDB

/// SQLCipher schema for Pizzini's persistent state. Eleven tables; the
/// design rationale ("why no JSON-blob columns") is inlined below
/// (F-STO-03: removed a pointer to a `docs/storage-architecture.md` that
/// does not exist).
///
/// Migration model: `PRAGMA user_version` records the schema version
/// that was last applied. `Migrator.run(on:)` walks every migration
/// past the recorded version in order, inside a single transaction.
/// New schema changes are appended as new entries — never edit a
/// migration after it ships, or two databases born under the same
/// version will diverge.
///
/// **Why no JSON-blob columns**: the user's "no workarounds" rule.
/// Every collection that is queried, sorted, or counted has its own
/// table. Only opaque libsignal session state and the relay's
/// SKDM-recipient set (capped at 50 × 33-byte peer ids) live as
/// inline BLOB columns — both are accessed only as a unit.
enum Schema {
    /// Current schema version — read by SQLiteStorage at open time
    /// to decide whether the migration runner needs to fire. Bump
    /// when adding a new migration; never decrease.
    static let currentVersion: Int32 = 7

    /// All migrations, ordered. Index `i` is `from version i`.
    /// Migration 0 → 1 is the initial schema; subsequent entries
    /// run in order without ever skipping. Never edit a published
    /// migration; always append.
    ///
    /// Pre-launch reset: there are no users to migrate, so the
    /// schema collapsed back to a single v1 carrying the final
    /// post-v5 shape (delivery-token v2 chain column, no legacy
    /// `delivery_tokens` table, no v1 token bookkeeping on
    /// contacts). The migration list will grow again post-launch.
    static let migrations: [Migration] = [
        Migration(from: 0, to: 1, sql: v1InitialSchema),
        Migration(from: 1, to: 2, sql: v2MessageActions),
        Migration(from: 2, to: 3, sql: v3ActionLedger),
        Migration(from: 3, to: 4, sql: v4SessionRefreshLog),
        Migration(from: 4, to: 5, sql: v5HeldMessages),
        Migration(from: 5, to: 6, sql: v6LinkedDevices),
        Migration(from: 6, to: 7, sql: v7IssuedChains),
    ]

    /// v7: register of the delivery-token chains this device issued. Forward-only and additive: the table starts
    /// empty, no existing row changes meaning, and chains issued before this version are simply not in it.
    ///
    /// One row per chain we minted for a contact's device (`owner_identity`, `owner_device`). The seed is not kept;
    /// the register only remembers what is needed to register the chain at a relay again (`root`, `length`,
    /// `step_version`) and to withdraw it. `state`: 0 active (the chain the contact uses), 1 superseded (replaced
    /// by a newer one, withdrawn from relays with a grace period, at most three rows per contact device), 2 revoked
    /// (contact blocked or removed, withdrawn at once). `issued_at` and `changed_at` are milliseconds. The register
    /// is local relay bookkeeping: it is not part of a backup or a transfer (`SnapshotRules`).
    static let v7IssuedChains = """
    CREATE TABLE issued_chains (
        base_chain_id  BLOB    PRIMARY KEY NOT NULL,
        owner_identity BLOB    NOT NULL,
        owner_device   INTEGER NOT NULL,
        root           BLOB    NOT NULL,
        length         INTEGER NOT NULL,
        step_version   INTEGER NOT NULL,
        state          INTEGER NOT NULL,
        issued_at      INTEGER NOT NULL,
        changed_at     INTEGER NOT NULL
    ) STRICT;
    CREATE INDEX issued_chains_owner ON issued_chains(owner_identity, owner_device);
    """

    /// v6: linked devices (docs/DEVICES-AND-BACKUP.md section 3). Forward-only and
    /// additive: no existing row changes meaning. An account that never links a
    /// device keeps these tables empty, and every contact without a row in
    /// `device_lists` is a single-device contact (device 1).
    ///
    /// - `device_lists`: the newest verified signed device list per identity (a
    ///   contact's, or our own). `signed_list` is the wire form
    ///   (`SignedDeviceList.encode()`) and is verified again when loaded.
    /// - `linked_devices`: our own devices with the name the user sees; exactly
    ///   one row has `is_local = 1`. Empty on an account that never linked a
    ///   device (device 1, no names).
    /// - `device_peers`: per (identity, device) channel state that
    ///   `contacts` holds for device 1 of a contact: session, the delivery-token
    ///   chain we send with, serve timestamps. Rows for our own other devices use
    ///   our own identity. The chain cursor and the serve timestamps are local
    ///   relay state and are not carried by a transfer (`SnapshotRules`).
    /// - `device_backlog`: copies a device is owed (it has no session or chain
    ///   yet) and that are sent once it has; pruned after 7 days.
    /// - `outbox.recipient_device` (NULL = device 1) and `outbox.companions`
    ///   (the envelopes of the other devices of one message, `OutboxCompanion`).
    /// - `group_device_chains`: the sender-key chain id of each device other than 1 of
    ///   a group member (13.9), so a member with two devices has two chains.
    static let v6LinkedDevices = """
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
    """

    /// v5: messages typed while no secure session can carry them (after a
    /// restore: a new session with the contact, or a new sender-key chain for
    /// the group, does not exist yet). `kind` 0 = one-to-one (`scope` is the
    /// contact id), 1 = group (`scope` is the group id). Chat content, so it
    /// lives in the encrypted database and travels with a snapshot.
    static let v5HeldMessages = """
    CREATE TABLE held_messages (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        scope      BLOB    NOT NULL,
        kind       INTEGER NOT NULL,
        text       TEXT    NOT NULL,
        reply_to   BLOB,
        created_at INTEGER NOT NULL
    ) STRICT;
    """

    /// v4: session refresh bookkeeping (docs/DEVICES-AND-BACKUP.md section 1).
    /// One row per refresh attempt we started (`kind` 0) and per "session
    /// renewed" system row we showed for an incoming refresh (`kind` 1), so the
    /// rate limits (1 per contact per 10 minutes, 3 per contact per day)
    /// survive a restart. Rows older than a day are pruned. The table is local
    /// state and is NOT part of a backup or a device transfer.
    static let v4SessionRefreshLog = """
    CREATE TABLE session_refresh_log (
        peer         BLOB    NOT NULL,
        kind         INTEGER NOT NULL,
        attempted_at INTEGER NOT NULL,
        PRIMARY KEY (peer, kind, attempted_at)
    ) STRICT;
    """

    /// v2: message actions (replies, edits, delete for everyone,
    /// reactions). Forward-only and additive: existing rows keep their
    /// values, the new columns read as NULL (not a reply, not edited, not
    /// deleted, no group reference id) and there are no reactions.
    static let v2MessageActions = """
    ALTER TABLE messages ADD COLUMN reply_to   BLOB;
    ALTER TABLE messages ADD COLUMN edited_at  INTEGER;
    ALTER TABLE messages ADD COLUMN deleted_at INTEGER;
    ALTER TABLE messages ADD COLUMN ref_id     BLOB;
    CREATE INDEX idx_messages_ref_id ON messages(ref_id) WHERE ref_id IS NOT NULL;

    -- One reaction per (message, reactor), newest wins. `reactor` is the
    -- 33-byte identity of the reacting peer, or the empty blob for the
    -- local user.
    CREATE TABLE message_reactions (
        message_id  BLOB    NOT NULL,
        reactor     BLOB    NOT NULL,
        emoji       TEXT    NOT NULL,
        reacted_at  INTEGER NOT NULL,
        PRIMARY KEY (message_id, reactor),
        FOREIGN KEY (message_id) REFERENCES messages(id) ON DELETE CASCADE
    ) STRICT;
    """

    /// v3: the action ledger (see `MessageActionLedger`). Two small,
    /// bounded tables. `action_tombstones` remembers the references of
    /// messages deleted for everyone so a retransmission cannot bring them
    /// back; `action_pending` holds an edit or delete that arrived before
    /// its target. Both expire (7 days at most) and hold no more than a
    /// few thousand rows.
    static let v3ActionLedger = """
    CREATE TABLE action_tombstones (
        scope      BLOB    NOT NULL,
        ref        BLOB    NOT NULL,
        author     BLOB    NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY (scope, ref, author)
    ) STRICT;

    CREATE TABLE action_pending (
        scope      BLOB    NOT NULL,
        target     BLOB    NOT NULL,
        author     BLOB    NOT NULL,
        kind       INTEGER NOT NULL,
        text       TEXT,
        sent_at    INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY (scope, target, author, kind)
    ) STRICT;
    """

    private static let v1InitialSchema = """
    -- 1. meta: key/value store for schema versioning + migration
    --    markers + any future "after we open the DB, where do we
    --    record this" needs. Argon2id parameters CANNOT live here
    --    because we need them BEFORE the DB opens (they're an input
    --    to the key derivation that produces the DB key). They
    --    therefore live in Keychain — see `DBKey.loadStoredParams`,
    --    which validates the loaded params against a minimum-strength
    --    floor to defend against pre-planted weak parameters.
    CREATE TABLE meta (
        key   TEXT PRIMARY KEY NOT NULL,
        value BLOB NOT NULL
    ) STRICT;

    -- 2. settings: singleton row of UX/relay-host/lock toggles.
    --    Column-per-setting (rather than key/value) so the schema
    --    itself catches a typo like 'true'-the-string vs 1-the-bool
    --    at insert time.
    CREATE TABLE settings (
        id                              INTEGER PRIMARY KEY CHECK(id = 1),
        relay_host                      TEXT    NOT NULL,
        onboarding_completed            INTEGER NOT NULL,
        biometric_lock_enabled          INTEGER NOT NULL,
        auto_lock_timeout               TEXT    NOT NULL,
        quicklook_preview_enabled       INTEGER NOT NULL,
        panic_mode_enabled              INTEGER NOT NULL,
        qr_block_effective              INTEGER,
        qr_block_tested_os_version      TEXT,
        contacts_before_groups          INTEGER NOT NULL,
        in_app_haptics_enabled          INTEGER NOT NULL,
        default_read_receipts_enabled   INTEGER NOT NULL DEFAULT 0,
        notifications_muted             INTEGER NOT NULL DEFAULT 0
    ) STRICT;

    -- 3. device_store: opaque libsignal session blob (identity +
    --    prekeys + per-peer ratchet sessions). Libsignal owns its
    --    internal serialization layout; we treat this as one blob.
    CREATE TABLE device_store (
        id         INTEGER PRIMARY KEY CHECK(id = 1),
        blob       BLOB    NOT NULL,
        updated_at INTEGER NOT NULL
    ) STRICT;

    -- 4. contacts. Delivery-token v2: outbound chain state lives
    --    inline (88-byte BLOB) — see `HashChainToken.encodeChain`.
    --    No legacy per-token queue; the chain seed alone covers
    --    every future SEND to this peer.
    CREATE TABLE contacts (
        id                              BLOB    PRIMARY KEY NOT NULL,
        identity_pub                    BLOB    UNIQUE NOT NULL,
        display_name                    TEXT    NOT NULL,
        session_established             INTEGER NOT NULL,
        last_message_at                 INTEGER,
        last_seen_at                    INTEGER,
        added_at                        INTEGER NOT NULL,
        last_chain_served_at            INTEGER,
        ttl_seconds                     INTEGER NOT NULL,
        read_receipts_mode              TEXT    NOT NULL DEFAULT 'follow_default',
        peer_verify_key                 BLOB,
        last_bundle_served_at           INTEGER,
        added_via                       TEXT    NOT NULL DEFAULT 'qr_scan',
        verified_at                     INTEGER,
        muted_at                        INTEGER,
        outbound_token_chain            BLOB
    ) STRICT;
    CREATE INDEX idx_contacts_identity ON contacts(identity_pub);

    -- 5. blocked_identities: persistent block list keyed by
    --    identityPub. Outlives any individual contact row.
    CREATE TABLE blocked_identities (
        identity_pub BLOB    PRIMARY KEY NOT NULL,
        blocked_at   INTEGER NOT NULL
    ) STRICT;

    -- 6. groups
    CREATE TABLE groups (
        id                          BLOB    PRIMARY KEY NOT NULL,
        display_name                TEXT    NOT NULL,
        created_at                  INTEGER NOT NULL,
        current_epoch               INTEGER NOT NULL,
        last_op_digest              BLOB    NOT NULL,
        last_seen_at                INTEGER,
        last_message_at             INTEGER,
        my_current_distribution_id  BLOB,
        sent_since_rotation         INTEGER NOT NULL,
        last_rotated_at             INTEGER NOT NULL,
        my_skdm_recipients          BLOB    NOT NULL,
        pending_invitation          INTEGER NOT NULL
    ) STRICT;

    -- 7. group_members: folds in memberDistributionIds via
    --    `current_distribution_id`.
    CREATE TABLE group_members (
        group_id                 BLOB    NOT NULL,
        peer_id                  BLOB    NOT NULL,
        display_name             TEXT    NOT NULL,
        role                     TEXT    NOT NULL,
        joined_at_epoch          INTEGER NOT NULL,
        status                   TEXT    NOT NULL,
        added_by                 BLOB,
        current_distribution_id  BLOB,
        PRIMARY KEY (group_id, peer_id),
        FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE
    ) STRICT;

    -- 8. group_pending_ops: per-op rows so apply/drop is one DELETE
    --    rather than a blob rewrite. Keyed by op_bytes for natural
    --    dedup if the same op arrives twice.
    CREATE TABLE group_pending_ops (
        group_id    BLOB    NOT NULL,
        received_at INTEGER NOT NULL,
        op_bytes    BLOB    NOT NULL,
        PRIMARY KEY (group_id, op_bytes),
        FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE
    ) STRICT;

    -- 9. group_op_digests: sliding-window anti-equivocation cache.
    --    At 16k × 32 B per group the row count matters — separate
    --    table so insertions/evictions are single-row writes, not
    --    rewrites of a multi-KiB blob on every advance.
    CREATE TABLE group_op_digests (
        group_id BLOB    NOT NULL,
        epoch    INTEGER NOT NULL,
        digest   BLOB    NOT NULL,
        PRIMARY KEY (group_id, epoch),
        FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE
    ) STRICT;

    -- 10. messages: 1:1 AND group chat rows in one table. Exactly
    --     one of (contact_id, group_id) is NOT NULL. Attachment
    --     metadata is inlined (1:1 with the row, mostly NULL).
    CREATE TABLE messages (
        id                       BLOB    PRIMARY KEY NOT NULL,
        contact_id               BLOB,
        group_id                 BLOB,
        side                     TEXT    NOT NULL,
        text                     TEXT    NOT NULL,
        kind                     TEXT    NOT NULL,
        bytes                    INTEGER NOT NULL,
        timestamp                INTEGER NOT NULL,
        message_id               BLOB,
        read_at                  INTEGER,
        sender_peer_id           BLOB,
        group_message_id         BLOB,
        attachment_id            BLOB,
        attachment_filename      TEXT,
        attachment_byte_size     INTEGER,
        attachment_mime          TEXT,
        attachment_tier          TEXT,
        attachment_sandbox_path  TEXT,
        attachment_is_inbound    INTEGER,
        CHECK ((contact_id IS NULL) != (group_id IS NULL)),
        FOREIGN KEY (contact_id) REFERENCES contacts(id) ON DELETE CASCADE,
        FOREIGN KEY (group_id)   REFERENCES groups(id)   ON DELETE CASCADE
    ) STRICT;
    CREATE INDEX idx_messages_contact_ts ON messages(contact_id, timestamp)  WHERE contact_id IS NOT NULL;
    CREATE INDEX idx_messages_group_ts   ON messages(group_id,   timestamp)  WHERE group_id   IS NOT NULL;
    CREATE INDEX idx_messages_message_id ON messages(message_id)             WHERE message_id IS NOT NULL;
    CREATE INDEX idx_messages_group_msg  ON messages(group_message_id)       WHERE group_message_id IS NOT NULL;

    -- 11. outbox
    CREATE TABLE outbox (
        message_id        BLOB    PRIMARY KEY NOT NULL,
        recipient_peer_id BLOB    NOT NULL,
        sealed_ciphertext BLOB    NOT NULL,
        token             BLOB    NOT NULL,
        ttl               INTEGER NOT NULL,
        sent_at           INTEGER NOT NULL,
        retries           INTEGER NOT NULL,
        delivered_at      INTEGER,
        failed_at         INTEGER,
        relayed_at        INTEGER,
        attachment_id     BLOB,
        chunk_index       INTEGER,
        chunk_count       INTEGER,
        group_message_id  BLOB,
        read_at           INTEGER
    ) STRICT;
    CREATE INDEX idx_outbox_recipient  ON outbox(recipient_peer_id);
    CREATE INDEX idx_outbox_attachment ON outbox(attachment_id)    WHERE attachment_id    IS NOT NULL;
    CREATE INDEX idx_outbox_group      ON outbox(group_message_id) WHERE group_message_id IS NOT NULL;
    """
}

struct Migration {
    let from: Int32
    let to: Int32
    let sql: String
}

enum SchemaError: Error {
    /// On-disk `user_version` is ahead of the code's `currentVersion`:
    /// the data was written by a newer build. The caller must NOT wipe
    /// anything (`SchemaCompatibility.refuseNewerData`); it refuses to
    /// open the store and tells the user to install the current version.
    case onDiskAheadOfCode(onDisk: Int32, code: Int32)
}

/// What to do with a database whose `user_version` is `onDisk` when this
/// build knows schema `code`. A pure decision so it can be tested.
///
/// `refuseNewerData` NEVER deletes anything. A database written by a newer
/// build (for example after a TestFlight downgrade) holds the user's
/// identity and messages; wiping it because "the version is unexpected"
/// would destroy them. The app shows an "update Pizzini" screen instead
/// and leaves every file, key and passcode untouched.
enum SchemaCompatibility: Equatable {
    case open            // same version, nothing to do
    case migrate         // older: run the missing migrations
    case refuseNewerData // newer than this build: do not touch anything

    static func decide(onDisk: Int32, code: Int32) -> SchemaCompatibility {
        if onDisk > code { return .refuseNewerData }
        return onDisk == code ? .open : .migrate
    }
}

enum Migrator {
    /// Apply every migration whose `from` version is `≥` the db's
    /// current `PRAGMA user_version`, in order, inside one
    /// transaction. The whole-or-nothing semantics means a torn
    /// schema upgrade leaves the user_version pinned at the last
    /// fully-applied step — the next launch re-runs only the
    /// missing tail.
    ///
    /// Throws `SchemaError.onDiskAheadOfCode` when `user_version`
    /// exceeds `target`. The caller (bootstrap) refuses to open the
    /// store and deletes nothing; a silent early-return would leave a
    /// schema the new code's SELECTs may not understand.
    static func run(on db: Database, target: Int32 = Schema.currentVersion) throws {
        let current = try userVersion(of: db)
        switch SchemaCompatibility.decide(onDisk: current, code: target) {
        case .refuseNewerData:
            throw SchemaError.onDiskAheadOfCode(onDisk: current, code: target)
        case .open:
            return
        case .migrate:
            break
        }
        try db.transaction { tx in
            for migration in Schema.migrations where migration.from >= current && migration.to <= target {
                try tx.execute(migration.sql)
                try tx.execute("PRAGMA user_version = \(migration.to);")
            }
        }
    }

    private static func userVersion(of db: Database) throws -> Int32 {
        let stmt = try db.prepare("PRAGMA user_version;")
        guard try stmt.step() else { return 0 }
        return Int32(stmt.columnInt64(0))
    }
}
