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