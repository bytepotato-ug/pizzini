CREATE TABLE held_messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    scope      BLOB    NOT NULL,
    kind       INTEGER NOT NULL,
    text       TEXT    NOT NULL,
    reply_to   BLOB,
    created_at INTEGER NOT NULL
) STRICT;