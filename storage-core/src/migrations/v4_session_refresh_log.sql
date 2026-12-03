CREATE TABLE session_refresh_log (
    peer         BLOB    NOT NULL,
    kind         INTEGER NOT NULL,
    attempted_at INTEGER NOT NULL,
    PRIMARY KEY (peer, kind, attempted_at)
) STRICT;