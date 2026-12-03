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