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