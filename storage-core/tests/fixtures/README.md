# Storage fixtures (iOS database compatibility)

These files let the Rust storage crate prove that it opens the iOS database
byte for byte and migrates it the same way. Swift produces `ios/`, Rust
produces `rust/`, and each side reads the other's files.

## Files in `ios/` (written by Swift, do not edit by hand)

| File | Content |
|---|---|
| `key.hex` | The test key, 64 lowercase hex characters (bytes `00 01 02 ... 1f`), one trailing newline. |
| `v1.db` ... `v6.db` | One SQLCipher database per schema version, created by the real `Database` and `Migrator` (`target:` = N), filled with deterministic rows in every table. Each is a single file (WAL checkpointed with TRUNCATE and closed, no `-wal` or `-shm`). The 16 byte SQLCipher salt at the start of each file is random per generation. |
| `vN.dump.json` | Neutral dump of `vN.db` (format below). |
| `v1_migrated_to_v6.dump.json` | Dump of a copy of the v1 database after the Swift migrator ran it forward to v6: old tables and columns unchanged, new columns NULL, new tables empty. Rust compares its own migration result against it. |
| `cipher.json` | SQLCipher settings read by PRAGMA from the open Swift connection (v6), the opening PRAGMA list, the SQLite version, and size plus first 16 bytes (hex, the plaintext salt) of every fixture file. |

`v6.db` is populated through the real `SQLiteStorage` mutators (settings,
blocked identities, device store, contacts, groups with members and device
chains, messages, reactions, action ledger, session refresh log, held
messages, outbox with companions). Tables without a mutator (`meta`,
`group_pending_ops`, `group_op_digests`, `device_lists`, `linked_devices`,
`device_peers`, `device_backlog`) are filled by raw SQL. `v1.db` to `v5.db` use
raw SQL with the columns that exist at that version. Singleton tables
(`settings`, `device_store`, both `CHECK (id = 1)`) hold exactly one row; every
other table holds at least two. `device_backlog.id` and `held_messages.id`
are AUTOINCREMENT, so their ids are 1 and 2 in a fresh file.

## Key

Raw 32 byte key, given to SQLCipher as the hex form `x'<64 hex>'` (what
`sqlite3_key_v2` receives in `Database.init`). It is not run through a
passphrase KDF. Opening PRAGMAs, in order: `cipher_memory_security=ON`,
`foreign_keys=ON`, `secure_delete=ON`, `journal_mode=WAL`,
`synchronous=FULL`, `busy_timeout=5000`. See `cipher.json` for the cipher
parameters the Swift connection reports.

## Dump format (`*.dump.json`)

```json
{
  "user_version": 6,
  "tables": {
    "<table>": { "columns": ["c1", "c2"], "rows": [[...], [...]] }
  }
}
```

* One entry per row of `sqlite_master` with `type = 'table'` and a name that
  does not start with `sqlite_` (so `sqlite_sequence` is not dumped).
* `columns` in `PRAGMA table_info` order (cid).
* `rows` ordered by the primary key columns (in key order), or by `rowid` when
  there is no primary key. Blobs compare bytewise, text bytewise (BINARY).
* Values: SQL NULL is JSON `null`, an integer is a JSON number, text is
  `{"t": "<string>"}`, a blob is `{"b": "<lowercase hex>"}` (empty blob is
  `{"b": ""}`). Real numbers would be plain JSON numbers with a fraction; none
  occur (all tables are STRICT with INTEGER, TEXT and BLOB columns).
* Swift writes it with sorted keys and pretty printing; compare parsed JSON,
  not text.

## Files in `rust/` (written by the Rust crate)

`rust_v6.db` (same key, full v6 schema) and `rust_v6.dump.json` (same format).
The Swift test `readsRustDatabase` opens a copy with
`SQLiteStorage._bootstrapForTesting`, requires its own dump of it to equal
`rust_v6.dump.json`, and calls the real loaders. It is skipped when
`rust/rust_v6.db` does not exist.

## Regenerating

The three tests live in `pizzini/pizziniTests/StorageFixtureTests.swift`. A normal run does NOT touch the committed
files: `writeFixtures` and `migratesV1ToV6` build the same databases in a temporary folder and require their dumps to equal
the committed `vN.dump.json` and `v1_migrated_to_v6.dump.json` (a change of the Swift schema or storage code that moves the
data fails there). To rewrite the committed fixtures set `PIZZINI_WRITE_FIXTURES=1` (xcodebuild passes it to the test host
as `TEST_RUNNER_PIZZINI_WRITE_FIXTURES=1`).

```bash
scripts/build-xcframework.sh    # once per checkout
cd pizzini
TEST_RUNNER_PIZZINI_WRITE_FIXTURES=1 xcodebuild test -project pizzini.xcodeproj -scheme pizzini \
  -destination 'platform=iOS Simulator,id=<simulator udid>' \
  -only-testing:pizziniTests/StorageFixtureTests
```

Rewriting changes every `.db` (new random salt) but not the dumps. The Rust side of `rust/` is regenerated with
`cargo test -p pizzini-storage --test store -- --ignored write_rust_fixture_for_swift`.
