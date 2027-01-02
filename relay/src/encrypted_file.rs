//! Shared primitives for the relay's encrypted-at-rest persistent
//! stores (`push_token_store`, `pending_store`, and any future
//! additions).
//!
//! Three small but load-bearing capabilities:
//!
//!   1. **Sibling key file management** — `load_or_create_key` reads
//!      a 32-byte ChaCha20-Poly1305 key from disk, or generates +
//!      writes a fresh one with `0600` perms on first run. Idempotent.
//!   2. **AEAD envelope** — `encrypt` / `decrypt` wrap the actual
//!      crypto with a `[12-byte nonce || ciphertext + Poly1305 tag]`
//!      layout. Random nonce per write; the 96-bit nonce space is
//!      safe well past any realistic write count for the relay's
//!      single-digit-user scale.
//!   3. **Atomic file replacement** — `write_atomic` writes to a
//!      `<path>.<pid>.<seq>.tmp` sibling then renames over the canonical
//!      path, so a crash mid-write can't corrupt the prior good state.
//!      The temp file is created with mode `0600`, never with the default
//!      mode, and removed again when any step fails. `tidy` clears what a
//!      killed process left behind.
//!
//! Threat-model framing for the stores using this layer: the
//! encryption defends against accidental disclosure — careless
//! rsync/tarball/container-image picking up only the encrypted file
//! and not the sibling key, accidental `git add` of the state dir,
//! backups that include the encrypted blob but not the key. It does
//! NOT defend against an attacker who has the relay machine in hand;
//! both files are co-located, so anyone reading the disk can
//! decrypt. App-layer encryption with on-disk keys against same-
//! machine compromise would be theatre. We document the boundary
//! rather than pretend.

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng},
};
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Length of the AEAD key in bytes (ChaCha20-Poly1305: 256-bit key).
pub const KEY_LEN: usize = 32;

/// Length of the AEAD nonce in bytes (ChaCha20-Poly1305: 96-bit
/// random per-write nonce).
pub const NONCE_LEN: usize = 12;

/// Load the 32-byte AEAD key from `key_path`, or generate + persist a
/// fresh one on first run. The key file is created with mode `0600`, and an
/// existing one that group or others can reach is brought back to `0600`;
/// failing that is an error.
///
/// `kind_for_error` is a short human-readable name used only in the
/// "wrong length" error message — `"push-token"`, `"pending"`, etc.
/// Helps the operator localise which file is corrupt when staring at
/// the log line.
pub fn load_or_create_key(key_path: &Path, kind_for_error: &str) -> io::Result<[u8; KEY_LEN]> {
    match fs::read(key_path) {
        Ok(bytes) => {
            ensure_private(key_path)?;
            if bytes.len() != KEY_LEN {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!(
                        "{kind_for_error} key file {} has wrong length: {} (expected {})",
                        key_path.display(),
                        bytes.len(),
                        KEY_LEN,
                    ),
                ));
            }
            let mut key = [0u8; KEY_LEN];
            key.copy_from_slice(&bytes);
            Ok(key)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let key = ChaCha20Poly1305::generate_key(&mut OsRng);
            let mut out = [0u8; KEY_LEN];
            out.copy_from_slice(key.as_slice());
            write_atomic(key_path, &out)?;
            Ok(out)
        }
        Err(e) => Err(e),
    }
}

/// Encrypt `plaintext` to a `[12-byte nonce || ciphertext + tag]`
/// envelope using ChaCha20-Poly1305 with a fresh random nonce per
/// call. Random nonces are safe well past any realistic write count
/// for this relay's scale (birthday bound on a 96-bit nonce is
/// ~2^48 writes — single-digit-user persistence will never hit that).
///
/// The single-arg `encrypt` form passes an empty AAD and exists for tests
/// only. Every store passes a per-store domain string to `encrypt_with_aad` (`b"pizzini.relay.replay.v1"`,
/// `b"pizzini.relay.pending.v1"`, etc.) so the AEAD itself enforces
/// domain separation between sibling stores (defense in
/// depth against a future key-rotation bug that produces matching
/// keys for two stores).
#[cfg(test)]
pub fn encrypt(key: &[u8; KEY_LEN], plaintext: &[u8]) -> io::Result<Vec<u8>> {
    encrypt_with_aad(key, plaintext, &[])
}

pub fn encrypt_with_aad(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> io::Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let payload = chacha20poly1305::aead::Payload {
        msg: plaintext,
        aad,
    };
    let ciphertext = cipher
        .encrypt(&nonce, payload)
        .map_err(|_| io::Error::other("ChaCha20-Poly1305 encrypt failed"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Like `encrypt_with_aad`, but seals `buf` where it stands. The caller has
/// put the plaintext after `NONCE_LEN` reserved bytes; on return `buf` holds the
/// same `[nonce || ciphertext + tag]` envelope. A document of tens of
/// megabytes is thereby encrypted without a second copy of it.
pub fn seal_in_place(key: &[u8; KEY_LEN], buf: &mut Vec<u8>, aad: &[u8]) -> io::Result<()> {
    use chacha20poly1305::aead::AeadInPlace;
    if buf.len() < NONCE_LEN {
        return Err(io::Error::other("seal_in_place: nonce space missing"));
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, aad, &mut buf[NONCE_LEN..])
        .map_err(|_| io::Error::other("ChaCha20-Poly1305 encrypt failed"))?;
    buf[..NONCE_LEN].copy_from_slice(nonce.as_slice());
    buf.extend_from_slice(&tag);
    Ok(())
}

/// Decrypt a `[12-byte nonce || ciphertext + tag]` envelope produced
/// by `encrypt`. Returns the plaintext or an `io::Error` if the
/// envelope is truncated, the tag doesn't verify (wrong key /
/// tampered file), or the AEAD primitive fails.
#[cfg(test)]
pub fn decrypt(key: &[u8; KEY_LEN], bytes: &[u8]) -> io::Result<Vec<u8>> {
    decrypt_with_aad(key, bytes, &[])
}

pub fn decrypt_with_aad(
    key: &[u8; KEY_LEN],
    bytes: &[u8],
    aad: &[u8],
) -> io::Result<Vec<u8>> {
    if bytes.len() < NONCE_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "encrypted file truncated before nonce",
        ));
    }
    let (nonce_bytes, ct) = bytes.split_at(NONCE_LEN);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let payload = chacha20poly1305::aead::Payload {
        msg: ct,
        aad,
    };
    cipher.decrypt(Nonce::from_slice(nonce_bytes), payload).map_err(|_| {
        io::Error::other(
            "encrypted file failed to decrypt — wrong key file, or file tampered with",
        )
    })
}

/// Open a store file. It has to be sealed with the store's own key and domain;
/// anything else stops the start, so that a relay never comes up empty over a
/// state it could not read.
pub fn open_state(key: &[u8; KEY_LEN], bytes: &[u8], aad: &[u8], path: &Path) -> io::Result<Vec<u8>> {
    decrypt_with_aad(key, bytes, aad).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("{}: state file not readable (wrong key, tampered, or written without domain AAD)", path.display()),
        )
    })
}

/// Refuse a document of a newer format than this relay knows: it would read
/// only what it understands and write the rest away.
pub fn check_version(found: u32, known: u32, path: &Path) -> io::Result<()> {
    if found > known {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("{}: state file version {found} is newer than this relay knows ({known})", path.display()),
        ));
    }
    Ok(())
}

/// Write `bytes` to `path` atomically: write to a temp sibling with mode
/// 0600, fsync, rename. A crash anywhere before the rename leaves the prior
/// canonical file intact; the rename itself is atomic on POSIX (and on macOS
/// APFS / Linux ext4 / btrfs / xfs).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let outcome = write_atomic_with(path, |f| f.write_all(bytes));
    crate::persist_health::note(path, &outcome);
    outcome
}

fn write_atomic_with(path: &Path, fill: impl FnOnce(&mut fs::File) -> io::Result<()>) -> io::Result<()> {
    let (mut f, tmp) = create_tmp(path)?;
    let guard = RemoveOnDrop(Some(tmp.clone()));
    fill(&mut f)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    guard.disarm();
    // F-RP-04: fsync the parent directory so the rename (the directory entry
    // now pointing at the new inode) is durable. Without this, a crash after
    // the rename but before the directory metadata is flushed can roll the
    // file back to its prior contents on some filesystems — silently losing a
    // committed replay-cursor / offline-queue / rate-bucket update. Best
    // effort: not every platform lets you fsync a directory handle.
    if let Ok(dir) = fs::File::open(parent_of(path)) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// A file that is new and private from its first byte on.
fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn create_tmp(path: &Path) -> io::Result<(fs::File, PathBuf)> {
    loop {
        let tmp = unique_tmp_path(path);
        match create_private(&tmp) {
            Ok(f) => return Ok((f, tmp)),
            // A leftover of an earlier process with the same id: take the next number.
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Removes a half-written file unless disarmed.
struct RemoveOnDrop(Option<PathBuf>);

impl RemoveOnDrop {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}

fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// F-RP-05: build a per-process, per-call-unique temp path `<path>.<pid>.<seq>.tmp`
/// for `write_atomic`. The pid and the counter keep each in-flight write private
/// until its atomic rename, and the fixed shape is what `tidy` looks for.
fn unique_tmp_path(path: &Path) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{}.{}.tmp", std::process::id(), seq));
    PathBuf::from(name)
}

/// Whether `name` is a temp file of `write_atomic` for the file `of`.
fn is_tmp_of(name: &str, of: &str) -> bool {
    let Some(middle) = name.strip_prefix(of).and_then(|r| r.strip_prefix('.')).and_then(|r| r.strip_suffix(".tmp")) else {
        return false;
    };
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    middle.split_once('.').is_some_and(|(pid, seq)| number(pid) && number(seq))
}

/// How long the copy made before a format change is kept for a rollback.
const BACKUP_MAX_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);

/// Start-up housekeeping of one store file: remove the temp files a killed
/// process left for it, and its pre-v4 copy once that is older than
/// `BACKUP_MAX_AGE`. Only names derived from `path` itself are touched. A
/// failure is reported and does not stop the start.
pub fn tidy(path: &Path) {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else { return };
    if let Ok(entries) = fs::read_dir(parent_of(path)) {
        for entry in entries.flatten() {
            if entry.file_name().to_str().is_some_and(|n| is_tmp_of(n, file_name)) {
                if let Err(e) = fs::remove_file(entry.path()) {
                    eprintln!("[pizzini-relay] warn: could not remove a leftover temp file of {file_name}: {e}");
                }
            }
        }
    }
    let backup = backup_path(path);
    let expired = fs::metadata(&backup)
        .and_then(|m| m.modified())
        .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > BACKUP_MAX_AGE));
    if expired {
        match fs::remove_file(&backup) {
            Ok(()) => println!("[pizzini-relay] removed the pre-v4 copy of {file_name}, older than 14 days"),
            Err(e) => eprintln!("[pizzini-relay] warn: could not remove the old pre-v4 copy of {file_name}: {e}"),
        }
    }
}

/// Bring a key file that group or others can reach back to `0600`.
fn ensure_private(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                io::Error::new(e.kind(), format!("key file {} is readable by others and cannot be fixed: {e}", path.display()))
            })?;
            eprintln!("[pizzini-relay] warn: tightened the permissions of key file {} to 0600", path.display());
        }
    }
    let _ = path;
    Ok(())
}

/// chmod helper. POSIX-only — on Windows / other non-Unix this is a
/// no-op (silently). The `set_permissions` call is best-effort: a
/// host that refuses (e.g. exotic filesystem) still gets correctness
/// from the persistence; the belt-and-braces is missing.
#[cfg(unix)]
pub fn restrict_permissions(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = fs::set_permissions(path, fs::Permissions::from_mode(mode)) {
        eprintln!(
            "[pizzini-relay] warn: could not chmod {}: {e}",
            path.display()
        );
    }
}

#[cfg(not(unix))]
pub fn restrict_permissions(_path: &Path, _mode: u32) {}

/// Keep one copy of a store file as it was written by a relay older than
/// protocol version 4, before the first version 4 write replaces it. The copy
/// is `<file>.pre-v4` (for example `pending.bin.pre-v4`), is never
/// overwritten, and is what an operator restores to roll back to a version 3
/// relay. `tidy` removes it 14 days after it was made. A missing source is not
/// an error.
pub fn backup_before_migration(path: &Path) -> io::Result<()> {
    let backup = backup_path(path);
    if backup.exists() {
        return Ok(());
    }
    // Copied by hand: `fs::copy` may carry the modification time of the source
    // over, and the age of the copy is counted from when it was made.
    let mut source = match fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut target = create_private(&backup)?;
    let guard = RemoveOnDrop(Some(backup));
    io::copy(&mut source, &mut target)?;
    target.sync_all()?;
    guard.disarm();
    Ok(())
}

fn backup_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".pre-v4");
    PathBuf::from(name)
}

/// Wall-clock unix seconds. Used by stores for TTL / last-refreshed
/// timestamps that need to survive serialization (unlike `Instant`,
/// which is monotonic-process-local and not serialisable).
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ----- tiny hex helpers ------------------------------------------------
//
// Used by the JSON inner-representation of stores so binary fields
// (peer-ids, tokens, sealed envelopes) survive a JSON round-trip
// without pulling in a separate hex crate just for these helpers.

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks(2) {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

// =====================================================================
// Tests
// =====================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_round_trip() {
        let key = [0xAAu8; KEY_LEN];
        let plaintext = b"hello world".to_vec();
        let ct = encrypt(&key, &plaintext).unwrap();
        let pt = decrypt(&key, &ct).unwrap();
        assert_eq!(pt, plaintext);
        // Each call uses a fresh nonce → ciphertexts must differ.
        let ct2 = encrypt(&key, &plaintext).unwrap();
        assert_ne!(ct, ct2);
        assert_eq!(decrypt(&key, &ct2).unwrap(), plaintext);
    }

    #[test]
    fn decrypt_rejects_wrong_key() {
        let key = [0xAAu8; KEY_LEN];
        let wrong = [0xBBu8; KEY_LEN];
        let ct = encrypt(&key, b"secret").unwrap();
        assert!(decrypt(&wrong, &ct).is_err());
    }

    #[test]
    fn decrypt_rejects_tampered_ciphertext() {
        let key = [0xAAu8; KEY_LEN];
        let mut ct = encrypt(&key, b"secret").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(decrypt(&key, &ct).is_err());
    }

    #[test]
    fn decrypt_rejects_truncated() {
        // Less than NONCE_LEN — should error cleanly, not panic.
        assert!(decrypt(&[0u8; KEY_LEN], &[0u8; 5]).is_err());
    }

    #[test]
    fn hex_round_trip() {
        let inputs: &[&[u8]] = &[
            b"",
            b"\x00",
            b"\xff",
            b"\x00\x01\x02\x7f\x80\xff",
            &[0xde, 0xad, 0xbe, 0xef],
        ];
        for &input in inputs {
            let hex = hex_encode(input);
            assert_eq!(hex_decode(&hex).unwrap().as_slice(), input);
        }
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
    }

    #[test]
    fn unique_tmp_path_differs_per_call() {
        // F-RP-05: successive temp paths for the same target must differ so
        // two writers can't share (and clobber) one in-flight temp file.
        let p = Path::new("/tmp/pizzini-state/foo.bin");
        let a = unique_tmp_path(p);
        let b = unique_tmp_path(p);
        assert_ne!(a, b, "temp paths must be unique per call");
        assert!(a.to_string_lossy().ends_with(".tmp"));
        assert!(b.to_string_lossy().ends_with(".tmp"));
        assert_ne!(a, p.to_path_buf());
    }

    #[test]
    fn write_atomic_round_trips_and_leaves_no_temp() {
        // F-RP-04/05: write_atomic commits the bytes, an overwrite replaces
        // them, and the rename consumes the unique temp so no stray *.tmp is
        // left behind in the state dir.
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state.bin");
        write_atomic(&path, b"first").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"first");
        write_atomic(&path, b"second").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"second");
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
            .map(|e| e.file_name())
            .collect();
        assert!(leftovers.is_empty(), "stray temp files left behind: {leftovers:?}");
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    /// The temp file is private before its first byte and is gone again when
    /// the disk is full.
    #[cfg(unix)]
    #[test]
    fn a_failed_write_leaves_no_temp_file_and_the_temp_file_is_private_from_the_start() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state.bin");
        write_atomic(&path, b"first").unwrap();
        let mut seen = None;
        let failed = write_atomic_with(&path, |f| {
            use std::os::unix::fs::PermissionsExt;
            seen = Some(f.metadata()?.permissions().mode() & 0o777);
            f.write_all(b"half")?;
            Err(io::Error::from(ErrorKind::StorageFull))
        });
        assert_eq!(failed.unwrap_err().kind(), ErrorKind::StorageFull);
        assert_eq!(seen, Some(0o600));
        assert_eq!(names(dir.path()), ["state.bin"]);
        assert_eq!(fs::read(&path).unwrap(), b"first");
        // A rename that cannot happen leaves nothing behind either.
        let taken = dir.path().join("taken");
        fs::create_dir(&taken).unwrap();
        fs::write(taken.join("x"), b"x").unwrap();
        assert!(write_atomic(&taken, b"y").is_err());
        assert_eq!(names(dir.path()), ["state.bin", "taken"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_others_can_read_is_made_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("store.key");
        let key = load_or_create_key(&path, "test").unwrap();
        assert_eq!(mode_of(&path), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load_or_create_key(&path, "test").unwrap(), key);
        assert_eq!(mode_of(&path), 0o600);
        // A stricter mode than ours is left alone.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        load_or_create_key(&path, "test").unwrap();
        assert_eq!(mode_of(&path), 0o400);
    }

    #[test]
    fn tidy_removes_only_the_leftovers_of_its_own_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let keep = [
            "state.bin",
            "state.bin.pre-v4",
            "state.bin.tmp",
            "state.bin.1.tmp",
            "state.bin.a.2.tmp",
            "state.bin.1.2.tmp.old",
            "other.bin.1.2.tmp",
            "state.binx.1.2.tmp",
        ];
        for name in keep.iter().chain(&["state.bin.1.2.tmp", "state.bin.4711.0.tmp"]) {
            fs::write(dir.path().join(name), b"x").unwrap();
        }
        tidy(&dir.path().join("state.bin"));
        let mut expected = keep.to_vec();
        expected.sort();
        assert_eq!(names(dir.path()), expected);
    }

    #[test]
    fn the_pre_v4_copy_is_removed_fourteen_days_after_it_was_made() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state.bin");
        let day = Duration::from_secs(24 * 60 * 60);
        let set_age = |file: &Path, age: Duration| {
            fs::File::options().write(true).open(file).unwrap().set_modified(SystemTime::now() - age).unwrap();
        };
        fs::write(&path, b"old state").unwrap();
        // The source was written long ago; the copy counts from now.
        set_age(&path, 90 * day);
        backup_before_migration(&path).unwrap();
        tidy(&path);
        assert_eq!(names(dir.path()), ["state.bin", "state.bin.pre-v4"]);
        set_age(&backup_path(&path), 13 * day);
        tidy(&path);
        assert_eq!(names(dir.path()).len(), 2);
        set_age(&backup_path(&path), 15 * day);
        tidy(&path);
        assert_eq!(names(dir.path()), ["state.bin"]);
    }
}
