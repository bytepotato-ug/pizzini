//! The relay's static keys for the post-quantum channel (docs/PROTOCOL.md 7.14.1) and the two operator commands around them.
//!
//! Where they live: one file per key, `pizzini-channel-<key id>.key`, in a directory the operator names with
//! `PIZZINI_RELAY_CHANNEL_KEYS`, or, when that is not set, in `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`; the
//! directory is a per service tmpfs readable only by the service). A file holds `hex(version || X25519 secret || ML-KEM seed)`
//! and a newline. In a directory the operator names the mode must be 0400 (the loader refuses group or world readable files).
//! Inside the directory systemd gave us (`$CREDENTIALS_DIRECTORY`) systemd itself always sets 0440 (root and the service's
//! group), so there the group may read, but nobody else and nobody may write (`CredentialMode`). The public half is derived from it, never
//! stored next to it. The keys are generated ON the relay host by `pizzini-relay channel-keygen <dir>` and never leave it; the
//! operator copies only the PUBLIC output (`pizzini-relay channel-pub <dir>`) into the app and into the transparency log entry.
//!
//! A relay with several key files accepts all of them: that is the rotation window (docs/PROTOCOL.md 7.14.7).

use pizzini_relay_channel::{PinnedKey, RelayKeys, SECRET_LEN};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub const FILE_PREFIX: &str = "pizzini-channel-";
pub const FILE_SUFFIX: &str = ".key";

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Where the keys are, if anywhere. `Ok(None)` means the channel is not configured (legacy only).
pub fn key_dir_from_env() -> io::Result<Option<(PathBuf, bool)>> {
    if let Ok(d) = std::env::var("PIZZINI_RELAY_CHANNEL_KEYS") {
        if d.is_empty() {
            return Ok(None);
        }
        return Ok(Some((PathBuf::from(d), true)));
    }
    if let Ok(d) = std::env::var("CREDENTIALS_DIRECTORY") {
        if !d.is_empty() {
            return Ok(Some((PathBuf::from(d), false)));
        }
    }
    Ok(None)
}

/// Load every key file of `dir`. `explicit` is true when the operator named the directory: then an unreadable directory, a
/// bad file or no key at all is an error (the relay must not come up pretending to offer the channel). With the
/// `CREDENTIALS_DIRECTORY` fallback only files named like ours count and none is fine.
pub fn load_dir(dir: &Path, explicit: bool) -> io::Result<Vec<RelayKeys>> {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if !explicit => {
            let _ = e;
            return Ok(Vec::new());
        }
        Err(e) => return Err(io::Error::new(e.kind(), format!("PIZZINI_RELAY_CHANNEL_KEYS {}: {e}", dir.display()))),
    };
    let mut names: Vec<PathBuf> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()).map(|n| n.starts_with(FILE_PREFIX) && n.ends_with(FILE_SUFFIX)).unwrap_or(false)
        })
        .collect();
    names.sort();
    let mut keys = Vec::new();
    for p in names {
        // `explicit == false` is the systemd credentials directory, the only place where 0440 is accepted.
        keys.push(load_file_with(&p, if explicit { FileMode::Strict } else { FileMode::SystemdCredential })?);
    }
    if explicit && keys.is_empty() {
        return Err(invalid(format!("no {FILE_PREFIX}*{FILE_SUFFIX} key file in {}", dir.display())));
    }
    Ok(keys)
}

/// Which permission bits a key file may carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileMode {
    /// A file in a directory the operator named (or given to `channel-pub`): no group or world bits at all, 0400.
    Strict,
    /// A file inside `$CREDENTIALS_DIRECTORY`, a private per service mount that systemd fills with mode 0440 (owner root,
    /// group the service group): group read is allowed, world bits and any write bit are not.
    SystemdCredential,
}

/// Is `mode` (the permission bits of a key file) acceptable under `rule`?
pub fn mode_allowed(mode: u32, rule: FileMode) -> bool {
    match rule {
        FileMode::Strict => mode & 0o077 == 0,
        FileMode::SystemdCredential => mode & 0o007 == 0 && mode & 0o222 == 0,
    }
}

pub fn load_file(path: &Path) -> io::Result<RelayKeys> {
    load_file_with(path, FileMode::Strict)
}

pub fn load_file_with(path: &Path, rule: FileMode) -> io::Result<RelayKeys> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if !mode_allowed(mode, rule) {
            let want = match rule {
                FileMode::Strict => "not be readable by group or others; chmod 0400",
                FileMode::SystemdCredential => "be readable by others or writable by anyone (systemd credentials are 0440)",
            };
            return Err(invalid(format!("{} must {} (mode {:o})", path.display(), want, mode)));
        }
    }
    let text = fs::read_to_string(path)?;
    let bytes = pizzini_relay_channel::unhex(text.trim()).ok_or_else(|| invalid(format!("{}: not hex", path.display())))?;
    if bytes.len() != SECRET_LEN {
        return Err(invalid(format!("{}: wrong length", path.display())));
    }
    RelayKeys::from_secret_bytes(&bytes).map_err(|e| invalid(format!("{}: {e}", path.display())))
}

/// `pizzini-relay channel-keygen <dir>`: make a key pair, write it 0400, print the public half.
pub fn keygen(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let keys = RelayKeys::generate();
    let id = pizzini_relay_channel::hex(&keys.public().key_id());
    let path = dir.join(format!("{FILE_PREFIX}{id}{FILE_SUFFIX}"));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o400);
    }
    let mut f = opts.open(&path)?;
    f.write_all(pizzini_relay_channel::hex(&keys.to_secret_bytes()).as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    println!("wrote {}", path.display());
    print_public(keys.public());
    Ok(())
}

/// `pizzini-relay channel-pub <dir or file>`: print the public half of every key found.
pub fn print_pub(target: &Path) -> io::Result<()> {
    let keys = if target.is_dir() { load_dir(target, true)? } else { vec![load_file(target)?] };
    for k in &keys {
        print_public(k.public());
    }
    Ok(())
}

fn print_public(p: &PinnedKey) {
    println!("key id       {}", pizzini_relay_channel::hex(&p.key_id()));
    println!("fingerprint  {}", pizzini_relay_channel::hex(&p.fingerprint()));
    println!("pinned key   {}", p.to_hex());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_writes_a_0400_file_that_loads_and_a_loose_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        keygen(dir.path()).unwrap();
        keygen(dir.path()).unwrap();
        let keys = load_dir(dir.path(), true).unwrap();
        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0].public(), keys[1].public());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let f = fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().path();
            assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o400);
            fs::set_permissions(&f, fs::Permissions::from_mode(0o440)).unwrap();
            assert!(load_dir(dir.path(), true).is_err(), "an operator named directory keeps the strict 0400 rule");
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_systemd_credentials_directory_accepts_0440_but_never_world_or_write_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        keygen(dir.path()).unwrap();
        let f = fs::read_dir(dir.path()).unwrap().next().unwrap().unwrap().path();
        let set = |m: u32| fs::set_permissions(&f, fs::Permissions::from_mode(m)).unwrap();
        // What systemd really makes.
        set(0o440);
        assert_eq!(load_dir(dir.path(), false).unwrap().len(), 1);
        assert!(load_dir(dir.path(), true).is_err());
        assert_eq!(load_file_with(&f, FileMode::SystemdCredential).unwrap().public().to_hex().len(), 2434);
        assert!(load_file(&f).is_err(), "channel-pub on a named file stays strict");
        set(0o400);
        assert_eq!(load_dir(dir.path(), false).unwrap().len(), 1);
        for bad in [0o444, 0o404, 0o441, 0o640, 0o460, 0o660, 0o600 | 0o004, 0o777] {
            set(bad);
            assert!(load_dir(dir.path(), false).is_err(), "mode {bad:o} must be refused in the credentials directory");
        }
    }

    #[test]
    fn mode_rules() {
        assert!(mode_allowed(0o400, FileMode::Strict));
        assert!(!mode_allowed(0o440, FileMode::Strict));
        assert!(mode_allowed(0o440, FileMode::SystemdCredential));
        assert!(!mode_allowed(0o444, FileMode::SystemdCredential));
        assert!(!mode_allowed(0o640, FileMode::SystemdCredential));
    }

    #[test]
    fn an_explicit_directory_without_keys_is_an_error_but_the_credentials_fallback_is_not() {
        let dir = tempfile::tempdir().unwrap();
        assert!(load_dir(dir.path(), true).is_err());
        assert!(load_dir(dir.path(), false).unwrap().is_empty());
        assert!(load_dir(&dir.path().join("missing"), false).unwrap().is_empty());
        assert!(load_dir(&dir.path().join("missing"), true).is_err());
    }
}
