use std::fmt;

/// Errors of the storage layer. None of them carries key material or SQL text with bound values.
#[derive(Debug)]
pub enum Error {
    /// The key does not open the file: a wrong key, or a file that is not a SQLCipher database at all, or a
    /// damaged first page. SQLCipher cannot tell these apart (it reports `SQLITE_NOTADB` for all of them).
    WrongKeyOrNotADatabase,
    /// The file opened, but a later page failed its integrity check (HMAC) or SQLite found it malformed.
    Corrupted(String),
    /// The database was written by a newer build (`user_version` ahead of this code). Nothing was changed;
    /// the host must tell the user to install the current version. Same rule as `SchemaCompatibility.refuseNewerData`.
    NewerThanCode { on_disk: i32, code: i32 },
    /// A caller broke a rule of the API (wrong length, unknown value).
    Invalid(&'static str),
    /// Any other SQLite error.
    Sqlite(rusqlite::Error),
    /// A file system error around the database file.
    Io(std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::WrongKeyOrNotADatabase => f.write_str("the key does not open this file, or it is not a database"),
            Error::Corrupted(d) => write!(f, "the database is damaged: {d}"),
            Error::NewerThanCode { on_disk, code } => {
                write!(f, "the database is newer than this build (schema {on_disk}, code {code})")
            }
            Error::Invalid(d) => write!(f, "invalid argument: {d}"),
            Error::Sqlite(e) => write!(f, "sqlite: {e}"),
            Error::Io(e) => write!(f, "io: {e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(f, _) = &e {
            match f.code {
                rusqlite::ErrorCode::NotADatabase => return Error::WrongKeyOrNotADatabase,
                rusqlite::ErrorCode::DatabaseCorrupt => return Error::Corrupted(e.to_string()),
                _ => {}
            }
        }
        Error::Sqlite(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
