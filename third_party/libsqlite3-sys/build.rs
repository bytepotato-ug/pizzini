// Pizzini patch of the libsqlite3-sys build script (README.md in this folder).
//
// Upstream either links a system library or compiles its own bundled SQLite.
// Here there is exactly one SQLite in the dependency graph, and it is the
// vendored SQLCipher amalgamation the iOS app already ships
// (swift/Sources/PizziniSQLCipher/pizzini_sqlcipher.c, pinned by
// pizzini_sqlcipher.c.sha256 and COMMIT_SHA, checked in CI):
//
//   * Apple target, feature `pizzini-sqlcipher` off: exactly the upstream
//     behaviour, `-lsqlite3`. On iOS and macOS the app links the amalgamation
//     from Swift and every sqlite3_* reference (Arti's rusqlite included)
//     resolves to it; a second copy would collide at link time.
//   * Everything else (Android, Linux, and Apple with `pizzini-sqlcipher`):
//     compile the amalgamation into this crate. WITH the codec
//     (SQLITE_HAS_CODEC, the CommonCrypto provider) when `pizzini-sqlcipher`
//     is on, as plain SQLite otherwise. Without a key SQLCipher behaves as
//     SQLite, which is how Arti's directory cache uses it.
//   * `pizzini-external`: compile nothing, the host provides the symbols.
use std::env;
use std::path::PathBuf;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    // The bindings of the minimum SQLite version rusqlite supports (3.34.1). The
    // library below is 3.46.1, every function of these bindings exists in it.
    std::fs::copy("bindgen-bindings/bindgen_3.34.1.rs", out_dir.join("bindgen.rs"))
        .expect("could not copy the bindings to the output directory");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=bindgen-bindings/bindgen_3.34.1.rs");

    for unsupported in [
        "CARGO_FEATURE_LOADABLE_EXTENSION",
        "CARGO_FEATURE_PREUPDATE_HOOK",
        "CARGO_FEATURE_SESSION",
        "CARGO_FEATURE_UNLOCK_NOTIFY",
        "CARGO_FEATURE_BUILDTIME_BINDGEN",
    ] {
        if env::var_os(unsupported).is_some() {
            panic!("the Pizzini libsqlite3-sys patch does not support the feature behind {unsupported}");
        }
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let apple = matches!(target_os.as_str(), "ios" | "macos" | "tvos" | "watchos" | "visionos");
    let codec = env::var_os("CARGO_FEATURE_PIZZINI_SQLCIPHER").is_some();
    let external = env::var_os("CARGO_FEATURE_PIZZINI_EXTERNAL").is_some();
    let force_shim = env::var_os("CARGO_FEATURE_PIZZINI_CC_SHIM").is_some();

    if external {
        return;
    }
    if apple && !codec {
        println!("cargo:rustc-link-lib=sqlite3");
        return;
    }

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let amalgamation = manifest.join("../../swift/Sources/PizziniSQLCipher/pizzini_sqlcipher.c");
    let include = manifest.join("../../swift/Sources/PizziniSQLCipher/include");
    assert!(
        amalgamation.exists(),
        "the vendored SQLCipher amalgamation is missing: {}",
        amalgamation.display()
    );
    println!("cargo:rerun-if-changed={}", amalgamation.display());
    println!("cargo:rerun-if-changed=shim");

    let mut build = cc::Build::new();
    build.file(&amalgamation).include(&include).warnings(false).opt_level(2);
    // The same defines as Package.swift (target PizziniSQLCipher).
    for (k, v) in [
        ("SQLITE_TEMP_STORE", "2"),
        ("SQLITE_THREADSAFE", "1"),
        ("SQLITE_DEFAULT_MEMSTATUS", "0"),
        ("NDEBUG", "1"),
        ("HAVE_USLEEP", "1"),
        ("SQLITE_OS_UNIX", "1"),
        // Hardening, the same set on every platform. A double-quoted string is never a literal, so a
        // misspelled identifier is an error instead of a silent string.
        ("SQLITE_DQS", "0"),
        // Defensive mode on for every connection, Arti's directory cache included.
        ("SQLITE_DEFAULT_DEFENSIVE", "1"),
        // Schema objects (views, triggers, CHECK, defaults) may only call innocuous functions.
        ("SQLITE_TRUSTED_SCHEMA", "0"),
        ("SQLITE_DEFAULT_FOREIGN_KEYS", "1"),
        // No dlopen: no loadable extensions, no libdl, on Apple too.
        ("SQLITE_OMIT_LOAD_EXTENSION", "1"),
    ] {
        build.define(k, v);
    }
    if codec {
        build.define("SQLITE_HAS_CODEC", None);
        build.define("SQLCIPHER_CRYPTO_CC", None);
        // No default log sink: SQLCipher would otherwise write warnings to os_log or logcat.
        build.define("SQLCIPHER_OMIT_DEFAULT_LOGGING", "1");
        build.define("SQLCIPHER_OMIT_LOG_DEVICE", "1");
        if force_shim || !apple {
            // CommonCrypto stand-in: the provider code of the amalgamation is the iOS one, byte for
            // byte; only the handful of CommonCrypto calls it makes are answered by
            // shim/pizzini_cc_shim.c (which calls back into Rust, see pizzini-storage).
            build.include(manifest.join("shim/include"));
            build.file(manifest.join("shim/pizzini_cc_shim.c"));
        } else {
            println!("cargo:rustc-link-lib=framework=Security");
            println!("cargo:rustc-link-lib=framework=CoreFoundation");
        }
    }
    // Crates that come earlier on the link line (Arti's rusqlite) need these symbols too, so no
    // object may be dropped from the archive.
    build.cargo_metadata(false);
    build.compile("pizzini_sqlcipher");
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static:+whole-archive=pizzini_sqlcipher");
}
