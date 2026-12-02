# sysinfo stand-in (iOS build of Arti)

`tor-memquota` (part of Arti) uses the `sysinfo` crate for one number: the
total physical memory, to derive a default memory quota. `sysinfo` 0.38.4
does not compile for iOS with `libc` 0.2.190 or later: its `open_files`
calls `libc::proc_pidinfo`, which `libc` now exposes on macOS only. `mio`
(through `tokio`) requires `libc` 0.2.190 or later, so the lockfile cannot
go back to an older `libc`.

This crate is a replacement with the same name and version that provides
exactly the API `tor-memquota` calls (`System::new`,
`refresh_memory_specifics`, `MemoryRefreshKind::nothing().with_ram()`,
`total_memory`, `cgroup_limits`). It is selected by `[patch.crates-io]` in
the workspace `Cargo.toml` and is only compiled when the `arti` feature of
`pizzini-crypto-core` is on. It reads `hw.memsize` through `sysctlbyname`
on Apple platforms and `sysconf` elsewhere, and never reports cgroup
limits (Pizzini does not ship on Linux).

Remove this directory and the patch entry when upstream `sysinfo` builds on
iOS again with the `libc` version in `Cargo.lock`.
