# tor-llcrypto, tor-key-forge, tor-keymgr: Arti 0.48.0 with rsa 0.10

Why: `rsa` below 0.10.0 has the Marvin timing side channel
(RUSTSEC-2023-0071, CVE-2023-49092, GHSA-c38w-74pg-36hr). Every Arti release
on crates.io up to 0.49.0 (checked 2027-01-02) requires `rsa` 0.9. Arti made
the switch on its main branch in December 2026, but has not released it.

What: the three crates exactly as published on crates.io in version 0.48.0
(Arti commit `7c038125baef924a4bf287429c192c5af606f79c`), plus the parts of
these two upstream merge requests that touch them:

| Merge request | Merge commit | What |
| --- | --- | --- |
| [arti!4713](https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4713) | `77512747de491aa63dd509fc82008217db9b376d` | `rsa` 0.9 to 0.10 |
| [arti!4730](https://gitlab.torproject.org/tpo/core/arti/-/merge_requests/4730) | `e64924a43e6f6a62acc0d2e3ae61d00bcd424486` | `ssh-key-fork-arti` 0.6 to `ssh-key` 0.7 |

The source patches applied without conflicts; there is no change of our own in
`src/`. In the three `Cargo.toml` only the `rsa` and `ssh-key` entries differ
from the published files. Left out: `Cargo.toml.orig`, `Cargo.lock`, the
`.cargo` folder of `tor-llcrypto` (wasm only), and `testdata/` of `tor-keymgr`
(test private keys that secret scanners report). The unit tests of `tor-keymgr`
therefore only build after copying `testdata/` back from the published crate.

To check, unpack the three crates from crates.io and compare:

```sh
diff -r tor-llcrypto-0.48.0 third_party/tor-llcrypto
```

Was Pizzini exposed: no private RSA key is ever used. The Tor client only
verifies RSA signatures of relays and directory authorities. The change removes
the vulnerable code from the binary all the same.

**`cargo audit` and Dependabot do not see path crates.** Until these folders
are gone, check new Arti advisories for the three crates by hand.

Remove all three folders, this file and the three `[patch.crates-io]` entries
as soon as an Arti release requires `rsa` 0.10 (expected: the one after 0.49.0)
and `crypto-core/Cargo.toml` moves to it.
