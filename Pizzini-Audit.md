# Pizzini | Security claims and control review

## 1. Target and scope

**VERIFIED** Commit `e8890254c929555bce81af07da92b648cff2a454` | December 12, 2026 | [Pinned source](https://github.com/bytepotato-ug/pizzini/tree/e8890254c929555bce81af07da92b648cff2a454)

**VERIFIED** Full local Git access. The fetched origin/main matched the prompt's reference. The review used an isolated Git archive of 986 tracked files. Local Git blob hashes matched all 986 entries in the pinned tree. Builds and tests ran in a second copy with Cargo 1.95.0, frozen inputs and offline dependency resolution. No app was launched. No live relay, store or operator system was contacted for testing. The original source and prompt were left unchanged.

**Scope** Stage G consolidates stages A through F. This is a time-boxed AI review of documented safeguards, source behavior and selected tests. It is a partial assessment. A human security review, independent cryptographic analysis and physical-device testing are still needed.

## 2. Executive summary

**INFERRED** Users at elevated risk should not rely on the current wording to promise sender anonymity, separation of identities across contacts, database protection for every file or forensic erasure. The narrower claims about the selected messaging algorithms and the sampled local workflows have concrete supporting evidence. Before recommending the app to a high-risk user, reconcile the public copy, make the single-operator metadata boundary explicit, verify contacts independently and obtain real-device and expert review evidence.

**VERIFIED** The 99 selected claims yielded 13 documentation findings. The severity ratings are **INFERRED** judgments about the effect of those claims. The counts cover only this scope.

| Critical | High | Medium | Low | Info |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 4 | 3 | 6 |

**VERIFIED** Five corrections deserve priority.

1. **PZA-003** The relay processes a connection identity and destination even though the sealed message omits a sender field.
2. **PZA-001** A card uses a stable public identity key, despite references to pairwise IDs and a hash.
3. **PZA-002** Apple attachment files occupy a separate storage path with separate cleanup.
4. **PZA-004** Automatic file receipt and an off-by-default preview are different operations.
5. **PZA-006** The relay persists operational state in addition to forwarding sealed messages.

**VERIFIED** All 125 selected test executions passed. One timing benchmark was ignored. The strongest independently repeated check was verification of both signatures on each of the nine log records against the versioned public keys, which also matched the Swift pins (C03 and C10). R8 defaults to enabled (E01). ML-KEM-1024 prekeys and ML-KEM-768 relay handshakes agree with the sampled layer-specific documentation (A02 and A04).

**NOT CHECKED** The largest practical gap is the lack of an end-to-end run on signed mobile builds with hardware-backed keys, a real lock and reset lifecycle, and a second device. This review cannot establish the safety of a production deployment.

## 3. Findings

**VERIFIED** Each finding identifies a source discrepancy. **INFERRED** Ratings, consequences, recommendations and proposed acceptance tests are judgments. No finding asserts a successful compromise of an app, relay or user. Where an accurate limitation already appears in the technical model, the conflicting public wording is the subject of the finding.

### PZA-001 · A peer ID is described as pairwise and as a hash

**Medium** | DOC OVERCLAIM | **VERIFIED** | Protocol and cryptography

- **Location** `README.md:11`, `docs/APP-PRIVACY.md:16`
- **Description** The design goals imply a different random identifier per relationship. The privacy worksheet calls it a hash.
- **Reproduction or reasoning** Source reasoning. The store serializes the public identity at `crypto-core/src/store.rs:1156`. The card takes the cached local identity at `pizzini/pizzini/ChatStore.swift:270` and uses it directly at `pizzini/pizzini/ChatStore.swift:286`. The card hex encoder at `pizzini/pizzini/ContactCard.swift:35` agrees with `docs/PROTOCOL.md:19`. The pair key in `crypto-core/src/pair.rs:65` serves a different purpose.
- **Preconditions and attacker model** A user shares their normal card with multiple contacts. No additional privileges are needed to read the card.
- **Impact** This changes expectations about separation between relationships. The identifier is a public key. No private key exposure is implied.
- **Severity justification** INFERRED. Repeated ordinary pairing is enough for the distinction to matter. The effect concerns metadata across relationships, with no established loss of private keys.
- **Recommended fix** INFERRED. Call it a stable public identity key, explain its scope across devices and relays, and reserve pairwise for sessions or secrets. Test two cards from one identity and compare the documented ID semantics.
- **Related claims** A01, F08

### PZA-002 · The Apple storage summary includes files outside the database

**Medium** | DOC OVERCLAIM | **VERIFIED** | iOS and macOS

- **Location** `docs/SECURITY-MODEL.md:276`, `pizzini/pizzini/Storage.swift:532`, `docs/store/texts/en.json:7`, `android/app/src/main/res/values/strings.xml:448`
- **Description** The security model says all data resides in SQLCipher. That description also blurs what the database key erase covers.
- **Reproduction or reasoning** Source reasoning. The receiver writes file chunks at `pizzini/pizzini/Attachments/AttachmentReassembler.swift:281` and an assembled file at `pizzini/pizzini/Attachments/AttachmentReassembler.swift:376` and `pizzini/pizzini/Attachments/AttachmentReassembler.swift:391`. The wipe routine handles key erasure at `pizzini/pizzini/Storage.swift:571` and attachment removal separately at `pizzini/pizzini/Storage.swift:618`. `README.md:50` recognizes separate files.
- **Preconditions and attacker model** An Apple user receives an attachment and relies on the stated storage boundary. Physical behavior depends on platform and device state.
- **Impact** This matters when choosing local retention and erasure policies. File protection is present. This review establishes neither recoverability nor failed deletion.
- **Severity justification** INFERRED. The claim applies to Apple users who receive files and rely on a single encryption boundary. Actual device data recovery is untested.
- **Recommended fix** INFERRED. Describe database records, protected attachment files and cleanup separately. Limit fresh-install wording to observable app state. Compare a clean profile with a reset test profile on real devices, including files and notifications.
- **Related claims** D01, D08, F33

### PZA-003 · The store promises sender anonymity that the relay model does not provide

**Medium** | DOC OVERCLAIM | **VERIFIED** | Public claims

- **Location** `docs/store/texts/en.json:7`, `docs/store/texts/en.json:10`, `docs/STORE-LISTING.md:68`, `pizzini/pizzini/FAQView.swift:287`, `android/app/src/main/res/values/strings.xml:156`, `web/content.mjs:221`, `docs/APP-PRIVACY.md:17`
- **Description** Store listings and FAQs say a relay never sees who sent a message.
- **Reproduction or reasoning** Source reasoning. The connection handler reads the HELLO peer ID at `relay/src/main.rs:1672`. SEND processing uses the connection key at `relay/src/main.rs:2155` and the destination at `relay/src/main.rs:2174`. The precise warning already exists at `docs/SECURITY-MODEL.md:245`. The missing sender field concerns the envelope only.
- **Preconditions and attacker model** Anyone choosing the service on the strength of the store wording. Normal relay operation involves connection identifiers. No special user action is required after sending.
- **Impact** The statement can mislead every platform's users about linkability. It says nothing about disclosure of message text or a person's civil identity.
- **Severity justification** INFERRED. The statement affects all store readers and can change a high-risk user's communication choices. The supported concern is metadata, with no evidence of content disclosure.
- **Recommended fix** INFERRED. Say that relays receive sealed content and can associate connection identifiers with destinations and timing. Require that qualification in the website, FAQs and every store translation.
- **Related claims** F01, F18

### PZA-004 · The attachment promise conflates receiving bytes with previewing them

**Medium** | DOC OVERCLAIM | **VERIFIED** | Public claims

- **Location** `docs/store/texts/en.json:7`, `docs/store/texts/en.json:10`
- **Description** The listing ties an absolute claim about files requiring no user interaction to a promise of no automatic downloads or previews.
- **Reproduction or reasoning** Source reasoning. The Apple handler dispatches at `pizzini/pizzini/ChatStore.swift:5150` and feeds the reassembler at `pizzini/pizzini/ChatStore.swift:5303`. The shared core decodes incoming chunks at `client-core/src/messenger/files.rs:156`. Preview is a separate setting at `pizzini/pizzini/Models.swift:728`. A narrower meaning of download as a separate server fetch would still leave the blanket assurance unsupported.
- **Preconditions and attacker model** A paired contact sends an ordinary attachment. This is a question about expected behavior during receipt.
- **Impact** Users may think no file bytes are processed before a tap. The source distinguishes receipt, assembly and display. No parser defect is alleged.
- **Severity justification** INFERRED. The wording can change expectations about content handled before user consent. The review establishes that ordinary receipt invokes processing, without demonstrating code execution.
- **Recommended fix** INFERRED. Describe when bytes arrive and when preview requires consent. Remove the absolute risk claim. Test ordinary file receipt, disk creation, preview and export as four separate events with default settings.
- **Related claims** F06, F48

### PZA-005 · The cryptographic review boundary extends beyond libsignal

**Low** | DOC OVERCLAIM | **VERIFIED** | Protocol and cryptography

- **Location** `README.md:43`, `README.md:38`, `README.md:39`
- **Description** The hard rule attributes all cryptography to libsignal. The primitive summary also leaves out SHA-256 HKDF uses and the backup KDF.
- **Reproduction or reasoning** Source reasoning. The pair-key logic is local at `crypto-core/src/pair.rs:65`. Relay key derivation appears at `relay-channel/src/lib.rs:355`. Transfer transcript functions are defined at `client-core/src/backup/transfer/noise.rs:129`. Backup derivation is explicit at `pizzini/pizzini/Backup/BackupFile.swift:142`. Using existing primitives is consistent with all four observations.
- **Preconditions and attacker model** A reviewer scopes assurance using the README. No attacker or special privilege is necessary.
- **Impact** The summary can misdirect protocol review. The evidence concerns authorship and scope, with no established cryptographic defect.
- **Severity justification** INFERRED. The principal effect is an incomplete assurance scope for reviewers. The cryptographic operations themselves were not shown to fail.
- **Recommended fix** INFERRED. List the dependency responsible for each primitive and the protocol code Pizzini owns. Add a documentation check for the distinct backup and database parameter sets.
- **Related claims** A10, B06, B07

### PZA-006 · Stateless is an inaccurate description of relay retention

**Low** | DOC OVERCLAIM | **VERIFIED** | Relay and operations

- **Location** `README.md:13`, `web/content.mjs:222`, `docs/APP-PRIVACY.md:17`, `web/content.mjs:222`, `docs/APP-PRIVACY.md:19`, `web/content.mjs:223`, `web/content.mjs:257`
- **Description** The absence of a conventional user account is summarized as absence of state. The homepage also refers to only sealed messages at `web/content.mjs:51`.
- **Reproduction or reasoning** Local test and source review. The queue and push registry have persistence routines at `relay/src/pending_store.rs:536` and `relay/src/push_token_store.rs:351`. Other records include `relay/src/chain_validator_store.rs:481`, `relay/src/bundle_req_rate_store.rs:208`, `relay/src/device_auth_store.rs:289` and `relay/src/pq_pin_store.rs:198`. The queue reload test asserts restored counts at `relay/src/pending_store.rs:707`.
- **Preconditions and attacker model** Normal use of delivery and optional push features. No privileged action is required to create operational state.
- **Impact** The high-level label understates metadata retention. More precise disclosures at docs/PROTOCOL.md:520 and web/content.mjs:223 reduce the risk. No plaintext message storage is established.
- **Severity justification** INFERRED. Operational metadata retention matters across the fleet. More accurate retention text in the technical documentation limits the ambiguity.
- **Recommended fix** INFERRED. Use account-free forwarding with bounded, encrypted queues and additional routing and registration state. Maintain a retention table per record type. Compare it with restart and expiration tests.
- **Related claims** C01, F19, F20, F22, F23

### PZA-007 · The homepage rules out all third-party code

**Low** | DOC OVERCLAIM | **VERIFIED** | Public claims

- **Location** `web/content.mjs:52`, `docs/APP-PRIVACY.md:20`, `docs/PLAY-FORMULARE.md:25`, `web/content.mjs:216`
- **Description** The homepage puts the absence of third-party code next to its analytics statement.
- **Reproduction or reasoning** Source reasoning. libsignal is a direct dependency at `crypto-core/Cargo.toml:27`. Android declares external libraries at `android/app/build.gradle.kts:137`. `README.md:46` uses the narrower term SDKs. Those phrases have different meanings.
- **Preconditions and attacker model** A prospective user or reviewer reads the public site. No privileged action is needed.
- **Impact** The claim affects supply-chain expectations on all platforms. Dependencies alone do not demonstrate tracking.
- **Severity justification** INFERRED. The wording affects dependency trust decisions. Merely including a library establishes no data sharing.
- **Recommended fix** INFERRED. Describe the categories of tracking software excluded and publish the dependency inventory. Check the wording against release dependency reports.
- **Related claims** F02, F43

### PZA-008 · Protocol citations point at earlier source positions

**Info** | DOC DRIFT | **VERIFIED** | Protocol and cryptography

- **Location** `docs/PROTOCOL.md:48`, `docs/PROTOCOL.md:299`, `docs/PROTOCOL.md:1719`
- **Description** The values sampled for the library pin and relay limits agree, but several source anchors have moved.
- **Reproduction or reasoning** Source reasoning. Compare `docs/PROTOCOL.md:48` with `crypto-core/Cargo.toml:27` and `Cargo.lock:3046`. Compare `docs/PROTOCOL.md:1705` and `docs/PROTOCOL.md:1719` with `relay/src/main.rs:463` and `relay/src/main.rs:478`. The lockfile version for libsignal is resolved by its git source.
- **Preconditions and attacker model** A reviewer follows the cross-references. No privileges or interaction beyond reading are needed.
- **Impact** This costs verification time and does not change compiled behavior.
- **Severity justification** INFERRED. Traceability is affected. The sampled constant values agree.
- **Recommended fix** INFERRED. Use searchable symbols beside generated anchors. Check that the selected lines still contain the named constants.
- **Related claims** A12, B10, C02

### PZA-009 · The base bundle description assumes the primary device

**Info** | DOC DRIFT | **VERIFIED** | Protocol and cryptography

- **Location** `docs/PROTOCOL.md:148`, `docs/PROTOCOL.md:165`
- **Description** The protocol says the encoder always writes device 1. A nearby implementation comment counts three signatures in the base bundle.
- **Reproduction or reasoning** Local test and source review. Local reproduction using the linked_devices integration suite passed. The assertions at `crypto-core/tests/linked_devices.rs:61` and `crypto-core/tests/linked_devices.rs:63` read 2 and 1 respectively. The encoder writes the supplied ID at `crypto-core/src/store.rs:5059`. The base serializer writes two signatures at `crypto-core/src/store.rs:5065` and `crypto-core/src/store.rs:5068`. The third belongs to the optional proof at `crypto-core/src/store.rs:322`, despite the comment at `crypto-core/src/store.rs:318`.
- **Preconditions and attacker model** An implementer uses the base table to support linked devices. Normal use can involve a nonprimary device.
- **Impact** The discrepancy affects implementation guidance. The tested implementation already handles both IDs. No failure in shipped messaging was established.
- **Severity justification** INFERRED. Independent implementers could write an incorrect fixture. The shipped serializer passed the linked-device assertion.
- **Recommended fix** INFERRED. Describe the local device field and count the optional proof separately. Preserve the two-device assertion and compare both layouts to the specification.
- **Related claims** A13, A14

### PZA-010 · The workspace panic comment overlooks Android

**Info** | DOC DRIFT | **VERIFIED** | Client core and storage

- **Location** `Cargo.toml:35`, `android/build-rust.sh:22`
- **Description** The comment says every profile selects abort.
- **Reproduction or reasoning** Source reasoning. The default release and development policies are at `Cargo.toml:27` and `Cargo.toml:50`. Android overrides them at `Cargo.toml:92` and `Cargo.toml:192`. The release selector is at `android/build-rust.sh:32`.
- **Preconditions and attacker model** A maintainer reads the general profile comment. No special position is required.
- **Impact** An inaccurate explanation of build policy can lead to incorrect test assumptions. No actual unwind across a boundary was demonstrated.
- **Severity justification** INFERRED. The build definitions override the comment. The observed discrepancy concerns maintainer expectations.
- **Recommended fix** INFERRED. Name the four profiles in the comment. Check their effective settings during native builds.
- **Related claims** B08, E05

### PZA-011 · Android voice support is missing from the microphone disclosure

**Info** | DOC DRIFT | **VERIFIED** | Android

- **Location** `docs/PLAY-FORMULARE.md:46`, `web/content.mjs:238`, `docs/PLAY-FORMULARE.md:36`
- **Description** The website lists only Apple devices for microphone access. A release worksheet still says voice notes are absent on Android.
- **Reproduction or reasoning** Source reasoning. The permission appears at `android/app/src/main/AndroidManifest.xml:11`. The UI requests it at `android/app/src/main/kotlin/app/pizzini/android/ui/VoiceNoteViews.kt:80`. The version is still 0.1.0 at `android/app/build.gradle.kts:40`. The newer permission table at `docs/PLAY-FORMULARE.md:36` already reflects this.
- **Preconditions and attacker model** An Android user chooses recording, or a release manager follows the older checklist.
- **Impact** The omitted platform can confuse permission expectations. It supplies no evidence of unrequested recording.
- **Severity justification** INFERRED. The outdated list creates a disclosure inconsistency. The permission is documented elsewhere and the app requests it.
- **Recommended fix** INFERRED. Include Android in the microphone disclosure. Delete the obsolete release blocker. Exercise first-use permission grant and denial and compare the resulting UI to the published copy.
- **Related claims** F03, F04, E06

### PZA-012 · The Android risk list reverses the R8 default

**Info** | DOC DRIFT | **VERIFIED** | Android

- **Location** `docs/ANDROID-APP.md:544`
- **Description** The risk list still describes an unminified release as the default.
- **Reproduction or reasoning** Source reasoning. The Gradle expression at `android/app/build.gradle.kts:69` evaluates to true when the property is absent. Both flags at `android/app/build.gradle.kts:70` and `android/app/build.gradle.kts:71` use it. The newer instructions at `docs/ANDROID.md:997` agree. An explicit -Pr8=false changes the result.
- **Preconditions and attacker model** A developer follows the older build note. No adversary is involved.
- **Impact** This changes the expected build configuration. The actual published artifact was not checked.
- **Severity justification** INFERRED. Effective settings are unambiguous in Gradle. No runtime confidentiality claim depends on shrinking.
- **Recommended fix** INFERRED. Update the risk entry and report the two effective flags for the default and opt-out builds. Smoke-test JNA and UniFFI on a minified release.
- **Related claims** E01

### PZA-013 · A content-free push request has a nonempty body

**Info** | DOC DRIFT | **VERIFIED** | Public claims

- **Location** `web/content.mjs:229`
- **Description** The web privacy text says the wake-up request is empty.
- **Reproduction or reasoning** Source reasoning. A constant four-byte marker is defined at `relay/src/unified_push.rs:59` and attached at `relay/src/unified_push.rs:448`. The body is independent of message text.
- **Preconditions and attacker model** An Android user opts into a distributor. No exceptional condition is needed.
- **Impact** A terminology difference with no demonstrated message disclosure.
- **Severity justification** INFERRED. The marker carries no chat content, so changing the description is sufficient.
- **Recommended fix** INFERRED. Describe a fixed wake-up marker without message content. Assert identical bodies for two distinct synthetic notifications.
- **Related claims** F05

## 4. Documentation and code

**VERIFIED** This numbered register records the claims selected for review. Each source column identifies the passage or requirement being assessed. TRUE is limited to the specific behavior checked. PARTLY TRUE covers conditional, incomplete or overly broad wording. FALSE identifies a contradiction. NOT VERIFIABLE records evidence unavailable in this review. A claim about what paperwork declares is separate from the accuracy of the filing in production.

**TRUE** 63 | **PARTLY TRUE** 11 | **FALSE** 13 | **NOT VERIFIABLE** 12

### A. Protocol and cryptography

| ID | Source | Claim under review | Verdict | Evidence and scope |
| --- | --- | --- | --- | --- |
| A01 | `README.md:11` | Random identity per contact | FALSE | VERIFIED. `crypto-core/src/store.rs:1156` `pizzini/pizzini/ChatStore.swift:269` `pizzini/pizzini/ChatStore.swift:286` `docs/PROTOCOL.md:68`. The card uses the local identity public key. Pair secrets are separate. |
| A02 | `README.md:33` | Message prekeys use ML-KEM-1024 | TRUE | VERIFIED. `crypto-core/Cargo.toml:27` `crypto-core/src/store.rs:1279` `Cargo.lock:3046`. The selected libsignal key type is explicit. |
| A03 | `README.md:34` | SPQR is selected for session setup | TRUE | VERIFIED. `crypto-core/src/store.rs:1384` `Cargo.lock:3075` `Cargo.lock:4984`. The pinned dependency initializes SPQR V1 in both directions. See the dependency note. |
| A04 | `docs/SECURITY-MODEL.md:207` | The relay channel uses ML-KEM-768 | TRUE | VERIFIED. `relay-channel/Cargo.toml:15` `relay-channel/src/lib.rs:57` `relay-channel/src/lib.rs:244`. Distinct from the prekey algorithm. The source pin has a 1,184-byte encapsulation key. |
| A05 | `docs/PROTOCOL.md:1292` | The identity certificate uses ML-DSA-65 alongside a classical signature | TRUE | VERIFIED. `crypto-core/Cargo.toml:78` `crypto-core/src/pq.rs:41` `crypto-core/src/pq.rs:157` `Cargo.lock:2871`. The certificate parser and size constants agree with the format. |
| A06 | `docs/PROTOCOL.md:1257` | Pair authentication uses a separate root and contributions | TRUE | VERIFIED. `crypto-core/src/pair.rs:57` `crypto-core/src/pair.rs:65` `crypto-core/src/pair.rs:148` `crypto-core/src/store.rs:1337`. The derived pair key authenticates protocol material. It is distinct from a routing identifier. |
| A07 | `docs/SECURITY-MODEL.md:153` | Device lists have explicit signature verification | TRUE | VERIFIED. `device-list/src/lib.rs:206` `device-list/src/lib.rs:210` `crypto-core/src/pq_list.rs:147`. Two classical inputs have distinct tags. The PQ attestation input is defined separately. |
| A08 | `docs/SECURITY-MODEL.md:170` | Group authentication has distinct group and device signatures | PARTLY TRUE | VERIFIED. `crypto-core/src/pq_list.rs:22` `crypto-core/src/pq_list.rs:235` `crypto-core/src/pq_list.rs:243` `docs/SECURITY-MODEL.md:185`. The encoding distinguishes both roles. Version 2 groups retain classical authentication. |
| A09 | `docs/PROTOCOL.md:227` | Message padding has six size buckets | TRUE | VERIFIED. `crypto-core/src/store.rs:175`. The constants match from 256 through 262,144 bytes. No traffic analysis claim follows. |
| A10 | `README.md:43` | libsignal implements all cryptographic protocols | FALSE | VERIFIED. `crypto-core/src/pair.rs:65` `relay-channel/src/lib.rs:355` `client-core/src/backup/transfer/noise.rs:136`. First-party code also composes cryptographic protocols. |
| A11 | `docs/PROTOCOL.md:49` | The key type is 0x0A | TRUE | VERIFIED. `crypto-core/src/store.rs:1279` `Cargo.lock:3046`. The pinned libsignal mapping is listed in the dependency note. |
| A12 | `docs/PROTOCOL.md:48` | The protocol references locate the dependency pin | FALSE | VERIFIED. `crypto-core/Cargo.toml:27` `Cargo.lock:3046`. The values agree but the document cites older line positions. |
| A13 | `docs/PROTOCOL.md:148` | The version 3 encoder always writes device 1 | FALSE | VERIFIED. `crypto-core/src/store.rs:1298` `crypto-core/src/store.rs:5059` `crypto-core/tests/linked_devices.rs:61`. The executed test reads device 2 from the linked device bundle. |
| A14 | `docs/PROTOCOL.md:165` | A complete base bundle is 1,867 bytes | TRUE | VERIFIED. `crypto-core/src/store.rs:320` `crypto-core/src/store.rs:5057` `crypto-core/src/store.rs:5070`. Two 64-byte signatures are inside the base encoding. A device proof is additional. |
| A15 | `docs/PROTOCOL.md:1642` | Safety number v2 covers both PQ fingerprints | TRUE | VERIFIED. `crypto-core/src/pq.rs:315` `crypto-core/src/pq.rs:322` `crypto-core/src/pq.rs:375`. The function orders each identity with its fingerprint before XOF expansion. UI selection is a separate question. |

### B. Client core and storage

| ID | Source | Claim under review | Verdict | Evidence and scope |
| --- | --- | --- | --- | --- |
| B01 | `docs/PROTOCOL.md:1883` | New backups use Argon2id with 128 MiB, four passes and one lane | TRUE | VERIFIED. `client-core/src/backup/file.rs:53` `client-core/src/backup/file.rs:73` `pizzini/pizzini/Backup/BackupFile.swift:136`. Both implementations declare the same production parameters. |
| B02 | `docs/PROTOCOL.md:1874` | A backup has a 112-byte header and 64 KiB chunks | TRUE | VERIFIED. `client-core/src/backup/file.rs:40` `client-core/src/backup/mod.rs:30` `client-core/tests/backup_vectors.rs:165`. The format constants agree. Vector replay passed. |
| B03 | `docs/PROTOCOL.md:1897` | Transfer uses Noise NKpsk0 | TRUE | VERIFIED. `client-core/src/backup/transfer/noise.rs:23` `client-core/tests/backup_vectors.rs:504`. The test checks the two messages and both comparison numbers against stored outputs. |
| B04 | `README.md:26` | The bundled SQLCipher source is 4.6.1 | TRUE | VERIFIED. `swift/Sources/PizziniSQLCipher/pizzini_sqlcipher.c:107096` `storage-core/Cargo.toml:21` `third_party/libsqlite3-sys/build.rs:86`. Version macro and local sidecar digest agree. Runtime library selection depends on build. |
| B05 | `docs/SECURITY-MODEL.md:304` | Guarded storage tracks rollback with an external counter | TRUE | VERIFIED. `storage-core/src/store.rs:242` `storage-core/src/store.rs:296` `storage-core/tests/rollback.rs:235`. The guarded API takes a counter provider. Local tests use fixtures. |
| B06 | `README.md:38` | HKDF-SHA-512 summarizes the KDF choices | PARTLY TRUE | VERIFIED. `crypto-core/src/store.rs:1195` `relay-channel/src/lib.rs:355` `client-core/src/backup/file.rs:90`. Delivery tokens use SHA-512. The relay channel and backup file key use SHA-256. |
| B07 | `README.md:39` | Only the database and passcodes use Argon2id | FALSE | VERIFIED. `pizzini/pizzini/DBKey.swift:137` `pizzini/pizzini/AppPasscode.swift:269` `pizzini/pizzini/Backup/BackupFile.swift:142`. Backup key derivation is another distinct purpose. |
| B08 | `Cargo.toml:35` | Every profile aborts on panic | FALSE | VERIFIED. `Cargo.toml:27` `Cargo.toml:50` `Cargo.toml:92` `Cargo.toml:192`. The two Android profiles explicitly select unwind. |
| B09 | `ffi-uniffi/Cargo.toml:39` | UniFFI binding and generator agree on 0.32.2 | TRUE | VERIFIED. `android/uniffi-bindgen/Cargo.toml:17` `Cargo.lock:6686`. The version requirements and the workspace lock match. |
| B10 | `docs/PROTOCOL.md:299` | The payload ceiling is 1 MiB | TRUE | VERIFIED. `client-core/src/wire.rs:23` `relay/src/main.rs:463`. The client and relay define the same limit. |

### C. Relay and operations

| ID | Source | Claim under review | Verdict | Evidence and scope |
| --- | --- | --- | --- | --- |
| C01 | `README.md:13` | Relays are stateless | FALSE | VERIFIED. `relay/src/pending_store.rs:536` `relay/src/push_token_store.rs:351` `relay/src/pq_pin_store.rs:198` `docs/PROTOCOL.md:520`. Durable records exist even without a conventional login. |
| C02 | `docs/PROTOCOL.md:1719` | Queue caps are 100, 1,024, 16,384 and 64 MiB | TRUE | VERIFIED. `relay/src/main.rs:478` `relay/src/main.rs:494` `relay/src/main.rs:496`. Source defaults agree for individual queues, distinct queues, frames and bytes. |
| C03 | `docs/VERIFYING.md:131` | Every checked-in entry carries two valid signatures | TRUE | VERIFIED. `transparency-log.ndjson:1` `transparency-log.ndjson:9` `scripts/verify-transparency-log.sh:26` `scripts/verify-transparency-log.sh:57`. Nine records, 18 successful independent local verifications. |
| C04 | `README.md:17` | The app checks a self-reported digest | TRUE | VERIFIED. `pizzini/pizzini/TransparencyLog.swift:189` `docs/SECURITY-MODEL.md:374`. The client tests membership in the signed set. Execution identity remains unproven. |
| C05 | `docs/VERIFYING.md:80` | An independent rebuild reproduces every relay binary | NOT VERIFIABLE | NOT CHECKED. `scripts/relay-build-pins.env:6` `scripts/build-relay-release.sh:309`. Locked build inputs exist. Two independent builds were outside this run. |
| C06 | `docs/PROTOCOL.md:1711` | The default connection cap is 4,096 | TRUE | VERIFIED. `relay/src/main.rs:271`. A build default alone says nothing about a deployment. |
| C07 | `docs/REVIEW-CONTACT.md:103` | The review bot retains state while omitting message rows from the state view | TRUE | VERIFIED. `tools/review-contact/Cargo.toml:14` `tools/review-contact/src/node.rs:84` `tools/review-contact/src/node.rs:86`. Separate executable. Its commit path clears logs in a copied view. Message text exists during processing. |
| C08 | `docs/PROTOCOL.md:1721` | UnifiedPush endpoint bounds are 12 to 512 bytes | TRUE | VERIFIED. `client-core/src/wire.rs:51` `client-core/src/wire.rs:52`. The client constants agree. Server network behavior was outside the test. |
| C09 | `docs/SECURITY-MODEL.md:252` | The log helps detect an unsigned relay build | PARTLY TRUE | VERIFIED. `docs/SECURITY-MODEL.md:374` `README.md:17`. Only the reported digest can be checked. The later qualification governs. |
| C10 | `docs/SECURITY-MODEL.md:365` | The two Apple verification keys correspond to the repository keys | TRUE | VERIFIED. `pizzini/pizzini/TransparencyLog.swift:246` `pizzini/pizzini/TransparencyLog.swift:253` `operator-key.pub.pem:1` `operator-key-slh-dsa.pub.pem:1`. Both raw public-key encodings matched in a local comparison. |

### D. iOS and macOS

| ID | Source | Claim under review | Verdict | Evidence and scope |
| --- | --- | --- | --- | --- |
| D01 | `docs/SECURITY-MODEL.md:276` | All Apple data resides in SQLCipher | FALSE | VERIFIED. `pizzini/pizzini/Attachments/AttachmentReassembler.swift:281` `pizzini/pizzini/Attachments/AttachmentReassembler.swift:391` `README.md:50`. Attachment files have distinct storage and cleanup paths. |
| D02 | `docs/SECURITY-MODEL.md:280` | Apple OS 26 adds a hybrid wrapping path | TRUE | VERIFIED. `pizzini/pizzini/DBKey.swift:243` `pizzini/pizzini/DBKeyHybridWrap.swift:70` `pizzini/pizzini/DBKeyHybridWrap.swift:309`. Secure Enclave ML-KEM-1024 appears in source. Device availability and migrations remain unmeasured. |
| D03 | `README.md:26` | Apple uses Argon2id for database key derivation | TRUE | VERIFIED. `pizzini/pizzini/DBKey.swift:137` `swift/Sources/PizziniCryptoCore/PizziniCryptoCore.swift:2074`. Production defaults specify 64 MiB. No device performance measurement. |
| D04 | `README.md:27` | Arti 0.48.0 is pinned and legacy C Tor is selectable on iOS | TRUE | VERIFIED. `crypto-core/Cargo.toml:100` `Cargo.lock:201` `Package.swift:49` `Package.swift:200`. Build selector confirmed. The legacy binary version was not independently authenticated. |
| D05 | `README.md:45` | Direct requests exist outside normal message transport | TRUE | VERIFIED. `pizzini/pizzini/CaptivePortalProbe.swift:73` `pizzini/pizzini/CaptivePortalProbe.swift:87` `pizzini/pizzini/TransparencyLog.swift:283` `pizzini/pizzini/TransparencyLog.swift:510`. The portal and log use separate HTTP paths. No packet capture. |
| D06 | `docs/MAC.md:66` | The Mac app uses sandbox entitlements and an app group | TRUE | VERIFIED. `pizzini/pizzini/pizzini-macOS.entitlements:9` `pizzini/pizzini/pizzini-macOS.entitlements:27` `pizzini/pizziniNotificationService/pizziniNotificationService-macOS.entitlements:11`. Source declarations only. |
| D07 | `README.md:51` | Lockdown Mode works on supported devices | NOT VERIFIABLE | NOT CHECKED. `README.md:51`. A requirement needs device evidence. |
| D08 | `pizzini/pizzini/Storage.swift:532` | A reset is byte-for-byte identical to a clean install | NOT VERIFIABLE | NOT CHECKED. `pizzini/pizzini/Storage.swift:544` `pizzini/pizzini/Storage.swift:590` `pizzini/pizzini/Storage.swift:618`. The completion predicate concerns key deletion. Physical equivalence was not measured. |

### E. Android

| ID | Source | Claim under review | Verdict | Evidence and scope |
| --- | --- | --- | --- | --- |
| E01 | `docs/ANDROID-APP.md:544` | R8 is off by default | FALSE | VERIFIED. `android/app/build.gradle.kts:69` `android/app/build.gradle.kts:70` `android/app/build.gradle.kts:71` `docs/ANDROID.md:997`. The release build enables both optimizations unless r8 is the string false. |
| E02 | `docs/SECURITY-MODEL.md:297` | Android wraps with AES-GCM and derives the database key via HKDF | TRUE | VERIFIED. `android/app/src/main/kotlin/app/pizzini/android/security/KeyWrapper.kt:60` `android/app/src/main/kotlin/app/pizzini/android/security/DatabaseKey.kt:30`. The Android derivation differs from the Apple database path. |
| E03 | `docs/ANDROID-APP.md:543` | Android hardware coverage remains unmeasured by the project | TRUE | VERIFIED. `android/app/src/main/kotlin/app/pizzini/android/security/KeyWrapper.kt:74` `docs/SECURITY-MODEL.md:300`. The source explicitly leaves hardware verification open. |
| E04 | `android/build-rust.sh:54` | Loopback transport is selected for the host test library | TRUE | VERIFIED. `android/build-rust.sh:57` `android/build-rust.sh:59` `android/build-rust.sh:122`. The Android command uses the separate device features variable. Final binaries were not inspected. |
| E05 | `android/build-rust.sh:22` | Android release selects the unwind profile | TRUE | VERIFIED. `android/build-rust.sh:32` `Cargo.toml:190` `Cargo.toml:192`. The native build script selects android-release. Its linker flags also request 16 KiB alignment at `android/build-rust.sh:120`. |
| E06 | `docs/PLAY-FORMULARE.md:36` | Android requests microphone access for voice messages | TRUE | VERIFIED. `android/app/src/main/AndroidManifest.xml:11` `android/app/src/main/kotlin/app/pizzini/android/ui/VoiceNoteViews.kt:80`. The permission is declared and requested in the recording UI. |
| E07 | `android/app/src/main/AndroidManifest.xml:29` | The app manifest opts out of Android backup | TRUE | VERIFIED. `android/app/src/main/AndroidManifest.xml:30`. The source also references extraction rules. OS and OEM behavior was not tested. |
| E08 | `docs/PLAY-FORMULARE.md:28` | The Play worksheet reports collection, encryption in transit and automatic deletion | TRUE | VERIFIED. `docs/store/play-data-safety.csv:2` `docs/store/play-data-safety.csv:3` `docs/store/play-data-safety.csv:14`. These are proposed answers. Live retention, compliance and store acceptance were not established. |

### F. Public claims

| ID | Source | Claim under review | Verdict | Evidence and scope |
| --- | --- | --- | --- | --- |
| F01 | `docs/store/texts/en.json:7`, `docs/store/texts/en.json:10`, `docs/STORE-LISTING.md:68`, `pizzini/pizzini/FAQView.swift:287`, `android/app/src/main/res/values/strings.xml:156` | The relay never sees who sent a message. | FALSE | VERIFIED. `docs/SECURITY-MODEL.md:245` explicitly warns against assuming unlinkability. `relay/src/main.rs:1672` reads a peer ID for the connection. Omitting a sender field does not establish anonymity. |
| F02 | `web/content.mjs:52` | The app contains no third-party code. | FALSE | VERIFIED. `crypto-core/Cargo.toml:27` includes libsignal. `android/app/build.gradle.kts:137` includes JNA. Neither dependency implies tracking. |
| F03 | `docs/PLAY-FORMULARE.md:46` | Android 0.1.0 lacks voice messages. | FALSE | VERIFIED. `android/app/build.gradle.kts:40` still names 0.1.0. `docs/PLAY-FORMULARE.md:36` lists voice notes, `android/app/src/main/kotlin/app/pizzini/android/ui/VoiceNoteViews.kt:80` requests permission and `android/app/src/main/kotlin/app/pizzini/android/voice/OpusCodec.kt:72` records audio. |
| F04 | `web/content.mjs:238` | The microphone disclosure lists iPhone, iPad and Mac. | PARTLY TRUE | VERIFIED. The list omits Android. See `android/app/src/main/AndroidManifest.xml:11` and `android/app/src/main/kotlin/app/pizzini/android/ui/VoiceNoteViews.kt:80`. |
| F05 | `web/content.mjs:229` | UnifiedPush sends an empty wake-up request. | PARTLY TRUE | VERIFIED. `relay/src/unified_push.rs:59` and `relay/src/unified_push.rs:448` set a fixed four-byte body without chat content. Empty is imprecise. |
| F06 | `docs/store/texts/en.json:7`, `docs/store/texts/en.json:10` | Attachments are never automatically downloaded or previewed. | PARTLY TRUE | VERIFIED. Apple defaults previews to off in `pizzini/pizzini/Models.swift:728` and offers opt-ins in `pizzini/pizzini/FAQView.swift:561`. Incoming bytes arrive automatically in `pizzini/pizzini/Attachments/AttachmentReassembler.swift:281` and `android/app/src/main/kotlin/app/pizzini/android/engine/PizziniEngine.kt:733`. Distinguish receipt from rendering. |
| F07 | `docs/store/texts/en.json:7`, `docs/STORE-LISTING.md:67` | A full audit is in progress. | NOT VERIFIABLE | NOT CHECKED. `web/content.mjs:56` and `web/content.mjs:110` describe an independent audit as planned. The texts may refer to different reviews. No engagement record was checked. |
| F08 | `docs/APP-PRIVACY.md:16` | The peer ID is a hash of the identity. | FALSE | VERIFIED. `docs/PROTOCOL.md:19` and `docs/PROTOCOL.md:68` define the serialized 33-byte public identity key as the peer ID. `relay/src/main.rs:3415` and `relay/src/main.rs:3454` decode it as an identity key. |
| F09 | `web/content.mjs:48`, `docs/APP-PRIVACY.md:16` | Enrollment needs no phone number, email or server login. | PARTLY TRUE | INFERRED. `crypto-core/src/store.rs:1032` generates an identity locally. `client-core/src/card.rs:126` builds a card from key material. `docs/store/play-data-safety.csv:9` declares no account creation. The sampled flow supports the claim. A full enrollment path review was outside this pass. |
| F10 | `web/content.mjs:108` | Contacts can be added by QR code or pasted card. | TRUE | VERIFIED. `android/app/src/main/kotlin/app/pizzini/android/ui/AddContactScreen.kt:70` and `android/app/src/main/kotlin/app/pizzini/android/ui/AddContactScreen.kt:83` handle both inputs. `client-core/src/card.rs:165` validates cards. |
| F11 | `web/content.mjs:48` | No central contact search directory exists. | NOT VERIFIABLE | NOT CHECKED. `client-core/src/card.rs:165` supports direct pairing. The snapshot cannot establish the absence of other deployed services. |
| F12 | `web/content.mjs:49`, `docs/store/texts/en.json:6` | Ordinary relay connections use Tor without a direct fallback. | TRUE | VERIFIED. `client-core/src/connector.rs:67` accepts onion targets and `client-core/src/connector.rs:70` calls Arti. `swift/Sources/PizziniCryptoCore/RelayClient.swift:636` through `swift/Sources/PizziniCryptoCore/RelayClient.swift:649` starts Tor or rejects the target. No packet trace. |
| F13 | `docs/APP-PRIVACY.md:21`, `web/content.mjs:233`, `web/content.mjs:234` | Apple uses separate internet requests for the portal check and public log. | TRUE | VERIFIED. `pizzini/pizzini/CaptivePortalProbe.swift:86` and `pizzini/pizzini/TransparencyLog.swift:532` use `pizzini/pizzini/ClearnetSession.swift:15` with ephemeral storage and cookies disabled. No conclusion about all system traffic. |
| F14 | `web/content.mjs:50`, `android/app/src/main/res/values/strings.xml:209` | The message prekey uses ML-KEM-1024. | TRUE | VERIFIED. `crypto-core/Cargo.toml:27` enables the feature. `crypto-core/src/store.rs:1279` generates that KEM key pair. |
| F15 | `web/content.mjs:50` | Triple Ratchet protects archived traffic against future quantum computers. | NOT VERIFIABLE | NOT CHECKED. A02 and A03 confirm the selected algorithms. Long-term security against future computers cannot be established by a round trip. |
| F16 | `docs/store/texts/en.json:7` | Identity certificates use classical and ML-DSA-65 signatures. | TRUE | VERIFIED. `crypto-core/src/pq.rs:11` selects ML-DSA-65. `crypto-core/src/pq.rs:180` checks both signatures in the certificate verifier. Scope is certificates presented to that verifier. |
| F17 | `docs/APP-PRIVACY.md:18`, `web/content.mjs:109` | Only the intended people can read conversation contents. | PARTLY TRUE | INFERRED. `crypto-core/src/store.rs:3481` uses sealed encryption. `client-core/src/messenger/groups.rs:800` supports groups and `docs/PROTOCOL.md:75` describes multiple devices. Recipient devices and group membership matter. |
| F18 | `web/content.mjs:221`, `docs/APP-PRIVACY.md:17` | Relays process account and device identifiers and delivery metadata. | TRUE | VERIFIED. `relay/src/main.rs:1672` and `relay/src/main.rs:1676` read the connection identifiers. `client-core/src/wire.rs:615` reads a destination. `docs/SECURITY-MODEL.md:241` lists timing and size. |
| F19 | `web/content.mjs:222`, `docs/APP-PRIVACY.md:17` | Queued messages have a maximum seven-day lifetime. | TRUE | VERIFIED. `relay/src/main.rs:501` sets the cap, `relay/src/main.rs:2578` clamps the lifetime and `relay/src/pending_store.rs:501` filters expired entries. This concerns logical expiry. |
| F20 | `web/content.mjs:222` | Offline relay storage adds encryption. | TRUE | VERIFIED. `relay/src/pending_store.rs:546` encrypts the serialized queue and `relay/src/pending_store.rs:261` decrypts it on load. Deployment key custody was outside scope. |
| F21 | `web/content.mjs:228`, `pizzini/pizzini/FAQView.swift:334` | The APNs alert is a fixed generic message. | TRUE | VERIFIED. `relay/src/apns.rs:168` defines the generic text. `relay/src/apns.rs:318` uses the builder, and `relay/src/apns.rs:450` checks the expected body in test code. |
| F22 | `docs/APP-PRIVACY.md:19` | APNs tokens are stored encrypted and can be deregistered. | TRUE | VERIFIED. `relay/src/main.rs:1978` inserts a token, `relay/src/push_token_store.rs:374` encrypts the store and `relay/src/main.rs:2080` handles removal. Successful delivery of removal requests was not measured. |
| F23 | `web/content.mjs:223`, `web/content.mjs:257` | Push registration retention is 30 days from refresh. | TRUE | VERIFIED. `relay/src/push_token_store.rs:71` sets the age, `relay/src/push_token_store.rs:228` purges on load and `relay/src/push_token_store.rs:321` filters stale entries. Exact deletion time on a running host was not checked. |
| F24 | `docs/PLAY-FORMULARE.md:28`, `docs/APP-PRIVACY.md:35` | Store paperwork declares user and device identifiers for app functionality. | TRUE | VERIFIED. `docs/APP-PRIVACY.md:36` lists the APNs token. `docs/store/play-data-safety.csv:26`, `docs/store/play-data-safety.csv:61`, `docs/store/play-data-safety.csv:105` and `docs/store/play-data-safety.csv:770` select the categories and purpose. This checks local paperwork. |
| F25 | `docs/PLAY-FORMULARE.md:33`, `docs/PLAY-FORMULARE.md:34` | The source manifest omits advertising ID and broad media permissions and the chat uses system pickers. | TRUE | VERIFIED. `android/app/src/main/AndroidManifest.xml:7` through `android/app/src/main/AndroidManifest.xml:14` list the requested permissions. `android/app/src/main/kotlin/app/pizzini/android/ui/ChatScreen.kt:151` and `android/app/src/main/kotlin/app/pizzini/android/ui/ChatScreen.kt:152` use OpenDocument. The merged artifact remains unverified. |
| F26 | `docs/PLAY-FORMULARE.md:35` | Two services declare special-use foreground operation. | TRUE | VERIFIED. `android/app/src/main/AndroidManifest.xml:53` and `android/app/src/main/AndroidManifest.xml:84` set the service type. |
| F27 | `docs/PLAY-FORMULARE.md:35` | A push wake runs a bounded synchronization pass. | TRUE | VERIFIED. `android/app/src/main/kotlin/app/pizzini/android/service/WakeSync.kt:44` and `android/app/src/main/kotlin/app/pizzini/android/service/WakeSync.kt:75` set a 110-second sync timeout. `android/app/src/main/kotlin/app/pizzini/android/service/WakeSyncService.kt:42` permits another pass on another wake. |
| F28 | `android/app/src/main/kotlin/app/pizzini/android/ui/Faq.kt:31`, `android/app/src/main/res/values/strings.xml:310` | The activity and common dialogs request secure windows. | TRUE | VERIFIED. `android/app/src/main/kotlin/app/pizzini/android/MainActivity.kt:19` sets FLAG_SECURE. `android/app/src/main/kotlin/app/pizzini/android/ui/Common.kt:79` and `android/app/src/main/kotlin/app/pizzini/android/ui/Common.kt:115` set SecureOn. Device capture behavior was not measured. |
| F29 | `android/app/src/main/kotlin/app/pizzini/android/ui/Faq.kt:34`, `android/app/src/main/res/values/strings.xml:546` | A five-minute recording limit keeps a draft unless the user cancels. | TRUE | VERIFIED. `android/app/src/main/kotlin/app/pizzini/android/voice/VoiceNoteMachine.kt:16` sets the limit. `android/app/src/main/kotlin/app/pizzini/android/voice/VoiceNoteMachine.kt:73` selects the stop action. |
| F30 | `android/app/src/main/res/values/strings.xml:7` | Received Android attachments are saved encrypted. | TRUE | VERIFIED. `android/app/src/main/kotlin/app/pizzini/android/engine/PizziniEngine.kt:733` saves a retained row. `android/app/src/main/kotlin/app/pizzini/android/storage/DatabaseAppStorage.kt:61` forwards to file storage. `android/app/src/main/kotlin/app/pizzini/android/storage/SealedFileStorage.kt:219` seals the blob. |
| F31 | `docs/store/texts/en.json:7` | The message database uses encryption. | TRUE | VERIFIED. `storage-core/src/db.rs:63` receives a 32-byte key and `storage-core/src/db.rs:72` applies it to the database through the SQLCipher API. Files on a running device were not examined. |
| F32 | `docs/store/texts/en.json:7`, `docs/store/texts/en.json:10` | The database key is protected by secure hardware. | PARTLY TRUE | INFERRED. `pizzini/pizzini/DBKey.swift:317` requests a Secure Enclave key. `android/app/src/main/kotlin/app/pizzini/android/security/KeyWrapper.kt:74` through `android/app/src/main/kotlin/app/pizzini/android/security/KeyWrapper.kt:84` select among Keystore options. Hardware backing across device models was not demonstrated. |
| F33 | `docs/store/texts/en.json:7`, `android/app/src/main/res/values/strings.xml:448` | Entering a duress passcode cryptographically erases all app data. | PARTLY TRUE | INFERRED. `pizzini/pizzini/LockOverlayView.swift:210` triggers `pizzini/pizzini/ChatStore.swift:4303`. `android/app/src/main/kotlin/app/pizzini/android/lock/DuressWipe.kt:52` attempts key destruction and `android/app/src/main/kotlin/app/pizzini/android/lock/DuressWipe.kt:55` handles incomplete deletion. No device erase was observed. |
| F34 | `web/content.mjs:113`, `android/app/src/main/res/values/strings.xml:481` | Transfers use a QR code and six-digit comparison. | TRUE | VERIFIED. `client-core/src/backup/transfer/qr.rs:127` creates a payload. `client-core/src/backup/transfer/noise.rs:293` formats the number. `client-core/src/backup/transfer/channel.rs:64` exposes it. |
| F35 | `web/content.mjs:245`, `android/app/src/main/res/values/strings.xml:481` | Backup files are encrypted and support recovery with a key. | TRUE | VERIFIED. `client-core/src/backup/file.rs:115` encrypts chunks, `client-core/src/backup/file.rs:283` writes sealed records and `client-core/src/backup/file.rs:372` accepts a recovery key. |
| F36 | `docs/store/texts/en.json:7`, `docs/store/texts/en.json:10` | Direct and group chats support text and files. | TRUE | VERIFIED. `client-core/src/messenger.rs:817` and `client-core/src/messenger/groups.rs:800` implement text. `client-core/src/messenger/files.rs:40` and `client-core/src/messenger/files.rs:42` handle both file scopes. |
| F37 | `docs/store/texts/en.json:7`, `docs/store/texts/en.json:10` | Users can reply, edit, request deletion and react. | TRUE | VERIFIED. See `client-core/src/messenger/message_actions.rs:162`, `client-core/src/messenger/message_actions.rs:198`, `client-core/src/messenger/message_actions.rs:209` and `client-core/src/messenger/message_actions.rs:218`. Remote deletion on every device was not verified. |
| F38 | `docs/store/texts/en.json:7` | Read receipts can be configured per direct chat. | TRUE | VERIFIED. `client-core/src/messenger/message_actions.rs:53` takes a peer and a mode. `client-core/src/messenger/message_actions.rs:268` handles marking messages read. |
| F39 | `docs/store/texts/en.json:7` | The workspace uses AGPL version 3. | TRUE | VERIFIED. `Cargo.toml:19` specifies AGPL-3.0-or-later and `crypto-core/Cargo.toml:6` inherits it. This statement concerns workspace licensing. |
| F40 | `web/content.mjs:53`, `docs/store/texts/en.json:7` | All released relay programs are reproducible and publicly logged. | NOT VERIFIABLE | NOT CHECKED. `docs/VERIFYING.md:78` describes the procedure. No independent rebuild, binary comparison or release census was performed in this check. |
| F41 | `docs/store/texts/en.json:7` | The Apple client verifies both transparency signatures. | TRUE | VERIFIED. `pizzini/pizzini/TransparencyLog.swift:165` checks the classical signature and `pizzini/pizzini/TransparencyLog.swift:171` invokes the post-quantum verifier. Independent local verification is recorded under C03. |
| F42 | `docs/STORE-LISTING.md:63` | The store text set contains 24 languages and one shared app name. | TRUE | VERIFIED. Local JSON parsing found 24 files in `docs/store/texts/`, one name and all nine English reference fields populated in each. See `docs/store/texts/en.json:2` and `docs/store/texts/en.json:10`. Translation quality and review history were not checked. |
| F43 | `docs/APP-PRIVACY.md:20`, `docs/PLAY-FORMULARE.md:25`, `web/content.mjs:216` | The app has no analytics, advertising, tracking or crash reporting. | NOT VERIFIABLE | NOT CHECKED. `android/app/src/main/AndroidManifest.xml:7` and `android/app/build.gradle.kts:135` describe part of the build. They do not establish all transitive behavior or runtime network activity. |
| F44 | `docs/APP-PRIVACY.md:22`, `web/content.mjs:116` | Users pay once with no in-app purchases or subscriptions. | NOT VERIFIABLE | NOT CHECKED. `docs/STORE-LISTING.md:11`, `docs/STORE-LISTING.md:12` and `Marketing/appstore/einreichung.json:188` agree on the commercial model. Actual store settings were outside scope. |
| F45 | `web/content.mjs:219`, `web/content.mjs:224`, `web/content.mjs:252` | The fleet runs on one German server and operational logs expire within 14 days. | NOT VERIFIABLE | NOT CHECKED. `web/content.mjs:257` and `web/content.mjs:258` state a policy. Live topology, provider configuration and retention history were not inspected. |
| F46 | `docs/STORE-LISTING.md:69`, `docs/store/texts/en.json:7` | Pizzini does not provide a compliance archive. | PARTLY TRUE | INFERRED. `relay/src/main.rs:501` bounds queue lifetime. `client-core/src/backup/file.rs:283` allows a user-created encrypted copy. Distinguish lack of a managed archive from absence of retained copies. |
| F47 | `web/content.mjs:115` | Uninstalling the app removes all local messages, contacts and keys. | NOT VERIFIABLE | NOT CHECKED. `pizzini/pizzini/ChatStore.swift:4303` describes an explicit wipe, which does not establish OS uninstall behavior. No uninstall and reinstall cycle was tested. |
| F48 | `docs/store/texts/en.json:7`, `docs/store/texts/en.json:10` | Attachment handling eliminates all risk from files received without interaction. | NOT VERIFIABLE | NOT CHECKED. `pizzini/pizzini/Models.swift:728` establishes a preview default only. `client-core/src/messenger/files.rs:156` still processes the transfer format. The absolute assurance is unsupported by this review. |

## 5. Verified OK and supporting checks

### A. Protocol and cryptography

**VERIFIED** The two KEM references describe different handshakes. The message prekey selection is explicit in `crypto-core/src/store.rs:1279`. The app imports the relay primitive in `relay-channel/src/lib.rs:57`. The same distinction appears in `docs/SECURITY-MODEL.md:61`, `docs/SECURITY-MODEL.md:207`, `web/src/text.mjs:74` and `web/src/text.mjs:285`. The reference at `web/src/text.mjs:75` is in the Signal column. The English, German and French store descriptions refer to message exchange in `docs/store/texts/en.json:7`, `docs/store/texts/de.json:7` and `docs/store/texts/fr.json:7`. No layer mix-up was established in those passages.

**VERIFIED** The local libsignal checkout matched `Cargo.lock:3046` at revision `b248c7c0fff748b3a105cdd224e9205144996b6c`. Within that external revision, `rust/protocol/src/kem.rs:226` maps MLKEM1024 to 0x0A, `rust/protocol/src/kem/mlkem1024.rs:7` imports the implementation and `rust/protocol/src/ratchet.rs:87` and `rust/protocol/src/ratchet.rs:150` set SPQR V1 as the minimum in both initializers. The SPQR source pin is at `Cargo.lock:4986`. These observations apply to that dependency checkout only.

**VERIFIED** The PQXDH tests assert a prekey message and recovered plaintext at `crypto-core/tests/pqxdh.rs:124` and `crypto-core/tests/pqxdh.rs:145`, followed by the separate conversation test at `crypto-core/tests/pqxdh.rs:284`. Local ML-DSA comparisons check matching encoded keys and signatures and verification by a different implementation at `crypto-core/tests/pq_differential.rs:38`, `crypto-core/tests/pq_differential.rs:55` and `crypto-core/tests/pq_differential.rs:71`. The safety-number test changes each fingerprint and swaps their associations at `crypto-core/src/pq.rs:379`. These tests passed. They establish the sampled outputs and predicates, without proving the algorithm or the UI verification flow.

**VERIFIED** The channel test checks both an opened record and a shared binding at `relay-channel/src/lib.rs:839`. The Rust test checks committed Swift-produced bytes at `client-core/tests/relay_channel_vectors.rs:106`. Session setup calls the PQ check at `crypto-core/src/store.rs:1342` before the libsignal call at `crypto-core/src/store.rs:1384`. Two independent device-list signature inputs appear at `device-list/src/lib.rs:206` and `device-list/src/lib.rs:210`. The local linked-device test at `crypto-core/tests/linked_devices.rs:57` passed. This covers selected transitions only.

### B. Client core, storage and bindings

**VERIFIED** The SQLCipher amalgamation version is at `swift/Sources/PizziniSQLCipher/pizzini_sqlcipher.c:107096`. Its locally computed SHA-256 matched `swift/Sources/PizziniSQLCipher/pizzini_sqlcipher.c.sha256:1`. The patch selects the codec, CommonCrypto provider and optional shim at `third_party/libsqlite3-sys/build.rs:86` through `third_party/libsqlite3-sys/build.rs:93`. Rust installs the callbacks at `storage-core/src/shim.rs:202` and supplies the database key at `storage-core/src/db.rs:72`. Local tests with the shim enabled covered a fixture produced by the Android path, historical iOS databases and migrations at `storage-core/tests/android_path.rs:14`, `storage-core/tests/ios_fixtures.rs:13` and `storage-core/tests/ios_fixtures.rs:177`. Fixture agreement does not authenticate the upstream source or a store binary.

**VERIFIED** Backup tests compare derived set and file keys at `client-core/tests/backup_vectors.rs:153` and both handshake messages and displayed numbers at `client-core/tests/backup_vectors.rs:504`. The rollback suite includes commit timing and reset cases at `storage-core/tests/rollback.rs:235` and `storage-core/tests/rollback.rs:326`. The Rust-side binding tests include two-way messaging at `ffi-uniffi/tests/api.rs:31`. All selected tests passed. A Kotlin process loading the release library and real counter hardware were outside these tests.

### C. Relay, release integrity and operations

**VERIFIED** I parsed all nine records in `transparency-log.ndjson:1` through `transparency-log.ndjson:9`. For each I serialized the entry as compact JSON with sorted keys, appended one LF and the signed timestamp with no trailing newline, then used OpenSSL 4.1.0 to verify both signatures with the versioned public keys. The SLH-DSA verification used the context at `scripts/verify-transparency-log.sh:26` and `scripts/verify-transparency-log.sh:57`. An initial check of the first SLH-DSA signature without that context failed. Repeating the check with the specified context verified all 18 signatures. The public key encodings also matched the Swift constants at `pizzini/pizzini/TransparencyLog.swift:246` and `pizzini/pizzini/TransparencyLog.swift:253`. This checks internal consistency. Independent trust in those keys and provenance of running code remain separate questions.

**VERIFIED** The relay queue and push registry round-trip tests at `relay/src/pending_store.rs:693` and `relay/src/push_token_store.rs:487` passed, as did status serialization at `relay/src/main.rs:4177`. The release command uses frozen inputs at `scripts/build-relay-release.sh:309`. Source service units request restricted privileges, a protected filesystem and private temporary directories at `scripts/deploy/pizzini-relay@.service:27` and `scripts/deploy/pizzini-review-contact.service:27`. The review contact is a separate binary with an echo function at `tools/review-contact/src/bot.rs:113` and a state filter at `tools/review-contact/src/node.rs:86`. Its documented persistent state includes sessions, contacts and activity at `docs/REVIEW-CONTACT.md:108`. It processes what is sent to that contact. No deployed service was inspected.

**VERIFIED** A local parse of `Cargo.lock:1` counted 646 packages, including 631 registry entries with a 64-digit hexadecimal checksum field and five git entries. ML-DSA, ML-KEM, SLH-DSA and UniFFI resolve at `Cargo.lock:2871`, `Cargo.lock:2886`, `Cargo.lock:4890` and `Cargo.lock:6686`. The SLH-DSA wrapper is pinned to 0.2.0-rc.5 at `crypto-core/Cargo.toml:70`. That is a prerelease identifier. No maturity conclusion follows from its name. The local sysinfo replacement is declared at `Cargo.toml:13` and exposes memory reporting at `third_party/sysinfo/src/lib.rs:45`. Checksums were counted without re-fetching packages.

**VERIFIED** Of 37 workflow action references matched by a line scan, 33 had a full hexadecimal revision and four used the checkout v4 tag at `.github/workflows/ci.yml:26`, `.github/workflows/ci.yml:75`, `.github/workflows/ci.yml:179` and `.github/workflows/ci.yml:212`. The Mac app job targets macOS at `.github/workflows/ci.yml:317`. The Swift package command allows a nonzero result at `.github/workflows/ci.yml:244`. The separate iOS simulator checklist is at `RELEASE-CHECKLIST.md:120`. **INFERRED** A green workflow alone cannot attest that all three suites ran successfully. Record separate results for each platform and use a consistent action pin policy.

### D. iOS and macOS

**VERIFIED** The Swift path selects the OS 26 wrap at `pizzini/pizzini/DBKey.swift:243`. The envelope size fields at `pizzini/pizzini/DBKeyHybridWrap.swift:71` through `pizzini/pizzini/DBKeyHybridWrap.swift:75` total 1,700 bytes, including 65 bytes for the ephemeral key and 1,568 for the KEM ciphertext. The app creates an enclave key at `pizzini/pizzini/DBKeyHybridWrap.swift:309`. Physical key generation, availability and access policy need hardware tests. The duress path calls the reset routine at `pizzini/pizzini/ChatStore.swift:4303` and combines two deletion results at `pizzini/pizzini/Storage.swift:590`.

**VERIFIED** The iOS app requests push and app-group access at `pizzini/pizzini/pizzini.entitlements:5`. The Mac sandbox additionally declares outbound and inbound networking, microphone access and user-selected files at `pizzini/pizzini/pizzini-macOS.entitlements:9` through `pizzini/pizzini/pizzini-macOS.entitlements:32`. The extensions share the app group at `pizzini/pizziniNotificationService/pizziniNotificationService.entitlements:5` and `pizzini/pizziniNotificationService/pizziniNotificationService-macOS.entitlements:11`. Hardened runtime appears at `pizzini/pizzini.xcodeproj/project.pbxproj:593`. The source manifests declare tracking false at `pizzini/pizzini/PrivacyInfo.xcprivacy:68` and `pizzini/pizziniNotificationService/PrivacyInfo.xcprivacy:18`. The app declares user and device identifiers at `pizzini/pizzini/PrivacyInfo.xcprivacy:45` and `pizzini/pizzini/PrivacyInfo.xcprivacy:57`. The generic APNs text at `relay/src/apns.rs:168` is localized by the extension at `pizzini/pizziniNotificationService/NotificationService.swift:35`. No final signed entitlement dump or OS notification trace was examined.

### E. Android

**VERIFIED** The release defaults come directly from `android/app/build.gradle.kts:69` through `android/app/build.gradle.kts:71`. The workflow requests strict dependency verification and release assembly at `.github/workflows/android.yml:61`. An XML count of `android/gradle/verification-metadata.xml:7` produced 443 components, 745 artifacts and 745 SHA-256 elements. Metadata verification is enabled and signature verification disabled at `android/gradle/verification-metadata.xml:4` and `android/gradle/verification-metadata.xml:5`. Counts alone do not authenticate the checksums' origin.

**VERIFIED** The key specification requests GCM at `android/app/src/main/kotlin/app/pizzini/android/security/KeyWrapper.kt:60`. The candidate list at `android/app/src/main/kotlin/app/pizzini/android/security/KeyWrapper.kt:74` distinguishes hardware and unlock requirements. The database derivation at `android/app/src/main/kotlin/app/pizzini/android/security/DatabaseKey.kt:30` uses HKDF. The notification implementation requests secret visibility at `android/app/src/main/kotlin/app/pizzini/android/service/Notifications.kt:41`. Android platform enforcement and release APK behavior were not observed.

### F. Product and privacy copy

**VERIFIED** The English, German and French store sources repeat the same absolute sender and file-handling language at `docs/store/texts/en.json:7`, `docs/store/texts/de.json:7` and `docs/store/texts/fr.json:7`. Those three versions share the discrepancy with the technical model. The website itself lists the connection identifier and routing metadata at `web/content.mjs:221`. Its Caddy source declares a self-hosted content policy at `web/pizzini.caddy:25`. Only configuration text was checked.

**INFERRED** Suggested public wording based on F01, F06, F18 and D01 follows. “Messages are encrypted end to end. A relay sees the identifier used for a connection, the destination, timing and message size. It can associate a sender with a destination. Incoming files may be received and assembled automatically. On Apple devices, previews are off by default and attachment files are stored separately from the encrypted message database.”

## 6. Acknowledged by the project, accurately stated

**VERIFIED** These are documented boundaries consistent with the reviewed material. Live deployment assertions remain unconfirmed.

- One operator and one host are described for three onion services. Process redundancy is the stated scope (`docs/SECURITY-MODEL.md:19`).
- First use without a previously pinned fingerprint has a different trust model (`docs/SECURITY-MODEL.md:397`, `pizzini/pizzini/ContactCard.swift:38`).
- Protections depend on both builds, the state already exchanged and the group version (`docs/SECURITY-MODEL.md:399`, `docs/SECURITY-MODEL.md:405`).
- Removing a device cannot recall material already synchronized to it (`docs/SECURITY-MODEL.md:402`).
- Legacy channel compatibility and relays without a pin are explicitly described (`docs/PROTOCOL.md:792`, `docs/PROTOCOL.md:812`).
- Tor and the outer sealed sender layer are described as classical. Traffic analysis is excluded (`docs/SECURITY-MODEL.md:410`, `docs/SECURITY-MODEL.md:414`).
- The public log exposes a direct fetch to the host. A signed digest proves historical signing and has no revocation guarantee (`docs/SECURITY-MODEL.md:374` through `docs/SECURITY-MODEL.md:380`).
- Restoring the database and its external counter together is outside the stated rollback guarantee (`docs/SECURITY-MODEL.md:417`).
- Device measurements remain outstanding for the hybrid enclave and Android hardware paths (`docs/SECURITY-MODEL.md:289`, `docs/SECURITY-MODEL.md:300`).
- App Attest is deliberately omitted. The project discusses distribution and privacy consequences at `docs/APP-ATTEST.md:16` and `docs/APP-ATTEST.md:21`.

## 7. Not checked

| Stage | Limits and reasons |
| --- | --- |
| A | **NOT CHECKED** Complete protocol proofs, every tag and encoded size, every transition across mixed versions, all group and device state changes, or cryptanalysis. Only the pinned libsignal files identified above were sampled. Arti, libcrux, SPQR internals, RustCrypto and SQLCipher internals did not receive implementation reviews. |
| B | **NOT CHECKED** Exhaustive unsafe and FFI soundness, memory lifetimes, zeroization, concurrency, every persistence path and rollback under actual hardware. The line inventory is a reading aid. Selected host tests used software state. |
| C | **NOT CHECKED** Production traffic, live relay configuration, actual log retention, operator key custody, registry identity, advisories, licensing conclusions, independent builds, release hashes and CI history. No private keys were accessed. No live service was queried for evidence. |
| D | **NOT CHECKED** Signed iPhone, iPad and Mac builds, enclave key migration, real push delivery, device lock and screenshot behavior, keyboard, clipboard, extension state, Lockdown Mode, OS traces and forensic equivalence after erasure. No signed device matrix was available in this run. |
| E | **NOT CHECKED** Runtime StrongBox, TEE and unlock policies, Android OEM backup behavior, merged release manifest, minified APK or AAB contents, distributor choice in practice, real notification visibility, native library loading and page alignment on hardware. |
| F | **NOT CHECKED** Actual App Store and Play submissions, legal classification, policy compliance, external audit engagement, every translation and comparative sentence, live website headers or third-party traffic. The review used the pinned repository and the locally cached dependency. The no-live-service constraint precluded external research. |
| All | **NOT CHECKED** Full adversarial vulnerability discovery, exploit development, production testing and a complete dynamic application audit. This report addresses documented controls, observable defaults, existing local tests and accuracy of claims. It does not certify safety or exhaust the requested scope. |

### Coverage of the twelve scenarios

**INFERRED** This matrix relates each scenario to the relevant assurance boundary. The last column is **NOT CHECKED**. It records work still needed for a device or independent review.

| Scenario | Evidence and applicable boundary | Open validation |
| --- | --- | --- |
| 1. Operator and metadata | F01, F18 and A01 distinguish content from connection identifiers. | Operational retention and access controls |
| 2. Relay and message integrity | A02, A05 and C04 cover message setup and the limits of signed digests. | Complete end-to-end authentication review |
| 3. First contact | A06 and A15 cover continuity and fingerprint comparison after exchange. | Mixed-client trust UI and recovery |
| 4. Recorded traffic | A02 to A04 and D02 cover three separate layers. Tor remains outside that claim. | Independent cryptographic evaluation |
| 5. Groups and linked devices | A07, A08 and A13 distinguish device authorization, group version and already shared state. | Real group lifecycle across versions |
| 6. Device custody | B04, D01, D02, E02 and F33 distinguish files, database and reset. | Before and after first unlock on physical devices |
| 7. Incoming content | F06 and F48 distinguish byte receipt from preview. | UI consent checks across supported file types |
| 8. Local transfer | B03 and F34 cover recorded handshake bytes and number comparison. | Two-device confirmation and cancellation |
| 9. Push delivery | F05, F21 and F22 distinguish content-free wake-ups from metadata. | Distributor privacy and lock-screen behavior |
| 10. Release trust | C03 to C05 and C10 establish signed entries and source pins. | Independent build and key governance |
| 11. Custom relay | `pizzini/pizzini/ChatStore.swift:286` emits an empty host. `docs/PROTOCOL.md:792` describes unpinned relays. | Actual custom-relay onboarding and disclosures |
| 12. Post-reset privacy | D08 and F33 distinguish app reset from a forensic assurance. | Independent device-lifecycle evaluation |

## 8. Signal comparison

**NOT CHECKED** No external record was accessed. The Signal column identifies what the repository attributes to external sources. These references are leads for later verification, with no present-day claims about Signal implied. The pinned libsignal dependency is evidence about the code Pizzini selected. It cannot establish what Signal currently ships.

| Area | Pizzini | Signal, external and unverified |
| --- | --- | --- |
| Message confidentiality | **VERIFIED** A02 and A03 cover ML-KEM-1024 prekeys and SPQR V1 initialization. | **NOT CHECKED** The website cites [Signal's SPQR article](https://signal.org/blog/spqr/) at `web/src/text.mjs:16` and describes PQXDH and SPQR at `web/src/text.mjs:75`. Exact deployed parameter sets remain open. |
| Identity and verification | **VERIFIED** F16, A15 and `docs/SECURITY-MODEL.md:397` distinguish signatures, comparison and first use. | **NOT CHECKED** The site references the [PQXDH specification](https://signal.org/docs/specifications/pqxdh/) at `web/src/text.mjs:37`. No current safety-number coverage was established. |
| Sealed sender | **VERIFIED** The sender wrapper calls libsignal at `crypto-core/src/store.rs:3481`. The operator caveat is F01. | **NOT CHECKED** No deployed outer-layer or service-metadata comparison. |
| Registration and discovery | **VERIFIED** The reviewed path uses cards and public keys, F09 and F10. | **NOT CHECKED** The registration comparison at `web/src/text.mjs:83` cites [Signal's usernames article](https://signal.org/blog/phone-number-privacy-usernames/). Current registration and discovery remain open. |
| Transport and operator trust | **VERIFIED** F12 and F18 cover onion routing and visible metadata. F45 is the project's deployment account. | **NOT CHECKED** The provider comparison appears at `web/src/text.mjs:107`. No independent operator or routing assessment. |
| Multiple devices | **VERIFIED** A07 and A13 cover signed lists and device IDs. | **NOT CHECKED** `docs/ROADMAP.md:123` identifies Sesame as inspiration. Protocol equivalence is unproven. |
| Groups | **VERIFIED** A08 and the exercised three-member flow at `crypto-core/tests/group_cipher.rs:38`. | **NOT CHECKED** No independent group privacy or permissions comparison. |
| Backup and transfer | **VERIFIED** B01 to B03 and F34. | **NOT CHECKED** `docs/ROADMAP.md:70` names encrypted backups as a reference. Current format and availability remain open. |
| Local encryption | **VERIFIED** B04, D01 to D03 and E02. | **NOT CHECKED** No supported platform comparison. |
| Duress | **VERIFIED** F33 records the reset paths. Outcomes require hardware. | **NOT CHECKED** Feature presence or absence was not established. |
| Build transparency | **VERIFIED** C03 and C10 concern the relay log. C05 remains open. | **NOT CHECKED** The Android build reference in `docs/ROADMAP.md:70` was not independently verified. |
| Audit history | **VERIFIED** `docs/SECURITY-MODEL.md:23` records the project's own status. F07 remains open. | **NOT CHECKED** No comparative audit-history claim is justified by this snapshot. |

**INFERRED** The slogan at `README.md:3` and comparison at `README.md:9` require a defined measure of privacy. Replace the ranking with the concrete differences in F09, F12 and F18. Treat the dates and competing-product statements in `docs/ROADMAP.md:19` and `docs/ROADMAP.md:70` through `docs/ROADMAP.md:76` as historical references. These cover Signal, bitchat, SimpleX, Briar, Threema, Molly and Session. The website additionally compares WhatsApp, Threema Work, Wire and Element at `web/src/text.mjs:44` through `web/src/text.mjs:119`. Distinguish an unavailable source from an absent product feature. The broad hybrid claim at `web/src/text.mjs:62` needs the qualifications in A08, D02 and `docs/SECURITY-MODEL.md:414`.

## 9. Retest plan

**INFERRED** No finding in this scoped review was assigned High or Critical. These validation steps address the reported discrepancies. The absence of such ratings provides no general security assurance.

1. **Correct identity and metadata descriptions first.** Review the same contact shared twice, the relay data inventory, all FAQ variants and all store languages together. Accept only if the stable public key, destination and connection metadata are explicit. Reconcile retention statements with the two passing persistence tests.
2. **Separate receipt, preview and storage.** On clean Apple and Android profiles, receive an ordinary image and document, compare default UI behavior to opt-in preview, confirm storage classes and test ordinary reset. State separately what the app removes, what resides outside the database and what an exported backup retains.
3. **Record device evidence.** Test an older supported Apple OS and OS 26 or later, a provisioned Mac, a StrongBox device and a TEE-only device. Cover migration, locked and unlocked operation, counter persistence, notification visibility, screen capture, permission denial, interruption and recovery. Use synthetic data and a controlled local setup.
4. **Exercise interoperability.** Compare current Apple and Android clients for contact comparison, a linked device, a group, an encrypted backup and a transfer. Record both clients' displayed comparison numbers and cancellation outcomes. Preserve test vectors in both directions. For future quality testing, prioritize round-trip properties for the documented bundle, device-list, file-header and relay-record formats.
5. **Record release evidence.** Rebuild the same relay twice in independent controlled environments. Verify the signed record for the exact release, compare the selected toolchain and source manifest, record effective R8 settings and run the minified release smoke tests. Archive the iOS, Mac, Android and Swift package results separately.
6. **Reconcile publications.** Compare permission prompts, third-party library categories, audit status and push terminology with the final store and website drafts. Require an engagement record before making an external-audit status claim. Repeat the evidence mapping whenever the protocol or supported platforms change.

## 10. Appendix

### Numbered claim index

**VERIFIED** Section 4 contains the complete numbered register used for this review. Each range below points to the source, verdict and evidence in that table. The index covers the sampled claims only.

| Stage | IDs | Scope |
| --- | --- | --- |
| A | A01 to A15 | Protocol and cryptography |
| B | B01 to B10 | Client core and storage |
| C | C01 to C10 | Relay and operations |
| D | D01 to D08 | iOS and macOS |
| E | E01 to E08 | Android |
| F | F01 to F48 | Public claims |

### Test register

**VERIFIED** Local debug test executions by Cargo target. Each row is one invocation of a test executable. The second storage library row used the cc-shim feature. The final two unit test executables used name filters. Other targets were outside this test run. The ignored channel timing benchmark is at `relay-channel/src/lib.rs:847`. Ignored network tests such as `client-core/tests/production_channel.rs:23` were outside the selected targets.

| Test executable | Passed | Failed | Ignored | Filtered |
| --- | ---: | ---: | ---: | ---: |
| pizzini_device_list | 0 | 0 | 0 | 0 |
| pizzini_relay_channel | 17 | 0 | 1 | 0 |
| pizzini_storage | 1 | 0 | 0 | 0 |
| group_cipher | 7 | 0 | 0 | 0 |
| linked_devices | 10 | 0 | 0 | 0 |
| pqxdh | 2 | 0 | 0 | 0 |
| actions_vectors | 2 | 0 | 0 | 0 |
| backup_vectors | 11 | 0 | 0 | 0 |
| client_vectors | 2 | 0 | 0 | 0 |
| devices_vectors | 1 | 0 | 0 | 0 |
| relay_channel_vectors | 2 | 0 | 0 | 0 |
| pizzini_storage | 5 | 0 | 0 | 0 |
| android_path | 1 | 0 | 0 | 0 |
| devices | 2 | 0 | 0 | 0 |
| ios_fixtures | 11 | 0 | 0 | 0 |
| rollback | 15 | 0 | 0 | 0 |
| device_keys | 13 | 0 | 0 | 0 |
| pq_differential | 5 | 0 | 0 | 0 |
| sealed_sender | 3 | 0 | 0 | 0 |
| api | 10 | 0 | 0 | 0 |
| pizzini_crypto_core | 2 | 0 | 0 | 141 |
| pizzini_relay | 3 | 0 | 0 | 187 |

**VERIFIED** Commands used in the isolated test copy, with the compiler specified by `rust-toolchain.toml:14`.

```sh
export CARGO_NET_OFFLINE=true
unset PIZZINI_RECORD_VECTORS
cargo test --frozen -p pizzini-relay-channel -p pizzini-device-list -p pizzini-storage --lib
cargo test --frozen -p pizzini-crypto-core --test pqxdh --test group_cipher --test linked_devices
cargo test --frozen -p pizzini-client-core --test backup_vectors --test relay_channel_vectors --test actions_vectors --test client_vectors --test devices_vectors
cargo test --frozen -p pizzini-storage --features cc-shim --lib --test android_path --test ios_fixtures --test rollback --test devices
cargo test --frozen -p pizzini-crypto-core --test sealed_sender --test device_keys --test pq_differential
cargo test --frozen -p pizzini-ffi --test api
cargo test --frozen -p pizzini-crypto-core --lib -- bundle_length_matches_a_real_bundle safety_number_v2_is_symmetric_and_binds_both_fingerprints
cargo test --frozen -p pizzini-relay --bin pizzini-relay -- round_trip_persist_and_reload status_response_encoding_is_stable
```

### Selected format cross-checks

**VERIFIED** Local arithmetic from declared field lengths. These checks cover base formats and constants. They do not prove that every parser or every supported version enforces the same constraints.

| Item | Derivation | Locations |
| --- | --- | --- |
| Base bundle | 10 fixed header bytes + 39 one-time prekey bytes + 105 signed prekey bytes + 1,643 KEM bytes + 70 bytes for the two final keys = 1,867. The device proof adds 66. | `docs/PROTOCOL.md:146`, `crypto-core/src/store.rs:5057`, `crypto-core/src/store.rs:322` |
| Identity certificate | 1 + 33 + 1,952 + 8 = 1,994. Adding 2 + 64 + 2 + 3,309 gives 5,371. | `docs/PROTOCOL.md:1292`, `crypto-core/src/pq.rs:38`, `relay/src/pq_verify.rs:20` |
| Channel pin and handshake | 1 + 32 + 1,184 = 1,217. The two flights are 1 + 8 + 32 + 1,184 + 1,088 = 2,313 and 32 + 1,088 + 32 = 1,152. | `docs/PROTOCOL.md:734`, `docs/PROTOCOL.md:741`, `docs/PROTOCOL.md:744`, `relay-channel/src/lib.rs:77` |
| Channel labels | The prefix `pizzini.relay-chan.v1.` is combined with distinct transcript, c2s, s2c, confirm-key, binding and confirm suffixes. | `docs/PROTOCOL.md:749`, `docs/PROTOCOL.md:752`, `relay-channel/src/lib.rs:86` through `relay-channel/src/lib.rs:93` |
| Wire constants | 1,048,576-byte frame cap, 16-byte nonce, 64-byte signature, 256-byte cover, 52-byte token. | `docs/PROTOCOL.md:1705`, `docs/PROTOCOL.md:1708`, `docs/PROTOCOL.md:1712`, `docs/PROTOCOL.md:1726`, `client-core/src/wire.rs:23` through `client-core/src/wire.rs:38` |
| Backup | 8 + 2 + 2 + 12 + 64 + 4 + 4 + 8 + 8 = 112 header bytes. A 65,536-byte plaintext chunk adds a 16-byte tag before length framing. | `docs/PROTOCOL.md:1874`, `client-core/src/backup/file.rs:40`, `client-core/src/backup/mod.rs:30` |

### Source inventory

**VERIFIED** A line scan covered 350 source files in the archived tree. Each entry identifies matching source lines. Numbers start at 1 and ranges include both ends. Multiple matches on one line count once per category. Paths are relative to the repository root.

The scan covered Rust crate source directories, the crypto header, the Apple app and notification extension, Swift package sources, Android app and core main sources, and the Rust sources and C shim under `third_party`. It matched Rust `unsafe {` blocks, ABI declarations and UniFFI attributes, socket and transport APIs, and file, database, preference and key storage APIs. It skipped common comment prefixes and masked ordinary quoted strings on each line.

**NOT CHECKED** The scan did not resolve types, expand macros, trace wrappers or validate runtime behavior. It can miss multiline expressions and indirect calls. Generic method names, embedded tests, comments and conditional code can produce extra matches. Standalone test suites, examples, build tools, auxiliary programs, generated binding files and the SQLCipher amalgamation were outside this index.

#### Rust unsafe blocks

**VERIFIED** 456 matching lines in 9 files.

| File | Lines |
| --- | --- |
| `crypto-core/src/channel_ffi.rs` | 42, 47, 50, 54, 71, 92, 97, 118-119, 123-124, 129, 160, 163-165, 191, 194-196, 208, 219, 232, 253, 256, 263, 271, 279, 288, 290, 301, 304, 308 |
| `crypto-core/src/lib.rs` | 130, 136, 172, 198, 214, 233, 249, 269, 275, 296-298, 326-327, 332, 346, 361, 377-378, 400, 402, 422, 427, 450-451, 461, 485-487, 514-515, 517, 521, 547-548, 550, 569-570, 587, 603, 621-622, 635, 656, 658-659, 681, 685, 690, 710, 712, 727-728, 742, 762-764, 778, 791, 811-813, 831, 835, 858, 861, 890, 896, 922-923, 944-945, 966-967, 983-984, 998, 1000, 1005, 1027-1029, 1072, 1092, 1118-1119, 1123, 1148, 1154, 1175, 1181, 1228-1231, 1239, 1261, 1267, 1303, 1306, 1392-1393, 1409, 1458, 1460, 1560, 1564, 1566, 1616-1617, 1676-1678, 1725-1728, 1794-1795, 1799, 1801, 1852-1853, 1862, 1865, 1906-1908, 1921, 1924, 1958, 1964, 1967, 2029, 2081, 2129-2130, 2142, 2179, 2183, 2203, 2210, 2289-2290, 2298, 2336-2338, 2344, 2388-2389, 2392, 2398, 2431-2433, 2439, 2460-2461, 2476-2477, 2493, 2510-2511, 2522, 2529, 2541, 2557, 2564, 2578, 2580, 2588, 2592, 2608, 2614, 2624, 2630, 2650-2653, 2660, 2678-2680, 2687, 2716-2719, 2737, 2746, 2752, 2764, 2794, 2819, 2822, 2825, 2830, 2836, 2839, 2862, 2876, 2889-2890, 2903-2904, 2908, 2927-2928, 2950-2952, 2973, 2975-2976, 2998-3000, 3023-3025, 3029, 3050-3052, 3057, 3079-3081, 3103-3104, 3107, 3111, 3125-3126, 3145-3146, 3159-3160, 3181, 3194, 3207-3208, 3241, 3277, 3280, 3308-3310, 3324, 3345-3346, 3349, 3368, 3397-3399, 3401, 3433-3435, 3457, 3459, 3463, 3482-3484, 3500-3502, 3506, 3520, 3533-3534, 3556-3558, 3582, 3589, 3594, 3607, 3633, 3640, 3656, 3658, 3682, 3684-3686, 3691, 3715-3719, 3732, 3741, 3757, 3769, 3779, 3787, 3790, 3797, 3800, 3802, 3806, 3810, 3840, 3865, 3870, 3911, 3922, 3934, 3938, 3950, 3959-3960, 3964, 3970, 3982, 3985, 3993, 4004, 4017, 4033, 4038, 4041, 4050, 4063, 4078, 4085, 4096-4097, 4104-4105, 4110, 4119, 4131, 4137, 4144, 4151, 4164, 4188, 4210, 4229, 4237-4238, 4256, 4268, 4293, 4301, 4323, 4348, 4373, 4383, 4393, 4404, 4414, 4424, 4436, 4446, 4466-4467, 4471, 4479, 4488, 4493, 4499, 4505, 4525, 4551, 4572-4573, 4586, 4596, 4607, 4618-4619, 4625, 4648, 4667, 4697, 4718, 4735, 4752, 4787, 4816, 4824, 4831, 4838, 4845 |
| `crypto-core/src/tor_ffi.rs` | 73, 103, 155, 166, 195, 222, 240, 257 |
| `ffi-uniffi/src/lib.rs` | 326, 335, 357, 414, 435, 456, 480 |
| `storage-core/src/db.rs` | 71, 97 |
| `storage-core/src/shim.rs` | 71, 80, 140, 144, 166, 186, 207 |
| `third_party/libsqlite3-sys/src/error.rs` | 122, 127 |
| `third_party/libsqlite3-sys/src/lib.rs` | 16, 27, 33 |
| `third_party/sysinfo/src/lib.rs` | 61, 81 |

#### Foreign function interfaces

**VERIFIED** 748 matching lines in 18 files.

| File | Lines |
| --- | --- |
| `crypto-core/include/pizzini_crypto_core.h` | 431, 445, 464, 476, 485, 496, 508, 521, 534, 548, 561, 573, 584, 595, 607, 619, 635, 649, 663, 676, 687, 697, 705, 716, 726, 741, 754, 764, 773, 781, 794, 802, 810, 826, 840, 852, 864, 875, 885, 898, 909, 924, 932, 946, 960, 974, 991, 1012, 1031, 1048, 1069, 1097, 1129, 1151, 1171, 1201, 1227, 1247, 1273, 1319, 1348, 1372, 1392, 1414, 1434, 1451, 1462, 1473, 1483, 1493, 1504, 1512, 1526, 1537, 1549, 1561, 1575, 1589, 1612, 1625, 1638, 1652, 1662, 1671, 1680, 1690, 1700, 1712, 1726, 1740, 1753, 1766, 1779, 1794, 1807, 1818, 1829, 1837, 1845, 1854, 1867, 1885, 1898, 1908, 1921, 1935, 1952, 1966, 1980, 1992, 2004, 2013, 2025, 2039, 2055, 2064, 2079, 2088, 2102, 2116, 2130, 2147, 2161, 2176, 2189, 2197, 2205, 2227, 2254, 2267, 2275 |
| `crypto-core/src/channel_ffi.rs` | 63, 80, 108, 147, 177, 206, 217, 228 |
| `crypto-core/src/lib.rs` | 95, 113, 164, 190, 211, 226, 242, 259, 285, 315, 340, 355, 369, 391, 413, 438, 473, 504, 536, 560, 579, 596, 612, 631, 646, 671, 706, 723, 738, 751, 774, 787, 800, 878, 913, 935, 957, 978, 993, 1017, 1038, 1064, 1084, 1107, 1138, 1165, 1201, 1251, 1283, 1373, 1445, 1524, 1600, 1648, 1703, 1770, 1837, 1884, 1947, 2014, 2066, 2268, 2314, 2364, 2412, 2455, 2471, 2488, 2505, 2521, 2537, 2549, 2574, 2601, 2623, 2640, 2669, 2697, 2745, 2763, 2803, 2844, 2858, 2872, 2885, 2899, 2918, 2939, 2963, 2987, 3013, 3040, 3068, 3092, 3121, 3136, 3155, 3177, 3190, 3203, 3215, 3257, 3262, 3297, 3320, 3334, 3364, 3381, 3422, 3446, 3472, 3496, 3516, 3529, 3544, 3568, 3603, 3616, 3651, 3669, 3703 |
| `crypto-core/src/tor_ffi.rs` | 94, 135, 175, 184 |
| `ffi-uniffi/src/backup.rs` | 182, 184-185, 190-191, 200-201, 207, 212, 217, 223, 231-232, 237-238, 262-263, 268-269, 345, 347, 350, 353, 357, 361, 367-368, 387, 390-391, 396, 400, 405, 419, 426-427, 448-449, 510, 513-514, 518, 530, 534, 541, 548, 575, 578, 580-582, 584-585, 588, 590, 592, 732-733, 774-775, 793, 795, 797-798, 976-977, 985, 988, 991, 994, 996, 998-1000, 1061, 1063-1064, 1071-1072, 1079, 1089, 1092, 1095, 1098, 1102, 1106, 1109, 1113, 1117, 1122, 1135, 1138, 1140, 1142, 1145-1146, 1148, 1151-1152, 1154-1155, 1232, 1234-1235, 1248-1249, 1255, 1269, 1273, 1278, 1283, 1286, 1289, 1294, 1299, 1309, 1313, 1350, 1353-1354, 1405, 1407-1408, 1421, 1431, 1434, 1437, 1440, 1450, 1452, 1454, 1459, 1462, 1464, 1484-1485, 1550, 1554-1555, 1560, 1563 |
| `ffi-uniffi/src/client.rs` | 166, 168, 302-303, 308-309, 314-315, 320-321, 327-328, 342-343, 421, 426-427, 504, 509, 514, 519, 525, 533, 547, 558, 572, 584, 588, 592, 596, 601, 605, 612, 617, 623, 628, 635, 645, 649, 653 |
| `ffi-uniffi/src/devices.rs` | 87-88, 96-97, 126, 129, 134, 139, 144, 148, 153, 158, 163, 168, 174, 179, 185, 190, 197, 204, 210, 215, 220, 227, 234, 239, 245, 251 |
| `ffi-uniffi/src/lib.rs` | 296-297, 302-303, 308-309, 316-317, 322-323, 331-332, 350-351, 373-374, 382-383, 391-392, 399-400, 432-433, 447-448, 472-473, 495-496, 513-514, 552-553, 649-650, 655-656, 672-673, 688-689, 694-695, 705-706, 732-733, 751-752, 764-765, 800, 803-804, 810-811, 819-820 |
| `ffi-uniffi/src/messaging.rs` | 263, 265, 270, 272, 531-532, 538-539, 545-546, 563-564, 569-570, 575-576, 581-582, 587-588, 618, 622-623, 638-639, 658, 665, 669, 674, 685, 692, 709, 730, 747, 757, 761, 766, 773, 778, 782, 787, 792, 798, 804, 809, 814, 820, 826, 831, 843, 853, 863, 875, 879, 884, 890, 895, 900, 905, 910, 915, 920, 928, 934, 941, 947, 955, 961, 972, 979, 983, 989, 994, 1000, 1010, 1015, 1021, 1031, 1035, 1041, 1055, 1067, 1072, 1079, 1083, 1092, 1096, 1103, 1111, 1125, 1131 |
| `ffi-uniffi/src/storage.rs` | 87, 89, 91, 142, 147-148, 158-159, 166, 185, 190, 194, 200, 208, 215, 219, 223, 227, 233, 254, 277, 373-374 |
| `ffi-uniffi/src/store.rs` | 12, 18, 23, 27, 34, 60, 66, 72, 77, 82, 88, 94, 102, 109, 123, 151, 155, 161, 167, 174, 179, 187, 196, 209, 219, 231, 237, 243, 247, 252, 260, 265, 270, 274, 280, 285, 289, 295, 299, 305, 321, 332, 337, 341, 345, 351, 360, 376, 382, 386, 391, 396, 401, 406, 417, 421, 425, 432, 437, 442, 446, 451, 455, 460, 464 |
| `storage-core/src/db.rs` | 18, 20, 22 |
| `storage-core/src/shim.rs` | 27-28, 38, 48, 58-59, 75, 129, 151, 174 |
| `swift/Sources/PizziniTorObjC/HashxClearCacheShim.c` | 27, 29 |
| `third_party/libsqlite3-sys/shim/include/CommonCrypto/CommonCrypto.h` | 14, 60-62, 64, 69, 71, 73, 75 |
| `third_party/libsqlite3-sys/shim/include/Security/SecRandom.h` | 9 |
| `third_party/libsqlite3-sys/shim/pizzini_cc_shim.c` | 42, 49, 51, 57, 65, 72, 87, 108, 121, 139, 145 |
| `third_party/libsqlite3-sys/src/lib.rs` | 16 |

#### Networking

**VERIFIED** 99 matching lines in 30 files.

| File | Lines |
| --- | --- |
| `android/app/src/main/kotlin/app/pizzini/android/engine/PizziniEngine.kt` | 464, 483 |
| `android/app/src/main/kotlin/app/pizzini/android/transfer/Flows.kt` | 163 |
| `android/app/src/main/kotlin/app/pizzini/android/transfer/TransferNet.kt` | 79-80, 112, 126, 164, 166 |
| `client-core/src/attachment.rs` | 645 |
| `client-core/src/backup/transfer/channel.rs` | 81, 111, 125 |
| `client-core/src/backup/transfer/flows.rs` | 362, 543 |
| `client-core/src/client.rs` | 540, 579 |
| `client-core/src/connector.rs` | 49 |
| `client-core/src/devices/linking.rs` | 275 |
| `client-core/src/messenger/devices.rs` | 419 |
| `crypto-core/src/tor/mod.rs` | 186, 388 |
| `crypto-core/src/tor/socks.rs` | 206, 226, 441, 454, 480 |
| `ffi-uniffi/src/backup.rs` | 1016, 1369 |
| `ffi-uniffi/src/client.rs` | 505 |
| `ffi-uniffi/src/messaging.rs` | 659 |
| `pizzini/pizzini/Backup/TransferChannel.swift` | 365, 394, 406, 409, 418, 422, 425 |
| `pizzini/pizzini/Backup/TransferFlows.swift` | 231, 259, 524, 662 |
| `pizzini/pizzini/Backup/TransferNetwork.swift` | 82, 127, 129, 178, 184, 192 |
| `pizzini/pizzini/ChatStore.swift` | 1207, 1387 |
| `pizzini/pizzini/ClearnetSession.swift` | 33 |
| `pizzini/pizzini/Devices/LinkFlow.swift` | 54 |
| `pizzini/pizzini/TransparencyLog.swift` | 653 |
| `relay/src/apns.rs` | 264, 321, 332 |
| `relay/src/main.rs` | 1022, 1335, 1419, 1421, 1424, 1446, 1558, 3999, 4003 |
| `relay/src/unified_push.rs` | 425, 444, 449 |
| `relay-channel/src/stream.rs` | 79, 82, 95, 97, 115, 117-118, 121, 123, 125, 138-139 |
| `swift/Sources/PizziniCryptoCore/RelayClient.swift` | 817, 832, 851, 879, 889, 912, 969, 996, 1424, 1513, 1630 |
| `swift/Sources/PizziniDB/Statement.swift` | 95, 104 |
| `swift/Sources/PizziniTor/TorControllerCTor.swift` | 1448, 1481 |
| `swift/Sources/PizziniTorObjC/TORController.m` | 133, 135, 164, 166 |

#### Storage

**VERIFIED** 1,092 matching lines in 87 files.

| File | Lines |
| --- | --- |
| `android/app/src/main/kotlin/app/pizzini/android/AppGraph.kt` | 99, 263, 266, 301, 305, 350-352, 369, 408, 433, 490, 493, 620 |
| `android/app/src/main/kotlin/app/pizzini/android/engine/TorRuntime.kt` | 26, 28-29, 31 |
| `android/app/src/main/kotlin/app/pizzini/android/lock/LockState.kt` | 100-101, 107, 137, 164-166, 177, 184 |
| `android/app/src/main/kotlin/app/pizzini/android/security/KeyWrapper.kt` | 50, 53, 150 |
| `android/app/src/main/kotlin/app/pizzini/android/security/KeystoreEpochKeys.kt` | 18, 34, 42 |
| `android/app/src/main/kotlin/app/pizzini/android/security/RollbackCounter.kt` | 43, 117-119, 124 |
| `android/app/src/main/kotlin/app/pizzini/android/storage/DatabaseAppStorage.kt` | 86 |
| `android/app/src/main/kotlin/app/pizzini/android/storage/SealedFileStorage.kt` | 44-45, 48, 75, 93, 168, 187-188, 203, 210, 213, 219, 226-227 |
| `android/app/src/main/kotlin/app/pizzini/android/storage/StorageOpener.kt` | 82-83, 88, 196, 206 |
| `android/app/src/main/kotlin/app/pizzini/android/ui/AccountViewModels.kt` | 214, 242, 340, 345 |
| `android/app/src/main/kotlin/app/pizzini/android/ui/ChatScreen.kt` | 373, 643 |
| `client-core/src/backup/file.rs` | 314 |
| `client-core/src/backup/snapshot.rs` | 1022, 1058, 1068, 1084, 1087, 1089, 1097, 1100, 1108 |
| `client-core/src/backup/spool.rs` | 93, 134, 181 |
| `crypto-core/src/tor/mod.rs` | 167, 187, 363, 443, 494, 496, 500 |
| `crypto-core/src/tor/socks.rs` | 429, 474, 490 |
| `ffi-uniffi/src/backup.rs` | 331-332, 392, 464, 478, 489, 715, 1185, 1198-1199 |
| `ffi-uniffi/src/storage.rs` | 257, 683, 687-689 |
| `pizzini/pizzini/AppPasscode.swift` | 338, 373, 391-392, 394-395, 399-400, 427-428, 437, 503, 507, 510 |
| `pizzini/pizzini/AttachmentThumbnail.swift` | 192, 286 |
| `pizzini/pizzini/Attachments/AttachmentPicker.swift` | 158, 225, 317, 344 |
| `pizzini/pizzini/Attachments/AttachmentReassembler.swift` | 192, 312, 340, 376, 379, 390, 407 |
| `pizzini/pizzini/Attachments/AttachmentSandbox.swift` | 46, 54-55, 199, 205-206, 223, 235, 237-239, 251, 256, 265, 297-299, 308-309 |
| `pizzini/pizzini/Attachments/MetadataStripper.swift` | 290-291, 293, 334 |
| `pizzini/pizzini/Backup/BackupFile.swift` | 222-223, 227, 260, 278, 299 |
| `pizzini/pizzini/Backup/BackupManager.swift` | 48, 61, 65, 83, 89, 97, 114, 135, 144, 149, 163, 185, 325-326, 336, 339, 341 |
| `pizzini/pizzini/Backup/Snapshot.swift` | 193, 195, 203, 226, 237, 307, 362, 407, 440, 579, 613, 615, 626-627, 631, 636, 670, 674, 687, 689-690, 692, 695, 698, 731, 744, 752, 791 |
| `pizzini/pizzini/Backup/TransferFlows.swift` | 151, 155, 161 |
| `pizzini/pizzini/Backup/TransferSession.swift` | 128 |
| `pizzini/pizzini/ChatStore+GroupFork.swift` | 70, 193, 212, 215-216, 222 |
| `pizzini/pizzini/ChatStore+MessageActions.swift` | 18, 75, 81, 101, 199, 224, 237, 246, 296, 367, 381, 480 |
| `pizzini/pizzini/ChatStore+PQIdentity.swift` | 110, 116 |
| `pizzini/pizzini/ChatStore+Rollback.swift` | 19-20, 22, 31 |
| `pizzini/pizzini/ChatStore+SessionRefresh.swift` | 141 |
| `pizzini/pizzini/ChatStore.swift` | 115, 203, 205, 610-613, 624, 631, 636, 703, 710, 713, 1029, 1071, 1858, 1867, 2223, 2241, 2251, 2577, 2591, 2637, 2719, 2915, 2928, 2957, 3223, 3254, 3313, 3530, 3583-3584, 3604-3605, 3616-3617, 3630, 3642, 3653, 3663, 3673, 3683, 3695, 3708, 3718, 3820, 3829, 3835, 3846, 3856, 3866, 3876, 3886, 3897, 3921, 3983-3984, 3996, 4019, 4039, 4050, 4107-4111, 4115, 4124, 4144, 4166, 4190, 4214, 4303, 4317-4319, 4321, 4330, 4452, 4463, 4473-4474, 4512, 4613, 5422, 5445, 5474, 5498, 5535, 5549 |
| `pizzini/pizzini/ChatStoreGroups.swift` | 185, 212, 300, 338, 354, 393, 448, 463, 491, 511, 533, 577-578, 607, 683, 701, 706, 804, 834, 846, 864, 904, 922, 942, 1049, 1055, 1091, 1148, 1165, 1219-1220, 1367, 1400, 1420, 1480, 1509, 1524, 1575, 1674, 1714, 1780, 1900, 2024, 2069, 2072, 2258-2259, 2705, 2715, 2743 |
| `pizzini/pizzini/ChatView.swift` | 942, 1049, 1173, 2183-2184, 2186 |
| `pizzini/pizzini/DBKey.swift` | 181, 217, 221, 224, 231-232, 273, 348, 355, 364, 371, 378, 424, 458, 529, 543, 549, 554, 557, 571, 590-592 |
| `pizzini/pizzini/DBKeyHybridWrap.swift` | 24-26 |
| `pizzini/pizzini/DeviceIntegrity.swift` | 217, 226 |
| `pizzini/pizzini/Devices/ChatStore+DeviceKeys.swift` | 234, 242, 256, 261, 272, 277, 279, 285, 287 |
| `pizzini/pizzini/Devices/ChatStore+Devices.swift` | 21, 76, 100, 116, 133, 142, 179-180, 193, 239, 252, 257, 274, 277, 297, 302, 336, 522, 531, 540, 548, 552, 634, 642, 718, 728, 753 |
| `pizzini/pizzini/Devices/ChatStore+SiblingSync.swift` | 50-51, 204, 208, 223, 310, 351, 355, 368, 373, 379, 384, 399, 404, 422, 445 |
| `pizzini/pizzini/Devices/DeviceDirectory.swift` | 66, 76, 85, 103, 108-111, 116-118, 124, 126-130, 137, 147-152, 157-158, 174-176, 179, 183-184, 195, 197, 202, 213, 215, 220-221, 228-230, 243, 249, 254-255 |
| `pizzini/pizzini/Devices/Storage+AccountSync.swift` | 8, 17 |
| `pizzini/pizzini/DiagnosticsView.swift` | 344 |
| `pizzini/pizzini/GroupChatView.swift` | 802, 848, 958 |
| `pizzini/pizzini/NotificationRetentionAdvisory.swift` | 85, 99 |
| `pizzini/pizzini/PasscodeLockoutStore.swift` | 29, 47, 55 |
| `pizzini/pizzini/PushNotifications.swift` | 66, 299, 306 |
| `pizzini/pizzini/QALog.swift` | 121, 140, 142, 154, 161-162, 183-184, 194, 211-212, 214 |
| `pizzini/pizzini/RollbackGuard.swift` | 56, 66, 70, 125-126, 133, 138-139, 144, 148, 152, 164, 176 |
| `pizzini/pizzini/SQLiteStorage.swift` | 137, 159, 170, 183, 196, 222, 363, 372, 376-377, 401, 406, 416, 429, 431-432, 455, 473-478, 483-484, 494-495, 511, 514-516, 529, 532-534, 536-537, 548, 586, 609-620, 627, 638, 642, 646, 653, 659, 663, 669, 719, 743-758, 763, 780, 845, 866, 869, 873-876, 899, 901, 910, 918, 934-935, 937, 941, 945-947, 959, 996-1018, 1031, 1044, 1051, 1108, 1128-1139, 1144, 1159, 1189, 1191, 1199-1206, 1214, 1226-1227, 1230, 1238, 1253, 1270, 1312, 1316, 1342-1358, 1363, 1368 |
| `pizzini/pizzini/Schema.swift` | 443-444, 450 |
| `pizzini/pizzini/SharedAppGroup.swift` | 56 |
| `pizzini/pizzini/Storage.swift` | 219, 239, 265, 637, 647 |
| `pizzini/pizzini/StorageMigration.swift` | 113, 117, 120, 133-136, 140, 175, 197, 206, 230-231, 239, 250, 273, 279, 283 |
| `pizzini/pizzini/TransparencyLog.swift` | 371, 387, 405, 453, 600 |
| `pizzini/pizzini/VoiceNotes/CAFAudio.swift` | 102 |
| `pizzini/pizzini/VoiceNotes/VoiceNoteRecorder.swift` | 187, 227-228, 237, 254, 266-267, 275, 285 |
| `pizzini/pizziniNotificationService/NotificationService.swift` | 49 |
| `relay/src/apns.rs` | 260 |
| `relay/src/bundle_req_rate_store.rs` | 120, 128, 309, 330, 347, 365, 380, 386-387, 390, 401, 404, 410, 420, 450, 485, 494 |
| `relay/src/chain_validator_store.rs` | 189, 196, 442, 488, 505, 512, 634, 1146-1147, 1188-1189 |
| `relay/src/channel_keys.rs` | 46, 99, 108, 118, 122, 127, 173-175, 186-187 |
| `relay/src/device_auth_store.rs` | 146, 151, 469 |
| `relay/src/devices.rs` | 192, 194 |
| `relay/src/encrypted_file.rs` | 58, 163, 168, 177, 209, 232, 370, 372-373 |
| `relay/src/main.rs` | 173, 4504, 4593 |
| `relay/src/pending_store.rs` | 248, 256, 637, 689, 714, 735, 755, 779, 797, 803-804, 814, 825, 828, 841, 851, 885, 915, 944, 977, 1011, 1070, 1090, 1124, 1153, 1162, 1180 |
| `relay/src/pq_pin_store.rs` | 110, 115, 321 |
| `relay/src/push_token_store.rs` | 204, 212, 482, 501, 513, 519, 521, 524, 535, 538, 545, 567, 577, 595, 604, 636, 659, 671, 678, 699, 712, 720, 740, 754, 768, 781, 816, 841, 847, 863 |
| `storage-core/src/db.rs` | 68, 72, 79, 83, 98, 113-114, 120-121, 127 |
| `storage-core/src/devices.rs` | 30, 32, 37, 39, 44, 46, 59, 61, 70, 83-84, 88-89, 93, 96, 111-112, 121-122 |
| `storage-core/src/repo.rs` | 79, 83, 88, 92, 119, 128, 157, 162, 168, 174-175, 178, 183, 236, 274, 276, 285-286, 298-299, 306, 310, 328, 332, 338, 344, 387-388, 391-392, 439, 461, 463, 478, 481, 490-491, 493, 497, 502, 504, 513, 535, 539, 566, 570, 599-600, 609-610, 615-616, 661, 695, 700, 705, 741-742, 744, 750, 760-761, 765-766, 791, 796, 801-802 |
| `storage-core/src/rollback.rs` | 97, 106, 109, 164, 169, 177, 188-189, 192, 205 |
| `storage-core/src/schema.rs` | 55, 66, 69-70, 76, 80 |
| `storage-core/src/snapshot.rs` | 81, 84, 106, 109, 133, 139, 144, 150-151, 164-165, 171, 175, 182, 233, 235-236, 241, 243, 251, 255 |
| `storage-core/src/store.rs` | 425, 461, 537, 541 |
| `swift/Sources/PizziniCryptoCore/Keychain.swift` | 56, 79, 87, 103 |
| `swift/Sources/PizziniDB/Database.swift` | 50, 52, 78, 122, 154, 214, 217, 234, 239, 242-243, 251, 261, 263, 267, 318, 345, 351 |
| `swift/Sources/PizziniDB/Statement.swift` | 25, 36, 40, 49, 57, 66, 78, 80, 127, 131, 135, 139, 144, 149, 154, 163, 182, 186, 191, 215, 220, 225, 230, 239, 244, 249, 258, 270, 273, 287 |
| `swift/Sources/PizziniTor/TorControllerArti.swift` | 200, 241, 247 |
| `swift/Sources/PizziniTor/TorControllerCTor.swift` | 662, 1297, 1305, 1313-1314, 1341, 1349, 1351, 1423, 1426, 1595 |
| `swift/Sources/PizziniTor/TorControllerCommon.swift` | 272-273, 275, 278 |
| `swift/Sources/PizziniTorObjC/TORConfiguration.m` | 101-103 |
| `third_party/libsqlite3-sys/src/error.rs` | 122 |
