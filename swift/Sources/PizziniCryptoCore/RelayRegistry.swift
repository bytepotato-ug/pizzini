// Bundled allowlist of trusted production relays. The list is
// compile-time, signed-as-code under the iOS app's binary identity,
// and never fetched at runtime — see the relay architecture doc
// (D5) for why a remote-update channel is deliberately not added.
//
// Reaching this list directly is an explicit choice over typing onion
// addresses (D5 again): a 56-character base32 onion is a paste-attack
// surface plus a memorability disaster. Users see country labels;
// the actual onion is internal.
//
// **D3 (app-side fanout).** The iOS host (`ChatStore`) opens a
// `RelayClient` per descriptor in parallel. Outbound SENDs/ACKs/etc.
// fan out across every connected relay. The first relay that
// delivers wins; libsignal's `SealedSenderResult.isDuplicate` drops
// the redundant copies on receive. With account-free relays + no
// cross-relay federation, two peers must share at least one alive
// trusted onion for routing to succeed — fanout makes that the
// default state, not the lucky one.
//
// **Adding a relay.** Append a `RelayDescriptor` here, ship a release.
// No remote update path: an adversary who pwns the app store still
// has to defeat code-signing to swap relays.
//
// **Removing a relay.** Same: delete the line, ship a release. Old
// app builds keep dialling the removed onion until they update; that
// is the safe failure mode — the relay just stops answering on its
// end and the app fails over to the surviving entries.

import Foundation

/// Identity of a single trusted relay in the bundled fleet. The
/// label is the user-facing string the UI displays (country name);
/// the host is the actual onion address that `RelayClient` dials.
/// Stable across releases — once an onion is published in the
/// allowlist, removing it is a breaking change for pre-existing
/// paired contacts whose state pre-dates the change.
public struct RelayDescriptor: Sendable, Equatable, Hashable, Codable {
    /// User-facing country label per the relay architecture doc (D4).
    /// Picked at relay-deploy time; intentionally decoupled from the
    /// onion vanity prefix (which is a stable numeric token, not a
    /// country code) so a relay can be re-jurisdictioned without
    /// invalidating its cryptographic identity.
    public let label: String

    /// Onion v3 hostname (without `.onion` for brevity? No — keep the
    /// suffix so `RelayClient.connect` can apply its
    /// `.hasSuffix(".onion")` Tor-routing trigger uniformly).
    public let host: String

    /// TCP port the relay listens on inside the onion. All bundled
    /// relays use the same port for now; if a future relay ships on
    /// a different port the field stays per-descriptor.
    public let port: UInt16

    public init(label: String, host: String, port: UInt16 = 7777) {
        self.label = label
        self.host = host
        self.port = port
    }
}

/// Strict validator + canonicaliser for Tor v3 onion addresses.
///
/// The single chokepoint for the D1 "Tor-only" posture. Any host the
/// app is about to dial — bundled fleet entry, BYO override pasted by
/// the user, or value migrated off the legacy `relay_host` setting —
/// must pass this check before reaching `RelayClient.connect`. A
/// failure here means the address is rejected and the app falls back
/// to the bundled fleet rather than transparently downgrading to a
/// clear-text TCP dial.
///
/// Rules (all must hold; rejection on any miss):
///
///   1. ASCII-only. NFKC-normalise then verify every codepoint is a
///      printable ASCII byte (`0x21..=0x7E`). Defeats Unicode look-alike
///      / homograph attacks where a glyph that *renders* as the dot
///      between the v3 label and `onion` is in fact a different
///      codepoint (U+3002, U+FF0E, U+FE52, U+2024, etc.) that would
///      sail through a naive `.hasSuffix(".onion")` check yet resolve
///      as a public DNS name once handed to NWConnection.
///
///   2. Single label, single dot. Exactly `<56-char base32>.onion` with
///      one literal `.`. No subdomains (`x.foo.onion` is rejected — the
///      relay is reached by its v3 service id, period); no
///      `evil.com.onion` style trailing-suffix poisoning.
///
///   3. v3 only. The label is exactly 56 lowercase base32 characters
///      (`[a-z2-7]{56}`). Legacy v2 (16 chars) is rejected outright —
///      v2 hidden services are deprecated and unreachable on a modern
///      tor.
///
///   4. Case-insensitive on input; the canonical form returned is
///      always lowercase. RFC 3986 lets the host component be
///      case-insensitive but tor's introspection paths and our own
///      per-host UI key off the literal string, so we settle the
///      ambiguity at the door.
///
/// The function returns `nil` for any invalid input. Callers must
/// treat `nil` as "not safe to dial directly — use fleet".
public enum OnionHost {
    /// Validate + canonicalise. Returns the lowercase ASCII form on
    /// success or `nil` if the input fails any of the rules above.
    /// Whitespace must already have been trimmed by the caller; this
    /// function does not trim (callers usually want to know if a
    /// stray space was the only delta, e.g. for "did you mean…" UI).
    public static func canonical(_ raw: String) -> String? {
        // NFKC normalisation collapses look-alike forms (full-width
        // ASCII, ligatures, ideographic stops, etc.) into their
        // closest plain-ASCII representation before we run the
        // ASCII check. An input that NFKC-folds to a valid onion
        // is still suspicious — we therefore additionally require
        // that the ORIGINAL bytes were already ASCII; otherwise
        // an attacker could submit a glyph that renders as a v3
        // onion but normalises only after this guard.
        let nfkc = raw.precomposedStringWithCompatibilityMapping
        guard nfkc == raw else { return nil }
        // The equality above is Swift's canonical equivalence, not a byte
        // compare: U+212A KELVIN SIGN equals ASCII "K" and passes, and
        // lowercasing then yields ASCII "k". So check the ORIGINAL scalars
        // for printable ASCII before anything is folded (PROTOCOL 7.1 step 5;
        // found by the Rust client core's golden vectors, 2026-12-02).
        for scalar in raw.unicodeScalars where scalar.value < 0x21 || scalar.value > 0x7E { return nil }
        let lowered = raw.lowercased()
        // ASCII printable range only. Bytes outside `0x21..=0x7E`
        // (controls, space, high-bit) are unconditionally invalid.
        for scalar in lowered.unicodeScalars {
            let v = scalar.value
            if v < 0x21 || v > 0x7E { return nil }
        }
        // Exactly one '.', and it sits between the v3 label and "onion".
        let parts = lowered.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 2, parts[1] == "onion" else { return nil }
        let label = parts[0]
        guard label.count == 56 else { return nil }
        let alphabet: Set<Character> = Set("abcdefghijklmnopqrstuvwxyz234567")
        for ch in label where !alphabet.contains(ch) { return nil }
        return lowered
    }

    /// Convenience: does `raw` describe a valid v3 onion?
    public static func isValid(_ raw: String) -> Bool {
        canonical(raw) != nil
    }
}

/// Compile-time fleet of trusted relays. Each iOS build ships with
/// this exact set baked in; the build's code-signature transitively
/// signs the list.
public enum RelayRegistry {
    /// Production-trusted relays. Ordered for human readability — the
    /// fanout code treats the set as unordered. Since 2026-12-01 all
    /// three onions run on ONE host (Hetzner FSN1, restored from the
    /// 2026-10-23 backups, scripts/deploy/restore-single-host.sh), so
    /// the labels name one country with a number. Spreading them over
    /// jurisdictions and independent operators is roadmap. Adding more
    /// relays is a one-line edit per entry — the multi-relay fanout
    /// code path is in place from day one.
    public static let trusted: [RelayDescriptor] = [
        // Instance "de" on the shared host (was pizzini-relay-de01).
        // Onion key fingerprinted in the transparency log; the live
        // binary's SHA-256 should match the latest signed entry in
        // `transparency-log.ndjson`.
        RelayDescriptor(
            label: "Relay Germany 1",
            host: "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion",
            port: 7777
        ),
        // Instance "no" on the shared host (was pizzini-relay-no01).
        // Onion key fingerprinted in the transparency log; binary
        // SHA-256 matches the DE relay byte-for-byte (deployed from
        // a mirrored copy of /usr/local/bin/pizzini-relay rather than
        // a fresh build, so the same transparency-log entry vouches
        // for both).
        RelayDescriptor(
            label: "Relay Germany 2",
            host: "pizzini3gqotemflwi3i5sq73bqntk4thllpmfu6fmnbezlprsy5wmid.onion",
            port: 7777
        ),
        // Instance "us" on the shared host (was pizzini-relay-us01).
        // Same binary SHA-256 as DE + NO (mirror-deployed; one
        // transparency-log entry covers all three).
        RelayDescriptor(
            label: "Relay Germany 3",
            host: "pizzini4cape4upnom4xbaugbyewdlcey5wnczcnxwuwibd3butsuyad.onion",
            port: 7777
        ),
        // Future:
        // RelayDescriptor(label: "Relay Iceland", host: "pizzini5…onion", port: 7777),
        // RelayDescriptor(label: "Relay Panama",  host: "pizzini6…onion", port: 7777),
    ]
}

/// The post-quantum channel keys the app pins for each relay (docs/PROTOCOL.md 7.14.1 and 7.14.7).
///
/// A pinned key is the public half of a relay's static keys (X25519 and ML-KEM-768), 1,217 bytes, written here as lowercase
/// hex. They are generated ON the relay host (`pizzini-relay channel-keygen`, scripts/deploy/relay-channel-keygen.sh), copied here
/// (and into `fleet.rs` `BUNDLED_PQ_KEYS`, the Rust twin) by the release engineer, and their SHA-256 fingerprints are listed in
/// the transparency log entry of the relay build. Keys are NEVER fetched at run time (the same posture as the relay list).
///
/// **The rule that makes the channel a defence and not a hint:** for a host that has at least one key here, `RelayClient` opens
/// EVERY connection with the channel handshake and gives up if it cannot complete it. It never falls back to the plain
/// protocol. A host with no key here still connects plainly (the relay has not been given a key yet), which is the state of the
/// list below until the operator has done the deployment.
///
/// **Rotation.** Newest key first. While a rotation is in progress a relay holds both keys and a client with both entries tries
/// the first, and moves on to the second after a failed handshake. To retire the old key: ship an app that lists only the new
/// one, wait until the old app versions are out of use, then remove the old key file on the relay. An app that still pins only
/// the retired key stops connecting to that relay until it is updated (by design: it never falls back).
public enum RelayChannelKeys {
    /// `host -> pinned key blobs (hex), newest first`. Filled 2026-12-03 with the three relay instances (fingerprints in the comments).
    public static let bundledHex: [String: [String]] = [
        // Relay instance de, fingerprint e21d43aa633e96ae6c4b471b5f211a0c4e46d4bf030b2bfc022d676190e2778e
        "pizzini2rblrswjmq7axintrq55lhnqwudf7vawckrt3toqps26vxxyd.onion": [
            "0170b64d6620f15dac39a8c79151085d46d10c0d820f03d358435c89879b67a128a9c7a9e7f6bc983826dec90767bc54f9613906055e579b2d75ec5fa6d266ba0a76cdd845f9f2a0aa622eca849494709ece6b16eac25972f5ac011a596d1818de04123be4c6f078063e631762bb2bc7394fefc200bf811fe9b6926289572a1281a7c38e668b6099809ac76550daa635ba52cafb57200ac1540276776f8ccd55da8804353797b2b4a881b3b6e53943858f9a981bbacbbc489215510697c4971721d0191d31080a851d1842b4104a5e64297592450e42d74fd8674980f27287da416e094a58c34bcf4181ca580f6a9c79acbca5ace6afebd5264bc4150694644e7b2ae3c50b3f1212bc1550833263c23291fd795bc2308280766c4c2277fb0a9228e09bc47a5290c02e59472ed8472d599a6ab5777b54400b8d029aeb5a30ef21c60a40b3756c35e4cc4bf6f050677483dc8c351b6c539d989abba638c86b292a155f0efc27cbf5a66e586ce29755bc0a67dbb69856189991f5b0ac4cc64dbc1e40d476c646741b7052781c1c5236bd68c5aa7e2b6ccdaacf2a44bccc15a42c5a928dd45e9febbd569411bfe1b998816ff2b8668ca714538227617155c8f0ccd7450d02f27c6bf63403a19c38220cbd0c361c7613d5baa820a3813424c482092ba2d897a76c1e32fc973ba3c40731650fc359cc8885dc44851e70127f36180dd59af44805326a200d4aa0e403cfeb0b9e6360cc19290cfff451e449b552cc8d39497da4ac255aa6a4abf07c34fc6b1015a11cd9a4fce0a2d37a2b6c847bd4833240bb33a76b8972f12ca39a3f67da2f03e14dbebc4b8352b565cc571c6c0223908ea61203bbfc4797d057fb0a41f9c244a5da59998603c4a75355958a02816997440aee667c884939b8c8b5ef3b813550ca81342488f98c701c827feaca76117cc80545dce81c1081c822cc33e7b7588c485439a870fc696bfdcab98b4b4be101be935cbbd97448ecf5432578c2d5ea8f9b093d8114494de45b1e4617bf6573b1a5cd42bb66691abc4242b284b96cd2e59fe46543611941460740b9c50a1c22c54709bb9ff92f436ac9388685a8762376859a333562fd48ca64e11293eb738feb6e44f92364f634cb6c2edb6abbe980c35ad268b9c62360330f96dc8f25c107f3096b98c53d1df325dbd481bcfb656cda48b2775a678586903c0daaab10873740eca43bbf4716eb0a163452be4e89ae0fc6c0679992dee2a3d49995452ba54611c9d70b3cea86ce1029808078440db56ad9d3697d02a0fb978416003bea5c88bbf50550ca3e11da19e051b8609ac1e1e96bb87b6b7e790803cc4142869565fa5619569d9e313109962d322634867904a2346a39251abc19a974ab307f8bcac0917d1756750ed39cdd72a669a10b78b652110446abd61e53fb3774b1bb4757b78b21cec7dba612913eea13788c7a296a67cbc25b82a714ca853b52394ab33a2a4dede6053a094ffcb8747053c77e1686d8e698e43c1e952002dcb02afe437f5f292728c96814d3605274765ca799cbb9bfc7f7a6de1265ad239d2d556912b54fc19a96afca2edaccc6af777696c64f106ccb18aa5e2c196a9d032fe0c5245134b3c8b432a8394a70093e54cb63f1b97e08681e5788a752857615168ba6a3ae793445c4aaa5efd74ffcc6d5eecb76f0f898cf4b41f6b89dc78051ed1cafc9dbd8da2e",
        ],
        // Relay instance no, fingerprint 8c7260b39ad1178419b427a3de7f64aa7cd6c9de728341388e561b24af3b0617
        "pizzini3gqotemflwi3i5sq73bqntk4thllpmfu6fmnbezlprsy5wmid.onion": [
            "0188a8eb988282728232491d5ac711e5a11cb7d6c20f6234551fe4e1b7de1efb49df8b679a246d6464a40d2bb68b2a4e6415b720004657732b878cc8d6e3b698735504218741e411119172bb275eb3cb6f24642c73b3876dc7b906537730663e660c9d40b957890a8814c611902457ca59020c946ab88a2d044161cda22ea4b04d26ba82c6931bc538a68f9c8004f74ed3fa8d8e3346562cc52bd9b8f5b8501920c0e7693a539cb4a47c427da495a986c67cf5ad2649b2d369b7112294eed6cd8af1a0ebb3645958cdc1e89cb2489603951462222d79b11bf1585ebd6b660e289974f2927be9b7962605d9fc91b45ccb0201c2c559422c32b24ff208b7fc70a5c0020c66006695bb7b611e18c59af5c4352255ba657c0e18b9cc1e4cab6c6b461a453d33cb443b29a6e817caeceb7d474378d5e85a547b121a305d48c8415c4abe910a67f1527dbd9aa73d530d0d5cac4682c8b7ac8fc9867e7498140a5b6200617d06e5646310213c784facaa12652396cab5c70f17b7f72c28e9b02e9eba2f7971144a59aacb06c4f688a109fa98214864ce30656fec7a2e8332c35bc666a67d19c95c26e8a388426e88a693e4606c35391667c546a50889cdbb08d98c56dbf8bcf7244e06db9145736d232a1235d546f50b5c953c90a566837947403c2938ba7121bfb82d425b66a28a4da5dba801879d916a6eac33827eb6778ab7485942b148a4cdf8829cb6517c69008a9a68bd0522b0a99b9eeaa36dc37349bcf849863a13dac9123de85cb90b46f2029da33336936a940e5786b29c2ac7900bfcb76688b2be5c257b2637a5a68996a37394d1f0368cc55793638169298995d5991f91bfdcd20b34e45038846ea9c92d1f6399f3e330100751de289eea3a5b97f07b359591682a32bd544cfbfb667c5c9d675ac86b71aad9940b39e76db78240ae684f666cc006a831a0c3c8a9041e052b61f91480fcb841b035986c6c6996a36e087c8d476653e76aa9b216c85e7832dae9b06293a8183465a88911ea3383b567b669028ef1264a1be5b1a6ea6e0039814fa741fadc7806140123acaeafd6793d80541ce89eb639a6ff657471e11f7ae36c7ae425d89718fed242b5828b940c2f231552759c212dc296fd1542754265a5289401d2bda6a0b2c5b50d158208d85c7da2946682058c69ca97a11316ac4176d8d916d0fb151101873e94cda7e443280a1311c98210d847dfda7f594449e647245557412c9681b7a5ccb6fa9b3cd27e69d9c3a8b522d2215a23a0a50997ae3f9c996c28b8a86357bbb29c323260c3c232b2246c3e594af1f53d93cba4c4d57c9b079380c97d7f91cb091149964900a5a129b9021dcf592dfa992ccd1050fd178ec2897862b281b8426be6d6ba1b97b520d19519328f1876ae00a00ca2830ccafb3f85d1a3419203f095a6f4509c687a92093b0633848bb05aae6351405c75a5545615458b0841a6841e796d0f5c8a79431d4a3075a6f8c4d61abdc894715c85c6fcf1a6b9673b6ee1a576086154cb22ce82ba0512cf0ff7614d4323cbac97c5b599ad88b30a2364ed544958340bea497ba60b90d56460f9d02cd60a9a121a0dc2ba278f4a385d6449a9388e0f8c40e1b68d0e5c5965d15d2a814aed9652ff33c142cb669b63a0658b06e0929951a25c4a54c3ae3eea1270eb9ba938bfd694cfcaa07f4827e76ea7b52e32360bd96b91523bee",
        ],
        // Relay instance us, fingerprint ced94247c0351087f59a1bc0b79030b843051004c4cfc1ea83a587ed596a00b0
        "pizzini4cape4upnom4xbaugbyewdlcey5wnczcnxwuwibd3butsuyad.onion": [
            "01d2304cc1be8589800e42e8b1a9edc11cf1710e3114073de83169d701573a222bc541ad8ad46f0a26afd384c14f383a3c36726e8996d70739bda93571fc3363f029770b7617055d84da49a9ebb1110c5dc54138002697577979840476115a6981e9670d115c33b8b87c7c9ea421987173afa69c7c2cf4bd43242a6f228c8db45feea57a1fb53d2c12b1407bbac4919600523ef454b3fa4a60177445b7c35c9360522e3b4c3b6ab459214f1ad15ab2dca8f284c5c3c381cc5199a95804c20528bfe0b4e637abc7231d6e676484162ca2b3b675736892710ce8b3cd78e0335294657be47f44372df70c5d678b255f45abeef076eaaa6bec011781b01b6e56bd28a96ccc598fe96711137412aa8344b49701c275be2339beac975e9aa891aafc2677b840a7ec288a20b162344f1c81347c6baca60a547da32607781baee31c05f246281b84b56b1415258f9f74a76a19c69af766faa394faa275f46c80a811473983b42a3cca23dcc06f09586c79b22fea33f576718a1aaeed54320b8042e159c843a2926cd8267b0ad074f40383eb02d8478330781c79e1b300da3924206e0c07372a60954928cc3437588dd99a3c5689f8096282369a9742796120092e612cb352235a79afee67020c6b8fe9b704829ac3c0564776fa775b2830ad782d0b53323cc949a4dc2c7ef0088f522b8bb1672e353cb31684ad37ada72144cca17265f548c9b636f238af28d79574d99e9dcb9b6b445636e09be76aa0ede37178d27fd68537111029ee9004da334e39888e41a87b67f41539a10563f41b0d1943e29546a3b6a575ba961c5bb367b36ae289648b55a8f6a0b928d7634fd4660fd6997a760999d874255545589a57720796fc0bb4d0aa28ac0a1123b3341b294769fcc038a31db4386d1385c1c9e9375b9b640131cc965847d5f53ebf554bfaf014e3cc4c71bc22a8512691857e97ebbb293a36fec718ebf6b85f5211768bbc7c7b7f65385e2a895c4f1ac43fc0cfcd7b5ac2e75d24bab185411d1fe574837bb872c86f44f25ee1ab0a3d5c6a05208143a14aa99ba69628528079ad00dc9611f3a2744708cafc11cb3cc6dc5b7bf7272479b36191d89079ac5511b92110776ca57bb304a158884170671b5a578538e4242085aa9a6e7670ab3c355bbc9466b142ce99243f28312e474503e5ba316a5db5c1cd6f3cb6414849b4a36da3c044a04c2b9a80c112b347f9aa9d3d9634a73c47b1ab57e4d97ba51526f0fa56e356b0c7c670874482beba2a2f859dafb78b7d4877664cb19aa28e88f76d1a566bf1ca20df416f1ea062cd20a77966c557b208fa68cd30a35912677b4aabc5b51375d5b4513d98697d68ae8f2b4a55f8acd622707bbc532baacc15b4ae2a1770b4e05ff4e82eb6151f22058d3cf702a36886ccbbb6028741ab19068e5aa14a0065a3db55c628c60baa7dfa23688aa44fb8813189c7111cf09576f469b193489e7611050b13ec30b21597bd4684784bc69331650d266caa36aa75772735008072eb9128bbf95e6b8abb60365811569d55137967050bc9855e004d3a1da5934e0c7203a9ad4982274d745d020a39b713bb629b79189b9423764da171c3ab7a95d522b2048680e137cac7d64e042032e9a8793cf770197c9a29e85cb1877e0dc4b252e6653fa79c02ca3c0e756f91c4a52464eaf736ddbab80abf6949cd6db038388d1d71b35a2d8b6a88",
        ],
    ]

    /// The pinned keys of `host` (canonical onion), newest first. A blob that is not exactly 1,217 bytes of valid hex is dropped
    /// here and caught by `RelayChannelKeysTests.bundledKeysAreValid`.
    public static func keys(forHost host: String) -> [Data] {
        let canonical = OnionHost.canonical(host) ?? host.lowercased()
        return (bundledHex[canonical] ?? []).compactMap(dataFromHex).filter { $0.count == RelayChannelHandshake.pinnedKeyLength }
    }

    public static func dataFromHex(_ s: String) -> Data? {
        guard s.utf8.count % 2 == 0 else { return nil }
        var out = Data()
        out.reserveCapacity(s.utf8.count / 2)
        var it = s.utf8.makeIterator()
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 0x30...0x39: return c - 0x30
            case 0x61...0x66: return c - 0x61 + 10
            case 0x41...0x46: return c - 0x41 + 10
            default: return nil
            }
        }
        while let a = it.next(), let b = it.next() {
            guard let hi = nibble(a), let lo = nibble(b) else { return nil }
            out.append(hi << 4 | lo)
        }
        return out
    }
}
