import CoreImage.CIFilterBuiltins
import Foundation
import SwiftUI
#if os(iOS)
import UIKit
#elseif os(macOS)
import AppKit
#endif

/// Wire payload encoded into the discovery QR. Tiny: peer-id + relay
/// host. The bundle itself rides over the relay (BUNDLE_REQUEST /
/// BUNDLE_RESPONSE) — see relay/src/main.rs.
///
/// Format: `pizzini1://<peerIdHex>@<host>:<port>` and, since devices got keys,
/// optionally `?l=<32 hex>` after the port: the first 16 bytes of the hash of the
/// account's device-list key. The scanner pins it, which closes the window in which
/// the first device list a contact sees could be a thief's (docs/PROTOCOL.md 11.9).
/// A card without it (an older app made it) still parses. After it, or alone, `q=<64 hex>` is the post-quantum fingerprint `F` of
/// the account (docs/PROTOCOL.md 11.11): the scanner pins it, and from then on the contact's bundles and first messages must
/// prove the post-quantum identity it names. A card WITH `?q=` is not readable by an app older than this version. URL-shaped so iOS QR
/// scanners and other tooling can recognise it, but parsing is hand-rolled.
struct ContactCard: Equatable, Identifiable {
    let peerId: Data
    let host: String
    let port: UInt16
    /// 16 bytes, or nil for a card from an app that has no device-list key to share.
    var listFingerprint: Data? = nil
    /// 32 bytes, or nil for a card from an app without a post-quantum identity, or the "card for older apps".
    var pqFingerprint: Data? = nil

    /// peerId is unique per identity, so it doubles as the SwiftUI id.
    var id: Data { peerId }

    var encoded: String {
        let hex = peerId.map { String(format: "%02x", $0) }.joined()
        var parts: [String] = []
        if let l = listFingerprint { parts.append("l=" + l.map { String(format: "%02x", $0) }.joined()) }
        if let q = pqFingerprint { parts.append("q=" + q.map { String(format: "%02x", $0) }.joined()) }
        let query = parts.isEmpty ? "" : "?" + parts.joined(separator: "&")
        return "pizzini1://\(hex)@\(host):\(port)\(query)"
    }

    var fingerprintShort: String {
        let head = peerId.prefix(4).map { String(format: "%02x", $0) }.joined()
        let tail = peerId.suffix(2).map { String(format: "%02x", $0) }.joined()
        return "\(head)…\(tail)"
    }

    /// Best-effort parse for callers that don't care about WHY a decode
    /// failed (legacy call sites, tests, the QR-decoder hot path).
    /// Returns nil on any rejection. New code that has a user-visible
    /// surface should prefer `validate(_:)` so it can show the specific
    /// reason.
    static func decode(_ s: String) -> ContactCard? {
        try? validate(s)
    }

    /// Strict, error-typed contact-card parser. The single source of
    /// truth for "is this string a Pizzini contact card?" Used by both
    /// the QR-scan and clipboard-paste paths.
    ///
    /// Rules, every one of which yields a distinct `reason` so the UI
    /// can tell the user exactly what's wrong:
    ///
    ///   1. **Bounded input.** A card is ~80 ASCII bytes; reject any
    ///      paste >4 KiB. Defends against a clipboard accident (a
    ///      multi-MB blob of text) AND a deliberate DoS via paste of
    ///      a huge synthetic string designed to slow the decode loop.
    ///
    ///   2. **Trim whitespace.** Tap-paste on iOS often appends a
    ///      trailing newline; macOS handoff occasionally prepends one.
    ///      Both are benign; strip them up front.
    ///
    ///   3. **NFKC + printable-ASCII.** Mirrors `OnionHost.canonical`:
    ///      reject anything where the NFKC normalisation differs from
    ///      the input, OR contains codepoints outside `0x20..=0x7E`.
    ///      Defeats Unicode look-alikes where a glyph rendering as
    ///      `pizzini1://` actually contains an ideographic stop or
    ///      look-alike `1`.
    ///
    ///   4. **Scheme.** Must start with the literal ASCII prefix
    ///      `pizzini1://`. No other schemes recognised.
    ///
    ///   5. **Body shape.** Exactly one `@` separator, exactly one
    ///      trailing `:` for the port. Reject `host` that contains
    ///      additional `@` or `:` (defends against `evil@:7777@…`
    ///      style smuggling).
    ///
    ///   6. **peerId.** Exactly 66 lowercase hex characters. That's
    ///      libsignal's `IdentityKey` wire form (1 type byte + 32
    ///      Ed25519 point bytes). Anything else means the card was
    ///      truncated, expanded, or for a different protocol.
    ///
    ///   7. **peerId entropy floor.** Reject all-zero or all-same-byte
    ///      keys — those are placeholder/test patterns, not real
    ///      identities, and pairing with them is always a bug.
    ///
    ///   8. **Port.** Must be a valid 1-65535 UInt16. Port 0 isn't a
    ///      real listener; reject it explicitly so a malformed `:0`
    ///      doesn't silently parse.
    static func validate(_ raw: String) throws(ContactCardDecodeError) -> ContactCard {
        // 1. Bounded input.
        guard raw.utf8.count <= 4096 else {
            throw ContactCardDecodeError(
                reason: String(localized: "The pasted text is too long for a contact card. A real card is short and starts with pizzini1://.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid")
            )
        }
        // 2. Trim.
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ContactCardDecodeError(reason: String(localized: "Your clipboard is empty.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        // 3. NFKC + printable-ASCII gate.
        let nfkc = trimmed.precomposedStringWithCompatibilityMapping
        guard nfkc == trimmed else {
            throw ContactCardDecodeError(
                reason: String(localized: "The pasted text contains non-standard characters (possibly a look-alike). It is not a Pizzini contact card.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid")
            )
        }
        for scalar in trimmed.unicodeScalars {
            let v = scalar.value
            if v < 0x20 || v > 0x7E {
                throw ContactCardDecodeError(
                    reason: String(localized: "The pasted text contains characters that don't belong in a contact card.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid")
                )
            }
        }
        // 4. Scheme.
        let prefix = "pizzini1://"
        guard trimmed.hasPrefix(prefix) else {
            throw ContactCardDecodeError(
                reason: String(localized: "This is not a Pizzini contact card. Cards start with pizzini1://.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid")
            )
        }
        let body = trimmed.dropFirst(prefix.count)
        // 5. Body shape: exactly one `@`, exactly one `:` in host:port.
        guard let at = body.firstIndex(of: "@") else {
            throw ContactCardDecodeError(reason: String(localized: "The contact card is malformed (missing @ separator).", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        guard body[body.index(after: at)...].firstIndex(of: "@") == nil else {
            throw ContactCardDecodeError(reason: String(localized: "The contact card has too many @ separators.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        let hex = String(body[body.startIndex..<at])
        let hostPort = body[body.index(after: at)...]
        guard let colon = hostPort.lastIndex(of: ":") else {
            throw ContactCardDecodeError(reason: String(localized: "The contact card is missing the :port suffix.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        let host = String(hostPort[hostPort.startIndex..<colon])
        var portStr = String(hostPort[hostPort.index(after: colon)...])
        // 5b. Optional query: `l=<32 hex>` (the fingerprint of the account's device-list key), `q=<64 hex>` (the post-quantum
        // fingerprint) or `l=...&q=...` in that order, nothing else. A refusal names the post-quantum field only when the
        // query has one, so a card an older app refused keeps the reason it had.
        var listFingerprint: Data?
        var pqFingerprint: Data?
        if let q = portStr.firstIndex(of: "?") {
            let query = String(portStr[portStr.index(after: q)...])
            portStr = String(portStr[portStr.startIndex..<q])
            let parts = query.split(separator: "&", omittingEmptySubsequences: false).map(String.init)
            func list(_ p: String) -> Data? {
                p.hasPrefix("l=") && p.count == 2 + 32 ? Self.hexData(String(p.dropFirst(2))) : nil
            }
            func pq(_ p: String) -> Data? {
                p.hasPrefix("q=") && p.count == 2 + 64 ? Self.hexData(String(p.dropFirst(2))) : nil
            }
            var parsed = false
            if parts.count == 1, parts[0].hasPrefix("q="), let f = pq(parts[0]) {
                pqFingerprint = f
                parsed = true
            } else if parts.count == 1, !parts[0].hasPrefix("q="), let l = list(parts[0]) {
                listFingerprint = l
                parsed = true
            } else if parts.count == 2, let l = list(parts[0]), let f = pq(parts[1]) {
                listFingerprint = l
                pqFingerprint = f
                parsed = true
            }
            guard parsed else {
                if parts.contains(where: { $0.hasPrefix("q=") }) {
                    throw ContactCardDecodeError(reason: String(localized: "The contact card has an unreadable post-quantum fingerprint.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid. The post-quantum fingerprint is the part of the card that names the contact's post-quantum identity"))
                }
                throw ContactCardDecodeError(reason: String(localized: "The contact card has an unreadable device list key.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
            }
        }
        guard !host.contains(":") else {
            throw ContactCardDecodeError(reason: String(localized: "The contact card has too many : separators.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        // 6. peerId: exactly 66 lowercase hex chars.
        let hexLower = hex.lowercased()
        guard hexLower.count == 66 else {
            throw ContactCardDecodeError(
                reason: String(localized: "The contact card's identity is the wrong length (expected 66 hex characters, got \(hex.count)).", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid")
            )
        }
        // Every character must be a hex digit. The first version of this guard accepted a
        // lowercase string outright (`hexLower == hex`), so `+5` passed as a digit pair
        // because `UInt8(_:radix:)` takes a leading plus; the card then decoded to an
        // identity that differs from the text on screen (found by the shared Rust core's
        // golden vectors, 2026-12-02).
        guard hex.allSatisfy({ "0123456789abcdefABCDEF".contains($0) }) else {
            throw ContactCardDecodeError(reason: String(localized: "The contact card's identity contains non-hex characters.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        var bytes = Data(capacity: 33)
        var idx = hexLower.startIndex
        while idx < hexLower.endIndex {
            let next = hexLower.index(idx, offsetBy: 2)
            guard let byte = UInt8(hexLower[idx..<next], radix: 16) else {
                throw ContactCardDecodeError(reason: String(localized: "The contact card's identity contains non-hex characters.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
            }
            bytes.append(byte)
            idx = next
        }
        // 7. peerId entropy floor.
        if bytes.allSatisfy({ $0 == 0 }) {
            throw ContactCardDecodeError(reason: String(localized: "The contact card's identity is all zeros — not a real identity.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        if let first = bytes.first, bytes.allSatisfy({ $0 == first }) {
            throw ContactCardDecodeError(reason: String(localized: "The contact card's identity has no entropy — likely a test or corrupted card.", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        // 7b. IdentityKey type byte (F-PAIR-02). A libsignal IdentityKey is
        // 33 bytes: a 1-byte DJB type prefix (0x05) + a 32-byte Curve25519
        // point. Validating the prefix here turns a wrong-type key into a
        // clear, immediate "not a valid key" error at pair time instead of a
        // silently-added contact that later fails every send at
        // `IdentityKey::decode` (a permanently dead, unexplained contact row).
        guard bytes.first == 0x05 else {
            throw ContactCardDecodeError(reason: String(localized: "The contact card's identity is not a valid key (unexpected key type).", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid"))
        }
        // 8. Port.
        guard let port = UInt16(portStr), port > 0 else {
            let shownPort = portStr.isEmpty
                ? String(localized: "missing", comment: "Placeholder inside an error about an invalid port number, shown when the contact card has no port at all")
                : portStr
            throw ContactCardDecodeError(
                reason: String(localized: "The contact card has an invalid port (\(shownPort)).", comment: "Error explanation shown in an alert when a pasted or scanned contact card is invalid. The placeholder is the offending port text or the word missing")
            )
        }
        return ContactCard(peerId: bytes, host: host, port: port, listFingerprint: listFingerprint, pqFingerprint: pqFingerprint)
    }

    /// Lowercase or uppercase hex to bytes; nil on any other character or an odd length.
    private static func hexData(_ s: String) -> Data? {
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            // Strict: `UInt8(_:radix:)` alone accepts "+f" as 15.
            guard s[idx..<next].allSatisfy({ "0123456789abcdefABCDEF".contains($0) }),
                  let b = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        return out
    }
}

/// Thrown by `ContactCard.validate(_:)`. The `reason` is a single-
/// sentence, plain-language string suitable for an alert body — no
/// stack traces, no internal field names. Adding a new failure mode
/// to `validate` means adding a new reason string here (the rules are
/// in `validate`'s doc comment for a reason: keep them grep-able).
struct ContactCardDecodeError: Error, Equatable, Sendable {
    let reason: String
}

/// Pure QR-image renderer. Used by `MyQRSheet`'s reveal/hide states —
/// the surrounding chrome (warning, hide-toggle, details disclosure)
/// lives in `MyQRSheet` so this stays reusable.
///
/// Default `sideLength = 180pt` is deliberately conservative: pairing
/// happens hand-to-hand (≈30 cm apart), and at that range a 180pt QR
/// is comfortably scannable. A photographer 2 m+ away — security
/// camera, someone behind a window, a shoulder surfer with their own
/// phone — gets a postage-stamp image whose modules don't resolve
/// cleanly. The previous 280pt code was scannable from across the
/// room, which is exactly the threat the warning above the QR is
/// asking the user to defend against. Smaller code, smaller blast
/// radius if a stray photo gets taken.
struct ContactQRImage: View {
    let card: ContactCard
    var sideLength: CGFloat = 180
    /// A pairing code (PROTOCOL 11.10) instead of the plain card.
    var text: String? = nil

    var body: some View {
        if let image = qrImage(for: text ?? card.encoded) {
            Image(uiImage: image)
                .interpolation(.none)
                .resizable()
                .scaledToFit()
                .frame(maxWidth: sideLength, maxHeight: sideLength)
                .padding(8)
                .background(Color.white)
                .cornerRadius(12)
                .accessibilityLabel("Pizzini contact QR")
        } else {
            Text("(could not render QR)")
                .foregroundStyle(.red)
        }
    }

    private func qrImage(for text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        let context = CIContext()
        guard let cg = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return UIImage(cgImage: cg)
    }
}

/// Compact "host:port · fingerprint" line for power-users who want to
/// double-check what's encoded in the QR. Hidden behind a disclosure in
/// `MyQRSheet`; non-technical users never see it.
struct ContactCardDetails: View {
    let card: ContactCard

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            row(label: "Relay", value: "\(card.host):\(card.port)")
            row(label: "Fingerprint", value: card.fingerprintShort)
            if let fp = card.listFingerprint {
                row(label: "List key", value: fp.prefix(4).map { String(format: "%02x", $0) }.joined() + "…")
            }
            if let fp = card.pqFingerprint {
                row(label: "Post-quantum", value: fp.prefix(4).map { String(format: "%02x", $0) }.joined() + "…")
            }
        }
        .font(.caption.monospaced())
    }

    private func row(label: LocalizedStringKey, value: String) -> some View {
        HStack {
            Text(label)
                .foregroundStyle(.secondary)
            Spacer()
            Text(verbatim: value)
                .foregroundStyle(.primary)
        }
    }
}
