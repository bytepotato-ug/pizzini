import Foundation
import PizziniCryptoCoreFFI

/// The client side of the post-quantum channel inside the Tor stream to a relay (docs/PROTOCOL.md 7.14).
///
/// The construction lives in Rust (`pizzini-relay-channel`, one implementation shared with the relay and the Rust client core)
/// and is reached through the C ABI of `crypto-core/src/channel_ffi.rs`; CryptoKit offers ML-KEM only from iOS 26 and is not
/// used. No byte of a relay or of a pinned key reaches CryptoKit. The handshake is ONE round trip:
///
///     let hs = RelayChannelHandshake(pinnedKey: blob)!      // msg1: send these bytes first, unframed
///     ... read exactly `RelayChannelHandshake.msg2Length` bytes ...
///     let session = hs.finish(msg2: bytes)                  // nil: the relay failed to prove the pinned keys, close
///
/// then `session.seal(framed)` for everything sent and `session.open(received)` for everything received.
public final class RelayChannelHandshake: @unchecked Sendable {
    /// Sizes of the two handshake messages and of a pinned key blob (docs/PROTOCOL.md 7.14.2).
    public static let msg1Length = 2313
    public static let msg2Length = 1152
    public static let pinnedKeyLength = 1217

    private var state: OpaquePointer?
    /// The first message: `0x91 || key id || X25519 ephemeral || ML-KEM-768 ephemeral || ML-KEM ciphertext`.
    public let msg1: Data

    /// nil when `pinnedKey` is not a valid blob (wrong size or version, an ML-KEM key that fails FIPS 203 validation).
    /// `randomness` (128 bytes: X25519 secret, ML-KEM seed, encapsulation) is for the known-answer tests only.
    public init?(pinnedKey: Data, randomness: Data? = nil) {
        guard pinnedKey.count == Self.pinnedKeyLength else { return nil }
        if let r = randomness, r.count != 128 { return nil }
        var out = [UInt8](repeating: 0, count: Self.msg1Length)
        var written: UInt = 0
        var st: OpaquePointer?
        let rc: Int32 = pinnedKey.withUnsafeBytes { pk in
            out.withUnsafeMutableBufferPointer { o in
                if let r = randomness {
                    return r.withUnsafeBytes { rb in
                        pizzini_relay_channel_start_with_randomness(
                            pk.bindMemory(to: UInt8.self).baseAddress, UInt(pinnedKey.count),
                            rb.bindMemory(to: UInt8.self).baseAddress,
                            o.baseAddress, UInt(o.count), &written, &st)
                    }
                }
                return pizzini_relay_channel_start(
                    pk.bindMemory(to: UInt8.self).baseAddress, UInt(pinnedKey.count),
                    o.baseAddress, UInt(o.count), &written, &st)
            }
        }
        guard rc == PIZZINI_OK, let st, Int(written) == Self.msg1Length else { return nil }
        self.state = st
        self.msg1 = Data(out)
    }

    /// Finish with msg2. Consumes the handshake; nil is final (a wrong length, or the relay did not prove it holds the pinned
    /// keys): the connection must be closed and never retried in the clear.
    public func finish(msg2: Data) -> RelayChannelSession? {
        guard state != nil, msg2.count == Self.msg2Length else { return nil }
        var st: OpaquePointer? = state
        state = nil
        var binding = [UInt8](repeating: 0, count: 32)
        var session: OpaquePointer?
        let rc: Int32 = msg2.withUnsafeBytes { m in
            pizzini_relay_channel_finish(&st, m.bindMemory(to: UInt8.self).baseAddress, UInt(msg2.count), &binding, &session)
        }
        guard rc == PIZZINI_OK, let session else { return nil }
        return RelayChannelSession(handle: session, binding: Data(binding))
    }

    deinit {
        if let st = state { pizzini_relay_channel_free_state(st) }
    }
}

/// An established channel. `seal` and `open` are serialised by an internal lock, so the host may call `seal` from any thread
/// as long as it also sends the result in the order it sealed it (`RelayClient` does both under one lock).
public final class RelayChannelSession: @unchecked Sendable {
    private var handle: OpaquePointer?
    private let lock = NSLock()
    /// 32 bytes both sides derive and no one else can: what HELLO v5 signs so it cannot be replayed on another channel.
    public let binding: Data

    init(handle: OpaquePointer, binding: Data) {
        self.handle = handle
        self.binding = binding
    }

    /// Records for `data` (any length). nil only if the session is closed.
    public func seal(_ data: Data) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard let handle else { return nil }
        var out = [UInt8](repeating: 0, count: data.count + (data.count / 16384 + 1) * 18)
        var written: UInt = 0
        let rc: Int32 = data.withUnsafeBytes { d in
            out.withUnsafeMutableBufferPointer { o in
                pizzini_relay_channel_seal(
                    handle, d.bindMemory(to: UInt8.self).baseAddress, UInt(data.count), o.baseAddress, UInt(o.count), &written)
            }
        }
        return rc == PIZZINI_OK ? Data(out.prefix(Int(written))) : nil
    }

    /// The plaintext of every record that `bytes` (any chunking, possibly empty) completes. nil is FINAL: a record did not
    /// authenticate or has an impossible length, so the connection must be closed.
    public func open(_ bytes: Data) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        guard let handle else { return nil }
        var out = [UInt8](repeating: 0, count: bytes.count + 16 * 1024)
        var written: UInt = 0
        let rc: Int32 = bytes.withUnsafeBytes { d in
            out.withUnsafeMutableBufferPointer { o in
                pizzini_relay_channel_open(
                    handle, d.bindMemory(to: UInt8.self).baseAddress, UInt(bytes.count), o.baseAddress, UInt(o.count), &written)
            }
        }
        return rc == PIZZINI_OK ? Data(out.prefix(Int(written))) : nil
    }

    /// Release the native state now; later calls return nil.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        if let h = handle { pizzini_relay_channel_free_session(h) }
        handle = nil
    }

    deinit { close() }
}
