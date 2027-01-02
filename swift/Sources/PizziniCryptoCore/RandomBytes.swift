import Foundation
import Security

public struct RandomBytesError: Error {
    public let status: OSStatus
}

/// `count` bytes from the system's random generator. Throws when it gives
/// none: a buffer left at zero must never be used as if it were random.
public func randomBytes(_ count: Int) throws -> Data {
    var data = Data(count: count)
    let status = data.withUnsafeMutableBytes { buffer in
        buffer.baseAddress.map { SecRandomCopyBytes(kSecRandomDefault, count, $0) } ?? errSecSuccess
    }
    guard status == errSecSuccess else { throw RandomBytesError(status: status) }
    return data
}
