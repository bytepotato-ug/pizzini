import Foundation
import PizziniCryptoCore
@testable import pizzini

extension SignedDeviceList {
    /// A list signed by `main` (a real primary store) naming device 1 with main's own
    /// key and every other id in `ids` with the key of a fresh throw-away device.
    static func testList(counter: UInt32, for main: Session, ids: [UInt8] = [1, 2], keys: [UInt8: Data] = [:]) throws -> SignedDeviceList {
        var entries: [DeviceList.Entry] = []
        for id in ids {
            let key: Data
            if id == 1 { key = try main.devicePublic() }
            else if let k = keys[id] { key = k }
            else { key = try Session().devicePublic() }
            entries.append(.init(id: id, addedAt: UInt64(id) * 10, devicePub: key))
        }
        return try SignedDeviceList.sign(counter: counter, entries: entries, with: main)
    }
}
