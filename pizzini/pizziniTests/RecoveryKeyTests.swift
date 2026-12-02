import Foundation
import Testing
@testable import pizzini

@Suite("Recovery key encoding")
struct RecoveryKeyTests {
    @Test("shape: 8 groups of 4, Crockford alphabet without I L O U")
    func shape() {
        let key = RecoveryKey.generate()
        #expect(key.groups.count == 8)
        #expect(key.groups.allSatisfy { $0.count == 4 })
        let alphabet = Set("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
        #expect(key.groups.joined().allSatisfy { alphabet.contains($0) })
        #expect(!key.displayString.contains(where: { "ILOU".contains($0) }))
        #expect(key.displayString.split(separator: " ").count == 8)
    }

    @Test("round trip, including sloppy input")
    func roundTrip() throws {
        for _ in 0..<50 {
            let key = RecoveryKey.generate()
            #expect(try RecoveryKey.parse(key.displayString).get() == key)
            // lower case, hyphens and no separators
            #expect(try RecoveryKey.parse(key.groups.joined(separator: "-").lowercased()).get() == key)
            #expect(try RecoveryKey.parse(key.groups.joined()).get() == key)
        }
    }

    @Test("look-alike characters are read the way Crockford base32 defines")
    func lookAlikes() throws {
        // Find a key whose text contains 0 or 1 and check O, I and L read back to the same key.
        var tried = 0
        while tried < 200 {
            tried += 1
            let key = RecoveryKey.generate()
            let text = key.displayString
            guard text.contains("0") || text.contains("1") else { continue }
            let sloppy = text.replacingOccurrences(of: "0", with: "o").replacingOccurrences(of: "1", with: "l")
            #expect(try RecoveryKey.parse(sloppy).get() == key)
            return
        }
        Issue.record("no key with 0 or 1 in 200 tries")
    }

    @Test("every single-character mistake is caught by the check value")
    func singleCharacterErrors() {
        let key = RecoveryKey(bytes: Data((0..<16).map { UInt8($0 * 13 + 5) }))
        let text = Array(key.groups.joined())
        let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
        var undetected = 0
        for i in 0..<text.count {
            for c in alphabet where c != text[i] {
                var t = text
                t[i] = c
                if case .success = RecoveryKey.parse(String(t)) { undetected += 1 }
            }
        }
        #expect(undetected == 0)
    }

    @Test("wrong length and invalid characters")
    func rejects() {
        let key = RecoveryKey.generate()
        #expect(RecoveryKey.parse(String(key.groups.joined().dropLast())) == .failure(.wrongLength))
        #expect(RecoveryKey.parse(key.groups.joined() + "A") == .failure(.wrongLength))
        #expect(RecoveryKey.parse("") == .failure(.wrongLength))
        var chars = Array(key.groups.joined())
        chars[3] = "U"
        #expect(RecoveryKey.parse(String(chars)) == .failure(.invalidCharacter))
        chars[3] = "!"
        #expect(RecoveryKey.parse(String(chars)) == .failure(.invalidCharacter))
    }

    @Test("keys are random")
    func random() {
        #expect(Set((0..<20).map { _ in RecoveryKey.generate().bytes }).count == 20)
    }

    @Test("confirmation asks for three distinct groups and accepts them leniently")
    func confirmation() {
        let key = RecoveryKey.generate()
        let positions = RecoveryKey.confirmationPositions()
        #expect(positions.count == 3 && Set(positions).count == 3 && positions == positions.sorted())
        #expect(positions.allSatisfy { (0..<8).contains($0) })
        for p in positions { #expect(key.confirms(group: p, input: key.groups[p].lowercased())) }
        #expect(!key.confirms(group: positions[0], input: key.groups[(positions[0] + 1) % 8]))
        #expect(!key.confirms(group: 9, input: "AAAA"))
    }
}
