import Foundation
import PizziniCryptoCore
import Testing

@Suite("Random bytes are checked")
struct RandomBytesTests {
    @Test("gives exactly the asked length, fresh each time")
    func length() throws {
        #expect(try randomBytes(0).isEmpty)
        let first = try randomBytes(32), second = try randomBytes(32)
        #expect(first.count == 32 && first != second)
    }

    @Test("no source drops the result of the system generator")
    func noDiscardedResult() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        var offenders: [String] = []
        var seen = 0
        for directory in ["pizzini/pizzini", "swift/Sources"] {
            let files = FileManager.default.enumerator(at: root.appendingPathComponent(directory), includingPropertiesForKeys: nil)
            while let file = files?.nextObject() as? URL {
                guard file.pathExtension == "swift" else { continue }
                seen += 1
                let source = try String(contentsOf: file, encoding: .utf8)
                // `_ = SecRandomCopyBytes(...)`, also through a buffer closure.
                if source.range(
                    of: #"_ = (\w+\.withUnsafeMutable\w*\s*\{[^\n]*\n\s*)?SecRandomCopyBytes"#,
                    options: .regularExpression) != nil {
                    offenders.append(file.lastPathComponent)
                }
            }
        }
        #expect(seen > 100)
        #expect(offenders == [])
    }
}
