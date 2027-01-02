import Foundation
import Testing
@testable import pizzini

/// Replays the byte rules for audio from the vector file that `client-core`
/// and Android replay too, so the three copies cannot drift apart.
@Suite("Audio tag stripper")
struct AudioTagStripperTests {
    struct Vector: Decodable, Sendable, CustomTestStringConvertible {
        let name: String
        let rule: String
        let input: String
        let output: String?
        let refused: Bool
        var testDescription: String { name }
    }

    static let vectors: [Vector] = {
        struct File: Decodable { let vectors: [Vector] }
        // <repo>/client-core/tests/vectors/, found from this source file.
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("client-core/tests/vectors/media_strip_vectors.json")
        let all = (try? JSONDecoder().decode(File.self, from: Data(contentsOf: url)))?.vectors ?? []
        return all.filter { $0.rule == "id3_ape" || $0.rule == "wav" }
    }()

    @Test("the shared audio vectors are present")
    func vectorsLoaded() {
        #expect(Self.vectors.filter { $0.rule == "id3_ape" }.count >= 10)
        #expect(Self.vectors.filter { $0.rule == "wav" }.count >= 4)
    }

    @Test("byte rules match the shared vectors", arguments: vectors)
    func replay(_ vector: Vector) throws {
        let strip = vector.rule == "wav" ? AudioTagStripper.stripWAV : AudioTagStripper.stripID3
        let input = mediaVectorBytes(vector.input)
        if vector.refused {
            #expect(throws: AudioTagStripper.Failure.refused) { _ = try strip(input) }
        } else {
            let expected = try #require(vector.output)
            #expect(try strip(input) == mediaVectorBytes(expected))
        }
    }

    @Test("an APE size near the u32 limit does not wrap")
    func hugeApeSize() {
        let footer = mediaVectorBytes(
            "4150455441474558 D0070000 FFFFFFFF 01000000 00000080 0000000000000000")
        #expect(throws: AudioTagStripper.Failure.refused) {
            _ = try AudioTagStripper.stripID3(mediaVectorBytes("FFFB9000") + footer)
        }
    }

    @Test("bytes behind the declared RIFF size are dropped")
    func bytesBehindRiff() throws {
        let wav = mediaVectorBytes(
            "52494646 18000000 57415645 666D7420 00000000 64617461 04000000 01020304")
        #expect(try AudioTagStripper.stripWAV(wav + Data("secret".utf8)) == wav)
    }
}
