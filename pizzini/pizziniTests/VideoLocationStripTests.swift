import AVFoundation
import Foundation
import Testing
@testable import pizzini

/// The send path for a QuickTime movie that carries a location, a device
/// model and a capture time, as the iPhone camera writes them. The
/// fixture is a 2 second 64x64 clip made with ffmpeg
/// (`-movflags use_metadata_tags`, location `+52.5200+013.4050`, model
/// `iPhone 19 Pro`, creation time 2026-12-15).
///
/// The send path stages files under the shared staging root, which the
/// staging tests purge as a whole. The tests therefore live in an extension
/// of that serialized suite instead of running beside it.
extension AttachmentStagingTests {
    private static let fixture = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .appendingPathComponent("Fixtures/location.mov")

    private func bytes(_ data: Data, contain text: String) -> Bool {
        data.range(of: Data(text.utf8)) != nil
    }

    private func metadataCount(_ url: URL) async throws -> Int {
        let asset = AVURLAsset(url: url)
        var count = 0
        for format in try await asset.load(.availableMetadataFormats) {
            count += try await asset.loadMetadata(for: format).count
        }
        return count
    }

    @Test func videoLocationFixtureCarriesTheLocationBeforeStripping() throws {
        let input = try Data(contentsOf: Self.fixture)
        #expect(bytes(input, contain: "+52.5200"))
        #expect(bytes(input, contain: "iPhone 19 Pro"))
    }

    @Test func videoLocationStrippedMovieHasNoLocationModelOrCreationTime() async throws {
        let input = try Data(contentsOf: Self.fixture)
        // The stripper blocks on the export, as the send path does from a
        // background queue, so it must not run on the cooperative pool.
        let out: Data = try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global().async {
                continuation.resume(with: Result {
                    try MetadataStripper.stripped(
                        input, filename: "location.mov", mimeType: "video/quicktime"
                    )
                })
            }
        }
        #expect(!bytes(out, contain: "+52.5200"))
        #expect(!bytes(out, contain: "013.4050"))
        #expect(!bytes(out, contain: "iPhone 19 Pro"))
        #expect(!bytes(out, contain: "com.apple.quicktime.location"))

        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("videoloc-\(UUID().uuidString).mov")
        defer { try? FileManager.default.removeItem(at: url) }
        try out.write(to: url)
        #expect(try await metadataCount(url) == 0)
        let asset = AVURLAsset(url: url)
        #expect(try await asset.load(.creationDate) == nil)
        let seconds = try await asset.load(.duration).seconds
        #expect(abs(seconds - 2.0) <= 0.05)
        #expect(try await asset.loadTracks(withMediaType: .video).count == 1)
    }
}
