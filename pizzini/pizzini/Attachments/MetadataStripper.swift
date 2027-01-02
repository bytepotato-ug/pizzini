import Foundation
import ImageIO
import UniformTypeIdentifiers
import AVFoundation
import PDFKit

/// Strips identifying metadata from media files BEFORE they leave the
/// device. Threat model:
///
/// - **Removable**: EXIF tags (location, timestamp, software,
///   camera make/model + serial), XMP edit-history, IPTC, GPS — anything
///   in container metadata. `CGImageDestination` rebuilds the file
///   without these.
/// - **NOT removable**: PRNU (Photo Response Non-Uniformity) — the
///   sensor's unique noise pattern in the pixel data. Voice-biometric
///   features in audio waveforms. The brief explicitly forbids
///   PRNU-anonymization passes — current research shows
///   detection-of-anonymization wins, and a "this image was anonymized"
///   signal becomes prosecutorial evidence in a leak case. Pizzini's
///   honest answer: strip what we can, surface the un-removable risk
///   in UI copy, recommend a borrowed device for highest-risk material.
///
/// Pass-through is the default for anything we don't recognise — Tier
/// 1 (text) and Tier 2 (archives) need no stripping. Tier 4: PZ-L5 now
/// strips a PDF's document-info dictionary (author / creator / producer
/// / title / dates) via PDFKit, but XMP packets, annotations, and
/// embedded-font names can still carry identifying data — so the
/// attach-time warning is deliberately KEPT. We clean what we can clean
/// cleanly; we do not claim a fully-scrubbed PDF. Office formats
/// (doc/docx/…) remain warn-only (no reliable in-process scrubber).
enum MetadataStripper {
    enum StripError: Error, Equatable {
        case decodeFailed
        case encodeFailed
        /// A photo, video or audio format whose hidden information the app
        /// cannot remove. The file is not sent; the caller shows a line that
        /// names the formats which do work.
        case unsupportedMedia
        case underlying(String)
    }

    /// Top-level entry. Decides from the first bytes first and from the
    /// extension second, because a renamed file keeps its metadata, and
    /// returns the bytes to put on the wire (unchanged only for files that
    /// are neither photo, video nor audio).
    static func stripped(_ data: Data, filename: String, mimeType: String) throws -> Data {
        let lowerExt = (FilenameSanitizer.trailingExtension(of: filename) ?? "")
            .lowercased()
        let policy = MediaSniff.policy(forFilename: filename)
        // Known formats that cannot be cleaned are refused whatever the
        // file is called.
        if policy == .refuse || MediaSniff.isRefused(data) || MediaSniff.isRefusedBrand(data) {
            throw StripError.unsupportedMedia
        }
        if let container = MediaSniff.container(of: data) {
            switch container {
            case .jpeg, .png, .webp, .heif:
                return try stripImageMetadata(data)
            case .gif:
                // PZ-L5: GIF gets a dedicated path, because its frame
                // timing and loop count must survive the rebuild.
                return try stripGIFMetadata(data)
            case .isoMedia(let ext):
                // AV stripping is async and needs a temp file round trip.
                // The synchronous wrapper blocks the caller;
                // ChatStore.sendFile dispatches off the main thread.
                return try awaitAVStrip(data, ext: ext)
            case .wave:
                return try stripAudio(data, with: AudioTagStripper.stripWAV)
            case .id3:
                return try stripAudio(data, with: AudioTagStripper.stripID3)
            }
        }
        // Raw MPEG and ADTS frames carry no magic number, so the name
        // decides: tags are cut from both ends.
        if lowerExt == "mp3" || lowerExt == "aac" {
            return try stripAudio(data, with: AudioTagStripper.stripID3)
        }
        // A photo or video extension on bytes that match no container the
        // app can clean: refuse, because what cannot be read cannot be cleaned.
        if policy == .clean && lowerExt != "caf" {
            throw StripError.decodeFailed
        }
        // PZ-L5: PDF stays Tier-4 (authorLeakingDoc) for the attach-time
        // warning, but its document-info dictionary is stripped on the way
        // out.
        if lowerExt == "pdf" {
            return try stripPDFMetadata(data)
        }
        if lowerExt == "caf" {
            // Voice notes: keep only the chunks needed to play the audio.
            // A CAF that does not parse is REFUSED: we cannot tell what
            // metadata (names, locations, device tags) it carries, so it
            // must not leave the phone. The caller shows its usual
            // "couldn't process" line.
            do {
                return try CAFAudio.stripped(data)
            } catch {
                throw StripError.decodeFailed
            }
        }
        // Tier 1, 2, the rest of Tier 4 (Office), 5: pass through. We do
        // not strip what we do not understand; the warning copy at attach
        // and receive time is the user-facing safety net.
        return data
    }

    // MARK: - Audio strip

    private static func stripAudio(
        _ data: Data, with rule: (Data) throws -> Data
    ) throws -> Data {
        do {
            return try rule(data)
        } catch {
            throw StripError.decodeFailed
        }
    }

    // MARK: - Image strip

    /// CGImageSource → CGImageDestination round-trip with metadata
    /// suppressed. Preserves the pixel data + critical color metadata
    /// (orientation, ICC profile so image renders the same) while
    /// dropping EXIF, GPS, IPTC, XMP, MakerNote, TIFF auxiliaries.
    private static func stripImageMetadata(_ data: Data) throws -> Data {
        guard let src = CGImageSourceCreateWithData(data as CFData, nil) else {
            throw StripError.decodeFailed
        }
        // CGImageDestination needs a UTType — pull it from the source.
        // Falling back to JPEG would change the file format on the
        // wire, surprising the recipient; throw instead.
        guard let typeId = CGImageSourceGetType(src) else {
            throw StripError.decodeFailed
        }
        let count = CGImageSourceGetCount(src)
        guard count > 0 else { throw StripError.decodeFailed }

        let outBuf = NSMutableData()
        guard let dst = CGImageDestinationCreateWithData(
            outBuf as CFMutableData, typeId, count, nil
        ) else {
            throw StripError.encodeFailed
        }

        // Per-image rebuild. Clearing the XMP block alone (via
        // `kCGImageDestinationMetadata`) leaves the EXIF / TIFF / GPS
        // / IPTC / Maker dictionaries intact — those carry GPS, camera
        // serial, software version, the actually fingerprinting tags.
        // Set each of those keys to `kCFNull` to instruct
        // ImageIO to *drop* them on write. Orientation is preserved
        // from the source so the recipient sees the same picture; ICC
        // colour profile is preserved by ImageIO automatically.
        let blank = CGImageMetadataCreateMutable()
        for i in 0..<count {
            var perImageOpts: [CFString: Any] = [
                kCGImageDestinationMetadata: blank,
                kCGImagePropertyExifDictionary: kCFNull as Any,
                kCGImagePropertyTIFFDictionary: kCFNull as Any,
                kCGImagePropertyGPSDictionary: kCFNull as Any,
                kCGImagePropertyIPTCDictionary: kCFNull as Any,
                kCGImagePropertyExifAuxDictionary: kCFNull as Any,
                // Format-specific dictionaries. ImageIO on recent iOS
                // *does* drop PNG `tEXt`/`iTXt`/`zTXt` chunks during a
                // round-trip, but the behaviour is implementation
                // detail, not contract — explicitly clearing the
                // dict pins the strip behavior across iOS releases.
                // PNG carries Author/Copyright/CreationTime/Software
                // in this dictionary; HEICS / JFIF / TGA / WebP have
                // their own dicts that can carry source-app fingerprints.
                kCGImagePropertyPNGDictionary: kCFNull as Any,
                kCGImagePropertyJFIFDictionary: kCFNull as Any,
                kCGImagePropertyHEICSDictionary: kCFNull as Any,
                kCGImagePropertyTGADictionary: kCFNull as Any,
                kCGImagePropertyWebPDictionary: kCFNull as Any,
                kCGImagePropertyMakerCanonDictionary: kCFNull as Any,
                kCGImagePropertyMakerNikonDictionary: kCFNull as Any,
                kCGImagePropertyMakerAppleDictionary: kCFNull as Any,
                kCGImagePropertyMakerMinoltaDictionary: kCFNull as Any,
                kCGImagePropertyMakerOlympusDictionary: kCFNull as Any,
                kCGImagePropertyMakerPentaxDictionary: kCFNull as Any,
                kCGImagePropertyMakerFujiDictionary: kCFNull as Any,
            ]
            if let srcProps = CGImageSourceCopyPropertiesAtIndex(src, i, nil)
                as? [CFString: Any],
               let orientation = srcProps[kCGImagePropertyOrientation]
            {
                perImageOpts[kCGImagePropertyOrientation] = orientation
            }
            CGImageDestinationAddImageFromSource(
                dst, src, i, perImageOpts as CFDictionary
            )
        }
        guard CGImageDestinationFinalize(dst) else {
            throw StripError.encodeFailed
        }
        return outBuf as Data
    }

    // MARK: - GIF strip

    /// GIF metadata strip that PRESERVES animation. A plain
    /// `stripImageMetadata` round-trip would drop the container loop
    /// count (a file-level property set via `CGImageDestinationSet
    /// Properties`, not per-frame) and could lose the per-frame delays —
    /// turning an animated GIF into a still or a wrong-speed loop. So we
    /// carry forward ONLY the timing keys (`GIFDelayTime` /
    /// `GIFUnclampedDelayTime` per frame, `GIFLoopCount` at the
    /// container) and drop everything else: the XMP packet plus any
    /// Exif/TIFF/GPS/IPTC dictionaries a tool may have stuffed alongside
    /// (comment-extension software/author tags go with the XMP/metadata
    /// rebuild).
    private static func stripGIFMetadata(_ data: Data) throws -> Data {
        guard let src = CGImageSourceCreateWithData(data as CFData, nil) else {
            throw StripError.decodeFailed
        }
        let gifType = UTType.gif.identifier as CFString
        // Extension said .gif but the bytes aren't a GIF: don't silently
        // transcode into another format (would surprise the recipient).
        guard CGImageSourceGetType(src) == gifType else {
            throw StripError.decodeFailed
        }
        let count = CGImageSourceGetCount(src)
        guard count > 0 else { throw StripError.decodeFailed }

        let outBuf = NSMutableData()
        guard let dst = CGImageDestinationCreateWithData(
            outBuf as CFMutableData, gifType, count, nil
        ) else {
            throw StripError.encodeFailed
        }

        // Container-level: preserve ONLY the loop count (0 == loop
        // forever, the GIF default); drop every other container property.
        let containerProps = CGImageSourceCopyProperties(src, nil) as? [CFString: Any]
        let srcGIF = containerProps?[kCGImagePropertyGIFDictionary] as? [CFString: Any]
        let loopCount = srcGIF?[kCGImagePropertyGIFLoopCount] ?? 0
        CGImageDestinationSetProperties(dst, [
            kCGImagePropertyGIFDictionary: [
                kCGImagePropertyGIFLoopCount: loopCount,
            ],
        ] as CFDictionary)

        for i in 0..<count {
            // Carry forward only the per-frame timing.
            var frameGIF: [CFString: Any] = [:]
            if let props = CGImageSourceCopyPropertiesAtIndex(src, i, nil) as? [CFString: Any],
               let srcFrameGIF = props[kCGImagePropertyGIFDictionary] as? [CFString: Any] {
                if let delay = srcFrameGIF[kCGImagePropertyGIFDelayTime] {
                    frameGIF[kCGImagePropertyGIFDelayTime] = delay
                }
                if let unclamped = srcFrameGIF[kCGImagePropertyGIFUnclampedDelayTime] {
                    frameGIF[kCGImagePropertyGIFUnclampedDelayTime] = unclamped
                }
            }
            let opts: [CFString: Any] = [
                // Drop the XMP packet.
                kCGImageDestinationMetadata: CGImageMetadataCreateMutable(),
                // Keep only timing in the GIF dict.
                kCGImagePropertyGIFDictionary: frameGIF,
                // Belt-and-suspenders: null any fingerprinting dicts.
                kCGImagePropertyExifDictionary: kCFNull as Any,
                kCGImagePropertyTIFFDictionary: kCFNull as Any,
                kCGImagePropertyGPSDictionary: kCFNull as Any,
                kCGImagePropertyIPTCDictionary: kCFNull as Any,
            ]
            CGImageDestinationAddImageFromSource(dst, src, i, opts as CFDictionary)
        }
        guard CGImageDestinationFinalize(dst) else {
            throw StripError.encodeFailed
        }
        return outBuf as Data
    }

    // MARK: - PDF strip

    /// PZ-L5: clear a PDF's document-info dictionary (Author, Creator,
    /// Producer, Title, Subject, Keywords, CreationDate, ModDate) via
    /// PDFKit, then re-serialize. Removes the most common PDF identity
    /// leak — the authoring app + author name + timestamps.
    ///
    /// LIMITATION (why the attach-time warning stays): PDFKit does not
    /// expose the XMP `/Metadata` stream, per-annotation data, or
    /// embedded-font names for removal, so a PDF authored by a tool that
    /// duplicates author/date into XMP may retain it. We strip what we
    /// can cleanly strip; we do not claim a fully-scrubbed PDF.
    private static func stripPDFMetadata(_ data: Data) throws -> Data {
        guard let doc = PDFDocument(data: data) else {
            // Not a parseable PDF (corrupt, or mislabeled). It may carry
            // author and producer data that cannot be removed, and the
            // sender would not learn that, so it is not sent.
            throw StripError.decodeFailed
        }
        // Empty (not nil) so the re-serialized PDF carries an empty Info
        // dictionary instead of the original author/app/date fields.
        doc.documentAttributes = [:]
        guard let out = doc.dataRepresentation() else {
            throw StripError.encodeFailed
        }
        return out
    }

    // MARK: - Audio / video strip

    /// AVAssetExportSession with an empty `metadata` array and the sharing
    /// filter, followed by `ISOBaseMedia.sanitize` on ISO containers. Uses the
    /// passthrough preset to avoid a lossy re-encode — speeds the
    /// strip from "minutes for a 4K clip" to "near-instant", and is
    /// the right semantics: we don't want to alter the recipient's
    /// view of the actual content.
    private static func awaitAVStrip(_ data: Data, ext: String) throws -> Data {
        // AVAssetExportSession needs a file URL on the input side.
        // Stage to files under `AttachmentStaging`. iOS does not clear the
        // temporary directory on demand, so the `defer` below is the normal
        // cleanup and the launch and wipe purges cover a kill mid-export.
        let inURL = try AttachmentStaging.makeURL(prefix: "av-in", filename: "in.\(ext)")
        let outURL = try AttachmentStaging.makeURL(prefix: "av-out", filename: "out.\(ext)")
        defer {
            AttachmentStaging.remove(inURL)
            AttachmentStaging.remove(outURL)
        }
        try data.write(to: inURL, options: [.atomic])

        // iOS 18 deprecated `AVAsset(url:)`, `exportAsynchronously(...)`,
        // `session.error`, and `session.status`. Migrated to the
        // async `export(to:as:) async throws` and the explicit
        // `AVURLAsset(url:)` initialiser. The semaphore bridge keeps
        // the sync facade (callers run on `DispatchQueue.global` and
        // aren't async themselves) — sync-over-async is a known
        // anti-pattern, but rewriting every send call-site to async
        // is out of scope for a deprecation cleanup. Localised here
        // so the rest of the codebase keeps its current shape.
        let asset = AVURLAsset(url: inURL)
        guard let session = AVAssetExportSession(
            asset: asset, presetName: AVAssetExportPresetPassthrough
        ) else {
            throw StripError.encodeFailed
        }
        // `metadata = []` alone does not clear what the source container
        // carries: under passthrough the QuickTime location and model
        // entries survive it (measured). The sharing filter drops them,
        // and the byte walker below removes what is left, including the
        // creation times the exporter writes anew.
        session.metadata = []
        session.metadataItemFilter = AVMetadataItemFilter.forSharing()
        // An output type the exporter does not support must be an error,
        // not an uncatchable Objective-C exception inside `export`.
        guard let outputFileType = avFileType(forExt: ext),
              session.supportedFileTypes.contains(outputFileType) else {
            throw StripError.encodeFailed
        }

        let semaphore = DispatchSemaphore(value: 0)
        var exportError: Error?
        // Detached: the caller blocks on the semaphore below, and a plain `Task` would inherit the
        // main actor from this type and wait for a main thread that may itself be busy, which turns
        // a slow main actor into a false export timeout.
        let task = Task.detached {
            do {
                try await session.export(to: outURL, as: outputFileType)
            } catch {
                exportError = error
            }
            semaphore.signal()
        }
        let waitResult = semaphore.wait(timeout: .now() + 60)
        if waitResult == .timedOut {
            task.cancel()
            throw StripError.underlying("AVAssetExportSession export timed out after 60s")
        }
        if let exportError {
            throw StripError.underlying("\(exportError)")
        }
        // Read into memory, not mapped: the walker writes into the bytes,
        // and a mapped file is read-only.
        var out = try Data(contentsOf: outURL)
        if isoBaseMediaExtensions.contains(ext.lowercased()) {
            do {
                try ISOBaseMedia.sanitize(&out)
            } catch {
                throw StripError.decodeFailed
            }
        }
        return out
    }

    private static func avFileType(forExt ext: String) -> AVFileType? {
        switch ext.lowercased() {
        case "mov": return .mov
        case "mp4", "m4v": return .mp4
        case "m4a": return .m4a
        default:    return nil
        }
    }

    // MARK: - Extension sets

    /// Extensions of the still image formats the ImageIO rebuild cleans.
    /// TIFF is not among them: its rebuild keeps tags the app cannot
    /// reliably drop, so it is refused instead.
    static let imageExtensions: Set<String> = [
        "jpg", "jpeg", "jpe", "jfif", "png", "heic", "heif", "webp",
    ]
    private static let isoBaseMediaExtensions: Set<String> = [
        "mov", "mp4", "m4v", "m4a",
    ]
}
