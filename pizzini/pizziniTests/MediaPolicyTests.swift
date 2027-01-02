import Foundation
import ImageIO
import Testing
import UniformTypeIdentifiers
@testable import pizzini

/// Hex text ("49 49 2A 00", spaces ignored) to bytes. `??` stands for
/// four arbitrary bytes and is written as `00000000` in the vectors.
func mediaVectorBytes(_ hex: String) -> Data {
    let digits = hex.filter { !$0.isWhitespace }
    var out = Data()
    var i = digits.startIndex
    while i < digits.endIndex {
        let j = digits.index(i, offsetBy: 2)
        out.append(UInt8(digits[i..<j], radix: 16)!)
        i = j
    }
    return out
}

/// Vectors shared by every platform (mirrored from the attachment media
/// vector table so that Swift, Kotlin and Rust agree on the same lists).
@Suite("Attachment media vectors")
struct AttachmentMediaVectorTests {
    static let policyVectors: [(String, MediaSniff.Policy)] = [
        ("a.jpg", .clean), ("A.JPG", .clean), ("a.jfif", .clean), ("a.jpe", .clean),
        ("a.heic", .clean), ("a.mov", .clean), ("a.m4a", .clean), ("a.mp3", .clean),
        ("a.aac", .clean), ("a.wav", .clean), ("a.caf", .clean),
        ("a.tif", .refuse), ("a.tiff", .refuse), ("a.dng", .refuse), ("a.cr3", .refuse),
        ("a.avif", .refuse), ("a.3gp", .refuse), ("a.mkv", .refuse), ("a.webm", .refuse),
        ("a.avi", .refuse), ("a.flac", .refuse), ("a.ogg", .refuse), ("a.opus", .refuse),
        ("a.aiff", .refuse),
        ("a.pdf", .other), ("a.zip", .other), ("a.txt", .other), ("photo", .other),
        ("a.tar.gz", .other), (".jpg", .clean),
    ]

    static let sniffVectors: [(String, Bool)] = [
        ("49492A00", true), ("4D4D002A", true), ("4F676753", true), ("664C6143", true),
        ("1A45DFA3", true), ("3026B2758E66CF11", true),
        ("52494646 00000000 41564920", true),
        ("464F524D 00000000 41494646", true), ("464F524D 00000000 41494643", true),
        ("4D546864", true), ("0000000C6A502020", true), ("FF0A", true),
        ("FFD8FF", false), ("89504E470D0A1A0A", false),
        ("52494646 00000000 57415645", false), ("52494646 00000000 57454250", false),
        ("00000018667479706D703432", false), ("", false), ("49492A", false),
    ]

    @Test("media_policy vectors", arguments: policyVectors)
    func policy(_ vector: (String, MediaSniff.Policy)) {
        #expect(MediaSniff.policy(forFilename: vector.0) == vector.1)
    }

    @Test("sniff_refused vectors", arguments: sniffVectors)
    func sniff(_ vector: (String, Bool)) {
        #expect(MediaSniff.isRefused(mediaVectorBytes(vector.0)) == vector.1)
    }
}

@Suite("Media policy in MetadataStripper")
struct MediaPolicyTests {
    private func jpegWithGPS() throws -> Data {
        let ctx = CGContext(
            data: nil, width: 4, height: 4, bitsPerComponent: 8, bytesPerRow: 0,
            space: CGColorSpaceCreateDeviceRGB(),
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        )!
        ctx.setFillColor(CGColor(red: 1, green: 0, blue: 0, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: 4, height: 4))
        let buf = NSMutableData()
        let dst = CGImageDestinationCreateWithData(
            buf as CFMutableData, UTType.jpeg.identifier as CFString, 1, nil
        )!
        let gps: [CFString: Any] = [
            kCGImagePropertyGPSLatitude: 47.3769, kCGImagePropertyGPSLongitude: 8.5417,
            kCGImagePropertyGPSLatitudeRef: "N", kCGImagePropertyGPSLongitudeRef: "E",
        ]
        CGImageDestinationAddImage(
            dst, ctx.makeImage()!, [kCGImagePropertyGPSDictionary: gps] as CFDictionary
        )
        #expect(CGImageDestinationFinalize(dst))
        return buf as Data
    }

    private func hasGPS(_ data: Data) -> Bool {
        guard let src = CGImageSourceCreateWithData(data as CFData, nil),
              let p = CGImageSourceCopyPropertiesAtIndex(src, 0, nil) as? [CFString: Any]
        else { return false }
        return p[kCGImagePropertyGPSDictionary] != nil
    }

    private func refused(_ data: Data, _ name: String) -> Bool {
        do {
            _ = try MetadataStripper.stripped(data, filename: name, mimeType: "application/octet-stream")
            return false
        } catch MetadataStripper.StripError.unsupportedMedia {
            return true
        } catch {
            return false
        }
    }

    @Test("formats the app cannot clean are refused by extension")
    func refusedByExtension() {
        let body = Data("not looked at".utf8)
        for name in ["a.dng", "a.flac", "a.tiff", "a.tif", "a.avif", "a.mkv", "a.ogg", "a.3gp"] {
            #expect(refused(body, name), "\(name)")
        }
    }

    @Test("a TIFF is refused even under a JPEG name")
    func refusedByContent() {
        let tiff = mediaVectorBytes("49492A00 08000000 0000")
        #expect(refused(tiff, "holiday.jpg"))
        #expect(refused(tiff, "holiday.dat"))
        #expect(refused(mediaVectorBytes("664C6143 00000000"), "song.bin"))
    }

    @Test("a JPEG under a foreign extension is cleaned by its content")
    func contentBeforeExtension() throws {
        let original = try jpegWithGPS()
        #expect(hasGPS(original))
        let out = try MetadataStripper.stripped(original, filename: "x.dat", mimeType: "application/octet-stream")
        #expect(!hasGPS(out))
        let asJfif = try MetadataStripper.stripped(original, filename: "x.jfif", mimeType: "image/jpeg")
        #expect(!hasGPS(asJfif))
    }

    @Test("a photo extension on bytes that are no photo is not sent")
    func cleanExtensionWithoutContainer() {
        let junk = Data((0..<64).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 3) })
        #expect(throws: MetadataStripper.StripError.decodeFailed) {
            _ = try MetadataStripper.stripped(junk, filename: "a.jpg", mimeType: "image/jpeg")
        }
        #expect(throws: MetadataStripper.StripError.decodeFailed) {
            _ = try MetadataStripper.stripped(junk, filename: "a.mp4", mimeType: "video/mp4")
        }
    }

    @Test("an unreadable PDF is refused instead of passed through")
    func unreadablePDF() {
        let junk = Data((0..<256).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 11) })
        #expect(throws: MetadataStripper.StripError.decodeFailed) {
            _ = try MetadataStripper.stripped(junk, filename: "a.pdf", mimeType: "application/pdf")
        }
    }

    @Test("mp3, aac and wav are sent without their tags")
    func audioIsCleaned() throws {
        let frames = mediaVectorBytes("FFFB9000AABBCCDD")
        let tagged = mediaVectorBytes("494433 0300 00 00000005 4142434445") + frames
        for name in ["a.mp3", "a.aac", "a.bin"] {
            #expect(try MetadataStripper.stripped(tagged, filename: name, mimeType: "audio/mpeg") == frames, "\(name)")
        }
        // No ID3 head: the name decides, and the trailing tag still goes.
        let tail = Data("TAG".utf8) + Data(count: 125)
        #expect(try MetadataStripper.stripped(frames + tail, filename: "a.mp3", mimeType: "audio/mpeg") == frames)
        let wav = mediaVectorBytes(
            "52494646 28000000 57415645 666D7420 04000000 01000100 4C495354 04000000 494E464F 64617461 04000000 01020304")
        let cleaned = mediaVectorBytes(
            "52494646 1C000000 57415645 666D7420 04000000 01000100 64617461 04000000 01020304")
        #expect(try MetadataStripper.stripped(wav, filename: "a.wav", mimeType: "audio/wav") == cleaned)
    }

    @Test("a damaged or mislabelled audio file is not sent")
    func damagedAudio() {
        let overlong = mediaVectorBytes("494433 0300 00 0000007F 4142 FFFB9000")
        #expect(throws: MetadataStripper.StripError.decodeFailed) {
            _ = try MetadataStripper.stripped(overlong, filename: "a.mp3", mimeType: "audio/mpeg")
        }
        #expect(throws: MetadataStripper.StripError.decodeFailed) {
            _ = try MetadataStripper.stripped(Data("anything".utf8), filename: "a.wav", mimeType: "audio/wav")
        }
    }

    @Test("a text file that merely starts with ID3 passes through")
    func textStartingWithID3() throws {
        let text = Data("ID3 notes for the meeting".utf8)
        let out = try MetadataStripper.stripped(text, filename: "notes.txt", mimeType: "text/plain")
        #expect(out == text)
    }
}
