import Foundation
import Testing
@testable import pizzini

/// Byte vectors for the ISO base media walker. Boxes are assembled by hand
/// so the expectations do not depend on what any encoder writes.
@Suite struct ISOBaseMediaTests {
    private static func u32(_ v: UInt32) -> [UInt8] {
        [UInt8(v >> 24), UInt8((v >> 16) & 255), UInt8((v >> 8) & 255), UInt8(v & 255)]
    }
    private static func box(_ type: String, _ content: [UInt8]) -> [UInt8] {
        u32(UInt32(8 + content.count)) + Array(type.utf8) + content
    }
    private static let t0: [UInt8] = [0xDC, 0x89, 0x85, 0x00]
    private static let t1: [UInt8] = [0xDC, 0x89, 0x85, 0x01]
    private static let big: [UInt8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]

    private static func mvhd(version: UInt8 = 0) -> [UInt8] {
        box("mvhd", [version, 0, 0, 0] + t0 + t1 + u32(1000) + u32(2000))
    }
    private static func tkhd() -> [UInt8] {
        box("tkhd", [1, 0, 0, 7] + big + big + u32(1) + u32(0))
    }
    private static func mdhd() -> [UInt8] {
        box("mdhd", [0, 0, 0, 0] + t0 + t0 + u32(600) + u32(1200))
    }
    private static func hdlr(_ handler: String) -> [UInt8] {
        box("hdlr", [0, 0, 0, 0] + u32(0) + Array(handler.utf8) + [UInt8](repeating: 0, count: 12))
    }
    private static let ftyp = box("ftyp", Array("isom".utf8) + u32(512) + Array("isom".utf8))
    private static let udta = box("udta", box("xyz ", Array("+52.5200+013.4050/".utf8)))
    private static let meta = box("meta", [0, 0, 0, 0] + box("keys", Array("mdta".utf8)))

    private static func movie(handler: String = "vide", mvhdVersion: UInt8 = 0) -> [UInt8] {
        let mdia = box("mdia", mdhd() + hdlr(handler))
        let trak = box("trak", tkhd() + mdia)
        return ftyp + box("moov", mvhd(version: mvhdVersion) + trak + udta + meta)
    }

    @Test func zeroesTimesAndBlanksMetadataBoxesWithoutChangingLength() throws {
        let input = Self.movie()
        var data = Data(input)
        try ISOBaseMedia.sanitize(&data)
        #expect(data.count == input.count)
        let out = [UInt8](data)
        // Times: mvhd v0, tkhd v1, mdhd v0, each creation and modification.
        func range(of needle: [UInt8], in hay: [UInt8]) -> Int? {
            guard needle.count <= hay.count else { return nil }
            for i in 0...(hay.count - needle.count) where Array(hay[i..<(i + needle.count)]) == needle { return i }
            return nil
        }
        #expect(range(of: Self.t0, in: out) == nil)
        #expect(range(of: Self.t1, in: out) == nil)
        #expect(range(of: Self.big, in: out) == nil)
        #expect(range(of: Array("+52.5200".utf8), in: out) == nil)
        #expect(range(of: Array("mdta".utf8), in: out) == nil)
        // Only the five time fields, the two blanked boxes and their two
        // type fields differ; durations and scales are untouched.
        #expect(range(of: Array("udta".utf8), in: out) == nil)
        #expect(range(of: Array("meta".utf8), in: out) == nil)
        #expect(range(of: Array("free".utf8), in: out) != nil)
        #expect(range(of: Self.u32(1000) + Self.u32(2000), in: out) != nil)
        #expect(range(of: Self.u32(600) + Self.u32(1200), in: out) != nil)
    }

    @Test func refusesUnknownTimeBoxVersion() {
        var data = Data(Self.movie(mvhdVersion: 2))
        #expect(throws: ISOBaseMedia.Failure.refused) { try ISOBaseMedia.sanitize(&data) }
    }

    @Test func refusesBoxLargerThanTheFile() {
        var bytes = Self.movie()
        // Inflate the size of the moov box (starts right after ftyp).
        let at = Self.ftyp.count
        bytes.replaceSubrange(at..<(at + 4), with: Self.u32(0x7FFF_FFF0))
        var data = Data(bytes)
        #expect(throws: ISOBaseMedia.Failure.refused) { try ISOBaseMedia.sanitize(&data) }
    }

    @Test func refusesLargeSizeBeyondTheFileAndTooSmallSizes() {
        var huge = Data(Self.u32(1) + Array("free".utf8) + [0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xF0])
        #expect(throws: ISOBaseMedia.Failure.refused) { try ISOBaseMedia.sanitize(&huge) }
        var tiny = Data(Self.u32(4) + Array("free".utf8))
        #expect(throws: ISOBaseMedia.Failure.refused) { try ISOBaseMedia.sanitize(&tiny) }
    }

    @Test func refusesTimedMetadataTracks() {
        for handler in ["meta", "mebx"] {
            var data = Data(Self.movie(handler: handler))
            #expect(throws: ISOBaseMedia.Failure.refused) { try ISOBaseMedia.sanitize(&data) }
        }
    }

    @Test func refusesTrailingJunkButAcceptsZeroTerminator() throws {
        var junk = Data(Self.ftyp + [1, 2, 3])
        #expect(throws: ISOBaseMedia.Failure.refused) { try ISOBaseMedia.sanitize(&junk) }
        var terminated = Data(Self.ftyp + [0, 0, 0, 0])
        try ISOBaseMedia.sanitize(&terminated)
    }

    @Test func refusesNestingBeyondTheDepthLimit() {
        var nested = Self.box("free", [])
        for _ in 0..<10 { nested = Self.box("edts", nested) }
        var data = Data(nested)
        #expect(throws: ISOBaseMedia.Failure.refused) { try ISOBaseMedia.sanitize(&data) }
    }

    @Test func handlesSlicedDataWithNonZeroStartIndex() throws {
        let whole = Data([9, 9, 9] + Self.movie())
        var slice = whole.dropFirst(3)
        try ISOBaseMedia.sanitize(&slice)
        #expect(!String(decoding: slice, as: UTF8.self).contains("+52.5200"))
        #expect(slice.count == whole.count - 3)
    }
}
