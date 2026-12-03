package app.pizzini.android.media

import java.awt.image.BufferedImage
import java.io.ByteArrayOutputStream
import java.util.Base64
import java.util.zip.CRC32
import javax.imageio.ImageIO

/**
 * Test files that carry exactly what a phone camera puts in a photo: GPS coordinates, make, model, serial number, maker note,
 * a thumbnail, XMP, a comment, motion photo data behind the picture. Nothing is mocked: the JPEG and PNG pixel data come from
 * the JVM's own encoders (ImageIO) and the WebP is a real 1x1 lossless file; the containers around them are built byte by byte
 * here, the way the formats define them.
 */
object ImageFixtures {
    /** The GPS block of the test photos: 48 deg 51' 29.6" N and 2 deg 17' 40.2" E, as the three rationals EXIF stores. */
    val LATITUDE: ByteArray = rationals(48 to 1, 51 to 1, 296 to 10)
    val LONGITUDE: ByteArray = rationals(2 to 1, 17 to 1, 402 to 10)
    const val MAKE = "ACME CAMERA CO"
    const val MODEL = "Model-X-9000"
    const val SERIAL = "SER-0042-BODY"
    const val MAKER_NOTE = "MAKERNOTE-PRIVATE-DATA"
    const val SOFTWARE = "PhotoEditor 12.3"
    const val XMP_MARK = "xmp:CreatorTool"
    const val COMMENT = "taken at the secret place"
    const val THUMBNAIL = "THUMBNAIL-PIXELS-0123456789"
    const val MOTION = "MOTIONPHOTO-VIDEO-BYTES-AFTER-EOI"

    /** All the strings a stripped file must not contain, and the two GPS blocks. */
    val MARKERS: List<ByteArray> = listOf(MAKE, MODEL, SERIAL, MAKER_NOTE, SOFTWARE, XMP_MARK, COMMENT, THUMBNAIL, MOTION, "GPSLatitude", "Photoshop", "secret@example.com")
        .map { it.toByteArray(Charsets.ISO_8859_1) } + listOf(LATITUDE, LONGITUDE)

    private fun rationals(vararg r: Pair<Int, Int>): ByteArray {
        val o = ByteArrayOutputStream()
        for ((n, d) in r) {
            o.write(be32(n)); o.write(be32(d))
        }
        return o.toByteArray()
    }

    fun be32(v: Int): ByteArray = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
    fun be16(v: Int): ByteArray = byteArrayOf((v ushr 8).toByte(), v.toByte())
    fun le32(v: Int): ByteArray = byteArrayOf(v.toByte(), (v ushr 8).toByte(), (v ushr 16).toByte(), (v ushr 24).toByte())

    // ───── EXIF / TIFF ────────────────────────────────────────────────

    private class Entry(val tag: Int, val type: Int, val count: Int, val data: ByteArray)

    private fun ascii(tag: Int, s: String) = Entry(tag, 2, s.length + 1, s.toByteArray(Charsets.ISO_8859_1) + 0)
    private fun short(tag: Int, v: Int) = Entry(tag, 3, 1, be16(v) + byteArrayOf(0, 0))
    private fun undefined(tag: Int, d: ByteArray) = Entry(tag, 7, d.size, d)
    private fun longPtr(tag: Int) = Entry(tag, 4, 1, ByteArray(4)) // value patched to the sub IFD offset

    /** A big endian TIFF with IFD0 (make, model, software, orientation, pointers), the Exif IFD (maker note, serial) and a GPS IFD. */
    fun exifTiff(orientation: Int, withGps: Boolean = true, thumbnail: Boolean = true): ByteArray {
        val ifd0 = mutableListOf(ascii(0x010F, MAKE), ascii(0x0110, MODEL), short(0x0112, orientation), ascii(0x0131, SOFTWARE), longPtr(0x8769))
        if (withGps) ifd0.add(longPtr(0x8825))
        val exif = listOf(undefined(0x927C, MAKER_NOTE.toByteArray()), ascii(0xA431, SERIAL))
        val gps = listOf(ascii(0x0001, "N"), Entry(0x0002, 5, 3, LATITUDE), ascii(0x0003, "E"), Entry(0x0004, 5, 3, LONGITUDE))
        val ifd1 = if (thumbnail) listOf(short(0x0103, 6), undefined(0x0201, THUMBNAIL.toByteArray())) else emptyList()
        // Layout: header, IFD0, Exif IFD, GPS IFD, IFD1, data area.
        fun size(n: Int) = 2 + 12 * n + 4
        val offIfd0 = 8
        val offExif = offIfd0 + size(ifd0.size)
        val offGps = offExif + size(exif.size)
        val offIfd1 = offGps + (if (withGps) size(gps.size) else 0)
        var dataAt = offIfd1 + (if (thumbnail) size(ifd1.size) else 0)
        val data = ByteArrayOutputStream()
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf('M'.code.toByte(), 'M'.code.toByte(), 0, 0x2A)); out.write(be32(offIfd0))
        fun writeIfd(entries: List<Entry>, next: Int) {
            out.write(be16(entries.size))
            for (e in entries) {
                out.write(be16(e.tag)); out.write(be16(e.type)); out.write(be32(e.count))
                when {
                    e.tag == 0x8769 -> out.write(be32(offExif))
                    e.tag == 0x8825 -> out.write(be32(offGps))
                    e.data.size <= 4 -> out.write(e.data + ByteArray(4 - e.data.size))
                    else -> {
                        out.write(be32(dataAt))
                        data.write(e.data)
                        if (e.data.size % 2 == 1) data.write(0).also { dataAt += 1 }
                        dataAt += e.data.size
                    }
                }
            }
            out.write(be32(next))
        }
        writeIfd(ifd0, if (thumbnail) offIfd1 else 0)
        writeIfd(exif, 0)
        if (withGps) writeIfd(gps, 0)
        if (thumbnail) writeIfd(ifd1, 0)
        out.write(data.toByteArray())
        return out.toByteArray()
    }

    /** The IFD0 tags of a TIFF, for the assertions: what an EXIF reader would find first. */
    fun ifd0Tags(tiff: ByteArray): List<Int> {
        val be = tiff[0] == 'M'.code.toByte()
        fun u16(o: Int) = if (be) ((tiff[o].toInt() and 0xFF) shl 8) or (tiff[o + 1].toInt() and 0xFF) else ((tiff[o + 1].toInt() and 0xFF) shl 8) or (tiff[o].toInt() and 0xFF)
        fun u32(o: Int) = if (be) (u16(o) shl 16) or u16(o + 2) else (u16(o + 2) shl 16) or u16(o)
        val off = u32(4)
        val n = u16(off)
        return List(n) { u16(off + 2 + 12 * it) }
    }

    fun orientationOf(tiff: ByteArray): Int {
        val be = tiff[0] == 'M'.code.toByte()
        fun u16(o: Int) = if (be) ((tiff[o].toInt() and 0xFF) shl 8) or (tiff[o + 1].toInt() and 0xFF) else ((tiff[o + 1].toInt() and 0xFF) shl 8) or (tiff[o].toInt() and 0xFF)
        val off = if (be) ((tiff[4].toInt() and 0xFF) shl 24) or ((tiff[5].toInt() and 0xFF) shl 16) or ((tiff[6].toInt() and 0xFF) shl 8) or (tiff[7].toInt() and 0xFF) else error("big endian only")
        for (i in 0 until u16(off)) if (u16(off + 2 + 12 * i) == 0x0112) return u16(off + 2 + 12 * i + 8)
        return 0
    }

    val XMP: ByteArray = ("<?xpacket begin='x'?><x:xmpmeta xmlns:x='adobe:ns:meta/'><rdf:RDF><rdf:Description $XMP_MARK='PhotoEditor' " +
        "exif:GPSLatitude='48,51.493N' exif:GPSLongitude='2,17.670E' creator='secret@example.com'/></rdf:RDF></x:xmpmeta><?xpacket end='w'?>").toByteArray()

    // ───── pixels ─────────────────────────────────────────────────────

    fun pixels(w: Int = 24, h: Int = 16): BufferedImage = BufferedImage(w, h, BufferedImage.TYPE_INT_RGB).also { img ->
        for (y in 0 until h) for (x in 0 until w) img.setRGB(x, y, ((x * 10) shl 16) or ((y * 15) shl 8) or ((x + y) * 3))
    }

    private fun encode(format: String, img: BufferedImage): ByteArray = ByteArrayOutputStream().also { check(ImageIO.write(img, format, it)) }.toByteArray()

    fun decode(bytes: ByteArray): BufferedImage = ImageIO.read(bytes.inputStream()) ?: error("not decodable")

    fun samePixels(a: BufferedImage, b: BufferedImage): Boolean {
        if (a.width != b.width || a.height != b.height) return false
        for (y in 0 until a.height) for (x in 0 until a.width) if (a.getRGB(x, y) != b.getRGB(x, y)) return false
        return true
    }

    // ───── JPEG ───────────────────────────────────────────────────────

    private fun seg(marker: Int, payload: ByteArray): ByteArray = byteArrayOf(0xFF.toByte(), marker.toByte()) + be16(payload.size + 2) + payload

    /** A real JPEG (ImageIO) with an EXIF block (GPS, make, serial, thumbnail), XMP, a Photoshop block, a comment and motion photo data behind the picture. */
    fun jpegWithEverything(orientation: Int = 6): ByteArray {
        val base = encode("jpg", pixels())
        check(base[0] == 0xFF.toByte() && base[1] == 0xD8.toByte())
        val exif = seg(0xE1, "Exif\u0000\u0000".toByteArray(Charsets.ISO_8859_1) + exifTiff(orientation))
        val xmp = seg(0xE1, "http://ns.adobe.com/xap/1.0/\u0000".toByteArray() + XMP)
        val photoshop = seg(0xED, "Photoshop 3.0\u0000".toByteArray() + "8BIM-secret@example.com".toByteArray())
        val comment = seg(0xFE, COMMENT.toByteArray())
        val mpf = seg(0xE2, "MPF\u0000".toByteArray() + ByteArray(16) { 7 })
        val o = ByteArrayOutputStream()
        o.write(base, 0, 2) // SOI
        o.write(exif); o.write(xmp); o.write(photoshop); o.write(comment); o.write(mpf)
        o.write(base, 2, base.size - 2) // JFIF and everything else of the real encoder, up to EOI
        o.write(MOTION.toByteArray())
        return o.toByteArray()
    }

    /** The same photo as written by an encoder that puts nothing in it. */
    fun plainJpeg(): ByteArray = encode("jpg", pixels())

    // ───── PNG ────────────────────────────────────────────────────────

    private fun pngChunk(type: String, data: ByteArray): ByteArray {
        val body = type.toByteArray(Charsets.ISO_8859_1) + data
        return be32(data.size) + body + be32(CRC32().also { it.update(body) }.value.toInt())
    }

    fun pngWithEverything(orientation: Int = 3): ByteArray {
        val base = encode("png", pixels())
        // base = signature, IHDR, ..., IEND: put the extra chunks right after IHDR (25 + 8 bytes in).
        val ihdrEnd = 8 + 12 + 13
        val extras = ByteArrayOutputStream()
        extras.write(pngChunk("tEXt", "Author\u0000Jane Doe $COMMENT".toByteArray()))
        extras.write(pngChunk("iTXt", "XML:com.adobe.xmp\u0000\u0000\u0000\u0000\u0000".toByteArray() + XMP))
        extras.write(pngChunk("zTXt", "Comment\u0000\u0000".toByteArray() + MAKER_NOTE.toByteArray()))
        extras.write(pngChunk("tIME", byteArrayOf(0x07, 0xE9.toByte(), 12, 2, 10, 30, 0)))
        extras.write(pngChunk("eXIf", exifTiff(orientation)))
        extras.write(pngChunk("pHYs", be32(2835) + be32(2835) + byteArrayOf(1)))
        extras.write(pngChunk("gAMA", be32(45455)))
        extras.write(pngChunk("prVt", MODEL.toByteArray())) // a private ancillary chunk: dropped too
        return base.copyOfRange(0, ihdrEnd) + extras.toByteArray() + base.copyOfRange(ihdrEnd, base.size)
    }

    fun pngChunkTypes(png: ByteArray): List<String> {
        val out = ArrayList<String>()
        var i = 8
        while (i < png.size) {
            val len = ((png[i].toInt() and 0xFF) shl 24) or ((png[i + 1].toInt() and 0xFF) shl 16) or ((png[i + 2].toInt() and 0xFF) shl 8) or (png[i + 3].toInt() and 0xFF)
            out.add(String(png, i + 4, 4, Charsets.ISO_8859_1))
            i += 12 + len
        }
        return out
    }

    fun pngChunk(png: ByteArray, type: String): ByteArray? {
        var i = 8
        while (i < png.size) {
            val len = ((png[i].toInt() and 0xFF) shl 24) or ((png[i + 1].toInt() and 0xFF) shl 16) or ((png[i + 2].toInt() and 0xFF) shl 8) or (png[i + 3].toInt() and 0xFF)
            if (String(png, i + 4, 4, Charsets.ISO_8859_1) == type) return png.copyOfRange(i + 8, i + 8 + len)
            i += 12 + len
        }
        return null
    }

    // ───── WebP ───────────────────────────────────────────────────────

    /** A real 1x1 lossless WebP (34 bytes). */
    val WEBP_1X1: ByteArray = Base64.getDecoder().decode("UklGRhoAAABXRUJQVlA4TA0AAAAvAAAAEAcQERGIiP4HAA==")

    private fun riffChunk(type: String, data: ByteArray): ByteArray = type.toByteArray(Charsets.ISO_8859_1) + le32(data.size) + data + (if (data.size % 2 == 1) byteArrayOf(0) else byteArrayOf())

    fun webpWithEverything(orientation: Int = 8): ByteArray {
        val vp8l = WEBP_1X1.copyOfRange(12, WEBP_1X1.size) // the VP8L chunk, header included
        val vp8x = riffChunk("VP8X", byteArrayOf(0x0C /* EXIF + XMP */, 0, 0, 0, 0, 0, 0, 0, 0, 0))
        val iccp = riffChunk("ICCP", ByteArray(20) { 5 })
        val exif = riffChunk("EXIF", exifTiff(orientation))
        val xmp = riffChunk("XMP ", XMP)
        val body = "WEBP".toByteArray() + vp8x + iccp + vp8l + exif + xmp
        return "RIFF".toByteArray() + le32(body.size) + body
    }

    fun riffChunks(webp: ByteArray): List<Pair<String, ByteArray>> {
        val out = ArrayList<Pair<String, ByteArray>>()
        var i = 12
        while (i + 8 <= webp.size) {
            val size = (webp[i + 4].toInt() and 0xFF) or ((webp[i + 5].toInt() and 0xFF) shl 8) or ((webp[i + 6].toInt() and 0xFF) shl 16) or ((webp[i + 7].toInt() and 0xFF) shl 24)
            out.add(String(webp, i, 4, Charsets.ISO_8859_1) to webp.copyOfRange(i + 8, i + 8 + size))
            i += 8 + size + (size and 1)
        }
        return out
    }

    // ───── GIF ────────────────────────────────────────────────────────

    fun gifWithEverything(): ByteArray {
        val o = ByteArrayOutputStream()
        o.write("GIF89a".toByteArray())
        o.write(byteArrayOf(1, 0, 1, 0, 0x80.toByte(), 0, 0)) // 1x1, global colour table of 2
        o.write(byteArrayOf(0, 0, 0, 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()))
        o.write(byteArrayOf(0x21, 0xFF.toByte(), 11) + "NETSCAPE2.0".toByteArray() + byteArrayOf(3, 1, 0, 0, 0))
        o.write(byteArrayOf(0x21, 0xFE.toByte(), COMMENT.length.toByte()) + COMMENT.toByteArray() + byteArrayOf(0))
        o.write(byteArrayOf(0x21, 0xFF.toByte(), 11) + "XMP DataXMP".toByteArray() + byteArrayOf(XMP_MARK.length.toByte()) + XMP_MARK.toByteArray() + byteArrayOf(0))
        o.write(byteArrayOf(0x21, 0xF9.toByte(), 4, 0, 10, 0, 0, 0)) // graphic control: a delay
        o.write(byteArrayOf(0x2C, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 1, 0)) // image: 1x1, LZW data
        o.write(0x3B)
        return o.toByteArray()
    }

    // ───── ISO base media ─────────────────────────────────────────────

    private fun box(type: String, payload: ByteArray): ByteArray = be32(payload.size + 8) + type.toByteArray(Charsets.ISO_8859_1) + payload

    /**
     * A HEIF file: ftyp heic, a meta box (hdlr, pitm, iinf with the image item, an Exif item and an XMP item, iloc that
     * places the items in mdat; with [idatForXmp] the XMP bytes sit in an idat box inside meta instead) and the mdat.
     * The image item holds opaque bytes: a container test needs the structure of a HEIC, not an HEVC bitstream.
     */
    class Heif(val bytes: ByteArray, val imageBytes: ByteArray, val mdatStart: Int)

    fun heifWithEverything(idatForXmp: Boolean = false): Heif {
        val image = ByteArray(64) { (it * 3 + 1).toByte() }
        val exifItem = be32(6) + "Exif".toByteArray() + byteArrayOf(0, 0) + exifTiff(1) // offset to the TIFF header, the "Exif" prefix, the TIFF
        val xmpItem = XMP
        fun infe(id: Int, type: String, extra: ByteArray = byteArrayOf()) = box("infe", byteArrayOf(2, 0, 0, 0) + be16(id) + be16(0) + type.toByteArray() + byteArrayOf(0) + extra)
        val iinf = box("iinf", byteArrayOf(0, 0, 0, 0) + be16(3) + infe(1, "hvc1") + infe(2, "Exif") + infe(3, "mime", "application/rdf+xml".toByteArray() + byteArrayOf(0)))
        val hdlr = box("hdlr", byteArrayOf(0, 0, 0, 0) + ByteArray(4) + "pict".toByteArray() + ByteArray(12) + byteArrayOf(0))
        val pitm = box("pitm", byteArrayOf(0, 0, 0, 0) + be16(1))
        val idat = if (idatForXmp) box("idat", xmpItem) else byteArrayOf()
        // iloc version 1: offset_size 4, length_size 4, base_offset_size 0, index_size 0; items: id, construction method, dref, extents.
        fun ilocFor(mdatPayloadAt: Int): ByteArray {
            fun item(id: Int, method: Int, off: Int, len: Int) = be16(id) + be16(method) + be16(0) + be16(1) + be32(off) + be32(len)
            val items = item(1, 0, mdatPayloadAt, image.size) + item(2, 0, mdatPayloadAt + image.size, exifItem.size) +
                (if (idatForXmp) item(3, 1, 0, xmpItem.size) else item(3, 0, mdatPayloadAt + image.size + exifItem.size, xmpItem.size))
            return box("iloc", byteArrayOf(1, 0, 0, 0, 0x44, 0) + be16(3) + items)
        }
        val ftyp = box("ftyp", "heic".toByteArray() + be32(0) + "mif1".toByteArray() + "heic".toByteArray())
        // The meta box has a fixed size, so the mdat position does not depend on the offsets inside it.
        val metaSize = 8 + 4 + hdlr.size + pitm.size + iinf.size + ilocFor(0).size + idat.size
        val mdatPayloadAt = ftyp.size + metaSize + 8
        val meta = box("meta", byteArrayOf(0, 0, 0, 0) + hdlr + pitm + iinf + ilocFor(mdatPayloadAt) + idat)
        val mdatPayload = image + exifItem + (if (idatForXmp) byteArrayOf() else xmpItem)
        val file = ftyp + meta + box("mdat", mdatPayload) + box("uuid", ByteArray(16) { 9 } + "uuid-secret@example.com".toByteArray())
        return Heif(file, image, mdatPayloadAt)
    }

    /** An MP4 with a location tag (QuickTime copyright symbol xyz atom) in moov/udta and a moov level meta box. */
    fun mp4WithLocation(): ByteArray {
        val mvhd = box("mvhd", ByteArray(100))
        val xyz = box("©xyz", be16(8) + be16(0x15C7) + "+48.8584+002.2945/".toByteArray())
        val udta = box("udta", xyz)
        val meta = box("meta", ByteArray(4) + box("keys", "mdta com.apple.quicktime.location.ISO6709 secret@example.com".toByteArray()))
        val trak = box("trak", box("tkhd", ByteArray(84)))
        val moov = box("moov", mvhd + trak + udta + meta)
        return box("ftyp", "mp42".toByteArray() + be32(0) + "mp42".toByteArray() + "isom".toByteArray()) + moov + box("mdat", ByteArray(32) { 1 })
    }
}
