package app.pizzini.android.engine

import app.pizzini.android.storage.sweepLeftovers
import app.pizzini.android.ui.writeOrDiscard
import app.pizzini.ffi.PizziniException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.OutputStream
import java.nio.file.Files

class ErrorKindTest {
    @Test
    fun theErrorsOfTheCoreFallIntoFixedKinds() {
        assertEquals(ErrorKind.STORAGE, errorKind(PizziniException.StorageCorrupt()))
        assertEquals(ErrorKind.STORAGE, errorKind(PizziniException.StorageWrongKey()))
        assertEquals(ErrorKind.NEWER_DATA, errorKind(PizziniException.StorageNewer(9, 1)))
        assertEquals(ErrorKind.SECURITY_CHECK, errorKind(PizziniException.BadSignature()))
        assertEquals(ErrorKind.GENERAL, errorKind(PizziniException.Internal()))
        assertEquals(ErrorKind.GENERAL, errorKind(IllegalStateException("x")))
    }

    @Test
    fun aFailedWriteRemovesTheDocument() {
        var discarded = 0
        val full = object : OutputStream() {
            override fun write(b: Int) = throw IOException("no space left")
        }
        assertFalse(writeOrDiscard({ full }, ByteArray(3)) { discarded++ })
        assertFalse(writeOrDiscard({ null }, ByteArray(3)) { discarded++ })
        assertTrue(writeOrDiscard({ ByteArrayOutputStream() }, ByteArray(3)) { discarded++ })
        assertEquals(2, discarded)
    }

    @Test
    fun onlyTheStagedFilesOfAnImportAreSwept() {
        val dir = Files.createTempDirectory("pz").toFile()
        try {
            val data = File(dir, "pizzini").apply { mkdirs() }
            val staged = File(data, "att-imp" + "0f".repeat(14) + ".blob").apply { writeText("x") }
            val kept = listOf("att-" + "0f".repeat(16) + ".blob", "att-important.blob", "state-engine.blob").map { File(data, it).apply { writeText("x") } }
            sweepLeftovers(dir)
            assertFalse(staged.exists())
            assertTrue(kept.all { it.exists() })
        } finally {
            dir.deleteRecursively()
        }
    }
}
