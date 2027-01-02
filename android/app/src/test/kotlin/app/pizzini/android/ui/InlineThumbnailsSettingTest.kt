package app.pizzini.android.ui

import app.pizzini.android.engine.AttachmentInfo
import app.pizzini.android.engine.EngineState
import app.pizzini.android.engine.FileWarning
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream

class InlineThumbnailsSettingTest {
    private fun image(size: Long = 1000, isImage: Boolean = true, available: Boolean = true) =
        AttachmentInfo("photo.jpg", "image/jpeg", size, "mediaStripAndWarn", isImage, available, FileWarning.NONE)

    @Test
    fun theStateIsOffByDefaultAndTheSwitchIsWrittenAndRead() {
        assertFalse(EngineState().inlineThumbnails)
        assertFalse(EngineState.decode(EngineState().encode()).inlineThumbnails)
        val s = EngineState()
        s.inlineThumbnails = true
        s.defaultReceipts = false
        val back = EngineState.decode(s.encode())
        assertTrue(back.inlineThumbnails)
        assertFalse("the neighbouring switch is not mixed up with it", back.defaultReceipts)
    }

    @Test
    fun aBlobOfVersionThreeIsReadAndTheSettingReadsAsOff() {
        val bos = ByteArrayOutputStream()
        DataOutputStream(bos).use { o ->
            o.writeByte(3)
            o.writeBoolean(true)
            repeat(6) { o.writeInt(0) } // statuses, attachments, notes, pending, groupRead, contactMeta
        }
        val st = EngineState.decode(bos.toByteArray())
        assertTrue(st.defaultReceipts)
        assertFalse(st.inlineThumbnails)
    }

    @Test
    fun theChatFollowsTheEngineSetting() {
        val m = FakeMessaging()
        val vm = ChatViewModel(m, "05aa")
        assertFalse(vm.inlineThumbnails.value)
        m.setInlineThumbnails(true)
        assertTrue(vm.inlineThumbnails.value)
    }

    @Test
    fun withPreviewsOffNoByteOfTheFileIsFetched() {
        var fetched = 0
        val bytes: (String) -> ByteArray? = { fetched++; ByteArray(8) }
        assertNull(runBlocking { loadThumbnail(false, "row", image(), bytes) })
        assertEquals("the file is not read, so no decoder sees it", 0, fetched)
        runBlocking { loadThumbnail(true, "row", image(), bytes) }
        assertEquals("with previews on the file is read once", 1, fetched)
        runBlocking { loadThumbnail(true, "row", image(isImage = false), bytes) }
        runBlocking { loadThumbnail(true, "row", image(available = false), bytes) }
        runBlocking { loadThumbnail(true, "row", image(size = 17L * 1024 * 1024), bytes) }
        assertEquals("non-pictures, gone files and oversized files are never read", 1, fetched)
    }
}
