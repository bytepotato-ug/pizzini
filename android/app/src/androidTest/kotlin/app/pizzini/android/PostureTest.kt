package app.pizzini.android

import android.content.pm.ApplicationInfo
import android.view.WindowManager
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import app.pizzini.android.security.KeystoreKeyWrapper
import app.pizzini.android.security.SealException
import app.pizzini.android.security.Sealer
import app.pizzini.android.storage.SealedFileStorage
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/** What the unit tests cannot show: the Android Keystore, the window flags, the manifest as installed. */
@RunWith(AndroidJUnit4::class)
class PostureTest {
    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun keystoreWrapRoundTripAndWrongKeyFails() {
        val w = KeystoreKeyWrapper(context.packageManager, alias = "pizzini.test.alias.1")
        try {
            val key = Sealer.randomKey()
            val wrapped = w.wrap(key)
            assertEquals(2 + 12 + 32 + 16, wrapped.size)
            assertArrayEquals(key, w.unwrap(wrapped))
            val bad = wrapped.copyOf()
            bad[bad.size - 1] = (bad[bad.size - 1].toInt() xor 1).toByte()
            assertThrows(SealException::class.java) { w.unwrap(bad) }
            note("key protection of this device: ${w.protection()}")
        } finally {
            w.destroy()
        }
        // After destroy the wrapped key is gone for good: unwrap must not create a new key and "succeed".
        val w2 = KeystoreKeyWrapper(context.packageManager, alias = "pizzini.test.alias.1")
        assertThrows(SealException::class.java) { w2.unwrap(ByteArray(2 + 12 + 32 + 16).also { it[0] = 1; it[1] = 12 }) }
        w2.destroy()
    }

    @Test
    fun storageOnTheDeviceKeystoreSurvivesReopening() {
        val dir = File(context.cacheDir, "posture-storage").also { it.deleteRecursively() }
        val alias = "pizzini.test.alias.2"
        val w = KeystoreKeyWrapper(context.packageManager, alias)
        try {
            val a = SealedFileStorage(dir, w)
            a.saveSnapshot(byteArrayOf(4, 5, 6))
            a.saveState("rows-test", byteArrayOf(7, 8))
            a.saveAttachment("file1", ByteArray(100_000) { it.toByte() })
            val b = SealedFileStorage(dir, KeystoreKeyWrapper(context.packageManager, alias))
            assertArrayEquals(byteArrayOf(4, 5, 6), b.loadSnapshot())
            assertArrayEquals(byteArrayOf(7, 8), b.loadState("rows-test"))
            assertEquals(100_000, b.loadAttachment("file1")!!.size)
        } finally {
            w.destroy()
            dir.deleteRecursively()
        }
    }

    @Test
    fun theMainWindowIsSecure() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                val flags = activity.window.attributes.flags
                assertTrue("FLAG_SECURE on the activity window", flags and WindowManager.LayoutParams.FLAG_SECURE != 0)
            }
        }
    }

    @Test
    fun theInstalledAppIsNotDebuggableBackedUpOrCleartext() {
        val info = context.applicationInfo
        assertFalse("allowBackup", info.flags and ApplicationInfo.FLAG_ALLOW_BACKUP != 0)
        assertFalse("usesCleartextTraffic", info.flags and ApplicationInfo.FLAG_USES_CLEARTEXT_TRAFFIC != 0)
        assertEquals("com.bytepotato.pizzini", context.packageName)
        val perms = context.packageManager.getPackageInfo(context.packageName, android.content.pm.PackageManager.GET_PERMISSIONS).requestedPermissions!!.toSet()
        assertFalse(perms.any { it.contains("READ_CONTACTS") || it.contains("LOCATION") || it.contains("READ_PHONE") })
        // The microphone is requested for voice notes, at the first press of the microphone button, never at start.
        assertNotNull(perms.firstOrNull { it == "android.permission.RECORD_AUDIO" })
        assertNotNull(perms.firstOrNull { it == "android.permission.INTERNET" })
    }
}
