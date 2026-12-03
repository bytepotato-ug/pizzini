package app.pizzini.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The app's own code opens no socket (docs/ANDROID-APP.md). The only network traffic of the process is Arti's, inside the
 * native library. This test fails when someone adds an API that can talk to the network, a networking library, or a
 * manifest setting that weakens the posture. It reads the sources, the manifest and the build files of this module.
 */
class NoDirectNetworkTest {
    private val app = File(System.getProperty("pizzini.app.dir") ?: error("pizzini.app.dir not set"))
    private val main = File(app, "src/main")
    private val sources = File(main, "kotlin").walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()

    @Test
    fun thereAreSourcesToCheck() {
        assertTrue(sources.size > 10)
    }

    @Test
    fun noSourceUsesAnApiThatOpensANetworkConnection() {
        val forbidden = listOf(
            "java.net.Socket", "java.net.ServerSocket", "java.net.DatagramSocket", "java.net.URL", "java.net.HttpURLConnection",
            "java.net.URLConnection", "java.net.InetAddress", "java.net.InetSocketAddress", "java.net.Proxy", "java.nio.channels.SocketChannel",
            "java.nio.channels.DatagramChannel", "javax.net.", "javax.net.ssl", "android.net.http", "android.net.LocalSocket",
            "android.webkit", "okhttp3", "retrofit2", "io.ktor", "org.apache.http", "android.net.wifi", "android.net.nsd",
            "android.bluetooth", "com.google.firebase", "com.google.android.gms", "com.google.mlkit", "androidx.work", "androidx.webkit",
            "DownloadManager", "openConnection(", "WebView(",
        )
        val offenders = sources.flatMap { f ->
            f.readLines().mapIndexedNotNull { i, line ->
                val t = line.trim()
                if (t.startsWith("//") || t.startsWith("*") || t.startsWith("/*")) return@mapIndexedNotNull null
                forbidden.firstOrNull { it in line }?.let { "${f.name}:${i + 1} uses $it" }
            }
        }
        assertEquals(offenders.joinToString("\n"), 0, offenders.size)
    }

    @Test
    fun theManifestWeakensNothing() {
        val manifest = File(main, "AndroidManifest.xml").readText()
        assertTrue(manifest.contains("android:allowBackup=\"false\""))
        assertTrue(manifest.contains("android:usesCleartextTraffic=\"false\""))
        assertTrue(manifest.contains("android:networkSecurityConfig=\"@xml/network_security_config\""))
        assertTrue(manifest.contains("android:dataExtractionRules=\"@xml/data_extraction_rules\""))
        assertFalse(manifest.contains("android:debuggable"))
        // The only exported components besides the launcher activity are the two a UnifiedPush distributor app talks to
        // (docs/ANDROID-APP.md, Push): the broadcast receiver that checks a secret token on every intent, and the empty
        // service the distributor binds to raise our priority. Nothing else: no provider, no other receiver or service.
        val exportedServices = Regex("<service[^>]*?android:name=\"([^\"]+)\"[^>]*android:exported=\"true\"").findAll(manifest).map { it.groupValues[1] }.toList()
        assertEquals(listOf(".push.RaiseToForegroundService"), exportedServices)
        assertEquals(listOf(".push.PushReceiver"), Regex("<receiver[^>]*?android:name=\"([^\"]+)\"").findAll(manifest).map { it.groupValues[1] }.toList())
        assertFalse(Regex("<provider").containsMatchIn(manifest))
        // The wake-up path starts nothing but our own services; no component asks Android for a wake lock or an alarm.
        assertFalse(manifest.contains("WAKE_LOCK"))
        val permissions = Regex("<uses-permission android:name=\"([^\"]+)\"").findAll(manifest).map { it.groupValues[1].removePrefix("android.permission.") }.toSet()
        assertEquals(
            setOf("INTERNET", "ACCESS_NETWORK_STATE", "CAMERA", "POST_NOTIFICATIONS", "FOREGROUND_SERVICE", "FOREGROUND_SERVICE_SPECIAL_USE"),
            permissions,
        )
    }

    @Test
    fun cleartextIsOffInTheNetworkSecurityConfig() {
        val cfg = File(main, "res/xml/network_security_config.xml").readText()
        assertTrue(cfg.contains("cleartextTrafficPermitted=\"false\""))
        assertFalse(cfg.contains("cleartextTrafficPermitted=\"true\""))
        assertFalse(cfg.contains("<domain-config"))
        assertFalse("no user installed CA", cfg.contains("src=\"user\""))
    }

    @Test
    fun backupIsOffEverywhere() {
        val rules = File(main, "res/xml/data_extraction_rules.xml").readText()
        for (section in listOf("cloud-backup", "device-transfer")) {
            val body = rules.substringAfter("<$section>").substringBefore("</$section>")
            for (domain in listOf("root", "file", "database", "sharedpref", "external")) {
                assertTrue("$section excludes $domain", body.contains("<exclude domain=\"$domain\""))
            }
            assertFalse("$section includes nothing", body.contains("<include"))
        }
    }

    @Test
    fun everyWindowIsSecured() {
        val activity = File(main, "kotlin/app/pizzini/android/MainActivity.kt").readText()
        assertTrue(activity.contains("FLAG_SECURE"))
        assertTrue(activity.contains("setRecentsScreenshotEnabled(false)"))
        // A dialog is a window of its own: the only dialog helper sets the secure policy, and nothing builds a dialog or a popup without it.
        val common = File(main, "kotlin/app/pizzini/android/ui/Common.kt").readText()
        assertTrue(common.contains("SecureFlagPolicy.SecureOn"))
        val loose = sources.filter { it.name != "Common.kt" }.filter { f ->
            val t = f.readText()
            Regex("""\b(AlertDialog|Dialog|DropdownMenu|ModalBottomSheet|Popup)\(""").containsMatchIn(t)
        }
        assertEquals("dialogs and popups only through SecureAlertDialog: ${loose.map { it.name }}", 0, loose.size)
    }

    @Test
    fun noNetworkingLibraryIsDeclared() {
        val gradle = File(app, "build.gradle.kts").readText() + File(app.parentFile, "gradle/libs.versions.toml").readText()
        for (lib in listOf("okhttp", "retrofit", "ktor", "firebase", "play-services", "mlkit", "volley", "glide", "coil", "sqlcipher", "analytics", "crashlytics")) {
            assertFalse("dependency $lib", gradle.contains(lib, ignoreCase = true))
        }
    }
}
