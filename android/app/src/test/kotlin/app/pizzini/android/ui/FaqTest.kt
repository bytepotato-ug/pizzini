package app.pizzini.android.ui

import app.pizzini.android.R
import app.pizzini.android.engine.RowMapping
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

/**
 * The Android FAQ against the iOS one (`FAQCopyRegressionTests.swift`) and against the Android app. The iOS tests pin stale phrases
 * out and shipped facts in; these do the same for the texts the Android screen shows, and add what only Android can get wrong: a
 * sentence about Face ID, Files or Apple's servers on a phone that has none of them. The strings are read from the generated
 * `values/strings.xml` (English), the way the screen gets them.
 */
class FaqTest {
    private val appDir = File(System.getProperty("pizzini.app.dir") ?: error("pizzini.app.dir not set"))

    private val english: Map<String, String> by lazy {
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(File(appDir, "src/main/res/values/strings.xml"))
        val nodes = doc.getElementsByTagName("string")
        (0 until nodes.length).associate { i ->
            val n = nodes.item(i)
            n.attributes.getNamedItem("name").nodeValue to unquote(n.textContent)
        }
    }

    /** The generator writes `"..."` with `\n`, `\"` and `\\` escapes. */
    private fun unquote(raw: String): String {
        val s = raw.trim().removeSurrounding("\"")
        val sb = StringBuilder()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '\\' && i + 1 < s.length) {
                sb.append(if (s[i + 1] == 'n') '\n' else s[i + 1])
                i += 2
            } else {
                sb.append(c)
                i++
            }
        }
        return sb.toString()
    }

    private val names: Map<Int, String> by lazy { R.string::class.java.fields.associate { it.getInt(null) to it.name } }
    private fun text(id: Int): String = english[names[id] ?: error("no resource name for $id")] ?: error("${names[id]} is not in values/strings.xml")

    private fun title(s: FaqSection) = text(s.title)
    private fun body(s: FaqSection) = s.body?.let(::text).orEmpty()
    private fun advanced(s: FaqSection) = s.advanced?.let(::text).orEmpty()
    private fun combined(s: FaqSection) = body(s) + "\n" + advanced(s)

    // ───── what the iOS test file checks, for every section ─────

    @Test
    fun everySectionHasATitleAndAnAnswerInEnglish() {
        for (s in FaqSection.entries) {
            assertTrue("$s has no title", title(s).isNotBlank())
            assertTrue("$s has neither basics nor advanced text", body(s).isNotBlank() || advanced(s).isNotBlank())
            if (s.advancedOnly) {
                assertTrue("$s is advanced only but has a basics body", s.body == null)
                assertTrue("$s is advanced only but has no advanced text", advanced(s).isNotBlank())
            } else {
                assertTrue("$s is not advanced only but has no basics body", body(s).isNotBlank())
            }
        }
    }

    @Test
    fun noSectionContainsAPlaceholderMarker() {
        val markers = listOf("TODO", "FIXME", "XXX", "HACK", "PLACEHOLDER", "lorem ipsum")
        for (s in FaqSection.entries) for (m in markers) {
            assertFalse("$s title contains $m", title(s).contains(m, ignoreCase = true))
            assertFalse("$s text contains $m", combined(s).contains(m, ignoreCase = true))
        }
    }

    @Test
    fun everySectionIsReachableThroughItsCategory() {
        for (s in FaqSection.entries) assertTrue(s.category.sections.contains(s))
        assertEquals(FaqSection.entries.size, FaqCategory.entries.sumOf { it.sections.size })
        for (c in FaqCategory.entries) assertTrue("${c.name} would render as an empty header", c.sections.isNotEmpty())
    }

    @Test
    fun theTitlesAreUnique() {
        val titles = FaqSection.entries.map(::title)
        assertEquals(titles.toSet().size, titles.size)
    }

    /** Deep links of the iOS banners name these cases; the ones Android has keep their names. */
    @Test
    fun theDeepLinkKeysAreStable() {
        assertEquals("pushNotifications", FaqSection.pushNotifications.key)
        assertEquals("screenCapture", FaqSection.screenCapture.key)
        assertEquals("prnu", FaqSection.prnu.key)
        assertEquals("documentMetadata", FaqSection.documentMetadata.key)
        assertEquals("executableWarning", FaqSection.executableWarning.key)
    }

    // ───── same questions, same order and grouping as FAQView.swift ─────

    private val iosSource: String by lazy {
        val f = File(appDir, "../../pizzini/pizzini/FAQView.swift")
        assertTrue("FAQView.swift is not where the repository keeps it: ${f.path}", f.isFile)
        f.readText()
    }

    private fun iosCases(): List<String> {
        val block = iosSource.substringAfter("enum FAQSection").substringBefore("var id: String { rawValue }")
        return Regex("""^\s*case (\w+)""", RegexOption.MULTILINE).findAll(block).map { it.groupValues[1] }.toList()
    }

    private fun iosCategoryOf(): Map<String, String> {
        val block = iosSource.substringAfter("var category: FAQCategory {").substringBefore("/// True for sections that only appear")
        val out = mutableMapOf<String, String>()
        Regex("""case ((?:\.\w+,?\s*)+):\s*return \.(\w+)""").findAll(block).forEach { m ->
            Regex("""\.(\w+)""").findAll(m.groupValues[1]).forEach { out[it.groupValues[1]] = m.groupValues[2] }
        }
        return out
    }

    /** Sections of the iPhone FAQ that have no counterpart in this app. Each needs a reason; a new iOS section fails here until it is placed. */
    private val leftOut = mapOf(
        "panicMode" to "the Android app has no panic mode",
        "deviceIntegrity" to "the Android app has no device integrity checks, only the key protection level in Settings",
    )

    @Test
    fun theSectionsAreThoseOfTheIPhoneFaqInTheSameOrderAndGroups() {
        val ios = iosCases()
        assertTrue("iOS cases not found", ios.size >= 20)
        val android = FaqSection.entries.map { it.name }
        val cat0 = iosCategoryOf()
        val rank = cat0.values.distinct()
        assertEquals("a section of the iPhone FAQ is neither here nor listed in leftOut",
            ios.filter { it !in leftOut }.toSet(), android.toSet())
        // Within a category the order is that of the iOS enum (the iOS screen filters the enum by category).
        for (c in cat0.values.distinct()) {
            assertEquals("order in $c", ios.filter { it !in leftOut && cat0[it] == c }, android.filter { cat0[it] == c })
        }
        assertTrue(rank.isNotEmpty())
        val cat = iosCategoryOf()
        for (s in FaqSection.entries) {
            val iosCat = cat[s.name] ?: error("no iOS category for ${s.name}")
            assertEquals("category of ${s.name}", iosCat, s.category.name.lowercase().split('_').mapIndexed { i, w -> if (i == 0) w else w.replaceFirstChar { it.uppercase() } }.joinToString(""))
        }
        // The category headers keep the order of the iOS enum.
        assertEquals(listOf("gettingStarted", "privacyBasics", "relayFleet", "filesAndMedia", "safetyFeatures", "knownLimits"),
            Regex("""^\s*case (\w+)""", RegexOption.MULTILINE).findAll(iosSource.substringAfter("enum FAQCategory").substringBefore("var id")).map { it.groupValues[1] }.toList())
        assertEquals(FaqCategory.entries.map { it.name }, listOf("GETTING_STARTED", "PRIVACY_BASICS", "RELAY_FLEET", "FILES_AND_MEDIA", "SAFETY_FEATURES", "KNOWN_LIMITS"))
    }

    @Test
    fun advancedOnlySectionsAreTheSameAsOnIOS() {
        val block = iosSource.substringAfter("var advancedOnly: Bool {").substringBefore("var title: String")
        val ios = Regex("""\.(\w+)""").findAll(block.substringBefore("return true")).map { it.groupValues[1] }.toSet()
        assertEquals(ios.filter { it !in leftOut }.toSet(), FaqSection.entries.filter { it.advancedOnly }.map { it.name }.toSet())
    }

    // ───── no iPhone-only wording on the Android screen ─────

    /**
     * Words that describe something an Android phone does not have. A section may use one only where it is listed here, with the reason.
     * "iPhone" itself is not on the list: comparing with the iPhone app is allowed and some answers must (a custom relay exists there).
     */
    private val iosOnly = listOf(
        "Face ID", "Touch ID", "Secure Enclave", "iCloud", "Files app", "QuickLook", "Lockdown", "APNs", "App Store", "Apple's",
        "AirPlay", "AirDrop", "Notification Center", "Photos", "Keychain", "TestFlight", "Cydia", "Xcode",
    )

    /** (section, word) pairs that are deliberate. The answer about the purchase says that iPhone, iPad and Mac are bought separately, in the App Store. */
    private val allowedIosWording = mapOf(FaqSection.purchase to setOf("App Store"))

    @Test
    fun noAnswerDescribesSomethingThatOnlyAnIPhoneHas() {
        val problems = mutableListOf<String>()
        for (s in FaqSection.entries) {
            val allowed = allowedIosWording[s].orEmpty()
            val all = title(s) + "\n" + combined(s)
            for (w in iosOnly) if (all.contains(w) && w !in allowed) problems += "${s.name}: \"$w\""
            // "iOS" as a word (not inside another word) names a system this phone does not run.
            if (Regex("""\biOS\b""").containsMatchIn(all) && "iOS" !in allowed && s !in allowedIosWording) problems += "${s.name}: \"iOS\""
        }
        assertEquals(problems.joinToString("\n"), 0, problems.size)
    }

    @Test
    fun nothingRefersToFeaturesTheAndroidAppDoesNotHave() {
        val gone = listOf("Panic mode", "panic mode", "triple-tap", "Triple-tap", "Custom relay", "Delete chat", "Delete contact", "Delete all chats", "Delete for me", "\"Delete for me\"", "Tap to reveal")
        val problems = FaqSection.entries.flatMap { s -> gone.filter { combined(s).contains(it) }.map { "${s.name}: \"$it\"" } }
        assertEquals(problems.joinToString("\n"), 0, problems.size)
    }

    // ───── pins, ported from FAQCopyRegressionTests ─────

    @Test
    fun relayVisibilityDescribesTheProductionFleet() {
        val c = combined(FaqSection.relayVisibility)
        for (stale in listOf("plain TCP on your LAN", "still on the roadmap", "keeps everything in RAM only", "a relay restart wipes the queue")) {
            assertFalse(stale, c.contains(stale, ignoreCase = true))
        }
        assertTrue(c.contains("Tor"))
        assertTrue(c.contains("ChaCha20-Poly1305"))
        assertTrue(c.contains("one server in Germany"))
        assertFalse(c.contains("Norway"))
        assertFalse(c.contains("USA"))
        // The relay keeps the push registrations of both kinds, an Apple token and a UnifiedPush address.
        assertTrue(c.contains("UnifiedPush"))
    }

    @Test
    fun notYetShippedReflectsTheActualGaps() {
        val c = combined(FaqSection.notYetShipped)
        for (stale in listOf("Production Tor onion service", "Reproducible build script", "Multi-relay client fanout", "App Attest")) assertFalse(stale, c.contains(stale))
        // The audit status is an invitation to independent review of the public source, never a claim that an audit runs or is planned.
        assertTrue(c.contains("audit", ignoreCase = true))
        assertTrue(c.contains("SECURITY.md"))
        for (claim in listOf("in progress", "is planned", "paid external", "pre-audit")) assertFalse(claim, c.contains(claim, ignoreCase = true))
        // Identity signatures are post-quantum (ML-DSA-65), so they are not a pending item.
        assertFalse(c.contains("Post-quantum identity signature"))
    }

    @Test
    fun theDuressAnswerIsTheAndroidOne() {
        val c = combined(FaqSection.duressPasscode)
        assertTrue(c.contains("Android Keystore"))
        assertTrue(c.contains("UnifiedPush"))
        assertFalse(c.contains("long-press"))
    }

    @Test
    fun theEncryptionAnswersNameTheRealKem() {
        for (s in listOf(FaqSection.encryption, FaqSection.cryptoPrimitives)) {
            val c = combined(s)
            assertTrue(s.name, c.contains("ML-KEM-1024", ignoreCase = true))
            assertTrue(s.name, c.contains("FIPS 203", ignoreCase = true))
            assertFalse(s.name, c.contains("ML-KEM-768", ignoreCase = true))
            assertFalse(s.name, c.contains("Kyber", ignoreCase = true))
        }
        assertTrue(combined(FaqSection.encryption).contains("metadata", ignoreCase = true))
    }

    // ───── what only the Android app can get wrong ─────

    @Test
    fun theAndroidAnswersMatchTheNumbersInTheCode() {
        // Edit and delete for everyone: 48 hours, the window of the menu.
        assertEquals(48L * 3600 * 1000, RowMapping.WINDOW_MILLIS)
        assertTrue(body(FaqSection.messageActions).contains("48 hours"))
        // The thumbnail: at most 16 MB and 512 px, as in ChatScreen.kt.
        val chat = File(appDir, "src/main/kotlin/app/pizzini/android/ui/ChatScreen.kt").readText()
        assertTrue(chat.contains("THUMBNAIL_EDGE = 512"))
        assertTrue(chat.contains("THUMBNAIL_MAX_BYTES = 16L * 1024 * 1024"))
        val files = body(FaqSection.noPreview)
        assertTrue(files.contains("16 MB"))
        assertTrue(files.contains("512 pixels"))
        // The thumbnails exist and cannot be switched off: the answer must say so.
        assertTrue(files.contains("thumbnail"))
        assertTrue(files.contains("no switch"))
    }

    @Test
    fun theScreenProtectionAnswerDescribesWhatTheActivityDoes() {
        val activity = File(appDir, "src/main/kotlin/app/pizzini/android/MainActivity.kt").readText()
        assertTrue(activity.contains("FLAG_SECURE"))
        val c = combined(FaqSection.screenCapture)
        assertTrue(c.contains("FLAG_SECURE"))
        assertTrue(c.contains("screen recording"))
        assertTrue(c.contains("casting"))
    }

    @Test
    fun pushIsDescribedAsUnifiedPushAndNeverAsApplesOrGoogles() {
        val c = combined(FaqSection.pushNotifications)
        assertTrue(c.contains("UnifiedPush"))
        assertTrue(c.contains("New message"))
        assertFalse(c.contains("APNs"))
        assertFalse(c.contains("Firebase"))
    }

    @Test
    fun theTransparencyLogIsNotFetchedAndDoesNotStopTraffic() {
        val c = combined(FaqSection.transparencyLog)
        assertFalse("the log is bundled, not fetched", c.contains("plain HTTPS"))
        assertFalse(c.contains("captive.apple.com"))
        assertTrue(c.contains("never fetches"))
        assertTrue(c.contains("does not stop traffic"))
    }

    @Test
    fun theDeletingAnswerListsOnlyWhatTheAppCanDo() {
        val c = body(FaqSection.wipingData)
        assertTrue(c.contains("Reset identity"))
        assertTrue(c.contains("Delete for everyone"))
        assertTrue(c.contains("no delete for a single chat or contact"))
    }

    @Test
    fun theRelayAnswerAdmitsThatAndroidHasNoCustomRelay() {
        assertTrue(body(FaqSection.runYourOwnRelay).contains("no field for a custom relay address"))
    }

    // ───── the text splitter ─────

    @Test
    fun parseSplitsParagraphsAndBullets() {
        val blocks = parseFaqText("First line\nsecond line\n\nWhat to keep in mind:\n• one\n• two\n\nLast.")
        assertEquals(
            listOf(
                FaqBlock.Paragraph("First line\nsecond line"),
                FaqBlock.Paragraph("What to keep in mind:"),
                FaqBlock.Bullet("one"),
                FaqBlock.Bullet("two"),
                FaqBlock.Paragraph("Last."),
            ),
            blocks,
        )
    }

    @Test
    fun parseKeepsEveryLineOfEveryAnswer() {
        for (s in FaqSection.entries) for (t in listOfNotNull(s.body, s.advanced).map(::text)) {
            val back = parseFaqText(t).joinToString("") { b -> if (b is FaqBlock.Paragraph) b.text else (b as FaqBlock.Bullet).text }
            val expected = t.split('\n').filter { it.isNotBlank() }.joinToString("") { it.removePrefix("• ") }
            assertEquals("${s.name} loses text in the splitter", expected, back)
        }
    }

    @Test
    fun noAndroidAnswerUsesADashAsPunctuationInItsOwnTexts() {
        // Only the texts written for Android (keys.json, "new") are held to the house rule; the iPhone texts are not touched here.
        val keys = File(appDir, "localization/keys.json").readText()
        val newBlock = keys.substringAfter("\"new\":")
        val faqNew = FaqSection.entries.flatMap { s -> listOf(s.title, s.body, s.advanced).filterNotNull() }.map(::text).filter { it in newBlock.replace("\\n", "\n").replace("\\\"", "\"") }
        assertTrue(faqNew.size >= 20)
        for (t in faqNew) {
            assertFalse(t.take(60), t.contains('—') || t.contains('–'))
        }
    }
}
